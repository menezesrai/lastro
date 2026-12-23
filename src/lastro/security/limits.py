"""Resource limits, anti-ZIP-bomb checks, and deterministic search budget tracking."""

from __future__ import annotations

import time
from collections.abc import Callable

from lastro.domain.errors import ResourceLimitError


def _require_int(value: object, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int (not bool), got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return value


def check_file_size(size_bytes: int, max_file_bytes: int) -> None:
    """Ensure an input file does not exceed the configured byte budget."""
    size = _require_int(size_bytes, "size_bytes", minimum=0)
    limit = _require_int(max_file_bytes, "max_file_bytes", minimum=1)
    if size > limit:
        raise ResourceLimitError(
            "Input file size exceeds configured maximum",
            code="FILE_SIZE_LIMIT_EXCEEDED",
            safe_context={"size_bytes": size, "max_file_bytes": limit},
        )


def check_row_count(row_count: int, max_rows_per_side: int) -> None:
    """Ensure loaded rows for one side do not exceed the configured row budget."""
    count = _require_int(row_count, "row_count", minimum=0)
    limit = _require_int(max_rows_per_side, "max_rows_per_side", minimum=1)
    if count > limit:
        raise ResourceLimitError(
            "Input row count exceeds configured maximum per side",
            code="ROW_COUNT_LIMIT_EXCEEDED",
            safe_context={"row_count": count, "max_rows_per_side": limit},
        )


def check_zip_expansion(
    compressed_bytes: int,
    uncompressed_bytes: int,
    *,
    max_expansion_ratio: int,
    max_uncompressed_bytes: int,
) -> None:
    """Protect archive-backed formats (e.g. XLSX) against ZIP bombs using exact integer math."""
    compressed = _require_int(compressed_bytes, "compressed_bytes", minimum=0)
    uncompressed = _require_int(uncompressed_bytes, "uncompressed_bytes", minimum=0)
    ratio_limit = _require_int(max_expansion_ratio, "max_expansion_ratio", minimum=1)
    uncompressed_limit = _require_int(max_uncompressed_bytes, "max_uncompressed_bytes", minimum=1)

    if uncompressed > uncompressed_limit:
        raise ResourceLimitError(
            "Uncompressed archive size exceeds maximum allowed bytes",
            code="ZIP_UNCOMPRESSED_LIMIT_EXCEEDED",
            safe_context={
                "uncompressed_bytes": uncompressed,
                "max_uncompressed_bytes": uncompressed_limit,
            },
        )

    if uncompressed > 0 and compressed == 0:
        raise ResourceLimitError(
            "Archive entry reports non-zero uncompressed size with zero compressed bytes",
            code="ZIP_EXPANSION_RATIO_EXCEEDED",
            safe_context={"max_expansion_ratio": ratio_limit},
        )

    if uncompressed > compressed * ratio_limit:
        raise ResourceLimitError(
            "Archive expansion ratio exceeds anti-ZIP-bomb threshold",
            code="ZIP_EXPANSION_RATIO_EXCEEDED",
            safe_context={
                "compressed_bytes": compressed,
                "uncompressed_bytes": uncompressed,
                "max_expansion_ratio": ratio_limit,
            },
        )


def check_component_budget(component_size: int, max_component_size: int) -> None:
    """Ensure a connected component does not exceed the configured maximum record count."""
    size = _require_int(component_size, "component_size", minimum=0)
    limit = _require_int(max_component_size, "max_component_size", minimum=1)
    if size > limit:
        raise ResourceLimitError(
            "Blocking component exceeds configured max_component_size",
            code="COMPONENT_SIZE_LIMIT_EXCEEDED",
            safe_context={"component_size": size, "max_component_size": limit},
        )


class SearchBudgetTracker:
    """Tracks visited search nodes and monotonic time deadline for a component solver."""

    __slots__ = (
        "_clock_ns",
        "_deadline_ns",
        "_max_nodes",
        "_node_limit_hit",
        "_nodes_visited",
        "_start_ns",
        "_time_limit_hit",
        "_timeout_ms",
    )

    def __init__(
        self,
        *,
        max_nodes: int,
        timeout_ms: int,
        clock_ns: Callable[[], int] = time.monotonic_ns,
    ) -> None:
        self._max_nodes = _require_int(max_nodes, "max_nodes", minimum=1)
        self._timeout_ms = _require_int(timeout_ms, "timeout_ms", minimum=1)
        self._clock_ns = clock_ns
        self._start_ns = self._clock_ns()
        self._deadline_ns = self._start_ns + (self._timeout_ms * 1_000_000)
        self._nodes_visited = 0
        self._node_limit_hit = False
        self._time_limit_hit = False

    @property
    def max_nodes(self) -> int:
        return self._max_nodes

    @property
    def timeout_ms(self) -> int:
        return self._timeout_ms

    @property
    def nodes_visited(self) -> int:
        return self._nodes_visited

    @property
    def elapsed_ms(self) -> int:
        elapsed_ns = max(0, self._clock_ns() - self._start_ns)
        return elapsed_ns // 1_000_000

    def is_time_exceeded(self) -> bool:
        """Return True when the monotonic deadline has been reached or passed."""
        if self._time_limit_hit:
            return True
        if self._clock_ns() >= self._deadline_ns:
            self._time_limit_hit = True
            return True
        return False

    def is_node_budget_exceeded(self) -> bool:
        """Return True when visited nodes reached the cap or a node request was denied."""
        return self._node_limit_hit or self._nodes_visited >= self._max_nodes

    def is_exhausted(self) -> bool:
        """Return True if either the node budget or time deadline is exhausted."""
        return self.is_node_budget_exceeded() or self.is_time_exceeded()

    def is_interrupted(self) -> bool:
        """Return True if a node request was refused or the monotonic deadline expired."""
        return self._node_limit_hit or self.is_time_exceeded()

    def interruption_reason(self) -> str | None:
        """Return a stable interruption cause ('timeout' or 'node_limit') or None."""
        if self.is_time_exceeded():
            return "timeout"
        if self._node_limit_hit:
            return "node_limit"
        return None

    def consume_node(self, count: int = 1) -> bool:
        """Attempt to consume `count` search nodes without raising.

        Returns True if the budget permitted consuming `count` nodes, or False
        if the deadline passed or consuming `count` nodes would exceed `max_nodes`.
        """
        step = _require_int(count, "count", minimum=1)
        if self.is_time_exceeded():
            return False
        if self._nodes_visited + step > self._max_nodes:
            self._node_limit_hit = True
            return False
        self._nodes_visited += step
        return True

    def check_or_raise(self) -> None:
        """Raise `ResourceLimitError` if the time deadline or node budget is exhausted."""
        if self.is_time_exceeded():
            raise ResourceLimitError(
                "Component search exceeded monotonic timeout budget",
                code="SEARCH_TIMEOUT_EXCEEDED",
                safe_context={
                    "timeout_ms": self._timeout_ms,
                    "nodes_visited": self._nodes_visited,
                },
            )
        if self.is_node_budget_exceeded():
            self._node_limit_hit = True
            raise ResourceLimitError(
                "Component search exceeded maximum search node budget",
                code="SEARCH_NODE_LIMIT_EXCEEDED",
                safe_context={
                    "max_nodes": self._max_nodes,
                    "nodes_visited": self._nodes_visited,
                },
            )


__all__ = [
    "SearchBudgetTracker",
    "check_component_budget",
    "check_file_size",
    "check_row_count",
    "check_zip_expansion",
]
