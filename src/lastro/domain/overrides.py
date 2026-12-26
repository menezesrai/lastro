"""Immutable manual review override models for auditable reconciliation decisions."""

from __future__ import annotations

from dataclasses import dataclass

from lastro.domain._validation import require_non_empty_str, require_sha256_hex, require_strict_int
from lastro.domain.errors import ConfigurationError
from lastro.domain.records import Side


def _validate_override_ids(values: object, field_name: str) -> None:
    if not isinstance(values, tuple):
        raise TypeError(f"{field_name} must be a tuple of strings")
    if not values:
        raise ConfigurationError(
            f"{field_name} cannot be empty in a manual confirm override",
            code="INVALID_MANUAL_OVERRIDE",
            safe_context={"field": field_name},
        )
    seen: set[str] = set()
    for item in values:
        require_non_empty_str(item, f"{field_name} element")
        if item in seen:
            raise ConfigurationError(
                f"Duplicate record_id inside {field_name} of a manual confirm override",
                code="INVALID_MANUAL_OVERRIDE",
                safe_context={"field": field_name},
            )
        seen.add(item)


@dataclass(frozen=True, slots=True)
class ManualConfirmOverride:
    """Explicit human confirmation for a 1:1, N:1, or 1:N match group."""

    left_ids: tuple[str, ...]
    right_ids: tuple[str, ...]
    fee_rule_name: str | None = None
    fee_amount_minor: int | None = None
    reason: str = ""
    reviewer: str = ""

    def __post_init__(self) -> None:
        _validate_override_ids(self.left_ids, "left_ids")
        _validate_override_ids(self.right_ids, "right_ids")
        if len(self.left_ids) > 1 and len(self.right_ids) > 1:
            raise ConfigurationError(
                "Manual confirm override does not support M:N cardinality",
                code="INVALID_MANUAL_OVERRIDE",
                safe_context={
                    "left_count": len(self.left_ids),
                    "right_count": len(self.right_ids),
                },
            )
        if self.fee_rule_name is not None:
            require_non_empty_str(self.fee_rule_name, "fee_rule_name")
        if self.fee_amount_minor is not None:
            require_strict_int(self.fee_amount_minor, "fee_amount_minor")
        if not isinstance(self.reason, str):
            raise TypeError(f"reason must be str, got {type(self.reason).__name__}")
        if not isinstance(self.reviewer, str):
            raise TypeError(f"reviewer must be str, got {type(self.reviewer).__name__}")


@dataclass(frozen=True, slots=True)
class ManualAcknowledgeOverride:
    """Explicit human acknowledgement that a record intentionally remains unmatched."""

    side: Side
    record_id: str
    reason: str = ""
    reviewer: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.side, Side):
            raise TypeError(f"side must be Side, got {type(self.side).__name__}")
        require_non_empty_str(self.record_id, "record_id")
        if not isinstance(self.reason, str):
            raise TypeError(f"reason must be str, got {type(self.reason).__name__}")
        if not isinstance(self.reviewer, str):
            raise TypeError(f"reviewer must be str, got {type(self.reviewer).__name__}")


@dataclass(frozen=True, slots=True)
class ManualDecisions:
    """Immutable collection of human review decisions loaded for a reconciliation run."""

    confirms: tuple[ManualConfirmOverride, ...] = ()
    acknowledgements: tuple[ManualAcknowledgeOverride, ...] = ()
    source_sha256: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.confirms, tuple):
            raise TypeError("confirms must be a tuple of ManualConfirmOverride")
        for item in self.confirms:
            if not isinstance(item, ManualConfirmOverride):
                raise TypeError("every confirms element must be a ManualConfirmOverride")
        if not isinstance(self.acknowledgements, tuple):
            raise TypeError("acknowledgements must be a tuple of ManualAcknowledgeOverride")
        for ack in self.acknowledgements:
            if not isinstance(ack, ManualAcknowledgeOverride):
                raise TypeError(
                    "every acknowledgements element must be a ManualAcknowledgeOverride"
                )
        if not isinstance(self.source_sha256, str):
            raise TypeError(
                f"source_sha256 must be str, got {type(self.source_sha256).__name__}"
            )
        if self.source_sha256:
            require_sha256_hex(self.source_sha256, "source_sha256")

    @property
    def is_empty(self) -> bool:
        """Return True when no manual confirmations or acknowledgements are present."""
        return not self.confirms and not self.acknowledgements


__all__ = [
    "ManualAcknowledgeOverride",
    "ManualConfirmOverride",
    "ManualDecisions",
]
