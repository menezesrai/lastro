"""Ingestion port contracts for loading and normalizing canonical financial records."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from lastro.domain._validation import require_non_empty_str, require_sha256_hex, require_strict_int
from lastro.domain.config import ReconciliationConfig
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side


@dataclass(frozen=True, slots=True)
class LoadOutput:
    """Immutable output returned by a `RecordLoader` adapter."""

    records: tuple[CanonicalRecord, ...]
    quarantined: tuple[QuarantineRecord, ...]
    source_sha256: str
    source_name: str
    ignored_rows: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.records, tuple):
            raise TypeError("records must be a tuple of CanonicalRecord")
        if not isinstance(self.quarantined, tuple):
            raise TypeError("quarantined must be a tuple of QuarantineRecord")
        require_sha256_hex(self.source_sha256, "source_sha256")
        require_non_empty_str(self.source_name, "source_name")
        require_strict_int(self.ignored_rows, "ignored_rows", minimum=0)


class RecordLoader(Protocol):
    """Port for loading raw financial inputs into canonical and quarantined records."""

    def load(
        self,
        source: Path,
        *,
        side: Side,
        config: ReconciliationConfig,
    ) -> LoadOutput:
        """Read and parse records from `source` obeying security and resource budgets."""
        ...


class RecordNormalizer(Protocol):
    """Port for deterministic post-load normalization of a canonical record."""

    def normalize(
        self,
        record: CanonicalRecord,
        *,
        config: ReconciliationConfig,
    ) -> CanonicalRecord:
        """Return a canonically normalized copy of `record`."""
        ...


__all__ = [
    "LoadOutput",
    "RecordLoader",
    "RecordNormalizer",
]
