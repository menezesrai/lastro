"""Canonical record, source provenance, and quarantine models."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import StrEnum

from lastro.domain._validation import (
    require_non_empty_str,
    require_plain_date,
    require_sha256_hex,
    require_strict_int,
)
from lastro.domain.money import Money


class Side(StrEnum):
    """Side of a two-way reconciliation."""

    LEFT = "LEFT"
    RIGHT = "RIGHT"


@dataclass(frozen=True, slots=True)
class SourceProvenance:
    """Isolated audit metadata linking a canonical record back to its input source.

    Provenance is strictly for auditing and must never influence matching decisions.
    """

    source_name: str
    row_number: int
    raw_fingerprint_sha256: str

    def __post_init__(self) -> None:
        require_non_empty_str(self.source_name, "source_name")
        require_strict_int(self.row_number, "row_number", minimum=1)
        require_sha256_hex(self.raw_fingerprint_sha256, "raw_fingerprint_sha256")


@dataclass(frozen=True, slots=True)
class CanonicalRecord:
    """Normalized, immutable financial record used inside the reconciliation engine."""

    record_id: str
    side: Side
    money: Money
    booking_date: date
    value_date: date | None = None
    description_normalized: str = ""
    strong_key: str | None = None
    counterparty: str | None = None
    provenance: SourceProvenance | None = None
    tags: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        require_non_empty_str(self.record_id, "record_id")
        if not isinstance(self.side, Side):
            raise TypeError(f"side must be Side, got {type(self.side).__name__}")
        if not isinstance(self.money, Money):
            raise TypeError(f"money must be Money, got {type(self.money).__name__}")
        require_plain_date(self.booking_date, "booking_date")
        if self.value_date is not None:
            require_plain_date(self.value_date, "value_date")
        if not isinstance(self.description_normalized, str):
            raise TypeError(
                "description_normalized must be str, "
                f"got {type(self.description_normalized).__name__}"
            )
        if self.strong_key is not None:
            require_non_empty_str(self.strong_key, "strong_key")
        if self.counterparty is not None:
            require_non_empty_str(self.counterparty, "counterparty")
        if self.provenance is not None and not isinstance(self.provenance, SourceProvenance):
            raise TypeError(
                f"provenance must be SourceProvenance | None, got {type(self.provenance).__name__}"
            )
        if not isinstance(self.tags, tuple):
            raise TypeError("tags must be a tuple of (str, str) pairs")
        for pair in self.tags:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise TypeError("each tag must be a (key, value) 2-tuple")
            key, val = pair
            require_non_empty_str(key, "tag key")
            if not isinstance(val, str):
                raise TypeError("tag value must be str")


@dataclass(frozen=True, slots=True)
class QuarantineRecord:
    """Rejected input row tracked without storing raw PII or raw source lines."""

    side: Side
    source_name: str
    row_number: int
    error_code: str
    field_name: str | None = None
    raw_fingerprint_sha256: str = ""
    record_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.side, Side):
            raise TypeError(f"side must be Side, got {type(self.side).__name__}")
        require_non_empty_str(self.source_name, "source_name")
        require_strict_int(self.row_number, "row_number", minimum=1)
        require_non_empty_str(self.error_code, "error_code")
        if self.field_name is not None:
            require_non_empty_str(self.field_name, "field_name")
        require_sha256_hex(
            self.raw_fingerprint_sha256,
            "raw_fingerprint_sha256",
            allow_empty=True,
        )
        if self.record_id is not None:
            require_non_empty_str(self.record_id, "record_id")


__all__ = [
    "CanonicalRecord",
    "QuarantineRecord",
    "Side",
    "SourceProvenance",
]
