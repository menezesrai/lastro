"""Audit metadata construction and deterministic canonical record fingerprinting."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence

from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import AuditMetadata
from lastro.domain.records import CanonicalRecord

SCHEMA_VERSION = "1.0"


def compute_records_sha256(records: Sequence[CanonicalRecord]) -> str:
    """Compute an order-independent SHA-256 digest over canonical business fields.

    Records are sorted by `record_id` and `SourceProvenance` is intentionally
    excluded so permuting input rows yields an identical digest.
    """
    canonical_rows = [
        {
            "amount_minor": rec.money.amount_minor,
            "booking_date": rec.booking_date.isoformat(),
            "counterparty": rec.counterparty,
            "currency": rec.money.currency.code,
            "description_normalized": rec.description_normalized,
            "record_id": rec.record_id,
            "side": rec.side.value,
            "strong_key": rec.strong_key,
            "tags": sorted(rec.tags),
            "value_date": rec.value_date.isoformat() if rec.value_date is not None else None,
        }
        for rec in sorted(records, key=lambda r: r.record_id)
    ]
    encoded = json.dumps(
        canonical_rows,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_audit_metadata(
    *,
    engine_version: str,
    config: ReconciliationConfig,
    left: Sequence[CanonicalRecord],
    right: Sequence[CanonicalRecord],
    left_source_sha256: str | None = None,
    right_source_sha256: str | None = None,
    schema_version: str = SCHEMA_VERSION,
) -> AuditMetadata:
    """Build deterministic `AuditMetadata` for a pipeline execution."""
    return AuditMetadata(
        engine_version=engine_version,
        schema_version=schema_version,
        config_fingerprint=config.fingerprint(),
        left_source_sha256=(
            compute_records_sha256(left) if left_source_sha256 is None else left_source_sha256
        ),
        right_source_sha256=(
            compute_records_sha256(right) if right_source_sha256 is None else right_source_sha256
        ),
        seed=config.seed,
    )


__all__ = [
    "SCHEMA_VERSION",
    "AuditMetadata",
    "build_audit_metadata",
    "compute_records_sha256",
]
