"""Audit metadata construction and deterministic canonical record fingerprinting."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence

from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import AuditMetadata
from lastro.domain.overrides import ManualDecisions
from lastro.domain.records import CanonicalRecord

SCHEMA_VERSION = "1.0"


def compute_manual_decisions_sha256(decisions: ManualDecisions | None) -> str | None:
    """Compute a deterministic, PII-free SHA-256 digest over effective manual overrides.

    Only structural override fields are hashed (`left_ids`, `right_ids`, `fee_rule_name`,
    `fee_amount_minor`, `side`, `record_id`); free-text `reason` and `reviewer` fields are
    intentionally excluded so audit metadata stays strictly free of PII.
    """
    if decisions is None or decisions.is_empty:
        return None

    sorted_confirms = sorted(
        decisions.confirms,
        key=lambda item: (
            tuple(sorted(item.left_ids)),
            tuple(sorted(item.right_ids)),
            "" if item.fee_rule_name is None else item.fee_rule_name,
            "" if item.fee_amount_minor is None else str(item.fee_amount_minor),
        ),
    )
    confirm_rows = [
        {
            "fee_amount_minor": item.fee_amount_minor,
            "fee_rule_name": item.fee_rule_name,
            "left_ids": sorted(item.left_ids),
            "right_ids": sorted(item.right_ids),
        }
        for item in sorted_confirms
    ]
    sorted_acks = sorted(
        decisions.acknowledgements,
        key=lambda ack: (ack.side.value, ack.record_id),
    )
    ack_rows = [
        {
            "record_id": ack.record_id,
            "side": ack.side.value,
        }
        for ack in sorted_acks
    ]
    payload = {
        "acknowledge_unmatched": ack_rows,
        "confirm_matches": confirm_rows,
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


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
    manual_decisions: ManualDecisions | None = None,
) -> AuditMetadata:
    """Build deterministic `AuditMetadata` for a pipeline execution."""
    decisions_hash = compute_manual_decisions_sha256(manual_decisions)
    overrides_count = (
        len(manual_decisions.confirms) + len(manual_decisions.acknowledgements)
        if manual_decisions is not None and not manual_decisions.is_empty
        else 0
    )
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
        manual_decisions_hash=decisions_hash,
        manual_overrides_count=overrides_count,
    )


__all__ = [
    "SCHEMA_VERSION",
    "AuditMetadata",
    "build_audit_metadata",
    "compute_manual_decisions_sha256",
    "compute_records_sha256",
]
