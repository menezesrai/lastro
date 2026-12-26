"""Auditable, invariant-checked application of manual reconciliation overrides."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import (
    AmountExplanation,
    MatchCardinality,
    MatchDecision,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.errors import InputSecurityError, fingerprint_identifier
from lastro.domain.invariants import _expected_fee_values_for_rule
from lastro.domain.overrides import ManualDecisions
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side


def _manual_decision_id(left_ids: tuple[str, ...], right_ids: tuple[str, ...]) -> str:
    payload = json.dumps(
        {"left": left_ids, "prefix": "manual", "right": right_ids},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:16]
    return f"manual-{digest}"


@dataclass(frozen=True, slots=True)
class ResolvedManualDecisions:
    """Validated manual decisions ready to merge with automatic reconciliation output."""

    confirmed: tuple[MatchDecision, ...]
    unmatched: tuple[UnmatchedRecord, ...]
    consumed_left_ids: frozenset[str]
    consumed_right_ids: frozenset[str]


def resolve_manual_decisions(
    left_by_id: Mapping[str, CanonicalRecord],
    right_by_id: Mapping[str, CanonicalRecord],
    quarantined: Sequence[QuarantineRecord],
    config: ReconciliationConfig,
    decisions: ManualDecisions,
) -> ResolvedManualDecisions:
    """Validate and materialize `ManualDecisions` against input records and `config`."""
    if not isinstance(decisions, ManualDecisions):
        raise TypeError(f"decisions must be ManualDecisions, got {type(decisions).__name__}")

    quarantined_keys: set[tuple[Side, str]] = {
        (q.side, q.record_id) for q in quarantined if q.record_id is not None
    }
    rules_by_name = {rule.name: rule for rule in config.fee_rules}

    claimed_left: set[str] = set()
    claimed_right: set[str] = set()

    def _claim(side: Side, record_id: str) -> CanonicalRecord:
        if (side, record_id) in quarantined_keys:
            raise InputSecurityError(
                "Manual decision references a quarantined record",
                code="MANUAL_DECISION_CONFLICT",
                safe_context={
                    "side": side.value,
                    "record_fingerprint": fingerprint_identifier(record_id),
                },
            )
        side_index = left_by_id if side is Side.LEFT else right_by_id
        record = side_index.get(record_id)
        if record is None:
            raise InputSecurityError(
                "Manual decision references an unknown record_id",
                code="MANUAL_DECISION_UNKNOWN_RECORD",
                safe_context={
                    "side": side.value,
                    "record_fingerprint": fingerprint_identifier(record_id),
                },
            )
        claimed_side = claimed_left if side is Side.LEFT else claimed_right
        if record_id in claimed_side:
            raise InputSecurityError(
                "Record is referenced by multiple manual decisions",
                code="MANUAL_DECISION_CONFLICT",
                safe_context={
                    "side": side.value,
                    "record_fingerprint": fingerprint_identifier(record_id),
                },
            )
        claimed_side.add(record_id)
        return record

    confirmed: list[MatchDecision] = []
    for override in decisions.confirms:
        left_ids = tuple(sorted(override.left_ids))
        right_ids = tuple(sorted(override.right_ids))

        if (
            len(left_ids) > config.budgets.max_group_size
            or len(right_ids) > config.budgets.max_group_size
        ):
            raise InputSecurityError(
                "Manual confirm exceeds configured max_group_size",
                code="MANUAL_DECISION_GROUP_SIZE_EXCEEDED",
                safe_context={
                    "left_count": len(left_ids),
                    "right_count": len(right_ids),
                    "max_group_size": config.budgets.max_group_size,
                },
            )

        left_records = tuple(_claim(Side.LEFT, lid) for lid in left_ids)
        right_records = tuple(_claim(Side.RIGHT, rid) for rid in right_ids)

        if len(left_ids) == 1 and len(right_ids) == 1:
            cardinality = MatchCardinality.ONE_TO_ONE
        elif len(left_ids) >= 2 and len(right_ids) == 1:
            cardinality = MatchCardinality.MANY_TO_ONE
        elif len(left_ids) == 1 and len(right_ids) >= 2:
            cardinality = MatchCardinality.ONE_TO_MANY
        else:
            raise InputSecurityError(
                "Manual confirm violates supported match cardinality",
                code="MANUAL_DECISION_INVALID_CARDINALITY",
                safe_context={
                    "left_count": len(left_ids),
                    "right_count": len(right_ids),
                },
            )

        currencies = {rec.money.currency for rec in (*left_records, *right_records)}
        if len(currencies) != 1:
            raise InputSecurityError(
                "Manual confirm mixes records with distinct currencies",
                code="MANUAL_DECISION_CURRENCY_MISMATCH",
                safe_context={"currency_count": len(currencies)},
            )
        currency = next(iter(currencies))

        left_total = sum(rec.money.amount_minor for rec in left_records)
        right_total = sum(rec.money.amount_minor for rec in right_records)

        if override.fee_rule_name is not None:
            rule = rules_by_name.get(override.fee_rule_name)
            if rule is None:
                raise InputSecurityError(
                    "Manual confirm references an unconfigured fee rule",
                    code="MANUAL_DECISION_UNKNOWN_FEE_RULE",
                    safe_context={"field": "fee_rule_name"},
                )
            expected_fees = _expected_fee_values_for_rule(
                left_records,
                right_records,
                rule,
                config.fee_calculation_order,
                config.rounding_mode,
            )
            unique_expected = tuple(dict.fromkeys(expected_fees))
            if override.fee_amount_minor is not None:
                if override.fee_amount_minor not in unique_expected:
                    raise InputSecurityError(
                        "Manual confirm fee_amount_minor does not match the configured fee rule",
                        code="MANUAL_DECISION_FEE_MISMATCH",
                        safe_context={"currency": currency.code},
                    )
                fee_minor = override.fee_amount_minor
            else:
                valid_fees = [
                    candidate_fee
                    for candidate_fee in unique_expected
                    if abs(left_total - right_total - candidate_fee)
                    <= config.tolerance.max_residual_minor
                ]
                if len(valid_fees) > 1:
                    raise InputSecurityError(
                        "Manual confirm fee direction is ambiguous within tolerance; "
                        "specify fee_amount_minor explicitly",
                        code="MANUAL_DECISION_AMBIGUOUS_FEE_DIRECTION",
                        safe_context={"currency": currency.code},
                    )
                if len(valid_fees) == 1:
                    fee_minor = valid_fees[0]
                else:
                    fee_minor = min(
                        unique_expected,
                        key=lambda candidate_fee: (
                            abs(left_total - right_total - candidate_fee),
                            abs(candidate_fee),
                            candidate_fee,
                        ),
                    )
        else:
            if override.fee_amount_minor is not None and override.fee_amount_minor != 0:
                raise InputSecurityError(
                    "Manual confirm specifies non-zero fee_amount_minor without fee_rule_name",
                    code="MANUAL_DECISION_FEE_MISMATCH",
                    safe_context={"currency": currency.code},
                )
            fee_minor = 0

        residual_minor = left_total - right_total - fee_minor
        if abs(residual_minor) > config.tolerance.max_residual_minor:
            raise InputSecurityError(
                "Manual confirm amount does not balance within max_residual_minor",
                code="MANUAL_DECISION_AMOUNT_MISMATCH",
                safe_context={"currency": currency.code},
            )

        explanation = AmountExplanation(
            currency=currency,
            left_total_minor=left_total,
            right_total_minor=right_total,
            fee_minor=fee_minor,
            adjustment_minor=0,
            residual_minor=residual_minor,
            fee_rule_name=override.fee_rule_name,
        )
        confirmed.append(
            MatchDecision(
                decision_id=_manual_decision_id(left_ids, right_ids),
                left_ids=left_ids,
                right_ids=right_ids,
                cardinality=cardinality,
                rule_name="manual_override",
                cost_units=0,
                explanation=explanation,
                evidence=("manual_override",),
                competing_candidates_count=0,
            )
        )

    unmatched: list[UnmatchedRecord] = []
    for ack in decisions.acknowledgements:
        _claim(ack.side, ack.record_id)
        unmatched.append(
            UnmatchedRecord(
                record_id=ack.record_id,
                side=ack.side,
                reason_code=UnmatchedReasonCode.MANUAL_ACKNOWLEDGED,
                detail="manual_acknowledged",
            )
        )

    return ResolvedManualDecisions(
        confirmed=tuple(confirmed),
        unmatched=tuple(unmatched),
        consumed_left_ids=frozenset(claimed_left),
        consumed_right_ids=frozenset(claimed_right),
    )


__all__ = [
    "ResolvedManualDecisions",
    "resolve_manual_decisions",
]
