"""Executable runtime invariants enforced on every reconciliation result."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import (
    AmbiguityKind,
    AmountExplanation,
    CandidateHypothesis,
    MatchCardinality,
    ReconciliationResult,
)
from lastro.domain.errors import (
    InvariantViolationError,
    SafeContextValue,
    fingerprint_identifier,
)
from lastro.domain.money import FeeCalculationOrder, FeeRule, RoundingMode
from lastro.domain.overrides import ManualDecisions
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side


@dataclass(frozen=True, slots=True)
class ComponentInvariantScope:
    """Pure-domain snapshot of a blocking component and its eligible candidates."""

    left_ids: frozenset[str]
    right_ids: frozenset[str]
    candidates: tuple[CandidateHypothesis, ...] = ()
    search_interrupted: bool = False


def _index_side_records(
    records: Sequence[CanonicalRecord],
    expected_side: Side,
) -> dict[str, CanonicalRecord]:
    indexed: dict[str, CanonicalRecord] = {}
    for record in records:
        if record.side is not expected_side:
            raise InvariantViolationError(
                "Input record belongs to the wrong reconciliation side",
                code="INPUT_SIDE_MISMATCH",
                safe_context={
                    "expected_side": expected_side.value,
                    "actual_side": record.side.value,
                    "record_fingerprint": fingerprint_identifier(record.record_id),
                },
            )
        if record.record_id in indexed:
            raise InvariantViolationError(
                "Duplicate record_id detected in input collection",
                code="DUPLICATE_INPUT_RECORD_ID",
                safe_context={
                    "side": expected_side.value,
                    "record_fingerprint": fingerprint_identifier(record.record_id),
                },
            )
        indexed[record.record_id] = record
    return indexed


def verify_quarantine_invariants(
    left: Sequence[CanonicalRecord],
    right: Sequence[CanonicalRecord],
    quarantined: Sequence[QuarantineRecord],
) -> None:
    """Verify quarantine records are free of duplicates and input-record overlaps."""
    left_ids = {rec.record_id for rec in left}
    right_ids = {rec.record_id for rec in right}
    left_source_rows = {
        (rec.provenance.source_name, rec.provenance.row_number)
        for rec in left
        if rec.provenance is not None
    }
    right_source_rows = {
        (rec.provenance.source_name, rec.provenance.row_number)
        for rec in right
        if rec.provenance is not None
    }

    seen_ids: set[tuple[Side, str]] = set()
    seen_rows: set[tuple[Side, str, int]] = set()

    for qrec in quarantined:
        if qrec.record_id is not None:
            id_key = (qrec.side, qrec.record_id)
            if id_key in seen_ids:
                raise InvariantViolationError(
                    "Duplicate record_id detected in quarantined records",
                    code="DUPLICATE_QUARANTINE_RECORD",
                    safe_context={
                        "side": qrec.side.value,
                        "duplicate_by": "record_id",
                        "record_fingerprint": fingerprint_identifier(qrec.record_id),
                    },
                )
            seen_ids.add(id_key)

            side_input_ids = left_ids if qrec.side is Side.LEFT else right_ids
            if qrec.record_id in side_input_ids:
                raise InvariantViolationError(
                    "Quarantined record_id overlaps with an active input record",
                    code="QUARANTINE_INPUT_OVERLAP",
                    safe_context={
                        "side": qrec.side.value,
                        "overlap_by": "record_id",
                        "record_fingerprint": fingerprint_identifier(qrec.record_id),
                    },
                )

        row_key = (qrec.side, qrec.source_name, qrec.row_number)
        if row_key in seen_rows:
            raise InvariantViolationError(
                "Duplicate source row detected in quarantined records",
                code="DUPLICATE_QUARANTINE_RECORD",
                safe_context={
                    "side": qrec.side.value,
                    "duplicate_by": "source_row",
                    "row_number": qrec.row_number,
                },
            )
        seen_rows.add(row_key)

        side_source_rows = left_source_rows if qrec.side is Side.LEFT else right_source_rows
        if (qrec.source_name, qrec.row_number) in side_source_rows:
            raise InvariantViolationError(
                "Quarantined source row overlaps with an active input record",
                code="QUARANTINE_INPUT_OVERLAP",
                safe_context={
                    "side": qrec.side.value,
                    "overlap_by": "source_row",
                    "row_number": qrec.row_number,
                },
            )


def _verify_cardinality(
    left_ids: tuple[str, ...],
    right_ids: tuple[str, ...],
    cardinality: MatchCardinality,
    max_group_size: int,
    *,
    empty_code: str,
    context_base: dict[str, SafeContextValue],
) -> None:
    left_len = len(left_ids)
    right_len = len(right_ids)

    if left_len == 0 or right_len == 0:
        raise InvariantViolationError(
            "Match must reference at least one record on each side",
            code=empty_code,
            safe_context={
                **context_base,
                "left_count": left_len,
                "right_count": right_len,
            },
        )

    valid_cardinality = (
        (cardinality is MatchCardinality.ONE_TO_ONE and left_len == 1 and right_len == 1)
        or (cardinality is MatchCardinality.MANY_TO_ONE and left_len >= 2 and right_len == 1)
        or (cardinality is MatchCardinality.ONE_TO_MANY and left_len == 1 and right_len >= 2)
    )
    if not valid_cardinality:
        raise InvariantViolationError(
            "Match violates declared match cardinality",
            code="CARDINALITY_MISMATCH",
            safe_context={
                **context_base,
                "cardinality": cardinality.value,
                "left_count": left_len,
                "right_count": right_len,
            },
        )

    if left_len > max_group_size or right_len > max_group_size:
        raise InvariantViolationError(
            "Match exceeds max_group_size budget",
            code="GROUP_SIZE_EXCEEDED",
            safe_context={
                **context_base,
                "left_count": left_len,
                "right_count": right_len,
                "max_group_size": max_group_size,
            },
        )


def _compute_side_fee(
    records: Sequence[CanonicalRecord],
    rule: FeeRule,
    order: FeeCalculationOrder,
    rounding: RoundingMode,
) -> int:
    if order is FeeCalculationOrder.BEFORE_SUM:
        total_fee = 0
        for rec in records:
            amount = rec.money.amount_minor
            if amount >= 0:
                total_fee += rule.compute_fee_minor(amount, rounding)
            else:
                total_fee -= rule.compute_fee_minor(-amount, rounding)
        return total_fee

    gross_sum = sum(rec.money.amount_minor for rec in records)
    if gross_sum >= 0:
        return rule.compute_fee_minor(gross_sum, rounding)
    return -rule.compute_fee_minor(-gross_sum, rounding)


def _expected_fee_values_for_rule(
    left_records: Sequence[CanonicalRecord],
    right_records: Sequence[CanonicalRecord],
    rule: FeeRule,
    order: FeeCalculationOrder,
    rounding: RoundingMode,
) -> tuple[int, int]:
    left_gross_fee = _compute_side_fee(left_records, rule, order, rounding)
    right_gross_fee = -_compute_side_fee(right_records, rule, order, rounding)
    return (left_gross_fee, right_gross_fee)


def _verify_explanation(
    left_records: Sequence[CanonicalRecord],
    right_records: Sequence[CanonicalRecord],
    explanation: AmountExplanation,
    config: ReconciliationConfig,
    *,
    require_residual_tolerance: bool,
    context_base: dict[str, SafeContextValue],
) -> None:
    expected_currency = explanation.currency
    for rec in (*left_records, *right_records):
        if rec.money.currency != expected_currency:
            raise InvariantViolationError(
                "Currency homogeneity violated in match explanation",
                code="CURRENCY_HOMOGENEITY_VIOLATION",
                safe_context={
                    **context_base,
                    "expected_currency": expected_currency.code,
                    "actual_currency": rec.money.currency.code,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )

    actual_left_sum = sum(r.money.amount_minor for r in left_records)
    actual_right_sum = sum(r.money.amount_minor for r in right_records)
    if actual_left_sum != explanation.left_total_minor:
        raise InvariantViolationError(
            "Left record sum does not match AmountExplanation.left_total_minor",
            code="LEFT_SUM_MISMATCH",
            safe_context={
                **context_base,
                "currency": expected_currency.code,
            },
        )
    if actual_right_sum != explanation.right_total_minor:
        raise InvariantViolationError(
            "Right record sum does not match AmountExplanation.right_total_minor",
            code="RIGHT_SUM_MISMATCH",
            safe_context={
                **context_base,
                "currency": expected_currency.code,
            },
        )
    if (
        explanation.left_total_minor - explanation.right_total_minor
        != explanation.fee_minor + explanation.adjustment_minor + explanation.residual_minor
    ):
        raise InvariantViolationError(
            "Match explanation arithmetic is unbalanced",
            code="AMOUNT_EXPLANATION_BALANCE_MISMATCH",
            safe_context={
                **context_base,
                "currency": expected_currency.code,
            },
        )
    if explanation.adjustment_minor != 0:
        raise InvariantViolationError(
            "Non-zero adjustment_minor is not allowed without an adjustment policy",
            code="UNSUPPORTED_ADJUSTMENT",
            safe_context={
                **context_base,
                "currency": expected_currency.code,
            },
        )

    if explanation.fee_rule_name is not None:
        rules_by_name = {rule.name: rule for rule in config.fee_rules}
        rule = rules_by_name.get(explanation.fee_rule_name)
        if rule is None:
            raise InvariantViolationError(
                "AmountExplanation references an unconfigured fee rule",
                code="UNKNOWN_FEE_RULE",
                safe_context={
                    **context_base,
                    "currency": expected_currency.code,
                },
            )
        expected_fees = _expected_fee_values_for_rule(
            left_records,
            right_records,
            rule,
            config.fee_calculation_order,
            config.rounding_mode,
        )
        if explanation.fee_minor not in expected_fees:
            raise InvariantViolationError(
                "Fee amount does not match configured FeeRule calculation",
                code="FEE_CALCULATION_MISMATCH",
                safe_context={
                    **context_base,
                    "currency": expected_currency.code,
                    "fee_calculation_order": config.fee_calculation_order.value,
                    "rounding_mode": config.rounding_mode.value,
                },
            )
    elif explanation.fee_minor != 0:
        if not config.fee_rules:
            raise InvariantViolationError(
                "Non-zero fee is prohibited when no FeeRule is configured",
                code="UNCONFIGURED_FEE_RULE",
                safe_context={
                    **context_base,
                    "currency": expected_currency.code,
                },
            )
        matched_any = any(
            explanation.fee_minor
            in _expected_fee_values_for_rule(
                left_records,
                right_records,
                rule,
                config.fee_calculation_order,
                config.rounding_mode,
            )
            for rule in config.fee_rules
        )
        if not matched_any:
            raise InvariantViolationError(
                "Fee amount does not match any configured FeeRule calculation",
                code="FEE_CALCULATION_MISMATCH",
                safe_context={
                    **context_base,
                    "currency": expected_currency.code,
                    "fee_calculation_order": config.fee_calculation_order.value,
                    "rounding_mode": config.rounding_mode.value,
                },
            )

    if require_residual_tolerance and (
        abs(explanation.residual_minor) > config.tolerance.max_residual_minor
    ):
        raise InvariantViolationError(
            "Confirmed decision residual exceeds configured max_residual_minor",
            code="RESIDUAL_TOLERANCE_EXCEEDED",
            safe_context={
                **context_base,
                "currency": expected_currency.code,
            },
        )


def _verify_hypothesis(
    hypothesis: CandidateHypothesis,
    left_by_id: dict[str, CanonicalRecord],
    right_by_id: dict[str, CanonicalRecord],
    config: ReconciliationConfig,
    *,
    allowed_left_ids: set[str] | frozenset[str],
    allowed_right_ids: set[str] | frozenset[str],
    outside_code: str,
    context_base: dict[str, SafeContextValue],
) -> None:
    if len(set(hypothesis.left_ids)) != len(hypothesis.left_ids):
        raise InvariantViolationError(
            "Duplicate left record_id inside candidate hypothesis",
            code="DUPLICATE_ID_IN_HYPOTHESIS",
            safe_context={**context_base, "side": Side.LEFT.value},
        )
    if len(set(hypothesis.right_ids)) != len(hypothesis.right_ids):
        raise InvariantViolationError(
            "Duplicate right record_id inside candidate hypothesis",
            code="DUPLICATE_ID_IN_HYPOTHESIS",
            safe_context={**context_base, "side": Side.RIGHT.value},
        )

    _verify_cardinality(
        hypothesis.left_ids,
        hypothesis.right_ids,
        hypothesis.cardinality,
        config.budgets.max_group_size,
        empty_code="EMPTY_HYPOTHESIS_SIDE",
        context_base=context_base,
    )

    hyp_left_records: list[CanonicalRecord] = []
    for left_id in hypothesis.left_ids:
        rec = left_by_id.get(left_id)
        if rec is None:
            raise InvariantViolationError(
                "Candidate hypothesis references unknown left record_id",
                code="PHANTOM_RECORD_ID",
                safe_context={
                    **context_base,
                    "side": Side.LEFT.value,
                    "record_fingerprint": fingerprint_identifier(left_id),
                },
            )
        if left_id not in allowed_left_ids:
            raise InvariantViolationError(
                "Candidate hypothesis references left record outside allowed scope",
                code=outside_code,
                safe_context={**context_base, "side": Side.LEFT.value},
            )
        hyp_left_records.append(rec)

    hyp_right_records: list[CanonicalRecord] = []
    for right_id in hypothesis.right_ids:
        rec = right_by_id.get(right_id)
        if rec is None:
            raise InvariantViolationError(
                "Candidate hypothesis references unknown right record_id",
                code="PHANTOM_RECORD_ID",
                safe_context={
                    **context_base,
                    "side": Side.RIGHT.value,
                    "record_fingerprint": fingerprint_identifier(right_id),
                },
            )
        if right_id not in allowed_right_ids:
            raise InvariantViolationError(
                "Candidate hypothesis references right record outside allowed scope",
                code=outside_code,
                safe_context={**context_base, "side": Side.RIGHT.value},
            )
        hyp_right_records.append(rec)

    _verify_explanation(
        hyp_left_records,
        hyp_right_records,
        hypothesis.explanation,
        config,
        require_residual_tolerance=False,
        context_base=context_base,
    )


def _hypothesis_signature(
    left_ids: tuple[str, ...],
    right_ids: tuple[str, ...],
    cardinality: MatchCardinality,
    cost_units: int,
    explanation: AmountExplanation,
) -> tuple[frozenset[str], frozenset[str], MatchCardinality, int, AmountExplanation]:
    return (
        frozenset(left_ids),
        frozenset(right_ids),
        cardinality,
        cost_units,
        explanation,
    )


def _single_component_index(
    left_ids: Sequence[str],
    right_ids: Sequence[str],
    left_to_comp: dict[str, int],
    right_to_comp: dict[str, int],
) -> int | None:
    comp_idx: int | None = None
    for lid in left_ids:
        idx = left_to_comp.get(lid)
        if idx is None:
            return None
        if comp_idx is None:
            comp_idx = idx
        elif comp_idx != idx:
            return None
    for rid in right_ids:
        idx = right_to_comp.get(rid)
        if idx is None:
            return None
        if comp_idx is None:
            comp_idx = idx
        elif comp_idx != idx:
            return None
    return comp_idx


def _verify_component_scopes(
    component_scopes: Sequence[ComponentInvariantScope],
    left_by_id: dict[str, CanonicalRecord],
    right_by_id: dict[str, CanonicalRecord],
    result: ReconciliationResult,
    config: ReconciliationConfig,
    *,
    manual_decisions: ManualDecisions | None = None,
) -> None:
    left_to_comp: dict[str, int] = {}
    right_to_comp: dict[str, int] = {}
    eligible_sigs_by_comp: list[
        set[tuple[frozenset[str], frozenset[str], MatchCardinality, int, AmountExplanation]]
    ] = []

    for comp_idx, scope in enumerate(component_scopes):
        for left_id in scope.left_ids:
            if left_id not in left_by_id:
                raise InvariantViolationError(
                    "Component scope references unknown left record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        "component_index": comp_idx,
                        "side": Side.LEFT.value,
                        "record_fingerprint": fingerprint_identifier(left_id),
                    },
                )
            if left_id in left_to_comp:
                raise InvariantViolationError(
                    "Left record appears in multiple blocking components",
                    code="COMPONENT_RECORD_OVERLAP",
                    safe_context={
                        "component_index": comp_idx,
                        "side": Side.LEFT.value,
                        "record_fingerprint": fingerprint_identifier(left_id),
                    },
                )
            left_to_comp[left_id] = comp_idx

        for right_id in scope.right_ids:
            if right_id not in right_by_id:
                raise InvariantViolationError(
                    "Component scope references unknown right record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        "component_index": comp_idx,
                        "side": Side.RIGHT.value,
                        "record_fingerprint": fingerprint_identifier(right_id),
                    },
                )
            if right_id in right_to_comp:
                raise InvariantViolationError(
                    "Right record appears in multiple blocking components",
                    code="COMPONENT_RECORD_OVERLAP",
                    safe_context={
                        "component_index": comp_idx,
                        "side": Side.RIGHT.value,
                        "record_fingerprint": fingerprint_identifier(right_id),
                    },
                )
            right_to_comp[right_id] = comp_idx

        comp_sigs: set[
            tuple[frozenset[str], frozenset[str], MatchCardinality, int, AmountExplanation]
        ] = set()
        for candidate in scope.candidates:
            _verify_hypothesis(
                candidate,
                left_by_id,
                right_by_id,
                config,
                allowed_left_ids=scope.left_ids,
                allowed_right_ids=scope.right_ids,
                outside_code="CANDIDATE_OUTSIDE_COMPONENT",
                context_base={"component_index": comp_idx},
            )
            comp_sigs.add(
                _hypothesis_signature(
                    candidate.left_ids,
                    candidate.right_ids,
                    candidate.cardinality,
                    candidate.cost_units,
                    candidate.explanation,
                )
            )
        eligible_sigs_by_comp.append(comp_sigs)

    budget_exceeded_components: set[int] = set()
    budget_exceeded_left_ids: set[str] = set()
    budget_exceeded_right_ids: set[str] = set()

    for case in result.ambiguous:
        case_fp = fingerprint_identifier(case.case_id)
        case_comp_idx = _single_component_index(
            case.left_ids, case.right_ids, left_to_comp, right_to_comp
        )
        if case_comp_idx is None:
            raise InvariantViolationError(
                "Ambiguous case crosses component boundaries or references isolated records",
                code="CROSS_COMPONENT_AMBIGUOUS_CASE",
                safe_context={"case_fingerprint": case_fp},
            )
        if case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED:
            budget_exceeded_components.add(case_comp_idx)
            budget_exceeded_left_ids.update(case.left_ids)
            budget_exceeded_right_ids.update(case.right_ids)

    authorized_manual_sigs: set[tuple[frozenset[str], frozenset[str], str | None, int | None]] = (
        set()
    )
    if manual_decisions is not None:
        for override in manual_decisions.confirms:
            authorized_manual_sigs.add(
                (
                    frozenset(override.left_ids),
                    frozenset(override.right_ids),
                    override.fee_rule_name,
                    override.fee_amount_minor,
                )
            )

    for decision in result.confirmed:
        decision_fp = fingerprint_identifier(decision.decision_id)
        if decision.rule_name == "manual_override" and authorized_manual_sigs:
            exact_sig = (
                frozenset(decision.left_ids),
                frozenset(decision.right_ids),
                decision.explanation.fee_rule_name,
                decision.explanation.fee_minor,
            )
            wildcard_fee_sig = (
                frozenset(decision.left_ids),
                frozenset(decision.right_ids),
                decision.explanation.fee_rule_name,
                None,
            )
            if exact_sig in authorized_manual_sigs or wildcard_fee_sig in authorized_manual_sigs:
                if any(lid in left_to_comp for lid in decision.left_ids) or any(
                    rid in right_to_comp for rid in decision.right_ids
                ):
                    raise InvariantViolationError(
                        "Manual override overlaps with a solver blocking component",
                        code="CROSS_COMPONENT_DECISION",
                        safe_context={"decision_fingerprint": decision_fp},
                    )
                continue

        decision_comp_idx = _single_component_index(
            decision.left_ids, decision.right_ids, left_to_comp, right_to_comp
        )
        if decision_comp_idx is None:
            raise InvariantViolationError(
                "Confirmed decision crosses component boundaries or references isolated records",
                code="CROSS_COMPONENT_DECISION",
                safe_context={"decision_fingerprint": decision_fp},
            )

        scope = component_scopes[decision_comp_idx]
        if scope.search_interrupted or decision_comp_idx in budget_exceeded_components:
            raise InvariantViolationError(
                "Confirmed decision is prohibited for a component with interrupted search",
                code="CONFIRMED_WITH_SEARCH_BUDGET_EXCEEDED",
                safe_context={
                    "decision_fingerprint": decision_fp,
                    "component_index": decision_comp_idx,
                },
            )

        sig = _hypothesis_signature(
            decision.left_ids,
            decision.right_ids,
            decision.cardinality,
            decision.cost_units,
            decision.explanation,
        )
        if sig not in eligible_sigs_by_comp[decision_comp_idx]:
            raise InvariantViolationError(
                "Confirmed decision does not match any eligible candidate hypothesis",
                code="DECISION_WITHOUT_ELIGIBLE_CANDIDATE",
                safe_context={
                    "decision_fingerprint": decision_fp,
                    "component_index": decision_comp_idx,
                },
            )

    for comp_idx, scope in enumerate(component_scopes):
        if scope.search_interrupted and (
            not scope.left_ids.issubset(budget_exceeded_left_ids)
            or not scope.right_ids.issubset(budget_exceeded_right_ids)
        ):
            raise InvariantViolationError(
                "Interrupted component records must be isolated as SEARCH_BUDGET_EXCEEDED",
                code="INTERRUPTED_COMPONENT_NOT_ISOLATED",
                safe_context={"component_index": comp_idx},
            )


def verify_reconciliation_invariants(
    left: Sequence[CanonicalRecord],
    right: Sequence[CanonicalRecord],
    result: ReconciliationResult,
    config: ReconciliationConfig,
    *,
    component_scopes: Sequence[ComponentInvariantScope] | None = None,
    manual_decisions: ManualDecisions | None = None,
) -> None:
    """Verify all structural, monetary, exclusivity, conservation, and metric invariants.

    Raises `InvariantViolationError` with a specific `code` and safe structural
    context on any violation.
    """
    left_by_id = _index_side_records(left, Side.LEFT)
    right_by_id = _index_side_records(right, Side.RIGHT)
    verify_quarantine_invariants(left, right, result.quarantined)

    seen_decision_ids: set[str] = set()
    confirmed_left_ids: set[str] = set()
    confirmed_right_ids: set[str] = set()

    for decision in result.confirmed:
        decision_fp = fingerprint_identifier(decision.decision_id)
        decision_ctx: dict[str, SafeContextValue] = {"decision_fingerprint": decision_fp}

        if decision.decision_id in seen_decision_ids:
            raise InvariantViolationError(
                "Duplicate decision_id in confirmed matches",
                code="DUPLICATE_DECISION_ID",
                safe_context=decision_ctx,
            )
        seen_decision_ids.add(decision.decision_id)

        if len(set(decision.left_ids)) != len(decision.left_ids):
            raise InvariantViolationError(
                "Duplicate left record_id inside a single confirmed decision",
                code="DUPLICATE_ID_IN_DECISION",
                safe_context={**decision_ctx, "side": Side.LEFT.value},
            )
        if len(set(decision.right_ids)) != len(decision.right_ids):
            raise InvariantViolationError(
                "Duplicate right record_id inside a single confirmed decision",
                code="DUPLICATE_ID_IN_DECISION",
                safe_context={**decision_ctx, "side": Side.RIGHT.value},
            )

        _verify_cardinality(
            decision.left_ids,
            decision.right_ids,
            decision.cardinality,
            config.budgets.max_group_size,
            empty_code="EMPTY_DECISION_SIDE",
            context_base=decision_ctx,
        )

        left_records: list[CanonicalRecord] = []
        for left_id in decision.left_ids:
            rec = left_by_id.get(left_id)
            if rec is None:
                raise InvariantViolationError(
                    "Confirmed decision references unknown left record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        **decision_ctx,
                        "side": Side.LEFT.value,
                        "record_fingerprint": fingerprint_identifier(left_id),
                    },
                )
            if left_id in confirmed_left_ids:
                raise InvariantViolationError(
                    "Left record confirmed in more than one decision",
                    code="EXCLUSIVITY_VIOLATION",
                    safe_context={
                        **decision_ctx,
                        "side": Side.LEFT.value,
                        "record_fingerprint": fingerprint_identifier(left_id),
                    },
                )
            confirmed_left_ids.add(left_id)
            left_records.append(rec)

        right_records: list[CanonicalRecord] = []
        for right_id in decision.right_ids:
            rec = right_by_id.get(right_id)
            if rec is None:
                raise InvariantViolationError(
                    "Confirmed decision references unknown right record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        **decision_ctx,
                        "side": Side.RIGHT.value,
                        "record_fingerprint": fingerprint_identifier(right_id),
                    },
                )
            if right_id in confirmed_right_ids:
                raise InvariantViolationError(
                    "Right record confirmed in more than one decision",
                    code="EXCLUSIVITY_VIOLATION",
                    safe_context={
                        **decision_ctx,
                        "side": Side.RIGHT.value,
                        "record_fingerprint": fingerprint_identifier(right_id),
                    },
                )
            confirmed_right_ids.add(right_id)
            right_records.append(rec)

        _verify_explanation(
            left_records,
            right_records,
            decision.explanation,
            config,
            require_residual_tolerance=True,
            context_base=decision_ctx,
        )

    seen_case_ids: set[str] = set()
    ambiguous_left_ids: set[str] = set()
    ambiguous_right_ids: set[str] = set()

    for case in result.ambiguous:
        case_fp = fingerprint_identifier(case.case_id)
        case_ctx: dict[str, SafeContextValue] = {"case_fingerprint": case_fp}

        if case.case_id in seen_case_ids:
            raise InvariantViolationError(
                "Duplicate case_id in ambiguous cases",
                code="DUPLICATE_CASE_ID",
                safe_context=case_ctx,
            )
        seen_case_ids.add(case.case_id)

        if not case.left_ids and not case.right_ids:
            raise InvariantViolationError(
                "Ambiguous case must reference at least one record",
                code="EMPTY_AMBIGUOUS_CASE",
                safe_context=case_ctx,
            )
        if len(set(case.left_ids)) != len(case.left_ids):
            raise InvariantViolationError(
                "Duplicate left record_id inside ambiguous case",
                code="DUPLICATE_ID_IN_AMBIGUOUS_CASE",
                safe_context={**case_ctx, "side": Side.LEFT.value},
            )
        if len(set(case.right_ids)) != len(case.right_ids):
            raise InvariantViolationError(
                "Duplicate right record_id inside ambiguous case",
                code="DUPLICATE_ID_IN_AMBIGUOUS_CASE",
                safe_context={**case_ctx, "side": Side.RIGHT.value},
            )

        case_left_set = set(case.left_ids)
        case_right_set = set(case.right_ids)

        for left_id in case.left_ids:
            if left_id not in left_by_id:
                raise InvariantViolationError(
                    "Ambiguous case references unknown left record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        **case_ctx,
                        "side": Side.LEFT.value,
                        "record_fingerprint": fingerprint_identifier(left_id),
                    },
                )
            if left_id in confirmed_left_ids:
                raise InvariantViolationError(
                    "Confirmed left record also appears in an ambiguous case",
                    code="CONFIRMED_AMBIGUOUS_OVERLAP",
                    safe_context={
                        **case_ctx,
                        "side": Side.LEFT.value,
                        "record_fingerprint": fingerprint_identifier(left_id),
                    },
                )
            ambiguous_left_ids.add(left_id)

        for right_id in case.right_ids:
            if right_id not in right_by_id:
                raise InvariantViolationError(
                    "Ambiguous case references unknown right record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        **case_ctx,
                        "side": Side.RIGHT.value,
                        "record_fingerprint": fingerprint_identifier(right_id),
                    },
                )
            if right_id in confirmed_right_ids:
                raise InvariantViolationError(
                    "Confirmed right record also appears in an ambiguous case",
                    code="CONFIRMED_AMBIGUOUS_OVERLAP",
                    safe_context={
                        **case_ctx,
                        "side": Side.RIGHT.value,
                        "record_fingerprint": fingerprint_identifier(right_id),
                    },
                )
            ambiguous_right_ids.add(right_id)

        for hypothesis in case.hypotheses:
            _verify_hypothesis(
                hypothesis,
                left_by_id,
                right_by_id,
                config,
                allowed_left_ids=case_left_set,
                allowed_right_ids=case_right_set,
                outside_code="HYPOTHESIS_OUTSIDE_CASE",
                context_base=case_ctx,
            )

    unmatched_left_ids: set[str] = set()
    unmatched_right_ids: set[str] = set()
    seen_unmatched_keys: set[tuple[Side, str]] = set()

    for unmatched in result.unmatched:
        key = (unmatched.side, unmatched.record_id)
        rec_fp = fingerprint_identifier(unmatched.record_id)
        if key in seen_unmatched_keys:
            raise InvariantViolationError(
                "Duplicate unmatched record entry",
                code="DUPLICATE_UNMATCHED_RECORD",
                safe_context={
                    "side": unmatched.side.value,
                    "record_fingerprint": rec_fp,
                },
            )
        seen_unmatched_keys.add(key)

        if unmatched.side is Side.LEFT:
            if unmatched.record_id not in left_by_id:
                raise InvariantViolationError(
                    "Unmatched entry references unknown left record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={"side": Side.LEFT.value, "record_fingerprint": rec_fp},
                )
            if unmatched.record_id in confirmed_left_ids:
                raise InvariantViolationError(
                    "Confirmed left record also appears in unmatched",
                    code="CONFIRMED_UNMATCHED_OVERLAP",
                    safe_context={"side": Side.LEFT.value, "record_fingerprint": rec_fp},
                )
            if unmatched.record_id in ambiguous_left_ids:
                raise InvariantViolationError(
                    "Ambiguous left record also appears in unmatched",
                    code="AMBIGUOUS_UNMATCHED_OVERLAP",
                    safe_context={"side": Side.LEFT.value, "record_fingerprint": rec_fp},
                )
            unmatched_left_ids.add(unmatched.record_id)
        else:
            if unmatched.record_id not in right_by_id:
                raise InvariantViolationError(
                    "Unmatched entry references unknown right record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={"side": Side.RIGHT.value, "record_fingerprint": rec_fp},
                )
            if unmatched.record_id in confirmed_right_ids:
                raise InvariantViolationError(
                    "Confirmed right record also appears in unmatched",
                    code="CONFIRMED_UNMATCHED_OVERLAP",
                    safe_context={"side": Side.RIGHT.value, "record_fingerprint": rec_fp},
                )
            if unmatched.record_id in ambiguous_right_ids:
                raise InvariantViolationError(
                    "Ambiguous right record also appears in unmatched",
                    code="AMBIGUOUS_UNMATCHED_OVERLAP",
                    safe_context={"side": Side.RIGHT.value, "record_fingerprint": rec_fp},
                )
            unmatched_right_ids.add(unmatched.record_id)

    accounted_left = confirmed_left_ids | ambiguous_left_ids | unmatched_left_ids
    missing_left = set(left_by_id) - accounted_left
    if missing_left:
        raise InvariantViolationError(
            "Conservation violated: left input records missing from reconciliation output",
            code="CONSERVATION_MISSING_RECORDS",
            safe_context={"side": Side.LEFT.value, "missing_count": len(missing_left)},
        )

    accounted_right = confirmed_right_ids | ambiguous_right_ids | unmatched_right_ids
    missing_right = set(right_by_id) - accounted_right
    if missing_right:
        raise InvariantViolationError(
            "Conservation violated: right input records missing from reconciliation output",
            code="CONSERVATION_MISSING_RECORDS",
            safe_context={"side": Side.RIGHT.value, "missing_count": len(missing_right)},
        )

    if component_scopes is not None:
        _verify_component_scopes(
            component_scopes,
            left_by_id,
            right_by_id,
            result,
            config,
            manual_decisions=manual_decisions,
        )

    expected_metrics: dict[str, int] = {
        "left_total": len(left_by_id),
        "right_total": len(right_by_id),
        "left_confirmed": len(confirmed_left_ids),
        "right_confirmed": len(confirmed_right_ids),
        "left_ambiguous": len(ambiguous_left_ids),
        "right_ambiguous": len(ambiguous_right_ids),
        "left_unmatched": len(unmatched_left_ids),
        "right_unmatched": len(unmatched_right_ids),
        "quarantined_total": len(result.quarantined),
        "confirmed_groups": len(result.confirmed),
        "ambiguous_cases": len(result.ambiguous),
        "budget_exceeded_cases": sum(
            1 for case in result.ambiguous if case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
        ),
    }

    for metric_name, expected_value in expected_metrics.items():
        actual_value = getattr(result.metrics, metric_name)
        if actual_value != expected_value:
            raise InvariantViolationError(
                "ReconciliationMetrics counter does not match actual result sets",
                code="METRICS_MISMATCH",
                safe_context={
                    "metric": metric_name,
                    "expected": expected_value,
                    "actual": actual_value,
                },
            )


__all__ = [
    "ComponentInvariantScope",
    "verify_quarantine_invariants",
    "verify_reconciliation_invariants",
]
