"""Deterministic and property-based tests for reconciliation runtime invariants."""

from __future__ import annotations

from datetime import date
from typing import cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from lastro.domain.config import ReconciliationConfig, ResourceBudgets, TolerancePolicy
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    AmountExplanation,
    AuditMetadata,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    ReconciliationMetrics,
    ReconciliationResult,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.errors import InvariantViolationError
from lastro.domain.invariants import (
    ComponentInvariantScope,
    verify_reconciliation_invariants,
)
from lastro.domain.money import (
    CurrencyCode,
    FeeCalculationOrder,
    FeeRule,
    Money,
    RoundingMode,
)
from lastro.domain.records import (
    CanonicalRecord,
    QuarantineRecord,
    Side,
    SourceProvenance,
)

BRL = CurrencyCode("BRL")
USD = CurrencyCode("USD")


def _make_record(
    record_id: str,
    side: Side,
    amount_minor: int,
    currency: CurrencyCode = BRL,
    provenance: SourceProvenance | None = None,
) -> CanonicalRecord:
    return CanonicalRecord(
        record_id=record_id,
        side=side,
        money=Money(amount_minor, currency),
        booking_date=date(2026, 12, 10),
        provenance=provenance,
    )


def _make_audit(config: ReconciliationConfig) -> AuditMetadata:
    return AuditMetadata(
        engine_version="0.1.0.dev0",
        schema_version="1.0",
        config_fingerprint=config.fingerprint(),
        left_source_sha256="a" * 64,
        right_source_sha256="b" * 64,
        seed=config.seed,
    )


def _make_result(
    *,
    left: list[CanonicalRecord],
    right: list[CanonicalRecord],
    config: ReconciliationConfig,
    confirmed: tuple[MatchDecision, ...] = (),
    ambiguous: tuple[AmbiguousCase, ...] = (),
    unmatched: tuple[UnmatchedRecord, ...] = (),
    quarantined: tuple[QuarantineRecord, ...] = (),
    metrics: ReconciliationMetrics | None = None,
) -> ReconciliationResult:
    computed_metrics = metrics or ReconciliationMetrics(
        left_total=len(left),
        right_total=len(right),
        left_confirmed=len({lid for d in confirmed for lid in d.left_ids}),
        right_confirmed=len({rid for d in confirmed for rid in d.right_ids}),
        left_ambiguous=len({lid for c in ambiguous for lid in c.left_ids}),
        right_ambiguous=len({rid for c in ambiguous for rid in c.right_ids}),
        left_unmatched=len({u.record_id for u in unmatched if u.side is Side.LEFT}),
        right_unmatched=len({u.record_id for u in unmatched if u.side is Side.RIGHT}),
        quarantined_total=len(quarantined),
        confirmed_groups=len(confirmed),
        ambiguous_cases=len(ambiguous),
        budget_exceeded_cases=sum(
            1 for c in ambiguous if c.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
        ),
    )
    return ReconciliationResult(
        audit=_make_audit(config),
        confirmed=confirmed,
        ambiguous=ambiguous,
        unmatched=unmatched,
        quarantined=quarantined,
        metrics=computed_metrics,
    )


class TestAmountExplanation:
    def test_enforces_exact_balance_and_no_amount_leakage(self) -> None:
        ok = AmountExplanation(
            currency=BRL,
            left_total_minor=10_000,
            right_total_minor=9_700,
            fee_minor=295,
            adjustment_minor=0,
            residual_minor=5,
        )
        assert ok.fee_minor == 295

        with pytest.raises(InvariantViolationError) as exc_info:
            AmountExplanation(
                currency=BRL,
                left_total_minor=98_765_432,
                right_total_minor=12_345_678,
                fee_minor=0,
                residual_minor=0,
            )
        err = exc_info.value
        assert err.code == "AMOUNT_EXPLANATION_BALANCE_MISMATCH"
        assert "98765432" not in str(err)
        assert "12345678" not in str(err)

    def test_rejects_float_and_bool(self) -> None:
        with pytest.raises(InvariantViolationError):
            AmountExplanation(
                currency=BRL,
                left_total_minor=cast(int, 100.0),
                right_total_minor=100,
            )
        with pytest.raises(InvariantViolationError):
            AmountExplanation(
                currency=BRL,
                left_total_minor=cast(int, True),
                right_total_minor=1,
            )


class TestDeterministicInvariants:
    def test_valid_mixed_partition_passes(self) -> None:
        config = ReconciliationConfig(tolerance=TolerancePolicy(max_residual_minor=5))
        left = [
            _make_record("L1", Side.LEFT, 1000),
            _make_record("L2", Side.LEFT, 400),
            _make_record("L3", Side.LEFT, 600),
            _make_record("L4", Side.LEFT, 500),
            _make_record("L5", Side.LEFT, 300),
        ]
        right = [
            _make_record("R1", Side.RIGHT, 995),
            _make_record("R2", Side.RIGHT, 1000),
            _make_record("R3", Side.RIGHT, 500),
            _make_record("R4", Side.RIGHT, 500),
        ]
        d1 = MatchDecision(
            decision_id="D1",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="exact_with_residual",
            cost_units=5,
            explanation=AmountExplanation(BRL, 1000, 995, residual_minor=5),
        )
        d2 = MatchDecision(
            decision_id="D2",
            left_ids=("L2", "L3"),
            right_ids=("R2",),
            cardinality=MatchCardinality.MANY_TO_ONE,
            rule_name="batch_settlement",
            cost_units=0,
            explanation=AmountExplanation(BRL, 1000, 1000),
        )
        amb = AmbiguousCase(
            case_id="A1",
            kind=AmbiguityKind.TIE_WITHIN_EPSILON,
            left_ids=("L4",),
            right_ids=("R3", "R4"),
            hypotheses=(
                CandidateHypothesis(
                    left_ids=("L4",),
                    right_ids=("R3",),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="exact",
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 500, 500),
                ),
            ),
            reason="Two identical candidates on right side",
        )
        unm = (
            UnmatchedRecord(
                record_id="L5",
                side=Side.LEFT,
                reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
            ),
        )
        result = _make_result(
            left=left,
            right=right,
            config=config,
            confirmed=(d1, d2),
            ambiguous=(amb,),
            unmatched=unm,
        )
        verify_reconciliation_invariants(left, right, result, config)

    def test_detects_exclusivity_violation(self) -> None:
        config = ReconciliationConfig()
        left = [_make_record("L1", Side.LEFT, 1000)]
        right = [_make_record("R1", Side.RIGHT, 1000), _make_record("R2", Side.RIGHT, 1000)]
        d1 = MatchDecision(
            decision_id="D1",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="exact",
            cost_units=0,
            explanation=AmountExplanation(BRL, 1000, 1000),
        )
        d2 = MatchDecision(
            decision_id="D2",
            left_ids=("L1",),
            right_ids=("R2",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="exact",
            cost_units=0,
            explanation=AmountExplanation(BRL, 1000, 1000),
        )
        result = _make_result(left=left, right=right, config=config, confirmed=(d1, d2))
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, result, config)
        assert exc_info.value.code == "EXCLUSIVITY_VIOLATION"

    def test_detects_currency_homogeneity_violation(self) -> None:
        config = ReconciliationConfig()
        left = [_make_record("L1", Side.LEFT, 1000, BRL)]
        right = [_make_record("R1", Side.RIGHT, 1000, USD)]
        d1 = MatchDecision(
            decision_id="D1",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="bad",
            cost_units=0,
            explanation=AmountExplanation(BRL, 1000, 1000),
        )
        result = _make_result(left=left, right=right, config=config, confirmed=(d1,))
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, result, config)
        assert exc_info.value.code == "CURRENCY_HOMOGENEITY_VIOLATION"

    def test_detects_sum_mismatch_and_residual_overflow(self) -> None:
        config = ReconciliationConfig(tolerance=TolerancePolicy(max_residual_minor=2))
        left = [_make_record("L1", Side.LEFT, 1000)]
        right = [_make_record("R1", Side.RIGHT, 995)]

        bad_sum = MatchDecision(
            decision_id="D1",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="bad",
            cost_units=0,
            explanation=AmountExplanation(BRL, 995, 995),
        )
        res_bad_sum = _make_result(left=left, right=right, config=config, confirmed=(bad_sum,))
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_bad_sum, config)
        assert exc_info.value.code == "LEFT_SUM_MISMATCH"

        bad_residual = MatchDecision(
            decision_id="D1",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="bad_res",
            cost_units=5,
            explanation=AmountExplanation(BRL, 1000, 995, residual_minor=5),
        )
        res_bad_residual = _make_result(
            left=left, right=right, config=config, confirmed=(bad_residual,)
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_bad_residual, config)
        assert exc_info.value.code == "RESIDUAL_TOLERANCE_EXCEEDED"

    def test_detects_cardinality_and_group_size_violations(self) -> None:
        config = ReconciliationConfig(budgets=ResourceBudgets(max_group_size=2))
        left = [
            _make_record("L1", Side.LEFT, 100),
            _make_record("L2", Side.LEFT, 100),
            _make_record("L3", Side.LEFT, 100),
        ]
        right = [_make_record("R1", Side.RIGHT, 300)]

        wrong_card = MatchDecision(
            decision_id="D1",
            left_ids=("L1", "L2"),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="bad",
            cost_units=0,
            explanation=AmountExplanation(BRL, 200, 200),
        )
        res_card = _make_result(left=left, right=right, config=config, confirmed=(wrong_card,))
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_card, config)
        assert exc_info.value.code == "CARDINALITY_MISMATCH"

        too_large = MatchDecision(
            decision_id="D1",
            left_ids=("L1", "L2", "L3"),
            right_ids=("R1",),
            cardinality=MatchCardinality.MANY_TO_ONE,
            rule_name="too_big",
            cost_units=0,
            explanation=AmountExplanation(BRL, 300, 300),
        )
        res_big = _make_result(left=left, right=right, config=config, confirmed=(too_large,))
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_big, config)
        assert exc_info.value.code == "GROUP_SIZE_EXCEEDED"

    def test_detects_conservation_overlap_and_metrics_errors(self) -> None:
        config = ReconciliationConfig()
        left = [_make_record("L1", Side.LEFT, 100), _make_record("L2", Side.LEFT, 200)]
        right = [_make_record("R1", Side.RIGHT, 100)]

        # Missing L2 from output
        d1 = MatchDecision(
            decision_id="D1",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="exact",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 100),
        )
        missing_res = _make_result(left=left, right=right, config=config, confirmed=(d1,))
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, missing_res, config)
        assert exc_info.value.code == "CONSERVATION_MISSING_RECORDS"

        # Ambiguous + unmatched overlap for L2
        amb = AmbiguousCase(
            case_id="A1",
            kind=AmbiguityKind.COMPETING_HYPOTHESES,
            left_ids=("L2",),
            right_ids=(),
            hypotheses=(),
            reason="overlap test",
        )
        unm = (
            UnmatchedRecord(
                record_id="L2",
                side=Side.LEFT,
                reason_code=UnmatchedReasonCode.UNSPECIFIED,
            ),
        )
        overlap_res = _make_result(
            left=left, right=right, config=config, confirmed=(d1,), ambiguous=(amb,), unmatched=unm
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, overlap_res, config)
        assert exc_info.value.code == "AMBIGUOUS_UNMATCHED_OVERLAP"

        # Metrics mismatch
        bad_metrics = ReconciliationMetrics(
            left_total=2,
            right_total=1,
            left_confirmed=1,
            right_confirmed=1,
            left_ambiguous=0,
            right_ambiguous=0,
            left_unmatched=99,
            right_unmatched=0,
            quarantined_total=0,
            confirmed_groups=1,
            ambiguous_cases=0,
            budget_exceeded_cases=0,
        )
        res_bad_metrics = _make_result(
            left=left,
            right=right,
            config=config,
            confirmed=(d1,),
            unmatched=unm,
            metrics=bad_metrics,
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_bad_metrics, config)
        assert exc_info.value.code == "METRICS_MISMATCH"

    def test_ambiguous_hypothesis_rejects_mixed_currency_and_incoherent_sums(self) -> None:
        config = ReconciliationConfig()
        left = [_make_record("L1", Side.LEFT, 100, BRL)]
        right = [_make_record("R1", Side.RIGHT, 999, USD)]

        mixed_case = AmbiguousCase(
            case_id="A-mixed",
            kind=AmbiguityKind.COMPETING_HYPOTHESES,
            left_ids=("L1",),
            right_ids=("R1",),
            hypotheses=(
                CandidateHypothesis(
                    left_ids=("L1",),
                    right_ids=("R1",),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="bad_mixed",
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 100, 100),
                ),
            ),
            reason="Mixed currency hypothesis",
        )
        res_mixed = _make_result(left=left, right=right, config=config, ambiguous=(mixed_case,))
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_mixed, config)
        assert exc_info.value.code == "CURRENCY_HOMOGENEITY_VIOLATION"

        # Same currency but incoherent AmountExplanation totals in AmbiguousCase.
        right_brl = [_make_record("R1", Side.RIGHT, 999, BRL)]
        res_sum = _make_result(left=left, right=right_brl, config=config, ambiguous=(mixed_case,))
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right_brl, res_sum, config)
        assert exc_info.value.code == "RIGHT_SUM_MISMATCH"

    def test_fee_rules_enforced_for_confirmed_and_ambiguous_explanations(self) -> None:
        # Repro B: deducting 1 minor unit from 100 with no FeeRule configured must fail.
        no_fee_cfg = ReconciliationConfig()
        left = [_make_record("L1", Side.LEFT, 100)]
        right = [_make_record("R1", Side.RIGHT, 99)]
        unauthorized_fee = MatchDecision(
            decision_id="D-fee",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="fee_match",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 99, fee_minor=1),
        )
        res_unauth = _make_result(
            left=left, right=right, config=no_fee_cfg, confirmed=(unauthorized_fee,)
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_unauth, no_fee_cfg)
        assert exc_info.value.code == "UNCONFIGURED_FEE_RULE"

        # Sneaking 1 minor unit via adjustment_minor must also fail.
        unauthorized_adj = MatchDecision(
            decision_id="D-adj",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="adj_match",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 99, adjustment_minor=1),
        )
        res_adj = _make_result(
            left=left, right=right, config=no_fee_cfg, confirmed=(unauthorized_adj,)
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_adj, no_fee_cfg)
        assert exc_info.value.code == "UNSUPPORTED_ADJUSTMENT"

        # Configured FeeRule that computes 2 instead of 1 must fail.
        wrong_fee_cfg = ReconciliationConfig(fee_rules=(FeeRule(name="mdr_2pct", rate_bps=200),))
        res_mismatch = _make_result(
            left=left, right=right, config=wrong_fee_cfg, confirmed=(unauthorized_fee,)
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_mismatch, wrong_fee_cfg)
        assert exc_info.value.code == "FEE_CALCULATION_MISMATCH"

        # Unknown fee_rule_name must fail.
        unknown_rule_decision = MatchDecision(
            decision_id="D-unk",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="fee_match",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 99, fee_minor=1, fee_rule_name="missing_rule"),
        )
        res_unk = _make_result(
            left=left, right=right, config=wrong_fee_cfg, confirmed=(unknown_rule_decision,)
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_unk, wrong_fee_cfg)
        assert exc_info.value.code == "UNKNOWN_FEE_RULE"

        # FeeCalculationOrder (BEFORE_SUM vs AFTER_SUM) + RoundingMode exact enforcement:
        # L1=50, L2=50 with 5% (500 bps):
        # - BEFORE_SUM + HALF_UP -> 3 + 3 = 6
        # - BEFORE_SUM + HALF_EVEN -> 2 + 2 = 4
        # - AFTER_SUM -> 100 * 5% = 5
        batch_left = [_make_record("L1", Side.LEFT, 50), _make_record("L2", Side.LEFT, 50)]
        batch_right_before = [_make_record("R1", Side.RIGHT, 94)]
        batch_right_after = [_make_record("R1", Side.RIGHT, 95)]
        rule_5pct = FeeRule(name="mdr_5pct", rate_bps=500)

        cfg_before = ReconciliationConfig(
            fee_rules=(rule_5pct,),
            fee_calculation_order=FeeCalculationOrder.BEFORE_SUM,
            rounding_mode=RoundingMode.HALF_UP,
        )
        cfg_after = ReconciliationConfig(
            fee_rules=(rule_5pct,),
            fee_calculation_order=FeeCalculationOrder.AFTER_SUM,
            rounding_mode=RoundingMode.HALF_UP,
        )
        d_before = MatchDecision(
            decision_id="D-before",
            left_ids=("L1", "L2"),
            right_ids=("R1",),
            cardinality=MatchCardinality.MANY_TO_ONE,
            rule_name="batch_fee",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 94, fee_minor=6, fee_rule_name="mdr_5pct"),
        )
        d_after = MatchDecision(
            decision_id="D-after",
            left_ids=("L1", "L2"),
            right_ids=("R1",),
            cardinality=MatchCardinality.MANY_TO_ONE,
            rule_name="batch_fee",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 95, fee_minor=5, fee_rule_name="mdr_5pct"),
        )
        verify_reconciliation_invariants(
            batch_left,
            batch_right_before,
            _make_result(
                left=batch_left, right=batch_right_before, config=cfg_before, confirmed=(d_before,)
            ),
            cfg_before,
        )
        verify_reconciliation_invariants(
            batch_left,
            batch_right_after,
            _make_result(
                left=batch_left, right=batch_right_after, config=cfg_after, confirmed=(d_after,)
            ),
            cfg_after,
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(
                batch_left,
                batch_right_before,
                _make_result(
                    left=batch_left,
                    right=batch_right_before,
                    config=cfg_after,
                    confirmed=(d_before,),
                ),
                cfg_after,
            )
        assert exc_info.value.code == "FEE_CALCULATION_MISMATCH"

    def test_duplicate_input_id_and_other_errors_never_leak_sensitive_identifiers(self) -> None:
        sensitive_id = "synthetic@example.invalid"
        config = ReconciliationConfig()
        dup_left = [
            _make_record(sensitive_id, Side.LEFT, 100),
            _make_record(sensitive_id, Side.LEFT, 100),
        ]
        res = _make_result(left=[], right=[], config=config)

        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(dup_left, [], res, config)
        err = exc_info.value
        assert err.code == "DUPLICATE_INPUT_RECORD_ID"
        for text in (err.message, str(err), repr(err), str(err.safe_context)):
            assert sensitive_id not in text

        # Phantom record_id in decision must also not leak raw identifier.
        phantom_decision = MatchDecision(
            decision_id=f"match-{sensitive_id}",
            left_ids=(sensitive_id,),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="exact",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 100),
        )
        right = [_make_record("R1", Side.RIGHT, 100)]
        res_phantom = _make_result(
            left=[], right=right, config=config, confirmed=(phantom_decision,)
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants([], right, res_phantom, config)
        err_phantom = exc_info.value
        assert err_phantom.code == "PHANTOM_RECORD_ID"
        for text in (
            err_phantom.message,
            str(err_phantom),
            repr(err_phantom),
            str(err_phantom.safe_context),
        ):
            assert sensitive_id not in text

    def test_quarantine_overlap_and_duplicate_quarantine_records_rejected(self) -> None:
        sensitive_id = "synthetic@example.invalid"
        config = ReconciliationConfig()
        prov = SourceProvenance(
            source_name="sensitive_client_file.csv",
            row_number=4,
            raw_fingerprint_sha256="a" * 64,
        )
        left = [_make_record(sensitive_id, Side.LEFT, 100, provenance=prov)]
        right = [_make_record("R1", Side.RIGHT, 100)]
        d1 = MatchDecision(
            decision_id="D1",
            left_ids=(sensitive_id,),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="exact",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 100),
        )

        # Overlap by record_id.
        q_overlap_id = QuarantineRecord(
            side=Side.LEFT,
            source_name="other.csv",
            row_number=99,
            error_code="BAD_ROW",
            record_id=sensitive_id,
        )
        res_overlap_id = _make_result(
            left=left,
            right=right,
            config=config,
            confirmed=(d1,),
            quarantined=(q_overlap_id,),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_overlap_id, config)
        err = exc_info.value
        assert err.code == "QUARANTINE_INPUT_OVERLAP"
        for text in (err.message, str(err), repr(err), str(err.safe_context)):
            assert sensitive_id not in text

        # Overlap by provenance (side, source_name, row_number).
        q_overlap_row = QuarantineRecord(
            side=Side.LEFT,
            source_name="sensitive_client_file.csv",
            row_number=4,
            error_code="BAD_ROW",
        )
        res_overlap_row = _make_result(
            left=left,
            right=right,
            config=config,
            confirmed=(d1,),
            quarantined=(q_overlap_row,),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_overlap_row, config)
        err_row = exc_info.value
        assert err_row.code == "QUARANTINE_INPUT_OVERLAP"
        for text in (err_row.message, str(err_row), repr(err_row), str(err_row.safe_context)):
            assert "sensitive_client_file.csv" not in text

        # Duplicate record_id inside quarantined.
        q_dup_1 = QuarantineRecord(
            side=Side.LEFT,
            source_name="other.csv",
            row_number=10,
            error_code="BAD_ROW",
            record_id="dup@example.invalid",
        )
        q_dup_2 = QuarantineRecord(
            side=Side.LEFT,
            source_name="other.csv",
            row_number=11,
            error_code="BAD_ROW",
            record_id="dup@example.invalid",
        )
        res_dup_q = _make_result(
            left=left,
            right=right,
            config=config,
            confirmed=(d1,),
            quarantined=(q_dup_1, q_dup_2),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, res_dup_q, config)
        err_dup = exc_info.value
        assert err_dup.code == "DUPLICATE_QUARANTINE_RECORD"
        for text in (err_dup.message, str(err_dup), repr(err_dup), str(err_dup.safe_context)):
            assert "dup@example.invalid" not in text

    def test_component_scopes_enforce_candidate_backing_and_interrupted_search(self) -> None:
        config = ReconciliationConfig()
        left = [_make_record("L1", Side.LEFT, 100)]
        right = [_make_record("R1", Side.RIGHT, 100)]
        d1 = MatchDecision(
            decision_id="D1",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="exact",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 100),
        )
        res = _make_result(left=left, right=right, config=config, confirmed=(d1,))

        # No candidates generated -> rejected.
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(
                left,
                right,
                res,
                config,
                component_scopes=(
                    ComponentInvariantScope(
                        left_ids=frozenset({"L1"}),
                        right_ids=frozenset({"R1"}),
                        candidates=(),
                        search_interrupted=False,
                    ),
                ),
            )
        assert exc_info.value.code == "DECISION_WITHOUT_ELIGIBLE_CANDIDATE"

        # Interrupted search with confirmed decision -> rejected.
        cand = CandidateHypothesis(
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="exact",
            cost_units=0,
            explanation=AmountExplanation(BRL, 100, 100),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(
                left,
                right,
                res,
                config,
                component_scopes=(
                    ComponentInvariantScope(
                        left_ids=frozenset({"L1"}),
                        right_ids=frozenset({"R1"}),
                        candidates=(cand,),
                        search_interrupted=True,
                    ),
                ),
            )
        assert exc_info.value.code == "CONFIRMED_WITH_SEARCH_BUDGET_EXCEEDED"


@settings(max_examples=40)
@given(
    matched_amounts=st.lists(st.integers(min_value=1, max_value=100_000), max_size=6),
    batch_groups=st.lists(
        st.lists(st.integers(min_value=1, max_value=50_000), min_size=2, max_size=4),
        max_size=3,
    ),
    unmatched_left_amounts=st.lists(st.integers(min_value=1, max_value=50_000), max_size=4),
    unmatched_right_amounts=st.lists(st.integers(min_value=1, max_value=50_000), max_size=4),
)
def test_hypothesis_valid_partitions_always_pass_and_drops_always_fail(
    matched_amounts: list[int],
    batch_groups: list[list[int]],
    unmatched_left_amounts: list[int],
    unmatched_right_amounts: list[int],
) -> None:
    config = ReconciliationConfig()
    left: list[CanonicalRecord] = []
    right: list[CanonicalRecord] = []
    confirmed: list[MatchDecision] = []
    unmatched: list[UnmatchedRecord] = []

    l_seq = 0
    r_seq = 0
    d_seq = 0

    for amount in matched_amounts:
        l_seq += 1
        r_seq += 1
        d_seq += 1
        lid = f"L-{l_seq}"
        rid = f"R-{r_seq}"
        left.append(_make_record(lid, Side.LEFT, amount))
        right.append(_make_record(rid, Side.RIGHT, amount))
        confirmed.append(
            MatchDecision(
                decision_id=f"D-{d_seq}",
                left_ids=(lid,),
                right_ids=(rid,),
                cardinality=MatchCardinality.ONE_TO_ONE,
                rule_name="prop_1_to_1",
                cost_units=0,
                explanation=AmountExplanation(BRL, amount, amount),
            )
        )

    for group in batch_groups:
        lids: list[str] = []
        for amount in group:
            l_seq += 1
            lid = f"L-{l_seq}"
            left.append(_make_record(lid, Side.LEFT, amount))
            lids.append(lid)
        r_seq += 1
        d_seq += 1
        rid = f"R-{r_seq}"
        total = sum(group)
        right.append(_make_record(rid, Side.RIGHT, total))
        confirmed.append(
            MatchDecision(
                decision_id=f"D-{d_seq}",
                left_ids=tuple(lids),
                right_ids=(rid,),
                cardinality=MatchCardinality.MANY_TO_ONE,
                rule_name="prop_n_to_1",
                cost_units=0,
                explanation=AmountExplanation(BRL, total, total),
            )
        )

    for amount in unmatched_left_amounts:
        l_seq += 1
        lid = f"L-{l_seq}"
        left.append(_make_record(lid, Side.LEFT, amount))
        unmatched.append(
            UnmatchedRecord(
                record_id=lid,
                side=Side.LEFT,
                reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
            )
        )

    for amount in unmatched_right_amounts:
        r_seq += 1
        rid = f"R-{r_seq}"
        right.append(_make_record(rid, Side.RIGHT, amount))
        unmatched.append(
            UnmatchedRecord(
                record_id=rid,
                side=Side.RIGHT,
                reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
            )
        )

    valid_result = _make_result(
        left=left,
        right=right,
        config=config,
        confirmed=tuple(confirmed),
        unmatched=tuple(unmatched),
    )
    verify_reconciliation_invariants(left, right, valid_result, config)

    # Dropping any unmatched record must break conservation.
    if unmatched:
        broken_result = _make_result(
            left=left,
            right=right,
            config=config,
            confirmed=tuple(confirmed),
            unmatched=tuple(unmatched[:-1]),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            verify_reconciliation_invariants(left, right, broken_result, config)
        assert exc_info.value.code == "CONSERVATION_MISSING_RECORDS"
