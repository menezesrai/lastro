"""Contract tests for ReconciliationPipeline, permutation invariance, budgets, and stdlib core."""

from __future__ import annotations

import ast
import random
import sys
import time
from collections.abc import Sequence
from datetime import date
from pathlib import Path

import pytest

from lastro.domain.config import ReconciliationConfig, ResourceBudgets
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    AmountExplanation,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.errors import InvariantViolationError, ResourceLimitError
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side, SourceProvenance
from lastro.engine.pipeline import ReconciliationPipeline
from lastro.ports.matching import BlockingComponent, ComponentResolution
from lastro.security.limits import SearchBudgetTracker

BRL = CurrencyCode("BRL")
USD = CurrencyCode("USD")


def _rec(
    record_id: str,
    side: Side,
    amount_minor: int,
    *,
    currency: CurrencyCode = BRL,
    row_number: int = 1,
    strong_key: str | None = None,
) -> CanonicalRecord:
    return CanonicalRecord(
        record_id=record_id,
        side=side,
        money=Money(amount_minor, currency),
        booking_date=date(2026, 12, 15),
        strong_key=strong_key,
        provenance=SourceProvenance(
            source_name=f"{side.value.lower()}.csv",
            row_number=row_number,
            raw_fingerprint_sha256="c" * 64,
        ),
    )


class _AmountBucketBlocker:
    """Stub blocker grouping records by exact amount_minor (ignoring isolated records)."""

    def build_components(
        self,
        left: Sequence[CanonicalRecord],
        right: Sequence[CanonicalRecord],
        config: ReconciliationConfig,
    ) -> Sequence[BlockingComponent]:
        left_buckets: dict[int, list[CanonicalRecord]] = {}
        right_buckets: dict[int, list[CanonicalRecord]] = {}
        for r in left:
            left_buckets.setdefault(r.money.amount_minor, []).append(r)
        for r in right:
            right_buckets.setdefault(r.money.amount_minor, []).append(r)

        components: list[BlockingComponent] = []
        for amount in sorted(set(left_buckets) & set(right_buckets)):
            components.append(
                BlockingComponent(
                    component_id=f"amt-{amount}",
                    left_records=tuple(left_buckets[amount]),
                    right_records=tuple(right_buckets[amount]),
                )
            )
        return components


class _StubCandidateGenerator:
    """Stub generator emitting 1:1 exact-amount candidates."""

    def __init__(self) -> None:
        self.called_component_ids: list[str] = []

    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> Sequence[CandidateHypothesis]:
        self.called_component_ids.append(component.component_id)
        hypotheses: list[CandidateHypothesis] = []
        for lrec in component.left_records:
            for rrec in component.right_records:
                budget.check_or_raise()
                budget.consume_node()
                if lrec.money == rrec.money:
                    hypotheses.append(
                        CandidateHypothesis(
                            left_ids=(lrec.record_id,),
                            right_ids=(rrec.record_id,),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name="exact_amount_1_to_1",
                            cost_units=0,
                            explanation=AmountExplanation(
                                currency=lrec.money.currency,
                                left_total_minor=lrec.money.amount_minor,
                                right_total_minor=rrec.money.amount_minor,
                            ),
                            evidence=("exact_amount",),
                        )
                    )
        return hypotheses


class _StubResolver:
    """Stub resolver confirming unique 1:1 components and flagging multi-candidate ties."""

    def __init__(self) -> None:
        self.called_component_ids: list[str] = []

    def resolve(
        self,
        component: BlockingComponent,
        candidates: Sequence[CandidateHypothesis],
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> ComponentResolution:
        self.called_component_ids.append(component.component_id)
        if len(component.left_records) == 1 and len(component.right_records) == 1 and candidates:
            chosen = candidates[0]
            return ComponentResolution(
                confirmed=(
                    MatchDecision(
                        decision_id=f"match-{chosen.left_ids[0]}-{chosen.right_ids[0]}",
                        left_ids=chosen.left_ids,
                        right_ids=chosen.right_ids,
                        cardinality=chosen.cardinality,
                        rule_name=chosen.rule_name,
                        cost_units=chosen.cost_units,
                        explanation=chosen.explanation,
                        evidence=chosen.evidence,
                        competing_candidates_count=len(candidates) - 1,
                    ),
                )
            )

        if candidates:
            return ComponentResolution(
                ambiguous=(
                    AmbiguousCase(
                        case_id=f"amb-{component.component_id}",
                        kind=AmbiguityKind.TIE_WITHIN_EPSILON,
                        left_ids=tuple(r.record_id for r in component.left_records),
                        right_ids=tuple(r.record_id for r in component.right_records),
                        hypotheses=tuple(candidates),
                        reason="Multiple zero-cost competing hypotheses",
                    ),
                )
            )

        return ComponentResolution(
            unmatched_left_ids=tuple(r.record_id for r in component.left_records),
            unmatched_right_ids=tuple(r.record_id for r in component.right_records),
        )


class _StubDiagnostics:
    def diagnose(
        self,
        unmatched_left: Sequence[CanonicalRecord],
        unmatched_right: Sequence[CanonicalRecord],
        all_left: Sequence[CanonicalRecord],
        all_right: Sequence[CanonicalRecord],
        confirmed: Sequence[MatchDecision],
        config: ReconciliationConfig,
    ) -> Sequence[UnmatchedRecord]:
        diagnostics: list[UnmatchedRecord] = []
        for rec in unmatched_left:
            diagnostics.append(
                UnmatchedRecord(
                    record_id=rec.record_id,
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
                )
            )
        for rec in unmatched_right:
            diagnostics.append(
                UnmatchedRecord(
                    record_id=rec.record_id,
                    side=Side.RIGHT,
                    reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
                )
            )
        return diagnostics


class TestPipelineContracts:
    def test_conservation_and_permutation_invariance(self) -> None:
        config = ReconciliationConfig(seed=7)
        left = [
            _rec("L-1", Side.LEFT, 1000, row_number=1),
            _rec("L-2", Side.LEFT, 2000, row_number=2),
            _rec("L-3", Side.LEFT, 5000, row_number=3),
            _rec("L-4", Side.LEFT, 5000, row_number=4),
            _rec("L-5", Side.LEFT, 9999, row_number=5),
        ]
        right = [
            _rec("R-1", Side.RIGHT, 1000, row_number=1),
            _rec("R-2", Side.RIGHT, 2000, row_number=2),
            _rec("R-3", Side.RIGHT, 5000, row_number=3),
            _rec("R-4", Side.RIGHT, 7777, row_number=4),
        ]
        quarantined = (
            QuarantineRecord(
                side=Side.LEFT,
                source_name="left.csv",
                row_number=10,
                error_code="MALFORMED_DATE",
            ),
        )

        pipeline = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_StubCandidateGenerator(),
            resolver=_StubResolver(),
            diagnostics=_StubDiagnostics(),
        )
        baseline = pipeline.run(left, right, config, quarantined=quarantined)

        assert baseline.metrics.left_total == 5
        assert baseline.metrics.right_total == 4
        assert baseline.metrics.left_confirmed == 2
        assert baseline.metrics.right_confirmed == 2
        assert baseline.metrics.left_ambiguous == 2
        assert baseline.metrics.right_ambiguous == 1
        assert baseline.metrics.left_unmatched == 1
        assert baseline.metrics.right_unmatched == 1
        assert baseline.metrics.confirmed_groups == 2
        assert baseline.metrics.ambiguous_cases == 1
        assert baseline.metrics.quarantined_total == 1

        # Permuting input order AND changing SourceProvenance.row_number must produce
        # identical reconciliation output and audit digests.
        rng = random.Random(12345)  # noqa: S311
        for _ in range(5):
            shuffled_left = [
                _rec(r.record_id, r.side, r.money.amount_minor, row_number=idx + 100)
                for idx, r in enumerate(rng.sample(left, len(left)))
            ]
            shuffled_right = [
                _rec(r.record_id, r.side, r.money.amount_minor, row_number=idx + 200)
                for idx, r in enumerate(rng.sample(right, len(right)))
            ]
            permuted_result = pipeline.run(
                shuffled_left, shuffled_right, config, quarantined=quarantined
            )
            assert permuted_result == baseline

    def test_oversized_component_isolated_as_search_budget_exceeded(self) -> None:
        config = ReconciliationConfig(
            budgets=ResourceBudgets(max_component_size=3, max_group_size=2)
        )
        # 2 left + 2 right with amount 500 -> component size 4 > max_component_size (3)
        left = [
            _rec("L-1", Side.LEFT, 500),
            _rec("L-2", Side.LEFT, 500),
            _rec("L-3", Side.LEFT, 100),
        ]
        right = [
            _rec("R-1", Side.RIGHT, 500),
            _rec("R-2", Side.RIGHT, 500),
            _rec("R-3", Side.RIGHT, 100),
        ]

        generator = _StubCandidateGenerator()
        resolver = _StubResolver()
        pipeline = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=generator,
            resolver=resolver,
            diagnostics=_StubDiagnostics(),
        )
        result = pipeline.run(left, right, config)

        assert generator.called_component_ids == ["amt-100"]
        assert resolver.called_component_ids == ["amt-100"]
        assert result.metrics.confirmed_groups == 1
        assert result.metrics.ambiguous_cases == 1
        assert result.metrics.budget_exceeded_cases == 1
        assert result.ambiguous[0].kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
        assert result.ambiguous[0].left_ids == ("L-1", "L-2")
        assert result.ambiguous[0].right_ids == ("R-1", "R-2")

    def test_runtime_search_budget_exhaustion_isolated_as_ambiguous(self) -> None:
        class _BudgetBlowingResolver:
            def resolve(
                self,
                component: BlockingComponent,
                candidates: Sequence[CandidateHypothesis],
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> ComponentResolution:
                raise ResourceLimitError("Budget exceeded", code="SEARCH_NODE_LIMIT_EXCEEDED")

        config = ReconciliationConfig()
        left = [_rec("L-1", Side.LEFT, 500)]
        right = [_rec("R-1", Side.RIGHT, 500)]

        pipeline = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_StubCandidateGenerator(),
            resolver=_BudgetBlowingResolver(),
            diagnostics=_StubDiagnostics(),
        )
        result = pipeline.run(left, right, config)
        assert result.metrics.budget_exceeded_cases == 1
        assert result.ambiguous[0].kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED

    def test_buggy_solver_blocked_by_runtime_invariants(self) -> None:
        class _DoubleConfirmingResolver:
            def resolve(
                self,
                component: BlockingComponent,
                candidates: Sequence[CandidateHypothesis],
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> ComponentResolution:
                lid = component.left_records[0].record_id
                r0 = component.right_records[0].record_id
                r1 = component.right_records[1].record_id
                amt = component.left_records[0].money.amount_minor
                return ComponentResolution(
                    confirmed=(
                        MatchDecision(
                            decision_id="D-1",
                            left_ids=(lid,),
                            right_ids=(r0,),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name="buggy",
                            cost_units=0,
                            explanation=AmountExplanation(BRL, amt, amt),
                        ),
                        MatchDecision(
                            decision_id="D-2",
                            left_ids=(lid,),
                            right_ids=(r1,),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name="buggy",
                            cost_units=0,
                            explanation=AmountExplanation(BRL, amt, amt),
                        ),
                    )
                )

        config = ReconciliationConfig()
        left = [_rec("L-1", Side.LEFT, 500)]
        right = [_rec("R-1", Side.RIGHT, 500), _rec("R-2", Side.RIGHT, 500)]

        pipeline = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_StubCandidateGenerator(),
            resolver=_DoubleConfirmingResolver(),
            diagnostics=_StubDiagnostics(),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            pipeline.run(left, right, config)
        assert exc_info.value.code == "EXCLUSIVITY_VIOLATION"

    def test_buggy_solver_dropping_record_blocked_by_conservation_invariant(self) -> None:
        class _DroppingResolver:
            def resolve(
                self,
                component: BlockingComponent,
                candidates: Sequence[CandidateHypothesis],
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> ComponentResolution:
                return ComponentResolution()

        config = ReconciliationConfig()
        left = [_rec("L-1", Side.LEFT, 500)]
        right = [_rec("R-1", Side.RIGHT, 500)]

        pipeline = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_StubCandidateGenerator(),
            resolver=_DroppingResolver(),
            diagnostics=_StubDiagnostics(),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            pipeline.run(left, right, config)
        assert exc_info.value.code == "CONSERVATION_MISSING_RECORDS"

    def test_fabricated_confirmation_without_generated_candidate_rejected(self) -> None:
        class _EmptyGenerator:
            def generate(
                self,
                component: BlockingComponent,
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> Sequence[CandidateHypothesis]:
                return ()

        class _FabricatingResolver:
            def resolve(
                self,
                component: BlockingComponent,
                candidates: Sequence[CandidateHypothesis],
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> ComponentResolution:
                lrec = component.left_records[0]
                rrec = component.right_records[0]
                return ComponentResolution(
                    confirmed=(
                        MatchDecision(
                            decision_id=f"fab-{lrec.record_id}-{rrec.record_id}",
                            left_ids=(lrec.record_id,),
                            right_ids=(rrec.record_id,),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name="fabricated",
                            cost_units=0,
                            explanation=AmountExplanation(
                                BRL, lrec.money.amount_minor, rrec.money.amount_minor
                            ),
                        ),
                    )
                )

        sensitive_id = "synthetic@example.invalid"
        config = ReconciliationConfig(strict_invariants=True)
        left = [_rec(sensitive_id, Side.LEFT, 100)]
        right = [_rec("R-1", Side.RIGHT, 100)]

        pipeline = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_EmptyGenerator(),
            resolver=_FabricatingResolver(),
            diagnostics=_StubDiagnostics(),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            pipeline.run(left, right, config)
        err = exc_info.value
        assert err.code == "DECISION_WITHOUT_ELIGIBLE_CANDIDATE"
        for text in (err.message, str(err), repr(err), str(err.safe_context)):
            assert sensitive_id not in text

    def test_cross_component_swapped_confirmation_rejected(self) -> None:
        class _TwoPairBlocker:
            def build_components(
                self,
                left: Sequence[CanonicalRecord],
                right: Sequence[CanonicalRecord],
                config: ReconciliationConfig,
            ) -> Sequence[BlockingComponent]:
                by_l = {r.record_id: r for r in left}
                by_r = {r.record_id: r for r in right}
                return (
                    BlockingComponent(
                        component_id="comp-ab",
                        left_records=(by_l["a"],),
                        right_records=(by_r["b"],),
                    ),
                    BlockingComponent(
                        component_id="comp-cd",
                        left_records=(by_l["c"],),
                        right_records=(by_r["d"],),
                    ),
                )

        class _SwappingResolver:
            def resolve(
                self,
                component: BlockingComponent,
                candidates: Sequence[CandidateHypothesis],
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> ComponentResolution:
                lid = component.left_records[0].record_id
                swapped_rid = "d" if lid == "a" else "b"
                return ComponentResolution(
                    confirmed=(
                        MatchDecision(
                            decision_id=f"swap-{lid}-{swapped_rid}",
                            left_ids=(lid,),
                            right_ids=(swapped_rid,),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name="exact_amount_1_to_1",
                            cost_units=0,
                            explanation=AmountExplanation(BRL, 100, 100),
                        ),
                    )
                )

        config = ReconciliationConfig(strict_invariants=True)
        left = [_rec("a", Side.LEFT, 100, row_number=1), _rec("c", Side.LEFT, 100, row_number=2)]
        right = [_rec("b", Side.RIGHT, 100, row_number=1), _rec("d", Side.RIGHT, 100, row_number=2)]

        pipeline = ReconciliationPipeline(
            blocker=_TwoPairBlocker(),
            candidate_generator=_StubCandidateGenerator(),
            resolver=_SwappingResolver(),
            diagnostics=_StubDiagnostics(),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            pipeline.run(left, right, config)
        err = exc_info.value
        assert err.code == "CROSS_COMPONENT_DECISION"
        assert "swap-a-d" not in str(err)

    def test_node_budget_refusal_blocks_partial_confirmations_even_below_ceiling(self) -> None:
        class _PartialBudgetGenerator:
            def generate(
                self,
                component: BlockingComponent,
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> Sequence[CandidateHypothesis]:
                # max_search_nodes=5: first consume(3) -> True, second consume(3) -> False.
                assert budget.consume_node(3) is True
                assert budget.consume_node(3) is False
                lrec = component.left_records[0]
                rrec = component.right_records[0]
                return (
                    CandidateHypothesis(
                        left_ids=(lrec.record_id,),
                        right_ids=(rrec.record_id,),
                        cardinality=MatchCardinality.ONE_TO_ONE,
                        rule_name="partial",
                        cost_units=0,
                        explanation=AmountExplanation(BRL, 100, 100),
                    ),
                )

        config = ReconciliationConfig(budgets=ResourceBudgets(max_search_nodes=5))
        left = [_rec("L-1", Side.LEFT, 100)]
        right = [_rec("R-1", Side.RIGHT, 100)]

        resolver = _StubResolver()
        pipeline = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_PartialBudgetGenerator(),
            resolver=resolver,
            diagnostics=_StubDiagnostics(),
        )
        result = pipeline.run(left, right, config)
        assert resolver.called_component_ids == []
        assert result.confirmed == ()
        assert result.metrics.confirmed_groups == 0
        assert result.metrics.budget_exceeded_cases == 1
        assert result.ambiguous[0].kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
        assert result.ambiguous[0].left_ids == ("L-1",)
        assert result.ambiguous[0].right_ids == ("R-1",)

    def test_node_budget_refusal_during_resolve_discards_partial_confirmations(self) -> None:
        class _PartialConfirmingResolver:
            def resolve(
                self,
                component: BlockingComponent,
                candidates: Sequence[CandidateHypothesis],
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> ComponentResolution:
                assert budget.consume_node(1) is True
                assert budget.consume_node(1) is False
                chosen = candidates[0]
                return ComponentResolution(
                    confirmed=(
                        MatchDecision(
                            decision_id="D-partial",
                            left_ids=chosen.left_ids,
                            right_ids=chosen.right_ids,
                            cardinality=chosen.cardinality,
                            rule_name=chosen.rule_name,
                            cost_units=chosen.cost_units,
                            explanation=chosen.explanation,
                        ),
                    )
                )

        # Generator uses 1 node, resolver consumes 1 (reaches 2) then fails on 3rd.
        config = ReconciliationConfig(budgets=ResourceBudgets(max_search_nodes=2))
        left = [_rec("L-1", Side.LEFT, 100)]
        right = [_rec("R-1", Side.RIGHT, 100)]

        pipeline = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_StubCandidateGenerator(),
            resolver=_PartialConfirmingResolver(),
            diagnostics=_StubDiagnostics(),
        )
        result = pipeline.run(left, right, config)
        assert result.confirmed == ()
        assert result.metrics.budget_exceeded_cases == 1
        assert result.ambiguous[0].kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED

    def test_deadline_expiry_during_generate_or_resolve_prevents_confirmation(self) -> None:
        now_ns = 10_000_000_000

        def fake_clock() -> int:
            return now_ns

        class _SlowGenerator:
            def generate(
                self,
                component: BlockingComponent,
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> Sequence[CandidateHypothesis]:
                nonlocal now_ns
                now_ns += 62 * 1_000_000  # 62ms > 1ms deadline
                lrec = component.left_records[0]
                rrec = component.right_records[0]
                return (
                    CandidateHypothesis(
                        left_ids=(lrec.record_id,),
                        right_ids=(rrec.record_id,),
                        cardinality=MatchCardinality.ONE_TO_ONE,
                        rule_name="slow",
                        cost_units=0,
                        explanation=AmountExplanation(BRL, 100, 100),
                    ),
                )

        config = ReconciliationConfig(budgets=ResourceBudgets(component_timeout_ms=1))
        left = [_rec("L-1", Side.LEFT, 100)]
        right = [_rec("R-1", Side.RIGHT, 100)]

        pipeline_gen_timeout = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_SlowGenerator(),
            resolver=_StubResolver(),
            diagnostics=_StubDiagnostics(),
            clock_ns=fake_clock,
        )
        res_gen = pipeline_gen_timeout.run(left, right, config)
        assert res_gen.confirmed == ()
        assert res_gen.metrics.budget_exceeded_cases == 1
        assert res_gen.ambiguous[0].kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED

        # Now expire during resolve using real monotonic clock (1ms timeout vs 15ms sleep).
        class _SlowResolver:
            def resolve(
                self,
                component: BlockingComponent,
                candidates: Sequence[CandidateHypothesis],
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> ComponentResolution:
                time.sleep(0.015)
                chosen = candidates[0]
                return ComponentResolution(
                    confirmed=(
                        MatchDecision(
                            decision_id="D-late",
                            left_ids=chosen.left_ids,
                            right_ids=chosen.right_ids,
                            cardinality=chosen.cardinality,
                            rule_name=chosen.rule_name,
                            cost_units=chosen.cost_units,
                            explanation=chosen.explanation,
                        ),
                    )
                )

        pipeline_res_timeout = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_StubCandidateGenerator(),
            resolver=_SlowResolver(),
            diagnostics=_StubDiagnostics(),
        )
        res_late = pipeline_res_timeout.run(left, right, config)
        assert res_late.confirmed == ()
        assert res_late.metrics.budget_exceeded_cases == 1
        assert res_late.ambiguous[0].kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED

    def test_duplicate_input_id_and_quarantine_overlap_redacted_in_pipeline(self) -> None:
        sensitive_id = "synthetic@example.invalid"
        config = ReconciliationConfig()
        pipeline = ReconciliationPipeline(
            blocker=_AmountBucketBlocker(),
            candidate_generator=_StubCandidateGenerator(),
            resolver=_StubResolver(),
            diagnostics=_StubDiagnostics(),
        )

        # Duplicate input ID must not leak raw identifier.
        with pytest.raises(InvariantViolationError) as exc_info:
            pipeline.run(
                [
                    _rec(sensitive_id, Side.LEFT, 100, row_number=1),
                    _rec(sensitive_id, Side.LEFT, 100, row_number=2),
                ],
                [_rec("R-1", Side.RIGHT, 100, row_number=1)],
                config,
            )
        err = exc_info.value
        assert err.code == "DUPLICATE_INPUT_RECORD_ID"
        for text in (err.message, str(err), repr(err), str(err.safe_context)):
            assert sensitive_id not in text

        # Quarantine overlap by record_id must be rejected without leaking raw identifier.
        with pytest.raises(InvariantViolationError) as exc_info:
            pipeline.run(
                [_rec(sensitive_id, Side.LEFT, 100, row_number=1)],
                [_rec("R-1", Side.RIGHT, 100, row_number=1)],
                config,
                quarantined=(
                    QuarantineRecord(
                        side=Side.LEFT,
                        source_name="other.csv",
                        row_number=99,
                        error_code="PARSE_ERROR",
                        record_id=sensitive_id,
                    ),
                ),
            )
        err_q = exc_info.value
        assert err_q.code == "QUARANTINE_INPUT_OVERLAP"
        for text in (err_q.message, str(err_q), repr(err_q), str(err_q.safe_context)):
            assert sensitive_id not in text

        # Mixed currency in AmbiguousCase hypothesis rejected via pipeline.
        class _SingleCompBlocker:
            def build_components(
                self,
                left: Sequence[CanonicalRecord],
                right: Sequence[CanonicalRecord],
                config: ReconciliationConfig,
            ) -> Sequence[BlockingComponent]:
                return (
                    BlockingComponent(
                        component_id="c1",
                        left_records=tuple(left),
                        right_records=tuple(right),
                    ),
                )

        class _MixedCurrencyAmbiguousResolver:
            def resolve(
                self,
                component: BlockingComponent,
                candidates: Sequence[CandidateHypothesis],
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> ComponentResolution:
                return ComponentResolution(
                    ambiguous=(
                        AmbiguousCase(
                            case_id="A-mixed",
                            kind=AmbiguityKind.COMPETING_HYPOTHESES,
                            left_ids=("L-1",),
                            right_ids=("R-1",),
                            hypotheses=(
                                CandidateHypothesis(
                                    left_ids=("L-1",),
                                    right_ids=("R-1",),
                                    cardinality=MatchCardinality.ONE_TO_ONE,
                                    rule_name="mixed",
                                    cost_units=0,
                                    explanation=AmountExplanation(BRL, 100, 100),
                                ),
                            ),
                            reason="mixed currency",
                        ),
                    )
                )

        mixed_pipeline = ReconciliationPipeline(
            blocker=_SingleCompBlocker(),
            candidate_generator=_StubCandidateGenerator(),
            resolver=_MixedCurrencyAmbiguousResolver(),
            diagnostics=_StubDiagnostics(),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            mixed_pipeline.run(
                [_rec("L-1", Side.LEFT, 100, currency=BRL)],
                [_rec("R-1", Side.RIGHT, 999, currency=USD)],
                config,
            )
        assert exc_info.value.code == "CURRENCY_HOMOGENEITY_VIOLATION"


def test_core_packages_use_only_python_stdlib() -> None:
    """Enforce that domain, security, ports, and engine import zero external packages."""
    repo_root = Path(__file__).resolve().parents[1]
    core_dirs = [
        repo_root / "src" / "lastro" / "domain",
        repo_root / "src" / "lastro" / "security",
        repo_root / "src" / "lastro" / "ports",
        repo_root / "src" / "lastro" / "engine",
    ]
    allowed_roots = set(sys.stdlib_module_names) | {"lastro"}

    violations: list[str] = []
    for directory in core_dirs:
        for py_file in sorted(directory.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".", 1)[0]
                        if root not in allowed_roots:
                            violations.append(f"{py_file.name}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    root = node.module.split(".", 1)[0]
                    if root not in allowed_roots:
                        violations.append(f"{py_file.name}: from {node.module}")

    assert violations == []
