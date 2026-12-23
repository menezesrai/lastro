"""Comprehensive unit, integration, budget, and property tests for pairwise candidate generation."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import date, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from lastro.bench.generator import generate_dataset
from lastro.domain.config import (
    CalendarMode,
    DateWindowPolicy,
    ReconciliationConfig,
    ResourceBudgets,
    TolerancePolicy,
)
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.errors import ConfigurationError, ResourceLimitError
from lastro.domain.money import CurrencyCode, FeeRule, Money, RoundingMode
from lastro.domain.records import CanonicalRecord, Side, SourceProvenance
from lastro.engine.pairwise import (
    PairwiseCandidateGenerator,
    PairwiseCostPolicy,
    compute_pair_cost,
    generate_pairwise_candidates,
)
from lastro.engine.pipeline import ReconciliationPipeline, _hypothesis_sort_key
from lastro.ports.matching import BlockingComponent, CandidateGenerator, ComponentResolution
from lastro.security.limits import SearchBudgetTracker

BRL = CurrencyCode("BRL")
USD = CurrencyCode("USD")
BASE_MONDAY = date(2026, 1, 5)


def _rec(
    record_id: str,
    side: Side,
    amount_minor: int,
    *,
    day_offset: int = 0,
    booking_date: date | None = None,
    currency: CurrencyCode = BRL,
    strong_key: str | None = None,
    description: str = "",
    row_number: int = 1,
) -> CanonicalRecord:
    rec_date = (
        booking_date if booking_date is not None else BASE_MONDAY + timedelta(days=day_offset)
    )
    return CanonicalRecord(
        record_id=record_id,
        side=side,
        money=Money(amount_minor, currency),
        booking_date=rec_date,
        description_normalized=description,
        strong_key=strong_key,
        provenance=SourceProvenance(
            source_name=f"{side.value.lower()}.csv",
            row_number=row_number,
            raw_fingerprint_sha256="a" * 64,
        ),
    )


def _budget(max_nodes: int = 10_000, timeout_ms: int = 5_000) -> SearchBudgetTracker:
    return SearchBudgetTracker(max_nodes=max_nodes, timeout_ms=timeout_ms, clock_ns=lambda: 0)


class _SingleComponentBlocker:
    """Blocker grouping all provided records into one component when both sides are non-empty."""

    def build_components(
        self,
        left: Sequence[CanonicalRecord],
        right: Sequence[CanonicalRecord],
        config: ReconciliationConfig,
    ) -> Sequence[BlockingComponent]:
        if not left or not right:
            return ()
        return (
            BlockingComponent(
                component_id="comp-all",
                left_records=tuple(left),
                right_records=tuple(right),
            ),
        )


class _SingleCandidateConfirmingResolver:
    """Resolver stub that confirms only when a component has a single unique 1:1 candidate."""

    def resolve(
        self,
        component: BlockingComponent,
        candidates: Sequence[CandidateHypothesis],
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> ComponentResolution:
        if len(candidates) == 1:
            chosen = candidates[0]
            confirmed_left = set(chosen.left_ids)
            confirmed_right = set(chosen.right_ids)
            decision = MatchDecision(
                decision_id=f"match-{chosen.left_ids[0]}-{chosen.right_ids[0]}",
                left_ids=chosen.left_ids,
                right_ids=chosen.right_ids,
                cardinality=chosen.cardinality,
                rule_name=chosen.rule_name,
                cost_units=chosen.cost_units,
                explanation=chosen.explanation,
                evidence=chosen.evidence,
                competing_candidates_count=0,
            )
            unmatched_left = tuple(
                r.record_id for r in component.left_records if r.record_id not in confirmed_left
            )
            unmatched_right = tuple(
                r.record_id for r in component.right_records if r.record_id not in confirmed_right
            )
            return ComponentResolution(
                confirmed=(decision,),
                unmatched_left_ids=unmatched_left,
                unmatched_right_ids=unmatched_right,
            )

        if len(candidates) > 1:
            return ComponentResolution(
                ambiguous=(
                    AmbiguousCase(
                        case_id=f"amb-{component.component_id}",
                        kind=AmbiguityKind.TIE_WITHIN_EPSILON,
                        left_ids=tuple(r.record_id for r in component.left_records),
                        right_ids=tuple(r.record_id for r in component.right_records),
                        hypotheses=tuple(candidates),
                        reason="Multiple pairwise hypotheses require global arbitration",
                    ),
                )
            )

        return ComponentResolution(
            unmatched_left_ids=tuple(r.record_id for r in component.left_records),
            unmatched_right_ids=tuple(r.record_id for r in component.right_records),
        )


class _SimpleDiagnostics:
    def diagnose(
        self,
        unmatched_left: Sequence[CanonicalRecord],
        unmatched_right: Sequence[CanonicalRecord],
        all_left: Sequence[CanonicalRecord],
        all_right: Sequence[CanonicalRecord],
        confirmed: Sequence[MatchDecision],
        config: ReconciliationConfig,
    ) -> Sequence[UnmatchedRecord]:
        return tuple(
            [
                *(
                    UnmatchedRecord(
                        record_id=r.record_id,
                        side=Side.LEFT,
                        reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
                    )
                    for r in unmatched_left
                ),
                *(
                    UnmatchedRecord(
                        record_id=r.record_id,
                        side=Side.RIGHT,
                        reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
                    )
                    for r in unmatched_right
                ),
            ]
        )


class TestPairwiseCostPolicy:
    @pytest.mark.parametrize(
        "field_name",
        [
            "unmatched_record_cost",
            "residual_weight",
            "date_day_weight",
            "fee_rule_penalty",
            "description_mismatch_weight",
            "strong_key_authoritative_cost",
            "max_pair_cost",
        ],
    )
    @pytest.mark.parametrize("bad_value", [-1, True, False, 1.5, 0.0, "10"])
    def test_rejects_invalid_numeric_fields(self, field_name: str, bad_value: object) -> None:
        with pytest.raises(ConfigurationError):
            PairwiseCostPolicy(**{field_name: bad_value})  # type: ignore[arg-type]

    def test_zero_values_allowed_and_effective_max_pair_cost(self) -> None:
        policy = PairwiseCostPolicy(
            unmatched_record_cost=0,
            residual_weight=0,
            date_day_weight=0,
            fee_rule_penalty=0,
            description_mismatch_weight=0,
            strong_key_authoritative_cost=0,
            max_pair_cost=None,
        )
        cfg = ReconciliationConfig(tolerance=TolerancePolicy(tie_epsilon=15))
        assert policy.effective_max_pair_cost(cfg) == 15

        default_policy = PairwiseCostPolicy()
        assert default_policy.effective_max_pair_cost(cfg) == 20_015

        explicit_policy = PairwiseCostPolicy(unmatched_record_cost=10_000, max_pair_cost=250)
        assert explicit_policy.effective_max_pair_cost(cfg) == 250

        with pytest.raises(TypeError):
            default_policy.effective_max_pair_cost("not-a-config")  # type: ignore[arg-type]

    def test_fingerprint_is_deterministic_and_sensitive_to_changes(self) -> None:
        p1 = PairwiseCostPolicy()
        p2 = PairwiseCostPolicy()
        p3 = PairwiseCostPolicy(date_day_weight=11)
        p4 = PairwiseCostPolicy(max_pair_cost=20_000)

        fp1 = p1.fingerprint()
        assert len(fp1) == 64
        assert fp1 == p2.fingerprint()
        assert fp1 != p3.fingerprint()
        assert fp1 != p4.fingerprint()

    def test_generator_and_helper_input_validation(self) -> None:
        gen: CandidateGenerator = PairwiseCandidateGenerator()
        assert isinstance(gen, PairwiseCandidateGenerator)

        with pytest.raises(TypeError):
            PairwiseCandidateGenerator(policy="bad")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            PairwiseCandidateGenerator(strong_keys_authoritative=1)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            PairwiseCandidateGenerator(strong_keys_exclude_batches=1)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            PairwiseCandidateGenerator(globally_unique_strong_keys="KEY-1")
        with pytest.raises(ValueError):
            PairwiseCandidateGenerator(globally_unique_strong_keys=[""])

        # Mutating caller's set after initialization must not affect generator.
        mutable_keys = {"K1"}
        scoped_gen = PairwiseCandidateGenerator(
            strong_keys_authoritative=True,
            strong_keys_exclude_batches=True,
            globally_unique_strong_keys=mutable_keys,
        )
        mutable_keys.clear()
        assert scoped_gen.globally_unique_strong_keys == frozenset({"K1"})


class TestDateWindowsAndFiltering:
    @pytest.mark.parametrize("day_offset", [-1, 0, 1, 3])
    def test_calendar_days_inclusive_bounds(self, day_offset: int) -> None:
        config = ReconciliationConfig(
            window=DateWindowPolicy(
                days_before=1, days_after=3, calendar_mode=CalendarMode.CALENDAR_DAYS
            )
        )
        comp = BlockingComponent(
            "c",
            (_rec("L1", Side.LEFT, 5_000, day_offset=0),),
            (_rec("R1", Side.RIGHT, 5_000, day_offset=day_offset),),
        )
        candidates = generate_pairwise_candidates(comp, config, _budget())
        assert len(candidates) == 1
        assert candidates[0].cost_units == abs(day_offset) * 10

    @pytest.mark.parametrize("day_offset", [-2, 4])
    def test_calendar_days_outside_bounds_excluded(self, day_offset: int) -> None:
        config = ReconciliationConfig(
            window=DateWindowPolicy(
                days_before=1, days_after=3, calendar_mode=CalendarMode.CALENDAR_DAYS
            )
        )
        comp = BlockingComponent(
            "c",
            (_rec("L1", Side.LEFT, 5_000, day_offset=0),),
            (_rec("R1", Side.RIGHT, 5_000, day_offset=day_offset),),
        )
        assert generate_pairwise_candidates(comp, config, _budget()) == ()

    def test_business_days_window_and_distance_cost(self) -> None:
        # 2026-01-09 is Friday; 2026-01-12 is Monday (1 business day after Friday).
        friday = date(2026, 1, 9)
        saturday = date(2026, 1, 10)
        sunday = date(2026, 1, 11)
        monday = date(2026, 1, 12)
        tuesday = date(2026, 1, 13)
        thursday = date(2026, 1, 8)
        wednesday = date(2026, 1, 7)

        config = ReconciliationConfig(
            window=DateWindowPolicy(
                days_before=1, days_after=1, calendar_mode=CalendarMode.BUSINESS_DAYS
            )
        )
        left = (_rec("L-fri", Side.LEFT, 7_500, booking_date=friday),)
        right = (
            _rec("R-wed", Side.RIGHT, 7_500, booking_date=wednesday),  # -2 business days -> out
            _rec("R-thu", Side.RIGHT, 7_500, booking_date=thursday),  # -1 business day -> in
            _rec("R-sat", Side.RIGHT, 7_500, booking_date=saturday),  # 0 business days -> in
            _rec("R-sun", Side.RIGHT, 7_500, booking_date=sunday),  # 0 business days -> in
            _rec("R-mon", Side.RIGHT, 7_500, booking_date=monday),  # +1 business day -> in
            _rec("R-tue", Side.RIGHT, 7_500, booking_date=tuesday),  # +2 business days -> out
        )
        comp = BlockingComponent("biz", left, right)
        candidates = generate_pairwise_candidates(comp, config, _budget())

        costs_by_right = {c.right_ids[0]: c.cost_units for c in candidates}
        assert costs_by_right == {
            "R-sat": 0,
            "R-sun": 0,
            "R-thu": 10,
            "R-mon": 10,
        }

    def test_currency_mismatch_and_opposite_or_zero_signs_never_match(self) -> None:
        config = ReconciliationConfig(tolerance=TolerancePolicy(max_residual_minor=50_000))
        comp = BlockingComponent(
            "signs",
            (
                _rec("L-pos", Side.LEFT, 20_000, currency=BRL, strong_key="K1"),
                _rec("L-zero", Side.LEFT, 0, currency=BRL),
                _rec("L-neg", Side.LEFT, -20_000, currency=BRL),
            ),
            (
                _rec("R-usd", Side.RIGHT, 20_000, currency=USD, strong_key="K1"),
                _rec("R-neg", Side.RIGHT, -20_000, currency=BRL, strong_key="K1"),
                _rec("R-zero", Side.RIGHT, 0, currency=BRL),
                _rec("R-one", Side.RIGHT, 1, currency=BRL),
                _rec("R-neg-one", Side.RIGHT, -1, currency=BRL),
            ),
        )
        candidates = generate_pairwise_candidates(
            comp,
            config,
            _budget(),
            policy=PairwiseCostPolicy(residual_weight=0),
            strong_keys_authoritative=True,
            strong_keys_exclude_batches=True,
            globally_unique_strong_keys={"K1"},
        )
        pairs = {(c.left_ids[0], c.right_ids[0]) for c in candidates}
        assert ("L-pos", "R-usd") not in pairs
        assert ("L-pos", "R-neg") not in pairs
        assert ("L-pos", "R-zero") not in pairs
        assert ("L-zero", "R-one") not in pairs
        assert ("L-zero", "R-neg-one") not in pairs
        assert ("L-zero", "R-zero") in pairs
        assert ("L-neg", "R-neg") in pairs
        assert ("L-pos", "R-one") in pairs
        assert ("L-neg", "R-neg-one") in pairs


class TestFeeRulesAndDirections:
    @pytest.mark.parametrize(
        ("left_amt", "right_amt", "expected_fee", "expected_dir"),
        [
            (100_000, 97_210, 2_790, "fee_direction=left_gross"),
            (97_210, 100_000, -2_790, "fee_direction=right_gross"),
            (-100_000, -97_210, -2_790, "fee_direction=left_gross"),
            (-97_210, -100_000, 2_790, "fee_direction=right_gross"),
        ],
    )
    def test_signed_fee_rules_both_directions_pass_pipeline_invariants(
        self,
        left_amt: int,
        right_amt: int,
        expected_fee: int,
        expected_dir: str,
    ) -> None:
        config = ReconciliationConfig(
            fee_rules=(FeeRule(name="mdr", rate_bps=279),),
            rounding_mode=RoundingMode.HALF_UP,
            strict_invariants=True,
        )
        left = [_rec("L1", Side.LEFT, left_amt, day_offset=0)]
        right = [_rec("R1", Side.RIGHT, right_amt, day_offset=2)]
        pipeline = ReconciliationPipeline(
            blocker=_SingleComponentBlocker(),
            candidate_generator=PairwiseCandidateGenerator(),
            resolver=_SingleCandidateConfirmingResolver(),
            diagnostics=_SimpleDiagnostics(),
        )
        result = pipeline.run(left, right, config)

        assert len(result.confirmed) == 1
        decision = result.confirmed[0]
        assert decision.rule_name == "pairwise_fee_window"
        assert decision.explanation.fee_minor == expected_fee
        assert decision.explanation.residual_minor == 0
        assert decision.explanation.adjustment_minor == 0
        assert decision.explanation.fee_rule_name == "mdr"
        assert expected_dir in decision.evidence
        # Cost = 0 residual + 2 days * 10 + 5 fee penalty = 25
        assert decision.cost_units == 25

    def test_multiple_fee_rules_preserved_and_zero_fee_directions_deduplicated(self) -> None:
        config = ReconciliationConfig(
            tolerance=TolerancePolicy(max_residual_minor=0),
            fee_rules=(
                FeeRule(name="zero_a", rate_bps=0),
                FeeRule(name="zero_b", rate_bps=0),
            ),
        )
        comp = BlockingComponent(
            "zero-fee",
            (_rec("L1", Side.LEFT, 10_000),),
            (_rec("R1", Side.RIGHT, 10_000),),
        )
        candidates = generate_pairwise_candidates(comp, config, _budget())

        # Expect 3 distinct AmountExplanations: None, zero_a (deduped), zero_b (deduped).
        assert len(candidates) == 3
        by_rule = {c.explanation.fee_rule_name: c for c in candidates}
        assert set(by_rule) == {None, "zero_a", "zero_b"}
        assert by_rule[None].rule_name == "pairwise_amount_window"
        assert by_rule[None].cost_units == 0
        assert by_rule["zero_a"].rule_name == "pairwise_fee_window"
        assert by_rule["zero_a"].cost_units == 5
        assert "fee_direction=symmetric_zero" in by_rule["zero_a"].evidence
        assert "fee_direction=symmetric_zero" in by_rule["zero_b"].evidence

    def test_both_nonzero_fee_directions_preserved_when_within_residual(self) -> None:
        config = ReconciliationConfig(
            tolerance=TolerancePolicy(max_residual_minor=5),
            fee_rules=(FeeRule(name="flat", fixed_minor=2),),
        )
        comp = BlockingComponent(
            "both-dirs",
            (_rec("L1", Side.LEFT, 1_000),),
            (_rec("R1", Side.RIGHT, 1_000),),
        )
        candidates = generate_pairwise_candidates(comp, config, _budget())

        # 3 hypotheses: no-fee (0, 0), left_gross (fee=+2, res=-2), right_gross (fee=-2, res=+2)
        assert len(candidates) == 3
        fees = sorted(
            (c.explanation.fee_rule_name or "", c.explanation.fee_minor) for c in candidates
        )
        assert fees == [("", 0), ("flat", -2), ("flat", 2)]

    def test_zero_amount_with_fixed_fee_emits_both_signed_directions(self) -> None:
        config = ReconciliationConfig(
            tolerance=TolerancePolicy(max_residual_minor=5),
            fee_rules=(FeeRule(name="fixed_5", fixed_minor=5),),
        )
        comp = BlockingComponent(
            "zero-fixed",
            (_rec("L0", Side.LEFT, 0),),
            (_rec("R0", Side.RIGHT, 0),),
        )
        candidates = generate_pairwise_candidates(comp, config, _budget())
        fee_candidates = [c for c in candidates if c.explanation.fee_rule_name == "fixed_5"]
        assert sorted(c.explanation.fee_minor for c in fee_candidates) == [-5, 5]

    def test_distinct_rules_with_same_fee_amount_preserved_as_parallel_edges(self) -> None:
        config = ReconciliationConfig(
            fee_rules=(
                FeeRule(name="rule_a", rate_bps=100),
                FeeRule(name="rule_b", fixed_minor=100),
            ),
        )
        comp = BlockingComponent(
            "parallel",
            (_rec("L1", Side.LEFT, 10_000),),
            (_rec("R1", Side.RIGHT, 9_900),),
        )
        candidates = generate_pairwise_candidates(comp, config, _budget())
        assert len(candidates) == 2
        assert [c.explanation.fee_rule_name for c in candidates] == ["rule_a", "rule_b"]
        assert all(c.explanation.fee_minor == 100 for c in candidates)

    @pytest.mark.parametrize("rounding", list(RoundingMode))
    @pytest.mark.parametrize("sign", [1, -1])
    def test_rounding_modes_and_fee_bounds_pass_strict_invariants(
        self, rounding: RoundingMode, sign: int
    ) -> None:
        # 500 * 50 / 10000 = 2.5 -> HALF_EVEN=2, HALF_UP=3, FLOOR=2, CEILING=3
        rule = FeeRule(
            name="half_cent", rate_bps=50, fixed_minor=1, min_fee_minor=2, max_fee_minor=4
        )
        expected_abs_fee = rule.compute_fee_minor(500, rounding)
        left_amt = sign * 500
        right_amt = sign * (500 - expected_abs_fee)

        config = ReconciliationConfig(
            fee_rules=(rule,),
            rounding_mode=rounding,
            strict_invariants=True,
        )
        pipeline = ReconciliationPipeline(
            blocker=_SingleComponentBlocker(),
            candidate_generator=PairwiseCandidateGenerator(),
            resolver=_SingleCandidateConfirmingResolver(),
            diagnostics=_SimpleDiagnostics(),
        )
        result = pipeline.run(
            [_rec("L1", Side.LEFT, left_amt)],
            [_rec("R1", Side.RIGHT, right_amt)],
            config,
        )
        assert len(result.confirmed) == 1
        assert result.confirmed[0].explanation.fee_minor == sign * expected_abs_fee
        assert result.confirmed[0].explanation.residual_minor == 0


class TestCostFormulaDescriptionsAndThresholds:
    def test_additive_cost_and_normalized_description_tokens(self) -> None:
        policy = PairwiseCostPolicy(
            unmatched_record_cost=10_000,
            residual_weight=100,
            date_day_weight=10,
            fee_rule_penalty=7,
            description_mismatch_weight=1_000,
        )
        window = DateWindowPolicy(days_before=1, days_after=3)
        config = ReconciliationConfig(
            window=window,
            tolerance=TolerancePolicy(max_residual_minor=2),
            fee_rules=(FeeRule(name="fixed_10", fixed_minor=10),),
        )

        # Identical normalized tokens (ignoring accents, punctuation, case) -> 0 desc penalty
        l_same = _rec("L1", Side.LEFT, 10_012, day_offset=0, description="Pagamento — Café #42")
        r_same = _rec("R1", Side.RIGHT, 10_000, day_offset=2, description="PAGAMENTO CAFE 42")
        assert (
            compute_pair_cost(
                l_same,
                r_same,
                residual_minor=2,
                window=window,
                policy=policy,
                fee_rule_name="fixed_10",
            )
            == 2 * 100 + 2 * 10 + 7 + 0
        )

        # Both empty -> neutral (0 desc penalty)
        l_empty = _rec("L2", Side.LEFT, 10_000, description="")
        r_empty = _rec("R2", Side.RIGHT, 10_000, description="   --- ")
        assert (
            compute_pair_cost(l_empty, r_empty, residual_minor=0, window=window, policy=policy) == 0
        )

        # One empty, one non-empty -> full weight (1000)
        l_one = _rec("L3", Side.LEFT, 10_000, description="PIX LOJA")
        assert (
            compute_pair_cost(l_one, r_empty, residual_minor=0, window=window, policy=policy)
            == 1_000
        )

        # Partial overlap: {pix, loja} vs {pix, taxa} -> inter=1, union=3 -> score=1000 - 333 = 667
        r_partial = _rec("R3", Side.RIGHT, 10_000, description="PIX TAXA")
        assert (
            compute_pair_cost(l_one, r_partial, residual_minor=0, window=window, policy=policy)
            == 667
        )

        # Authoritative cost shortcut in compute_pair_cost
        auth_policy = replace(policy, strong_key_authoritative_cost=4)
        assert (
            compute_pair_cost(
                l_one,
                r_partial,
                residual_minor=2,
                window=window,
                policy=auth_policy,
                authoritative=True,
            )
            == 4
        )

        # Verify generator produces identical cost to compute_pair_cost
        comp = BlockingComponent("desc", (l_same,), (r_same,))
        (cand,) = generate_pairwise_candidates(comp, config, _budget(), policy=policy)
        assert cand.cost_units == 227
        assert cand.cost_units == compute_pair_cost(
            l_same,
            r_same,
            residual_minor=cand.explanation.residual_minor,
            window=window,
            policy=policy,
            fee_rule_name=cand.explanation.fee_rule_name,
        )

    def test_cost_threshold_boundary_with_unmatched_cost_and_tie_epsilon(self) -> None:
        # 2 * unmatched_record_cost = 100, tie_epsilon = 15 -> ceiling = 115
        policy = PairwiseCostPolicy(
            unmatched_record_cost=50,
            residual_weight=1,
            date_day_weight=0,
        )
        config = ReconciliationConfig(
            tolerance=TolerancePolicy(max_residual_minor=200, tie_epsilon=15),
        )
        comp = BlockingComponent(
            "threshold",
            (_rec("L1", Side.LEFT, 1_000),),
            (
                _rec("R-exact-unmatched", Side.RIGHT, 900),  # residual 100 <= 115 -> kept
                _rec("R-exact-ceil", Side.RIGHT, 885),  # residual 115 <= 115 -> kept
                _rec("R-over-ceil", Side.RIGHT, 884),  # residual 116 > 115 -> excluded
            ),
        )
        candidates = generate_pairwise_candidates(comp, config, _budget(), policy=policy)
        assert [c.right_ids[0] for c in candidates] == ["R-exact-unmatched", "R-exact-ceil"]

        # Explicit max_pair_cost overrides 2*unmatched + tie_epsilon
        explicit = replace(policy, max_pair_cost=100)
        explicit_cands = generate_pairwise_candidates(comp, config, _budget(), policy=explicit)
        assert [c.right_ids[0] for c in explicit_cands] == ["R-exact-unmatched"]


class TestAuthoritativeStrongKeys:
    @pytest.mark.parametrize(
        ("fast_path", "authoritative", "exclude_batches", "global_keys"),
        [
            (True, True, True, None),
            (True, True, True, frozenset({"OTHER"})),
            (True, False, True, frozenset({"K1"})),
            (True, True, False, frozenset({"K1"})),
            (False, True, True, frozenset({"K1"})),
        ],
    )
    def test_missing_any_authoritative_guarantee_prevents_marking(
        self,
        fast_path: bool,
        authoritative: bool,
        exclude_batches: bool,
        global_keys: frozenset[str] | None,
    ) -> None:
        config = ReconciliationConfig(enable_strong_key_fast_path=fast_path)
        comp = BlockingComponent(
            "auth-missing",
            (_rec("L1", Side.LEFT, 10_000, day_offset=0, strong_key="K1"),),
            (
                _rec("R1", Side.RIGHT, 10_000, day_offset=2, strong_key="K1"),
                _rec("R2", Side.RIGHT, 10_000, day_offset=0),
            ),
        )
        gen = PairwiseCandidateGenerator(
            strong_keys_authoritative=authoritative,
            strong_keys_exclude_batches=exclude_batches,
            globally_unique_strong_keys=global_keys,
        )
        candidates = gen.generate(comp, config, _budget())
        assert len(candidates) == 2
        by_right = {c.right_ids[0]: c for c in candidates}
        assert by_right["R1"].rule_name == "pairwise_amount_window"
        assert by_right["R1"].cost_units == 20
        assert "authoritative" not in by_right["R1"].evidence
        assert by_right["R2"].rule_name == "pairwise_amount_window"
        assert by_right["R2"].cost_units == 0

    @pytest.mark.parametrize("dup_side", [Side.LEFT, Side.RIGHT])
    def test_local_duplicate_key_blocks_authority_even_if_in_global_set(
        self, dup_side: Side
    ) -> None:
        config = ReconciliationConfig(enable_strong_key_fast_path=True)
        left = [_rec("L1", Side.LEFT, 10_000, strong_key="K1")]
        right = [_rec("R1", Side.RIGHT, 10_000, day_offset=1, strong_key="K1")]
        if dup_side is Side.LEFT:
            left.append(_rec("L2", Side.LEFT, 10_000, strong_key="K1"))
        else:
            right.append(_rec("R2", Side.RIGHT, 10_000, day_offset=1, strong_key="K1"))

        comp = BlockingComponent("dup-local", tuple(left), tuple(right))
        gen = PairwiseCandidateGenerator(
            strong_keys_authoritative=True,
            strong_keys_exclude_batches=True,
            globally_unique_strong_keys={"K1"},
        )
        candidates = gen.generate(comp, config, _budget())
        assert len(candidates) == 2
        assert all(c.rule_name == "pairwise_amount_window" for c in candidates)
        assert all("authoritative" not in c.evidence for c in candidates)

    def test_all_seven_guarantees_mark_authoritative_without_filtering_competitors(self) -> None:
        policy = PairwiseCostPolicy(strong_key_authoritative_cost=3)
        config = ReconciliationConfig(enable_strong_key_fast_path=True)
        comp = BlockingComponent(
            "auth-full",
            (
                _rec("L1", Side.LEFT, 10_000, day_offset=0, strong_key="K1"),
                _rec("L2", Side.LEFT, 10_000, day_offset=0),
            ),
            (
                _rec("R1", Side.RIGHT, 10_000, day_offset=2, strong_key="K1"),
                _rec("R2", Side.RIGHT, 10_000, day_offset=0),
            ),
        )
        gen = PairwiseCandidateGenerator(
            policy=policy,
            strong_keys_authoritative=True,
            strong_keys_exclude_batches=True,
            globally_unique_strong_keys={"K1"},
        )
        candidates = gen.generate(comp, config, _budget())

        # All 4 competing pairs are preserved; only (L1, R1) is marked authoritative.
        assert len(candidates) == 4
        by_pair = {(c.left_ids[0], c.right_ids[0]): c for c in candidates}
        auth = by_pair[("L1", "R1")]
        assert auth.rule_name == "pairwise_authoritative_key"
        assert auth.cost_units == 3
        assert "unique_bilateral_global_key" in auth.evidence
        assert "authoritative" in auth.evidence
        assert "batches_excluded" in auth.evidence

        for other_pair in (("L1", "R2"), ("L2", "R1"), ("L2", "R2")):
            assert by_pair[other_pair].rule_name == "pairwise_amount_window"
            assert "authoritative" not in by_pair[other_pair].evidence

    def test_authoritative_key_respects_window_and_residual_and_works_with_fee_rule(self) -> None:
        config = ReconciliationConfig(
            window=DateWindowPolicy(days_before=1, days_after=2),
            tolerance=TolerancePolicy(max_residual_minor=0),
            fee_rules=(FeeRule(name="mdr", rate_bps=279),),
            enable_strong_key_fast_path=True,
        )
        gen = PairwiseCandidateGenerator(
            policy=PairwiseCostPolicy(strong_key_authoritative_cost=0),
            strong_keys_authoritative=True,
            strong_keys_exclude_batches=True,
            globally_unique_strong_keys={"K-OUT-WIN", "K-OUT-RES", "K-FEE"},
        )

        # Outside date window -> no hypothesis even with authoritative key
        out_win = BlockingComponent(
            "out-win",
            (_rec("L1", Side.LEFT, 10_000, day_offset=0, strong_key="K-OUT-WIN"),),
            (_rec("R1", Side.RIGHT, 10_000, day_offset=3, strong_key="K-OUT-WIN"),),
        )
        assert gen.generate(out_win, config, _budget()) == ()

        # Outside residual tolerance -> no hypothesis even with authoritative key
        out_res = BlockingComponent(
            "out-res",
            (_rec("L1", Side.LEFT, 10_000, day_offset=0, strong_key="K-OUT-RES"),),
            (_rec("R1", Side.RIGHT, 9_999, day_offset=0, strong_key="K-OUT-RES"),),
        )
        assert gen.generate(out_res, config, _budget()) == ()

        # Eligible via FeeRule -> marked authoritative with fee explanation intact
        with_fee = BlockingComponent(
            "with-fee",
            (_rec("L1", Side.LEFT, 100_000, day_offset=0, strong_key="K-FEE"),),
            (_rec("R1", Side.RIGHT, 97_210, day_offset=2, strong_key="K-FEE"),),
        )
        (cand,) = gen.generate(with_fee, config, _budget())
        assert cand.rule_name == "pairwise_authoritative_key"
        assert cand.cost_units == 0
        assert cand.explanation.fee_minor == 2_790
        assert cand.explanation.fee_rule_name == "mdr"
        assert "fee_direction=left_gross" in cand.evidence
        assert "unique_bilateral_global_key" in cand.evidence
        assert "authoritative" in cand.evidence
        assert "batches_excluded" in cand.evidence


class TestBenchGeneratorPipelineIntegration:
    def _week_records(
        self, seed: int, week_index: int
    ) -> tuple[tuple[CanonicalRecord, ...], tuple[CanonicalRecord, ...]]:
        dataset = generate_dataset(seed)
        week_start = BASE_MONDAY + timedelta(weeks=week_index)
        week_end = week_start + timedelta(days=5)
        left = tuple(r for r in dataset.left if week_start <= r.booking_date <= week_end)
        right = tuple(r for r in dataset.right if week_start <= r.booking_date <= week_end)
        return left, right

    def test_week2_mdr_fee_confirmed_and_passes_strict_invariants(self) -> None:
        left, right = self._week_records(seed=42, week_index=2)
        config = ReconciliationConfig(
            fee_rules=(FeeRule(name="mdr", rate_bps=279),),
            rounding_mode=RoundingMode.HALF_UP,
            strict_invariants=True,
        )
        pipeline = ReconciliationPipeline(
            blocker=_SingleComponentBlocker(),
            candidate_generator=PairwiseCandidateGenerator(),
            resolver=_SingleCandidateConfirmingResolver(),
            diagnostics=_SimpleDiagnostics(),
        )
        result = pipeline.run(left, right, config)

        assert len(result.confirmed) == 1
        assert result.ambiguous == ()
        assert result.unmatched == ()
        decision = result.confirmed[0]
        assert decision.explanation.left_total_minor == 100_000
        assert decision.explanation.right_total_minor == 97_210
        assert decision.explanation.fee_minor == 2_790
        assert decision.explanation.residual_minor == 0
        assert decision.explanation.fee_rule_name == "mdr"

    def test_week5_duplicate_amounts_preserve_both_tied_candidates(self) -> None:
        left, right = self._week_records(seed=42, week_index=5)
        config = ReconciliationConfig(strict_invariants=True)
        comp = BlockingComponent("week5", left, right)
        candidates = PairwiseCandidateGenerator().generate(comp, config, _budget())

        assert len(candidates) == 2
        assert candidates[0].cost_units == candidates[1].cost_units == 0
        assert {c.left_ids[0] for c in candidates} == {r.record_id for r in left}

        pipeline = ReconciliationPipeline(
            blocker=_SingleComponentBlocker(),
            candidate_generator=PairwiseCandidateGenerator(),
            resolver=_SingleCandidateConfirmingResolver(),
            diagnostics=_SimpleDiagnostics(),
        )
        result = pipeline.run(left, right, config)
        assert result.confirmed == ()
        assert len(result.ambiguous) == 1
        assert len(result.ambiguous[0].hypotheses) == 2

    def test_week6_preserves_1_to_1_candidate_without_local_confirmation(self) -> None:
        left, right = self._week_records(seed=42, week_index=6)
        config = ReconciliationConfig(strict_invariants=True)
        comp = BlockingComponent("week6", left, right)
        candidates = PairwiseCandidateGenerator().generate(comp, config, _budget())

        assert len(candidates) == 1
        cand = candidates[0]
        assert cand.cardinality is MatchCardinality.ONE_TO_ONE
        assert cand.explanation.left_total_minor == 10_000
        assert cand.explanation.right_total_minor == 10_000
        assert cand.cost_units == 0

        # Also validate full ReconciliationPipeline + strict invariants on week(6).
        pipeline = ReconciliationPipeline(
            blocker=_SingleComponentBlocker(),
            candidate_generator=PairwiseCandidateGenerator(),
            resolver=_SingleCandidateConfirmingResolver(),
            diagnostics=_SimpleDiagnostics(),
        )
        result = pipeline.run(left, right, config)
        assert len(result.confirmed) == 1
        assert result.confirmed[0].left_ids == cand.left_ids
        assert result.confirmed[0].right_ids == cand.right_ids
        assert len(result.unmatched) == 2


class TestCooperativeBudgetTracking:
    def test_node_budget_boundary_and_pipeline_isolation(self) -> None:
        left = (_rec("L1", Side.LEFT, 1_000), _rec("L2", Side.LEFT, 2_000))
        right = (_rec("R1", Side.RIGHT, 1_000), _rec("R2", Side.RIGHT, 2_000))
        comp = BlockingComponent("budget", left, right)
        config = ReconciliationConfig()

        # 2x2 = 4 pairs: max_nodes=4 succeeds cleanly
        ok_budget = _budget(max_nodes=4)
        cands = generate_pairwise_candidates(comp, config, ok_budget)
        assert len(cands) == 2
        assert ok_budget.nodes_visited == 4
        assert not ok_budget.is_interrupted()

        # max_nodes=3 raises ResourceLimitError on the 4th pair
        tight_budget = _budget(max_nodes=3)
        with pytest.raises(ResourceLimitError) as exc_info:
            generate_pairwise_candidates(comp, config, tight_budget)
        assert exc_info.value.code == "SEARCH_NODE_LIMIT_EXCEEDED"

        # Inside ReconciliationPipeline, isolates entire component as SEARCH_BUDGET_EXCEEDED
        tight_config = ReconciliationConfig(
            budgets=ResourceBudgets(max_search_nodes=3),
            strict_invariants=True,
        )
        pipeline = ReconciliationPipeline(
            blocker=_SingleComponentBlocker(),
            candidate_generator=PairwiseCandidateGenerator(),
            resolver=_SingleCandidateConfirmingResolver(),
            diagnostics=_SimpleDiagnostics(),
            clock_ns=lambda: 0,
        )
        result = pipeline.run(left, right, tight_config)
        assert result.confirmed == ()
        assert result.metrics.budget_exceeded_cases == 1
        (case,) = result.ambiguous
        assert case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
        assert case.left_ids == ("L1", "L2")
        assert case.right_ids == ("R1", "R2")

    def test_timeout_deadline_raises_and_isolates_in_pipeline(self) -> None:
        left = (_rec("L1", Side.LEFT, 1_000), _rec("L2", Side.LEFT, 2_000))
        right = (_rec("R1", Side.RIGHT, 1_000), _rec("R2", Side.RIGHT, 2_000))
        comp = BlockingComponent("timeout", left, right)
        config = ReconciliationConfig(budgets=ResourceBudgets(component_timeout_ms=1))

        # Clock expires on the 3rd tick (during pair iteration)
        ticks = iter([0, 0, 0, 2_000_000])
        budget = SearchBudgetTracker(
            max_nodes=100,
            timeout_ms=1,
            clock_ns=lambda: next(ticks, 2_000_000),
        )
        with pytest.raises(ResourceLimitError) as exc_info:
            generate_pairwise_candidates(comp, config, budget)
        assert exc_info.value.code == "SEARCH_TIMEOUT_EXCEEDED"

        # Inside ReconciliationPipeline with fake clock expiring mid-generation
        pipe_ticks = iter([0, 0, 0, 0, 2_000_000])
        pipeline = ReconciliationPipeline(
            blocker=_SingleComponentBlocker(),
            candidate_generator=PairwiseCandidateGenerator(),
            resolver=_SingleCandidateConfirmingResolver(),
            diagnostics=_SimpleDiagnostics(),
            clock_ns=lambda: next(pipe_ticks, 2_000_000),
        )
        result = pipeline.run(left, right, config)
        assert result.confirmed == ()
        assert result.metrics.budget_exceeded_cases == 1
        assert result.ambiguous[0].kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED


_RECORD_SPECS = st.lists(
    st.tuples(
        st.integers(min_value=-500, max_value=500),
        st.integers(min_value=-4, max_value=4),
        st.sampled_from([BRL, USD]),
        st.sampled_from(["", "PIX LOJA", "BOLETO TAXA", "PIX TAXA"]),
    ),
    max_size=6,
)


class TestPairwiseProperties:
    @settings(max_examples=120, deadline=None)
    @given(
        lhs=_RECORD_SPECS,
        rhs=_RECORD_SPECS,
        max_residual=st.integers(min_value=0, max_value=20),
        tie_epsilon=st.integers(min_value=0, max_value=50),
        rate_bps=st.integers(min_value=0, max_value=500),
        desc_weight=st.sampled_from([0, 25, 100]),
        calendar_mode=st.sampled_from([CalendarMode.CALENDAR_DAYS, CalendarMode.BUSINESS_DAYS]),
    )
    def test_permutation_invariance_and_structural_guarantees(
        self,
        lhs: list[tuple[int, int, CurrencyCode, str]],
        rhs: list[tuple[int, int, CurrencyCode, str]],
        max_residual: int,
        tie_epsilon: int,
        rate_bps: int,
        desc_weight: int,
        calendar_mode: CalendarMode,
    ) -> None:
        left_records = tuple(
            _rec(
                f"L-{i}",
                Side.LEFT,
                amt,
                day_offset=day,
                currency=curr,
                description=desc,
                row_number=i + 1,
            )
            for i, (amt, day, curr, desc) in enumerate(lhs)
        )
        right_records = tuple(
            _rec(
                f"R-{i}",
                Side.RIGHT,
                amt,
                day_offset=day,
                currency=curr,
                description=desc,
                row_number=i + 1,
            )
            for i, (amt, day, curr, desc) in enumerate(rhs)
        )
        reversed_left = tuple(
            replace(r, provenance=SourceProvenance("alt-left.csv", idx, "b" * 64))
            for idx, r in enumerate(reversed(left_records), start=1)
        )
        reversed_right = tuple(
            replace(r, provenance=SourceProvenance("alt-right.csv", idx, "b" * 64))
            for idx, r in enumerate(reversed(right_records), start=1)
        )

        config = ReconciliationConfig(
            window=DateWindowPolicy(days_before=1, days_after=3, calendar_mode=calendar_mode),
            tolerance=TolerancePolicy(max_residual_minor=max_residual, tie_epsilon=tie_epsilon),
            fee_rules=(FeeRule(name="mdr", rate_bps=rate_bps),),
        )
        policy = PairwiseCostPolicy(description_mismatch_weight=desc_weight)
        generator = PairwiseCandidateGenerator(policy=policy)

        cands_a = generator.generate(
            BlockingComponent("p", left_records, right_records), config, _budget()
        )
        cands_b = generator.generate(
            BlockingComponent("p", reversed_left, reversed_right), config, _budget()
        )
        assert cands_a == cands_b
        assert list(cands_a) == sorted(cands_a, key=_hypothesis_sort_key)

        left_by_id = {r.record_id: r for r in left_records}
        right_by_id = {r.record_id: r for r in right_records}
        max_cost = policy.effective_max_pair_cost(config)
        seen_signatures: set[
            tuple[tuple[str, ...], tuple[str, ...], MatchCardinality, object]
        ] = set()

        for cand in cands_a:
            assert cand.cardinality is MatchCardinality.ONE_TO_ONE
            assert len(cand.left_ids) == 1
            assert len(cand.right_ids) == 1
            assert type(cand.cost_units) is int
            assert 0 <= cand.cost_units <= max_cost

            lrec = left_by_id[cand.left_ids[0]]
            rrec = right_by_id[cand.right_ids[0]]
            assert lrec.money.currency == rrec.money.currency == cand.explanation.currency
            assert ((lrec.money.amount_minor > 0) - (lrec.money.amount_minor < 0)) == (
                (rrec.money.amount_minor > 0) - (rrec.money.amount_minor < 0)
            )
            assert cand.explanation.left_total_minor == lrec.money.amount_minor
            assert cand.explanation.right_total_minor == rrec.money.amount_minor
            assert cand.explanation.adjustment_minor == 0
            assert abs(cand.explanation.residual_minor) <= max_residual
            assert (
                cand.explanation.left_total_minor - cand.explanation.right_total_minor
                == cand.explanation.fee_minor + cand.explanation.residual_minor
            )
            assert cand.cost_units == compute_pair_cost(
                lrec,
                rrec,
                residual_minor=cand.explanation.residual_minor,
                window=config.window,
                policy=policy,
                fee_rule_name=cand.explanation.fee_rule_name,
            )

            sig = (cand.left_ids, cand.right_ids, cand.cardinality, cand.explanation)
            assert sig not in seen_signatures
            seen_signatures.add(sig)
