"""Public composition with real pairwise and batch generators."""

from dataclasses import replace
from datetime import date, timedelta
from functools import partial

import pytest

from lastro import (
    AmbiguityKind,
    CanonicalRecord,
    CurrencyCode,
    FeeRule,
    MatchCardinality,
    Money,
    ReconciliationConfig,
    ResourceBudgets,
    Side,
    TolerancePolicy,
)
from lastro.engine import PairwiseCandidateGenerator, PairwiseCostPolicy, global_pipeline
from lastro.io.json_exporter import JsonResultExporter

L, R = Side.LEFT, Side.RIGHT
CFG = ReconciliationConfig()


def _row(
    side: Side, rid: str, amount: int, day: int = 0, key: str | None = None, currency: str = "BRL"
) -> CanonicalRecord:
    return CanonicalRecord(
        rid,
        side,
        Money(amount, CurrencyCode(currency)),
        date(2026, 1, 5) + timedelta(days=day),
        strong_key=key,
    )


@pytest.mark.parametrize(
    ("authority", "exclude", "enabled"),
    [
        (False, False, True),
        (True, False, True),
        (False, True, True),
        (True, True, False),
        (True, True, True),
    ],
)
def test_only_proven_keys_may_remove_batch_competition(
    authority: bool, exclude: bool, enabled: bool
) -> None:
    pipeline = global_pipeline(
        strong_keys_authoritative=authority, strong_keys_exclude_batches=exclude
    )
    key = "synthetic-key@example.invalid"
    left = [_row(L, "a", 10000, key=key), _row(L, "b", 6000), _row(L, "c", 4000)]
    right = [_row(R, "r", 10000, key=key)]
    cfg = replace(CFG, enable_strong_key_fast_path=enabled)
    result = pipeline.run(left, right, cfg)
    assert key not in JsonResultExporter().serialize_to_json(result)
    if authority and exclude and enabled:
        (decision,) = result.confirmed
        assert decision.rule_name == "pairwise_authoritative_key"
        assert "unique_bilateral_global_key" in decision.evidence
        assert len(result.unmatched) == 2
    else:
        assert not result.confirmed and not result.unmatched
        (case,) = result.ambiguous
        assert case.kind is AmbiguityKind.COMPETING_HYPOTHESES
        assert {h.cardinality for h in case.hypotheses} == {
            MatchCardinality.ONE_TO_ONE,
            MatchCardinality.MANY_TO_ONE,
        }


@pytest.mark.parametrize("side", [L, R])
def test_bilateral_proof_recomputed_after_distant_duplicate_and_after_reuse(side: Side) -> None:
    supplied = PairwiseCandidateGenerator(
        strong_keys_authoritative=True,
        strong_keys_exclude_batches=True,
        globally_unique_strong_keys={"K"},
    )
    pipeline = global_pipeline(
        supplied, strong_keys_authoritative=True, strong_keys_exclude_batches=True
    )
    left, right = [_row(L, "a", 7500, key="K")], [_row(R, "a", 7500, 2, "K")]
    original = pipeline.run(left, right, CFG)
    assert original.confirmed[0].cost_units == 0
    assert "authoritative" in original.confirmed[0].evidence
    rows = left if side is L else right
    rows.append(_row(side, "duplicate", -7500, 80, "K", "USD"))
    result = pipeline.run(left, right, CFG)
    assert not result.confirmed and not result.unmatched
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.STRONG_KEY_CONFLICT
    assert all("authoritative" not in h.evidence for h in case.hypotheses)
    rows.pop()
    assert pipeline.run(left, right, CFG) == original
    # A caller-supplied key cache cannot enable trust on its own.
    assert global_pipeline(supplied).run(left, right, CFG).confirmed[0].cost_units == 20


def test_fee_key_still_requires_a_financial_explanation() -> None:
    pipeline = global_pipeline(strong_keys_authoritative=True, strong_keys_exclude_batches=True)
    left = [_row(L, "a", 100000, key="K"), _row(L, "b", 60000), _row(L, "c", 37210)]
    right = [_row(R, "r", 97210, 2, "K")]
    cfg = replace(CFG, fee_rules=(FeeRule("mdr", rate_bps=279),))
    result = pipeline.run(left, right, cfg)
    (decision,) = result.confirmed
    assert decision.left_ids == ("a",) and decision.explanation.fee_minor == 2790
    assert decision.rule_name == "pairwise_authoritative_key"
    assert len(result.unmatched) == 2
    assert not pipeline.run(left[:1], right, CFG).confirmed


@pytest.mark.parametrize(
    ("amounts", "totals", "count"),
    [
        ([10000, 15000, 12000, 13000], [25000], 2),
        ([4000, 6000, 8000, 4000], [10000, 12000], 4),
        ([5000] * 4, [10000, 5000], 10),
    ],
)
def test_overlapping_groups_and_reversals_keep_the_same_alternatives(
    amounts: list[int], totals: list[int], count: int
) -> None:
    left = [_row(L, str(i), amount) for i, amount in enumerate(amounts)]
    right = [_row(R, str(i), amount) for i, amount in enumerate(totals)]
    left += [_row(L, "sale", 20000, 14), _row(L, "reversal", -20000, 14)]
    right += [_row(R, "refund", -20000, 14), _row(R, "credit", 20000, 14)]
    pipeline = global_pipeline()
    result = pipeline.run(left, right, CFG)
    assert result == pipeline.run(left[::-1], right[::-1], CFG)
    assert {(d.left_ids, d.right_ids) for d in result.confirmed} == {
        (("sale",), ("credit",)),
        (("reversal",), ("refund",)),
    }
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.COMPETING_HYPOTHESES
    assert len(case.hypotheses) == count
    assert not result.unmatched


def test_tie_epsilon_is_inclusive_for_real_date_costs() -> None:
    left = [_row(L, "a", 7500), _row(L, "b", 7500, 1)]
    right = [_row(R, "a", 7500)]
    pipeline = global_pipeline()
    cfg = replace(CFG, tolerance=TolerancePolicy(tie_epsilon=10))
    (case,) = pipeline.run(left, right, cfg).ambiguous
    assert case.kind is AmbiguityKind.TIE_WITHIN_EPSILON
    assert [h.cost_units for h in case.hypotheses] == [0, 10]
    cfg = replace(CFG, tolerance=TolerancePolicy(tie_epsilon=9))
    assert pipeline.run(left, right, cfg).confirmed[0].left_ids == ("a",)


def test_cost_policy_reaches_all_stages_and_audit() -> None:
    policy = PairwiseCostPolicy(
        unmatched_record_cost=20, residual_weight=3, date_day_weight=7, fee_rule_penalty=2
    )
    pipeline = global_pipeline(policy=policy)
    cfg = replace(
        CFG,
        fee_rules=(FeeRule("flat", fixed_minor=10),),
        tolerance=TolerancePolicy(max_residual_minor=1),
    )
    left = [_row(L, "p", 1000), _row(L, "x", 600, 14), _row(L, "y", 400, 14)]
    right = [_row(R, "p", 989, 2), _row(R, "batch", 979, 16)]
    result = pipeline.run(left, right, cfg)
    assert [d.cost_units for d in result.confirmed] == [19, 19]
    assert policy.fingerprint() in result.audit.engine_version
    cheap = replace(policy, unmatched_record_cost=7)
    result = global_pipeline(policy=cheap).run(left, right, cfg)
    assert [d.left_ids for d in result.confirmed] == [("x", "y")]
    assert len(result.unmatched) == 2
    assert cheap.fingerprint() in result.audit.engine_version
    with pytest.raises(ValueError, match="Conflicting"):
        global_pipeline(PairwiseCandidateGenerator(policy), policy=cheap)


def test_dense_component_size_and_fee_enumeration_consume_limits() -> None:
    pipeline = global_pipeline()
    left = [_row(L, str(i), 7500) for i in range(1000)]
    right = [_row(R, str(i), 7500) for i in range(1000)]
    dense = pipeline.run(left, right, CFG)
    assert dense.metrics.budget_exceeded_cases == 1
    assert dense.metrics.left_ambiguous == dense.metrics.right_ambiguous == 1000
    assert not dense.confirmed and not dense.unmatched
    cfg = replace(
        CFG,
        budgets=ResourceBudgets(max_search_nodes=20),
        fee_rules=tuple(FeeRule(str(i), fixed_minor=i + 1) for i in range(100)),
    )
    result = pipeline.run(left[:1], right[:1], cfg)
    assert result.metrics.budget_exceeded_cases == 1
    assert not result.confirmed and not result.unmatched


def test_shared_budget_and_clock_throw_away_partial_results() -> None:
    left = [_row(L, "a", 10000), _row(L, "b", 6000), _row(L, "c", 4000)]
    right = [_row(R, "r", 10000)]
    pipeline = global_pipeline(clock_ns=lambda: 0)
    for limit in (1, 5, 15, 25):
        cfg = replace(CFG, budgets=ResourceBudgets(max_search_nodes=limit))
        result = pipeline.run(left, right, cfg)
        assert not result.confirmed and not result.unmatched
        assert result.metrics.budget_exceeded_cases == 1
        assert not result.ambiguous[0].hypotheses
    assert "resolution" in result.ambiguous[0].reason
    for count in (4, 10, 23):
        ticks = iter([0] * count)
        timeout = global_pipeline(clock_ns=partial(next, ticks, 3_000_000_000)).run(
            left, right, CFG
        )
        assert timeout.metrics.budget_exceeded_cases == 1
        assert not timeout.confirmed and not timeout.unmatched
