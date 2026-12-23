"""Differential checks on ordered hypotheses, before and after business arbitration."""

from dataclasses import replace
from datetime import date
from itertools import product

from hypothesis import given, settings
from hypothesis import strategies as st

from lastro import (
    AmbiguityKind,
    AmountExplanation,
    CandidateHypothesis,
    CanonicalRecord,
    CurrencyCode,
    FeeRule,
    MatchCardinality,
    Money,
    ReconciliationConfig,
    Side,
    TolerancePolicy,
)
from lastro.bench.oracle import exhaustive_oracle
from lastro.engine.global_resolution import GlobalResolver, optimize
from lastro.ports.matching import BlockingComponent, ComponentResolution
from lastro.security.limits import SearchBudgetTracker

_BRL = CurrencyCode("BRL")
_Edge = tuple[str, str, int]


def _component(left: str, right: str) -> BlockingComponent:
    def rows(ids: str, side: Side) -> tuple[CanonicalRecord, ...]:
        return tuple(CanonicalRecord(rid, side, Money(100, _BRL), date(2026, 1, 5)) for rid in ids)

    return BlockingComponent("synthetic", rows(left, Side.LEFT), rows(right, Side.RIGHT))


def _candidates(edges: list[_Edge]) -> list[CandidateHypothesis]:
    result = []
    for i, (left, right, cost) in enumerate(edges):
        kind = MatchCardinality.ONE_TO_ONE
        if len(left) > 1:
            kind = MatchCardinality.MANY_TO_ONE
        if len(right) > 1:
            kind = MatchCardinality.ONE_TO_MANY
        lhs, rhs = 100 * len(left), 100 * len(right)
        result.append(
            CandidateHypothesis(
                tuple(left),
                tuple(right),
                kind,
                f"rule-{i}",
                cost,
                AmountExplanation(_BRL, lhs, rhs, residual_minor=lhs - rhs),
            )
        )
    return result


def _budget() -> SearchBudgetTracker:
    return SearchBudgetTracker(max_nodes=50_000, timeout_ms=2000, clock_ns=lambda: 0)


def _compare(
    component: BlockingComponent, candidates: list[CandidateHypothesis], epsilon: int
) -> ComponentResolution:
    config = ReconciliationConfig(
        tolerance=TolerancePolicy(max_residual_minor=500, tie_epsilon=epsilon),
        fee_rules=(FeeRule("flat", fixed_minor=1),),
    )
    expected = exhaustive_oracle(
        [r.record_id for r in component.left_records],
        [r.record_id for r in component.right_records],
        candidates,
        unmatched_record_cost=10_000,
        tie_epsilon=epsilon,
    )
    actual = optimize(component, candidates, config, _budget())
    assert actual.optimal_cost == expected.optimal_cost
    assert actual.possible_indices == expected.possible_indices
    assert actual.required_indices == expected.required_indices
    assert actual.certain_unmatched_left_ids == expected.certain_unmatched_left_ids
    assert actual.certain_unmatched_right_ids == expected.certain_unmatched_right_ids
    assert (actual.required_indices == actual.possible_indices) == (expected.solution_count == 1)

    result = GlobalResolver().resolve(component, candidates, config, _budget())
    confirmed = {d.rule_name for d in result.confirmed}
    reviewed = {h.rule_name for case in result.ambiguous for h in case.hypotheses}
    required = {candidates[i].rule_name for i in expected.required_indices}
    possible = {candidates[i].rule_name for i in expected.possible_indices}
    extra = {candidates[i].rule_name for i in actual.coverage_rivals}
    assert confirmed <= required
    assert not confirmed & reviewed
    assert confirmed | reviewed == possible | extra
    assert set(result.unmatched_left_ids) <= expected.certain_unmatched_left_ids
    assert set(result.unmatched_right_ids) <= expected.certain_unmatched_right_ids
    if not extra:
        assert confirmed == required
        assert set(result.unmatched_left_ids) == expected.certain_unmatched_left_ids
        assert set(result.unmatched_right_ids) == expected.certain_unmatched_right_ids
    return result


_GROUPS = ("0", "1", "2", "3", "01", "02", "12", "23", "013")
_SHAPES = [(a, b) for a, b in product(_GROUPS, repeat=2) if min(len(a), len(b)) == 1]
_COSTS = (0, 1, 5, 10, 19_999, 20_000, 20_001, 29_999, 30_000, 30_001, 40_005)


@settings(max_examples=160, derandomize=True, deadline=None)
@given(
    st.lists(st.tuples(st.sampled_from(_SHAPES), st.sampled_from(_COSTS)), max_size=10),
    st.sampled_from((0, 1, 5, 10, 10_000, 30_000)),
)
def test_mixed_small_instances_match_the_oracle_in_both_orders(
    choices: list[tuple[tuple[str, str], int]], epsilon: int
) -> None:
    candidates = _candidates([(a, b, cost) for (a, b), cost in choices])
    forward = _compare(_component("01234", "01234"), candidates, epsilon)
    backward = _compare(_component("43210", "43210"), candidates[::-1], epsilon)
    assert {d.rule_name for d in forward.confirmed} == {d.rule_name for d in backward.confirmed}
    assert {h for c in forward.ambiguous for h in c.hypotheses} == {
        h for c in backward.ambiguous for h in c.hypotheses
    }


def test_sixteen_parallel_and_crossed_choices_with_reused_ids() -> None:
    candidates = _candidates([(a, b, 0) for a, b in product("0123", repeat=2)])
    result = _compare(_component("0123", "0123"), candidates, 0)
    assert not result.confirmed
    assert len(result.ambiguous[0].hypotheses) == 16


def test_parallel_explanations_and_tie_with_abstention() -> None:
    candidates = _candidates([("0", "0", 5), ("0", "0", 10), ("1", "1", 20_005)])
    candidates[1] = replace(
        candidates[1],
        explanation=AmountExplanation(
            _BRL, 100, 100, fee_minor=1, residual_minor=-1, fee_rule_name="flat"
        ),
    )
    component = _component("012", "012")
    result = _compare(component, candidates, 5)
    assert not result.confirmed and len(result.ambiguous) == 2
    assert len(_compare(component, candidates, 4).confirmed) == 1


def test_coverage_cannot_overrule_an_equally_supported_pair_or_smaller_batch() -> None:
    candidates = _candidates([("0", "0", 0), ("12", "0", 0), ("345", "0", 0), ("6", "1", 1)])
    component = _component("0123456", "01")
    raw = optimize(component, candidates, ReconciliationConfig(), _budget())
    assert raw.required_indices == {2, 3} and raw.coverage_rivals == {0, 1}
    result = _compare(component, candidates, 0)
    assert [d.rule_name for d in result.confirmed] == ["rule-3"]
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.COMPETING_HYPOTHESES
    assert case.hypotheses == tuple(candidates[:3])


def test_independent_second_match_protects_the_global_choice() -> None:
    # The rejected pair needs the row of the other required match. It cannot
    # replace the batch by simply changing the number of unmatched rows.
    candidates = _candidates([("0", "0", 0), ("12", "0", 0), ("0", "1", 0)])
    result = _compare(_component("012", "01"), candidates, 0)
    assert {d.rule_name for d in result.confirmed} == {"rule-1", "rule-2"}


def test_connected_three_batch_exchange_spends_epsilon_only_once() -> None:
    component = _component("01234567", "abcd")
    edges = [
        ("01", "a", 10),
        ("23", "b", 10),
        ("45", "c", 10),
        ("0", "b", 11),
        ("2", "c", 11),
        ("4", "a", 11),
        ("6", "d", 0),
        ("6", "a", 0),  # A bridge to another match that must remain intact.
    ]
    candidates = _candidates(edges)
    for order in (candidates, candidates[::-1]):
        strict = _compare(component, order, 2)
        assert len(strict.confirmed) == 4 and not strict.ambiguous
        inclusive = _compare(component, order, 3)
        (decision,) = inclusive.confirmed
        assert decision.rule_name == "rule-6"
        assert inclusive.unmatched_left_ids == ("7",)
        (case,) = inclusive.ambiguous
        assert case.kind is AmbiguityKind.COMPETING_HYPOTHESES
        assert set(case.hypotheses) == set(candidates[:6])
