"""Global arbitration through the real pipeline, with injected synthetic pair costs."""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import date

import pytest

from lastro import (
    AmbiguityKind,
    AmountExplanation,
    CandidateHypothesis,
    CanonicalRecord,
    CurrencyCode,
    MatchCardinality,
    Money,
    ReconciliationConfig,
    ResourceBudgets,
    Side,
    TolerancePolicy,
)
from lastro.engine.global_pipeline import global_pipeline
from lastro.ports.matching import BlockingComponent
from lastro.security.limits import SearchBudgetTracker

L, R = Side.LEFT, Side.RIGHT
CONFIG = ReconciliationConfig()


def _rows(side: Side, *amounts: int) -> list[CanonicalRecord]:
    return [
        CanonicalRecord(str(i), side, Money(value, CurrencyCode("BRL")), date(2026, 1, 5))
        for i, value in enumerate(amounts)
    ]


@dataclass
class _Pairs:
    edges: tuple[tuple[int, int, int], ...] = ()

    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> Sequence[CandidateHypothesis]:
        left = {r.record_id: r for r in component.left_records}
        right = {r.record_id: r for r in component.right_records}
        result = []
        for i, j, cost in self.edges:
            if not budget.consume_node():
                return ()
            if str(i) in left and str(j) in right:
                a, b = left[str(i)].money, right[str(j)].money
                assert a == b
                result.append(
                    CandidateHypothesis(
                        (str(i),),
                        (str(j),),
                        MatchCardinality.ONE_TO_ONE,
                        "fixture",
                        cost,
                        AmountExplanation(a.currency, a.amount_minor, b.amount_minor),
                    )
                )
        return result


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(
    ("parts", "anchors", "count"),
    [
        ([10000, 15000, 12000, 13000], [25000], 2),
        ([4000, 6000, 8000, 4000], [10000, 12000], 4),
        ([2000, 3000, 5000, 4100, 5900], [10000], 2),
    ],
)
def test_competing_batches_preserve_all_alternatives(
    reverse: bool, parts: list[int], anchors: list[int], count: int
) -> None:
    if reverse:
        parts, anchors = anchors, parts
    left, right = _rows(L, *parts), _rows(R, *anchors)
    pipeline = global_pipeline(_Pairs())
    result = pipeline.run(left, right, CONFIG)
    assert result == pipeline.run(left[::-1], right[::-1], CONFIG)
    assert not result.confirmed and not result.unmatched
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.COMPETING_HYPOTHESES
    assert len(case.hypotheses) == count


def test_pairs_compete_with_batches_and_all_duplicate_indices_are_visible() -> None:
    pairs = _Pairs(tuple((i, 1, 0) for i in range(4)))
    left, right = _rows(L, *([5000] * 4)), _rows(R, 10000, 5000)
    result = global_pipeline(pairs).run(left, right, CONFIG)
    assert not result.confirmed and not result.unmatched
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.COMPETING_HYPOTHESES
    assert len(case.hypotheses) == 10
    assert result == global_pipeline(_Pairs(pairs.edges[::-1])).run(left[::-1], right[::-1], CONFIG)


@pytest.mark.parametrize(
    ("authority", "excluded", "enabled"),
    [
        (False, False, True),
        (True, False, True),
        (False, True, True),
        (True, True, False),
        (True, True, True),
    ],
)
def test_bilateral_source_contract_is_required_to_skip_batches(
    authority: bool, excluded: bool, enabled: bool
) -> None:
    left, right = _rows(L, 10000, 6000, 4000), _rows(R, 10000)
    left[0] = replace(left[0], strong_key="key")
    right[0] = replace(right[0], strong_key="key")
    pipeline = global_pipeline(
        _Pairs(((0, 0, 0),)),
        strong_keys_authoritative=authority,
        strong_keys_exclude_batches=excluded,
    )
    cfg = replace(CONFIG, enable_strong_key_fast_path=enabled)
    result = pipeline.run(left, right, cfg)
    if authority and excluded and enabled:
        assert result.confirmed[0].left_ids == ("0",)
        assert len(result.unmatched) == 2
    else:
        assert not result.confirmed and not result.unmatched
        (case,) = result.ambiguous
        assert case.kind is AmbiguityKind.COMPETING_HYPOTHESES
        assert {h.left_ids for h in case.hypotheses} == {("0",), ("1", "2")}


@pytest.mark.parametrize("side", [L, R])
def test_duplicate_key_in_different_currency_and_window_disables_shortcut(side: Side) -> None:
    left, right = _rows(L, 7500), _rows(R, 7500)
    left[0] = replace(left[0], strong_key="key")
    right[0] = replace(right[0], strong_key="key")
    (left if side is L else right).append(
        CanonicalRecord(
            "other", side, Money(-7500, CurrencyCode("USD")), date(2026, 5, 1), strong_key="key"
        )
    )
    result = global_pipeline(
        _Pairs(((0, 0, 0),)), strong_keys_authoritative=True, strong_keys_exclude_batches=True
    ).run(left, right, CONFIG)
    assert not result.confirmed and not result.unmatched
    assert result.ambiguous[0].kind is AmbiguityKind.STRONG_KEY_CONFLICT


def test_global_assignment_beats_local_first_choice() -> None:
    pairs = _Pairs(((0, 0, 0), (1, 0, 10), (0, 1, 10), (1, 1, 90)))
    result = global_pipeline(pairs).run(_rows(L, 7500, 7500), _rows(R, 7500, 7500), CONFIG)
    assert [d.right_ids for d in result.confirmed] == [("1",), ("0",)]
    assert all(d.competing_candidates_count == 2 for d in result.confirmed)


def test_global_epsilon_keeps_invariant_group_despite_suboptimal_bridge() -> None:
    pairs = _Pairs(((0, 0, 0), (1, 0, 10), (0, 1, 10), (1, 1, 0), (2, 1, 99), (2, 2, 0)))
    left, right = _rows(L, 7500, 7500, 7500), _rows(R, 7500, 7500, 7500)
    pipeline = global_pipeline(pairs)
    cfg = replace(CONFIG, tolerance=TolerancePolicy(tie_epsilon=20))
    result = pipeline.run(left, right, cfg)
    (decision,) = result.confirmed
    assert decision.left_ids == decision.right_ids == ("2",)
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.TIE_WITHIN_EPSILON
    assert len(case.hypotheses) == 4
    assert (
        len(pipeline.run(left, right, replace(cfg, tolerance=TolerancePolicy(0, 19))).confirmed)
        == 3
    )


@pytest.mark.parametrize("cost", [19999, 20000, 20001])
def test_abstention_price_per_record(cost: int) -> None:
    pipeline = global_pipeline(_Pairs(((0, 0, cost),)))
    result = pipeline.run(_rows(L, 7500), _rows(R, 7500), CONFIG)
    assert bool(result.confirmed) == (cost < 20000)
    assert bool(result.ambiguous) == (cost == 20000)
    assert len(result.unmatched) == (2 if cost > 20000 else 0)


def test_reversals_never_cancel_sales_and_isolated_pairs_stay_confirmed() -> None:
    left = _rows(L, 20000, -20000, 6000, 4000, 10000)
    right = _rows(R, -20000, 10000, 20000)
    result = global_pipeline(_Pairs(((0, 2, 0), (1, 0, 0), (4, 1, 0)))).run(left, right, CONFIG)
    assert {d.explanation.left_total_minor for d in result.confirmed} == {-20000, 20000}
    assert result.ambiguous[0].left_ids == ("2", "3", "4")


def test_budget_covers_candidate_and_resolution_work_and_discards_partial_output() -> None:
    left, right = _rows(L, 10000, 6000, 4000), _rows(R, 10000)
    pairs = _Pairs(((0, 0, 0),))
    pipeline = global_pipeline(pairs, clock_ns=lambda: 0)
    stages = set()
    for limit in range(1, 100):
        cfg = replace(CONFIG, budgets=ResourceBudgets(max_search_nodes=limit))
        result = pipeline.run(left, right, cfg)
        assert not result.confirmed and not result.unmatched
        (case,) = result.ambiguous
        if case.kind is AmbiguityKind.COMPETING_HYPOTHESES:
            break
        assert case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED and not case.hypotheses
        stages.add("resolution" if "resolution" in case.reason else "generation")
    else:
        pytest.fail("Tiny example never completed")
    assert stages == {"generation", "resolution"}


def test_timeout_and_oversized_components_are_isolated() -> None:
    left, right = _rows(L, 10000, 6000, 4000), _rows(R, 10000)
    pairs = _Pairs(((0, 0, 0),))
    ticks = iter([0] * 9)
    result = global_pipeline(pairs, clock_ns=lambda: next(ticks, 3_000_000_000)).run(
        left, right, CONFIG
    )
    assert result.metrics.budget_exceeded_cases == 1
    assert not result.confirmed and not result.unmatched
    assert "timeout" in result.ambiguous[0].reason
    left.append(replace(left[0], record_id="3", booking_date=date(2026, 1, 25)))
    right.append(replace(right[0], record_id="1", booking_date=date(2026, 1, 25)))
    cfg = replace(CONFIG, budgets=ResourceBudgets(max_component_size=3, max_group_size=2))
    result = global_pipeline(_Pairs(((3, 1, 0),))).run(left, right, cfg)
    assert result.metrics.budget_exceeded_cases == 1
    assert not result.unmatched and result.confirmed[0].left_ids == ("3",)
