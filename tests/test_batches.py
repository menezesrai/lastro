"""Financial constraints and work limits of batch generation in the pipeline."""

from collections.abc import Sequence
from dataclasses import replace
from datetime import date, timedelta

import pytest

from lastro import (
    AmbiguityKind,
    CalendarMode,
    CandidateHypothesis,
    CanonicalRecord,
    CurrencyCode,
    DateWindowPolicy,
    FeeCalculationOrder,
    FeeRule,
    MatchCardinality,
    Money,
    ReconciliationConfig,
    ResourceBudgets,
    RoundingMode,
    Side,
    TolerancePolicy,
)
from lastro.engine.global_pipeline import global_pipeline
from lastro.ports.matching import BlockingComponent
from lastro.security.limits import SearchBudgetTracker


class _NoPairs:
    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> Sequence[CandidateHypothesis]:
        return ()


PIPELINE = global_pipeline(_NoPairs(), clock_ns=lambda: 0)
L, R = Side.LEFT, Side.RIGHT


def _row(
    side: Side, name: str, amount: int, delay: int = 0, currency: str = "BRL"
) -> CanonicalRecord:
    return CanonicalRecord(
        name, side, Money(amount, CurrencyCode(currency)), date(2026, 1, 9) + timedelta(days=delay)
    )


@pytest.mark.parametrize("sign", [1, -1])
@pytest.mark.parametrize("gross_side", [L, R])
@pytest.mark.parametrize(
    ("order", "net"),
    [(FeeCalculationOrder.BEFORE_SUM, 6582), (FeeCalculationOrder.AFTER_SUM, 6583)],
)
def test_fee_rounding_and_gross_side(
    sign: int, gross_side: Side, order: FeeCalculationOrder, net: int
) -> None:
    net_side = R if gross_side is L else L
    parts = [_row(gross_side, name, 3333 * sign) for name in ("a", "b")]
    anchor = [_row(net_side, "total", net * sign)]
    left, right = (parts, anchor) if gross_side is L else (anchor, parts)
    config = ReconciliationConfig(
        fee_rules=(FeeRule("gateway", rate_bps=125),),
        fee_calculation_order=order,
        rounding_mode=RoundingMode.HALF_UP,
    )
    (decision,) = PIPELINE.run(left, right, config).confirmed
    assert decision.cardinality is (
        MatchCardinality.MANY_TO_ONE if gross_side is L else MatchCardinality.ONE_TO_MANY
    )
    assert decision.cost_units == 5
    assert decision.explanation.fee_rule_name == "gateway"
    assert decision.explanation.fee_minor == (6666 - net) * sign * (1 if gross_side is L else -1)
    assert decision.explanation.residual_minor == 0
    other = (
        FeeCalculationOrder.BEFORE_SUM
        if order is FeeCalculationOrder.AFTER_SUM
        else FeeCalculationOrder.AFTER_SUM
    )
    for cfg in (replace(config, fee_rules=()), replace(config, fee_calculation_order=other)):
        assert len(PIPELINE.run(left, right, cfg).unmatched) == 3


def test_parallel_fee_explanations_stay_distinct() -> None:
    config = ReconciliationConfig(
        fee_rules=(FeeRule("A", fixed_minor=1), FeeRule("B", fixed_minor=1))
    )
    left, right = [_row(L, "a", 500), _row(L, "b", 500)], [_row(R, "r", 998)]
    result = PIPELINE.run(left, right, config)
    assert not result.confirmed and not result.unmatched
    (case,) = result.ambiguous
    assert {h.explanation.fee_rule_name for h in case.hypotheses} == {"A", "B"}


def test_asymmetric_window_applies_to_every_part_and_cost_uses_max_delay() -> None:
    left = [_row(L, "a", 10001)]
    right = [_row(R, "b", 6000, 3), _row(R, "c", 4000, -1)]
    cfg = ReconciliationConfig(tolerance=TolerancePolicy(max_residual_minor=1))
    (decision,) = PIPELINE.run(left, right, cfg).confirmed
    assert decision.cost_units == 130 and decision.explanation.residual_minor == 1
    tighter = replace(cfg, window=DateWindowPolicy(0, 3))
    assert len(PIPELINE.run(left, right, tighter).unmatched) == 3
    business = replace(cfg, window=DateWindowPolicy(1, 1, CalendarMode.BUSINESS_DAYS))
    assert PIPELINE.run(left, right, business).confirmed[0].cost_units == 110


@pytest.mark.parametrize(
    "other",
    [
        _row(L, "b", -4000),
        _row(L, "b", 4000, currency="USD"),
        _row(L, "b", 4000, 2),
        _row(L, "b", 4000, -4),
    ],
)
def test_ineligible_part_never_completes_a_batch(other: CanonicalRecord) -> None:
    total = 2000 if other.money.amount_minor < 0 else 10000
    result = PIPELINE.run(
        [_row(L, "a", 6000), other], [_row(R, "r", total)], ReconciliationConfig()
    )
    assert len(result.unmatched) == 3


def test_size_cap_and_work_limit_apply_before_materializing_combinations() -> None:
    left = [_row(L, str(i), 500) for i in range(3)]
    right = [_row(R, "r", 1500)]
    cfg = ReconciliationConfig(budgets=ResourceBudgets(max_group_size=2))
    assert len(PIPELINE.run(left, right, cfg).unmatched) == 4
    assert PIPELINE.run(left, right, ReconciliationConfig()).confirmed
    dense = [_row(L, str(i), 500) for i in range(100)]
    for limit in (5, 150):
        cfg = ReconciliationConfig(budgets=ResourceBudgets(max_search_nodes=limit))
        result = PIPELINE.run(dense, right, cfg)
        assert not result.confirmed and not result.unmatched
        (case,) = result.ambiguous
        assert case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
        assert not case.hypotheses and len(case.left_ids) == 100
