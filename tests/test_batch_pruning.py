"""Check the full batch candidate multiset before arbitration, on synthetic BRL rows."""

from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from datetime import date
from itertools import combinations

import pytest

from lastro import (
    AmbiguityKind,
    AmountExplanation,
    CandidateHypothesis,
    CanonicalRecord,
    CurrencyCode,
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
from lastro.engine.batches import BatchCandidateGenerator
from lastro.engine.global_pipeline import global_pipeline
from lastro.ports.matching import BlockingComponent
from lastro.security.limits import SearchBudgetTracker

BRL = CurrencyCode("BRL")
MDR = FeeRule("mdr", rate_bps=279)
Rows = tuple[CanonicalRecord, ...]


def _rows(side: Side, amounts: tuple[int, ...]) -> Rows:
    return tuple(
        CanonicalRecord(f"{side}{i:02d}", side, Money(x, BRL), date(2026, 1, 9))
        for i, x in enumerate(amounts)
    )


def _budget(cfg: ReconciliationConfig) -> SearchBudgetTracker:
    return SearchBudgetTracker(
        max_nodes=cfg.budgets.max_search_nodes, timeout_ms=cfg.budgets.component_timeout_ms
    )


def _fee(rows: Rows, rule: FeeRule, cfg: ReconciliationConfig) -> int:
    amounts = [r.money.amount_minor for r in rows]
    if cfg.fee_calculation_order is FeeCalculationOrder.AFTER_SUM:
        amounts = [sum(amounts)]
    total = 0
    for amount in amounts:
        units, remainder = divmod(abs(amount) * rule.rate_bps, rule.bps_scale)
        if cfg.rounding_mode is RoundingMode.CEILING:
            units += int(remainder > 0)
        elif cfg.rounding_mode is RoundingMode.HALF_UP:
            units += int(2 * remainder >= rule.bps_scale)
        elif cfg.rounding_mode is RoundingMode.HALF_EVEN:
            tie = 2 * remainder == rule.bps_scale
            units += int(2 * remainder > rule.bps_scale or (tie and units % 2 == 1))
        fee = max(rule.min_fee_minor or 0, units + rule.fixed_minor)
        if rule.max_fee_minor is not None:
            fee = min(fee, rule.max_fee_minor)
        total += fee if amount >= 0 else -fee
    return total


def _explanations(
    left: Rows, right: Rows, cfg: ReconciliationConfig
) -> Iterator[AmountExplanation]:
    lhs = sum(r.money.amount_minor for r in left)
    rhs = sum(r.money.amount_minor for r in right)
    fees: set[tuple[str | None, int]] = {(None, 0)}
    for rule in cfg.fee_rules:
        fees.add((rule.name, _fee(left, rule, cfg)))
        fees.add((rule.name, -_fee(right, rule, cfg)))
    for name, fee in fees:
        residual = lhs - rhs - fee
        if abs(residual) <= cfg.tolerance.max_residual_minor:
            yield AmountExplanation(BRL, lhs, rhs, fee, residual_minor=residual, fee_rule_name=name)


def _enumerate(
    component: BlockingComponent, cfg: ReconciliationConfig
) -> Iterator[CandidateHypothesis]:
    # All fixtures share one date and currency. Enumerate every allowed size
    # without inspecting amounts until the complete subset has been chosen.
    for anchors, parts, kind in (
        (component.left_records, component.right_records, MatchCardinality.ONE_TO_MANY),
        (component.right_records, component.left_records, MatchCardinality.MANY_TO_ONE),
    ):
        for anchor in anchors:
            for size in range(2, cfg.budgets.max_group_size + 1):
                for subset in combinations(parts, size):
                    values = [r.money.amount_minor for r in (anchor, *subset)]
                    if len({(x > 0) - (x < 0) for x in values}) != 1:
                        continue
                    left, right = (
                        ((anchor,), subset) if anchor.side is Side.LEFT else (subset, (anchor,))
                    )
                    for exp in _explanations(left, right, cfg):
                        yield CandidateHypothesis(
                            tuple(sorted(r.record_id for r in left)),
                            tuple(sorted(r.record_id for r in right)),
                            kind,
                            "batch_fee" if exp.fee_rule_name else "batch_sum",
                            abs(exp.residual_minor) * 100 + (5 if exp.fee_rule_name else 0),
                            exp,
                            ("same_sign", "booking_date_in_window", "max_day_distance=0"),
                        )


@pytest.mark.parametrize("rounding", list(RoundingMode))
@pytest.mark.parametrize("order", list(FeeCalculationOrder))
@pytest.mark.parametrize("sign", [1, -1])
@pytest.mark.parametrize(
    ("left", "right", "tolerance", "size", "rules"),
    [
        ((1, 2, 3, 4, 8), (2, 3, 4, 5, 7), 1, 3, ()),
        ((0, 0, 0, 1, -1), (0, 0, 0, 2, -2), 2, 2, (FeeRule("flat", fixed_minor=1),)),
        (
            (1, 3, 5, 6, 11),
            (1, 2, 5, 7, 9),
            0,
            4,
            (
                FeeRule("half", rate_bps=1, bps_scale=2),
                FeeRule("fixed", fixed_minor=2),
                FeeRule("same", fixed_minor=2),
                FeeRule("free"),
            ),
        ),
        (
            (1, 2, 7, 9, 14),
            (2, 3, 4, 5, 8),
            1,
            3,
            (
                FeeRule("capped", rate_bps=15_000, fixed_minor=1, max_fee_minor=6),
                FeeRule("floor", rate_bps=3000, min_fee_minor=2, max_fee_minor=4),
            ),
        ),
        ((3333, 3333, 6583), (6582, 6583, 3333, 3333), 0, 2, (FeeRule("rate", 125),)),
    ],
)
def test_all_hypotheses_match_exhaustive_enumeration(
    left: tuple[int, ...],
    right: tuple[int, ...],
    tolerance: int,
    size: int,
    rules: tuple[FeeRule, ...],
    sign: int,
    order: FeeCalculationOrder,
    rounding: RoundingMode,
) -> None:
    cfg = ReconciliationConfig(
        tolerance=TolerancePolicy(max_residual_minor=tolerance),
        budgets=ResourceBudgets(max_group_size=size),
        fee_rules=rules,
        fee_calculation_order=order,
        rounding_mode=rounding,
    )
    lhs = _rows(Side.LEFT, tuple(sign * x for x in left))
    rhs = _rows(Side.RIGHT, tuple(sign * x for x in right))
    component = BlockingComponent("small", lhs, rhs)
    expected = Counter(_enumerate(component, cfg))
    for case in (component, BlockingComponent("reversed", lhs[::-1], rhs[::-1])):
        budget = _budget(cfg)
        actual = BatchCandidateGenerator().generate(case, cfg, budget)
        assert not budget.is_interrupted()
        assert Counter(actual) == expected


@pytest.mark.parametrize(
    ("count", "base", "step", "rules"),
    [
        (9, 10_000, 1000, (MDR,)),
        (17, 10_000, 100, ()),
        # A sum of 2..6 parts cannot be 1 modulo 10_000.
        (17, 10_001, 10_000, ()),
    ],
)
def test_distinct_pairs_finish_with_default_budget(
    count: int, base: int, step: int, rules: tuple[FeeRule, ...]
) -> None:
    cfg = ReconciliationConfig(fee_rules=rules)
    gross = tuple(base + i * step for i in range(count))
    net = tuple(x - MDR.compute_fee_minor(x) for x in gross) if rules else gross
    left, right = _rows(Side.LEFT, gross), _rows(Side.RIGHT, net)
    result = global_pipeline().run(left, right, cfg)
    assert not result.ambiguous and not result.unmatched
    assert {(d.left_ids, d.right_ids) for d in result.confirmed} == {
        ((lhs.record_id,), (rhs.record_id,)) for lhs, rhs in zip(left, right, strict=True)
    }
    assert all(d.explanation.fee_rule_name == ("mdr" if rules else None) for d in result.confirmed)


def test_competing_batches_survive_pruning_in_both_directions() -> None:
    amounts = tuple(10_000 + i * 1000 for i in range(17))
    left, right = _rows(Side.LEFT, amounts), _rows(Side.RIGHT, amounts)
    cfg = ReconciliationConfig()
    budget = _budget(cfg)
    actual = BatchCandidateGenerator().generate(
        BlockingComponent("dense", left, right), cfg, budget
    )
    assert not budget.is_interrupted()
    expected: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
    for i, j in combinations(range(17), 2):
        k = 10 + i + j
        if k < 17:
            expected.add(((left[i].record_id, left[j].record_id), (right[k].record_id,)))
            expected.add(((left[k].record_id,), (right[i].record_id, right[j].record_id)))
    assert len(actual) == 24
    assert {(h.left_ids, h.right_ids) for h in actual} == expected


def test_late_budget_interruption_discards_every_batch() -> None:
    cfg = ReconciliationConfig(fee_rules=(FeeRule("fixed", fixed_minor=1),))
    left, right = _rows(Side.LEFT, (1, 2, 3, 4, 5)), _rows(Side.RIGHT, (3, 5, 7))
    component = BlockingComponent("limited", left, right)
    budget = _budget(cfg)
    generator = BatchCandidateGenerator()
    assert len(generator.generate(component, cfg, budget)) > 1
    limited = replace(cfg, budgets=ResourceBudgets(max_search_nodes=budget.nodes_visited - 1))
    short = _budget(limited)
    assert not generator.generate(component, limited, short)
    assert short.interruption_reason() == "node_limit"
    result = global_pipeline().run(left, right, limited)
    assert not result.confirmed and not result.unmatched
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED and not case.hypotheses
