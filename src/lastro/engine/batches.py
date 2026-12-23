"""Bounded N:1 and 1:N hypotheses. The single record is the date anchor."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from itertools import combinations

from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import AmountExplanation, CandidateHypothesis, MatchCardinality
from lastro.domain.invariants import _expected_fee_values_for_rule
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.exact import _day, _in_window, _partition
from lastro.engine.pairwise import DEFAULT_COST_POLICY, PairwiseCostPolicy, compute_pair_cost
from lastro.ports.matching import BlockingComponent
from lastro.security.limits import SearchBudgetTracker


def _fees(
    left: tuple[CanonicalRecord, ...],
    right: tuple[CanonicalRecord, ...],
    config: ReconciliationConfig,
    budget: SearchBudgetTracker,
) -> Iterator[tuple[str | None, int]]:
    yield None, 0
    for rule in config.fee_rules:
        if not budget.consume_node(len(left) + len(right)):
            return
        # A positive sale and its reversal use opposite signed fees. Either
        # source may be gross. Reuse the accounting convention of the domain.
        fees = _expected_fee_values_for_rule(
            left, right, rule, config.fee_calculation_order, config.rounding_mode
        )
        for fee in dict.fromkeys(fees):
            yield rule.name, fee


def _propose(
    anchor: CanonicalRecord,
    parts: tuple[CanonicalRecord, ...],
    config: ReconciliationConfig,
    budget: SearchBudgetTracker,
    policy: PairwiseCostPolicy,
) -> Iterator[CandidateHypothesis]:
    left: tuple[CanonicalRecord, ...]
    right: tuple[CanonicalRecord, ...]
    if anchor.side is Side.LEFT:
        left, right = (anchor,), parts
        cardinality = MatchCardinality.ONE_TO_MANY
    else:
        left, right = parts, (anchor,)
        cardinality = MatchCardinality.MANY_TO_ONE
    lhs = sum(r.money.amount_minor for r in left)
    rhs = sum(r.money.amount_minor for r in right)
    anchor_day = _day(anchor, config.window)
    # Use the worst part once. With neutral text this is the largest delay.
    days = max(abs(_day(part, config.window) - anchor_day) for part in parts)
    distance_cost = max(
        compute_pair_cost(anchor, part, residual_minor=0, window=config.window, policy=policy)
        for part in parts
    )
    for name, fee in _fees(left, right, config, budget):
        residual = lhs - rhs - fee
        if abs(residual) > config.tolerance.max_residual_minor:
            continue
        cost = abs(residual) * policy.residual_weight + distance_cost
        if name is not None:
            cost += policy.fee_rule_penalty
        yield CandidateHypothesis(
            left_ids=tuple(r.record_id for r in left),
            right_ids=tuple(r.record_id for r in right),
            cardinality=cardinality,
            rule_name="batch_fee" if name is not None else "batch_sum",
            cost_units=cost,
            explanation=AmountExplanation(
                anchor.money.currency, lhs, rhs, fee, residual_minor=residual, fee_rule_name=name
            ),
            evidence=("same_sign", "booking_date_in_window", f"max_day_distance={days}"),
        )


@dataclass(frozen=True)
class BatchCandidateGenerator:
    """Enumerate only within the configured group size and shared search budget."""

    policy: PairwiseCostPolicy = DEFAULT_COST_POLICY

    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> Sequence[CandidateHypothesis]:
        result: list[CandidateHypothesis] = []
        for anchors, parts in (
            (component.left_records, component.right_records),
            (component.right_records, component.left_records),
        ):
            if len(parts) < 2:
                continue
            for anchor in anchors:
                pool: list[CanonicalRecord] = []
                limit = abs(anchor.money.amount_minor) + config.tolerance.max_residual_minor
                for part in parts:
                    if not budget.consume_node():
                        return ()
                    if _partition(anchor) != _partition(part):
                        continue
                    if not config.fee_rules and abs(part.money.amount_minor) > limit:
                        continue
                    left, right = (anchor, part) if anchor.side is Side.LEFT else (part, anchor)
                    if _in_window(left, right, config.window):
                        pool.append(part)
                pool.sort(key=lambda r: (abs(r.money.amount_minor), r.record_id))
                minimum = abs(anchor.money.amount_minor) - config.tolerance.max_residual_minor
                for size in range(2, min(len(pool), config.budgets.max_group_size) + 1):
                    if not budget.consume_node(size):
                        return ()
                    if not config.fee_rules and (
                        sum(abs(r.money.amount_minor) for r in pool[:size]) > limit
                    ):
                        break
                    if not config.fee_rules and (
                        sum(abs(r.money.amount_minor) for r in pool[-size:]) < minimum
                    ):
                        continue
                    for subset in combinations(pool, size):
                        if not budget.consume_node(size):
                            return ()
                        ordered = tuple(sorted(subset, key=lambda r: r.record_id))
                        result.extend(_propose(anchor, ordered, config, budget, self.policy))
                        if budget.is_interrupted():
                            return ()
        return result
