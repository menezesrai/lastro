"""Bounded N:1 and 1:N hypotheses. The single record is the date anchor."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from itertools import accumulate

from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import AmountExplanation, CandidateHypothesis, MatchCardinality
from lastro.domain.invariants import _compute_side_fee, _expected_fee_values_for_rule
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.exact import _partition
from lastro.engine.pairwise import (
    _DESCRIPTION_MISMATCH_SCALE,
    DEFAULT_COST_POLICY,
    PairwiseCostPolicy,
    _record_tokens,
    description_mismatch_score,
)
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
    # Use the worst date delay once, and average integer textual mismatch per item when enabled.
    days = max(
        abs(config.window.day_distance(anchor.booking_date, part.booking_date)) for part in parts
    )
    date_cost = days * policy.date_day_weight
    desc_cost = 0
    has_tokens = False
    if policy.description_mismatch_weight > 0:
        anchor_tokens = _record_tokens(anchor)
        part_tokens = tuple(_record_tokens(part) for part in parts)
        has_tokens = bool(anchor_tokens) or any(bool(tokens) for tokens in part_tokens)
        desc_cost = (
            sum(
                (
                    description_mismatch_score(tokens, anchor_tokens)
                    * policy.description_mismatch_weight
                )
                // _DESCRIPTION_MISMATCH_SCALE
                for tokens in part_tokens
            )
            // len(parts)
        )
    evidence: tuple[str, ...] = (
        "same_sign",
        "booking_date_in_window",
        f"max_day_distance={days}",
    )
    if policy.description_mismatch_weight > 0 and has_tokens:
        evidence = (*evidence, "description_scored")
    for name, fee in _fees(left, right, config, budget):
        residual = lhs - rhs - fee
        if abs(residual) > config.tolerance.max_residual_minor:
            continue
        cost = abs(residual) * policy.residual_weight + date_cost + desc_cost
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
            evidence=evidence,
        )


def _fee_can_bridge(
    gross: tuple[CanonicalRecord, ...],
    minimum_fee: int,
    maximum_fee: int | None,
    config: ReconciliationConfig,
    budget: SearchBudgetTracker,
) -> bool:
    for rule in config.fee_rules:
        if not budget.consume_node(len(gross)):
            return False
        fee = abs(
            _compute_side_fee(gross, rule, config.fee_calculation_order, config.rounding_mode)
        )
        if fee >= minimum_fee and (maximum_fee is None or fee <= maximum_fee):
            return True
    return False


def _subsets(
    anchor: CanonicalRecord,
    pool: list[CanonicalRecord],
    config: ReconciliationConfig,
    budget: SearchBudgetTracker,
) -> Iterator[tuple[CanonicalRecord, ...]]:
    if len(pool) < 2:
        return
    # All records have the same sign, so magnitudes preserve absolute residuals.
    target = abs(anchor.money.amount_minor)
    slack = config.tolerance.max_residual_minor
    lower, upper = target - slack, target + slack
    if not config.fee_rules:
        if not budget.consume_node(2):
            return
        if abs(pool[0].money.amount_minor) + abs(pool[1].money.amount_minor) > upper:
            return
    if not budget.consume_node(len(pool)):
        return
    prefix = list(accumulate((abs(r.money.amount_minor) for r in pool), initial=0))
    for size in range(2, min(len(pool), config.budgets.max_group_size) + 1):
        # Choose or skip the largest remaining part. The prefix sums give
        # exact extremes for filling the remaining slots from pool[:stop].
        stack: list[tuple[int, tuple[CanonicalRecord, ...], int]] = [(len(pool), (), 0)]
        while stack:
            if not budget.consume_node():
                return
            stop, chosen, total = stack.pop()
            needed = size - len(chosen)
            minimum = total + prefix[needed]
            maximum = total + prefix[stop] - prefix[stop - needed]
            # Outside the tolerance band only the larger side can pay a fee.
            if maximum < lower:
                possible = _fee_can_bridge(
                    (anchor,), lower - maximum, upper - minimum, config, budget
                )
            elif minimum > upper:
                if not config.fee_rules:
                    continue
                # Fees are monotone in each gross amount, even with rounding
                # and caps. Net need not be. The largest completion gives an
                # upper fee bound for every completion, before or after sum.
                if not budget.consume_node(size):
                    return
                largest = chosen + tuple(pool[stop - needed : stop])
                possible = _fee_can_bridge(largest, minimum - upper, None, config, budget)
            else:
                possible = True
            if not possible:
                if budget.is_interrupted():
                    return
                continue
            if needed == 0 or needed == stop:
                if not budget.consume_node(size):
                    return
                yield chosen + tuple(pool[:needed])
                continue
            if not budget.consume_node(len(chosen) + 1):
                return
            part = pool[stop - 1]
            stack.append((stop - 1, chosen, total))
            stack.append((stop - 1, (*chosen, part), total + abs(part.money.amount_minor)))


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
                    if config.window.in_window(left.booking_date, right.booking_date):
                        pool.append(part)
                pool.sort(key=lambda r: (abs(r.money.amount_minor), r.record_id))
                for subset in _subsets(anchor, pool, config, budget):
                    ordered = tuple(sorted(subset, key=lambda r: r.record_id))
                    result.extend(_propose(anchor, ordered, config, budget, self.policy))
                    if budget.is_interrupted():
                        return ()
                if budget.is_interrupted():
                    return ()
        return result
