"""Exact disjoint set packing with an explicit price for every unmatched record."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass

from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
)
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.exact import _by_key, _duplicated, _Groups, _Node, _node, _split
from lastro.engine.pairwise import DEFAULT_COST_POLICY, PairwiseCostPolicy
from lastro.engine.pipeline import _stable_case_id
from lastro.ports.matching import BlockingComponent, ComponentResolution
from lastro.security.limits import SearchBudgetTracker


def _nodes(h: CandidateHypothesis) -> tuple[_Node, ...]:
    return tuple((Side.LEFT, rid) for rid in h.left_ids) + tuple(
        (Side.RIGHT, rid) for rid in h.right_ids
    )


def _charge(budget: SearchBudgetTracker, count: int = 1) -> None:
    if not budget.consume_node(count):
        budget.check_or_raise()


class _Packing:
    """Memoize maximum savings against leaving every row unmatched.

    A state is a mask of available records, qualified by side. Branch on a
    record, either skipping it or taking one incident hypothesis. The stack
    avoids depending on Python's recursion limit for configurable budgets.
    """

    def __init__(
        self,
        hypotheses: list[CandidateHypothesis],
        budget: SearchBudgetTracker,
        unmatched_record_cost: int,
    ):
        self.budget = budget
        self.hypotheses = hypotheses
        self.unmatched_record_cost = unmatched_record_cost
        nodes = [_nodes(h) for h in hypotheses]
        degree = Counter(node for group in nodes for node in group)
        # High degree first keeps stars small. This affects search order only.
        bits = {node: 1 << i for i, (node, _) in enumerate(degree.most_common())}
        self.full = (1 << len(bits)) - 1
        self.masks: list[int] = []
        self.free_masks: list[int] = []
        self.gains: list[int] = []
        self.incident: dict[int, list[int]] = defaultdict(list)
        for i, group in enumerate(nodes):
            _charge(budget, len(group))
            mask = sum(bits[node] for node in group)
            self.masks.append(mask)
            if hypotheses[i].cost_units == 0:
                self.free_masks.append(mask)
            self.gains.append(len(group) * unmatched_record_cost - hypotheses[i].cost_units)
            for node in group:
                self.incident[bits[node]].append(i)
        # Try smaller zero-cost groups first, leaving larger groups available
        # to cover gaps when an individual hypothesis is forced.
        self.free_masks.sort(key=int.bit_count)
        self.memo = {0: 0}

    def best(self, available: int) -> int:
        # A disjoint zero-cost cover attains the absolute savings bound.
        # This certifies only the value. Each alternative still gets its own
        # constrained optimum in possible(). A failed attempt proves nothing.
        if available not in self.memo:
            remaining = available
            for mask in self.free_masks:
                _charge(self.budget)
                if remaining & mask == mask:
                    remaining ^= mask
                    if not remaining:
                        self.memo[available] = available.bit_count() * self.unmatched_record_cost
                        break
        stack: list[tuple[int, list[tuple[int, int]]]] = [(available, [])]
        while stack:
            state, moves = stack.pop()
            if state in self.memo:
                continue
            if moves:
                self.memo[state] = max(gain + self.memo[tail] for tail, gain in moves)
                continue
            bit = state & -state
            _charge(self.budget, 1 + len(self.incident[bit]))
            moves.append((state ^ bit, 0))
            for i in self.incident[bit]:
                mask = self.masks[i]
                if state & mask == mask and self.gains[i] > 0:
                    moves.append((state ^ mask, self.gains[i]))
            stack.append((state, moves))
            stack.extend((tail, []) for tail, _ in moves if tail not in self.memo)
        return self.memo[available]

    def possible(self, epsilon: int) -> set[int]:
        # Constrain each edge in turn. The best completion witnesses whether
        # it occurs in ANY solution within epsilon, including ties with abstention.
        threshold = self.best(self.full) - epsilon
        _charge(self.budget, len(self.masks))
        return {
            i
            for i, mask in enumerate(self.masks)
            if self.gains[i] + self.best(self.full ^ mask) >= threshold
        }

    def coverage_rivals(self, possible: set[int], epsilon: int) -> set[int]:
        if len(possible) == len(self.masks):
            return set()
        batches = [i for i in sorted(possible) if self.masks[i].bit_count() > 2]
        # Each link replaces one supported batch with an overlapping smaller
        # group. A single pair cannot justify dropping two independent matches.
        links: list[tuple[int, int]] = []
        pending: list[tuple[frozenset[int], frozenset[int]]] = []
        targets: set[int] = set()
        for batch in batches:
            large = self.masks[batch]
            for i, small in enumerate(self.masks):
                _charge(self.budget)
                if self.gains[i] < -epsilon or not large & small:
                    continue
                if small.bit_count() < large.bit_count():
                    links.append((batch, i))
                    if i not in possible:
                        targets.add(i)
                        pending.append((frozenset({batch}), frozenset({i})))

        threshold = self.best(self.full) - epsilon
        review: set[int] = set()
        seen = set(pending)
        while pending:
            old, new = pending.pop()
            _charge(self.budget, len(old) + len(new))
            # Both selections are disjoint internally, so addition is union.
            removed = sum(self.masks[j] for j in old)
            added = sum(self.masks[i] for i in new)
            gain = sum(self.gains[j] for j in old)
            if gain + self.best(self.full ^ removed) < threshold:
                continue  # These batches cannot coexist in a supported solution.
            old_cost = sum(self.hypotheses[j].cost_units for j in old)
            new_cost = sum(self.hypotheses[i].cost_units for i in new)
            # Keep the same completion on both sides of the exchange. Apply
            # epsilon once to the whole exchange, not once per replacement.
            if new_cost <= old_cost + epsilon and (
                gain + self.best(self.full & ~(removed | added)) >= threshold
            ):
                review.update(new - possible)
                if len(review) == len(targets):
                    break
            if len(old) == len(batches):
                continue
            for j, i in links:
                _charge(self.budget)
                large, small = self.masks[j], self.masks[i]
                if removed & large or added & small:
                    continue
                # Only connected exchanges can share a cost comparison.
                if not (removed & small or added & large):
                    continue
                _charge(self.budget, len(old) + len(new))
                exchange = (old | {j}, new | {i})
                if exchange not in seen:
                    seen.add(exchange)
                    pending.append(exchange)
        return review


def _connect(groups: _Groups, h: CandidateHypothesis) -> None:
    first, *others = _nodes(h)
    for other in others:
        groups.join(first, other)


@dataclass(frozen=True)
class GlobalOptimum:
    """Indices refer to the original sequence. Coverage rivals are extra reviews."""

    optimal_cost: int
    possible_indices: frozenset[int]
    required_indices: frozenset[int]
    certain_unmatched_left_ids: frozenset[str]
    certain_unmatched_right_ids: frozenset[str]
    coverage_rivals: frozenset[int]


def optimize(
    component: BlockingComponent,
    candidates: Sequence[CandidateHypothesis],
    config: ReconciliationConfig,
    budget: SearchBudgetTracker,
    *,
    policy: PairwiseCostPolicy = DEFAULT_COST_POLICY,
) -> GlobalOptimum:
    """Solve independent candidate components with a single cumulative budget."""
    _charge(budget, max(1, component.size))
    islands = _Groups()
    for candidate in candidates:
        _charge(budget, len(candidate.left_ids) + len(candidate.right_ids))
        _connect(islands, candidate)
    indices: dict[_Node, list[int]] = defaultdict(list)
    for i, h in enumerate(candidates):
        indices[islands.root((Side.LEFT, h.left_ids[0]))].append(i)

    epsilon = config.tolerance.tie_epsilon
    cost = component.size * policy.unmatched_record_cost
    possible: set[int] = set()
    rivals: set[int] = set()
    for positions in indices.values():
        solver = _Packing([candidates[i] for i in positions], budget, policy.unmatched_record_cost)
        cost -= solver.best(solver.full)
        supported = solver.possible(epsilon)
        possible.update(positions[i] for i in supported)
        rivals.update(positions[i] for i in solver.coverage_rivals(supported, epsilon))

    # An isolated supported edge is mandatory iff abstaining alone exceeds
    # epsilon. Any other way to drop it must use a supported overlapping edge.
    degree = Counter(node for i in possible for node in _nodes(candidates[i]))
    required = frozenset(
        i
        for i in possible
        if all(degree[node] == 1 for node in _nodes(candidates[i]))
        and len(_nodes(candidates[i])) * policy.unmatched_record_cost - candidates[i].cost_units
        > epsilon
    )
    return GlobalOptimum(
        cost,
        frozenset(possible),
        required,
        frozenset(r.record_id for r in component.left_records if _node(r) not in degree),
        frozenset(r.record_id for r in component.right_records if _node(r) not in degree),
        frozenset(rivals),
    )


def _decision(h: CandidateHypothesis, competing: int) -> MatchDecision:
    return MatchDecision(
        _stable_case_id("global", h.left_ids, h.right_ids),
        h.left_ids,
        h.right_ids,
        h.cardinality,
        h.rule_name,
        h.cost_units,
        h.explanation,
        h.evidence,
        competing,
    )


def _review(
    members: list[CanonicalRecord],
    alternatives: list[CandidateHypothesis],
    conflict: bool,
) -> AmbiguousCase:
    if conflict:
        kind = AmbiguityKind.STRONG_KEY_CONFLICT
        reason = "Duplicate or conflicting source keys prevent unique attribution."
    elif len(alternatives) > 1 and any(
        h.cardinality is not MatchCardinality.ONE_TO_ONE for h in alternatives
    ):
        kind = AmbiguityKind.COMPETING_HYPOTHESES
        reason = "Competing batch or pair explanations require independent evidence."
    else:
        kind = AmbiguityKind.TIE_WITHIN_EPSILON
        reason = "Alternative assignments or abstention fall within the cost tolerance."
    left, right = _split(members)
    lhs = tuple(r.record_id for r in left)
    rhs = tuple(r.record_id for r in right)
    return AmbiguousCase(
        _stable_case_id("review", lhs, rhs), kind, lhs, rhs, tuple(alternatives), reason
    )


class GlobalResolver:
    """Only mutually exclusive alternatives interact, even in one date window."""

    def __init__(
        self,
        *,
        strong_keys_authoritative: bool = False,
        policy: PairwiseCostPolicy = DEFAULT_COST_POLICY,
    ):
        self.authoritative = strong_keys_authoritative
        self.policy = policy

    def resolve(
        self,
        component: BlockingComponent,
        candidates: Sequence[CandidateHypothesis],
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> ComponentResolution:
        records = (*component.left_records, *component.right_records)
        groups = _Groups()
        conflicts: set[_Node] = set()
        for peers in _by_key(records).values():
            if _duplicated(peers):
                conflicts.update(_node(peer) for peer in peers)
                for peer in peers[1:]:
                    groups.join(_node(peers[0]), _node(peer))

        # Contradictory evidence must not displace a compatible match during
        # optimization. Keep the original positions for review and audit.
        keys = {_node(r): r.strong_key for r in records if r.strong_key is not None}
        incident: dict[_Node, set[int]] = defaultdict(set)
        eligible: list[int] = []
        disputed: list[int] = []
        partial: set[int] = set()
        for i, candidate in enumerate(candidates):
            nodes = _nodes(candidate)
            for node in nodes:
                incident[node].add(i)
            if keys:
                _charge(budget, len(nodes))
                present = {keys[node] for node in nodes if node in keys}
                if len(present) > 1 or not conflicts.isdisjoint(nodes):
                    disputed.append(i)
                    continue
                if self.authoritative and present and any(node not in keys for node in nodes):
                    partial.add(i)
            eligible.append(i)

        optimum = optimize(
            component, [candidates[i] for i in eligible], config, budget, policy=self.policy
        )
        required = {eligible[i] for i in optimum.required_indices}
        supported = {eligible[i] for i in optimum.possible_indices | optimum.coverage_rivals}
        if disputed:
            used = {node for i in supported for node in _nodes(candidates[i])}
            for i in disputed:
                nodes = _nodes(candidates[i])
                _charge(budget, len(nodes))
                if used.isdisjoint(nodes):
                    conflicts.update(nodes)
                    supported.add(i)
        relevant = sorted(supported)
        for i in relevant:
            _connect(groups, candidates[i])
        by_group: dict[_Node, list[int]] = defaultdict(list)
        for i in relevant:
            by_group[groups.root((Side.LEFT, candidates[i].left_ids[0]))].append(i)
        confirmed: list[MatchDecision] = []
        ambiguous: list[AmbiguousCase] = []
        residual: dict[Side, list[str]] = defaultdict(list)
        for root, members in groups.groups(records).items():
            _charge(budget)
            if len(members) == 1:
                residual[root[0]].append(root[1])
                continue
            alternatives = by_group[root]
            # Missing keys are not contradictory by themselves. With an
            # authoritative source, partial evidence alone cannot confirm.
            conflict = any(_node(r) in conflicts for r in members) or all(
                i in partial for i in alternatives
            )
            if not conflict and len(alternatives) == 1 and alternatives[0] in required:
                rivals = set().union(*(incident[_node(r)] for r in members))
                confirmed.append(_decision(candidates[alternatives[0]], len(rivals) - 1))
            else:
                ambiguous.append(_review(members, [candidates[i] for i in alternatives], conflict))
        return ComponentResolution(
            tuple(confirmed),
            tuple(ambiguous),
            tuple(residual[Side.LEFT]),
            tuple(residual[Side.RIGHT]),
        )
