"""Explain residuals using this run's hypotheses and indexed booking windows."""

from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace

from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import (
    CandidateHypothesis,
    MatchDecision,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.invariants import _expected_fee_values_for_rule
from lastro.domain.money import CurrencyCode
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.exact import _day, _Node, _node, _partition
from lastro.engine.global_resolution import _nodes
from lastro.engine.pairwise import PairwiseCostPolicy, compute_pair_cost


def _pair_residuals(
    left: CanonicalRecord, right: CanonicalRecord, config: ReconciliationConfig
) -> Iterator[tuple[int, str | None]]:
    difference = left.money.amount_minor - right.money.amount_minor
    yield difference, None
    for rule in config.fee_rules:
        for fee in _expected_fee_values_for_rule(
            (left,), (right,), rule, config.fee_calculation_order, config.rounding_mode
        ):
            yield difference - fee, rule.name


@dataclass(frozen=True)
class GlobalDiagnostics:
    policy: PairwiseCostPolicy
    candidates: Iterable[CandidateHypothesis] = ()

    def with_candidates(self, candidates: Iterable[CandidateHypothesis]) -> GlobalDiagnostics:
        return replace(self, candidates=candidates)

    def diagnose(
        self,
        unmatched_left: Sequence[CanonicalRecord],
        unmatched_right: Sequence[CanonicalRecord],
        all_left: Sequence[CanonicalRecord],
        all_right: Sequence[CanonicalRecord],
        confirmed: Sequence[MatchDecision],
        config: ReconciliationConfig,
    ) -> Sequence[UnmatchedRecord]:
        if not unmatched_left and not unmatched_right:
            return ()
        taken = {
            (side, rid)
            for decision in confirmed
            for side, ids in ((Side.LEFT, decision.left_ids), (Side.RIGHT, decision.right_ids))
            for rid in ids
        }
        keys = {
            _node(r): r.strong_key for rows in (all_left, all_right) for r in rows if r.strong_key
        }
        blocked: set[_Node] = set()
        uncertain: set[_Node] = set()
        for h in self.candidates:
            nodes = _nodes(h)
            ceiling = len(nodes) * self.policy.unmatched_record_cost + config.tolerance.tie_epsilon
            if (
                not taken.isdisjoint(nodes)
                and h.cost_units <= ceiling
                and len({keys[n] for n in nodes if n in keys}) <= 1
            ):
                blocked.update(nodes)
            else:
                # An unselected assignment may be too expensive, disputed or
                # competing with a review. None proves a monetary mismatch.
                uncertain.update(nodes)

        result: list[UnmatchedRecord] = []
        window = config.window
        for rows, peers, before, after in (
            (unmatched_left, all_right, window.days_before, window.days_after),
            (unmatched_right, all_left, window.days_after, window.days_before),
        ):
            if not rows:
                continue
            dates: dict[CurrencyCode, list[tuple[int, int]]] = defaultdict(list)
            for i, peer in enumerate(peers):
                dates[peer.money.currency].append((_day(peer, window), i))
            for entries in dates.values():
                entries.sort()
            for row in rows:
                entries = dates.get(row.money.currency, [])
                day = _day(row, window)
                start = bisect_left(entries, (day - before, 0))
                stop = bisect_left(entries, (day + after + 1, 0))
                if not peers:
                    reason = UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW
                elif not entries:
                    reason = UnmatchedReasonCode.CURRENCY_MISMATCH
                elif start == stop:
                    reason = UnmatchedReasonCode.OUTSIDE_DATE_WINDOW
                elif _node(row) in uncertain:
                    reason = UnmatchedReasonCode.UNSPECIFIED
                elif _node(row) in blocked:
                    reason = UnmatchedReasonCode.BLOCKED_BY_CONFIRMED_PEER
                elif (
                    stop - start > config.budgets.max_component_size
                    or (stop - start) * (1 + len(config.fee_rules))
                    > config.budgets.max_search_nodes
                ):
                    # Reserved pairs can make a date window larger than any
                    # single component. Never expand a dense window here.
                    reason = UnmatchedReasonCode.UNSPECIFIED
                else:
                    reason = self._without_candidate(
                        row, (peers[i] for _, i in entries[start:stop]), taken, config
                    )
                result.append(UnmatchedRecord(row.record_id, row.side, reason))
        return result

    def _without_candidate(
        self,
        row: CanonicalRecord,
        peers: Iterable[CanonicalRecord],
        taken: set[_Node],
        config: ReconciliationConfig,
    ) -> UnmatchedReasonCode:
        # A reserved peer or the pair cost ceiling can suppress an otherwise
        # admissible pair before arbitration. Check only the indexed window.
        blocked = False
        for peer in peers:
            if _partition(row) != _partition(peer):
                continue
            left, right = (row, peer) if row.side is Side.LEFT else (peer, row)
            for residual, name in _pair_residuals(left, right, config):
                if abs(residual) > config.tolerance.max_residual_minor:
                    continue
                cost = compute_pair_cost(
                    left,
                    right,
                    residual_minor=residual,
                    window=config.window,
                    policy=self.policy,
                    fee_rule_name=name,
                )
                if (
                    _node(peer) not in taken
                    or cost > self.policy.effective_max_pair_cost(config)
                    or cost > 2 * self.policy.unmatched_record_cost + config.tolerance.tie_epsilon
                    or (row.strong_key is not None and row.strong_key != peer.strong_key)
                ):
                    return UnmatchedReasonCode.UNSPECIFIED
                blocked = True
                break
        if blocked:
            return UnmatchedReasonCode.BLOCKED_BY_CONFIRMED_PEER
        return UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE
