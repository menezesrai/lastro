"""Exact 1:1 matching on signed amounts and booking dates, with batch abstention."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass

from lastro.domain.config import CalendarMode, DateWindowPolicy, ReconciliationConfig
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    AmountExplanation,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.pipeline import _DEFAULT_ENGINE_VERSION, ReconciliationPipeline, _stable_case_id
from lastro.ports.matching import BlockingComponent, ComponentResolution
from lastro.security.limits import SearchBudgetTracker, check_row_count

_Node = tuple[Side, str]


def _node(record: CanonicalRecord) -> _Node:
    return record.side, record.record_id


class _Groups:
    """Union by size, with side-qualified IDs (the two sources may reuse IDs)."""

    def __init__(self) -> None:
        self.parent: dict[_Node, _Node] = {}
        self.size: dict[_Node, int] = {}

    def root(self, node: _Node) -> _Node:
        while node in self.parent:
            node = self.parent[node]
        return node

    def join(self, first: _Node, second: _Node) -> None:
        a, b = self.root(first), self.root(second)
        if a == b:
            return
        if self.size.get(a, 1) < self.size.get(b, 1):
            a, b = b, a
        self.parent[b] = a
        self.size[a] = self.size.get(a, 1) + self.size.pop(b, 1)

    def groups(self, records: Sequence[CanonicalRecord]) -> dict[_Node, list[CanonicalRecord]]:
        result: dict[_Node, list[CanonicalRecord]] = defaultdict(list)
        for rec in records:
            result[self.root(_node(rec))].append(rec)
        return result


def _day(rec: CanonicalRecord, window: DateWindowPolicy) -> int:
    """Business distance counts Mon-Fri in (earlier, later], without holidays."""
    day = rec.booking_date.toordinal()
    if window.calendar_mode is CalendarMode.CALENDAR_DAYS:
        return day
    weeks, weekday = divmod(day, 7)
    return weeks * 5 + min(weekday, 5)


def _in_window(left: CanonicalRecord, right: CanonicalRecord, window: DateWindowPolicy) -> bool:
    return -window.days_before <= _day(right, window) - _day(left, window) <= window.days_after


def _partition(rec: CanonicalRecord) -> tuple[CurrencyCode, int]:
    amount = rec.money.amount_minor
    return rec.money.currency, (amount > 0) - (amount < 0)


def _by_key(records: Sequence[CanonicalRecord]) -> dict[str, list[CanonicalRecord]]:
    keys: dict[str, list[CanonicalRecord]] = defaultdict(list)
    for rec in records:
        if rec.strong_key is not None:
            keys[rec.strong_key].append(rec)
    return keys


def _duplicated(peers: list[CanonicalRecord]) -> bool:
    return len(peers) > 2 or (len(peers) == 2 and peers[0].side is peers[1].side)


def _split(
    records: list[CanonicalRecord],
) -> tuple[tuple[CanonicalRecord, ...], tuple[CanonicalRecord, ...]]:
    return tuple(r for r in records if r.side is Side.LEFT), tuple(
        r for r in records if r.side is Side.RIGHT
    )


def _join_windows(
    groups: _Groups, records: list[CanonicalRecord], window: DateWindowPolicy
) -> None:
    # Both ends of each range advance monotonically. For overlaps, one existing
    # neighbour suffices to connect the whole processed prefix of that range.
    left, right = _split(sorted(records, key=lambda r: _day(r, window)))
    days = [_day(r, window) for r in right]
    end = 0
    for rec in left:
        day = _day(rec, window)
        start = bisect_left(days, day - window.days_before)
        stop = bisect_right(days, day + window.days_after)
        if start == stop:
            continue
        groups.join(_node(rec), _node(right[start]))
        for i in range(max(start + 1, end), stop):
            groups.join(_node(rec), _node(right[i]))
        end = stop


@dataclass(frozen=True)
class _Blocker:
    trusted: bool

    def build_components(
        self,
        left: Sequence[CanonicalRecord],
        right: Sequence[CanonicalRecord],
        config: ReconciliationConfig,
    ) -> Sequence[BlockingComponent]:
        check_row_count(len(left), config.budgets.max_rows_per_side)
        check_row_count(len(right), config.budgets.max_rows_per_side)
        records = (*left, *right)
        groups = _Groups()
        reserved: set[_Node] = set()
        for peers in _by_key(records).values():
            first, last = peers[0], peers[-1]
            if _duplicated(peers):
                # Keep duplicates together even across currencies or distant windows.
                for peer in peers[1:]:
                    groups.join(_node(first), _node(peer))
            elif (
                self.trusted
                and config.enable_strong_key_fast_path
                and len(peers) == 2
                and first.money == last.money
                and _in_window(first, last, config.window)
            ):
                groups.join(_node(first), _node(last))
                reserved.update((_node(first), _node(last)))

        pools: dict[tuple[CurrencyCode, int], list[CanonicalRecord]] = defaultdict(list)
        for rec in records:
            if _node(rec) not in reserved:
                pools[_partition(rec)].append(rec)
        for pool in pools.values():
            _join_windows(groups, pool, config.window)

        components: list[BlockingComponent] = []
        for members in groups.groups(records).values():
            if len(members) > 1:
                lhs, rhs = _split(members)
                components.append(BlockingComponent(f"exact-{len(components)}", lhs, rhs))
        return components


@dataclass(frozen=True)
class _Candidates:
    trusted: bool

    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> Sequence[CandidateHypothesis]:
        index: dict[Money, list[CanonicalRecord]] = defaultdict(list)
        for right in component.right_records:
            index[right.money].append(right)
        candidates = []
        for left in component.left_records:
            for right in index.get(left.money, ()):
                if not budget.consume_node():
                    return ()
                if not _in_window(left, right, config.window):
                    continue
                keyed = (
                    self.trusted
                    and config.enable_strong_key_fast_path
                    and component.size == 2
                    and left.strong_key is not None
                    and left.strong_key == right.strong_key
                )
                candidates.append(
                    CandidateHypothesis(
                        left_ids=(left.record_id,),
                        right_ids=(right.record_id,),
                        cardinality=MatchCardinality.ONE_TO_ONE,
                        rule_name="exact_authoritative_key" if keyed else "exact_amount_window",
                        cost_units=0,
                        explanation=AmountExplanation(
                            left.money.currency, left.money.amount_minor, right.money.amount_minor
                        ),
                        evidence=("unique_bilateral_key", "authoritative", "batches_excluded")
                        if keyed
                        else ("equal_signed_amount", "booking_date_in_window"),
                    )
                )
        return candidates


def _batch_risks(
    component: BlockingComponent, config: ReconciliationConfig, budget: SearchBudgetTracker
) -> Iterator[tuple[CanonicalRecord, list[CanonicalRecord]]]:
    """Bound same-sign sums in both directions, including exact peers as possible parts.

    If even all smaller amounts fall short, or the two smallest overshoot,
    no exact batch exists. Widen the bounds for allowed residuals. With fee
    rules, gross/net conversions are outside this pass, so retain the pool.
    """
    slack = config.tolerance.max_residual_minor
    for anchors, parts in (
        (component.left_records, component.right_records),
        (component.right_records, component.left_records),
    ):
        if len(parts) < 2:
            continue
        for anchor in anchors:
            target = abs(anchor.money.amount_minor)
            pool = []
            for part in parts:
                if not budget.consume_node():
                    return
                if _partition(anchor) != _partition(part):
                    continue
                left, right = (anchor, part) if anchor.side is Side.LEFT else (part, anchor)
                if not _in_window(left, right, config.window):
                    continue
                if config.fee_rules or abs(part.money.amount_minor) < target + slack:
                    pool.append(part)
            if len(pool) >= 2:
                amounts = sorted(abs(r.money.amount_minor) for r in pool)
                if config.fee_rules or (
                    sum(amounts[:2]) <= target + slack and target - slack <= sum(amounts)
                ):
                    yield anchor, pool


def _confirm(candidate: CandidateHypothesis) -> MatchDecision:
    return MatchDecision(
        decision_id=_stable_case_id("exact", candidate.left_ids, candidate.right_ids),
        left_ids=candidate.left_ids,
        right_ids=candidate.right_ids,
        cardinality=candidate.cardinality,
        rule_name=candidate.rule_name,
        cost_units=candidate.cost_units,
        explanation=candidate.explanation,
        evidence=candidate.evidence,
    )


@dataclass(frozen=True)
class _Resolver:
    authoritative: bool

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
        batches: set[_Node] = set()
        for peers in _by_key(records).values():
            if _duplicated(peers):
                conflicts.add(_node(peers[0]))
                for peer in peers[1:]:
                    groups.join(_node(peers[0]), _node(peer))
        for candidate in candidates:
            if not budget.consume_node():
                return ComponentResolution()
            groups.join((Side.LEFT, candidate.left_ids[0]), (Side.RIGHT, candidate.right_ids[0]))
        for anchor, parts in _batch_risks(component, config, budget):
            batches.add(_node(anchor))
            for part in parts:
                groups.join(_node(anchor), _node(part))
        if budget.is_interrupted():
            return ComponentResolution()

        by_group: dict[_Node, list[CandidateHypothesis]] = defaultdict(list)
        for candidate in candidates:
            by_group[groups.root((Side.LEFT, candidate.left_ids[0]))].append(candidate)

        confirmed = []
        ambiguous = []
        residual: dict[Side, list[str]] = defaultdict(list)
        for root, members in groups.groups(records).items():
            if len(members) == 1:
                residual[root[0]].append(root[1])
                continue
            hypotheses = tuple(by_group[root])
            nodes = {_node(r) for r in members}
            keys = {r.strong_key for r in members if self.authoritative or r.strong_key is not None}
            if conflicts & nodes or (len(members) == 2 and len(keys) > 1):
                kind = AmbiguityKind.STRONG_KEY_CONFLICT
                reason = "Duplicate or conflicting source keys prevent unique attribution."
            elif batches & nodes:
                kind = AmbiguityKind.COMPETING_HYPOTHESES
                reason = "A same-sign batch cannot be excluded by amount and date bounds."
            elif len(hypotheses) > 1:
                kind = AmbiguityKind.TIE_WITHIN_EPSILON
                reason = "Multiple exact pairs share records and have equal cost."
            else:
                confirmed.append(_confirm(hypotheses[0]))
                continue
            left, right = _split(members)
            lids = tuple(r.record_id for r in left)
            rids = tuple(r.record_id for r in right)
            ambiguous.append(
                AmbiguousCase(
                    _stable_case_id("review", lids, rids), kind, lids, rids, hypotheses, reason
                )
            )
        return ComponentResolution(
            tuple(confirmed),
            tuple(ambiguous),
            tuple(residual[Side.LEFT]),
            tuple(residual[Side.RIGHT]),
        )


class _Diagnostics:
    def diagnose(
        self,
        unmatched_left: Sequence[CanonicalRecord],
        unmatched_right: Sequence[CanonicalRecord],
        all_left: Sequence[CanonicalRecord],
        all_right: Sequence[CanonicalRecord],
        confirmed: Sequence[MatchDecision],
        config: ReconciliationConfig,
    ) -> Sequence[UnmatchedRecord]:
        result: list[UnmatchedRecord] = []
        window = config.window
        if not unmatched_left and not unmatched_right:
            return result
        taken = {
            (side, rid)
            for decision in confirmed
            for side, rid in (
                (Side.LEFT, decision.left_ids[0]),
                (Side.RIGHT, decision.right_ids[0]),
            )
        }
        for residual, peers, before, after in (
            (unmatched_left, all_right, window.days_before, window.days_after),
            (unmatched_right, all_left, window.days_after, window.days_before),
        ):
            if not residual:
                continue
            dates: dict[CurrencyCode, list[int]] = defaultdict(list)
            blocked: dict[Money, list[int]] = defaultdict(list)
            for peer in peers:
                dates[peer.money.currency].append(_day(peer, window))
                if _node(peer) in taken:
                    blocked[peer.money].append(_day(peer, window))
            for days in (*dates.values(), *blocked.values()):
                days.sort()
            for rec in residual:
                day = _day(rec, window)
                days = dates.get(rec.money.currency, [])
                reserved = blocked.get(rec.money, [])
                if not peers:
                    reason = UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW
                elif not days:
                    reason = UnmatchedReasonCode.CURRENCY_MISMATCH
                elif bisect_left(days, day - before) == bisect_right(days, day + after):
                    reason = UnmatchedReasonCode.OUTSIDE_DATE_WINDOW
                elif bisect_left(reserved, day - before) < bisect_right(reserved, day + after):
                    reason = UnmatchedReasonCode.BLOCKED_BY_CONFIRMED_PEER
                else:
                    reason = UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE
                result.append(UnmatchedRecord(rec.record_id, rec.side, reason))
        return result


def exact_pipeline(
    *,
    strong_keys_authoritative: bool = False,
    strong_keys_exclude_batches: bool = False,
    clock_ns: Callable[[], int] | None = None,
) -> ReconciliationPipeline:
    """Build a reusable pipeline. Both guarantees must come from the source contract.

    Only exact same-sign settlements are considered. Fees and nonzero residuals
    never qualify as exact. The optional shortcut also requires the config flag.
    The engine version suffix records the effective source policy, which lives
    outside the domain configuration fingerprint.
    """
    if not all(
        isinstance(flag, bool) for flag in (strong_keys_authoritative, strong_keys_exclude_batches)
    ):
        raise TypeError("Source guarantees must be booleans")
    trusted = strong_keys_authoritative and strong_keys_exclude_batches
    policy = "exact"
    if strong_keys_authoritative:
        policy = "exact.key" if trusted else "exact.authoritative"
    return ReconciliationPipeline(
        blocker=_Blocker(trusted),
        candidate_generator=_Candidates(trusted),
        resolver=_Resolver(strong_keys_authoritative),
        diagnostics=_Diagnostics(),
        clock_ns=clock_ns,
        engine_version=f"{_DEFAULT_ENGINE_VERSION}+{policy}",
    )
