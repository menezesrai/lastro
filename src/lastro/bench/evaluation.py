"""Score a finished result against synthetic truth, independently of matching."""

from collections.abc import Iterable
from dataclasses import dataclass

from lastro.bench.generator import GroundTruth
from lastro.domain.decisions import ReconciliationResult
from lastro.domain.records import Side

_Record = tuple[Side, str]
_Group = frozenset[_Record]
_Link = tuple[_Group, int]


@dataclass(frozen=True, slots=True)
class Ratio:
    """Counts are always available. An empty denominator has no defined value."""

    numerator: int
    denominator: int

    @property
    def value(self) -> float | None:
        return self.numerator / self.denominator if self.denominator else None


@dataclass(frozen=True, slots=True)
class Scores:
    """Precision and false positive share divide by issued confirmations.

    Recall divides by expected confirmations. Review and orphan rates divide
    by all issued units (one case, confirmation or singleton orphan per group).
    Their precision divides by predictions and recall by truth for that status.
    """

    precision: Ratio
    recall: Ratio
    false_positive_share: Ratio
    review_rate: Ratio
    review_precision: Ratio
    review_recall: Ratio
    orphan_rate: Ratio
    orphan_precision: Ratio
    orphan_recall: Ratio


@dataclass(frozen=True, slots=True)
class Evaluation:
    seed: int
    groups: Scores
    records: Scores


def _members(left: Iterable[str], right: Iterable[str]) -> _Group:
    records = [(Side.LEFT, rid) for rid in left] + [(Side.RIGHT, rid) for rid in right]
    group = frozenset(records)
    if len(group) != len(records):
        raise ValueError("Repeated record within a group")
    return group


@dataclass(frozen=True)
class _Partition:
    links: list[_Link]
    reviews: list[_Group]
    orphans: list[_Record]

    def universe(self) -> set[_Record]:
        seen = set(self.orphans)
        if len(seen) != len(self.orphans):
            raise ValueError("Repeated orphan")
        for group in [*(members for members, _ in self.links), *self.reviews]:
            if not group or not seen.isdisjoint(group):
                raise ValueError("Empty or overlapping evaluation groups")
            seen.update(group)
        return seen


def _scores(expected: _Partition, actual: _Partition, *, records: bool) -> Scores:
    hits = set(expected.links).intersection(actual.links)
    if records:
        # A correct status with the wrong partner, incomplete batch or wrong
        # fee earns no record credit. Review coverage is measured per member.
        correct = sum(len(group) for group, _ in hits)
        predicted = sum(len(group) for group, _ in actual.links)
        positives = sum(len(group) for group, _ in expected.links)
        reviewed = {r for group in actual.reviews for r in group}
        expected_review = {r for group in expected.reviews for r in group}
        reviews, target_reviews = len(reviewed), len(expected_review)
        review_hits = len(reviewed & expected_review)
    else:
        correct, predicted, positives = len(hits), len(actual.links), len(expected.links)
        reviews, target_reviews = len(actual.reviews), len(expected.reviews)
        review_hits = len(set(actual.reviews).intersection(expected.reviews))

    orphans = len(actual.orphans)
    orphan_hits = len(set(expected.orphans).intersection(actual.orphans))
    total = predicted + reviews + orphans
    return Scores(
        precision=Ratio(correct, predicted),
        recall=Ratio(correct, positives),
        false_positive_share=Ratio(predicted - correct, predicted),
        review_rate=Ratio(reviews, total),
        review_precision=Ratio(review_hits, reviews),
        review_recall=Ratio(review_hits, target_reviews),
        orphan_rate=Ratio(orphans, total),
        orphan_precision=Ratio(orphan_hits, orphans),
        orphan_recall=Ratio(orphan_hits, len(expected.orphans)),
    )


def evaluate(result: ReconciliationResult, truth: GroundTruth) -> Evaluation:
    """Require an exhaustive, disjoint partition of the same side-qualified IDs.

    A link must match all IDs on both sides and its fee. A review group must
    cover exactly the union of alternatives, without electing a winner.
    Seed is the run's audit seed. Use ReconciliationConfig(seed=dataset.seed).
    """
    if result.quarantined:
        raise ValueError("Synthetic evaluation requires all rows to be ingested")
    expected = _Partition(
        links=[(_members(x.left_ids, x.right_ids), x.fee_minor) for x in truth.confirmed],
        reviews=[
            frozenset(r for x in options for r in _members(x.left_ids, x.right_ids))
            for options in truth.ambiguous
        ],
        orphans=list(_members(truth.unmatched_left_ids, truth.unmatched_right_ids)),
    )
    actual = _Partition(
        links=[
            (_members(x.left_ids, x.right_ids), x.explanation.fee_minor) for x in result.confirmed
        ],
        reviews=[_members(case.left_ids, case.right_ids) for case in result.ambiguous],
        orphans=[(row.side, row.record_id) for row in result.unmatched],
    )
    if expected.universe() != actual.universe():
        raise ValueError("Result and ground truth must cover exactly the same source IDs")
    return Evaluation(
        seed=result.audit.seed,
        groups=_scores(expected, actual, records=False),
        records=_scores(expected, actual, records=True),
    )
