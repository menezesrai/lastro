"""Exhaustive reference for small, already generated lists of hypotheses."""

from collections.abc import Collection, Iterator, Sequence
from dataclasses import dataclass
from itertools import combinations

from lastro.domain._validation import require_non_empty_str, require_strict_int
from lastro.domain.decisions import CandidateHypothesis, MatchCardinality

MAX_CANDIDATES = 16  # At most 65,536 subsets per pass, including the empty set.
MAX_IDS_PER_SIDE = 32


@dataclass(frozen=True, slots=True)
class OracleResult:
    """Summary over all selections costing at most optimal_cost + tie_epsilon.

    Required and possible indices are the intersection and union, respectively,
    of the selected positions in the input sequence. Certain orphans never
    participate in any selection in the interval.
    """

    optimal_cost: int
    solution_count: int
    required_indices: frozenset[int]
    possible_indices: frozenset[int]
    certain_unmatched_left_ids: frozenset[str]
    certain_unmatched_right_ids: frozenset[str]


def _validated_ids(ids: Collection[str]) -> frozenset[str]:
    if isinstance(ids, (str, bytes)):
        raise TypeError("Expected a collection of record IDs")
    if len(ids) > MAX_IDS_PER_SIDE:
        raise ValueError(f"Oracle accepts at most {MAX_IDS_PER_SIDE} IDs per side")
    unique = frozenset(require_non_empty_str(rid, "record_id") for rid in ids)
    if len(unique) != len(ids):
        raise ValueError("Duplicate record ID on the same side")
    return unique


def _validate_candidate(
    candidate: object, left: frozenset[str], right: frozenset[str]
) -> CandidateHypothesis:
    if not isinstance(candidate, CandidateHypothesis):
        raise TypeError("Expected a CandidateHypothesis")
    group_left = _validated_ids(candidate.left_ids)
    group_right = _validated_ids(candidate.right_ids)
    if not group_left <= left or not group_right <= right:
        raise ValueError("Candidate refers to a record outside its side")
    n, m = len(group_left), len(group_right)
    if not (
        (candidate.cardinality is MatchCardinality.ONE_TO_ONE and n == m == 1)
        or (candidate.cardinality is MatchCardinality.MANY_TO_ONE and n >= 2 and m == 1)
        or (candidate.cardinality is MatchCardinality.ONE_TO_MANY and n == 1 and m >= 2)
    ):
        raise ValueError("Candidate IDs disagree with declared cardinality")
    return candidate


def _validated_candidates(
    candidates: object, left: frozenset[str], right: frozenset[str]
) -> tuple[CandidateHypothesis, ...]:
    if not isinstance(candidates, Sequence) or isinstance(candidates, (str, bytes)):
        raise TypeError("Expected an ordered sequence of candidates")
    if len(candidates) > MAX_CANDIDATES:
        raise ValueError(f"Oracle accepts at most {MAX_CANDIDATES} candidates")
    return tuple(_validate_candidate(candidate, left, right) for candidate in candidates)


def _selections(
    candidates: tuple[CandidateHypothesis, ...], record_count: int, unmatched_record_cost: int
) -> Iterator[tuple[int, tuple[int, ...]]]:
    indices = range(len(candidates))
    for size in range(len(candidates) + 1):
        for selection in combinations(indices, size):
            left: set[str] = set()
            right: set[str] = set()
            cost = 0
            for index in selection:
                candidate = candidates[index]
                if not left.isdisjoint(candidate.left_ids) or not right.isdisjoint(
                    candidate.right_ids
                ):
                    break
                left.update(candidate.left_ids)
                right.update(candidate.right_ids)
                cost += candidate.cost_units
            else:
                free = record_count - len(left) - len(right)
                yield cost + free * unmatched_record_cost, selection


def exhaustive_oracle(
    left_ids: Collection[str],
    right_ids: Collection[str],
    candidates: Sequence[CandidateHypothesis],
    *,
    unmatched_record_cost: int,
    tie_epsilon: int = 0,
) -> OracleResult:
    """Minimize hypothesis costs plus a penalty for each free record on either side.

    Each candidate position is a separate choice, even for parallel rules.
    Only disjointness and the cost objective apply, without business arbitration.
    Oversized inputs raise ValueError before enumeration.

    For a differential test, pass the same ordered hypotheses to both solvers::

        expected = exhaustive_oracle(left_ids, right_ids, candidates,
                                     unmatched_record_cost=10, tie_epsilon=1)
        assert solver_cost == expected.optimal_cost
        assert expected.required_indices <= selected_indices <= expected.possible_indices
    """
    require_strict_int(unmatched_record_cost, "unmatched_record_cost", minimum=0)
    require_strict_int(tie_epsilon, "tie_epsilon", minimum=0)
    left = _validated_ids(left_ids)
    right = _validated_ids(right_ids)
    hypotheses = _validated_candidates(candidates, left, right)

    # Two passes keep memory bounded and apply epsilon to the final global minimum.
    total = len(left) + len(right)
    optimum = min(cost for cost, _ in _selections(hypotheses, total, unmatched_record_cost))
    required = set(range(len(hypotheses)))
    possible: set[int] = set()
    count = 0
    for cost, selection in _selections(hypotheses, total, unmatched_record_cost):
        if cost <= optimum + tie_epsilon:
            count += 1
            required.intersection_update(selection)
            possible.update(selection)

    return OracleResult(
        optimal_cost=optimum,
        solution_count=count,
        required_indices=frozenset(required),
        possible_indices=frozenset(possible),
        certain_unmatched_left_ids=left.difference(*(hypotheses[i].left_ids for i in possible)),
        certain_unmatched_right_ids=right.difference(*(hypotheses[i].right_ids for i in possible)),
    )
