"""Small synthetic instances with independently known outcomes."""

from dataclasses import replace
from itertools import combinations, permutations
from typing import cast

import pytest

from lastro.bench.oracle import MAX_CANDIDATES, MAX_IDS_PER_SIDE, OracleResult, exhaustive_oracle
from lastro.domain.decisions import AmountExplanation, CandidateHypothesis, MatchCardinality
from lastro.domain.money import CurrencyCode


def _group(
    left: tuple[str, ...], right: tuple[str, ...], cost: int = 0, amount: int = 100
) -> CandidateHypothesis:
    cardinality = MatchCardinality.ONE_TO_ONE
    if len(left) > 1:
        cardinality = MatchCardinality.MANY_TO_ONE
    elif len(right) > 1:
        cardinality = MatchCardinality.ONE_TO_MANY
    return CandidateHypothesis(
        left,
        right,
        cardinality,
        "synthetic",
        cost,
        AmountExplanation(CurrencyCode("BRL"), amount, amount),
    )


def _pair(left: str, right: str, cost: int = 0) -> CandidateHypothesis:
    return _group((left,), (right,), cost)


def test_empty_selection_always_exists() -> None:
    empty = exhaustive_oracle((), (), (), unmatched_record_cost=10)
    assert empty == OracleResult(0, 1, frozenset(), frozenset(), frozenset(), frozenset())
    single = exhaustive_oracle(("a",), (), (), unmatched_record_cost=10)
    assert single == replace(empty, optimal_cost=10, certain_unmatched_left_ids=frozenset({"a"}))


def test_greedy_cheapest_pair_would_leave_two_orphans() -> None:
    candidates = [_pair("a", "x", 1), _pair("a", "y", 2), _pair("b", "x", 3)]
    result = exhaustive_oracle(["a", "b"], ["x", "y"], candidates, unmatched_record_cost=10)
    assert result.optimal_cost == 5  # Greedy would pay 1 + 2 * 10.
    assert result.solution_count == 1
    assert result.required_indices == result.possible_indices == {1, 2}
    assert not result.certain_unmatched_left_ids
    assert not result.certain_unmatched_right_ids


def test_global_tie_with_a_common_group_and_certain_orphans() -> None:
    candidates = (
        _pair("a", "x", 1),
        _pair("a", "y", 2),
        _pair("b", "x", 3),
        _pair("b", "y", 4),
        _group(("c", "d"), ("z",)),
        _pair("e", "w", 21),
    )
    result = exhaustive_oracle(tuple("abcde"), tuple("xyzw"), candidates, unmatched_record_cost=10)
    assert result == OracleResult(
        optimal_cost=25,
        solution_count=2,
        required_indices=frozenset({4}),
        possible_indices=frozenset(range(5)),
        certain_unmatched_left_ids=frozenset({"e"}),
        certain_unmatched_right_ids=frozenset({"w"}),
    )


def test_parallel_rules_preserve_input_positions_under_permutations() -> None:
    first = _pair("a", "b", 3)
    second = replace(first, rule_name="another_rule")
    common = _pair("b", "a", 2)  # The same ID on opposite sides denotes distinct records.
    for candidates in permutations((first, second, common)):
        for ids in permutations(("a", "b")):
            result = exhaustive_oracle(ids, ids[::-1], candidates, unmatched_record_cost=10)
            assert result.optimal_cost == 5
            assert result.solution_count == 2
            assert result.required_indices == {candidates.index(common)}
            assert result.possible_indices == {0, 1, 2}
            assert not result.certain_unmatched_left_ids
            assert not result.certain_unmatched_right_ids


def test_epsilon_is_inclusive_and_applies_to_the_whole_selection() -> None:
    # Each omission costs two. Omitting both costs four, outside the interval.
    result = exhaustive_oracle(
        ("a", "b"),
        ("x", "y"),
        (_pair("a", "x", 18), _pair("b", "y", 18)),
        unmatched_record_cost=10,
        tie_epsilon=2,
    )
    assert result.optimal_cost == 36
    assert result.solution_count == 3
    assert not result.required_indices
    assert result.possible_indices == {0, 1}
    assert not result.certain_unmatched_left_ids
    assert not result.certain_unmatched_right_ids


@pytest.mark.parametrize(("cost", "epsilon", "count"), [(21, 0, 1), (21, 1, 2), (20, 0, 2)])
def test_expensive_pair_competes_with_empty_selection(cost: int, epsilon: int, count: int) -> None:
    result = exhaustive_oracle(
        ("a",), ("x",), (_pair("a", "x", cost),), unmatched_record_cost=10, tie_epsilon=epsilon
    )
    assert result.optimal_cost == 20
    assert result.solution_count == count
    assert not result.required_indices
    assert result.possible_indices == ({0} if count == 2 else set())
    assert result.certain_unmatched_left_ids == ({"a"} if count == 1 else set())
    assert result.certain_unmatched_right_ids == ({"x"} if count == 1 else set())


def test_only_the_objective_applies_when_a_pair_competes_with_a_batch() -> None:
    pair = _group(("a",), ("x",), amount=10000)
    batch = _group(("b", "c"), ("x",), amount=10000)
    result = exhaustive_oracle(("a", "b", "c"), ("x",), (pair, batch), unmatched_record_cost=7)
    assert result.optimal_cost == 7
    assert result.solution_count == 1
    assert result.required_indices == result.possible_indices == {1}
    assert result.certain_unmatched_left_ids == {"a"}


@pytest.mark.parametrize("reverse", [False, True], ids=["many-to-one", "one-to-many"])
@pytest.mark.parametrize(
    ("items", "totals", "count", "cost"),
    [([4000, 6000, 8000, 4000], [10000, 12000], 2, 0), ([5000] * 4, [10000, 5000], 12, 10)],
)
def test_competing_exact_sums(
    items: list[int], totals: list[int], count: int, cost: int, reverse: bool
) -> None:
    # Exhaust all nonempty item subsets, keeping equal-valued rows distinct.
    item_ids = tuple(f"i{i}" for i in range(len(items)))
    total_ids = tuple(f"t{i}" for i in range(len(totals)))
    candidates = []
    for total_id, total in zip(total_ids, totals, strict=True):
        for size in range(1, len(items) + 1):
            for positions in combinations(range(len(items)), size):
                if sum(items[i] for i in positions) == total:
                    group = tuple(item_ids[i] for i in positions)
                    left, right = ((total_id,), group) if reverse else (group, (total_id,))
                    candidates.append(_group(left, right, amount=total))
    ids = (total_ids, item_ids) if reverse else (item_ids, total_ids)
    result = exhaustive_oracle(*ids, candidates, unmatched_record_cost=10)
    assert result.optimal_cost == cost
    assert result.solution_count == count
    assert not result.required_indices
    assert result.possible_indices == set(range(len(candidates)))
    assert not result.certain_unmatched_left_ids
    assert not result.certain_unmatched_right_ids


@pytest.mark.parametrize("invalid", [True, False, 1.0, -1])
def test_cost_and_epsilon_must_be_nonnegative_integers(invalid: object) -> None:
    value = cast(int, invalid)
    error = ValueError if type(invalid) is int else TypeError
    with pytest.raises(error, match="unmatched_record_cost"):
        exhaustive_oracle((), (), (), unmatched_record_cost=value)
    with pytest.raises(error, match="tie_epsilon"):
        exhaustive_oracle((), (), (), unmatched_record_cost=0, tie_epsilon=value)


@pytest.mark.parametrize(
    "candidate",
    [
        _pair("x", "a"),
        _pair("a", "unknown"),
        _group((), ("x",)),
        _group(("a", "a"), ("x",)),
        _group(("a",), ("x", "x")),
        _group(("a", "b"), ("x", "y")),
        replace(_pair("a", "x"), cardinality=MatchCardinality.ONE_TO_MANY),
    ],
)
def test_invalid_hypothesis_rejects_entire_instance(candidate: CandidateHypothesis) -> None:
    with pytest.raises(ValueError):
        exhaustive_oracle(
            ("a", "b"), ("x", "y"), (_pair("b", "y"), candidate), unmatched_record_cost=1
        )


def test_invalid_collections_and_ids() -> None:
    with pytest.raises(TypeError):
        exhaustive_oracle("a", (), (), unmatched_record_cost=1)
    with pytest.raises(TypeError):
        exhaustive_oracle((), (), (cast(CandidateHypothesis, object()),), unmatched_record_cost=1)
    with pytest.raises(ValueError, match="Duplicate"):
        exhaustive_oracle((), ("x", "x"), (), unmatched_record_cost=1)
    with pytest.raises(ValueError, match="record_id"):
        exhaustive_oracle((" ",), (), (), unmatched_record_cost=1)


def test_explicit_limits_and_all_subsets_at_the_boundary() -> None:
    ids = tuple(str(i) for i in range(MAX_IDS_PER_SIDE))
    candidates = tuple(_pair(i, i) for i in ids[:MAX_CANDIDATES])
    result = exhaustive_oracle(ids, ids, candidates, unmatched_record_cost=0)
    assert result.optimal_cost == 0
    assert result.solution_count == 2**MAX_CANDIDATES
    assert not result.required_indices
    assert result.possible_indices == set(range(MAX_CANDIDATES))
    assert result.certain_unmatched_left_ids == set(ids[MAX_CANDIDATES:])
    with pytest.raises(ValueError, match="candidates"):
        exhaustive_oracle(ids, ids, (*candidates, candidates[0]), unmatched_record_cost=0)
    with pytest.raises(ValueError, match="IDs per side"):
        exhaustive_oracle((*ids, "extra"), (), (), unmatched_record_cost=0)
