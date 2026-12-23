"""End-to-end measurements and deliberately incorrect predictions."""

from dataclasses import replace

import pytest

from lastro import (
    AmbiguityKind,
    AmbiguousCase,
    AmountExplanation,
    CurrencyCode,
    MatchCardinality,
    MatchDecision,
    ReconciliationConfig,
    ReconciliationResult,
    Side,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.bench.evaluation import Ratio, evaluate
from lastro.bench.generator import ExpectedLink, GroundTruth, generate_dataset
from lastro.engine import exact_pipeline


def _run(seed: int) -> tuple[ReconciliationResult, GroundTruth]:
    data = generate_dataset(seed)
    pipeline = exact_pipeline(clock_ns=lambda: 0)
    cfg = ReconciliationConfig(seed=data.seed)
    result = pipeline.run(data.left, data.right, cfg)
    assert result == pipeline.run(data.left[::-1], data.right[::-1], cfg)
    return result, data.truth


@pytest.mark.parametrize("seed", [0, 42, 2026, -1])
def test_seeded_exact_measurements(seed: int) -> None:
    result, truth = _run(seed)
    score = evaluate(result, truth)
    assert score.seed == seed
    assert score == evaluate(*_run(seed))
    assert score.groups.precision == Ratio(2, 2)
    assert score.groups.false_positive_share == Ratio(0, 2)
    assert score.groups.recall == Ratio(2, 5)
    assert score.groups.review_rate == Ratio(5, 11)
    assert score.groups.review_precision == Ratio(3, 5)
    assert score.groups.review_recall == Ratio(3, 3)
    assert score.groups.orphan_rate == Ratio(4, 11)
    assert score.records.precision == Ratio(4, 4)
    assert score.records.recall == Ratio(4, 12)
    assert score.records.false_positive_share == Ratio(0, 4)
    assert score.records.review_rate == Ratio(18, 26)
    assert score.records.review_precision == Ratio(12, 18)
    assert score.records.review_recall == Ratio(12, 12)
    assert score.records.orphan_rate == Ratio(4, 26)
    for unit in (score.records, score.groups):
        assert unit.orphan_precision == Ratio(2, 4)
        assert unit.orphan_recall == Ratio(2, 2)
    assert {case.kind for case in result.ambiguous} == {
        AmbiguityKind.TIE_WITHIN_EPSILON,
        AmbiguityKind.COMPETING_HYPOTHESES,
    }


def test_wrong_partners_are_false_positives_even_if_every_status_is_right() -> None:
    result, truth = _run(42)
    first, second = result.confirmed
    swapped = replace(
        result,
        confirmed=(
            replace(first, right_ids=second.right_ids),
            replace(second, right_ids=first.right_ids),
        ),
    )
    score = evaluate(swapped, truth)
    assert score.groups.precision == Ratio(0, 2)
    assert score.groups.false_positive_share == Ratio(2, 2)
    assert score.records.false_positive_share == Ratio(4, 4)
    assert score.records.recall == Ratio(0, 12)


def test_complete_batch_is_order_insensitive_and_fee_sensitive() -> None:
    result = exact_pipeline().run([], [], ReconciliationConfig())
    truth = GroundTruth((ExpectedLink(("x", "y"), ("x",), 5),), (), (), ())
    batch = MatchDecision(
        "test",
        ("y", "x"),
        ("x",),
        MatchCardinality.MANY_TO_ONE,
        "fixture",
        0,
        AmountExplanation(CurrencyCode("BRL"), 105, 100, fee_minor=5),
    )
    prediction = replace(result, confirmed=(batch,))
    assert evaluate(prediction, truth).records.precision == Ratio(3, 3)
    wrong_fee = replace(
        batch, explanation=replace(batch.explanation, fee_minor=4, residual_minor=1)
    )
    assert evaluate(replace(result, confirmed=(wrong_fee,)), truth).groups.precision == Ratio(0, 1)
    partial = replace(batch, left_ids=("x",), cardinality=MatchCardinality.ONE_TO_ONE)
    residual = UnmatchedRecord("y", Side.LEFT, UnmatchedReasonCode.UNSPECIFIED)
    score = evaluate(replace(result, confirmed=(partial,), unmatched=(residual,)), truth)
    assert score.records.precision == Ratio(0, 2)
    assert score.records.recall == Ratio(0, 3)
    assert score.groups.false_positive_share == Ratio(1, 1)


def test_empty_and_abstaining_predictions_have_no_unearned_precision() -> None:
    empty = exact_pipeline().run([], [], ReconciliationConfig())
    score = evaluate(empty, GroundTruth((), (), (), ()))
    for unit in (score.records, score.groups):
        assert unit.precision == unit.recall == unit.review_rate == Ratio(0, 0)
        assert unit.false_positive_share.value is None
        assert unit.orphan_recall.value is None
    data = generate_dataset(42)
    review = AmbiguousCase(
        "all",
        AmbiguityKind.COMPETING_HYPOTHESES,
        tuple(x.record_id for x in data.left),
        tuple(x.record_id for x in data.right),
        (),
        "abstain",
    )
    score = evaluate(replace(empty, ambiguous=(review,)), data.truth)
    for unit in (score.records, score.groups):
        assert unit.precision.value is None
        assert unit.recall.value == 0
        assert unit.orphan_recall.value == 0
        assert unit.review_rate.value == 1
    assert score.groups.review_precision == Ratio(0, 1)
    assert score.records.review_precision == Ratio(12, 26)


def test_wrong_dataset_missing_records_and_duplicate_predictions_are_rejected() -> None:
    result, truth = _run(42)
    with pytest.raises(ValueError, match="same source IDs"):
        evaluate(result, generate_dataset(43).truth)
    with pytest.raises(ValueError, match="same source IDs"):
        evaluate(replace(result, unmatched=()), truth)
    with pytest.raises(ValueError, match="overlapping"):
        evaluate(replace(result, confirmed=result.confirmed * 2), truth)


def test_promoting_an_ambiguous_option_is_a_false_positive() -> None:
    result, truth = _run(42)
    case = next(c for c in result.ambiguous if c.kind is AmbiguityKind.TIE_WITHIN_EPSILON)
    candidate = case.hypotheses[0]
    guess = MatchDecision(
        "guess",
        candidate.left_ids,
        candidate.right_ids,
        candidate.cardinality,
        "guess",
        0,
        candidate.explanation,
    )
    (residual,) = set(case.left_ids) - set(guess.left_ids)
    predicted = replace(
        result,
        confirmed=(*result.confirmed, guess),
        ambiguous=tuple(c for c in result.ambiguous if c != case),
        unmatched=(
            *result.unmatched,
            UnmatchedRecord(residual, Side.LEFT, UnmatchedReasonCode.UNSPECIFIED),
        ),
    )
    score = evaluate(predicted, truth)
    assert score.groups.precision == Ratio(2, 3)
    assert score.groups.false_positive_share == Ratio(1, 3)
    assert score.records.false_positive_share == Ratio(2, 6)
    assert score.records.orphan_precision == Ratio(2, 5)
