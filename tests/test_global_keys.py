"""Strong-key evidence and source guarantees in global arbitration."""

from dataclasses import replace
from datetime import date, timedelta

import pytest

from lastro import (
    AmbiguityKind,
    CanonicalRecord,
    CurrencyCode,
    Money,
    ReconciliationConfig,
    ResourceBudgets,
    Side,
)
from lastro.engine import global_pipeline

L, R = Side.LEFT, Side.RIGHT
CFG = ReconciliationConfig()


def _row(
    side: Side, rid: str, amount: int, key: str | None = None, day: int = 0, currency: str = "BRL"
) -> CanonicalRecord:
    return CanonicalRecord(
        rid,
        side,
        Money(amount, CurrencyCode(currency)),
        date(2026, 1, 1) + timedelta(days=day),
        strong_key=key,
    )


@pytest.mark.parametrize("mirror", [False, True])
@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("anchor_key", ["K3", None])
def test_contradictory_keys_go_to_review_without_a_fast_path(
    mirror: bool, batch: bool, anchor_key: str | None
) -> None:
    parts = [_row(L, "a", 4000, "K1"), _row(L, "b", 6000, "K2")]
    if not batch:
        parts = [_row(L, "a", 10000, "K1")]
    anchors = [_row(R, "total", 10000, anchor_key)]
    if mirror:
        parts, anchors = [replace(r, side=L) for r in anchors], [replace(r, side=R) for r in parts]
    pipeline = global_pipeline()
    cfg = replace(CFG, enable_strong_key_fast_path=False)
    result = pipeline.run(parts, anchors, cfg)
    assert result == pipeline.run(parts[::-1], anchors[::-1], cfg)
    if not batch and anchor_key is None:
        assert len(result.confirmed) == 1
        return
    assert not result.confirmed and not result.unmatched
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.STRONG_KEY_CONFLICT
    (hypothesis,) = case.hypotheses
    assert hypothesis.left_ids == case.left_ids and hypothesis.right_ids == case.right_ids


@pytest.mark.parametrize("mirror", [False, True])
@pytest.mark.parametrize("invalid", ["missing", "currency", "date", "amount"])
def test_source_excludes_keyed_rows_from_batches_even_without_a_pair(
    mirror: bool, invalid: str
) -> None:
    pipeline = global_pipeline(strong_keys_authoritative=True, strong_keys_exclude_batches=True)
    left = [_row(L, "total", 10000, "K1")]
    right = [_row(R, "a", 4000), _row(R, "b", 6000)]
    if invalid == "currency":
        right.append(_row(R, "peer", 10000, "K1", currency="USD"))
    elif invalid == "date":
        right.append(_row(R, "peer", 10000, "K1", day=20))
    elif invalid == "amount":
        right.append(_row(R, "peer", 12345, "K1"))
    if mirror:
        left, right = [replace(r, side=L) for r in right], [replace(r, side=R) for r in left]
    result = pipeline.run(left, right, CFG)
    assert result == pipeline.run(left[::-1], right[::-1], CFG)
    assert not result.confirmed and not result.ambiguous
    assert len(result.unmatched) == len(left) + len(right)
    assert len(global_pipeline().run(left, right, CFG).confirmed) == 1


@pytest.mark.parametrize("batch", [False, True])
def test_partial_key_requires_review_with_authority_but_no_exclusion(batch: bool) -> None:
    left = [_row(L, "total", 10000, "K1")]
    right = [_row(R, "a", 4000), _row(R, "b", 6000)] if batch else [_row(R, "a", 10000)]
    pipeline = global_pipeline(strong_keys_authoritative=True)
    result = pipeline.run(left, right, CFG)
    assert not result.confirmed
    assert result.ambiguous[0].kind is AmbiguityKind.STRONG_KEY_CONFLICT
    unkeyed = [replace(left[0], strong_key=None)]
    assert len(pipeline.run(unkeyed, right, CFG).confirmed) == 1
    assert (
        len(global_pipeline(strong_keys_exclude_batches=True).run(left, right, CFG).confirmed) == 1
    )


def test_conflicting_batch_cannot_steal_a_legitimate_pair() -> None:
    pipeline = global_pipeline()
    left = [_row(L, "a", 4000, "K1"), _row(L, "b", 6000, "K2")]
    right = [_row(R, "total", 10000, "K3"), _row(R, "peer", 4000, "K1", day=1)]
    result = pipeline.run(left, right, CFG)
    (match,) = result.confirmed
    assert match.left_ids == ("a",) and match.right_ids == ("peer",)
    assert not result.ambiguous
    assert {r.record_id for r in result.unmatched} == {"b", "total"}
    limited = replace(CFG, budgets=ResourceBudgets(max_search_nodes=10))
    stopped = pipeline.run(left, right, limited)
    assert not stopped.confirmed and not stopped.unmatched
    assert stopped.ambiguous[0].kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
    assert result == pipeline.run(left[::-1], right[::-1], CFG)


@pytest.mark.parametrize("mirror", [False, True])
def test_protected_part_cannot_be_consumed_by_an_unkeyed_anchor(mirror: bool) -> None:
    pipeline = global_pipeline(strong_keys_authoritative=True, strong_keys_exclude_batches=True)
    left = [_row(L, "a", 4000, "K1"), _row(L, "b", 6000)]
    right = [_row(R, "total", 10000)]
    if mirror:
        left, right = [replace(r, side=L) for r in right], [replace(r, side=R) for r in left]
    assert len(pipeline.run(left, right, CFG).unmatched) == 3
