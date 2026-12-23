"""Reasons for unassigned rows after global arbitration."""

from dataclasses import replace
from datetime import date, timedelta
from unittest.mock import patch

import pytest

from lastro import (
    CalendarMode,
    CanonicalRecord,
    CurrencyCode,
    DateWindowPolicy,
    FeeRule,
    Money,
    ReconciliationConfig,
    Side,
    TolerancePolicy,
    UnmatchedReasonCode,
)
from lastro.engine import PairwiseCostPolicy, global_diagnostics, global_pipeline
from lastro.engine.exact import _day

L, R = Side.LEFT, Side.RIGHT
CFG = ReconciliationConfig()
MDR = replace(CFG, fee_rules=(FeeRule("mdr", rate_bps=279),))


def _row(
    side: Side, rid: str, value: int, day: int = 0, currency: str = "BRL", key: str | None = None
) -> CanonicalRecord:
    return CanonicalRecord(
        rid,
        side,
        Money(value, CurrencyCode(currency)),
        date(2026, 1, 9) + timedelta(days=day),
        strong_key=key,
    )


@pytest.mark.parametrize(
    ("peer", "reason"),
    [
        (_row(R, "x", 10000, day=-2), UnmatchedReasonCode.OUTSIDE_DATE_WINDOW),
        (_row(R, "x", 10000, day=4), UnmatchedReasonCode.OUTSIDE_DATE_WINDOW),
        (_row(R, "x", 10000, day=5, currency="USD"), UnmatchedReasonCode.CURRENCY_MISMATCH),
        (_row(R, "x", 10002, day=3), UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE),
        (_row(R, "x", 9998, day=-1), UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE),
        (_row(R, "x", -10000), UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE),
        (_row(R, "x", 0), UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE),
    ],
)
def test_both_sides_get_the_most_specific_proven_reason(
    peer: CanonicalRecord, reason: UnmatchedReasonCode
) -> None:
    cfg = replace(CFG, tolerance=TolerancePolicy(max_residual_minor=1))
    result = global_pipeline().run([_row(L, "x", 10000)], [peer], cfg)
    assert {(r.side, r.reason_code) for r in result.unmatched} == {(L, reason), (R, reason)}


@pytest.mark.parametrize("side", [L, R])
def test_no_opposite_source(side: Side) -> None:
    records = [_row(side, "a", 1)]
    result = global_pipeline().run(records if side is L else [], records if side is R else [], CFG)
    (orphan,) = result.unmatched
    assert orphan.reason_code is UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW


def test_business_window_and_fee_reversal_on_reused_pipeline() -> None:
    cfg = replace(MDR, window=DateWindowPolicy(0, 1, CalendarMode.BUSINESS_DAYS))
    pipeline = global_pipeline()
    left = [_row(L, "a", -97210)]
    right = [_row(R, "b", -100000, day=3)]
    (match,) = pipeline.run(left, right, cfg).confirmed
    assert match.explanation.fee_rule_name == "mdr"
    for delay, reason in (
        (3, UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE),
        (4, UnmatchedReasonCode.OUTSIDE_DATE_WINDOW),
    ):
        result = pipeline.run(left, [_row(R, "b", -100000, day=delay)], replace(cfg, fee_rules=()))
        assert len(result.unmatched) == 2 and all(r.reason_code is reason for r in result.unmatched)
    assert pipeline.run(left, right, cfg).confirmed == (match,)


@pytest.mark.parametrize("value", [100000, 97210])
def test_reserved_peer_can_block_an_exact_or_fee_pair(value: int) -> None:
    pipeline = global_pipeline(strong_keys_authoritative=True, strong_keys_exclude_batches=True)
    left = [_row(L, "keyed", 100000, key="K")]
    right = [_row(R, "keyed", 100000, key="K"), _row(R, "other", value)]
    result = pipeline.run(left, right, MDR)
    assert len(result.confirmed) == 1
    (orphan,) = result.unmatched
    assert orphan.record_id == "other"
    assert orphan.reason_code is UnmatchedReasonCode.BLOCKED_BY_CONFIRMED_PEER


@pytest.mark.parametrize("mirror", [False, True])
def test_second_member_of_confirmed_batch_blocks_a_more_expensive_pair(mirror: bool) -> None:
    left = [_row(L, "a", 4000), _row(L, "b", 6000)]
    right = [_row(R, "total", 10000), _row(R, "other", 6000, day=1)]
    if mirror:
        left, right = [replace(r, side=L) for r in right], [replace(r, side=R) for r in left]
    result = global_pipeline().run(left, right, CFG)
    assert len(result.confirmed) == 1
    (orphan,) = result.unmatched
    assert orphan.record_id == "other"
    assert orphan.reason_code is UnmatchedReasonCode.BLOCKED_BY_CONFIRMED_PEER


@pytest.mark.parametrize("value", [97210, 100000])
def test_suppressed_pair_is_not_evidence_of_an_amount_mismatch(value: int) -> None:
    pipeline = global_pipeline(policy=PairwiseCostPolicy(max_pair_cost=0))
    result = pipeline.run([_row(L, "a", 100000)], [_row(R, "b", value, day=1)], MDR)
    assert len(result.unmatched) == 2
    assert all(r.reason_code is UnmatchedReasonCode.UNSPECIFIED for r in result.unmatched)


def test_abstaining_from_an_admissible_batch_is_not_an_amount_mismatch() -> None:
    pipeline = global_pipeline(policy=PairwiseCostPolicy(unmatched_record_cost=1))
    left = [_row(L, "a", 4000), _row(L, "b", 6000)]
    result = pipeline.run(left, [_row(R, "total", 10000, day=1)], CFG)
    assert len(result.unmatched) == 3
    assert all(r.reason_code is UnmatchedReasonCode.UNSPECIFIED for r in result.unmatched)


def test_a_peer_in_review_is_not_a_confirmed_blocker() -> None:
    left = [_row(L, "a", 100), _row(L, "b", 100), _row(L, "other", 100, day=1)]
    result = global_pipeline().run(left, [_row(R, "r", 100)], CFG)
    assert len(result.ambiguous) == 1 and not result.confirmed
    (orphan,) = result.unmatched
    assert orphan.reason_code is UnmatchedReasonCode.UNSPECIFIED


def test_sparse_windows_index_each_side_once() -> None:
    count = 500
    left = [_row(L, str(i), 100, day=10 * i) for i in range(count)]
    right = [_row(R, str(i), 100, day=10 * i + 5) for i in range(count)]
    with patch.object(global_diagnostics, "_day", wraps=_day) as day:
        result = global_pipeline().run(left, right, CFG)
    assert len(result.unmatched) == 2 * count
    assert all(r.reason_code is UnmatchedReasonCode.OUTSIDE_DATE_WINDOW for r in result.unmatched)
    assert day.call_count <= 4 * count
