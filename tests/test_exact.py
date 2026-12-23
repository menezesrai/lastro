"""Adversarial checks for the public exact pipeline."""

from dataclasses import replace
from datetime import date, timedelta
from itertools import combinations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from lastro import (
    AmbiguityKind,
    CalendarMode,
    CanonicalRecord,
    CurrencyCode,
    DateWindowPolicy,
    FeeRule,
    Money,
    ReconciliationConfig,
    ResourceBudgets,
    ResourceLimitError,
    Side,
    SourceProvenance,
    TolerancePolicy,
    UnmatchedReasonCode,
)
from lastro.engine import exact_pipeline

CONFIG = ReconciliationConfig()
L, R = Side.LEFT, Side.RIGHT


def _row(
    side: Side, rid: str, amount: int, day: int = 0, key: str | None = None, currency: str = "BRL"
) -> CanonicalRecord:
    return CanonicalRecord(
        rid,
        side,
        Money(amount, CurrencyCode(currency)),
        date(2026, 1, 5) + timedelta(days=day),
        strong_key=key,
    )


@pytest.mark.parametrize("amount", [-100, 0, 100])
@pytest.mark.parametrize("day", [-1, 0, 3])
def test_signed_exact_pair_and_inclusive_window(amount: int, day: int) -> None:
    left = _row(L, "same", amount, key="unique")
    right = _row(R, "same", amount, day, "unique")
    result = exact_pipeline().run([left], [right], CONFIG)
    (decision,) = result.confirmed
    assert decision.rule_name == "exact_amount_window"
    assert decision.explanation.left_total_minor == decision.explanation.right_total_minor == amount
    assert decision.explanation.residual_minor == 0
    assert result.metrics.confirmed_groups == 1


@pytest.mark.parametrize(
    ("right", "reason"),
    [
        (_row(R, "b", -100, key="K"), UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE),
        (_row(R, "b", 101, key="K"), UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE),
        (_row(R, "b", 100, key="K", currency="USD"), UnmatchedReasonCode.CURRENCY_MISMATCH),
        (_row(R, "b", 100, -2, "K"), UnmatchedReasonCode.OUTSIDE_DATE_WINDOW),
        (_row(R, "b", 100, 4, "K"), UnmatchedReasonCode.OUTSIDE_DATE_WINDOW),
    ],
)
def test_key_never_overrides_financial_or_time_checks(
    right: CanonicalRecord, reason: UnmatchedReasonCode
) -> None:
    pipeline = exact_pipeline(strong_keys_authoritative=True, strong_keys_exclude_batches=True)
    result = pipeline.run(
        [_row(L, "a", 100, key="K")],
        [right],
        ReconciliationConfig(tolerance=TolerancePolicy(max_residual_minor=1)),
    )
    assert not result.confirmed
    assert [r.reason_code for r in result.unmatched] == [reason, reason]


def test_business_window_and_empty_source() -> None:
    left, right = [_row(L, "a", 75, 4)], [_row(R, "b", 75, 7)]
    config = ReconciliationConfig(window=DateWindowPolicy(0, 1, CalendarMode.BUSINESS_DAYS))
    assert exact_pipeline().run(left, right, config).confirmed
    (orphan,) = exact_pipeline().run([], right, config).unmatched
    assert orphan.reason_code is UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW


@pytest.mark.parametrize(
    ("authority", "excluded", "enabled"),
    [
        (False, False, True),
        (True, False, True),
        (False, True, True),
        (True, True, False),
        (True, True, True),
    ],
)
def test_only_an_explicit_bilateral_guarantee_can_bypass_batch_competition(
    authority: bool, excluded: bool, enabled: bool
) -> None:
    left = [_row(L, "a", 100, key="K"), _row(L, "b", 60), _row(L, "c", 40)]
    right = [_row(R, "d", 100, key="K")]
    pipeline = exact_pipeline(
        strong_keys_authoritative=authority, strong_keys_exclude_batches=excluded
    )
    config = ReconciliationConfig(enable_strong_key_fast_path=enabled)
    result = pipeline.run(left, right, config)
    assert result == pipeline.run(left[::-1], right, config)
    if authority and excluded and enabled:
        (decision,) = result.confirmed
        assert decision.rule_name == "exact_authoritative_key"
        assert decision.left_ids == ("a",)
        assert "batches_excluded" in decision.evidence
        assert len(result.unmatched) == 2
    else:
        assert not result.confirmed
        (case,) = result.ambiguous
        assert case.kind is AmbiguityKind.COMPETING_HYPOTHESES
        assert case.left_ids == ("a", "b", "c")
        assert len(case.hypotheses) == 1
        assert "batch" in case.reason


@pytest.mark.parametrize("side", [L, R])
@pytest.mark.parametrize("trusted", [False, True])
def test_global_key_conflict_survives_blocking(side: Side, trusted: bool) -> None:
    left = [_row(L, "a", 100, key="K")]
    right = [_row(R, "b", 100, key="K")]
    (left if side is L else right).append(_row(side, "c", -30, 550, "K", "USD"))
    pipeline = exact_pipeline(
        strong_keys_authoritative=trusted, strong_keys_exclude_batches=trusted
    )
    result = pipeline.run(left, right, CONFIG)
    assert not result.confirmed and not result.unmatched
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.STRONG_KEY_CONFLICT
    assert len(case.left_ids) + len(case.right_ids) == 3


def test_tie_chain_is_not_resolved_by_order_or_provenance() -> None:
    left = [_row(L, "a", 75), _row(L, "b", 75, 3)]
    right = [_row(R, "c", 75, -1), _row(R, "d", 75, 3)]
    result = exact_pipeline().run(left, right, CONFIG)
    assert not result.confirmed
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.TIE_WITHIN_EPSILON
    assert len(case.hypotheses) == 3
    moved = [
        replace(r, provenance=SourceProvenance("sample", i, "a" * 64))
        for i, r in enumerate(left[::-1], 1)
    ]
    assert exact_pipeline().run(moved, right[::-1], CONFIG) == result


def test_authoritative_peer_is_reserved_only_after_both_guarantees() -> None:
    left = [_row(L, "a", 100, key="K"), _row(L, "b", 100)]
    right = [_row(R, "d", 100, key="K")]
    pipeline = exact_pipeline(strong_keys_authoritative=True, strong_keys_exclude_batches=True)
    outcome = pipeline.run(left, right, CONFIG)
    assert outcome.confirmed[0].left_ids == ("a",)
    assert outcome.unmatched[0].reason_code is UnmatchedReasonCode.BLOCKED_BY_CONFIRMED_PEER
    assert not exact_pipeline().run(left, right, CONFIG).confirmed
    assert not pipeline.run(left[1:], right, CONFIG).confirmed
    assert not pipeline.run([_row(L, "a", 100, key="other")], right, CONFIG).confirmed
    with pytest.raises(TypeError):
        exact_pipeline(strong_keys_authoritative=1, strong_keys_exclude_batches=True)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "cfg",
    [
        ReconciliationConfig(tolerance=TolerancePolicy(max_residual_minor=1)),
        ReconciliationConfig(fee_rules=(FeeRule("fixed", fixed_minor=1),)),
    ],
)
def test_possible_batch_with_fee_or_residual_blocks_exact_confirmation(
    cfg: ReconciliationConfig,
) -> None:
    left = [_row(L, "a", 100), _row(L, "b", 61), _row(L, "c", 40)]
    right = [_row(R, "d", 100)]
    result = exact_pipeline().run(left, right, cfg)
    assert not result.confirmed
    assert result.ambiguous[0].kind is AmbiguityKind.COMPETING_HYPOTHESES


def test_both_directions_and_a_pair_that_can_be_a_batch_part() -> None:
    left = [_row(L, "a", -60), _row(L, "b", -100)]
    right = [_row(R, "c", -60), _row(R, "d", -40)]
    result = exact_pipeline().run(left, right, CONFIG)
    assert not result.confirmed and not result.unmatched
    assert result.ambiguous[0].kind is AmbiguityKind.COMPETING_HYPOTHESES
    more = [_row(L, str(i), a) for i, a in enumerate([100, 150, 120, 130])]
    (case,) = exact_pipeline().run(more, [_row(R, "r", 250)], CONFIG).ambiguous
    assert case.kind is AmbiguityKind.COMPETING_HYPOTHESES and not case.hypotheses


def test_dense_component_and_budget_isolation() -> None:
    left = [_row(L, str(i), 75) for i in range(2000)] + [_row(L, "safe", 10, 14)]
    right = [_row(R, str(i), 75) for i in range(2000)] + [_row(R, "safe", 10, 14)]
    result = exact_pipeline().run(left, right, CONFIG)
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
    assert not case.hypotheses and len(case.left_ids) == len(case.right_ids) == 2000
    assert result.confirmed[0].left_ids == ("safe",)
    with pytest.raises(ResourceLimitError):
        exact_pipeline().run(
            left, right, ReconciliationConfig(budgets=ResourceBudgets(max_rows_per_side=2000))
        )


def test_interruption_discards_partial_search_even_during_batch_guard() -> None:
    left = [_row(L, "a", 100), _row(L, "b", 60), _row(L, "c", 40)]
    right = [_row(R, "r", 100)]
    for limit in [1, 2, 3, 4]:
        config = ReconciliationConfig(budgets=ResourceBudgets(max_search_nodes=limit))
        result = exact_pipeline().run(left, right, config)
        assert not result.confirmed and result.metrics.budget_exceeded_cases == 1
    ticks = iter([0] * 6)
    result = exact_pipeline(clock_ns=lambda: next(ticks, 3_000_000_000)).run(left, right, CONFIG)
    assert not result.confirmed and result.metrics.budget_exceeded_cases == 1
    assert "timeout" in result.ambiguous[0].reason
    config = ReconciliationConfig(budgets=ResourceBudgets(max_search_nodes=2))
    assert exact_pipeline().run(left[:1], right, config).confirmed


_ROWS = st.lists(st.tuples(st.integers(1, 8), st.integers(-4, 4)), max_size=6)


@given(_ROWS, _ROWS)
def test_confirmations_are_disjoint_from_every_other_small_exact_sum(
    lhs: list[tuple[int, int]], rhs: list[tuple[int, int]]
) -> None:
    left = [_row(L, str(i), amount, day) for i, (amount, day) in enumerate(lhs)]
    right = [_row(R, str(i), amount, day) for i, (amount, day) in enumerate(rhs)]
    result = exact_pipeline(clock_ns=lambda: 0).run(left, right, CONFIG)
    assert result == exact_pipeline(clock_ns=lambda: 0).run(left[::-1], right[::-1], CONFIG)
    for decision in result.confirmed:
        pair = (decision.left_ids, decision.right_ids)
        for anchors, parts in ((left, right), (right, left)):
            for anchor in anchors:
                for size in range(1, len(parts) + 1):
                    for subset in combinations(parts, size):
                        if sum(r.money.amount_minor for r in subset) != anchor.money.amount_minor:
                            continue
                        a, b = ((anchor,), subset) if anchor.side is L else (subset, (anchor,))
                        if not all(
                            -1 <= (y.booking_date - x.booking_date).days <= 3 for x in a for y in b
                        ):
                            continue
                        ids = (tuple(r.record_id for r in a), tuple(r.record_id for r in b))
                        if pair[0][0] in ids[0] or pair[1][0] in ids[1]:
                            assert ids == pair
