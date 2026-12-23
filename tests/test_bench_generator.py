"""Check the answer key against individual records and exhaustive small subsets."""

from collections import Counter
from datetime import timedelta
from hashlib import sha256
from itertools import combinations
from random import getstate

import pytest

from lastro.bench.generator import ExpectedLink, generate_dataset
from lastro.domain.money import CurrencyCode
from lastro.domain.records import CanonicalRecord, Side


def test_seed_reproduces_inputs_and_truth_without_changing_global_rng() -> None:
    state = getstate()
    first = generate_dataset(42)
    other = generate_dataset(43)
    assert generate_dataset(42) == first
    assert getstate() == state
    assert first.seed == 42
    assert {r.money for r in first.left} != {r.money for r in other.left}
    assert [r.booking_date for r in first.right] != [r.booking_date for r in other.right]


def test_bool_is_not_a_seed() -> None:
    with pytest.raises(TypeError):
        generate_dataset(True)


@pytest.mark.parametrize("seed", [0, -1, 42, 2**64])
def test_sources_and_truth_conserve_every_record_once(seed: int) -> None:
    data = generate_dataset(seed)
    truth = data.truth
    assert (len(data.left), len(data.right)) == (16, 10)
    assert len({r.record_id for r in (*data.left, *data.right)}) == 26
    for side, records in ((Side.LEFT, data.left), (Side.RIGHT, data.right)):
        for row_number, record in enumerate(records, start=1):
            assert record.side is side
            assert type(record.money.amount_minor) is int
            assert record.money.currency == CurrencyCode("BRL")
            source = record.provenance
            assert source is not None
            assert source.source_name == f"synthetic-{side.value.lower()}.csv"
            assert source.row_number == row_number
            raw = f"{record.booking_date.isoformat()},BRL,{record.money.amount_minor}".encode()
            assert source.raw_fingerprint_sha256 == sha256(raw).hexdigest()

    left = {r.record_id: r for r in data.left}
    right = {r.record_id: r for r in data.right}
    used_left = Counter(truth.unmatched_left_ids)
    used_right = Counter(truth.unmatched_right_ids)
    for link in truth.confirmed:
        used_left.update(link.left_ids)
        used_right.update(link.right_ids)
        _check_balance(link, left, right)
    for alternatives in truth.ambiguous:
        # A shared deposit counts once for the case, once per option for arithmetic.
        used_left.update({rid for link in alternatives for rid in link.left_ids})
        used_right.update({rid for link in alternatives for rid in link.right_ids})
        for link in alternatives:
            _check_balance(link, left, right)
    assert used_left == Counter(left.keys())
    assert used_right == Counter(right.keys())
    (left_orphan,) = truth.unmatched_left_ids
    (right_orphan,) = truth.unmatched_right_ids
    assert all(abs((left[left_orphan].booking_date - r.booking_date).days) > 3 for r in data.right)
    assert all(abs((right[right_orphan].booking_date - r.booking_date).days) > 3 for r in data.left)


def _check_balance(
    link: ExpectedLink, left: dict[str, CanonicalRecord], right: dict[str, CanonicalRecord]
) -> None:
    assert len(set(link.left_ids)) == len(link.left_ids) > 0
    assert len(set(link.right_ids)) == len(link.right_ids) > 0
    gross = sum(left[rid].money.amount_minor for rid in link.left_ids)
    net = sum(right[rid].money.amount_minor for rid in link.right_ids)
    assert gross - link.fee_minor == net


def test_confirmed_controls_include_both_batch_directions_and_exact_d2_fee() -> None:
    data = generate_dataset(42)
    records = {r.record_id: r for r in (*data.left, *data.right)}
    controls = set()
    for link in data.truth.confirmed:
        gross = tuple(sorted(records[rid].money.amount_minor for rid in link.left_ids))
        net = tuple(sorted(records[rid].money.amount_minor for rid in link.right_ids))
        delays = {
            (records[r].booking_date - records[lid].booking_date).days
            for lid in link.left_ids
            for r in link.right_ids
        }
        (delay,) = delays
        controls.add((gross, net, delay, link.fee_minor))

    assert len(controls) == 5
    assert any(gross == net and delay == fee == 0 for gross, net, delay, fee in controls)
    assert ((4_280,), (4_280,), 2, 0) in controls
    assert ((100_000,), (97_210,), 2, 100_000 * 279 // 10_000) in controls
    assert ((1_125, 2_375), (3_500,), 0, 0) in controls
    assert ((8_000,), (3_250, 4_750), 0, 0) in controls


def test_review_contains_all_exact_subsets_without_promoting_a_winner() -> None:
    data = generate_dataset(42)
    left = {r.record_id: r for r in data.left}
    right = {r.record_id: r for r in data.right}
    amounts_by_deposit = {}
    for alternatives in data.truth.ambiguous:
        assert len(alternatives) == 2
        (deposit_ids,) = {link.right_ids for link in alternatives}
        (deposit_id,) = deposit_ids
        deposit = right[deposit_id]
        pool = [
            r for r in data.left if abs(r.booking_date - deposit.booking_date) <= timedelta(days=3)
        ]
        assert all(r.booking_date == deposit.booking_date for r in pool)
        assert all(r.strong_key is None for r in (*pool, deposit))
        exact = {
            frozenset(r.record_id for r in subset)
            for size in range(1, len(pool) + 1)
            for subset in combinations(pool, size)
            if sum(r.money.amount_minor for r in subset) == deposit.money.amount_minor
        }
        assert len(exact) == 2
        assert {frozenset(link.left_ids) for link in alternatives} == exact
        amounts_by_deposit[deposit.money.amount_minor] = sorted(
            sorted(left[rid].money.amount_minor for rid in ids) for ids in exact
        )
        if deposit.money.amount_minor == 7_500:
            first, second = pool
            assert first.provenance is not None and second.provenance is not None
            assert (
                first.provenance.raw_fingerprint_sha256 == second.provenance.raw_fingerprint_sha256
            )
            assert first.record_id != second.record_id

    assert amounts_by_deposit == {
        7_500: [[7_500], [7_500]],
        10_000: [[4_000, 6_000], [10_000]],
        25_000: [[10_000, 15_000], [12_000, 13_000]],
    }
