"""Seeded BRL examples with a hand-specified answer key independent of matching."""

from dataclasses import dataclass
from datetime import date, timedelta
from hashlib import sha256
from random import Random

from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, Side, SourceProvenance

_BRL = CurrencyCode("BRL")


@dataclass(frozen=True, slots=True)
class ExpectedLink:
    """One possible settlement. The left side is gross and the right side is net."""

    left_ids: tuple[str, ...]
    right_ids: tuple[str, ...]
    fee_minor: int = 0


@dataclass(frozen=True, slots=True)
class GroundTruth:
    """Each ambiguous group lists mutually exclusive alternatives, with no winner."""

    confirmed: tuple[ExpectedLink, ...]
    ambiguous: tuple[tuple[ExpectedLink, ...], ...]
    unmatched_left_ids: tuple[str, ...]
    unmatched_right_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class BenchmarkDataset:
    seed: int
    left: tuple[CanonicalRecord, ...]
    right: tuple[CanonicalRecord, ...]
    truth: GroundTruth


class _Source:
    """Allocate opaque IDs before shuffling, then assign physical row numbers."""

    def __init__(self, side: Side, seed: int) -> None:
        self.side = side
        self.seed = seed
        self.rows: list[tuple[str, date, int]] = []

    def add(self, day: date, *amounts: int) -> tuple[str, ...]:
        ids = []
        for amount in amounts:
            identity = f"{self.seed}:{self.side.value}:{len(self.rows)}"
            record_id = sha256(identity.encode()).hexdigest()[:24]
            self.rows.append((record_id, day, amount))
            ids.append(record_id)
        return tuple(ids)

    def records(self, rng: Random) -> tuple[CanonicalRecord, ...]:
        rng.shuffle(self.rows)
        source_name = f"synthetic-{self.side.value.lower()}.csv"
        records = []
        for row_number, (record_id, day, amount) in enumerate(self.rows, start=1):
            raw = f"{day.isoformat()},BRL,{amount}".encode()
            records.append(
                CanonicalRecord(
                    record_id=record_id,
                    side=self.side,
                    money=Money(amount, _BRL),
                    booking_date=day,
                    provenance=SourceProvenance(source_name, row_number, sha256(raw).hexdigest()),
                )
            )
        return tuple(records)


def generate_dataset(seed: int) -> BenchmarkDataset:
    """Generate weekly, isolated cases in cents, including a 279 bps D+2 settlement.

    The seed varies the simple control, identifiers and source order. Fixed amounts
    keep the competing subsets and the exact fee example comparable across runs.
    """
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise TypeError("seed must be an integer")
    rng = Random(seed)  # noqa: S311 - reproducible fixtures, no security-sensitive values
    left, right = _Source(Side.LEFT, seed), _Source(Side.RIGHT, seed)
    start = date(2026, 1, 5)

    def week(index: int) -> date:
        return start + timedelta(weeks=index)

    d2 = timedelta(days=2)
    control = rng.randint(31_000, 39_999)
    confirmed = (
        ExpectedLink(left.add(week(0), control), right.add(week(0), control)),
        ExpectedLink(left.add(week(1), 4_280), right.add(week(1) + d2, 4_280)),
        ExpectedLink(left.add(week(2), 100_000), right.add(week(2) + d2, 97_210), fee_minor=2_790),
        ExpectedLink(left.add(week(3), 1_125, 2_375), right.add(week(3), 3_500)),
        ExpectedLink(left.add(week(4), 8_000), right.add(week(4), 3_250, 4_750)),
    )

    duplicate_ids = left.add(week(5), 7_500, 7_500)
    deposit_75 = right.add(week(5), 7_500)
    deposit_100 = right.add(week(6), 10_000)
    deposit_250 = right.add(week(7), 25_000)
    ambiguous = (
        tuple(ExpectedLink((record_id,), deposit_75) for record_id in duplicate_ids),
        (
            ExpectedLink(left.add(week(6), 10_000), deposit_100),
            ExpectedLink(left.add(week(6), 6_000, 4_000), deposit_100),
        ),
        (
            ExpectedLink(left.add(week(7), 10_000, 15_000), deposit_250),
            ExpectedLink(left.add(week(7), 12_000, 13_000), deposit_250),
        ),
    )
    truth = GroundTruth(
        confirmed=confirmed,
        ambiguous=ambiguous,
        unmatched_left_ids=left.add(week(8), 5_031),
        unmatched_right_ids=right.add(week(9), 9_702),
    )
    return BenchmarkDataset(seed, left.records(rng), right.records(rng), truth)
