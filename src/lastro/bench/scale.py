"""Reproducible scale benchmark generators and measurement runner (100% stdlib)."""

from __future__ import annotations

import time
import tracemalloc
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from hashlib import sha256
from random import Random

from lastro.bench.evaluation import Ratio, evaluate
from lastro.bench.generator import BenchmarkDataset, ExpectedLink, GroundTruth
from lastro.domain.config import ReconciliationConfig
from lastro.domain.money import CurrencyCode, FeeRule, Money, RoundingMode
from lastro.domain.records import CanonicalRecord, Side, SourceProvenance
from lastro.engine.exact import exact_pipeline
from lastro.engine.global_pipeline import global_pipeline
from lastro.engine.pipeline import ReconciliationPipeline

_BRL = CurrencyCode("BRL")
_DEFAULT_MDR_BPS = 279
_DEFAULT_MDR_RULE = FeeRule(name="mdr", rate_bps=_DEFAULT_MDR_BPS)
_MAX_SPARSE_GROUPS = 250_000


@dataclass(frozen=True, slots=True)
class ScaleBenchmarkReport:
    """Measured runtime, memory, decision counts, and accuracy for one scale run."""

    profile: str
    pair_count: int
    seed: int
    engine: str
    include_fees: bool
    include_batches: bool
    left_total: int
    right_total: int
    elapsed_ms: float
    peak_memory_kib: float
    confirmed: int
    expected_confirmed: int
    ambiguous: int
    budget_exceeded_cases: int
    unmatched: int
    false_positives: int
    precision_groups: Ratio
    recall_groups: Ratio
    precision_records: Ratio
    recall_records: Ratio


class _ScaleSource:
    """Deterministic opaque record builder for synthetic scale benchmarks."""

    __slots__ = ("rows", "seed", "side", "tag")

    def __init__(self, side: Side, seed: int, tag: str) -> None:
        self.side = side
        self.seed = seed
        self.tag = tag
        self.rows: list[tuple[str, date, int]] = []

    def add(self, day: date, *amounts: int) -> tuple[str, ...]:
        ids: list[str] = []
        base_idx = len(self.rows)
        prefix = f"{self.tag}:{self.seed}:{self.side.value}:"
        for offset, amount in enumerate(amounts):
            identity = f"{prefix}{base_idx + offset}"
            record_id = sha256(identity.encode("ascii")).hexdigest()[:24]
            self.rows.append((record_id, day, amount))
            ids.append(record_id)
        return tuple(ids)

    def records(self, rng: Random) -> tuple[CanonicalRecord, ...]:
        rng.shuffle(self.rows)
        source_name = f"scale-{self.tag}-{self.side.value.lower()}.csv"
        built: list[CanonicalRecord] = []
        for row_number, (record_id, day, amount) in enumerate(self.rows, start=1):
            raw = f"{day.isoformat()},BRL,{amount}".encode("ascii")
            built.append(
                CanonicalRecord(
                    record_id=record_id,
                    side=self.side,
                    money=Money(amount, _BRL),
                    booking_date=day,
                    provenance=SourceProvenance(
                        source_name=source_name,
                        row_number=row_number,
                        raw_fingerprint_sha256=sha256(raw).hexdigest(),
                    ),
                )
            )
        return tuple(built)


def _require_positive_int(value: object, name: str, *, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value < 1:
        raise ValueError(f"{name} must be >= 1")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return value


def _require_seed(seed: object) -> int:
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise TypeError("seed must be an integer")
    return seed


def generate_sparse_scale_dataset(
    pair_count: int,
    *,
    seed: int = 0,
    include_fees: bool = True,
    include_batches: bool = True,
) -> BenchmarkDataset:
    """Generate `pair_count` isolated realistic groups spread across non-overlapping windows.

    Mixes 1:1 D+0 (40%), 1:1 D+2 (20%), 1:1 D+2 with MDR 279 bps (20% when `include_fees`),
    2:1 D+0 batches (15% when `include_batches`), and isolated left/right orphans (5%).
    """
    count = _require_positive_int(pair_count, "pair_count", maximum=_MAX_SPARSE_GROUPS)
    checked_seed = _require_seed(seed)
    if not isinstance(include_fees, bool) or not isinstance(include_batches, bool):
        raise TypeError("include_fees and include_batches must be bool")

    rng = Random(checked_seed)  # noqa: S311 - reproducible synthetic benchmark
    left = _ScaleSource(Side.LEFT, checked_seed, "sparse")
    right = _ScaleSource(Side.RIGHT, checked_seed, "sparse")

    start = date(2026, 1, 5)
    d2 = timedelta(days=2)
    d5 = timedelta(days=5)

    confirmed: list[ExpectedLink] = []
    unmatched_left: list[str] = []
    unmatched_right: list[str] = []

    for idx in range(count):
        slot_day = start + timedelta(days=idx * 10)
        bucket = idx % 20

        if bucket < 8:
            amount = rng.randint(1_500, 250_000)
            confirmed.append(ExpectedLink(left.add(slot_day, amount), right.add(slot_day, amount)))
        elif bucket < 12:
            amount = rng.randint(1_500, 250_000)
            confirmed.append(
                ExpectedLink(left.add(slot_day, amount), right.add(slot_day + d2, amount))
            )
        elif bucket < 16:
            if include_fees:
                gross = rng.randint(5_000, 250_000)
                fee = _DEFAULT_MDR_RULE.compute_fee_minor(gross, RoundingMode.HALF_UP)
                net = gross - fee
                confirmed.append(
                    ExpectedLink(
                        left.add(slot_day, gross),
                        right.add(slot_day + d2, net),
                        fee_minor=fee,
                    )
                )
            else:
                amount = rng.randint(1_500, 250_000)
                confirmed.append(
                    ExpectedLink(left.add(slot_day, amount), right.add(slot_day + d2, amount))
                )
        elif bucket < 19:
            if include_batches:
                part_a = rng.randint(1_000, 100_000)
                part_b = rng.randint(1_000, 100_000)
                confirmed.append(
                    ExpectedLink(
                        left.add(slot_day, part_a, part_b),
                        right.add(slot_day, part_a + part_b),
                    )
                )
            else:
                amount = rng.randint(1_500, 250_000)
                confirmed.append(
                    ExpectedLink(left.add(slot_day, amount), right.add(slot_day, amount))
                )
        else:
            orphan_left_amt = rng.randint(1_500, 250_000)
            orphan_right_amt = rng.randint(1_500, 250_000)
            unmatched_left.extend(left.add(slot_day, orphan_left_amt))
            unmatched_right.extend(right.add(slot_day + d5, orphan_right_amt))

    truth = GroundTruth(
        confirmed=tuple(confirmed),
        ambiguous=(),
        unmatched_left_ids=tuple(unmatched_left),
        unmatched_right_ids=tuple(unmatched_right),
    )
    return BenchmarkDataset(
        seed=checked_seed,
        left=left.records(rng),
        right=right.records(rng),
        truth=truth,
    )


def generate_dense_window_dataset(
    pair_count: int,
    *,
    seed: int = 0,
    include_fee: bool = True,
) -> BenchmarkDataset:
    """Generate `pair_count` distinct pairs landing on the exact same date (worst-case window).

    Amounts are drawn with step 2 from `[base, 1.8 * base)` so `2 * min_net > max_gross`,
    eliminating accidental 2:1 or 1:2 sum collisions and keeping ground truth unambiguous.
    """
    count = _require_positive_int(pair_count, "pair_count", maximum=50_000)
    checked_seed = _require_seed(seed)
    if not isinstance(include_fee, bool):
        raise TypeError("include_fee must be bool")

    rng = Random(checked_seed)  # noqa: S311 - reproducible synthetic benchmark
    left = _ScaleSource(Side.LEFT, checked_seed, "dense")
    right = _ScaleSource(Side.RIGHT, checked_seed, "dense")

    day = date(2026, 3, 15)
    base = max(100_000, count * 4)
    upper = (base * 9) // 5  # 1.8 * base
    gross_amounts = rng.sample(range(base, upper, 2), count)

    confirmed: list[ExpectedLink] = []
    for gross in gross_amounts:
        if include_fee:
            fee = _DEFAULT_MDR_RULE.compute_fee_minor(gross, RoundingMode.HALF_UP)
            net = gross - fee
            confirmed.append(
                ExpectedLink(
                    left.add(day, gross),
                    right.add(day, net),
                    fee_minor=fee,
                )
            )
        else:
            confirmed.append(ExpectedLink(left.add(day, gross), right.add(day, gross)))

    truth = GroundTruth(
        confirmed=tuple(confirmed),
        ambiguous=(),
        unmatched_left_ids=(),
        unmatched_right_ids=(),
    )
    return BenchmarkDataset(
        seed=checked_seed,
        left=left.records(rng),
        right=right.records(rng),
        truth=truth,
    )


def _select_scale_pipeline(engine: str) -> ReconciliationPipeline:
    if engine == "global":
        return global_pipeline()
    if engine == "exact":
        return exact_pipeline()
    raise ValueError(f"Unsupported engine {engine!r}; expected 'global' or 'exact'")


def run_scale_benchmark(
    dataset: BenchmarkDataset,
    *,
    profile: str,
    pair_count: int,
    include_fees: bool = True,
    include_batches: bool = True,
    engine: str = "global",
    config: ReconciliationConfig | None = None,
    fee_bps: int = _DEFAULT_MDR_BPS,
) -> ScaleBenchmarkReport:
    """Run `pipeline.run` and `evaluate` measuring elapsed ms and peak traced memory in KiB."""
    if not isinstance(dataset, BenchmarkDataset):
        raise TypeError("dataset must be a BenchmarkDataset")
    pipeline = _select_scale_pipeline(engine)

    if config is None:
        rules: tuple[FeeRule, ...] = (
            (FeeRule(name="mdr", rate_bps=fee_bps),) if (include_fees and fee_bps > 0) else ()
        )
        run_config = ReconciliationConfig(seed=dataset.seed, fee_rules=rules)
    else:
        run_config = config

    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    tracemalloc.reset_peak()

    try:
        t0 = time.perf_counter_ns()
        result = pipeline.run(dataset.left, dataset.right, run_config)
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        if not was_tracing:
            tracemalloc.stop()

    evaluation = evaluate(result, dataset.truth)
    metrics = result.metrics

    return ScaleBenchmarkReport(
        profile=profile,
        pair_count=pair_count,
        seed=dataset.seed,
        engine=engine,
        include_fees=include_fees,
        include_batches=include_batches,
        left_total=metrics.left_total,
        right_total=metrics.right_total,
        elapsed_ms=elapsed_ms,
        peak_memory_kib=peak_bytes / 1024.0,
        confirmed=metrics.confirmed_groups,
        expected_confirmed=len(dataset.truth.confirmed),
        ambiguous=metrics.ambiguous_cases,
        budget_exceeded_cases=metrics.budget_exceeded_cases,
        unmatched=metrics.left_unmatched + metrics.right_unmatched,
        false_positives=evaluation.groups.false_positive_share.numerator,
        precision_groups=evaluation.groups.precision,
        recall_groups=evaluation.groups.recall,
        precision_records=evaluation.records.precision,
        recall_records=evaluation.records.recall,
    )


def format_scale_table(reports: Sequence[ScaleBenchmarkReport]) -> str:
    """Render a deterministic plain-text table of scale benchmark measurements."""
    headers = (
        "Perfil",
        "Grupos",
        "Taxa",
        "Reg (E/D)",
        "Confirmados",
        "Ambíguos",
        "Estouro",
        "Órfãos",
        "FP",
        "Tempo (ms)",
        "Pico (KiB)",
    )
    rows: list[tuple[str, ...]] = []
    for rep in reports:
        rows.append(
            (
                rep.profile,
                str(rep.pair_count),
                "sim" if rep.include_fees else "nao",
                f"{rep.left_total}/{rep.right_total}",
                f"{rep.confirmed}/{rep.expected_confirmed}",
                str(rep.ambiguous),
                str(rep.budget_exceeded_cases),
                str(rep.unmatched),
                str(rep.false_positives),
                f"{rep.elapsed_ms:.2f}",
                f"{rep.peak_memory_kib:.1f}",
            )
        )

    widths = [
        max(len(headers[col]), *(len(row[col]) for row in rows)) if rows else len(headers[col])
        for col in range(len(headers))
    ]
    header_line = " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))
    sep_line = "-+-".join("-" * widths[i] for i in range(len(headers)))
    lines = [header_line, sep_line]
    for row in rows:
        lines.append(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)


__all__ = [
    "ScaleBenchmarkReport",
    "format_scale_table",
    "generate_dense_window_dataset",
    "generate_sparse_scale_dataset",
    "run_scale_benchmark",
]
