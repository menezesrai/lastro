"""End-to-end vertical slice tests: CSV -> Normalization -> Exact -> JSON -> Evaluation."""

from __future__ import annotations

import csv
import hashlib
import json
import random
from dataclasses import replace
from pathlib import Path

import pytest

from lastro.bench.evaluation import Ratio, evaluate
from lastro.bench.generator import generate_dataset
from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    CandidateHypothesis,
    MatchDecision,
    ReconciliationResult,
    UnmatchedRecord,
)
from lastro.domain.errors import InputSecurityError
from lastro.domain.money import CurrencyCode
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine import exact_pipeline
from lastro.io.csv_loader import CsvColumnMapping, CsvLoadOptions, CsvRecordLoader
from lastro.io.json_exporter import JsonResultExporter
from lastro.io.normalizer import DateFormatMode, DecimalConvention

BRL = CurrencyCode("BRL")


def _format_amount_br(amount_minor: int) -> str:
    sign = "-" if amount_minor < 0 else ""
    whole, frac = divmod(abs(amount_minor), 100)
    whole_str = f"{whole:,}".replace(",", ".")
    return f"{sign}{whole_str},{frac:02d}"


def _format_amount_us(amount_minor: int) -> str:
    sign = "-" if amount_minor < 0 else ""
    whole, frac = divmod(abs(amount_minor), 100)
    return f"{sign}{whole:,}.{frac:02d}"


def _write_records_csv(
    path: Path,
    records: tuple[CanonicalRecord, ...],
    *,
    dialect: str,
) -> dict[int, str]:
    """Write canonical records to CSV without leaking original IDs; return row_number -> orig_id."""
    row_to_original_id: dict[int, str] = {}
    delimiter = ";" if dialect == "BR" else ","
    encoding = "utf-8-sig" if dialect == "BR" else "utf-8"

    with path.open("w", encoding=encoding, newline="") as fh:
        writer = csv.writer(fh, delimiter=delimiter)
        writer.writerow(
            ["booking_date", "amount", "currency", "description", "strong_key", "counterparty"]
        )
        for row_number, rec in enumerate(records, start=2):
            row_to_original_id[row_number] = rec.record_id
            if dialect == "BR":
                date_str = rec.booking_date.strftime("%d/%m/%Y")
                amount_str = _format_amount_br(rec.money.amount_minor)
            else:
                date_str = rec.booking_date.isoformat()
                amount_str = _format_amount_us(rec.money.amount_minor)
            writer.writerow(
                [
                    date_str,
                    amount_str,
                    rec.money.currency.code,
                    rec.description_normalized,
                    rec.strong_key or "",
                    rec.counterparty or "",
                ]
            )
    return row_to_original_id


def _project_result_ids(
    result: ReconciliationResult,
    *,
    left_id_map: dict[str, str],
    right_id_map: dict[str, str],
) -> ReconciliationResult:
    """Project loader-generated record_ids back to source dataset IDs via row provenance only."""

    def map_left(ids: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(left_id_map[rid] for rid in ids)

    def map_right(ids: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(right_id_map[rid] for rid in ids)

    def map_hyp(h: CandidateHypothesis) -> CandidateHypothesis:
        return replace(h, left_ids=map_left(h.left_ids), right_ids=map_right(h.right_ids))

    confirmed = tuple(
        MatchDecision(
            decision_id=d.decision_id,
            left_ids=map_left(d.left_ids),
            right_ids=map_right(d.right_ids),
            cardinality=d.cardinality,
            rule_name=d.rule_name,
            cost_units=d.cost_units,
            explanation=d.explanation,
            evidence=d.evidence,
            competing_candidates_count=d.competing_candidates_count,
        )
        for d in result.confirmed
    )
    ambiguous = tuple(
        AmbiguousCase(
            case_id=c.case_id,
            kind=c.kind,
            left_ids=map_left(c.left_ids),
            right_ids=map_right(c.right_ids),
            hypotheses=tuple(map_hyp(h) for h in c.hypotheses),
            reason=c.reason,
        )
        for c in result.ambiguous
    )
    unmatched = tuple(
        UnmatchedRecord(
            record_id=(
                left_id_map[u.record_id] if u.side is Side.LEFT else right_id_map[u.record_id]
            ),
            side=u.side,
            reason_code=u.reason_code,
            detail=u.detail,
            nearest_candidate_id=u.nearest_candidate_id,
        )
        for u in result.unmatched
    )
    return replace(result, confirmed=confirmed, ambiguous=ambiguous, unmatched=unmatched)


def _provenance_id_map(
    loaded: tuple[CanonicalRecord, ...],
    row_to_original_id: dict[int, str],
) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for rec in loaded:
        assert rec.provenance is not None
        mapping[rec.record_id] = row_to_original_id[rec.provenance.row_number]
    return mapping


def _loader_for(dialect: str, *, base_dir: Path) -> CsvRecordLoader:
    columns = CsvColumnMapping(
        booking_date="booking_date",
        amount="amount",
        currency="currency",
        description="description",
        strong_key="strong_key",
        counterparty="counterparty",
    )
    if dialect == "BR":
        options = CsvLoadOptions(
            columns=columns,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            strict=True,
            base_dir=base_dir,
        )
    else:
        options = CsvLoadOptions(
            columns=columns,
            decimal_convention=DecimalConvention.US,
            date_mode=DateFormatMode.ISO,
            strict=True,
            base_dir=base_dir,
        )
    return CsvRecordLoader(options)


@pytest.mark.parametrize("seed", [0, 42, 2026, -1])
def test_vertical_slice_csv_to_exact_to_json_and_evaluation(
    seed: int, tmp_path: Path
) -> None:
    data = generate_dataset(seed)
    config = ReconciliationConfig(seed=data.seed)

    # Write LEFT in BR CSV dialect (';', DD/MM/YYYY, 1.234,56) and RIGHT in US/ISO CSV dialect.
    left_csv = tmp_path / f"left_{seed}.csv"
    right_csv = tmp_path / f"right_{seed}.csv"
    left_rows = _write_records_csv(left_csv, data.left, dialect="BR")
    right_rows = _write_records_csv(right_csv, data.right, dialect="US")

    left_loader = _loader_for("BR", base_dir=tmp_path)
    right_loader = _loader_for("US", base_dir=tmp_path)
    left_out = left_loader.load(left_csv, side=Side.LEFT, config=config)
    right_out = right_loader.load(right_csv, side=Side.RIGHT, config=config)

    assert left_out.quarantined == ()
    assert right_out.quarantined == ()
    assert left_out.source_sha256 == hashlib.sha256(left_csv.read_bytes()).hexdigest()
    assert right_out.source_sha256 == hashlib.sha256(right_csv.read_bytes()).hexdigest()
    assert len(left_out.records) == len(data.left)
    assert len(right_out.records) == len(data.right)

    pipeline = exact_pipeline(clock_ns=lambda: 0)

    # 1. Run preserving raw file SHA-256 hashes in audit metadata.
    result_with_file_hashes = pipeline.run(
        left_out.records,
        right_out.records,
        config,
        left_source_sha256=left_out.source_sha256,
        right_source_sha256=right_out.source_sha256,
    )
    assert result_with_file_hashes.audit.left_source_sha256 == left_out.source_sha256
    assert result_with_file_hashes.audit.right_source_sha256 == right_out.source_sha256

    # 2. Run with canonical order-independent record hashes for permutation determinism check.
    result_canonical = pipeline.run(left_out.records, right_out.records, config)

    exporter = JsonResultExporter(base_dir=tmp_path)
    json_path = exporter.export(result_canonical, tmp_path / f"result_{seed}.json")
    raw_bytes = json_path.read_bytes()
    payload = json.loads(raw_bytes.decode("utf-8"))

    assert payload["partial_result"] is False
    assert payload["schema_version"] == result_canonical.audit.schema_version
    assert payload["metrics"] == {
        "ambiguous_cases": result_canonical.metrics.ambiguous_cases,
        "budget_exceeded_cases": result_canonical.metrics.budget_exceeded_cases,
        "confirmed_groups": result_canonical.metrics.confirmed_groups,
        "left_ambiguous": result_canonical.metrics.left_ambiguous,
        "left_confirmed": result_canonical.metrics.left_confirmed,
        "left_total": result_canonical.metrics.left_total,
        "left_unmatched": result_canonical.metrics.left_unmatched,
        "quarantined_total": result_canonical.metrics.quarantined_total,
        "right_ambiguous": result_canonical.metrics.right_ambiguous,
        "right_confirmed": result_canonical.metrics.right_confirmed,
        "right_total": result_canonical.metrics.right_total,
        "right_unmatched": result_canonical.metrics.right_unmatched,
    }
    assert payload["quarantined"] == []

    # 3. Shuffle CSV rows on both sides and verify byte-for-byte identical exported JSON.
    rng = random.Random(seed + 999)  # noqa: S311
    shuffled_left = tuple(rng.sample(data.left, len(data.left)))
    shuffled_right = tuple(rng.sample(data.right, len(data.right)))

    left_shuf_csv = tmp_path / f"left_{seed}_shuf.csv"
    right_shuf_csv = tmp_path / f"right_{seed}_shuf.csv"
    left_shuf_rows = _write_records_csv(left_shuf_csv, shuffled_left, dialect="BR")
    right_shuf_rows = _write_records_csv(right_shuf_csv, shuffled_right, dialect="US")

    left_shuf_out = left_loader.load(left_shuf_csv, side=Side.LEFT, config=config)
    right_shuf_out = right_loader.load(right_shuf_csv, side=Side.RIGHT, config=config)
    result_shuffled = pipeline.run(left_shuf_out.records, right_shuf_out.records, config)

    json_shuf_path = exporter.export(result_shuffled, tmp_path / f"result_{seed}_shuf.json")
    assert json_shuf_path.read_bytes() == raw_bytes

    # 4. Evaluate projected results against ground truth (using provenance mapping only).
    projected = _project_result_ids(
        result_canonical,
        left_id_map=_provenance_id_map(left_out.records, left_rows),
        right_id_map=_provenance_id_map(right_out.records, right_rows),
    )
    projected_shuf = _project_result_ids(
        result_shuffled,
        left_id_map=_provenance_id_map(left_shuf_out.records, left_shuf_rows),
        right_id_map=_provenance_id_map(right_shuf_out.records, right_shuf_rows),
    )

    score = evaluate(projected, data.truth)
    assert score == evaluate(projected_shuf, data.truth)
    assert score.seed == seed

    assert score.groups.precision == Ratio(2, 2)
    assert score.groups.precision.value == 1.0
    assert score.groups.recall == Ratio(2, 5)
    assert score.groups.false_positive_share == Ratio(0, 2)
    assert score.groups.false_positive_share.value == 0.0
    assert score.groups.review_rate == Ratio(5, 11)
    assert score.groups.orphan_rate == Ratio(4, 11)
    assert score.groups.orphan_precision == Ratio(2, 4)
    assert score.groups.orphan_recall == Ratio(2, 2)

    assert score.records.precision == Ratio(4, 4)
    assert score.records.precision.value == 1.0
    assert score.records.recall == Ratio(4, 12)
    assert score.records.false_positive_share == Ratio(0, 4)
    assert score.records.false_positive_share.value == 0.0
    assert score.records.review_rate == Ratio(18, 26)
    assert score.records.orphan_rate == Ratio(4, 26)
    assert score.records.orphan_precision == Ratio(2, 4)
    assert score.records.orphan_recall == Ratio(2, 2)

    assert {case.kind for case in result_canonical.ambiguous} == {
        AmbiguityKind.TIE_WITHIN_EPSILON,
        AmbiguityKind.COMPETING_HYPOTHESES,
    }


def test_vertical_slice_quarantine_and_strict_pii_protection(tmp_path: Path) -> None:
    sentinel_cpf = "123.456.789-01"
    sentinel_email = "titular.sigilo@example.invalid"

    left_csv = tmp_path / "left_with_bad_row.csv"
    left_csv.write_text(
        (
            "booking_date;amount;description\n"
            "15/03/2026;100,00;Venda valida 1\n"
            f"99/99/2026;CORROMPIDO_{sentinel_cpf};PIX {sentinel_cpf} {sentinel_email}\n"
            "16/03/2026;250,00;Venda valida 2\n"
        ),
        encoding="utf-8",
    )
    right_csv = tmp_path / "right_valid.csv"
    right_csv.write_text(
        (
            "booking_date,amount,description\n"
            "2026-03-15,100.00,Liquidação 1\n"
            "2026-03-16,250.00,Liquidação 2\n"
        ),
        encoding="utf-8",
    )

    config = ReconciliationConfig(seed=7)
    left_columns = CsvColumnMapping(
        booking_date="booking_date",
        amount="amount",
        description="description",
    )
    right_columns = CsvColumnMapping(
        booking_date="booking_date",
        amount="amount",
        description="description",
    )

    # Strict mode (default) must fail fast without leaking sentinel PII.
    strict_loader = CsvRecordLoader(
        CsvLoadOptions(
            columns=left_columns,
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            strict=True,
            base_dir=tmp_path,
        )
    )
    with pytest.raises(InputSecurityError) as strict_exc:
        strict_loader.load(left_csv, side=Side.LEFT, config=config)
    err = strict_exc.value
    for rendered_err in (err.message, str(err), repr(err), repr(err.safe_context)):
        assert sentinel_cpf not in rendered_err
        assert sentinel_email not in rendered_err
        assert "CORROMPIDO_" not in rendered_err

    # Permissive mode isolates malformed row in QuarantineRecord and flags partial_result in JSON.
    permissive_left = CsvRecordLoader(
        CsvLoadOptions(
            columns=left_columns,
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            strict=False,
            base_dir=tmp_path,
        )
    ).load(left_csv, side=Side.LEFT, config=config)

    right_loaded = CsvRecordLoader(
        CsvLoadOptions(
            columns=right_columns,
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            strict=True,
            base_dir=tmp_path,
        )
    ).load(right_csv, side=Side.RIGHT, config=config)

    assert len(permissive_left.records) == 2
    assert len(permissive_left.quarantined) == 1
    assert len(right_loaded.records) == 2

    result = exact_pipeline(clock_ns=lambda: 0).run(
        permissive_left.records,
        right_loaded.records,
        config,
        quarantined=permissive_left.quarantined,
        left_source_sha256=permissive_left.source_sha256,
        right_source_sha256=right_loaded.source_sha256,
    )
    assert result.metrics.confirmed_groups == 2
    assert result.metrics.quarantined_total == 1

    exporter = JsonResultExporter(base_dir=tmp_path)
    out_json = exporter.export(result, tmp_path / "partial_result.json")
    json_text = out_json.read_text(encoding="utf-8")
    parsed = json.loads(json_text)

    assert parsed["partial_result"] is True
    assert parsed["metrics"]["quarantined_total"] == 1
    assert parsed["metrics"]["confirmed_groups"] == 2
    assert len(parsed["quarantined"]) == 1
    assert parsed["quarantined"][0]["row_number"] == 3
    assert parsed["quarantined"][0]["error_code"] == "INVALID_AMOUNT_FORMAT"
    assert parsed["quarantined"][0]["field_name"] == "amount"
    assert len(parsed["quarantined"][0]["raw_fingerprint_sha256"]) == 64

    # Sentinel PII must never appear anywhere in the exported JSON file.
    assert sentinel_cpf not in json_text
    assert sentinel_email not in json_text
    assert "CORROMPIDO_" not in json_text
