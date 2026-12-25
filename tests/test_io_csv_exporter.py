"""Tests for `lastro.io.csv_exporter` (rendering, determinism, formula safety, and PII)."""

from __future__ import annotations

import csv
import io
from datetime import date
from pathlib import Path

import pytest

from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    AmountExplanation,
    AuditMetadata,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    ReconciliationMetrics,
    ReconciliationResult,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.errors import ConfigurationError, InputSecurityError
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side
from lastro.io import CSV_EXPORT_COLUMNS, CsvExportOptions, CsvResultExporter
from lastro.ports.export import ResultExporter

BRL = CurrencyCode("BRL")


def _sample_result_and_records(
    *,
    reverse_collections: bool = False,
) -> tuple[ReconciliationResult, tuple[CanonicalRecord, ...]]:
    h1 = CandidateHypothesis(
        left_ids=("left-1234567890abcdef0123#1",),
        right_ids=("right-1234567890abcdef0123#1",),
        cardinality=MatchCardinality.ONE_TO_ONE,
        rule_name="pairwise_exact_window",
        cost_units=10,
        explanation=AmountExplanation(BRL, 7_500, 7_500),
        evidence=("equal_amount",),
    )
    h2 = CandidateHypothesis(
        left_ids=("left-1234567890abcdef0123#1",),
        right_ids=("right-abcdef12345678900001#1",),
        cardinality=MatchCardinality.ONE_TO_ONE,
        rule_name="pairwise_exact_window",
        cost_units=10,
        explanation=AmountExplanation(BRL, 7_500, 7_500),
        evidence=("equal_amount",),
    )
    confirmed: tuple[MatchDecision, ...] = (
        MatchDecision(
            decision_id="global-1234567890abcdef",
            left_ids=("left-aabbccdd112233445566#1",),
            right_ids=("right-aabbccdd112233445566#1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="pairwise_fee_window",
            cost_units=25,
            explanation=AmountExplanation(
                BRL,
                left_total_minor=100_000,
                right_total_minor=97_210,
                fee_minor=2_790,
                fee_rule_name="mdr",
            ),
            evidence=("fee_rule_applied", "booking_date_in_window"),
        ),
        MatchDecision(
            decision_id="global-abcdef0123456789",
            left_ids=("left-deadbeef000011112222#1", "left-deadbeef000011112222#2"),
            right_ids=("right-deadbeef000011112222#1",),
            cardinality=MatchCardinality.MANY_TO_ONE,
            rule_name="batch_subset_sum",
            cost_units=5,
            explanation=AmountExplanation(BRL, -3_500, -3_500),
            evidence=("sum_exact",),
        ),
    )
    ambiguous = (
        AmbiguousCase(
            case_id="review-001122334455aabb",
            kind=AmbiguityKind.TIE_WITHIN_EPSILON,
            left_ids=("left-1234567890abcdef0123#1",),
            right_ids=("right-1234567890abcdef0123#1", "right-abcdef12345678900001#1"),
            hypotheses=(h2, h1) if reverse_collections else (h1, h2),
            reason="Two equal-cost candidates within tie_epsilon",
        ),
    )
    unmatched: tuple[UnmatchedRecord, ...] = (
        UnmatchedRecord(
            record_id="left-fedcba98765432100001#1",
            side=Side.LEFT,
            reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
            detail="No counterpart within configured date window",
            nearest_candidate_id="right-fedcba98765432100002#1",
        ),
        UnmatchedRecord(
            record_id="right-fedcba98765432100002#1",
            side=Side.RIGHT,
            reason_code=UnmatchedReasonCode.OUTSIDE_DATE_WINDOW,
            detail="Outside window",
        ),
    )
    quarantined = (
        QuarantineRecord(
            side=Side.LEFT,
            source_name="extrato_cc7788996655.csv",
            row_number=9,
            error_code="INVALID_AMOUNT_FORMAT",
            field_name="amount",
            raw_fingerprint_sha256="d" * 64,
            record_id="cc7788996655",
        ),
    )
    if reverse_collections:
        confirmed = tuple(reversed(confirmed))
        unmatched = tuple(reversed(unmatched))

    result = ReconciliationResult(
        audit=AuditMetadata(
            engine_version="1.0.0+global",
            schema_version="1.0",
            config_fingerprint="a" * 64,
            left_source_sha256="b" * 64,
            right_source_sha256="c" * 64,
            seed=42,
        ),
        confirmed=confirmed,
        ambiguous=ambiguous,
        unmatched=unmatched,
        quarantined=quarantined,
        metrics=ReconciliationMetrics(
            left_total=5,
            right_total=5,
            left_confirmed=3,
            right_confirmed=2,
            left_ambiguous=1,
            right_ambiguous=2,
            left_unmatched=1,
            right_unmatched=1,
            quarantined_total=1,
            confirmed_groups=2,
            ambiguous_cases=1,
            budget_exceeded_cases=0,
        ),
    )
    records: tuple[CanonicalRecord, ...] = (
        CanonicalRecord(
            record_id="left-aabbccdd112233445566#1",
            side=Side.LEFT,
            money=Money(100_000, BRL),
            booking_date=date(2026, 5, 10),
            description_normalized="VENDA CARTAO LOJA ALPHA",
            counterparty="LOJA ALPHA",
        ),
        CanonicalRecord(
            record_id="right-aabbccdd112233445566#1",
            side=Side.RIGHT,
            money=Money(97_210, BRL),
            booking_date=date(2026, 5, 12),
            description_normalized="LIQUIDACAO ADQUIRENTE",
            counterparty="ADQUIRENTE SA",
        ),
        CanonicalRecord(
            record_id="left-deadbeef000011112222#1",
            side=Side.LEFT,
            money=Money(-2_000, BRL),
            booking_date=date(2026, 5, 11),
            description_normalized="TARIFA A",
        ),
        CanonicalRecord(
            record_id="left-deadbeef000011112222#2",
            side=Side.LEFT,
            money=Money(-1_500, BRL),
            booking_date=date(2026, 5, 11),
            description_normalized="TARIFA B",
        ),
        CanonicalRecord(
            record_id="right-deadbeef000011112222#1",
            side=Side.RIGHT,
            money=Money(-3_500, BRL),
            booking_date=date(2026, 5, 11),
            description_normalized="TARIFA CONSOLIDADA",
        ),
        CanonicalRecord(
            record_id="left-1234567890abcdef0123#1",
            side=Side.LEFT,
            money=Money(7_500, BRL),
            booking_date=date(2026, 5, 13),
            description_normalized="PIX EMPATADO",
        ),
        CanonicalRecord(
            record_id="right-1234567890abcdef0123#1",
            side=Side.RIGHT,
            money=Money(7_500, BRL),
            booking_date=date(2026, 5, 13),
            description_normalized="PIX BANCO 1",
        ),
        CanonicalRecord(
            record_id="right-abcdef12345678900001#1",
            side=Side.RIGHT,
            money=Money(7_500, BRL),
            booking_date=date(2026, 5, 13),
            description_normalized="PIX BANCO 2",
        ),
        CanonicalRecord(
            record_id="left-fedcba98765432100001#1",
            side=Side.LEFT,
            money=Money(4_200, BRL),
            booking_date=date(2026, 5, 14),
            description_normalized="ORFAO ESQUERDA",
            counterparty="CLIENTE SECRETO",
        ),
        CanonicalRecord(
            record_id="right-fedcba98765432100002#1",
            side=Side.RIGHT,
            money=Money(4_200, BRL),
            booking_date=date(2026, 5, 29),
            description_normalized="ORFAO DIREITA",
        ),
    )
    if reverse_collections:
        records = tuple(reversed(records))
    return result, records


def _parse_csv(text: str, *, delimiter: str = ";") -> list[dict[str, str]]:
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    assert reader.fieldnames is not None
    assert tuple(reader.fieldnames) == CSV_EXPORT_COLUMNS
    return list(reader)


class TestCsvResultExporterCore:
    def test_complete_export_bom_determinism_and_protocol(self, tmp_path: Path) -> None:
        result_a, records_a = _sample_result_and_records(reverse_collections=False)
        result_b, records_b = _sample_result_and_records(reverse_collections=True)

        exporter: ResultExporter = CsvResultExporter(CsvExportOptions(base_dir=tmp_path))
        assert isinstance(exporter, CsvResultExporter)

        out_a = exporter.export(result_a, tmp_path / "out_a.csv", records=records_a)
        out_b = exporter.export(result_b, tmp_path / "out_b.csv", records=records_b)

        raw_a = out_a.read_bytes()
        raw_b = out_b.read_bytes()
        assert raw_a == raw_b
        assert raw_a.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM enabled by default

        rows = _parse_csv(raw_a.decode("utf-8-sig"), delimiter=";")
        statuses = [row["status"] for row in rows]
        assert statuses.count("CONFIRMED") == 5
        assert statuses.count("AMBIGUOUS") == 3
        assert statuses.count("UNMATCHED") == 2
        assert statuses.count("QUARANTINED") == 1

        # Confirmed 1:1 with fee
        conf_1 = next(r for r in rows if r["record_id"] == "left-aabbccdd112233445566#1")
        assert conf_1["group_id"] == "global-1234567890abcdef"
        assert conf_1["cardinality"] == "1:1"
        assert conf_1["rule_or_reason"] == "pairwise_fee_window"
        assert conf_1["booking_date"] == "2026-05-10"
        assert conf_1["currency"] == "BRL"
        assert conf_1["amount_minor"] == "100000"
        assert conf_1["amount_formatted"] == "BRL 1.000,00"
        assert conf_1["group_left_total_minor"] == "100000"
        assert conf_1["group_right_total_minor"] == "97210"
        assert conf_1["fee_minor"] == "2790"
        assert conf_1["residual_minor"] == "0"
        # Default redact_pii=True hides description and counterparty
        assert conf_1["description"] == ""
        assert conf_1["counterparty"] == ""

        # Negative minor units stay pure integer strings
        neg_row = next(r for r in rows if r["record_id"] == "left-deadbeef000011112222#1")
        assert neg_row["amount_minor"] == "-2000"
        assert neg_row["group_left_total_minor"] == "-3500"

        # Ambiguous rows include kind and hypothesis summary
        amb_row = next(r for r in rows if r["status"] == "AMBIGUOUS")
        assert amb_row["group_id"] == "review-001122334455aabb"
        assert amb_row["rule_or_reason"] == "TIE_WITHIN_EPSILON"
        assert "hypotheses(2):" in amb_row["detail"]
        assert "H1:1:1[" in amb_row["detail"]

        # Unmatched row carries real reason_code and nearest candidate
        unm_left = next(
            r for r in rows if r["status"] == "UNMATCHED" and r["side"] == "LEFT"
        )
        assert unm_left["rule_or_reason"] == "NO_CANDIDATE_IN_WINDOW"
        assert "nearest=right-fedcba98765432100002#1" in unm_left["detail"]

        # Quarantined row redacts source_name and record_id and shows row number
        q_row = next(r for r in rows if r["status"] == "QUARANTINED")
        assert q_row["rule_or_reason"] == "INVALID_AMOUNT_FORMAT"
        assert q_row["record_id"] == "cc[NUMBER]"
        assert "source=extrato_cc[NUMBER].csv" in q_row["detail"]
        assert "row=9" in q_row["detail"]
        assert "7788996655" not in raw_a.decode("utf-8-sig")

    def test_delimiter_and_no_bom_options(self, tmp_path: Path) -> None:
        result, records = _sample_result_and_records()
        for delim in (",", "\t", ";"):
            exporter = CsvResultExporter(
                CsvExportOptions(delimiter=delim, include_bom=False, base_dir=tmp_path)
            )
            out = exporter.export(result, tmp_path / f"out_{ord(delim)}.csv", records=records)
            raw = out.read_bytes()
            assert not raw.startswith(b"\xef\xbb\xbf")
            rows = _parse_csv(raw.decode("utf-8"), delimiter=delim)
            assert len(rows) == 11

        with pytest.raises(ConfigurationError) as exc_info:
            CsvExportOptions(delimiter="|")
        assert exc_info.value.code == "INVALID_CSV_DELIMITER"

    def test_refuses_overwrite_traversal_symlink_and_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result, _ = _sample_result_and_records()
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        exporter = CsvResultExporter(CsvExportOptions(base_dir=sandbox))

        first = exporter.export(result, sandbox / "report.csv")
        assert first.exists()

        with pytest.raises(InputSecurityError) as ow_exc:
            exporter.export(result, sandbox / "report.csv", overwrite=False)
        assert ow_exc.value.code == "OVERWRITE_NOT_ALLOWED"

        with pytest.raises(InputSecurityError) as trav_exc:
            exporter.export(result, Path("../escape.csv"))
        assert trav_exc.value.code == "PATH_TRAVERSAL"

        subdir = sandbox / "dir_target"
        subdir.mkdir()
        with pytest.raises(InputSecurityError) as dir_exc:
            exporter.export(result, subdir, overwrite=True)
        assert dir_exc.value.code == "TARGET_IS_DIRECTORY"

        link = sandbox / "link.csv"
        try:
            link.symlink_to(first)
        except OSError:
            original_is_symlink = Path.is_symlink

            def fake_is_symlink(self: Path) -> bool:
                if self == link:
                    return True
                return original_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

        with pytest.raises(InputSecurityError) as sym_exc:
            exporter.export(result, link, overwrite=True)
        assert sym_exc.value.code == "SYMLINK_NOT_ALLOWED"


class TestCsvResultExporterSecurity:
    def test_neutralizes_formula_injection_in_all_text_cells_even_when_redact_pii_false(
        self,
    ) -> None:
        formula_eq = "=SUM(A1:A2)"
        formula_plus = "+cmd|' /C calc'!A0"
        formula_minus = "-2+3"
        formula_at = "@SUM(1,1)"
        formula_tab = "\t=1+1"

        result = ReconciliationResult(
            audit=AuditMetadata(
                engine_version="1.0.0",
                schema_version="1.0",
                config_fingerprint="a" * 64,
                left_source_sha256="b" * 64,
                right_source_sha256="c" * 64,
                seed=0,
            ),
            confirmed=(
                MatchDecision(
                    decision_id=formula_eq,
                    left_ids=(formula_plus,),
                    right_ids=(formula_minus,),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name=formula_at,
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 1_000, 1_000),
                    evidence=(formula_tab,),
                ),
            ),
            ambiguous=(
                AmbiguousCase(
                    case_id=formula_plus,
                    kind=AmbiguityKind.COMPETING_HYPOTHESES,
                    left_ids=(formula_at,),
                    right_ids=(formula_eq,),
                    hypotheses=(),
                    reason=formula_minus,
                ),
            ),
            unmatched=(
                UnmatchedRecord(
                    record_id="=UNM_FORMULA",
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.UNSPECIFIED,
                    detail=formula_tab,
                ),
            ),
            quarantined=(
                QuarantineRecord(
                    side=Side.RIGHT,
                    source_name="=evil.csv",
                    row_number=2,
                    error_code="+ERR_CODE",
                    record_id="@QID",
                ),
            ),
            metrics=ReconciliationMetrics(
                left_total=3,
                right_total=2,
                left_confirmed=1,
                right_confirmed=1,
                left_ambiguous=1,
                right_ambiguous=1,
                left_unmatched=1,
                right_unmatched=0,
                quarantined_total=1,
                confirmed_groups=1,
                ambiguous_cases=1,
                budget_exceeded_cases=0,
            ),
        )
        records: tuple[CanonicalRecord, ...] = (
            CanonicalRecord(
                record_id=formula_plus,
                side=Side.LEFT,
                money=Money(1_000, BRL),
                booking_date=date(2026, 5, 1),
                description_normalized=formula_eq,
                counterparty=formula_plus,
            ),
            CanonicalRecord(
                record_id=formula_minus,
                side=Side.RIGHT,
                money=Money(1_000, BRL),
                booking_date=date(2026, 5, 1),
                description_normalized=formula_minus,
                counterparty=formula_at,
            ),
            CanonicalRecord(
                record_id="=UNM_FORMULA",
                side=Side.LEFT,
                money=Money(500, BRL),
                booking_date=date(2026, 5, 2),
                description_normalized=formula_tab,
                counterparty=formula_minus,
            ),
        )

        for redact_flag in (True, False):
            rendered = CsvResultExporter(CsvExportOptions(redact_pii=redact_flag)).render_csv(
                result, records=records
            )
            rows = _parse_csv(rendered, delimiter=";")

            text_columns = (
                "group_id",
                "rule_or_reason",
                "record_id",
                "description",
                "counterparty",
                "detail",
            )
            for row in rows:
                for col in text_columns:
                    val = row[col]
                    if not val:
                        continue
                    assert val[0] not in ("=", "+", "-", "@", "\t", "\r", "\n"), (
                        f"Unneutralized formula in col={col!r} (redact_pii={redact_flag}): {val!r}"
                    )
                    stripped = val.lstrip(" \t\r\n")
                    if stripped:
                        assert stripped[0] not in ("=", "+", "-", "@")

            if not redact_flag:
                conf_left = next(
                    r for r in rows if r["status"] == "CONFIRMED" and r["side"] == "LEFT"
                )
                assert conf_left["group_id"] == f"'{formula_eq}"
                assert conf_left["rule_or_reason"] == f"'{formula_at}"
                assert conf_left["record_id"] == f"'{formula_plus}"
                assert conf_left["description"] == f"'{formula_eq}"
                assert conf_left["counterparty"] == f"'{formula_plus}"
                assert conf_left["detail"] == f"'{formula_tab}"
                unm_row = next(r for r in rows if r["status"] == "UNMATCHED")
                assert unm_row["record_id"] == "'=UNM_FORMULA"
                assert unm_row["description"] == f"'{formula_tab}"
                assert unm_row["detail"] == f"'{formula_tab}"

    def test_redaction_blocks_external_pii_ids_and_hex_lookalikes(self) -> None:
        hostile_quarantine_id = "cc1234567890"
        hostile_cpf_hex = "a12345678901"
        hostile_engine_pan = "exact-4111111111111111"
        cpf = "123.456.789-01"
        cnpj = "12.345.678/0001-99"
        email = "cliente@empresa.com"

        result = ReconciliationResult(
            audit=AuditMetadata(
                engine_version="1.0.0",
                schema_version="1.0",
                config_fingerprint="a" * 64,
                left_source_sha256="b" * 64,
                right_source_sha256="c" * 64,
                seed=0,
            ),
            confirmed=(
                MatchDecision(
                    decision_id=hostile_engine_pan,
                    left_ids=(hostile_cpf_hex,),
                    right_ids=(hostile_quarantine_id,),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="exact",
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 1_000, 1_000),
                    evidence=(f"CPF {cpf} CNPJ {cnpj} {email}",),
                ),
            ),
            ambiguous=(),
            unmatched=(
                UnmatchedRecord(
                    record_id=email,
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.UNSPECIFIED,
                    detail=f"CNPJ {cnpj}",
                    nearest_candidate_id=cpf,
                ),
            ),
            quarantined=(
                QuarantineRecord(
                    side=Side.LEFT,
                    source_name=f"extrato_{hostile_quarantine_id}.csv",
                    row_number=4,
                    error_code="INVALID_AMOUNT_FORMAT",
                    record_id=hostile_quarantine_id,
                ),
            ),
            metrics=ReconciliationMetrics(
                left_total=2,
                right_total=1,
                left_confirmed=1,
                right_confirmed=1,
                left_ambiguous=0,
                right_ambiguous=0,
                left_unmatched=1,
                right_unmatched=0,
                quarantined_total=1,
                confirmed_groups=1,
                ambiguous_cases=0,
                budget_exceeded_cases=0,
            ),
        )
        records: tuple[CanonicalRecord, ...] = (
            CanonicalRecord(
                record_id=hostile_cpf_hex,
                side=Side.LEFT,
                money=Money(1_000, BRL),
                booking_date=date(2026, 5, 10),
                description_normalized=f"PIX SECRETO {cpf}",
                counterparty=f"EMPRESA {cnpj}",
            ),
            CanonicalRecord(
                record_id=hostile_quarantine_id,
                side=Side.RIGHT,
                money=Money(1_000, BRL),
                booking_date=date(2026, 5, 10),
                description_normalized=f"RECEBIMENTO {email}",
                counterparty="BANCO X",
            ),
        )

        rendered = CsvResultExporter(CsvExportOptions(redact_pii=True)).render_csv(
            result, records=records
        )
        for secret in (
            "1234567890",
            "12345678901",
            "4111111111111111",
            cpf,
            cnpj,
            email,
            "PIX SECRETO",
            "BANCO X",
        ):
            assert secret not in rendered

        rows = _parse_csv(rendered, delimiter=";")
        conf_left = next(r for r in rows if r["status"] == "CONFIRMED" and r["side"] == "LEFT")
        assert conf_left["group_id"] == "exact-[NUMBER]"
        assert conf_left["record_id"] == "a[NUMBER]"
        assert conf_left["description"] == ""
        assert conf_left["counterparty"] == ""

        # trusted_record_ids exempts non-quarantine IDs only, never QuarantineRecord.
        trusted_csv = CsvResultExporter(
            CsvExportOptions(
                redact_pii=True,
                trusted_record_ids=frozenset({hostile_quarantine_id}),
            )
        ).render_csv(result, records=records)
        t_rows = _parse_csv(trusted_csv, delimiter=";")
        conf_right = next(
            r for r in t_rows if r["status"] == "CONFIRMED" and r["side"] == "RIGHT"
        )
        q_row = next(r for r in t_rows if r["status"] == "QUARANTINED")
        assert conf_right["record_id"] == hostile_quarantine_id
        assert q_row["record_id"] == "cc[NUMBER]"
