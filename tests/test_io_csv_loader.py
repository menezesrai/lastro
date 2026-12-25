"""Defensive tests for `lastro.io.csv_loader`."""

from __future__ import annotations

import hashlib
from datetime import date
from pathlib import Path

import pytest

from lastro.domain.config import DateWindowPolicy, ReconciliationConfig, ResourceBudgets
from lastro.domain.errors import (
    ConfigurationError,
    CurrencyMismatchError,
    InputSecurityError,
    ResourceLimitError,
)
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import Side
from lastro.io.csv_loader import CsvColumnMapping, CsvLoadOptions, CsvRecordLoader
from lastro.io.normalizer import DateFormatMode, DecimalConvention
from lastro.ports.ingestion import RecordLoader

BRL = CurrencyCode("BRL")
USD = CurrencyCode("USD")


def _write_csv(path: Path, content: str, *, encoding: str = "utf-8") -> Path:
    path.write_bytes(content.encode(encoding))
    return path


class TestCsvRecordLoaderHappyPaths:
    def test_comma_and_semicolon_utf8_bom_and_optional_columns(self, tmp_path: Path) -> None:
        csv_path = _write_csv(
            tmp_path / "extrato.csv",
            (
                "data;data_valor;valor;moeda;descricao;chave;contraparte;dc;canal\n"
                "15/03/2026;17/03/2026;1.234,56;BRL;Pix Café;NSU-01;Loja Alpha;C;pix\n"
                "16/03/2026;;450,00;BRL;Tarifa Mensal;;Banco Beta;D;tarifa\n"
            ),
            encoding="utf-8-sig",
        )
        options = CsvLoadOptions(
            columns=CsvColumnMapping(
                booking_date="data",
                value_date="data_valor",
                amount="valor",
                currency="moeda",
                description="descricao",
                strong_key="chave",
                counterparty="contraparte",
                dc_indicator="dc",
                tag_columns=("canal",),
            ),
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            base_dir=tmp_path,
        )
        loader: RecordLoader = CsvRecordLoader(options)
        output = loader.load(csv_path, side=Side.LEFT, config=ReconciliationConfig())

        assert output.source_name == "extrato.csv"
        assert output.source_sha256 == hashlib.sha256(csv_path.read_bytes()).hexdigest()
        assert output.quarantined == ()
        assert len(output.records) == 2

        first, second = output.records
        assert first.money == Money(123_456, BRL)
        assert first.booking_date == date(2026, 3, 15)
        assert first.value_date == date(2026, 3, 17)
        assert first.description_normalized == "PIX CAFÉ"
        assert first.strong_key == "NSU-01"
        assert first.counterparty == "LOJA ALPHA"
        assert first.tags == (("canal", "PIX"),)
        assert first.provenance is not None
        assert first.provenance.row_number == 2
        assert first.provenance.source_name == "extrato.csv"

        assert second.money == Money(-45_000, BRL)
        assert second.value_date is None
        assert second.strong_key is None
        assert second.counterparty == "BANCO BETA"
        assert second.provenance is not None
        assert second.provenance.row_number == 3

    def test_cp1252_encoding_and_comma_delimiter(self, tmp_path: Path) -> None:
        csv_path = _write_csv(
            tmp_path / "cp1252.csv",
            "booking_date,amount,description\n2026-03-15,99.90,Compra João — Café\n",
            encoding="cp1252",
        )
        options = CsvLoadOptions(
            columns=CsvColumnMapping(description="description"),
            default_currency=USD,
            decimal_convention=DecimalConvention.US,
            date_mode=DateFormatMode.ISO,
            encoding="utf-8",
            fallback_encodings=("cp1252",),
            base_dir=tmp_path,
        )
        output = CsvRecordLoader(options).load(
            csv_path, side=Side.RIGHT, config=ReconciliationConfig()
        )
        assert len(output.records) == 1
        assert output.records[0].money == Money(9_990, USD)
        assert output.records[0].description_normalized == "COMPRA JOÃO — CAFÉ"

    def test_timezone_normalization_and_permutation_invariance_with_duplicates(
        self, tmp_path: Path
    ) -> None:
        rows_order_1 = (
            "booking_date,amount,description\n"
            "2026-03-15T23:30:00-03:00,50.00,Cafe\n"
            "2026-03-16T02:30:00Z,50.00,Cafe\n"
            "2026-03-17,80.00,Padaria\n"
        )
        rows_order_2 = (
            "booking_date,amount,description\n"
            "2026-03-17,80.00,Padaria\n"
            "2026-03-16T02:30:00Z,50.00,Cafe\n"
            "2026-03-15T23:30:00-03:00,50.00,Cafe\n"
        )
        p1 = _write_csv(tmp_path / "a.csv", rows_order_1)
        p2 = _write_csv(tmp_path / "b.csv", rows_order_2)

        options = CsvLoadOptions(
            columns=CsvColumnMapping(description="description"),
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.AUTO,
            base_dir=tmp_path,
        )
        config = ReconciliationConfig(
            window=DateWindowPolicy(timezone_name="America/Sao_Paulo")
        )
        out1 = CsvRecordLoader(options).load(p1, side=Side.LEFT, config=config)
        out2 = CsvRecordLoader(options).load(p2, side=Side.LEFT, config=config)

        assert len(out1.records) == 3
        ids1 = {r.record_id for r in out1.records}
        ids2 = {r.record_id for r in out2.records}
        assert len(ids1) == 3
        assert ids1 == ids2
        # Both Cafe rows landed on 2026-03-15 and got #1 and #2 suffixes.
        cafe_ids = sorted(r.record_id for r in out1.records if r.description_normalized == "CAFE")
        assert len(cafe_ids) == 2
        assert cafe_ids[0].endswith("#1")
        assert cafe_ids[1].endswith("#2")
        assert all(
            r.booking_date == date(2026, 3, 15)
            for r in out1.records
            if r.description_normalized == "CAFE"
        )


class TestCsvStrictAndQuarantineBehavior:
    def test_strict_default_fails_fast_without_leaking_pii(self, tmp_path: Path) -> None:
        sensitive_cpf = "123.456.789-01"
        sensitive_email = "cliente.secreto@example.invalid"
        sensitive_desc = f"PIX CPF {sensitive_cpf} {sensitive_email}"
        csv_path = _write_csv(
            tmp_path / "bad_strict.csv",
            (
                "booking_date,amount,description\n"
                f"2026-03-15,RAWCELL_{sensitive_cpf},{sensitive_desc}\n"
            ),
        )
        options = CsvLoadOptions(
            columns=CsvColumnMapping(description="description"),
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.ISO,
            base_dir=tmp_path,
        )
        assert options.strict is True

        with pytest.raises(InputSecurityError) as exc_info:
            CsvRecordLoader(options).load(
                csv_path, side=Side.LEFT, config=ReconciliationConfig()
            )

        err = exc_info.value
        assert err.safe_context["row_number"] == 2
        assert err.safe_context["field"] == "amount"
        assert err.safe_context["side"] == "LEFT"
        for text in (err.message, str(err), repr(err), repr(err.safe_context)):
            assert sensitive_cpf not in text
            assert sensitive_email not in text
            assert "RAWCELL_" not in text

    def test_strict_currency_conflict_raises_currency_mismatch(self, tmp_path: Path) -> None:
        csv_path = _write_csv(
            tmp_path / "curr_conflict.csv",
            "booking_date,amount,currency\n2026-03-15,USD 100.00,BRL\n",
        )
        options = CsvLoadOptions(
            columns=CsvColumnMapping(currency="currency"),
            decimal_convention=DecimalConvention.US,
            date_mode=DateFormatMode.ISO,
            base_dir=tmp_path,
        )
        with pytest.raises(CurrencyMismatchError) as exc_info:
            CsvRecordLoader(options).load(
                csv_path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_info.value.code == "CURRENCY_SYMBOL_MISMATCH"
        assert exc_info.value.safe_context["row_number"] == 2

    def test_permissive_mode_quarantines_bad_rows_without_raw_payload(
        self, tmp_path: Path
    ) -> None:
        csv_path = _write_csv(
            tmp_path / "mixed.csv",
            (
                "booking_date,amount,description\n"
                "2026-03-15,100.00,Valid row 1\n"
                "03/04/2026,50.00,Ambiguous date CPF 123.456.789-01\n"
                "2026-03-16,1.234,Ambiguous amount alice@example.com\n"
                "2026-03-17,200.00,Extra,Column\n"
                "2026-03-18,300.00,Valid row 2\n"
            ),
        )
        options = CsvLoadOptions(
            columns=CsvColumnMapping(description="description"),
            default_currency=BRL,
            decimal_convention=DecimalConvention.AUTO,
            date_mode=DateFormatMode.AUTO,
            strict=False,
            base_dir=tmp_path,
        )
        output = CsvRecordLoader(options).load(
            csv_path, side=Side.LEFT, config=ReconciliationConfig()
        )

        assert len(output.records) == 2
        assert [r.money.amount_minor for r in output.records] == [10_000, 30_000]
        assert len(output.quarantined) == 3

        q_date, q_amt, q_cols = output.quarantined
        assert (q_date.row_number, q_date.error_code, q_date.field_name) == (
            3,
            "AMBIGUOUS_DATE_FORMAT",
            "booking_date",
        )
        assert (q_amt.row_number, q_amt.error_code, q_amt.field_name) == (
            4,
            "AMBIGUOUS_AMOUNT_FORMAT",
            "amount",
        )
        assert (q_cols.row_number, q_cols.error_code, q_cols.field_name) == (
            5,
            "COLUMN_COUNT_MISMATCH",
            None,
        )
        for q in output.quarantined:
            assert len(q.raw_fingerprint_sha256) == 64
            q_repr = repr(q)
            assert "123.456.789-01" not in q_repr
            assert "alice@example.com" not in q_repr

    def test_huge_amount_cell_fails_cleanly_in_strict_and_quarantines_in_permissive(
        self, tmp_path: Path
    ) -> None:
        huge_amount = "9" * 5_000
        csv_path = _write_csv(
            tmp_path / "huge_amount.csv",
            f"booking_date,amount\n2026-01-05,{huge_amount}\n2026-01-06,100.00\n",
        )
        strict_opts = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            strict=True,
            base_dir=tmp_path,
        )
        with pytest.raises(InputSecurityError) as strict_exc:
            CsvRecordLoader(strict_opts).load(
                csv_path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert strict_exc.value.code == "AMOUNT_OUT_OF_RANGE"
        assert "99999999" not in str(strict_exc.value)

        permissive_opts = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            strict=False,
            base_dir=tmp_path,
        )
        out = CsvRecordLoader(permissive_opts).load(
            csv_path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert len(out.records) == 1
        assert out.records[0].money == Money(10_000, BRL)
        assert len(out.quarantined) == 1
        assert out.quarantined[0].row_number == 2
        assert out.quarantined[0].error_code == "AMOUNT_OUT_OF_RANGE"
        assert out.quarantined[0].field_name == "amount"


class TestCsvSecurityAndStructuralControls:
    def test_enforces_file_size_and_row_count_budgets(self, tmp_path: Path) -> None:
        csv_path = _write_csv(
            tmp_path / "rows.csv",
            (
                "booking_date,amount\n"
                "2026-03-15,10.00\n"
                "2026-03-16,20.00\n"
                "2026-03-17,30.00\n"
            ),
        )
        options = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            base_dir=tmp_path,
        )

        tiny_bytes_cfg = ReconciliationConfig(budgets=ResourceBudgets(max_file_bytes=20))
        with pytest.raises(ResourceLimitError) as size_exc:
            CsvRecordLoader(options).load(csv_path, side=Side.LEFT, config=tiny_bytes_cfg)
        assert size_exc.value.code == "FILE_SIZE_LIMIT_EXCEEDED"

        tiny_rows_cfg = ReconciliationConfig(budgets=ResourceBudgets(max_rows_per_side=2))
        with pytest.raises(ResourceLimitError) as rows_exc:
            CsvRecordLoader(options).load(csv_path, side=Side.LEFT, config=tiny_rows_cfg)
        assert rows_exc.value.code == "ROW_COUNT_LIMIT_EXCEEDED"

        # Even in strict=False mode, quarantined rows count toward max_rows_per_side.
        bad_rows_path = _write_csv(
            tmp_path / "bad_rows.csv",
            "booking_date,amount\nbad,1\nbad,2\nbad,3\n",
        )
        permissive = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            strict=False,
            base_dir=tmp_path,
        )
        with pytest.raises(ResourceLimitError) as q_rows_exc:
            CsvRecordLoader(permissive).load(bad_rows_path, side=Side.LEFT, config=tiny_rows_cfg)
        assert q_rows_exc.value.code == "ROW_COUNT_LIMIT_EXCEEDED"

    def test_blocks_path_traversal_symlinks_and_null_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        outside = _write_csv(tmp_path / "secret.csv", "booking_date,amount\n2026-03-15,10.00\n")

        options = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            base_dir=sandbox,
        )
        loader = CsvRecordLoader(options)

        with pytest.raises(InputSecurityError) as trav_exc:
            loader.load(Path("../secret.csv"), side=Side.LEFT, config=ReconciliationConfig())
        assert trav_exc.value.code == "PATH_TRAVERSAL"

        with pytest.raises(InputSecurityError) as abs_trav:
            loader.load(outside, side=Side.LEFT, config=ReconciliationConfig())
        assert abs_trav.value.code == "PATH_TRAVERSAL"

        # Symlink check (simulated fallback if OS blocks creating real symlinks).
        link_path = sandbox / "link.csv"
        real_path = _write_csv(sandbox / "real.csv", "booking_date,amount\n2026-03-15,10.00\n")
        try:
            link_path.symlink_to(real_path)
        except OSError:
            original_is_symlink = Path.is_symlink

            def fake_is_symlink(self: Path) -> bool:
                if self == link_path:
                    return True
                return original_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

        with pytest.raises(InputSecurityError) as sym_exc:
            loader.load(link_path, side=Side.LEFT, config=ReconciliationConfig())
        assert sym_exc.value.code == "SYMLINK_NOT_ALLOWED"

        nul_path = sandbox / "nul.csv"
        nul_path.write_bytes(b"booking_date,amount\n2026-03-15,10\x00.00\n")
        with pytest.raises(InputSecurityError) as nul_exc:
            loader.load(nul_path, side=Side.LEFT, config=ReconciliationConfig())
        assert nul_exc.value.code == "NULL_BYTE_IN_CSV"

    def test_rejects_empty_file_missing_duplicate_headers_and_column_mismatches(
        self, tmp_path: Path
    ) -> None:
        options = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            base_dir=tmp_path,
        )
        loader = CsvRecordLoader(options)
        cfg = ReconciliationConfig()

        empty = _write_csv(tmp_path / "empty.csv", "")
        with pytest.raises(InputSecurityError) as empty_exc:
            loader.load(empty, side=Side.LEFT, config=cfg)
        assert empty_exc.value.code == "EMPTY_CSV_FILE"

        no_header = _write_csv(tmp_path / "no_header.csv", "\n2026-03-15,10.00\n")
        with pytest.raises(InputSecurityError) as no_hdr_exc:
            loader.load(no_header, side=Side.LEFT, config=cfg)
        assert no_hdr_exc.value.code == "MISSING_CSV_HEADER"

        dup_header = _write_csv(
            tmp_path / "dup.csv",
            "booking_date,amount,amount\n2026-03-15,10.00,10.00\n",
        )
        with pytest.raises(InputSecurityError) as dup_exc:
            loader.load(dup_header, side=Side.LEFT, config=cfg)
        assert dup_exc.value.code == "DUPLICATE_CSV_HEADER"

        missing_col = _write_csv(tmp_path / "missing.csv", "booking_date,other\n2026-03-15,x\n")
        with pytest.raises(InputSecurityError) as miss_exc:
            loader.load(missing_col, side=Side.LEFT, config=cfg)
        assert miss_exc.value.code == "MISSING_REQUIRED_COLUMNS"

        short_row = _write_csv(tmp_path / "short.csv", "booking_date,amount\n2026-03-15\n")
        with pytest.raises(InputSecurityError) as short_exc:
            loader.load(short_row, side=Side.LEFT, config=cfg)
        assert short_exc.value.code == "COLUMN_COUNT_MISMATCH"

        extra_row = _write_csv(
            tmp_path / "extra.csv", "booking_date,amount\n2026-03-15,10.00,EXTRA\n"
        )
        with pytest.raises(InputSecurityError) as extra_exc:
            loader.load(extra_row, side=Side.LEFT, config=cfg)
        assert extra_exc.value.code == "COLUMN_COUNT_MISMATCH"

    def test_requires_currency_source_in_options(self) -> None:
        with pytest.raises(ConfigurationError) as exc_info:
            CsvLoadOptions()
        assert exc_info.value.code == "MISSING_CURRENCY_SOURCE"

    def test_utf8_read_as_utf16_raises_csv_decode_error_and_unknown_encoding_raises_config_error(
        self, tmp_path: Path
    ) -> None:
        utf8_csv = _write_csv(
            tmp_path / "utf8.csv",
            "booking_date,amount\n2026-03-15,100.00\n",
            encoding="utf-8",
        )
        utf16_opts = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            encoding="utf-16",
            base_dir=tmp_path,
        )
        with pytest.raises(InputSecurityError) as dec_exc:
            CsvRecordLoader(utf16_opts).load(
                utf8_csv, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert dec_exc.value.code == "CSV_DECODE_ERROR"

        with pytest.raises(ConfigurationError) as enc_exc:
            CsvLoadOptions(default_currency=BRL, encoding="utf-999")
        assert enc_exc.value.code == "INVALID_ENCODING"

    def test_blank_row_policy_and_header_only_csv(self, tmp_path: Path) -> None:
        cfg = ReconciliationConfig()
        header_only = _write_csv(tmp_path / "header_only.csv", "booking_date,amount\n")
        base_opts = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            base_dir=tmp_path,
        )
        out_empty = CsvRecordLoader(base_opts).load(header_only, side=Side.LEFT, config=cfg)
        assert out_empty.records == ()
        assert out_empty.quarantined == ()

        with_blank = _write_csv(
            tmp_path / "blank_row.csv",
            "booking_date,amount\n2026-03-15,10.00\n\n2026-03-16,20.00\n",
        )
        with pytest.raises(InputSecurityError) as blank_exc:
            CsvRecordLoader(base_opts).load(with_blank, side=Side.LEFT, config=cfg)
        assert blank_exc.value.code == "EMPTY_CSV_ROW"

        skip_opts = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            skip_blank_rows=True,
            base_dir=tmp_path,
        )
        out_skipped = CsvRecordLoader(skip_opts).load(with_blank, side=Side.LEFT, config=cfg)
        assert [r.money.amount_minor for r in out_skipped.records] == [1_000, 2_000]


class TestCsvSkipRowsAndTimezoneOption:
    def test_skip_rows_rejects_bool_and_negative_values(self) -> None:
        for bad_value in (-1, -10, True, False):
            with pytest.raises(ConfigurationError) as exc_info:
                CsvLoadOptions(default_currency=BRL, skip_rows=bad_value)
            assert exc_info.value.code == "INVALID_SKIP_ROWS"

    def test_skip_rows_reads_bank_metadata_csv_and_preserves_physical_row_numbers(
        self, tmp_path: Path
    ) -> None:
        # Banco Inter / Itaú style: 3 metadata lines + 1 blank line + header on line 5.
        inter_csv = _write_csv(
            tmp_path / "inter_extrato.csv",
            (
                "Extrato Conta Corrente\n"
                "Conta;12345678-9\n"
                "Período;01/05/2026 a 31/05/2026\n"
                "\n"
                "Data Lançamento;Descrição;Valor\n"
                "30/04/2026;Saldo Anterior;\n"
                "04/05/2026;PIX recebido;1.450,00\n"
                "05/05/2026;Pagamento;-230,90\n"
            ),
            encoding="cp1252",
        )
        options = CsvLoadOptions(
            columns=CsvColumnMapping(
                booking_date="Data Lançamento",
                amount="Valor",
                description="Descrição",
            ),
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            encoding="cp1252",
            skip_rows=4,
            strict=False,
            base_dir=tmp_path,
        )
        out = CsvRecordLoader(options).load(
            inter_csv, side=Side.LEFT, config=ReconciliationConfig()
        )

        assert len(out.records) == 2
        assert [r.money.amount_minor for r in out.records] == [145_000, -23_090]
        assert out.records[0].provenance is not None
        assert out.records[0].provenance.row_number == 7
        assert out.records[1].provenance is not None
        assert out.records[1].provenance.row_number == 8

        assert len(out.quarantined) == 1
        assert out.quarantined[0].row_number == 6
        assert out.quarantined[0].error_code == "EMPTY_AMOUNT"

    def test_skip_rows_with_utf8_bom_short_file_and_row_limit(self, tmp_path: Path) -> None:
        bom_csv = _write_csv(
            tmp_path / "bom_meta.csv",
            "Relatório Financeiro\nGerado em 2026-05-01\nbooking_date,amount\n2026-05-04,100.00\n",
            encoding="utf-8-sig",
        )
        opts_ok = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            encoding="utf-8-sig",
            skip_rows=2,
            base_dir=tmp_path,
        )
        out = CsvRecordLoader(opts_ok).load(bom_csv, side=Side.LEFT, config=ReconciliationConfig())
        assert len(out.records) == 1
        assert out.records[0].money == Money(10_000, BRL)
        assert out.records[0].provenance is not None
        assert out.records[0].provenance.row_number == 4

        short_csv = _write_csv(tmp_path / "short.csv", "meta1\nmeta2\n")
        opts_too_many = CsvLoadOptions(
            default_currency=BRL,
            skip_rows=4,
            base_dir=tmp_path,
        )
        with pytest.raises(InputSecurityError) as short_exc:
            CsvRecordLoader(opts_too_many).load(
                short_csv, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert short_exc.value.code == "INVALID_CSV_HEADER"

        opts_exact_eof = CsvLoadOptions(
            default_currency=BRL,
            skip_rows=2,
            base_dir=tmp_path,
        )
        with pytest.raises(InputSecurityError) as eof_exc:
            CsvRecordLoader(opts_exact_eof).load(
                short_csv, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert eof_exc.value.code == "MISSING_CSV_HEADER"

        capped_cfg = ReconciliationConfig(budgets=ResourceBudgets(max_rows_per_side=3))
        with pytest.raises(ResourceLimitError) as cap_exc:
            CsvRecordLoader(opts_too_many).load(bom_csv, side=Side.LEFT, config=capped_cfg)
        assert cap_exc.value.code == "ROW_COUNT_LIMIT_EXCEEDED"

    def test_csv_load_options_timezone_name_converts_aware_timestamps(
        self, tmp_path: Path
    ) -> None:
        csv_path = _write_csv(
            tmp_path / "tz.csv",
            "booking_date,amount\n2026-03-16T01:30:00Z,50.00\n",
        )
        opts = CsvLoadOptions(
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.AUTO,
            timezone_name="America/Sao_Paulo",
            base_dir=tmp_path,
        )
        out = CsvRecordLoader(opts).load(csv_path, side=Side.LEFT, config=ReconciliationConfig())
        assert len(out.records) == 1
        assert out.records[0].booking_date == date(2026, 3, 15)


class TestCsvSeparateCreditDebitColumns:
    def test_credit_and_debit_columns_parse_all_valid_sign_forms(self, tmp_path: Path) -> None:
        csv_path = _write_csv(
            tmp_path / "extrato_cd.csv",
            (
                "Data;Descrição;Crédito;Débito\n"
                "04/05/2026;PIX recebido;500,00;\n"
                "05/05/2026;Boleto pago;;230,50\n"
                "06/05/2026;Tarifa com sinal negativo;;-150,00\n"
                "07/05/2026;Credito com debito zero;120,00;0,00\n"
                "08/05/2026;Debito com credito zero;0,00;80,25\n"
                "09/05/2026;Lancamento zerado;0,00;\n"
            ),
        )
        options = CsvLoadOptions(
            columns=CsvColumnMapping(
                booking_date="Data",
                amount=None,
                credit_column="Crédito",
                debit_column="Débito",
                description="Descrição",
            ),
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            base_dir=tmp_path,
        )
        out = CsvRecordLoader(options).load(csv_path, side=Side.LEFT, config=ReconciliationConfig())
        assert out.quarantined == ()
        assert out.ignored_rows == 0
        assert [r.money.amount_minor for r in out.records] == [
            50_000,
            -23_050,
            -15_000,
            12_000,
            -8_025,
            0,
        ]

    def test_credit_debit_conflicts_and_empty_rows_in_strict_and_permissive(
        self, tmp_path: Path
    ) -> None:
        cols = CsvColumnMapping(
            booking_date="Data",
            amount=None,
            credit_column="Credito",
            debit_column="Debito",
            description="Desc",
        )

        # Negative credit is rejected with CONFLICTING_CREDIT_DEBIT.
        neg_credit_csv = _write_csv(
            tmp_path / "neg_credit.csv",
            "Data;Desc;Credito;Debito\n04/05/2026;Estorno;-100,00;\n",
        )
        strict_opts = CsvLoadOptions(
            columns=cols,
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            strict=True,
            base_dir=tmp_path,
        )
        with pytest.raises(InputSecurityError) as neg_exc:
            CsvRecordLoader(strict_opts).load(
                neg_credit_csv, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert neg_exc.value.code == "CONFLICTING_CREDIT_DEBIT"

        # Both credit and debit non-zero is rejected with CONFLICTING_CREDIT_DEBIT.
        both_filled_csv = _write_csv(
            tmp_path / "both_filled.csv",
            "Data;Desc;Credito;Debito\n04/05/2026;Conflito;100,00;50,00\n",
        )
        with pytest.raises(InputSecurityError) as both_exc:
            CsvRecordLoader(strict_opts).load(
                both_filled_csv, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert both_exc.value.code == "CONFLICTING_CREDIT_DEBIT"

        # Both empty is rejected with EMPTY_AMOUNT.
        both_empty_csv = _write_csv(
            tmp_path / "both_empty.csv",
            "Data;Desc;Credito;Debito\n04/05/2026;Sem valor;;\n",
        )
        with pytest.raises(InputSecurityError) as empty_exc:
            CsvRecordLoader(strict_opts).load(
                both_empty_csv, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert empty_exc.value.code == "EMPTY_AMOUNT"

        # Permissive mode quarantines all 3 failure classes while keeping valid rows.
        mixed_csv = _write_csv(
            tmp_path / "mixed_cd.csv",
            (
                "Data;Desc;Credito;Debito\n"
                "04/05/2026;Ok credito;200,00;\n"
                "05/05/2026;Credito negativo;-10,00;\n"
                "06/05/2026;Ambos;10,00;20,00\n"
                "07/05/2026;Vazio;;\n"
                "08/05/2026;Ok debito;;45,00\n"
            ),
        )
        permissive_opts = CsvLoadOptions(
            columns=cols,
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            strict=False,
            base_dir=tmp_path,
        )
        out = CsvRecordLoader(permissive_opts).load(
            mixed_csv, side=Side.RIGHT, config=ReconciliationConfig()
        )
        assert [r.money.amount_minor for r in out.records] == [20_000, -4_500]
        assert [(q.row_number, q.error_code) for q in out.quarantined] == [
            (3, "CONFLICTING_CREDIT_DEBIT"),
            (4, "CONFLICTING_CREDIT_DEBIT"),
            (5, "EMPTY_AMOUNT"),
        ]

    def test_invalid_column_mappings_raise_configuration_error(self) -> None:
        invalid_cases: tuple[tuple[str | None, str | None, str | None], ...] = (
            (None, None, None),
            (None, "Credito", None),
            (None, None, "Debito"),
            ("Valor", "Credito", "Debito"),
            ("Valor", "Credito", None),
            ("Valor", None, "Debito"),
            (None, "Valor", "Valor"),
            (None, "  ", "Debito"),
            (None, "Credito", ""),
            ("   ", None, None),
        )
        for amount_col, credit_col, debit_col in invalid_cases:
            with pytest.raises(ConfigurationError) as exc_info:
                CsvColumnMapping(
                    amount=amount_col,
                    credit_column=credit_col,
                    debit_column=debit_col,
                )
            assert exc_info.value.code == "INVALID_COLUMN_MAPPING"


class TestCsvIgnoreDescriptionPatterns:
    def test_opt_in_balance_filter_skips_matching_rows_and_tracks_count(
        self, tmp_path: Path
    ) -> None:
        csv_path = _write_csv(
            tmp_path / "extrato_saldos.csv",
            (
                "Data;Descrição;Valor\n"
                "30/04/2026;Saldo Anterior;\n"
                "04/05/2026;PIX recebido;1.450,00\n"
                "04/05/2026;  SALDO DO DIA  ;\n"
                "05/05/2026;Pagamento fornecedor;-230,90\n"
                "05/05/2026;Saldo do dia 05/05;1.219,10\n"
            ),
        )
        cols = CsvColumnMapping(booking_date="Data", amount="Valor", description="Descrição")

        # Default (empty patterns): nothing is silently ignored; empty-amount balance fails.
        default_opts = CsvLoadOptions(
            columns=cols,
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            base_dir=tmp_path,
        )
        with pytest.raises(InputSecurityError) as exc_info:
            CsvRecordLoader(default_opts).load(
                csv_path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_info.value.code == "EMPTY_AMOUNT"

        # With explicit opt-in patterns, matching rows are ignored cleanly and counted.
        filtered_opts = CsvLoadOptions(
            columns=cols,
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            ignore_description_patterns=("saldo anterior", "saldo do dia"),
            base_dir=tmp_path,
        )
        out = CsvRecordLoader(filtered_opts).load(
            csv_path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert out.ignored_rows == 3
        assert out.quarantined == ()
        assert [r.money.amount_minor for r in out.records] == [145_000, -23_090]
        assert out.records[0].provenance is not None
        assert out.records[0].provenance.row_number == 3
        assert out.records[1].provenance is not None
        assert out.records[1].provenance.row_number == 5

    def test_ignored_rows_still_count_toward_max_rows_per_side_budget(
        self, tmp_path: Path
    ) -> None:
        csv_path = _write_csv(
            tmp_path / "only_saldos.csv",
            (
                "Data;Descrição;Valor\n"
                "01/05/2026;Saldo Anterior;\n"
                "02/05/2026;Saldo do Dia;\n"
                "03/05/2026;Saldo do Dia;\n"
                "04/05/2026;PIX;100,00\n"
            ),
        )
        opts = CsvLoadOptions(
            columns=CsvColumnMapping(
                booking_date="Data", amount="Valor", description="Descrição"
            ),
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_mode=DateFormatMode.BR,
            ignore_description_patterns=("saldo anterior", "saldo do dia"),
            base_dir=tmp_path,
        )
        capped_cfg = ReconciliationConfig(budgets=ResourceBudgets(max_rows_per_side=3))
        with pytest.raises(ResourceLimitError) as exc_info:
            CsvRecordLoader(opts).load(csv_path, side=Side.LEFT, config=capped_cfg)
        assert exc_info.value.code == "ROW_COUNT_LIMIT_EXCEEDED"

    def test_invalid_ignore_description_patterns_raise_configuration_error(self) -> None:
        with pytest.raises(ConfigurationError) as empty_exc:
            CsvLoadOptions(default_currency=BRL, ignore_description_patterns=("   ",))
        assert empty_exc.value.code == "INVALID_IGNORE_PATTERNS"

        with pytest.raises(ConfigurationError) as empty_str_exc:
            CsvLoadOptions(default_currency=BRL, ignore_description_patterns=("saldo", ""))
        assert empty_str_exc.value.code == "INVALID_IGNORE_PATTERNS"
