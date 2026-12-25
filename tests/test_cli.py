"""Tests for the official Lastro CLI (`lastro run`, `lastro bench`, and `python -m lastro`)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from lastro.cli import (
    EXIT_CONFIG_ERROR,
    EXIT_INPUT_OR_SECURITY_ERROR,
    EXIT_INVARIANT_ERROR,
    EXIT_OK,
    main,
)
from lastro.domain.errors import InvariantViolationError
from lastro.io import load_run_config


def _write_text(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


class TestCliRun:
    def test_run_br_and_us_csvs_exports_json_html_and_enforces_overwrite(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(
            tmp_path / "extrato_br.csv",
            "data_mov;valor_br;historico\n"
            "15/01/2026;1.234,56;PIX RECEBIDO LOJA A\n"
            "20/01/2026;50,00;TARIFA EXTRATO\n",
        )
        right_csv = _write_text(
            tmp_path / "erp_us.csv",
            "booking_date,amount_usd,memo\n"
            "2026-01-16,\"1,234.56\",PIX RECEBIDO LOJA A\n",
        )
        json_out = tmp_path / "out" / "result.json"
        html_out = tmp_path / "out" / "report.html"

        base_args = [
            "run",
            "--left",
            str(left_csv),
            "--right",
            str(right_csv),
            "--left-date-col",
            "data_mov",
            "--left-amount-col",
            "valor_br",
            "--left-desc-col",
            "historico",
            "--right-date-col",
            "booking_date",
            "--right-amount-col",
            "amount_usd",
            "--right-desc-col",
            "memo",
            "--left-decimal-convention",
            "br",
            "--right-decimal-convention",
            "us",
            "--left-date-format",
            "br",
            "--right-date-format",
            "iso",
            "--json-out",
            str(json_out),
            "--html-out",
            str(html_out),
        ]

        code = main(base_args)
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert captured.err == ""
        assert "Confirmados : 1 grupo(s)" in captured.out
        assert "Sem vínculo : 1 registro(s)" in captured.out
        assert "json_output : written" in captured.out
        assert "html_output : written" in captured.out
        assert str(json_out) not in captured.out
        assert str(html_out) not in captured.out

        assert json_out.exists()
        assert html_out.exists()

        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["partial_result"] is False
        assert payload["metrics"]["confirmed_groups"] == 1
        assert payload["metrics"]["left_unmatched"] == 1
        assert payload["confirmed"][0]["explanation"]["left_total_minor"] == 123_456

        html_text = html_out.read_text(encoding="utf-8")
        assert "default-src 'none'" in html_text
        assert "BRL 1.234,56" in html_text
        assert "2026-01-15" in html_text
        assert "2026-01-20" in html_text
        assert "BRL 50,00" in html_text
        assert "Privacidade ativa" in html_text
        # Default redact_pii=True suppresses free-text descriptions and counterparties everywhere
        assert "PIX RECEBIDO LOJA A" not in html_text
        assert "TARIFA EXTRATO" not in html_text

        # Embedded report JSON must carry enriched dates/amounts with free text hidden by default
        data_marker = '<script id="lastro-report-data" type="application/json">'
        start_idx = html_text.index(data_marker) + len(data_marker)
        end_idx = html_text.index("</script>", start_idx)
        html_payload = json.loads(html_text[start_idx:end_idx])
        assert html_payload["privacy_mode"] is True
        assert len(html_payload["records"]) == 3
        rec_values = list(html_payload["records"].values())
        assert all(r["description"] == "" and r["counterparty"] is None for r in rec_values)
        assert any(
            r["booking_date"] == "2026-01-15" and r["amount_formatted"] == "BRL 1.234,56"
            for r in rec_values
        )
        assert any(
            r["booking_date"] == "2026-01-20" and r["amount_formatted"] == "BRL 50,00"
            for r in rec_values
        )

        # Second run without --overwrite must fail with exit 3
        code_no_overwrite = main(base_args)
        captured_no_ow = capsys.readouterr()
        assert code_no_overwrite == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OVERWRITE_NOT_ALLOWED]" in captured_no_ow.err

        # With --overwrite and --no-redact-html it succeeds and exposes descriptions locally
        code_overwrite = main([*base_args, "--overwrite", "--no-redact-html"])
        captured_ow = capsys.readouterr()
        assert code_overwrite == EXIT_OK
        assert captured_ow.err == ""
        html_visible = html_out.read_text(encoding="utf-8")
        assert "PIX RECEBIDO LOJA A" in html_visible
        assert "TARIFA EXTRATO" in html_visible
        assert "Privacidade ativa" not in html_visible
        assert "Texto completo" in html_visible

    def test_run_with_fee_rule_reconciles_d_plus_2_mdr_pair(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(
            tmp_path / "vendas.csv",
            "date,amount\n2026-01-10,1000.00\n",
        )
        right_csv = _write_text(
            tmp_path / "liquidacao.csv",
            "date,amount\n2026-01-12,972.10\n",
        )
        json_out = tmp_path / "fee.json"
        html_out = tmp_path / "fee.html"

        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--fee-rule",
                "mdr:279",
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
            ]
        )
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert captured.err == ""

        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["metrics"]["confirmed_groups"] == 1
        exp = payload["confirmed"][0]["explanation"]
        assert exp["left_total_minor"] == 100_000
        assert exp["right_total_minor"] == 97_210
        assert exp["fee_minor"] == 2_790
        assert exp["residual_minor"] == 0
        assert exp["fee_rule_name"] == "mdr"

        html_text = html_out.read_text(encoding="utf-8")
        assert "BRL 1.000,00 - BRL 972,10 = taxa BRL 27,90 + residual BRL 0,00" in html_text

    def test_strict_mode_rejects_malformed_row_without_leaking_pii(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        cpf = "123.456.789-01"
        email = "cliente@empresa.com"
        left_csv = _write_text(
            tmp_path / "left_bad.csv",
            "date,amount,description\n"
            "2026-01-10,100.00,OK\n"
            f"2026-01-11,NAO_E_VALOR,PIX CPF {cpf} {email}\n",
        )
        right_csv = _write_text(
            tmp_path / "right_ok.csv",
            "date,amount,description\n2026-01-10,100.00,OK\n",
        )

        code = main(["run", "--left", str(left_csv), "--right", str(right_csv)])
        captured = capsys.readouterr()
        assert code == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[INVALID_AMOUNT_FORMAT]" in captured.err
        assert "Traceback" not in captured.err
        combined = captured.out + captured.err
        assert cpf not in combined
        assert email not in combined
        assert "NAO_E_VALOR" not in combined

    def test_permissive_mode_quarantines_row_with_partial_result_and_zero_pii(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        cpf = "123.456.789-01"
        email = "cliente@empresa.com"
        left_csv = _write_text(
            tmp_path / "left_bad.csv",
            "date,amount,description\n"
            "2026-01-10,100.00,OK\n"
            f"2026-01-11,INVALIDO,PIX CPF {cpf} {email}\n",
        )
        right_csv = _write_text(
            tmp_path / "right_ok.csv",
            "date,amount,description\n2026-01-10,100.00,OK\n",
        )
        json_out = tmp_path / "partial.json"
        html_out = tmp_path / "partial.html"

        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--permissive",
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
            ]
        )
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert captured.err == ""
        assert "resultado parcial" in captured.out.lower()

        json_raw = json_out.read_text(encoding="utf-8")
        html_raw = html_out.read_text(encoding="utf-8")
        payload = json.loads(json_raw)
        assert payload["partial_result"] is True
        assert payload["metrics"]["quarantined_total"] == 1
        assert "Resultado Parcial" in html_raw

        for surface in (captured.out, captured.err, json_raw, html_raw):
            assert cpf not in surface
            assert email not in surface
            assert "INVALIDO" not in surface

    def test_base_dir_blocks_path_traversal_on_input_and_output(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        outside = _write_text(tmp_path / "outside.csv", "date,amount\n2026-01-10,10.00\n")
        inside_left = _write_text(sandbox / "left.csv", "date,amount\n2026-01-10,10.00\n")
        inside_right = _write_text(sandbox / "right.csv", "date,amount\n2026-01-10,10.00\n")

        # Input path traversal
        code_in = main(
            [
                "run",
                "--base-dir",
                str(sandbox),
                "--left",
                "../outside.csv",
                "--right",
                str(inside_right),
            ]
        )
        err_in = capsys.readouterr().err
        assert code_in == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[PATH_TRAVERSAL]" in err_in
        assert outside.exists()

        # Output path traversal
        code_out = main(
            [
                "run",
                "--base-dir",
                str(sandbox),
                "--left",
                str(inside_left),
                "--right",
                str(inside_right),
                "--html-out",
                "../escape.html",
            ]
        )
        err_out = capsys.readouterr().err
        assert code_out == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[PATH_TRAVERSAL]" in err_out
        assert not (tmp_path / "escape.html").exists()

    def test_invalid_config_returns_exit_code_2(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(tmp_path / "l.csv", "date,amount\n2026-01-10,10.00\n")
        right_csv = _write_text(tmp_path / "r.csv", "date,amount\n2026-01-10,10.00\n")

        code_fee = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--fee-rule",
                "invalida",
            ]
        )
        err_fee = capsys.readouterr().err
        assert code_fee == EXIT_CONFIG_ERROR
        assert "[INVALID_FEE_RULE]" in err_fee

        code_curr = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--currency",
                "123",
            ]
        )
        err_curr = capsys.readouterr().err
        assert code_curr == EXIT_CONFIG_ERROR
        assert "[INVALID_CURRENCY_CONFIG]" in err_curr

        code_budget = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--max-group-size",
                "20",
                "--max-component-size",
                "10",
            ]
        )
        err_budget = capsys.readouterr().err
        assert code_budget == EXIT_CONFIG_ERROR
        assert "[INCOHERENT_BUDGETS]" in err_budget

    def test_explicit_missing_desc_column_fails_strictly(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(tmp_path / "l.csv", "date,amount\n2026-01-10,10.00\n")
        right_csv = _write_text(tmp_path / "r.csv", "date,amount\n2026-01-10,10.00\n")

        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--desc-col",
                "missing_col",
            ]
        )
        err = capsys.readouterr().err
        assert code == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[MISSING_REQUIRED_COLUMNS]" in err

    def test_exit_codes_for_help_bad_args_exact_engine_and_invariant_error(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        assert main(["--help"]) == EXIT_OK
        capsys.readouterr()

        assert main(["run"]) == EXIT_CONFIG_ERROR
        capsys.readouterr()

        left_csv = _write_text(tmp_path / "l.csv", "date,amount\n2026-01-10,100.00\n")
        right_csv = _write_text(tmp_path / "r.csv", "date,amount\n2026-01-10,100.00\n")
        html_out = tmp_path / "exact.html"
        code_exact = main(
            [
                "run",
                "--engine",
                "exact",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--html-out",
                str(html_out),
                "--no-redact-html",
            ]
        )
        out_exact = capsys.readouterr()
        assert code_exact == EXIT_OK
        assert "Lastro (exact)" in out_exact.out
        assert html_out.exists()

        cli_module = sys.modules["lastro.cli.main"]

        def boom(_args: object) -> int:
            raise InvariantViolationError("Broken invariant for test", code="TEST_INVARIANT")

        monkeypatch.setattr(cli_module, "_handle_run", boom)
        code_inv = main(["run", "--left", str(left_csv), "--right", str(right_csv)])
        err_inv = capsys.readouterr().err
        assert code_inv == EXIT_INVARIANT_ERROR
        assert "[TEST_INVARIANT]" in err_inv

    def test_overwrite_refuses_input_output_and_output_output_collisions_without_partial_writes(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(tmp_path / "left.csv", "date,amount\n2026-01-10,100.00\n")
        right_csv = _write_text(tmp_path / "right.csv", "date,amount\n2026-01-10,100.00\n")
        left_original = left_csv.read_bytes()
        right_original = right_csv.read_bytes()
        untouched_html = tmp_path / "should_not_be_created.html"
        untouched_json = tmp_path / "should_not_be_created.json"

        # --json-out collides with --left with --overwrite; valid --html-out must not be written
        code_left = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(left_csv),
                "--html-out",
                str(untouched_html),
                "--overwrite",
            ]
        )
        cap_left = capsys.readouterr()
        assert code_left == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PATH_COLLISION]" in cap_left.err
        assert left_csv.read_bytes() == left_original
        assert not untouched_html.exists()

        # --html-out collides with --right via parent traversal; --json-out must not be written
        subdir = tmp_path / "nested"
        subdir.mkdir()
        code_right = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(untouched_json),
                "--html-out",
                str(subdir / ".." / "right.csv"),
                "--overwrite",
            ]
        )
        cap_right = capsys.readouterr()
        assert code_right == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PATH_COLLISION]" in cap_right.err
        assert right_csv.read_bytes() == right_original
        assert not untouched_json.exists()

        # --json-out collides with --html-out (via ../ and case variation on case-insensitive OS)
        same_a = tmp_path / "Report.out"
        same_b = subdir / ".." / ("report.out" if sys.platform == "win32" else "Report.out")
        code_same = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(same_a),
                "--html-out",
                str(same_b),
                "--overwrite",
            ]
        )
        cap_same = capsys.readouterr()
        assert code_same == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PATH_COLLISION]" in cap_same.err
        assert not same_a.exists()
        assert not (tmp_path / "report.out").exists()

    def test_pii_sentinels_never_leak_via_argparse_stdout_paths_or_quarantine_json(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        email = "joao.silva@empresa.example"
        cpf = "123.456.789-01"

        # Surface 1: argparse errors (invalid choice, unknown flag, invalid int, invalid subcommand)
        bad_invocations = [
            ["run", "--left", "a.csv", "--right", "b.csv", "--engine", email],
            ["run", "--left", "a.csv", "--right", "b.csv", "--seed", cpf],
            ["run", "--left", "a.csv", "--right", "b.csv", f"--unknown-{cpf}", email],
            [email],
            ["run", "--left", "a.csv", "--right", "b.csv", "--fee-rule", email],
        ]
        for argv in bad_invocations:
            code = main(argv)
            cap = capsys.readouterr()
            assert code == EXIT_CONFIG_ERROR
            combined = cap.out + cap.err
            assert email not in combined
            assert cpf not in combined
            assert "Traceback" not in combined

        # Surfaces 2 & 3: sensitive paths in run --permissive (stdout, stderr, JSON, HTML)
        pii_dir = tmp_path / f"pasta_{email}_{cpf}"
        pii_dir.mkdir()
        left_csv = _write_text(
            pii_dir / f"extrato_{email}_{cpf}.csv",
            "date,amount,description\n"
            "2026-01-10,100.00,OK\n"
            "2026-01-11,INVALIDO,LINHA RUIM\n",
        )
        right_csv = _write_text(
            pii_dir / f"erp_{email}.csv",
            "date,amount,description\n2026-01-10,100.00,OK\n",
        )
        json_out = pii_dir / f"saida_{email}_{cpf}.json"
        html_out = pii_dir / f"relatorio_{email}_{cpf}.html"

        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--permissive",
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        assert "json_output : written" in cap.out
        assert "html_output : written" in cap.out

        json_raw = json_out.read_text(encoding="utf-8")
        html_raw = html_out.read_text(encoding="utf-8")
        payload = json.loads(json_raw)
        assert payload["partial_result"] is True
        assert len(payload["quarantined"]) == 1

        for surface in (cap.out, cap.err, json_raw, html_raw):
            assert email not in surface
            assert cpf not in surface

    def test_encoding_decode_error_and_unknown_encoding_handled_without_traceback(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(tmp_path / "utf8_left.csv", "date,amount\n2026-01-10,100.00\n")
        right_csv = _write_text(tmp_path / "utf8_right.csv", "date,amount\n2026-01-10,100.00\n")

        # Reading UTF-8 CSV as utf-16 raises UnicodeError (no BOM) -> CSV_DECODE_ERROR (exit 3)
        code_utf16 = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--encoding",
                "utf-16",
            ]
        )
        cap_utf16 = capsys.readouterr()
        assert code_utf16 == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[CSV_DECODE_ERROR]" in cap_utf16.err
        assert "Traceback" not in cap_utf16.err

        # Non-existent encoding -> INVALID_ENCODING (exit 2)
        code_bad_enc = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--encoding",
                "utf-999",
            ]
        )
        cap_bad_enc = capsys.readouterr()
        assert code_bad_enc == EXIT_CONFIG_ERROR
        assert "[INVALID_ENCODING]" in cap_bad_enc.err
        assert "Traceback" not in cap_bad_enc.err

    def test_huge_amount_cell_strict_and_permissive_cli_without_traceback(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        huge = "9" * 5_000
        left_csv = _write_text(
            tmp_path / "left_huge.csv",
            f"date,amount\n2026-01-05,{huge}\n2026-01-06,100.00\n",
        )
        right_csv = _write_text(
            tmp_path / "right_ok.csv",
            "date,amount\n2026-01-06,100.00\n",
        )

        # Strict mode: exit 3 without traceback or digit leak
        code_strict = main(["run", "--left", str(left_csv), "--right", str(right_csv)])
        cap_strict = capsys.readouterr()
        assert code_strict == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[AMOUNT_OUT_OF_RANGE]" in cap_strict.err
        assert "Traceback" not in cap_strict.err
        assert "99999999" not in cap_strict.err
        assert "99999999" not in cap_strict.out

        # Permissive mode: exit 0 with quarantine and partial_result: true
        json_out = tmp_path / "huge_partial.json"
        code_perm = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--permissive",
                "--json-out",
                str(json_out),
            ]
        )
        cap_perm = capsys.readouterr()
        assert code_perm == EXIT_OK
        assert cap_perm.err == ""
        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["partial_result"] is True
        assert payload["metrics"]["quarantined_total"] == 1
        assert payload["quarantined"][0]["error_code"] == "AMOUNT_OUT_OF_RANGE"

    def test_run_prevalidates_all_output_destinations_before_first_write(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(tmp_path / "l.csv", "date,amount\n2026-01-10,100.00\n")
        right_csv = _write_text(tmp_path / "r.csv", "date,amount\n2026-01-10,100.00\n")

        # 1. Existing HTML without --overwrite must prevent creating new JSON
        new_json = tmp_path / "novo.json"
        existing_html = _write_text(tmp_path / "existente.html", "<html>ORIGINAL</html>")
        existing_html_bytes = existing_html.read_bytes()

        code_ow = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(new_json),
                "--html-out",
                str(existing_html),
            ]
        )
        cap_ow = capsys.readouterr()
        assert code_ow == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OVERWRITE_NOT_ALLOWED]" in cap_ow.err
        assert not new_json.exists()
        assert existing_html.read_bytes() == existing_html_bytes

        # 2. Existing directory as HTML output even with --overwrite must preserve previous JSON
        prev_json = _write_text(tmp_path / "anterior.json", '{"keep": true}\n')
        prev_json_bytes = prev_json.read_bytes()
        existing_dir = tmp_path / "diretorio_existente"
        existing_dir.mkdir()

        code_dir = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(prev_json),
                "--html-out",
                str(existing_dir),
                "--overwrite",
            ]
        )
        cap_dir = capsys.readouterr()
        assert code_dir == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_IS_DIRECTORY]" in cap_dir.err
        assert prev_json.read_bytes() == prev_json_bytes

        # 3. Existing regular file as parent of HTML output must prevent creating new JSON
        blocker_file = _write_text(tmp_path / "blocker.txt", "not a dir")
        code_parent = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(new_json),
                "--html-out",
                str(blocker_file / "report.html"),
                "--overwrite",
            ]
        )
        cap_parent = capsys.readouterr()
        assert code_parent == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PARENT_NOT_DIRECTORY]" in cap_parent.err
        assert not new_json.exists()
        assert blocker_file.read_text(encoding="utf-8") == "not a dir"


class TestCliBench:
    def test_bench_compare_seed_0_exports_valid_json_and_html(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        json_out = tmp_path / "bench.json"
        html_out = tmp_path / "bench.html"

        code = main(
            [
                "bench",
                "--seed",
                "0",
                "--engine",
                "compare",
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
            ]
        )
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert captured.err == ""

        # Check exact (2/5, 0/2 FP) and global (5/5, 0/5 FP) in stdout table
        assert "exact" in captured.out
        assert "global" in captured.out
        assert "2/5" in captured.out
        assert "5/5" in captured.out
        assert "0/2" in captured.out
        assert "0/5" in captured.out
        assert "4/12" in captured.out
        assert "12/12" in captured.out

        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["metrics"]["confirmed_groups"] == 5
        assert payload["metrics"]["ambiguous_cases"] == 3
        assert payload["partial_result"] is False

        html_text = html_out.read_text(encoding="utf-8")
        assert "default-src 'none'" in html_text
        assert "BRL 1.000,00 - BRL 972,10 = taxa BRL 27,90 + residual BRL 0,00" in html_text
        assert "http://" not in html_text
        assert "https://" not in html_text

        data_marker = '<script id="lastro-report-data" type="application/json">'
        start_idx = html_text.index(data_marker) + len(data_marker)
        end_idx = html_text.index("</script>", start_idx)
        html_payload = json.loads(html_text[start_idx:end_idx])
        assert html_payload["audit"] == payload["audit"]
        assert "[NUMBER]" not in html_payload["audit"]["engine_version"]
        assert len(html_payload["records"]) == (
            payload["metrics"]["left_total"] + payload["metrics"]["right_total"]
        )
        for rec_entry in html_payload["records"].values():
            assert rec_entry["booking_date"].startswith("2026-")
            assert isinstance(rec_entry["amount_minor"], int)
            assert rec_entry["amount_formatted"].startswith("BRL ")

    def test_bench_multiple_seeds_and_no_fee(
        self,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        code = main(
            [
                "bench",
                "--seed",
                "0",
                "--seed",
                "42",
                "--engine",
                "global",
                "--no-fee",
            ]
        )
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert captured.err == ""
        assert "4/5" in captured.out
        assert "10/12" in captured.out
        assert "42" in captured.out

    def test_python_m_lastro_bench_smoke(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "lastro", "bench", "--seed", "0"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == EXIT_OK
        assert proc.stderr == ""
        assert "2/5" in proc.stdout
        assert "5/5" in proc.stdout

    def test_bench_overwrite_rejects_output_collision_and_hides_sensitive_paths(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        email = "joao.silva@empresa.example"
        cpf = "123.456.789-01"
        subdir = tmp_path / f"bench_{email}_{cpf}"
        subdir.mkdir()

        # Output collision with --overwrite via parent segment (and case variation on Windows)
        same_a = subdir / "BenchOut.dat"
        other_name = "benchout.dat" if sys.platform == "win32" else "BenchOut.dat"
        same_b = subdir / "sub" / ".." / other_name
        (subdir / "sub").mkdir()
        code_coll = main(
            [
                "bench",
                "--seed",
                "0",
                "--engine",
                "exact",
                "--json-out",
                str(same_a),
                "--html-out",
                str(same_b),
                "--overwrite",
            ]
        )
        cap_coll = capsys.readouterr()
        assert code_coll == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PATH_COLLISION]" in cap_coll.err
        assert email not in cap_coll.err
        assert cpf not in cap_coll.err
        assert not same_a.exists()
        assert not (subdir / "benchout.dat").exists()

        # Valid bench export with sensitive path components must not leak them in stdout/stderr
        json_out = subdir / f"res_{email}_{cpf}.json"
        html_out = subdir / f"rep_{email}_{cpf}.html"
        code_ok = main(
            [
                "bench",
                "--seed",
                "0",
                "--engine",
                "exact",
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
            ]
        )
        cap_ok = capsys.readouterr()
        assert code_ok == EXIT_OK
        assert cap_ok.err == ""
        assert "json_output: written" in cap_ok.out
        assert "html_output: written" in cap_ok.out
        assert email not in cap_ok.out
        assert cpf not in cap_ok.out
        assert json_out.exists()
        assert html_out.exists()

    def test_bench_prevalidates_all_output_destinations_before_first_write(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # 1. Existing HTML without --overwrite must prevent creating new JSON
        new_json = tmp_path / "bench_novo.json"
        existing_html = _write_text(tmp_path / "bench_existente.html", "<html>KEEP</html>")
        existing_html_bytes = existing_html.read_bytes()

        code_ow = main(
            [
                "bench",
                "--seed",
                "0",
                "--engine",
                "exact",
                "--json-out",
                str(new_json),
                "--html-out",
                str(existing_html),
            ]
        )
        cap_ow = capsys.readouterr()
        assert code_ow == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OVERWRITE_NOT_ALLOWED]" in cap_ow.err
        assert not new_json.exists()
        assert existing_html.read_bytes() == existing_html_bytes

        # 2. Existing directory as HTML output even with --overwrite must preserve previous JSON
        prev_json = _write_text(tmp_path / "bench_anterior.json", '{"bench": "orig"}\n')
        prev_json_bytes = prev_json.read_bytes()
        existing_dir = tmp_path / "bench_dir_existente"
        existing_dir.mkdir()

        code_dir = main(
            [
                "bench",
                "--seed",
                "0",
                "--engine",
                "exact",
                "--json-out",
                str(prev_json),
                "--html-out",
                str(existing_dir),
                "--overwrite",
            ]
        )
        cap_dir = capsys.readouterr()
        assert code_dir == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_IS_DIRECTORY]" in cap_dir.err
        assert prev_json.read_bytes() == prev_json_bytes

        # 3. Existing regular file as parent of HTML output must prevent creating new JSON
        blocker_file = _write_text(tmp_path / "bench_blocker.txt", "file")
        code_parent = main(
            [
                "bench",
                "--seed",
                "0",
                "--engine",
                "exact",
                "--json-out",
                str(new_json),
                "--html-out",
                str(blocker_file / "out.html"),
                "--overwrite",
            ]
        )
        cap_parent = capsys.readouterr()
        assert code_parent == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PARENT_NOT_DIRECTORY]" in cap_parent.err
        assert not new_json.exists()


class TestCliOfxAndBudgets:
    def test_e2e_ofx_statement_vs_csv_erp_with_fee_batch_ambiguity_and_zero_pii(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        cpf = "123.456.789-01"
        email = "financeiro@loja.example"

        # Left side (ERP CSV):
        # 1) D+2 sale R$ 1.000,00 -> settles in OFX as R$ 972,10 (MDR 279 bps)
        # 2) N:1 batch: R$ 112,50 + R$ 237,50 -> settles in OFX as single deposit R$ 350,00
        # 3) Ambiguous duplicate: two R$ 75,00 sales vs single R$ 75,00 deposit in OFX
        erp_csv = _write_text(
            tmp_path / "erp.csv",
            "date,amount,description\n"
            f"2026-01-10,1000.00,VENDA CARTAO CPF {cpf}\n"
            "2026-01-20,112.50,PARCELA A\n"
            "2026-01-20,237.50,PARCELA B\n"
            "2026-02-01,75.00,VENDA DUPLICADA\n"
            "2026-02-01,75.00,VENDA DUPLICADA\n",
        )

        # Right side (OFX 1.x SGML bank statement in Windows-1252)
        ofx_text = (
            "OFXHEADER:100\r\n"
            "DATA:OFXSGML\r\n"
            "VERSION:102\r\n"
            "SECURITY:NONE\r\n"
            "ENCODING:USASCII\r\n"
            "CHARSET:1252\r\n"
            "COMPRESSION:NONE\r\n"
            "OLDFILEUID:NONE\r\n"
            "NEWFILEUID:NONE\r\n\r\n"
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>\r\n"
            "<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20260112<TRNAMT>972.10"
            f"<FITID>OFX-1<NAME>LIQUIDAÇÃO<MEMO>CONTATO {email}</STMTTRN>\r\n"
            "<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20260120<TRNAMT>350.00"
            "<FITID>OFX-2<NAME>DEPÓSITO LOTE<MEMO>LOTE DIÁRIO</STMTTRN>\r\n"
            "<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20260201<TRNAMT>75.00"
            "<FITID>OFX-3<NAME>PIX RECEBIDO<MEMO>CLIENTE</STMTTRN>\r\n"
            "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>\r\n"
        )
        ofx_path = tmp_path / "extrato.ofx"
        ofx_path.write_bytes(ofx_text.encode("cp1252"))

        json_out = tmp_path / "ofx_vs_csv.json"
        html_out = tmp_path / "ofx_vs_csv.html"

        code = main(
            [
                "run",
                "--left",
                str(erp_csv),
                "--right",
                str(ofx_path),
                "--fee-rule",
                "mdr:279",
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""

        json_raw = json_out.read_text(encoding="utf-8")
        html_raw = html_out.read_text(encoding="utf-8")
        payload = json.loads(json_raw)

        assert payload["metrics"]["confirmed_groups"] == 2
        assert payload["metrics"]["ambiguous_cases"] == 1
        assert payload["metrics"]["left_unmatched"] == 0
        assert payload["metrics"]["right_unmatched"] == 0

        # Confirm fee match and 2:1 batch match are both present
        cardinalities = {c["cardinality"] for c in payload["confirmed"]}
        assert cardinalities == {"ONE_TO_ONE", "MANY_TO_ONE"}
        fee_matches = [c for c in payload["confirmed"] if c["explanation"]["fee_minor"] == 2_790]
        assert len(fee_matches) == 1

        # Zero PII leaked across all outputs
        for surface in (cap.out, cap.err, json_raw, html_raw):
            assert cpf not in surface
            assert email not in surface

        # Both sides (5 CSV + 3 OFX = 8 records) must be enriched in HTML with trusted IDs
        data_marker = '<script id="lastro-report-data" type="application/json">'
        start_idx = html_raw.index(data_marker) + len(data_marker)
        end_idx = html_raw.index("</script>", start_idx)
        html_payload = json.loads(html_raw[start_idx:end_idx])
        assert len(html_payload["records"]) == 8
        sides_present = {entry["side"] for entry in html_payload["records"].values()}
        assert sides_present == {"LEFT", "RIGHT"}
        assert all("[NUMBER]" not in rid for rid in html_payload["records"])

    def test_search_budget_flags_valid_and_invalid(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(tmp_path / "l.csv", "date,amount\n2026-01-10,100.00\n")
        right_csv = _write_text(tmp_path / "r.csv", "date,amount\n2026-01-10,100.00\n")
        json_ok = tmp_path / "ok.json"

        # Valid budget flags succeed
        code_ok = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--max-search-nodes",
                "25000",
                "--component-timeout-ms",
                "1500",
                "--json-out",
                str(json_ok),
            ]
        )
        cap_ok = capsys.readouterr()
        assert code_ok == EXIT_OK
        assert cap_ok.err == ""
        assert json.loads(json_ok.read_text(encoding="utf-8"))["metrics"]["confirmed_groups"] == 1

        # Invalid budget flags (<= 0 or non-int) return EXIT_CONFIG_ERROR (2) without traceback
        bad_cases = [
            ["--max-search-nodes", "0"],
            ["--max-search-nodes", "-5"],
            ["--max-search-nodes", "abc"],
            ["--component-timeout-ms", "0"],
            ["--component-timeout-ms", "-10"],
            ["--component-timeout-ms", "xyz"],
        ]
        for extra in bad_cases:
            code_bad = main(
                ["run", "--left", str(left_csv), "--right", str(right_csv), *extra]
            )
            cap_bad = capsys.readouterr()
            assert code_bad == EXIT_CONFIG_ERROR
            assert "Traceback" not in cap_bad.err

    def test_xxe_ofx_file_returns_exit_3_with_safe_code_no_traceback(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        xxe_ofx = tmp_path / "evil.qfx"
        xxe_ofx.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>'
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>"
            "<BANKTRANLIST><STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>"
            "<MEMO>&xxe;</MEMO></STMTTRN></BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
            encoding="utf-8",
        )
        right_csv = _write_text(tmp_path / "r.csv", "date,amount\n2026-03-15,10.00\n")

        code = main(["run", "--left", str(xxe_ofx), "--right", str(right_csv)])
        cap = capsys.readouterr()
        assert code == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OFX_UNSAFE_XML]" in cap.err
        assert "Traceback" not in cap.err
        assert "/etc/passwd" not in cap.err

    def test_ofx_plus_csv_html_privacy_by_default_and_no_redact_opt_out_with_xss(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        person_name = "Maria Aparecida da Silva"
        cpf = "123.456.789-01"
        email = "maria.aparecida@cliente.example"
        xss_img = "<img src=x onerror=alert(1)>"
        xss_script = "</script><script>alert(1)</script>"
        xss_script_ofx = "&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;"

        erp_csv = _write_text(
            tmp_path / "erp_privacy.csv",
            "date,amount,description,counterparty\n"
            f"2026-01-10,1000.00,PIX ENVIADO {person_name.upper()} {cpf},{person_name}\n"
            f"2026-01-01,250.00,TRANSFERENCIA {person_name} {xss_img},{person_name}\n",
        )
        ofx_text = (
            "OFXHEADER:100\r\n"
            "DATA:OFXSGML\r\n"
            "VERSION:102\r\n"
            "SECURITY:NONE\r\n"
            "ENCODING:UTF-8\r\n"
            "CHARSET:UTF-8\r\n"
            "COMPRESSION:NONE\r\n"
            "OLDFILEUID:NONE\r\n"
            "NEWFILEUID:NONE\r\n\r\n"
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL"
            "<BANKACCTFROM><BANKID>0341<ACCTID>887766-5</BANKACCTFROM>"
            "<BANKTRANLIST>\r\n"
            "<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20260112<TRNAMT>972.10"
            f"<FITID>OFX-PRIV-1<NAME>{person_name}"
            f"<MEMO>PIX ENVIADO {person_name.upper()} {email} {cpf}</STMTTRN>\r\n"
            "<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20260125<TRNAMT>250.00"
            f"<FITID>OFX-PRIV-2<NAME>{person_name}"
            f"<MEMO>DOC {xss_script_ofx}</STMTTRN>\r\n"
            "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>\r\n"
        )
        ofx_path = tmp_path / "extrato_privacy.ofx"
        ofx_path.write_text(ofx_text, encoding="utf-8")

        html_default = tmp_path / "privacy_default.html"
        html_opt_out = tmp_path / "privacy_visible.html"

        # 1. Default mode (redact_pii=True): hides names, counterparties, free text, CPF, email
        code_def = main(
            [
                "run",
                "--left",
                str(erp_csv),
                "--right",
                str(ofx_path),
                "--left-counterparty-col",
                "counterparty",
                "--fee-rule",
                "mdr:279",
                "--html-out",
                str(html_default),
            ]
        )
        cap_def = capsys.readouterr()
        assert code_def == EXIT_OK
        assert cap_def.err == ""

        html_def_raw = html_default.read_text(encoding="utf-8")
        assert "Privacidade ativa" in html_def_raw
        # Financial/technical fields remain intact
        assert "BRL 1.000,00" in html_def_raw
        assert "BRL 972,10" in html_def_raw
        assert "BRL 1.000,00 - BRL 972,10 = taxa BRL 27,90 + residual BRL 0,00" in html_def_raw
        assert "2026-01-10" in html_def_raw
        assert "2026-01-12" in html_def_raw
        assert "OUTSIDE_DATE_WINDOW" in html_def_raw

        # Zero personal name, counterparty, description, CPF, email, or raw account anywhere
        lower_def = html_def_raw.lower()
        for forbidden in (
            "maria",
            "aparecida",
            "silva",
            "pix enviado",
            "transferencia",
            cpf.lower(),
            email.lower(),
            "887766-5",
            xss_img.lower(),
            xss_script.lower(),
        ):
            assert forbidden not in lower_def

        marker = '<script id="lastro-report-data" type="application/json">'
        s_idx = html_def_raw.index(marker) + len(marker)
        e_idx = html_def_raw.index("</script>", s_idx)
        payload_def = json.loads(html_def_raw[s_idx:e_idx])
        assert payload_def["privacy_mode"] is True
        assert payload_def["metrics"]["confirmed_groups"] == 1
        assert len(payload_def["records"]) == 4
        for rec in payload_def["records"].values():
            assert rec["description"] == ""
            assert rec["counterparty"] is None

        # 2. Explicit --no-redact-html exposes description/counterparty while neutralizing XSS
        code_vis = main(
            [
                "run",
                "--left",
                str(erp_csv),
                "--right",
                str(ofx_path),
                "--left-counterparty-col",
                "counterparty",
                "--fee-rule",
                "mdr:279",
                "--no-redact-html",
                "--html-out",
                str(html_opt_out),
            ]
        )
        cap_vis = capsys.readouterr()
        assert code_vis == EXIT_OK
        assert cap_vis.err == ""

        html_vis_raw = html_opt_out.read_text(encoding="utf-8")
        assert "Privacidade ativa" not in html_vis_raw
        assert "Texto completo" in html_vis_raw
        assert "MARIA APARECIDA DA SILVA" in html_vis_raw
        assert xss_img not in html_vis_raw
        assert xss_script not in html_vis_raw
        sv_idx = html_vis_raw.index(marker) + len(marker)
        ev_idx = html_vis_raw.index("</script>", sv_idx)
        payload_vis = json.loads(html_vis_raw[sv_idx:ev_idx])
        assert payload_vis["privacy_mode"] is False
        assert any(
            "MARIA APARECIDA DA SILVA" in (r["description"] or "")
            and r["counterparty"] == "MARIA APARECIDA DA SILVA"
            for r in payload_vis["records"].values()
        )

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    @pytest.mark.parametrize("blank_acct", [False, True])
    def test_ofx_without_acctid_preserves_tie_in_cli(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        fmt: str,
        blank_acct: bool,
    ) -> None:
        def _doc(txns: list[tuple[str, str]]) -> str:
            if fmt == "xml":
                acct = (
                    "<BANKACCTFROM><ACCTID>   </ACCTID></BANKACCTFROM>"
                    if blank_acct
                    else ""
                )
                body = "".join(
                    f"<STMTTRN><DTPOSTED>20260315</DTPOSTED>"
                    f"<TRNAMT>{amt}</TRNAMT><FITID>{fid}</FITID></STMTTRN>"
                    for amt, fid in txns
                )
                return (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    f"<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>{acct}"
                    f"<BANKTRANLIST>{body}</BANKTRANLIST>"
                    "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
                )
            acct_s = (
                "<BANKACCTFROM><ACCTID>   </ACCTID></BANKACCTFROM>"
                if blank_acct
                else ""
            )
            body_s = "".join(
                f"<STMTTRN><DTPOSTED>20260315\r\n<TRNAMT>{amt}\r\n<FITID>{fid}\r\n</STMTTRN>"
                for amt, fid in txns
            )
            return (
                "OFXHEADER:100\r\nDATA:OFXSGML\r\nVERSION:102\r\nSECURITY:NONE\r\n"
                "ENCODING:UTF-8\r\nCHARSET:UTF-8\r\nCOMPRESSION:NONE\r\n"
                "OLDFILEUID:NONE\r\nNEWFILEUID:NONE\r\n\r\n"
                f"<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL\r\n{acct_s}"
                f"<BANKTRANLIST>{body_s}</BANKTRANLIST>"
                "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )

        left_ofx = _write_text(
            tmp_path / f"l_tie_{fmt}_{blank_acct}.ofx",
            _doc([("100.00", "A"), ("100.00", "B")]),
        )
        right_ofx = _write_text(
            tmp_path / f"r_tie_{fmt}_{blank_acct}.ofx",
            _doc([("100.00", "A")]),
        )
        json_out = tmp_path / f"tie_{fmt}_{blank_acct}.json"

        code = main(
            [
                "run",
                "--left",
                str(left_ofx),
                "--right",
                str(right_ofx),
                "--json-out",
                str(json_out),
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["metrics"]["confirmed_groups"] == 0
        assert payload["metrics"]["ambiguous_cases"] == 1
        assert payload["ambiguous"][0]["kind"] == "TIE_WITHIN_EPSILON"

    def test_ofx_xml_nested_curdef_and_nested_trnamt_rejected_in_cli(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        right_csv = _write_text(tmp_path / "r_ok.csv", "date,amount\n2026-03-15,10.00\n")

        # 1. Nested <CURDEF><CODE>USD</CODE></CURDEF> must fail in strict AND permissive
        nested_curdef = _write_text(
            tmp_path / "nested_curdef.ofx",
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
            "<CURDEF><CODE>USD</CODE></CURDEF>"
            "<BANKTRANLIST><STMTTRN>"
            "<DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>"
            "</STMTTRN></BANKTRANLIST>"
            "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
        )
        for extra in ([], ["--permissive"]):
            code = main(
                [
                    "run",
                    "--left",
                    str(nested_curdef),
                    "--right",
                    str(right_csv),
                    "--currency",
                    "BRL",
                    *extra,
                ]
            )
            cap = capsys.readouterr()
            assert code == EXIT_INPUT_OR_SECURITY_ERROR
            assert "[OFX_MALFORMED_STRUCTURE]" in cap.err
            assert "Traceback" not in cap.err

        # 2. Nested duplicate <TRNAMT><VALUE>20.00</VALUE></TRNAMT> fails strict & quarantines perm
        nested_trnamt = _write_text(
            tmp_path / "nested_trnamt.ofx",
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>"
            "<BANKTRANLIST><STMTTRN><DTPOSTED>20260315</DTPOSTED>"
            "<TRNAMT>10.00</TRNAMT><TRNAMT><VALUE>20.00</VALUE></TRNAMT>"
            "</STMTTRN></BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
        )
        code_strict = main(["run", "--left", str(nested_trnamt), "--right", str(right_csv)])
        cap_strict = capsys.readouterr()
        assert code_strict == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OFX_MALFORMED_STRUCTURE]" in cap_strict.err

        json_perm = tmp_path / "nested_trnamt_perm.json"
        code_perm = main(
            [
                "run",
                "--left",
                str(nested_trnamt),
                "--right",
                str(right_csv),
                "--permissive",
                "--json-out",
                str(json_perm),
            ]
        )
        cap_perm = capsys.readouterr()
        assert code_perm == EXIT_OK
        assert cap_perm.err == ""
        payload = json.loads(json_perm.read_text(encoding="utf-8"))
        assert payload["partial_result"] is True
        assert payload["metrics"]["confirmed_groups"] == 0
        assert payload["metrics"]["quarantined_total"] == 1
        assert payload["quarantined"][0]["error_code"] == "OFX_MALFORMED_STRUCTURE"
        assert payload["quarantined"][0]["field_name"] == "TRNAMT"

    def test_bench_scale_cli_smoke(self, capsys: pytest.CaptureFixture[str]) -> None:
        code = main(
            [
                "bench",
                "--scale",
                "--scale-profile",
                "sparse",
                "--pair-count",
                "20",
                "--seed",
                "0",
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        assert "motor: global" in cap.out
        assert "sparse" in cap.out
        assert "20" in cap.out

    def test_bench_scale_rejects_output_files_and_exact_engine(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        json_out = tmp_path / "scale.json"
        code_json = main(["bench", "--scale", "--json-out", str(json_out)])
        cap_json = capsys.readouterr()
        assert code_json == EXIT_CONFIG_ERROR
        assert "[SCALE_OUTPUT_UNSUPPORTED]" in cap_json.err
        assert not json_out.exists()

        html_out = tmp_path / "scale.html"
        code_html = main(["bench", "--scale", "--html-out", str(html_out)])
        cap_html = capsys.readouterr()
        assert code_html == EXIT_CONFIG_ERROR
        assert "[SCALE_OUTPUT_UNSUPPORTED]" in cap_html.err
        assert not html_out.exists()

        code_exact = main(["bench", "--scale", "--engine", "exact"])
        cap_exact = capsys.readouterr()
        assert code_exact == EXIT_CONFIG_ERROR
        assert "[SCALE_ENGINE_UNSUPPORTED]" in cap_exact.err

    def test_run_help_has_clear_groups_window_reference_and_examples(
        self,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        assert main(["run", "--help"]) == EXIT_OK
        out = capsys.readouterr().out
        for group_name in (
            "Entrada:",
            "Colunas CSV:",
            "Formato CSV:",
            "Janela e taxas:",
            "Orçamento:",
            "Saída:",
        ):
            assert group_name in out
        assert "data_right - data_left" in out
        assert "Exemplos:" in out
        assert "lado left" not in out
        assert "lado right" not in out

    def test_missing_required_columns_reports_side_and_roles_without_leaking_pii(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(
            tmp_path / "left_secret.csv",
            "data_ok,valor_ok,cliente_joao_silva\n2026-01-10,10.00,Joao Silva\n",
        )
        right_csv = _write_text(
            tmp_path / "right_secret.csv",
            "data_ok,valor_ok\n2026-01-10,10.00\n",
        )
        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--left-date-col",
                "data_ok",
                "--left-amount-col",
                "valor_ok",
                "--right-date-col",
                "coluna_inexistente_cpf_12345678901",
                "--right-amount-col",
                "valor_ok",
            ]
        )
        err = capsys.readouterr().err
        assert code == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[MISSING_REQUIRED_COLUMNS]" in err
        assert "lado=right" in err
        assert "campos=booking_date" in err
        assert "coluna_inexistente_cpf_12345678901" not in err
        assert "cliente_joao_silva" not in err
        assert "Joao Silva" not in err

    def test_unhandled_unicode_error_reports_generic_input_decode_error(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        left_csv = _write_text(tmp_path / "u_l.csv", "date,amount\n2026-01-10,10.00\n")
        right_csv = _write_text(tmp_path / "u_r.csv", "date,amount\n2026-01-10,10.00\n")

        def _boom(_args: object) -> int:
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

        monkeypatch.setattr(sys.modules["lastro.cli.main"], "_handle_run", _boom)
        code = main(["run", "--left", str(left_csv), "--right", str(right_csv)])
        err = capsys.readouterr().err
        assert code == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[INPUT_DECODE_ERROR]" in err
        assert "[CSV_DECODE_ERROR]" not in err

    def test_cli_ofx_repeated_fitid_and_no_ofx_fitid_key_flag(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        bb_ofx = _write_text(
            tmp_path / "bb.ofx",
            "OFXHEADER:100\r\nDATA:OFXSGML\r\nVERSION:102\r\nSECURITY:NONE\r\n"
            "ENCODING:UTF-8\r\nCHARSET:UTF-8\r\nCOMPRESSION:NONE\r\n"
            "OLDFILEUID:NONE\r\nNEWFILEUID:NONE\r\n\r\n"
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL\r\n"
            "<BANKACCTFROM><BANKID>001\r\n<ACCTID>12345678-9\r\n</BANKACCTFROM>\r\n"
            "<BANKTRANLIST>\r\n"
            "<STMTTRN><DTPOSTED>20260504<TRNAMT>1250.00<FITID>000000<MEMO>PIX A</STMTTRN>\r\n"
            "<STMTTRN><DTPOSTED>20260504<TRNAMT>-350.45<FITID>0<MEMO>BOL B</STMTTRN>\r\n"
            "<STMTTRN><DTPOSTED>20260506<TRNAMT>2400.00<FITID>000000<MEMO>TED C</STMTTRN>\r\n"
            "<STMTTRN><DTPOSTED>20260508<TRNAMT>540.30<FITID>0<MEMO>PIX D</STMTTRN>\r\n"
            "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
        )
        bling_csv = _write_text(
            tmp_path / "bling.csv",
            "date;amount;description\n"
            "04/05/2026;1.250,00;PIX A\n"
            "04/05/2026;-350,45;BOL B\n"
            "06/05/2026;2.400,00;TED C\n"
            "08/05/2026;540,30;PIX D\n",
        )
        json_out = tmp_path / "bb_out.json"
        code = main(
            [
                "run",
                "--left",
                str(bling_csv),
                "--right",
                str(bb_ofx),
                "--left-date-format",
                "br",
                "--json-out",
                str(json_out),
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["metrics"]["confirmed_groups"] == 4
        assert payload["metrics"]["ambiguous_cases"] == 0

        # --no-ofx-fitid-key disables FITID strong_key promotion even for unique valid FITIDs.
        ofx_a = _write_text(
            tmp_path / "ofx_a.ofx",
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>"
            "<BANKACCTFROM><BANKID>001</BANKID><ACCTID>999</ACCTID></BANKACCTFROM>"
            "<BANKTRANLIST>"
            "<STMTTRN><DTPOSTED>20260504</DTPOSTED><TRNAMT>100.00</TRNAMT>"
            "<FITID>UNIQUE-A</FITID><MEMO>X</MEMO></STMTTRN>"
            "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
        )
        ofx_b = _write_text(
            tmp_path / "ofx_b.ofx",
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>"
            "<BANKACCTFROM><BANKID>001</BANKID><ACCTID>999</ACCTID></BANKACCTFROM>"
            "<BANKTRANLIST>"
            "<STMTTRN><DTPOSTED>20260504</DTPOSTED><TRNAMT>100.00</TRNAMT>"
            "<FITID>UNIQUE-B</FITID><MEMO>X</MEMO></STMTTRN>"
            "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
        )
        json_no_key = tmp_path / "no_fitid_key.json"
        code_no_key = main(
            [
                "run",
                "--left",
                str(ofx_a),
                "--right",
                str(ofx_b),
                "--no-ofx-fitid-key",
                "--json-out",
                str(json_no_key),
            ]
        )
        cap_nk = capsys.readouterr()
        assert code_no_key == EXIT_OK
        assert cap_nk.err == ""
        nk_payload = json.loads(json_no_key.read_text(encoding="utf-8"))
        assert nk_payload["metrics"]["confirmed_groups"] == 1
        assert nk_payload["metrics"]["ambiguous_cases"] == 0

    def test_cli_skip_rows_for_inter_style_csv_and_negative_validation(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        inter_csv = tmp_path / "inter.csv"
        inter_csv.write_bytes(
            (
                "Extrato Conta Corrente\n"
                "Conta;12345678-9\n"
                "Período;01/05/2026 a 31/05/2026\n"
                "\n"
                "Data Lançamento;Histórico;Descrição;Valor;Saldo\n"
                "30/04/2026;Saldo Anterior;;;1.000,00\n"
                "04/05/2026;PIX recebido;Studio Bela Arte;1.450,00;2.450,00\n"
                "05/05/2026;Pagamento;Energia;-230,90;2.219,10\n"
            ).encode("cp1252")
        )
        planilha_csv = tmp_path / "planilha.csv"
        planilha_csv.write_bytes(
            (
                "Data;Fornecedor/Cliente;Valor (R$)\n"
                "04/05/2026;Studio Bela Arte;R$ 1.450,00\n"
                "05/05/2026;Energia;(230,90)\n"
            ).encode("cp1252")
        )
        json_out = tmp_path / "inter_out.json"
        code = main(
            [
                "run",
                "--left",
                str(inter_csv),
                "--right",
                str(planilha_csv),
                "--left-date-col",
                "Data Lançamento",
                "--left-amount-col",
                "Valor",
                "--left-desc-col",
                "Descrição",
                "--right-date-col",
                "Data",
                "--right-amount-col",
                "Valor (R$)",
                "--right-desc-col",
                "Fornecedor/Cliente",
                "--left-skip-rows",
                "4",
                "--encoding",
                "cp1252",
                "--date-format",
                "br",
                "--permissive",
                "--json-out",
                str(json_out),
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["metrics"]["confirmed_groups"] == 2
        assert payload["metrics"]["quarantined_total"] == 1
        assert payload["quarantined"][0]["row_number"] == 6
        assert payload["quarantined"][0]["error_code"] == "EMPTY_AMOUNT"

        code_neg = main(
            [
                "run",
                "--left",
                str(inter_csv),
                "--right",
                str(planilha_csv),
                "--skip-rows",
                "-1",
            ]
        )
        err_neg = capsys.readouterr().err
        assert code_neg == EXIT_CONFIG_ERROR
        assert "[INVALID_SKIP_ROWS]" in err_neg

    def test_cli_allow_naive_timestamps_and_timezone(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        stripe_csv = _write_text(
            tmp_path / "stripe.csv",
            "created,amount,description\n2026-04-06 10:15:00,100.00,Plano Mensal\n",
        )
        bank_csv = _write_text(
            tmp_path / "bank.csv",
            "date,amount,description\n2026-04-08,96.01,Liquidacao Stripe\n",
        )
        base_args = [
            "run",
            "--left",
            str(stripe_csv),
            "--right",
            str(bank_csv),
            "--left-date-col",
            "created",
            "--fee-rule",
            "stripe:399",
        ]

        code_strict = main(base_args)
        err_strict = capsys.readouterr().err
        assert code_strict == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[NAIVE_TIMESTAMP_NOT_ALLOWED]" in err_strict

        json_out = tmp_path / "stripe_ok.json"
        code_allowed = main([*base_args, "--allow-naive-timestamps", "--json-out", str(json_out)])
        cap_ok = capsys.readouterr()
        assert code_allowed == EXIT_OK
        assert cap_ok.err == ""
        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["metrics"]["confirmed_groups"] == 1

        # --timezone converts aware timestamps consistently on both CSV and OFX.
        tz_left = _write_text(
            tmp_path / "tz_left.csv",
            "date,amount\n2026-03-16T01:30:00Z,250.00\n",
        )
        tz_right = _write_text(
            tmp_path / "tz_right.csv",
            "date,amount\n2026-03-15,250.00\n",
        )
        tz_out = tmp_path / "tz_ok.json"
        code_tz = main(
            [
                "run",
                "--left",
                str(tz_left),
                "--right",
                str(tz_right),
                "--days-before",
                "0",
                "--days-after",
                "0",
                "--timezone",
                "America/Sao_Paulo",
                "--json-out",
                str(tz_out),
            ]
        )
        cap_tz = capsys.readouterr()
        assert code_tz == EXIT_OK
        assert cap_tz.err == ""
        assert json.loads(tz_out.read_text(encoding="utf-8"))["metrics"]["confirmed_groups"] == 1

    def test_cli_per_side_encoding_utf8_vs_cp1252(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_utf8 = tmp_path / "erp_utf8.csv"
        left_utf8.write_bytes(
            "Data;Valor;Descrição\n15/05/2026;1.250,00;Padaria São José — Café\n".encode()
        )
        right_cp1252 = tmp_path / "extrato_cp1252.csv"
        right_cp1252.write_bytes(
            "Data;Valor;Descrição\n15/05/2026;1.250,00;Padaria São José — Café\n".encode("cp1252")
        )
        json_out = tmp_path / "enc_out.json"
        code = main(
            [
                "run",
                "--left",
                str(left_utf8),
                "--right",
                str(right_cp1252),
                "--date-col",
                "Data",
                "--amount-col",
                "Valor",
                "--desc-col",
                "Descrição",
                "--date-format",
                "br",
                "--left-encoding",
                "utf-8",
                "--right-encoding",
                "cp1252",
                "--json-out",
                str(json_out),
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["metrics"]["confirmed_groups"] == 1

    def test_cli_ambiguous_date_format_reports_side_and_hint_without_leaking_pii(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        iso_csv = _write_text(tmp_path / "iso.csv", "date,amount\n2026-04-05,100.00\n")
        slash_csv = _write_text(
            tmp_path / "slash.csv",
            "date,amount,description\n05/04/2026,100.00,PIX João CPF 123.456.789-01\n",
        )

        code_right = main(["run", "--left", str(iso_csv), "--right", str(slash_csv)])
        err_right = capsys.readouterr().err
        assert code_right == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[AMBIGUOUS_DATE_FORMAT]" in err_right
        assert "lado=right" in err_right
        assert "use --date-format br|us ou --left-date-format/--right-date-format" in err_right
        assert "05/04/2026" not in err_right
        assert "123.456.789-01" not in err_right
        assert "João" not in err_right

        code_left = main(["run", "--left", str(slash_csv), "--right", str(iso_csv)])
        err_left = capsys.readouterr().err
        assert code_left == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[AMBIGUOUS_DATE_FORMAT]" in err_left
        assert "lado=left" in err_left
        assert "use --date-format br|us ou --left-date-format/--right-date-format" in err_left
        assert "05/04/2026" not in err_left

    def test_cli_run_with_toml_config_precedence_defaults_lt_toml_lt_cli(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Left is 2026-05-10 (BR 10/05/2026), right is 2026-05-05 (delta = -5 days).
        # Default days_before=1 fails; TOML sets days_before=3 & date_format="br" (still unmatched);
        # CLI overrides only --days-before 5 while preserving TOML's date_format="br" and fee_rules!
        left_csv = _write_text(
            tmp_path / "left.csv",
            "Data;Valor;Histórico\n"
            "01/05/2026;;Saldo Anterior\n"
            "10/05/2026;1.000,00;Venda Cartao\n",
        )
        right_csv = _write_text(
            tmp_path / "right.csv",
            "Data;Valor;Histórico\n"
            "05/05/2026;972,10;Liquidacao Cartao\n",
        )
        toml_path = _write_text(
            tmp_path / "lastro.toml",
            """
[window]
days_before = 3
days_after = 1

[[fees.rules]]
name = "mdr"
rate_bps = 279

[left]
date_format = "br"
decimal_convention = "br"
date_col = "Data"
amount_col = "Valor"
desc_col = "Histórico"
ignore_description_patterns = ["saldo anterior"]

[right]
date_format = "br"
decimal_convention = "br"
date_col = "Data"
amount_col = "Valor"
desc_col = "Histórico"

[output]
csv_delimiter = ","
""",
        )

        # TOML alone: days_before=3 -> unmatched; date_format="br" honored; balance row ignored.
        json_toml_only = tmp_path / "toml_only.json"
        code_toml = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--config",
                str(toml_path),
                "--json-out",
                str(json_toml_only),
            ]
        )
        cap_toml = capsys.readouterr()
        assert code_toml == EXIT_OK
        assert cap_toml.err == ""
        assert "linhas ignoradas (filtro): 1" in cap_toml.out
        payload_toml = json.loads(json_toml_only.read_text(encoding="utf-8"))
        assert payload_toml["metrics"]["confirmed_groups"] == 0
        assert payload_toml["metrics"]["left_unmatched"] == 1

        # CLI overrides only --days-before 5; TOML's date_format, fee_rule, ignore_desc stay.
        json_override = tmp_path / "override.json"
        csv_override = tmp_path / "override.csv"
        code_override = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--config",
                str(toml_path),
                "--days-before",
                "5",
                "--json-out",
                str(json_override),
                "--csv-out",
                str(csv_override),
            ]
        )
        cap_ov = capsys.readouterr()
        assert code_override == EXIT_OK
        assert cap_ov.err == ""
        assert "csv_output  : written" in cap_ov.out
        assert str(csv_override) not in cap_ov.out
        assert "linhas ignoradas (filtro): 1" in cap_ov.out

        payload_ov = json.loads(json_override.read_text(encoding="utf-8"))
        assert payload_ov["metrics"]["confirmed_groups"] == 1
        assert payload_ov["confirmed"][0]["explanation"]["fee_minor"] == 2_790

        csv_bytes = csv_override.read_bytes()
        assert csv_bytes.startswith(b"\xef\xbb\xbf")
        first_line = csv_bytes.decode("utf-8-sig").splitlines()[0]
        assert first_line.startswith("status,group_id,")

    def test_cli_credit_debit_ignore_desc_and_all_three_outputs(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(
            tmp_path / "banco_cd.csv",
            "Data;Descricao;Credito;Debito\n"
            "01/05/2026;Saldo Anterior;;\n"
            "04/05/2026;=SUM(1,1);500,00;\n"
            "05/05/2026;Boleto energia;;230,50\n",
        )
        right_csv = _write_text(
            tmp_path / "erp.csv",
            "Data;Valor;Descricao\n"
            "04/05/2026;500,00;Recebimento PIX\n"
            "05/05/2026;-230,50;Pagamento energia\n",
        )
        json_out = tmp_path / "out.json"
        html_out = tmp_path / "out.html"
        csv_out = tmp_path / "out.csv"

        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--date-col",
                "Data",
                "--desc-col",
                "Descricao",
                "--left-credit-col",
                "Credito",
                "--left-debit-col",
                "Debito",
                "--right-amount-col",
                "Valor",
                "--date-format",
                "br",
                "--decimal-convention",
                "br",
                "--ignore-desc",
                "saldo anterior",
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
                "--csv-out",
                str(csv_out),
                "--no-redact-csv",
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        assert "Confirmados : 2 grupo(s)" in cap.out
        assert "linhas ignoradas (filtro): 1" in cap.out
        assert "json_output : written" in cap.out
        assert "html_output : written" in cap.out
        assert "csv_output  : written" in cap.out
        assert str(csv_out) not in cap.out

        assert json_out.exists()
        assert html_out.exists()
        assert csv_out.exists()
        csv_text = csv_out.read_bytes().decode("utf-8-sig")
        assert "50000" in csv_text
        assert "-23050" in csv_text
        assert "'=SUM(1,1)" in csv_text

    def test_cli_csv_out_collision_prevalidation_prevents_partial_writes(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(tmp_path / "l.csv", "date,amount\n2026-05-01,100.00\n")
        right_csv = _write_text(tmp_path / "r.csv", "date,amount\n2026-05-01,100.00\n")
        json_out = tmp_path / "same.out"
        html_out = tmp_path / "report.html"

        # 1. --csv-out collides with --json-out -> exit 3, zero files created
        code_cj = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
                "--csv-out",
                str(json_out),
            ]
        )
        err_cj = capsys.readouterr().err
        assert code_cj == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PATH_COLLISION]" in err_cj
        assert not json_out.exists()
        assert not html_out.exists()

        # 2. --csv-out collides with --html-out -> exit 3, zero files created
        code_ch = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
                "--csv-out",
                str(html_out),
            ]
        )
        err_ch = capsys.readouterr().err
        assert code_ch == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PATH_COLLISION]" in err_ch
        assert not json_out.exists()
        assert not html_out.exists()

        # 3. --csv-out collides with --left -> exit 3, zero files created
        code_cl = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(json_out),
                "--csv-out",
                str(left_csv),
                "--overwrite",
            ]
        )
        err_cl = capsys.readouterr().err
        assert code_cl == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PATH_COLLISION]" in err_cl
        assert not json_out.exists()

    def test_cli_invalid_toml_config_returns_exit_2_without_leaking_pii(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(tmp_path / "l.csv", "date,amount\n2026-05-01,100.00\n")
        right_csv = _write_text(tmp_path / "r.csv", "date,amount\n2026-05-01,100.00\n")
        bad_toml = _write_text(
            tmp_path / "secret_12345678901.toml",
            "[run]\nunknown_key = 'cliente@empresa.com'\n",
        )

        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--config",
                str(bad_toml),
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_CONFIG_ERROR
        assert "[UNKNOWN_CONFIG_KEY]" in cap.err
        combined = cap.out + cap.err
        assert "cliente@empresa.com" not in combined
        assert "12345678901" not in combined
        assert str(bad_toml) not in combined

    def test_cli_row_error_reports_side_line_and_field_without_leaking_pii(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        cpf = "123.456.789-01"
        email = "ana.costa@cliente.example"
        left_csv = _write_text(
            tmp_path / "left_ok.csv",
            "date,amount,description\n"
            "2026-05-01,100.00,OK 1\n",
        )
        right_csv = _write_text(
            tmp_path / f"right_{cpf}.csv",
            "date,amount,description\n"
            "2026-05-01,100.00,Linha 2 ok\n"
            "2026-05-02,200.00,Linha 3 ok\n"
            "2026-05-03,300.00,Linha 4 ok\n"
            f"2026-05-04,VALOR_INVALIDO,PIX CPF {cpf} {email}\n",
        )

        code = main(["run", "--left", str(left_csv), "--right", str(right_csv)])
        cap = capsys.readouterr()
        assert code == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[INVALID_AMOUNT_FORMAT]" in cap.err
        assert "lado=right" in cap.err
        assert "linha=5" in cap.err
        assert "campo=amount" in cap.err
        assert "Traceback" not in cap.err
        combined = cap.out + cap.err
        assert cpf not in combined
        assert email not in combined
        assert "VALOR_INVALIDO" not in combined
        assert str(right_csv) not in combined


def _write_minimal_xlsx(
    path: Path,
    *,
    sheets: list[tuple[str, list[list[str]]]],
) -> Path:
    ns_main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    ns_rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    ns_pkg = "http://schemas.openxmlformats.org/package/2006/relationships"
    sheet_tags = "".join(
        f'<sheet name="{name}" sheetId="{idx}" r:id="rId{idx}"/>'
        for idx, (name, _) in enumerate(sheets, start=1)
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<workbook xmlns="{ns_main}" xmlns:r="{ns_rel}">'
        f"<sheets>{sheet_tags}</sheets></workbook>"
    )
    rel_tags = "".join(
        f'<Relationship Id="rId{idx}" Type="{ns_rel}/worksheet" '
        f'Target="worksheets/sheet{idx}.xml"/>'
        for idx in range(1, len(sheets) + 1)
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<Relationships xmlns="{ns_pkg}">{rel_tags}</Relationships>'
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        for idx, (_, rows) in enumerate(sheets, start=1):
            row_xml_parts: list[str] = []
            for r_num, row_vals in enumerate(rows, start=1):
                cell_parts: list[str] = []
                for c_idx, val in enumerate(row_vals):
                    col_letter = chr(ord("A") + c_idx)
                    cell_parts.append(
                        f'<c r="{col_letter}{r_num}" t="inlineStr"><is><t>{val}</t></is></c>'
                    )
                row_xml_parts.append(f'<row r="{r_num}">{"".join(cell_parts)}</row>')
            sheet_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f'<worksheet xmlns="{ns_main}"><sheetData>{"".join(row_xml_parts)}'
                "</sheetData></worksheet>"
            )
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", sheet_xml)
    return path


class TestCliInit:
    @pytest.mark.parametrize("preset", ["default", "bradesco", "inter", "stone", "stripe"])
    def test_init_generates_valid_loadable_config_for_all_presets(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        preset: str,
    ) -> None:
        out_path = tmp_path / f"lastro_{preset}.toml"
        code = main(
            ["init", "--preset", preset, "--out", str(out_path), "--base-dir", str(tmp_path)]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        assert f"preset={preset}" in cap.out
        assert "config_output: written" in cap.out
        assert str(out_path) not in cap.out
        assert out_path.exists()

        parsed = load_run_config(out_path, base_dir=tmp_path)
        assert parsed.engine == "global"

    def test_init_accepts_output_alias(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        out_path = tmp_path / "lastro.toml"
        code = main(["init", "--preset", "default", "--output", str(out_path)])
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        assert "preset=default" in cap.out
        assert "config_output: written" in cap.out
        assert str(out_path) not in cap.out
        assert out_path.exists()

        parsed = load_run_config(out_path, base_dir=tmp_path)
        assert parsed.engine == "global"
        assert parsed.holidays_preset == "br_national"

    def test_init_enforces_overwrite_base_dir_and_never_echoes_sensitive_paths(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        cpf = "123.456.789-01"
        email = "financeiro@cliente.example"
        sandbox = tmp_path / f"dir_{cpf}_{email}"
        sandbox.mkdir()
        target = sandbox / "lastro.toml"

        code_first = main(["init", "--out", str(target), "--base-dir", str(sandbox)])
        cap_first = capsys.readouterr()
        assert code_first == EXIT_OK
        assert cpf not in cap_first.out
        assert email not in cap_first.out
        assert str(target) not in cap_first.out

        # Refuses overwrite without --overwrite
        code_dup = main(["init", "--out", str(target), "--base-dir", str(sandbox)])
        cap_dup = capsys.readouterr()
        assert code_dup == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OVERWRITE_NOT_ALLOWED]" in cap_dup.err
        assert cpf not in cap_dup.out + cap_dup.err
        assert email not in cap_dup.out + cap_dup.err

        # Accepts overwrite with --overwrite
        code_over = main(
            [
                "init",
                "--preset",
                "stone",
                "--out",
                str(target),
                "--base-dir",
                str(sandbox),
                "--overwrite",
            ]
        )
        cap_over = capsys.readouterr()
        assert code_over == EXIT_OK
        assert "preset=stone" in cap_over.out
        assert load_run_config(target, base_dir=sandbox).fee_rules is not None

        # Refuses traversal outside --base-dir
        code_trav = main(
            ["init", "--out", str(tmp_path / "escape.toml"), "--base-dir", str(sandbox)]
        )
        cap_trav = capsys.readouterr()
        assert code_trav == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[PATH_TRAVERSAL]" in cap_trav.err

        # Refuses directory target
        code_dir = main(["init", "--out", str(sandbox), "--base-dir", str(tmp_path)])
        cap_dir = capsys.readouterr()
        assert code_dir == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[TARGET_IS_DIRECTORY]" in cap_dir.err


class TestCliXlsxAndHolidays:
    def test_run_e2e_xlsx_vs_ofx_across_carnaval_with_holidays_preset_and_exports(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Left ERP (.xlsx): sale on Friday 2026-02-13 (pre-Carnaval)
        # Right Bank (.ofx): settlement on Thursday 2026-02-19 (D+2 business days with br_national)
        erp_xlsx = _write_minimal_xlsx(
            tmp_path / "erp.xlsx",
            sheets=[
                ("Capa", [["Resumo"]]),
                (
                    "Vendas",
                    [
                        ["Data", "Valor", "Descricao"],
                        ["13/02/2026", "R$ 1.250,00", "Venda Cartao Loja"],
                    ],
                ),
            ],
        )
        bank_ofx = _write_text(
            tmp_path / "extrato.ofx",
            "OFXHEADER:100\r\n"
            "DATA:OFXSGML\r\n"
            "VERSION:102\r\n"
            "SECURITY:NONE\r\n"
            "ENCODING:USASCII\r\n"
            "CHARSET:1252\r\n"
            "COMPRESSION:NONE\r\n"
            "OLDFILEUID:NONE\r\n"
            "NEWFILEUID:NONE\r\n"
            "\r\n"
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
            "<CURDEF>BRL"
            "<BANKTRANLIST>"
            "<STMTTRN>"
            "<TRNTYPE>CREDIT"
            "<DTPOSTED>20260219120000[-3:BRT]"
            "<TRNAMT>1250.00"
            "<FITID>OFX-CARNAVAL-1"
            "<MEMO>LIQUIDACAO CARTAO"
            "</STMTTRN>"
            "</BANKTRANLIST>"
            "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>\r\n",
        )
        csv_out = tmp_path / "resultado.csv"
        html_out = tmp_path / "relatorio.html"

        code = main(
            [
                "run",
                "--left",
                str(erp_xlsx),
                "--right",
                str(bank_ofx),
                "--left-sheet",
                "Vendas",
                "--left-date-col",
                "Data",
                "--left-amount-col",
                "Valor",
                "--left-desc-col",
                "Descricao",
                "--left-date-format",
                "br",
                "--left-decimal-convention",
                "br",
                "--days-before",
                "0",
                "--days-after",
                "2",
                "--calendar-mode",
                "business",
                "--holidays-preset",
                "br_national",
                "--csv-out",
                str(csv_out),
                "--html-out",
                str(html_out),
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""
        assert "Confirmados : 1 grupo(s)" in cap.out
        assert "csv_output  : written" in cap.out
        assert "html_output : written" in cap.out
        assert csv_out.exists()
        assert html_out.exists()
        assert "125000" in csv_out.read_bytes().decode("utf-8-sig")

    def test_run_holidays_cli_overrides_toml_precedence(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(tmp_path / "l.csv", "date,amount\n2026-04-17,100.00\n")
        right_csv = _write_text(tmp_path / "r.csv", "date,amount\n2026-04-22,100.00\n")
        cfg_toml = _write_text(
            tmp_path / "lastro.toml",
            """
[window]
days_before = 0
days_after = 2
calendar_mode = "business"
holidays_preset = "br_national"
""",
        )

        # With TOML br_national -> Tiradentes (2026-04-21) skipped -> D+2 matches!
        code_toml = main(
            ["run", "--left", str(left_csv), "--right", str(right_csv), "--config", str(cfg_toml)]
        )
        out_toml = capsys.readouterr().out
        assert code_toml == EXIT_OK
        assert "Confirmados : 1 grupo(s)" in out_toml

        # CLI --holidays-preset none overrides TOML -> D+3 business days -> unmatched!
        code_none = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--config",
                str(cfg_toml),
                "--holidays-preset",
                "none",
            ]
        )
        out_none = capsys.readouterr().out
        assert code_none == EXIT_OK
        assert "Confirmados : 0 grupo(s)" in out_none

        # CLI --holiday 2026-04-21 with --holidays-preset none -> D+2 matches!
        code_custom = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--config",
                str(cfg_toml),
                "--holidays-preset",
                "none",
                "--holiday",
                "2026-04-21",
            ]
        )
        out_custom = capsys.readouterr().out
        assert code_custom == EXIT_OK
        assert "Confirmados : 1 grupo(s)" in out_custom

        # Invalid --holiday exits with EXIT_CONFIG_ERROR without echoing bad value
        code_bad = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--holiday",
                "21/04/2026",
            ]
        )
        err_bad = capsys.readouterr().err
        assert code_bad == EXIT_CONFIG_ERROR
        assert "[INVALID_HOLIDAY_DATE]" in err_bad
        assert "21/04/2026" not in err_bad


class TestCliIdColumnsAndSecurity:
    def test_id_col_two_step_decisions_precedence_and_xlsx(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(
            tmp_path / "erp.csv",
            "id;data;valor;descricao\n"
            "E01;02/06/2026;1.250,00;Recebimento NF 8001\n"
            "E07;11/06/2026;100,00;Fatura 9001\n"
            "E08;11/06/2026;60,00;Recebimento NF 8008\n"
            "E09;11/06/2026;40,00;Recebimento NF 8009\n",
        )
        right_csv = _write_text(
            tmp_path / "banco.csv",
            "id_b;data;valor;descricao\n"
            "B01;02/06/2026;1.250,00;PIX RECEBIDO\n"
            "B07;11/06/2026;100,00;PIX RECEBIDO A CONFERIR\n"
            "B09;19/06/2026;-29,90;TARIFA MANUTENCAO\n",
        )
        json_step1 = tmp_path / "step1.json"

        # Step 1: discover ambiguous IDs directly as E07/E08/E09 and B07/B09
        code_1 = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--date-col",
                "data",
                "--amount-col",
                "valor",
                "--desc-col",
                "descricao",
                "--left-id-col",
                "id",
                "--right-id-col",
                "id_b",
                "--date-format",
                "br",
                "--decimal-convention",
                "br",
                "--json-out",
                str(json_step1),
            ]
        )
        cap_1 = capsys.readouterr()
        assert code_1 == EXIT_OK
        assert cap_1.err == ""
        p1 = json.loads(json_step1.read_text(encoding="utf-8"))
        assert p1["metrics"]["confirmed_groups"] == 1
        assert p1["metrics"]["ambiguous_cases"] == 1
        assert p1["confirmed"][0]["left_ids"] == ["E01"]
        assert p1["confirmed"][0]["right_ids"] == ["B01"]
        assert p1["ambiguous"][0]["left_ids"] == ["E07", "E08", "E09"]
        assert p1["ambiguous"][0]["right_ids"] == ["B07"]

        # Step 2: apply manual decisions using E08, E09, B07 and acknowledge B09
        decisions_path = _write_text(
            tmp_path / "decisions.json",
            json.dumps(
                {
                    "schema_version": "1.0",
                    "confirm": [
                        {
                            "left_ids": ["E08", "E09"],
                            "right_ids": ["B07"],
                            "reason": "Comprovado no extrato",
                            "reviewer": "ana@empresa.example",
                        }
                    ],
                    "acknowledge_unmatched": [
                        {
                            "side": "RIGHT",
                            "record_id": "B09",
                            "reason": "Tarifa conta PJ",
                            "reviewer": "ana@empresa.example",
                        }
                    ],
                }
            ),
        )
        cfg_toml = _write_text(
            tmp_path / "lastro.toml",
            """
[left]
date_format = "br"
decimal_convention = "br"
date_col = "data"
amount_col = "valor"
desc_col = "descricao"
id_col = "id"

[right]
date_format = "br"
decimal_convention = "br"
date_col = "data"
amount_col = "valor"
desc_col = "descricao"
record_id_col = "coluna_errada_sobrescrita"
""",
        )
        json_step2 = tmp_path / "step2.json"
        html_step2 = tmp_path / "step2.html"
        csv_step2 = tmp_path / "step2.csv"

        # CLI --right-id-col overrides TOML record_id_col (defaults < TOML < CLI)
        code_2 = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--config",
                str(cfg_toml),
                "--right-id-col",
                "id_b",
                "--decisions",
                str(decisions_path),
                "--json-out",
                str(json_step2),
                "--html-out",
                str(html_step2),
                "--csv-out",
                str(csv_step2),
            ]
        )
        cap_2 = capsys.readouterr()
        assert code_2 == EXIT_OK
        assert cap_2.err == ""
        assert "overrides manuais: 1 confirmados, 1 reconhecidos" in cap_2.out
        assert "  json_output : written" in cap_2.out
        assert "  html_output : written" in cap_2.out
        assert "  csv_output  : written" in cap_2.out

        p2 = json.loads(json_step2.read_text(encoding="utf-8"))
        assert p2["metrics"]["confirmed_groups"] == 2
        assert p2["metrics"]["ambiguous_cases"] == 0
        manual_groups = [c for c in p2["confirmed"] if c["rule_name"] == "manual_override"]
        assert len(manual_groups) == 1
        assert manual_groups[0]["left_ids"] == ["E08", "E09"]
        assert manual_groups[0]["right_ids"] == ["B07"]
        unmatched_map = {(u["side"], u["record_id"]): u["reason_code"] for u in p2["unmatched"]}
        assert unmatched_map[("RIGHT", "B09")] == "MANUAL_ACKNOWLEDGED"
        assert ("LEFT", "E07") in unmatched_map

        # Reviewer/reason PII never leaks in stdout/stderr/HTML/CSV
        for surface in (
            cap_2.out,
            cap_2.err,
            html_step2.read_text(encoding="utf-8"),
            csv_step2.read_bytes().decode("utf-8-sig"),
        ):
            assert "ana@empresa.example" not in surface

        # XLSX also honors --id-col
        left_xlsx = _write_minimal_xlsx(
            tmp_path / "erp.xlsx",
            sheets=[
                (
                    "Lancamentos",
                    [
                        ["id", "data", "valor"],
                        ["X01", "02/06/2026", "1.250,00"],
                    ],
                )
            ],
        )
        right_xlsx = _write_minimal_xlsx(
            tmp_path / "banco.xlsx",
            sheets=[
                (
                    "Extrato",
                    [
                        ["id", "data", "valor"],
                        ["Y01", "02/06/2026", "1.250,00"],
                    ],
                )
            ],
        )
        json_xlsx = tmp_path / "xlsx_id.json"
        code_xlsx = main(
            [
                "run",
                "--left",
                str(left_xlsx),
                "--right",
                str(right_xlsx),
                "--date-col",
                "data",
                "--amount-col",
                "valor",
                "--id-col",
                "id",
                "--date-format",
                "br",
                "--decimal-convention",
                "br",
                "--json-out",
                str(json_xlsx),
            ]
        )
        cap_xlsx = capsys.readouterr()
        assert code_xlsx == EXIT_OK
        assert cap_xlsx.err == ""
        px = json.loads(json_xlsx.read_text(encoding="utf-8"))
        assert px["confirmed"][0]["left_ids"] == ["X01"]
        assert px["confirmed"][0]["right_ids"] == ["Y01"]

    def test_external_id_col_redacts_pii_in_html_and_csv_and_neutralizes_formulas(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        cpf = "123.456.789-01"
        email = "joao.silva@cliente.example"
        pan = "4111222233334444"
        formula_id = "=SUM(1,1)"

        left_csv = _write_text(
            tmp_path / "left_pii_ids.csv",
            "id,date,amount\n"
            f"{cpf},2026-06-01,100.00\n"
            f"{email},2026-06-02,200.00\n"
            f'"{formula_id}",2026-06-03,300.00\n',
        )
        right_csv = _write_text(
            tmp_path / "right_pii_ids.csv",
            "id,date,amount\n"
            f"{pan},2026-06-01,100.00\n"
            "B02,2026-06-02,200.00\n"
            "B03,2026-06-03,300.00\n",
        )
        html_out = tmp_path / "pii_ids.html"
        csv_out = tmp_path / "pii_ids.csv"

        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--id-col",
                "id",
                "--html-out",
                str(html_out),
                "--csv-out",
                str(csv_out),
            ]
        )
        cap = capsys.readouterr()
        assert code == EXIT_OK
        assert cap.err == ""

        html_raw = html_out.read_text(encoding="utf-8")
        csv_raw = csv_out.read_bytes().decode("utf-8-sig")

        for surface in (cap.out, cap.err, html_raw, csv_raw):
            assert cpf not in surface
            assert email not in surface
            assert pan not in surface

        assert "[CPF]" in html_raw
        assert "[EMAIL]" in html_raw
        assert "[NUMBER]" in html_raw
        assert "B02" in html_raw
        assert "[CPF]" in csv_raw
        assert "[EMAIL]" in csv_raw
        assert "[NUMBER]" in csv_raw
        assert "'=SUM(1,1)" in csv_raw

    def test_duplicate_external_id_col_rejected_strict_and_quarantined_permissive(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        dup_id = "DUP-12345678901"
        left_csv = _write_text(
            tmp_path / "dup_left.csv",
            "id,date,amount\n"
            f"{dup_id},2026-06-01,100.00\n"
            f"{dup_id},2026-06-02,200.00\n",
        )
        right_csv = _write_text(
            tmp_path / "dup_right.csv",
            "id,date,amount\n"
            "B01,2026-06-01,100.00\n",
        )

        # CSV strict mode -> exit 3 with structured DUPLICATE_RECORD_ID and no ID echo
        code_strict = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--id-col",
                "id",
            ]
        )
        cap_strict = capsys.readouterr()
        assert code_strict == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[DUPLICATE_RECORD_ID]" in cap_strict.err
        assert "lado=left" in cap_strict.err
        assert "linha=3" in cap_strict.err
        assert "campo=id" in cap_strict.err
        assert dup_id not in cap_strict.err

        # CSV permissive mode -> exit 0, duplicate row quarantined deterministically
        json_perm = tmp_path / "dup_perm.json"
        code_perm = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--id-col",
                "id",
                "--permissive",
                "--json-out",
                str(json_perm),
            ]
        )
        cap_perm = capsys.readouterr()
        assert code_perm == EXIT_OK
        assert cap_perm.err == ""
        payload_perm = json.loads(json_perm.read_text(encoding="utf-8"))
        assert payload_perm["partial_result"] is True
        assert payload_perm["metrics"]["confirmed_groups"] == 1
        assert payload_perm["metrics"]["quarantined_total"] == 1
        assert payload_perm["quarantined"][0]["error_code"] == "DUPLICATE_RECORD_ID"
        assert payload_perm["quarantined"][0]["row_number"] == 3

        # XLSX strict mode -> exit 3 with structured DUPLICATE_RECORD_ID
        dup_xlsx = _write_minimal_xlsx(
            tmp_path / "dup_left.xlsx",
            sheets=[
                (
                    "Dados",
                    [
                        ["id", "date", "amount"],
                        [dup_id, "2026-06-01", "100.00"],
                        [dup_id, "2026-06-02", "200.00"],
                    ],
                )
            ],
        )
        code_xlsx = main(
            [
                "run",
                "--left",
                str(dup_xlsx),
                "--right",
                str(right_csv),
                "--id-col",
                "id",
            ]
        )
        cap_xlsx = capsys.readouterr()
        assert code_xlsx == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[DUPLICATE_RECORD_ID]" in cap_xlsx.err
        assert "lado=left" in cap_xlsx.err
        assert "linha=3" in cap_xlsx.err
        assert dup_id not in cap_xlsx.err


class TestCliRedactJson:
    def test_cli_redact_json_flag_and_toml_precedence(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(
            tmp_path / "left.csv",
            "id,date,amount,description\n"
            "cpf-12345678901,2026-05-10,100.00,PIX Alfa\n"
            "cliente@empresa.example,2026-05-20,55.00,Orfao\n",
        )
        right_csv = _write_text(
            tmp_path / "right.csv",
            "id,date,amount,description\n"
            "cc4111111111111111,2026-05-10,100.00,PIX Alfa\n",
        )

        # 1. Default (no --redact-json): raw external IDs preserved
        json_default = tmp_path / "default.json"
        code_def = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--id-col",
                "id",
                "--json-out",
                str(json_default),
            ]
        )
        capsys.readouterr()
        assert code_def == EXIT_OK
        raw_def = json_default.read_text(encoding="utf-8")
        assert "cpf-12345678901" in raw_def
        assert "cc4111111111111111" in raw_def
        assert "cliente@empresa.example" in raw_def

        # 2. CLI --redact-json masks external PII IDs
        json_cli = tmp_path / "cli_redacted.json"
        code_cli = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--id-col",
                "id",
                "--redact-json",
                "--json-out",
                str(json_cli),
            ]
        )
        capsys.readouterr()
        assert code_cli == EXIT_OK
        raw_cli = json_cli.read_text(encoding="utf-8")
        for secret in ("12345678901", "4111111111111111", "cliente@empresa.example"):
            assert secret not in raw_cli
        parsed_cli = json.loads(raw_cli)
        assert parsed_cli["confirmed"][0]["left_ids"] == ["cpf-[NUMBER]"]
        assert parsed_cli["confirmed"][0]["right_ids"] == ["cc[NUMBER]"]
        assert parsed_cli["unmatched"][0]["record_id"] == "[EMAIL]"

        # 3. lastro.toml [output] redact_json = true activates JSON redaction
        toml_true = _write_text(
            tmp_path / "redact_true.toml",
            '[left]\nid_col = "id"\n[right]\nid_col = "id"\n[output]\nredact_json = true\n',
        )
        json_toml = tmp_path / "toml_redacted.json"
        code_toml = main(
            [
                "run",
                "--config",
                str(toml_true),
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--json-out",
                str(json_toml),
            ]
        )
        capsys.readouterr()
        assert code_toml == EXIT_OK
        raw_toml = json_toml.read_text(encoding="utf-8")
        assert "12345678901" not in raw_toml
        assert "4111111111111111" not in raw_toml
        assert "cliente@empresa.example" not in raw_toml

        # 4. Precedence defaults < TOML (false) < CLI (--redact-json)
        toml_false = _write_text(
            tmp_path / "redact_false.toml",
            '[left]\nid_col = "id"\n[right]\nid_col = "id"\n[output]\nredact_json = false\n',
        )
        json_override = tmp_path / "cli_override.json"
        code_ov = main(
            [
                "run",
                "--config",
                str(toml_false),
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--redact-json",
                "--json-out",
                str(json_override),
            ]
        )
        capsys.readouterr()
        assert code_ov == EXIT_OK
        raw_ov = json_override.read_text(encoding="utf-8")
        assert "12345678901" not in raw_ov
        assert "4111111111111111" not in raw_ov

        # 5. Without --id-col, internal normalizer IDs stay preserved under --redact-json
        json_internal = tmp_path / "internal_redacted.json"
        code_int = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--redact-json",
                "--json-out",
                str(json_internal),
            ]
        )
        capsys.readouterr()
        assert code_int == EXIT_OK
        parsed_int = json.loads(json_internal.read_text(encoding="utf-8"))
        assert parsed_int["confirmed"][0]["left_ids"][0].startswith("left-")
        assert "[NUMBER]" not in parsed_int["confirmed"][0]["left_ids"][0]
        assert parsed_int["confirmed"][0]["right_ids"][0].startswith("right-")
        assert "[NUMBER]" not in parsed_int["confirmed"][0]["right_ids"][0]


class TestCliUi:
    def test_ui_help_exits_ok(self, capsys: pytest.CaptureFixture[str]) -> None:
        code = main(["ui", "--help"])
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert "--host" in captured.out
        assert "--port" in captured.out
        assert "--browser" in captured.out
        assert "--no-browser" in captured.out

    def test_ui_rejects_non_loopback_host(self, capsys: pytest.CaptureFixture[str]) -> None:
        code = main(["ui", "--host", "0.0.0.0", "--no-browser"])  # noqa: S104
        captured = capsys.readouterr()
        assert code == EXIT_CONFIG_ERROR
        assert "[UI_NON_LOOPBACK_HOST]" in captured.err

    def test_ui_rejects_mutually_exclusive_browser_flags(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code = main(["ui", "--browser", "--no-browser"])
        captured = capsys.readouterr()
        assert code == EXIT_CONFIG_ERROR
        assert "[CLI_ARGUMENT_ERROR]" in captured.err

    def test_ui_browser_flag_opens_standard_browser_mode(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        cli_main_mod = sys.modules["lastro.cli.main"]

        called: list[tuple[bool, bool]] = []

        def _fake_run_ui_server(
            config: object,
            *,
            open_browser: bool = True,
            on_ready: object = None,
        ) -> None:
            from lastro.ui.server import UIServerConfig

            assert isinstance(config, UIServerConfig)
            called.append((open_browser, config.window_controls))
            if callable(on_ready):
                on_ready("http://127.0.0.1:54321")

        monkeypatch.setattr(cli_main_mod, "run_ui_server", _fake_run_ui_server)
        code = main(["ui", "--host", "127.0.0.1", "--port", "0", "--browser"])
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert called == [(True, False)]
        assert "http://127.0.0.1:54321" in captured.out

    def test_ui_default_falls_back_cleanly_when_pywebview_missing(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        import importlib

        from lastro.ui import desktop as desktop_mod

        opened_browser: list[bool] = []

        def _fail_import(name: str) -> object:
            if name == "webview":
                raise ImportError("No module named 'webview'")
            raise AssertionError(f"Unexpected import: {name}")

        def _fake_run_ui_server(
            config: object = None,
            *,
            open_browser: bool = True,
            on_ready: object = None,
        ) -> None:
            opened_browser.append(open_browser)
            if callable(on_ready):
                on_ready("http://127.0.0.1:54322")

        monkeypatch.setattr(importlib, "import_module", _fail_import)
        monkeypatch.setattr(desktop_mod, "run_ui_server", _fake_run_ui_server)

        code = main(["ui", "--host", "127.0.0.1", "--port", "0"])
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert opened_browser == [True]
        assert "pywebview" in captured.out
        assert "http://127.0.0.1:54322" in captured.out

    def test_ui_announces_loopback_url_without_leaking_token_or_temp_path(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        from lastro.ui import server as ui_server_mod

        captured_token = ""
        captured_temp = ""

        def _fake_serve_forever(self: ui_server_mod.LastroUIServer) -> None:
            nonlocal captured_token, captured_temp
            captured_token = self.session_token
            captured_temp = str(self.temp_dir)
            raise KeyboardInterrupt

        monkeypatch.setattr(ui_server_mod.LastroUIServer, "serve_forever", _fake_serve_forever)
        code = main(["ui", "--host", "127.0.0.1", "--port", "0", "--no-browser"])
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert "http://127.0.0.1:" in captured.out
        assert "Ctrl+C" in captured.out
        assert captured_token
        assert captured_token not in captured.out
        assert captured_temp not in captured.out
        assert not Path(captured_temp).exists()


def test_cli_and_io_v11_modules_use_only_python_stdlib() -> None:
    """Enforce zero external runtime dependencies in CLI, UI, and IO adapters."""
    repo_root = Path(__file__).resolve().parents[1]
    targets = [
        repo_root / "src" / "lastro" / "__main__.py",
        repo_root / "src" / "lastro" / "domain" / "holidays.py",
        repo_root / "src" / "lastro" / "io" / "_redaction.py",
        repo_root / "src" / "lastro" / "io" / "config_loader.py",
        repo_root / "src" / "lastro" / "io" / "csv_exporter.py",
        repo_root / "src" / "lastro" / "io" / "html_exporter.py",
        repo_root / "src" / "lastro" / "io" / "inspector.py",
        repo_root / "src" / "lastro" / "io" / "json_exporter.py",
        repo_root / "src" / "lastro" / "io" / "xlsx_loader.py",
        *sorted((repo_root / "src" / "lastro" / "cli").glob("*.py")),
        *sorted((repo_root / "src" / "lastro" / "ui").rglob("*.py")),
    ]
    allowed_roots = set(sys.stdlib_module_names) | {"lastro"}

    violations: list[str] = []
    for py_file in targets:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    if root not in allowed_roots:
                        violations.append(f"{py_file.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                root = node.module.split(".", 1)[0]
                if root not in allowed_roots:
                    violations.append(f"{py_file.name}: from {node.module}")

    assert violations == []
