"""Tests for the official Lastro CLI (`lastro run`, `lastro bench`, and `python -m lastro`)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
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
        assert "PIX RECEBIDO LOJA A" in html_text
        assert "TARIFA EXTRATO" in html_text
        assert "2026-01-15" in html_text
        assert "2026-01-20" in html_text
        assert "BRL 50,00" in html_text

        # Embedded report JSON must carry enriched per-record data
        data_marker = '<script id="lastro-report-data" type="application/json">'
        start_idx = html_text.index(data_marker) + len(data_marker)
        end_idx = html_text.index("</script>", start_idx)
        html_payload = json.loads(html_text[start_idx:end_idx])
        assert len(html_payload["records"]) == 3
        rec_values = list(html_payload["records"].values())
        assert any(
            r["booking_date"] == "2026-01-15"
            and r["amount_formatted"] == "BRL 1.234,56"
            and r["description"] == "PIX RECEBIDO LOJA A"
            for r in rec_values
        )
        assert any(
            r["booking_date"] == "2026-01-20"
            and r["amount_formatted"] == "BRL 50,00"
            and r["description"] == "TARIFA EXTRATO"
            for r in rec_values
        )

        # Second run without --overwrite must fail with exit 3
        code_no_overwrite = main(base_args)
        captured_no_ow = capsys.readouterr()
        assert code_no_overwrite == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OVERWRITE_NOT_ALLOWED]" in captured_no_ow.err

        # With --overwrite it succeeds
        code_overwrite = main([*base_args, "--overwrite"])
        captured_ow = capsys.readouterr()
        assert code_overwrite == EXIT_OK
        assert captured_ow.err == ""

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


def test_cli_and_html_exporter_use_only_python_stdlib() -> None:
    """Enforce zero external runtime dependencies in CLI and HTML exporter modules."""
    repo_root = Path(__file__).resolve().parents[1]
    targets = [
        repo_root / "src" / "lastro" / "__main__.py",
        repo_root / "src" / "lastro" / "io" / "html_exporter.py",
        *sorted((repo_root / "src" / "lastro" / "cli").glob("*.py")),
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
