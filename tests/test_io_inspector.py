"""Tests for `lastro.io.inspector` and CLI `lastro inspect`."""

from __future__ import annotations

import ast
import json
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

from lastro.cli.main import (
    EXIT_CONFIG_ERROR,
    EXIT_INPUT_OR_SECURITY_ERROR,
    EXIT_OK,
    main,
)
from lastro.domain.config import ResourceBudgets
from lastro.domain.errors import ConfigurationError, InputSecurityError, ResourceLimitError
from lastro.io import SourceInspection, SuggestedColumnMapping, inspect_source

_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"


def _sheet_doc(rows_xml: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{_NS_MAIN}"><sheetData>{rows_xml}</sheetData></worksheet>'
    )


def _build_xlsx(
    path: Path,
    *,
    sheets: list[tuple[str, str]],
    shared_strings_xml: str | None = None,
    extra_entries: dict[str, bytes] | None = None,
    compression: int = zipfile.ZIP_DEFLATED,
) -> Path:
    sheet_tags = "".join(
        f'<sheet name="{escape(name)}" sheetId="{idx}" r:id="rId{idx}"/>'
        for idx, (name, _) in enumerate(sheets, start=1)
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<workbook xmlns="{_NS_MAIN}" xmlns:r="{_NS_REL}">'
        f"<sheets>{sheet_tags}</sheets></workbook>"
    )
    rel_tags = "".join(
        f'<Relationship Id="rId{idx}" '
        f'Type="{_NS_REL}/worksheet" Target="worksheets/sheet{idx}.xml"/>'
        for idx in range(1, len(sheets) + 1)
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<Relationships xmlns="{_NS_PKG_REL}">{rel_tags}</Relationships>'
    )
    with zipfile.ZipFile(path, "w", compression=compression) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        if shared_strings_xml is not None:
            zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        for idx, (_, sheet_xml) in enumerate(sheets, start=1):
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", sheet_xml)
        if extra_entries:
            for name, payload in extra_entries.items():
                zf.writestr(name, payload)
    return path


class TestInspectorCsv:
    def test_inspects_utf8_semicolon_csv_and_suggests_columns(self, tmp_path: Path) -> None:
        csv_path = tmp_path / "vendas.csv"
        csv_path.write_text(
            "ID;Data;Valor;Descrição;Moeda;Cliente\n"
            "E01;01/05/2026;1.250,00;Venda Cartão;BRL;Loja Alfa\n"
            "E02;02/05/2026;320,50;PIX Recebido;BRL;Cliente Beta\n",
            encoding="utf-8",
        )

        info = inspect_source(csv_path, base_dir=tmp_path)
        assert isinstance(info, SourceInspection)
        assert info.detected_format == "csv"
        assert info.encoding == "utf-8"
        assert info.delimiter == ";"
        assert info.skip_rows == 0
        assert info.sheet_names == ()
        assert info.selected_sheet is None
        assert info.ofx_version is None
        assert info.headers == ("ID", "Data", "Valor", "Descrição", "Moeda", "Cliente")
        assert info.suggested_columns == SuggestedColumnMapping(
            date_col="Data",
            amount_col="Valor",
            credit_col=None,
            debit_col=None,
            description_col="Descrição",
            currency_col="Moeda",
            record_id_col="ID",
            counterparty_col="Cliente",
        )
        assert info.detected_currency == "BRL"
        assert info.suggested_ignore_patterns == ()
        assert info.sample_row_count == 2
        assert info.warnings == ()

    def test_inspects_cp1252_csv_with_skip_rows_credit_debit_and_balance_patterns(
        self, tmp_path: Path
    ) -> None:
        csv_path = tmp_path / "bradesco.csv"
        raw_text = (
            "Extrato Bancário Conta Corrente\n"
            "Agência;0001\n"
            "\n"
            "Data;Histórico;Crédito;Débito;Saldo\n"
            "01/05/2026;SALDO ANTERIOR;5.000,00;;5.000,00\n"
            "02/05/2026;PIX RECEBIDO AÇÃO;1.200,00;;6.200,00\n"
            "03/05/2026;TARIFA BANCÁRIA;;25,90;6.174,10\n"
            "03/05/2026;SALDO DO DIA;;;6.174,10\n"
        )
        csv_path.write_bytes(raw_text.encode("cp1252"))

        info = inspect_source(csv_path, base_dir=tmp_path)
        assert info.detected_format == "csv"
        assert info.encoding == "cp1252"
        assert info.delimiter == ";"
        assert info.skip_rows == 3
        assert info.headers == ("Data", "Histórico", "Crédito", "Débito", "Saldo")
        assert info.suggested_columns.date_col == "Data"
        assert info.suggested_columns.amount_col is None
        assert info.suggested_columns.credit_col == "Crédito"
        assert info.suggested_columns.debit_col == "Débito"
        assert info.suggested_columns.description_col == "Histórico"
        assert "SALDO ANTERIOR" in info.suggested_ignore_patterns
        assert "SALDO DO DIA" in info.suggested_ignore_patterns
        assert info.sample_row_count == 4

    def test_bounded_sample_read_handles_large_csv_without_loading_entire_file(
        self, tmp_path: Path
    ) -> None:
        csv_path = tmp_path / "grande.csv"
        lines = ["date,amount,description"] + [
            f"2026-05-01,{i}.00,Pagamento {i} com texto longo de exemplo para encher bytes"
            for i in range(5_000)
        ]
        csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8-sig")

        info = inspect_source(csv_path, base_dir=tmp_path, sample_rows=32, max_sample_bytes=8192)
        assert info.detected_format == "csv"
        assert info.encoding == "utf-8-sig"
        assert info.delimiter == ","
        assert info.skip_rows == 0
        assert info.suggested_columns.date_col == "date"
        assert info.suggested_columns.amount_col == "amount"
        assert info.suggested_columns.description_col == "description"
        assert info.sample_row_count == 32


class TestInspectorXlsx:
    def test_multi_sheet_xlsx_auto_selects_transaction_sheet_skip_rows_and_credit_debit(
        self, tmp_path: Path
    ) -> None:
        cover_rows = (
            '<row r="1"><c r="A1" t="inlineStr"><is><t>Relatório Mensal</t></is></c></row>'
            '<row r="2"><c r="A2" t="inlineStr"><is><t>Gerado em 2026</t></is></c></row>'
        )
        ledger_rows = (
            '<row r="1"><c r="A1" t="inlineStr"><is><t>Extrato Conta</t></is></c></row>'
            '<row r="2"><c r="A2" t="inlineStr"><is><t>Período Maio/2026</t></is></c></row>'
            '<row r="4">'
            '<c r="A4" t="inlineStr"><is><t>Data</t></is></c>'
            '<c r="B4" t="inlineStr"><is><t>Descrição</t></is></c>'
            '<c r="C4" t="inlineStr"><is><t>Crédito</t></is></c>'
            '<c r="D4" t="inlineStr"><is><t>Débito</t></is></c>'
            "</row>"
            '<row r="5">'
            '<c r="A5" t="inlineStr"><is><t>01/05/2026</t></is></c>'
            '<c r="B5" t="inlineStr"><is><t>SALDO PARCIAL</t></is></c>'
            '<c r="C5"><v>900.00</v></c>'
            "</row>"
            '<row r="6">'
            '<c r="A6" t="inlineStr"><is><t>02/05/2026</t></is></c>'
            '<c r="B6" t="inlineStr"><is><t>PIX Recebido</t></is></c>'
            '<c r="C6"><v>500.00</v></c>'
            "</row>"
            '<row r="7">'
            '<c r="A7" t="inlineStr"><is><t>03/05/2026</t></is></c>'
            '<c r="B7" t="inlineStr"><is><t>Boleto Energia</t></is></c>'
            '<c r="D7"><v>230.50</v></c>'
            "</row>"
        )
        xlsx_path = _build_xlsx(
            tmp_path / "extrato.xlsx",
            sheets=[
                ("Capa", _sheet_doc(cover_rows)),
                ("Lançamentos", _sheet_doc(ledger_rows)),
            ],
        )

        info = inspect_source(xlsx_path, base_dir=tmp_path)
        assert info.detected_format == "xlsx"
        assert info.sheet_names == ("Capa", "Lançamentos")
        assert info.selected_sheet == "Lançamentos"
        assert info.skip_rows == 3
        assert info.headers == ("Data", "Descrição", "Crédito", "Débito")
        assert info.suggested_columns.date_col == "Data"
        assert info.suggested_columns.amount_col is None
        assert info.suggested_columns.credit_col == "Crédito"
        assert info.suggested_columns.debit_col == "Débito"
        assert info.suggested_columns.description_col == "Descrição"
        assert info.suggested_ignore_patterns == ("SALDO PARCIAL",)
        assert info.sample_row_count == 3

        # Explicit sheet override selects requested sheet even if cover
        explicit_cover = inspect_source(xlsx_path, sheet_name="Capa", base_dir=tmp_path)
        assert explicit_cover.selected_sheet == "Capa"
        assert explicit_cover.warnings

        # Missing explicit sheet raises ConfigurationError
        with pytest.raises(ConfigurationError) as exc_info:
            inspect_source(xlsx_path, sheet_name="NaoExiste", base_dir=tmp_path)
        assert exc_info.value.code == "XLSX_SHEET_NOT_FOUND"


class TestInspectorOfx:
    def test_inspects_ofx_v1_sgml_and_ofx_v2_xml(self, tmp_path: Path) -> None:
        ofx_v1 = tmp_path / "banco_v1.ofx"
        ofx_v1.write_bytes(
            (
                "OFXHEADER:100\r\n"
                "DATA:OFXSGML\r\n"
                "VERSION:102\r\n"
                "ENCODING:USASCII\r\n"
                "CHARSET:1252\r\n"
                "\r\n"
                "<OFX>\r\n"
                "<BANKMSGSRSV1><STMTTRNRS><STMTRS>\r\n"
                "<CURDEF>BRL\r\n"
                "<BANKTRANLIST>\r\n"
                "<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20260501"
                "<TRNAMT>100.00<FITID>1<MEMO>PIX Ação</STMTTRN>\r\n"
                "<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20260502"
                "<TRNAMT>-50.00<FITID>2<MEMO>Tarifa</STMTTRN>\r\n"
                "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>\r\n"
            ).encode("cp1252")
        )

        info_v1 = inspect_source(ofx_v1, base_dir=tmp_path)
        assert info_v1.detected_format == "ofx"
        assert info_v1.ofx_version == "1.x"
        assert info_v1.encoding == "cp1252"
        assert info_v1.detected_currency == "BRL"
        assert info_v1.sample_row_count == 2
        assert info_v1.skip_rows == 0
        assert info_v1.delimiter is None
        assert info_v1.warnings == ()

        ofx_v2 = tmp_path / "banco_v2.ofx"
        ofx_v2.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<?OFX OFXHEADER="200" VERSION="220" SECURITY="NONE" '
            'OLDFILEUID="NONE" NEWFILEUID="NONE"?>\n'
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
            "<CURDEF>USD</CURDEF>"
            "<BANKTRANLIST>"
            "<STMTTRN><TRNTYPE>CREDIT</TRNTYPE><DTPOSTED>20260501</DTPOSTED>"
            "<TRNAMT>250.00</TRNAMT><FITID>U1</FITID><MEMO>Stripe Payout</MEMO></STMTTRN>"
            "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>\n",
            encoding="utf-8",
        )

        info_v2 = inspect_source(ofx_v2, base_dir=tmp_path)
        assert info_v2.detected_format == "ofx"
        assert info_v2.ofx_version == "2.x"
        assert info_v2.encoding == "utf-8-sig"
        assert info_v2.detected_currency == "USD"
        assert info_v2.sample_row_count == 1
        assert info_v2.warnings == ()


class TestInspectorSecurityHardening:
    def test_rejects_zipslip_xxe_zipbomb_truncated_and_deep_xml(self, tmp_path: Path) -> None:
        # 1. Zip Slip
        rows = '<row r="1"><c r="A1" t="inlineStr"><is><t>Data</t></is></c></row>'
        zipslip = _build_xlsx(
            tmp_path / "zipslip.xlsx",
            sheets=[("Sheet1", _sheet_doc(rows))],
            extra_entries={"../evil.xml": b"<evil/>"},
        )
        with pytest.raises(InputSecurityError) as slip_exc:
            inspect_source(zipslip, base_dir=tmp_path)
        assert slip_exc.value.code == "XLSX_UNSAFE_ARCHIVE_PATH"

        # 2. XXE in worksheet
        xxe_sheet = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE worksheet [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            f'<worksheet xmlns="{_NS_MAIN}"><sheetData>'
            '<row r="1"><c r="A1" t="inlineStr"><is><t>&xxe;</t></is></c></row>'
            "</sheetData></worksheet>"
        )
        xxe_path = _build_xlsx(tmp_path / "xxe.xlsx", sheets=[("Sheet1", xxe_sheet)])
        with pytest.raises(InputSecurityError) as xxe_exc:
            inspect_source(xxe_path, base_dir=tmp_path)
        assert xxe_exc.value.code == "XLSX_UNSAFE_XML"

        # 3. XXE in sharedStrings
        xxe_shared = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE sst [<!ENTITY lol "lol">]>'
            f'<sst xmlns="{_NS_MAIN}"><si><t>&lol;</t></si></sst>'
        )
        xxe_ss_path = _build_xlsx(
            tmp_path / "xxe_ss.xlsx",
            sheets=[("Sheet1", _sheet_doc(rows))],
            shared_strings_xml=xxe_shared,
        )
        with pytest.raises(InputSecurityError) as xxe_ss_exc:
            inspect_source(xxe_ss_path, base_dir=tmp_path)
        assert xxe_ss_exc.value.code == "XLSX_UNSAFE_XML"

        # 4. ZIP bomb
        filler = " " * 200_000
        bomb_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<worksheet xmlns="{_NS_MAIN}"><sheetData>{filler}</sheetData></worksheet>'
        )
        bomb_path = _build_xlsx(tmp_path / "zipbomb.xlsx", sheets=[("Sheet1", bomb_xml)])
        with pytest.raises(ResourceLimitError) as bomb_exc:
            inspect_source(
                bomb_path,
                base_dir=tmp_path,
                budgets=ResourceBudgets(max_zip_expansion_ratio=20),
            )
        assert bomb_exc.value.code == "ZIP_EXPANSION_RATIO_EXCEEDED"

        # 5. Truncated ZIP
        valid_bytes = (tmp_path / "zipbomb.xlsx").read_bytes()
        truncated_path = tmp_path / "truncated_zip.xlsx"
        truncated_path.write_bytes(valid_bytes[: max(16, len(valid_bytes) // 2)])
        with pytest.raises(InputSecurityError) as trunc_exc:
            inspect_source(truncated_path, base_dir=tmp_path)
        assert trunc_exc.value.code == "INVALID_XLSX_ARCHIVE"

        # 6. XML max depth exceeded
        nested = "<a>" * 16 + "x" + "</a>" * 16
        deep_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<worksheet xmlns="{_NS_MAIN}"><sheetData>{nested}</sheetData></worksheet>'
        )
        deep_path = _build_xlsx(tmp_path / "deep.xlsx", sheets=[("Sheet1", deep_xml)])
        with pytest.raises(ResourceLimitError) as deep_exc:
            inspect_source(
                deep_path,
                base_dir=tmp_path,
                budgets=ResourceBudgets(max_xml_depth=10),
            )
        assert deep_exc.value.code == "XLSX_MAX_DEPTH_EXCEEDED"

        # 7. OFX XXE rejected
        xxe_ofx = tmp_path / "xxe.ofx"
        xxe_ofx.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE OFX [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            "<OFX><BANKMSGSRSV1>&xxe;</BANKMSGSRSV1></OFX>",
            encoding="utf-8",
        )
        with pytest.raises(InputSecurityError) as ofx_xxe_exc:
            inspect_source(xxe_ofx, base_dir=tmp_path)
        assert ofx_xxe_exc.value.code == "OFX_UNSAFE_XML"

        # 8. Path traversal rejected
        with pytest.raises(InputSecurityError) as trav_exc:
            inspect_source(Path("../outside.csv"), base_dir=tmp_path)
        assert trav_exc.value.code == "PATH_TRAVERSAL"


class TestCliInspect:
    def test_cli_inspect_text_and_json_leak_zero_paths_and_pii(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        secret_dir = tmp_path / "pasta_joao@empresa.example_123.456.789-01"
        secret_dir.mkdir()
        secret_file = secret_dir / "extrato_joao@empresa.example_123.456.789-01.csv"
        secret_file.write_text(
            "Data;Histórico;Crédito;Débito\n"
            "01/05/2026;SALDO ANTERIOR;1.000,00;\n"
            "02/05/2026;PIX Maria CPF 987.654.321-09 maria@cliente.example;250,00;\n",
            encoding="utf-8",
        )

        # Human-readable pt-BR stdout
        code_text = main(["inspect", str(secret_file), "--base-dir", str(tmp_path)])
        cap_text = capsys.readouterr()
        assert code_text == EXIT_OK
        assert cap_text.err == ""
        assert "Formato           : csv" in cap_text.out
        assert "Delimitador       : ;" in cap_text.out
        assert "date_col" in cap_text.out
        assert "credit_col" in cap_text.out
        assert "debit_col" in cap_text.out
        assert "SALDO ANTERIOR" in cap_text.out

        # JSON stdout
        code_json = main(["inspect", str(secret_file), "--json", "--base-dir", str(tmp_path)])
        cap_json = capsys.readouterr()
        assert code_json == EXIT_OK
        assert cap_json.err == ""
        parsed = json.loads(cap_json.out)
        assert parsed["detected_format"] == "csv"
        assert parsed["delimiter"] == ";"
        assert parsed["skip_rows"] == 0
        assert parsed["suggested_columns"]["date_col"] == "Data"
        assert parsed["suggested_columns"]["credit_col"] == "Crédito"
        assert parsed["suggested_columns"]["debit_col"] == "Débito"
        assert parsed["suggested_columns"]["description_col"] == "Histórico"
        assert parsed["suggested_ignore_patterns"] == ["SALDO ANTERIOR"]

        # Zero path or PII leakage on both text and JSON surfaces
        for surface in (cap_text.out, cap_text.err, cap_json.out, cap_json.err):
            for sentinel in (
                "pasta_joao",
                "extrato_joao",
                "joao@empresa.example",
                "123.456.789-01",
                "987.654.321-09",
                "maria@cliente.example",
                "PIX Maria",
                str(tmp_path),
            ):
                assert sentinel not in surface

    def test_cli_inspect_hostile_xlsx_returns_exit_3_and_missing_sheet_returns_exit_2(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        rows = '<row r="1"><c r="A1" t="inlineStr"><is><t>Data</t></is></c></row>'
        zipslip = _build_xlsx(
            tmp_path / "zipslip.xlsx",
            sheets=[("Dados", _sheet_doc(rows))],
            extra_entries={"../evil.xml": b"<evil/>"},
        )
        code_slip = main(["inspect", str(zipslip)])
        cap_slip = capsys.readouterr()
        assert code_slip == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[XLSX_UNSAFE_ARCHIVE_PATH]" in cap_slip.err

        truncated = tmp_path / "truncated_zip.xlsx"
        truncated.write_bytes(b"PK\x03\x04broken")
        code_trunc = main(["inspect", str(truncated)])
        cap_trunc = capsys.readouterr()
        assert code_trunc == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[INVALID_XLSX_ARCHIVE]" in cap_trunc.err

        good = _build_xlsx(tmp_path / "good.xlsx", sheets=[("Dados", _sheet_doc(rows))])
        code_sheet = main(["inspect", str(good), "--sheet", "Inexistente"])
        cap_sheet = capsys.readouterr()
        assert code_sheet == EXIT_CONFIG_ERROR
        assert "[XLSX_SHEET_NOT_FOUND]" in cap_sheet.err


def test_inspector_and_redaction_modules_use_only_python_stdlib() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    allowed_roots = set(sys.stdlib_module_names) | {"lastro"}
    for rel in ("src/lastro/io/inspector.py", "src/lastro/io/_redaction.py"):
        target = repo_root / rel
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        violations: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    if root not in allowed_roots:
                        violations.append(f"import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                root = node.module.split(".", 1)[0]
                if root not in allowed_roots:
                    violations.append(f"from {node.module}")
        assert violations == []
