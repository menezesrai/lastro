"""Tests for `lastro.io.xlsx_loader`: real OOXML parsing, security defenses, and stdlib check."""

from __future__ import annotations

import ast
import io
import struct
import sys
import zipfile
from datetime import date
from pathlib import Path
from typing import IO, Literal
from xml.sax.saxutils import escape

import pytest

from lastro.domain.config import ReconciliationConfig, ResourceBudgets
from lastro.domain.errors import ConfigurationError, InputSecurityError, ResourceLimitError
from lastro.domain.money import CurrencyCode
from lastro.domain.records import Side
from lastro.io import (
    MAX_XLSX_ENTRIES,
    CsvColumnMapping,
    DateFormatMode,
    DecimalConvention,
    XlsxLoadOptions,
    XlsxRecordLoader,
)

BRL = CurrencyCode("BRL")
USD = CurrencyCode("USD")

_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"


def _col_letter(col_idx: int) -> str:
    result = ""
    num = col_idx + 1
    while num > 0:
        num, rem = divmod(num - 1, 26)
        result = chr(ord("A") + rem) + result
    return result


def _build_xlsx(
    path: Path,
    *,
    sheets: list[tuple[str, str]],
    shared_strings_xml: str | None = None,
    styles_xml: str | None = None,
    date1904: bool = False,
    extra_entries: dict[str, bytes] | None = None,
    compression: int = zipfile.ZIP_DEFLATED,
) -> Path:
    """Create a valid minimal OOXML `.xlsx` archive using only Python stdlib `zipfile`."""
    wb_pr = '<workbookPr date1904="1"/>' if date1904 else '<workbookPr date1904="0"/>'
    sheet_tags = "".join(
        f'<sheet name="{escape(name)}" sheetId="{idx}" r:id="rId{idx}"/>'
        for idx, (name, _) in enumerate(sheets, start=1)
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<workbook xmlns="{_NS_MAIN}" xmlns:r="{_NS_REL}">'
        f"{wb_pr}<sheets>{sheet_tags}</sheets></workbook>"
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
    default_styles_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<styleSheet xmlns="{_NS_MAIN}">'
        '<numFmts count="1">'
        '<numFmt numFmtId="164" formatCode="[$-pt-BR]dd/mm/yyyy;@"/>'
        "</numFmts>"
        '<cellXfs count="3">'
        '<xf numFmtId="0"/>'
        '<xf numFmtId="14"/>'
        '<xf numFmtId="164"/>'
        "</cellXfs>"
        "</styleSheet>"
    )

    with zipfile.ZipFile(path, "w", compression=compression) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/styles.xml", styles_xml if styles_xml is not None else default_styles_xml)
        if shared_strings_xml is not None:
            zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        for idx, (_, sheet_xml) in enumerate(sheets, start=1):
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", sheet_xml)
        if extra_entries:
            for name, payload in extra_entries.items():
                zf.writestr(name, payload)
    return path


def _sheet_doc(rows_xml: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{_NS_MAIN}"><sheetData>{rows_xml}</sheetData></worksheet>'
    )


class TestXlsxLoaderFunctional:
    def test_loads_shared_strings_rich_text_sparse_cells_serial_dates_and_native_numbers(
        self, tmp_path: Path
    ) -> None:
        # 2026-05-01 in 1900 Excel system = 46143
        # 2026-05-02 in 1900 Excel system = 46144 (with fractional time .75)
        shared_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<sst xmlns="{_NS_MAIN}" count="8" uniqueCount="8">'
            "<si><t>Data</t></si>"
            "<si><t>Valor</t></si>"
            "<si><t>Descrição</t></si>"
            "<si><t>Chave</t></si>"
            "<si><r><t>Pagamento </t></r><r><t>Café Ação</t></r>"
            "<rPh sb=\"0\" eb=\"2\"><t>IGNORED</t></rPh></si>"
            "<si><t>R$ 1.234,56</t></si>"
            "<si><t>NSU-001</t></si>"
            "<si><t>03/05/2026</t></si>"
            "</sst>"
        )
        rows = (
            '<row r="1">'
            '<c r="A1" t="s"><v>0</v></c>'
            '<c r="B1" t="s"><v>1</v></c>'
            '<c r="C1" t="s"><v>2</v></c>'
            '<c r="D1" t="s"><v>3</v></c>'
            "</row>"
            # Row 2: built-in date style s=1, native numeric, rich-text shared string, strong key
            '<row r="2">'
            '<c r="A2" s="1"><v>46143</v></c>'
            '<c r="B2"><v>1234.5</v></c>'
            '<c r="C2" t="s"><v>4</v></c>'
            '<c r="D2" t="s"><v>6</v></c>'
            "</row>"
            # Row 3: custom BR date style s=2 with fraction, negative scientific, sparse missing C3
            '<row r="3">'
            '<c r="A3" s="2"><v>46144.75</v></c>'
            '<c r="B3" t="n"><v>-1.5E+3</v></c>'
            "</row>"
            # Row 4: string date + BR string currency + inlineStr description + formula cached value
            '<row r="4">'
            '<c r="A4" t="s"><v>7</v></c>'
            '<c r="B4" t="s"><v>5</v></c>'
            '<c r="C4" t="inlineStr"><is><t>Venda Cartão</t></is></c>'
            "</row>"
            # Row 5: formula cell with cached numeric value
            '<row r="5">'
            '<c r="A5" s="1"><v>46143</v></c>'
            '<c r="B5"><f>B2*1</f><v>99.90</v></c>'
            '<c r="C5" t="str"><f>"OK"</f><v>Lançamento Fórmula</v></c>'
            "</row>"
        )
        xlsx_path = _build_xlsx(
            tmp_path / "erp.xlsx",
            sheets=[("Lançamentos", _sheet_doc(rows))],
            shared_strings_xml=shared_xml,
        )

        options = XlsxLoadOptions(
            mapping=CsvColumnMapping(
                booking_date="Data",
                amount="Valor",
                description="Descrição",
                strong_key="Chave",
            ),
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_format=DateFormatMode.BR,
            base_dir=tmp_path,
        )
        output = XlsxRecordLoader(options).load(
            xlsx_path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert len(output.records) == 4
        assert output.quarantined == ()
        assert output.ignored_rows == 0
        assert len(output.source_sha256) == 64

        r0, r1, r2, r3 = output.records
        assert r0.booking_date == date(2026, 5, 1)
        assert r0.money.amount_minor == 1234_50
        assert r0.description_normalized == "PAGAMENTO CAFÉ AÇÃO"
        assert "IGNORED" not in r0.description_normalized
        assert r0.strong_key == "NSU-001"
        assert r0.provenance is not None and r0.provenance.row_number == 2

        assert r1.booking_date == date(2026, 5, 2)
        assert r1.money.amount_minor == -1500_00
        assert r1.description_normalized == ""
        assert r1.strong_key is None
        assert r1.provenance is not None and r1.provenance.row_number == 3

        assert r2.booking_date == date(2026, 5, 3)
        assert r2.money.amount_minor == 1234_56
        assert r2.description_normalized == "VENDA CARTÃO"
        assert r2.provenance is not None and r2.provenance.row_number == 4

        assert r3.booking_date == date(2026, 5, 1)
        assert r3.money.amount_minor == 99_90
        assert r3.description_normalized == "LANÇAMENTO FÓRMULA"
        assert r3.provenance is not None and r3.provenance.row_number == 5

    def test_supports_1904_date_system_and_rejects_1900_leap_bug_serial_60(
        self, tmp_path: Path
    ) -> None:
        # 2026-05-01 in 1904 system = (2026-05-01 - 1904-01-01).days = 44681
        rows_1904 = (
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>booking_date</t></is></c>'
            '<c r="B1" t="inlineStr"><is><t>amount</t></is></c>'
            "</row>"
            '<row r="2">'
            '<c r="A2" s="1"><v>44681</v></c>'
            '<c r="B2"><v>50.00</v></c>'
            "</row>"
        )
        p_1904 = _build_xlsx(
            tmp_path / "mac_1904.xlsx",
            sheets=[("Sheet1", _sheet_doc(rows_1904))],
            date1904=True,
        )
        out = XlsxRecordLoader(
            XlsxLoadOptions(default_currency=USD, base_dir=tmp_path)
        ).load(p_1904, side=Side.LEFT, config=ReconciliationConfig())
        assert len(out.records) == 1
        assert out.records[0].booking_date == date(2026, 5, 1)

        # Serial 60 in 1900 system is the non-existent 1900-02-29
        rows_bug = (
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>booking_date</t></is></c>'
            '<c r="B1" t="inlineStr"><is><t>amount</t></is></c>'
            "</row>"
            '<row r="2">'
            '<c r="A2" s="1"><v>60</v></c>'
            '<c r="B2"><v>10.00</v></c>'
            "</row>"
        )
        p_bug = _build_xlsx(
            tmp_path / "bug60.xlsx",
            sheets=[("Sheet1", _sheet_doc(rows_bug))],
            date1904=False,
        )
        with pytest.raises(InputSecurityError) as exc_info:
            XlsxRecordLoader(
                XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
            ).load(p_bug, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_info.value.code == "INVALID_DATE_FORMAT"

    def test_credit_debit_skip_rows_ignore_patterns_and_sheet_selection(
        self, tmp_path: Path
    ) -> None:
        sheet1_rows = (
            '<row r="1"><c r="A1" t="inlineStr"><is><t>Resumo</t></is></c></row>'
        )
        sheet2_rows = (
            '<row r="1"><c r="A1" t="inlineStr"><is><t>Extrato Conta</t></is></c></row>'
            '<row r="2"><c r="A2" t="inlineStr"><is><t>Agencia 0001</t></is></c></row>'
            '<row r="4">'
            '<c r="A4" t="inlineStr"><is><t>Data</t></is></c>'
            '<c r="B4" t="inlineStr"><is><t>Descrição</t></is></c>'
            '<c r="C4" t="inlineStr"><is><t>Crédito</t></is></c>'
            '<c r="D4" t="inlineStr"><is><t>Débito</t></is></c>'
            "</row>"
            '<row r="5">'
            '<c r="A5" t="inlineStr"><is><t>01/05/2026</t></is></c>'
            '<c r="B5" t="inlineStr"><is><t>SALDO ANTERIOR</t></is></c>'
            '<c r="C5"><v>9999.00</v></c>'
            "</row>"
            '<row r="6">'
            '<c r="A6" t="inlineStr"><is><t>04/05/2026</t></is></c>'
            '<c r="B6" t="inlineStr"><is><t>PIX Recebido</t></is></c>'
            '<c r="C6"><v>500.00</v></c>'
            "</row>"
            '<row r="7">'
            '<c r="A7" t="inlineStr"><is><t>05/05/2026</t></is></c>'
            '<c r="B7" t="inlineStr"><is><t>Boleto Energia</t></is></c>'
            '<c r="D7" t="inlineStr"><is><t>230,50</t></is></c>'
            "</row>"
        )
        xlsx_path = _build_xlsx(
            tmp_path / "extrato.xlsx",
            sheets=[
                ("Capa", _sheet_doc(sheet1_rows)),
                ("Extrato", _sheet_doc(sheet2_rows)),
            ],
        )

        options = XlsxLoadOptions(
            mapping=CsvColumnMapping(
                booking_date="Data",
                amount=None,
                credit_column="Crédito",
                debit_column="Débito",
                description="Descrição",
            ),
            sheet_name="Extrato",
            default_currency=BRL,
            decimal_convention=DecimalConvention.BR,
            date_format=DateFormatMode.BR,
            skip_rows=3,
            ignore_description_patterns=("saldo anterior",),
            base_dir=tmp_path,
        )
        out = XlsxRecordLoader(options).load(
            xlsx_path, side=Side.RIGHT, config=ReconciliationConfig()
        )
        assert out.ignored_rows == 1
        assert len(out.records) == 2
        assert out.records[0].money.amount_minor == 500_00
        assert out.records[0].provenance is not None and out.records[0].provenance.row_number == 6
        assert out.records[1].money.amount_minor == -230_50
        assert out.records[1].provenance is not None and out.records[1].provenance.row_number == 7

        # Missing sheet name raises XLSX_SHEET_NOT_FOUND
        bad_sheet_opts = XlsxLoadOptions(
            mapping=options.mapping,
            sheet_name="Inexistente",
            default_currency=BRL,
            base_dir=tmp_path,
        )
        with pytest.raises(ConfigurationError) as exc_info:
            XlsxRecordLoader(bad_sheet_opts).load(
                xlsx_path, side=Side.RIGHT, config=ReconciliationConfig()
            )
        assert exc_info.value.code == "XLSX_SHEET_NOT_FOUND"

    def test_rejects_excess_decimals_and_non_finite_native_numbers(self, tmp_path: Path) -> None:
        for bad_val, expected_code in (
            ("12.345", "EXCESS_DECIMAL_PLACES"),
            ("NaN", "INVALID_AMOUNT_FORMAT"),
            ("Infinity", "INVALID_AMOUNT_FORMAT"),
        ):
            rows = (
                '<row r="1">'
                '<c r="A1" t="inlineStr"><is><t>booking_date</t></is></c>'
                '<c r="B1" t="inlineStr"><is><t>amount</t></is></c>'
                "</row>"
                '<row r="2">'
                '<c r="A2" t="inlineStr"><is><t>2026-05-01</t></is></c>'
                f'<c r="B2"><v>{bad_val}</v></c>'
                "</row>"
            )
            p = _build_xlsx(
                tmp_path / f"bad_{expected_code}.xlsx",
                sheets=[("S1", _sheet_doc(rows))],
            )
            with pytest.raises(InputSecurityError) as exc_info:
                XlsxRecordLoader(
                    XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
                ).load(p, side=Side.LEFT, config=ReconciliationConfig())
            assert exc_info.value.code == expected_code


class TestXlsxLoaderSecurityHardening:
    def test_rejects_zip_bomb_by_header_ratio(self, tmp_path: Path) -> None:
        # Highly compressible XML payload (~200 KiB of spaces compresses to <500 bytes -> >400x)
        filler = " " * 200_000
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<worksheet xmlns="{_NS_MAIN}"><sheetData>{filler}</sheetData></worksheet>'
        )
        bomb = _build_xlsx(tmp_path / "bomb.xlsx", sheets=[("Sheet1", sheet_xml)])
        cfg = ReconciliationConfig(budgets=ResourceBudgets(max_zip_expansion_ratio=20))

        with pytest.raises(ResourceLimitError) as exc_info:
            XlsxRecordLoader(
                XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
            ).load(bomb, side=Side.LEFT, config=cfg)
        assert exc_info.value.code == "ZIP_EXPANSION_RATIO_EXCEEDED"

    def test_rejects_forged_header_zip_bomb_during_streaming_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Forged compress_size (inflated above actual file size to hide ratio in ZIP header)
        filler = " " * 250_000
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<worksheet xmlns="{_NS_MAIN}"><sheetData>{filler}</sheetData></worksheet>'
        )
        raw_path = _build_xlsx(tmp_path / "forged_src.xlsx", sheets=[("Sheet1", sheet_xml)])
        data = bytearray(raw_path.read_bytes())

        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            info = zf.getinfo("xl/worksheets/sheet1.xml")
            real_comp = info.compress_size
            local_off = info.header_offset

        # Inflate compress_size in local & central headers to 250_000 so naive ratio looks 1:1
        assert struct.unpack_from("<I", data, local_off + 18)[0] == real_comp
        struct.pack_into("<I", data, local_off + 18, 250_000)

        needle = b"xl/worksheets/sheet1.xml"
        cd_pos = data.rfind(needle)
        assert cd_pos > local_off
        cd_header = cd_pos - 46
        assert data[cd_header : cd_header + 4] == b"PK\x01\x02"
        assert struct.unpack_from("<I", data, cd_header + 20)[0] == real_comp
        struct.pack_into("<I", data, cd_header + 20, 250_000)

        forged_comp_path = tmp_path / "forged_compress.xlsx"
        forged_comp_path.write_bytes(bytes(data))

        cfg = ReconciliationConfig(budgets=ResourceBudgets(max_zip_expansion_ratio=20))
        with pytest.raises(ResourceLimitError) as comp_exc:
            XlsxRecordLoader(
                XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
            ).load(forged_comp_path, side=Side.LEFT, config=cfg)
        assert comp_exc.value.code == "ZIP_EXPANSION_RATIO_EXCEEDED"

        # 2. Forged file_size in ZIP header where actual stream expands past ratio mid-read
        small_rows = (
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>booking_date</t></is></c>'
            '<c r="B1" t="inlineStr"><is><t>amount</t></is></c>'
            "</row>"
        )
        normal_path = _build_xlsx(
            tmp_path / "stream_bomb.xlsx",
            sheets=[("Sheet1", _sheet_doc(small_rows))],
        )
        orig_open = zipfile.ZipFile.open

        def _forged_stream_open(
            self: zipfile.ZipFile,
            name: str | zipfile.ZipInfo,
            mode: Literal["r", "w"] = "r",
            pwd: bytes | None = None,
            *,
            force_zip64: bool = False,
        ) -> IO[bytes]:
            member_name = name.filename if isinstance(name, zipfile.ZipInfo) else name
            if member_name == "xl/worksheets/sheet1.xml":
                bomb_bytes = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    f'<worksheet xmlns="{_NS_MAIN}"><sheetData>'
                    + (" " * 200_000)
                    + "</sheetData></worksheet>"
                ).encode("utf-8")
                return io.BytesIO(bomb_bytes)
            return orig_open(self, name, mode=mode, pwd=pwd, force_zip64=force_zip64)

        monkeypatch.setattr(zipfile.ZipFile, "open", _forged_stream_open)
        with pytest.raises(ResourceLimitError) as stream_exc:
            XlsxRecordLoader(
                XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
            ).load(normal_path, side=Side.LEFT, config=cfg)
        assert stream_exc.value.code == "ZIP_EXPANSION_RATIO_EXCEEDED"

    def test_rejects_zip_slip_archive_path(self, tmp_path: Path) -> None:
        rows = '<row r="1"><c r="A1" t="inlineStr"><is><t>booking_date</t></is></c></row>'
        evil = _build_xlsx(
            tmp_path / "zipslip.xlsx",
            sheets=[("Sheet1", _sheet_doc(rows))],
            extra_entries={"../evil.xml": b"<evil/>"},
        )
        with pytest.raises(InputSecurityError) as exc_info:
            XlsxRecordLoader(
                XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
            ).load(evil, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_info.value.code == "XLSX_UNSAFE_ARCHIVE_PATH"

    def test_rejects_xxe_doctype_in_sheet_and_shared_strings(self, tmp_path: Path) -> None:
        xxe_sheet = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE worksheet [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            f'<worksheet xmlns="{_NS_MAIN}"><sheetData>'
            '<row r="1"><c r="A1" t="inlineStr"><is><t>&xxe;</t></is></c></row>'
            "</sheetData></worksheet>"
        )
        p_sheet = _build_xlsx(tmp_path / "xxe_sheet.xlsx", sheets=[("Sheet1", xxe_sheet)])
        with pytest.raises(InputSecurityError) as exc_sheet:
            XlsxRecordLoader(
                XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
            ).load(p_sheet, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_sheet.value.code == "XLSX_UNSAFE_XML"

        xxe_shared = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE sst [<!ENTITY lol "lol">]>'
            f'<sst xmlns="{_NS_MAIN}"><si><t>&lol;</t></si></sst>'
        )
        ok_sheet = _sheet_doc(
            '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
        )
        p_shared = _build_xlsx(
            tmp_path / "xxe_shared.xlsx",
            sheets=[("Sheet1", ok_sheet)],
            shared_strings_xml=xxe_shared,
        )
        with pytest.raises(InputSecurityError) as exc_shared:
            XlsxRecordLoader(
                XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
            ).load(p_shared, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_shared.value.code == "XLSX_UNSAFE_XML"

    def test_rejects_xml_exceeding_max_xml_depth(self, tmp_path: Path) -> None:
        depth = 15
        nested = "<a>" * depth + "x" + "</a>" * depth
        deep_sheet = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<worksheet xmlns="{_NS_MAIN}"><sheetData>{nested}</sheetData></worksheet>'
        )
        p = _build_xlsx(tmp_path / "deep.xlsx", sheets=[("Sheet1", deep_sheet)])
        cfg = ReconciliationConfig(budgets=ResourceBudgets(max_xml_depth=10))
        with pytest.raises(ResourceLimitError) as exc_info:
            XlsxRecordLoader(
                XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
            ).load(p, side=Side.LEFT, config=cfg)
        assert exc_info.value.code == "XLSX_MAX_DEPTH_EXCEEDED"

    def test_rejects_archive_with_too_many_entries(self, tmp_path: Path) -> None:
        too_many_path = tmp_path / "many.xlsx"
        with zipfile.ZipFile(too_many_path, "w", compression=zipfile.ZIP_STORED) as zf:
            for idx in range(MAX_XLSX_ENTRIES + 1):
                zf.writestr(f"e/{idx}.txt", b"x")

        with pytest.raises(ResourceLimitError) as exc_info:
            XlsxRecordLoader(
                XlsxLoadOptions(default_currency=BRL, base_dir=tmp_path)
            ).load(too_many_path, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_info.value.code == "XLSX_TOO_MANY_ENTRIES"

    def test_corrupted_row_with_pii_never_leaks_in_strict_or_quarantine_mode(
        self, tmp_path: Path
    ) -> None:
        cpf = "123.456.789-01"
        email = "maria.silva@empresa.example"
        rows = (
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>booking_date</t></is></c>'
            '<c r="B1" t="inlineStr"><is><t>amount</t></is></c>'
            '<c r="C1" t="inlineStr"><is><t>description</t></is></c>'
            "</row>"
            '<row r="2">'
            '<c r="A2" t="inlineStr"><is><t>2026-05-01</t></is></c>'
            '<c r="B2"><v>100.00</v></c>'
            '<c r="C2" t="inlineStr"><is><t>OK</t></is></c>'
            "</row>"
            '<row r="3">'
            '<c r="A3" t="inlineStr"><is><t>2026-05-02</t></is></c>'
            f'<c r="B3" t="inlineStr"><is><t>INVALID_{cpf}_{email}</t></is></c>'
            f'<c r="C3" t="inlineStr"><is><t>Cliente CPF {cpf} {email}</t></is></c>'
            "</row>"
        )
        xlsx_path = _build_xlsx(tmp_path / "pii.xlsx", sheets=[("Sheet1", _sheet_doc(rows))])
        mapping = CsvColumnMapping(
            booking_date="booking_date",
            amount="amount",
            description="description",
        )

        # strict=True fails without leaking CPF/email
        with pytest.raises(InputSecurityError) as exc_info:
            XlsxRecordLoader(
                XlsxLoadOptions(
                    mapping=mapping,
                    default_currency=BRL,
                    strict=True,
                    base_dir=tmp_path,
                )
            ).load(xlsx_path, side=Side.LEFT, config=ReconciliationConfig())
        err_text = f"{exc_info.value} {exc_info.value.safe_context}"
        assert cpf not in err_text
        assert email not in err_text
        assert exc_info.value.safe_context.get("row_number") == 3

        # strict=False isolates bad row in quarantine with fingerprint and zero PII
        out = XlsxRecordLoader(
            XlsxLoadOptions(
                mapping=mapping,
                default_currency=BRL,
                strict=False,
                base_dir=tmp_path,
            )
        ).load(xlsx_path, side=Side.LEFT, config=ReconciliationConfig())
        assert len(out.records) == 1
        assert len(out.quarantined) == 1
        q = out.quarantined[0]
        assert q.row_number == 3
        assert q.field_name == "amount"
        assert len(q.raw_fingerprint_sha256) == 64
        q_repr = repr(q)
        assert cpf not in q_repr
        assert email not in q_repr


def test_io_xlsx_loader_uses_only_python_stdlib() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    target = repo_root / "src" / "lastro" / "io" / "xlsx_loader.py"
    allowed_roots = set(sys.stdlib_module_names) | {"lastro"}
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
