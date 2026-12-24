"""Comprehensive functional and security tests for the defensive OFX 1.x/2.x loader."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import pytest

from lastro.domain.config import ReconciliationConfig, ResourceBudgets
from lastro.domain.decisions import AmbiguityKind
from lastro.domain.errors import (
    ConfigurationError,
    CurrencyMismatchError,
    InputSecurityError,
    ResourceLimitError,
)
from lastro.domain.money import CurrencyCode
from lastro.domain.records import Side
from lastro.engine.global_pipeline import global_pipeline
from lastro.io import OfxLoadOptions, OfxRecordLoader

_BRL = CurrencyCode("BRL")
_USD = CurrencyCode("USD")


_SCOPED_STRONG_KEY_RE = re.compile(r"^ofx:[0-9a-f]{16}:[0-9a-f]{20}$")


def _ofx_v1_header(*, encoding: str = "USASCII", charset: str = "1252") -> str:
    return (
        "OFXHEADER:100\r\n"
        "DATA:OFXSGML\r\n"
        "VERSION:102\r\n"
        "SECURITY:NONE\r\n"
        f"ENCODING:{encoding}\r\n"
        f"CHARSET:{charset}\r\n"
        "COMPRESSION:NONE\r\n"
        "OLDFILEUID:NONE\r\n"
        "NEWFILEUID:NONE\r\n\r\n"
    )


class TestOfxV1SgmlAndV2XmlParsing:
    def test_ofx_v1_sgml_windows1252_checking_and_credit_card(self, tmp_path: Path) -> None:
        ofx_text = (
            _ofx_v1_header(encoding="USASCII", charset="1252")
            + "<OFX>\r\n"
            + "<BANKMSGSRSV1>\r\n"
            + "<STMTTRNRS>\r\n"
            + "<STMTRS>\r\n"
            + "<CURDEF>BRL\r\n"
            + "<BANKACCTFROM>\r\n"
            + "<BANKID>0341\r\n"
            + "<ACCTID>12345-6\r\n"
            + "</BANKACCTFROM>\r\n"
            + "<BANKTRANLIST>\r\n"
            + "<STMTTRN>\r\n"
            + "<TRNTYPE>DEBIT\r\n"
            + "<DTPOSTED>20260315\r\n"
            + "<DTUSER>20260314\r\n"
            + "<TRNAMT>-123.45\r\n"
            + "<FITID>FIT-BR-001\r\n"
            + "<NAME>Padaria São João &amp; Cia\r\n"
            + "<MEMO>Compra cartão débito\r\n"
            + "</STMTTRN>\r\n"
            + "<STMTTRN>\r\n"
            + "<TRNTYPE>CREDIT\r\n"
            + "<DTPOSTED>20260316\r\n"
            + "<TRNAMT>+1500,50</TRNAMT>\r\n"
            + "<FITID>FIT-BR-002\r\n"
            + "<NAME>LOJA C&A</NAME>\r\n"
            + "<MEMO>\r\n"
            + "</STMTTRN>\r\n"
            + "</BANKTRANLIST>\r\n"
            + "</STMTRS>\r\n"
            + "</STMTTRNRS>\r\n"
            + "</BANKMSGSRSV1>\r\n"
            + "<CREDITCARDMSGSRSV1>\r\n"
            + "<CCSTMTTRNRS>\r\n"
            + "<CCSTMTRS>\r\n"
            + "<CURDEF>BRL\r\n"
            + "<CCACCTFROM>\r\n"
            + "<ACCTID>9999-0001\r\n"
            + "</CCACCTFROM>\r\n"
            + "<BANKTRANLIST>\r\n"
            + "<STMTTRN>\r\n"
            + "<TRNTYPE>PAYMENT\r\n"
            + "<DTPOSTED>20260317\r\n"
            + "<DTAVAIL>20260318\r\n"
            + "<TRNAMT>-89.90\r\n"
            + "<FITID>CC-001\r\n"
            + "<NAME>CAFE CENTRAL\r\n"
            + "<MEMO>CAFE CENTRAL\r\n"
            + "</STMTTRN>\r\n"
            + "</BANKTRANLIST>\r\n"
            + "</CCSTMTRS>\r\n"
            + "</CCSTMTTRNRS>\r\n"
            + "</CREDITCARDMSGSRSV1>\r\n"
            + "</OFX>\r\n"
        )
        ofx_path = tmp_path / "extrato_br.ofx"
        ofx_path.write_bytes(ofx_text.encode("cp1252"))

        loader = OfxRecordLoader(OfxLoadOptions())
        output = loader.load(ofx_path, side=Side.LEFT, config=ReconciliationConfig())

        assert output.quarantined == ()
        assert output.source_name == "extrato_br.ofx"
        assert len(output.source_sha256) == 64
        assert len(output.records) == 3

        rec0, rec1, rec2 = output.records
        assert rec0.money.amount_minor == -12_345
        assert rec0.money.currency == _BRL
        assert rec0.booking_date == date(2026, 3, 15)
        assert rec0.value_date == date(2026, 3, 14)
        assert rec0.strong_key is not None
        assert _SCOPED_STRONG_KEY_RE.match(rec0.strong_key)
        assert "FIT-BR-001" not in rec0.strong_key
        assert rec0.counterparty == "PADARIA SÃO JOÃO & CIA"
        assert rec0.description_normalized == "PADARIA SÃO JOÃO & CIA COMPRA CARTÃO DÉBITO"
        assert rec0.record_id.startswith("left-")
        assert rec0.provenance is not None
        assert rec0.provenance.row_number == 1

        assert rec1.money.amount_minor == 150_050
        assert rec1.booking_date == date(2026, 3, 16)
        assert rec1.description_normalized == "LOJA C&A"
        assert rec1.counterparty == "LOJA C&A"
        assert rec1.strong_key is not None
        assert _SCOPED_STRONG_KEY_RE.match(rec1.strong_key)
        assert "FIT-BR-002" not in rec1.strong_key
        # Same <STMTRS> block shares account_scope, distinct FITID suffix
        assert rec0.strong_key.split(":")[1] == rec1.strong_key.split(":")[1]
        assert rec0.strong_key != rec1.strong_key

        # Duplicate NAME/MEMO combined without repeating text
        assert rec2.money.amount_minor == -8_990
        assert rec2.booking_date == date(2026, 3, 17)
        assert rec2.value_date == date(2026, 3, 18)
        assert rec2.description_normalized == "CAFE CENTRAL"
        assert rec2.strong_key is not None
        assert _SCOPED_STRONG_KEY_RE.match(rec2.strong_key)
        assert "CC-001" not in rec2.strong_key
        # <CCSTMTRS> has a different account_scope from <STMTRS>
        assert rec2.strong_key.split(":")[1] != rec0.strong_key.split(":")[1]

    def test_ofx_v2_xml_valid_and_fitid_toggle(self, tmp_path: Path) -> None:
        xml_content = """<?xml version="1.0" encoding="UTF-8"?>
<?OFX OFXHEADER="200" VERSION="220" SECURITY="NONE" OLDFILEUID="NONE" NEWFILEUID="NONE"?>
<OFX>
  <BANKMSGSRSV1>
    <STMTTRNRS>
      <STMTRS>
        <CURDEF>BRL</CURDEF>
        <BANKACCTFROM>
          <BANKID>0341</BANKID>
          <ACCTID>554433-2</ACCTID>
        </BANKACCTFROM>
        <BANKTRANLIST>
          <STMTTRN>
            <TRNTYPE>CREDIT</TRNTYPE>
            <DTPOSTED>20260320</DTPOSTED>
            <TRNAMT>972.10</TRNAMT>
            <FITID>TXN-200</FITID>
            <NAME>LIQUIDACAO ADQUIRENTE</NAME>
            <MEMO>LOTE &amp; LIQUIDACAO ADQUIRENTE</MEMO>
          </STMTTRN>
        </BANKTRANLIST>
      </STMTRS>
    </STMTTRNRS>
  </BANKMSGSRSV1>
</OFX>
"""
        ofx_path = tmp_path / "v2.ofx"
        ofx_path.write_text(xml_content, encoding="utf-8")

        out_with_key = OfxRecordLoader(OfxLoadOptions(use_fitid_as_strong_key=True)).load(
            ofx_path, side=Side.RIGHT, config=ReconciliationConfig()
        )
        assert len(out_with_key.records) == 1
        rec = out_with_key.records[0]
        assert rec.money.amount_minor == 97_210
        assert rec.money.currency == _BRL
        assert rec.strong_key is not None
        assert _SCOPED_STRONG_KEY_RE.match(rec.strong_key)
        assert "TXN-200" not in rec.strong_key
        assert rec.description_normalized == "LOTE & LIQUIDACAO ADQUIRENTE"
        assert rec.record_id.startswith("right-")

        out_no_key = OfxRecordLoader(OfxLoadOptions(use_fitid_as_strong_key=False)).load(
            ofx_path, side=Side.RIGHT, config=ReconciliationConfig()
        )
        assert out_no_key.records[0].strong_key is None

    def test_currency_fallback_and_cursym_conflict(self, tmp_path: Path) -> None:
        # Missing <CURDEF> uses default_currency
        no_curdef = tmp_path / "no_curdef.ofx"
        no_curdef.write_text(
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><BANKTRANLIST>"
            + "<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00</STMTTRN>"
            + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
            encoding="utf-8",
        )
        out = OfxRecordLoader(OfxLoadOptions(default_currency=_BRL)).load(
            no_curdef, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert out.records[0].money.currency == _BRL

        # Missing both CURDEF and default_currency fails in strict mode
        with pytest.raises(InputSecurityError) as missing_exc:
            OfxRecordLoader(OfxLoadOptions(default_currency=None)).load(
                no_curdef, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert missing_exc.value.code == "MISSING_CURRENCY"

        # Transaction <CURRENCY><CURSYM> conflicting with <CURDEF> raises CurrencyMismatchError
        conflict_path = tmp_path / "conflict.ofx"
        conflict_path.write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<OFX>
  <BANKMSGSRSV1><STMTTRNRS><STMTRS>
    <CURDEF>BRL</CURDEF>
    <BANKTRANLIST>
      <STMTTRN>
        <DTPOSTED>20260315</DTPOSTED>
        <TRNAMT>50.00</TRNAMT>
        <CURRENCY><CURSYM>USD</CURSYM></CURRENCY>
      </STMTTRN>
    </BANKTRANLIST>
  </STMTRS></STMTTRNRS></BANKMSGSRSV1>
</OFX>""",
            encoding="utf-8",
        )
        with pytest.raises(CurrencyMismatchError) as mismatch_exc:
            OfxRecordLoader(OfxLoadOptions()).load(
                conflict_path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert mismatch_exc.value.code == "OFX_CURRENCY_MISMATCH"

        # Matching <CURRENCY><CURSYM> when <CURDEF> absent uses CURSYM
        only_cursym = tmp_path / "only_cursym.ofx"
        only_cursym.write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<OFX>
  <BANKMSGSRSV1><STMTTRNRS><STMTRS>
    <BANKTRANLIST>
      <STMTTRN>
        <DTPOSTED>20260315</DTPOSTED>
        <TRNAMT>50.00</TRNAMT>
        <CURRENCY><CURSYM>USD</CURSYM></CURRENCY>
      </STMTTRN>
    </BANKTRANLIST>
  </STMTRS></STMTTRNRS></BANKMSGSRSV1>
</OFX>""",
            encoding="utf-8",
        )
        out_usd = OfxRecordLoader(OfxLoadOptions()).load(
            only_cursym, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert out_usd.records[0].money.currency == _USD


class TestOfxDatesAndTimezones:
    def test_pure_yyyymmdd_and_offset_conversions_to_sao_paulo(self, tmp_path: Path) -> None:
        ofx_file = tmp_path / "dates.ofx"
        ofx_file.write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<OFX>
  <BANKMSGSRSV1><STMTTRNRS><STMTRS>
    <CURDEF>BRL</CURDEF>
    <BANKTRANLIST>
      <STMTTRN>
        <DTPOSTED>20260315</DTPOSTED>
        <TRNAMT>10.00</TRNAMT>
      </STMTTRN>
      <STMTTRN>
        <DTPOSTED>20260315233000[-3:BRT]</DTPOSTED>
        <TRNAMT>20.00</TRNAMT>
      </STMTTRN>
      <STMTTRN>
        <DTPOSTED>20260316023000[0:GMT]</DTPOSTED>
        <TRNAMT>30.00</TRNAMT>
      </STMTTRN>
      <STMTTRN>
        <DTPOSTED>20260316023000.123[-03:00:BRT]</DTPOSTED>
        <TRNAMT>40.00</TRNAMT>
      </STMTTRN>
      <STMTTRN>
        <DTPOSTED>20260316050000[+5.5:IST]</DTPOSTED>
        <TRNAMT>50.00</TRNAMT>
      </STMTTRN>
      <STMTTRN>
        <DTPOSTED>20260318143000</DTPOSTED>
        <TRNAMT>60.00</TRNAMT>
      </STMTTRN>
    </BANKTRANLIST>
  </STMTRS></STMTTRNRS></BANKMSGSRSV1>
</OFX>""",
            encoding="utf-8",
        )
        loader = OfxRecordLoader(OfxLoadOptions(timezone_name="America/Sao_Paulo"))
        output = loader.load(ofx_file, side=Side.LEFT, config=ReconciliationConfig())

        dates = [rec.booking_date for rec in output.records]
        assert dates == [
            date(2026, 3, 15),  # pure YYYYMMDD
            date(2026, 3, 15),  # 23:30 -03 -> 23:30 -03
            date(2026, 3, 15),  # 02:30 +00 -> 23:30 -03 (previous day!)
            date(2026, 3, 16),  # 02:30 -03 -> 02:30 -03
            date(2026, 3, 15),  # 05:00 +05:30 -> 20:30 -03 (previous day!)
            date(2026, 3, 18),  # naive YYYYMMDDHHMMSS extracts calendar date
        ]

    @pytest.mark.parametrize("bad_date", ["20260230", "20261301", "LIXO", "20260315250000"])
    def test_invalid_dates_are_rejected(self, tmp_path: Path, bad_date: str) -> None:
        ofx_file = tmp_path / "bad_date.ofx"
        ofx_file.write_text(
            f"<?xml version='1.0' encoding='UTF-8'?><OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
            f"<CURDEF>BRL</CURDEF><BANKTRANLIST>"
            f"<STMTTRN><DTPOSTED>{bad_date}</DTPOSTED><TRNAMT>10.00</TRNAMT></STMTTRN>"
            f"</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
            encoding="utf-8",
        )
        with pytest.raises(InputSecurityError) as exc_info:
            OfxRecordLoader().load(ofx_file, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_info.value.code in {"INVALID_DATE_VALUE", "INVALID_DATE_FORMAT"}


class TestOfxHostileSecurity:
    def test_xxe_doctype_rejected_before_parse(self, tmp_path: Path) -> None:
        xxe_payload = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>
<BANKTRANLIST><STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>
<MEMO>&xxe;</MEMO></STMTTRN></BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>
"""
        path = tmp_path / "xxe.ofx"
        path.write_text(xxe_payload, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_info:
            OfxRecordLoader().load(path, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_info.value.code == "OFX_UNSAFE_XML"

    def test_billion_laughs_and_unknown_entity_and_control_char_ref_rejected(
        self, tmp_path: Path
    ) -> None:
        billion_laughs = """<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
]>
<OFX><MEMO>&lol2;</MEMO></OFX>
"""
        p1 = tmp_path / "lol.ofx"
        p1.write_text(billion_laughs, encoding="utf-8")
        with pytest.raises(InputSecurityError) as e1:
            OfxRecordLoader().load(p1, side=Side.LEFT, config=ReconciliationConfig())
        assert e1.value.code == "OFX_UNSAFE_XML"

        unknown_entity = (
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
            + "<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00<MEMO>A &evil; B</STMTTRN>"
            + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
        )
        p2 = tmp_path / "evil_entity.ofx"
        p2.write_text(unknown_entity, encoding="utf-8")
        with pytest.raises(InputSecurityError) as e2:
            OfxRecordLoader().load(p2, side=Side.LEFT, config=ReconciliationConfig())
        assert e2.value.code == "OFX_UNSAFE_XML"

        for bad_ref in ("&#0;", "&#x00;", "&#x0B;", "&#xD800;", "&#9999999;"):
            p3 = tmp_path / "bad_ref.ofx"
            p3.write_text(
                f"<?xml version='1.0'?><OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
                f"<CURDEF>BRL</CURDEF><BANKTRANLIST><STMTTRN>"
                f"<DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT><MEMO>{bad_ref}</MEMO>"
                f"</STMTTRN></BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
                encoding="utf-8",
            )
            with pytest.raises(InputSecurityError) as e3:
                OfxRecordLoader().load(p3, side=Side.LEFT, config=ReconciliationConfig())
            assert e3.value.code == "OFX_UNSAFE_XML"

    def test_max_xml_depth_enforced_for_both_v2_xml_and_v1_sgml(self, tmp_path: Path) -> None:
        config = ReconciliationConfig(budgets=ResourceBudgets(max_xml_depth=8))

        deep_open = "".join(f"<N{i}>" for i in range(12))
        deep_close = "".join(f"</N{i}>" for i in reversed(range(12)))

        xml_deep = tmp_path / "deep_v2.ofx"
        xml_deep.write_text(
            f'<?xml version="1.0" encoding="UTF-8"?><OFX>{deep_open}{deep_close}</OFX>',
            encoding="utf-8",
        )
        with pytest.raises(ResourceLimitError) as exc_xml:
            OfxRecordLoader().load(xml_deep, side=Side.LEFT, config=config)
        assert exc_xml.value.code == "OFX_MAX_DEPTH_EXCEEDED"

        sgml_deep = tmp_path / "deep_v1.ofx"
        sgml_deep.write_text(
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + f"<OFX>{deep_open}{deep_close}</OFX>",
            encoding="utf-8",
        )
        with pytest.raises(ResourceLimitError) as exc_sgml:
            OfxRecordLoader().load(sgml_deep, side=Side.LEFT, config=config)
        assert exc_sgml.value.code == "OFX_MAX_DEPTH_EXCEEDED"

    def test_file_size_and_row_count_budgets_enforced(self, tmp_path: Path) -> None:
        small_budget = ReconciliationConfig(
            budgets=ResourceBudgets(max_file_bytes=64, max_rows_per_side=2)
        )
        big_file = tmp_path / "too_big.ofx"
        big_file.write_text("X" * 200, encoding="utf-8")
        with pytest.raises(ResourceLimitError) as exc_size:
            OfxRecordLoader().load(big_file, side=Side.LEFT, config=small_budget)
        assert exc_size.value.code == "FILE_SIZE_LIMIT_EXCEEDED"

        row_budget = ReconciliationConfig(budgets=ResourceBudgets(max_rows_per_side=2))
        three_txns = (
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
            + "<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00</STMTTRN>"
            + "<STMTTRN><DTPOSTED>20260316<TRNAMT>20.00</STMTTRN>"
            + "<STMTTRN><DTPOSTED>20260317<TRNAMT>30.00</STMTTRN>"
            + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
        )
        many_file = tmp_path / "three_rows.ofx"
        many_file.write_text(three_txns, encoding="utf-8")
        with pytest.raises(ResourceLimitError) as exc_rows:
            OfxRecordLoader().load(many_file, side=Side.LEFT, config=row_budget)
        assert exc_rows.value.code == "ROW_COUNT_LIMIT_EXCEEDED"

    def test_giant_trnamt_ambiguous_amount_and_null_byte(self, tmp_path: Path) -> None:
        huge = "9" * 5_000
        giant_path = tmp_path / "giant.ofx"
        giant_path.write_text(
            f"<?xml version='1.0' encoding='UTF-8'?><OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
            f"<CURDEF>BRL</CURDEF><BANKTRANLIST>"
            f"<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>{huge}</TRNAMT></STMTTRN>"
            f"</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
            encoding="utf-8",
        )
        with pytest.raises(InputSecurityError) as exc_huge:
            OfxRecordLoader().load(giant_path, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_huge.value.code == "AMOUNT_OUT_OF_RANGE"
        assert "99999999" not in str(exc_huge.value)

        # Ambiguous 3-digit separator 1.234 is rejected
        ambig_path = tmp_path / "ambig.ofx"
        ambig_path.write_text(
            "<?xml version='1.0' encoding='UTF-8'?><OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
            "<CURDEF>BRL</CURDEF><BANKTRANLIST>"
            "<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>1.234</TRNAMT></STMTTRN>"
            "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
            encoding="utf-8",
        )
        with pytest.raises(InputSecurityError) as exc_ambig:
            OfxRecordLoader().load(ambig_path, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_ambig.value.code == "AMBIGUOUS_AMOUNT_FORMAT"

        # Null byte rejected
        null_path = tmp_path / "null.ofx"
        null_path.write_bytes(b"<OFX>\x00</OFX>")
        with pytest.raises(InputSecurityError) as exc_null:
            OfxRecordLoader().load(null_path, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_null.value.code == "OFX_UNSAFE_INPUT"

    def test_path_traversal_symlink_and_encoding_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        outside = tmp_path / "outside.ofx"
        outside.write_text("<OFX></OFX>", encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_trav:
            OfxRecordLoader(OfxLoadOptions(base_dir=sandbox)).load(
                Path("../outside.ofx"), side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_trav.value.code == "PATH_TRAVERSAL"

        # Invalid encoding in options raises ConfigurationError
        with pytest.raises(ConfigurationError) as exc_enc:
            OfxLoadOptions(encoding="utf-999")
        assert exc_enc.value.code == "INVALID_ENCODING"

        with pytest.raises(ConfigurationError) as exc_nontext:
            OfxLoadOptions(encoding="hex")
        assert exc_nontext.value.code == "INVALID_ENCODING"

        # Corrupted UTF-8 bytes raise OFX_DECODE_ERROR without leaking raw bytes
        bad_bytes = tmp_path / "corrupted.ofx"
        bad_bytes.write_bytes(
            b"OFXHEADER:100\nENCODING:UTF-8\nCHARSET:UTF-8\n\n<OFX>\xff\xfe\xfd</OFX>"
        )
        with pytest.raises(InputSecurityError) as exc_dec:
            OfxRecordLoader().load(bad_bytes, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_dec.value.code == "OFX_DECODE_ERROR"

        # Symlink rejected (simulated fallback when OS disallows unprivileged symlinks)
        real_in_sandbox = sandbox / "real.ofx"
        real_in_sandbox.write_text("<OFX></OFX>", encoding="utf-8")
        link_path = sandbox / "link.ofx"
        try:
            link_path.symlink_to(real_in_sandbox)
        except OSError:
            original_is_symlink = Path.is_symlink

            def fake_is_symlink(self: Path) -> bool:
                if self == link_path:
                    return True
                return original_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

        with pytest.raises(InputSecurityError) as exc_sym:
            OfxRecordLoader(OfxLoadOptions(base_dir=sandbox, allow_symlinks=False)).load(
                link_path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_sym.value.code == "SYMLINK_NOT_ALLOWED"

    def test_strict_vs_quarantine_never_leaks_pii_sentinel(self, tmp_path: Path) -> None:
        cpf = "123.456.789-01"
        email = "financeiro@cliente.example"
        ofx_content = (
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
            + "<STMTTRN><DTPOSTED>20260315<TRNAMT>100.00<MEMO>PAGAMENTO OK</STMTTRN>"
            + f"<STMTTRN><DTPOSTED>20260316<TRNAMT>INVALIDO<MEMO>PIX {cpf} {email}</STMTTRN>"
            + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
        )
        path = tmp_path / "pii_bad.ofx"
        path.write_text(ofx_content, encoding="utf-8")

        # Strict mode fails fast without leaking sentinel PII or raw amount
        with pytest.raises(InputSecurityError) as exc_strict:
            OfxRecordLoader(OfxLoadOptions(strict=True)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        err_text = str(exc_strict.value)
        assert exc_strict.value.code == "INVALID_AMOUNT_FORMAT"
        assert cpf not in err_text
        assert email not in err_text
        assert "INVALIDO" not in err_text

        # Permissive mode isolates bad transaction into QuarantineRecord without raw payload
        out_perm = OfxRecordLoader(OfxLoadOptions(strict=False)).load(
            path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert len(out_perm.records) == 1
        assert len(out_perm.quarantined) == 1
        q = out_perm.quarantined[0]
        assert q.row_number == 2
        assert q.error_code == "INVALID_AMOUNT_FORMAT"
        assert q.field_name == "TRNAMT"
        q_repr = repr(q)
        assert cpf not in q_repr
        assert email not in q_repr
        assert "INVALIDO" not in q_repr


class TestOfxDuplicatesAndPermutationInvariance:
    def test_legitimate_duplicates_and_permutation_invariance(self, tmp_path: Path) -> None:
        txn_a = (
            "<STMTTRN><DTPOSTED>20260315<TRNAMT>-45.00<FITID>A1<NAME>CAFE A</STMTTRN>"
        )
        txn_b = (
            "<STMTTRN><DTPOSTED>20260316<TRNAMT>-99.90<FITID>B1<NAME>MERCADO B</STMTTRN>"
        )
        txn_dup = (
            "<STMTTRN><DTPOSTED>20260315<TRNAMT>-45.00<FITID>A1<NAME>CAFE A</STMTTRN>"
        )

        file_1 = tmp_path / "order1.ofx"
        file_2 = tmp_path / "order2.ofx"
        wrap = (
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>{body}"
            + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
        )
        file_1.write_text(wrap.format(body=txn_a + txn_b + txn_dup), encoding="utf-8")
        file_2.write_text(wrap.format(body=txn_b + txn_a + txn_dup), encoding="utf-8")

        loader = OfxRecordLoader()
        cfg = ReconciliationConfig()
        out_1 = loader.load(file_1, side=Side.LEFT, config=cfg)
        out_2 = loader.load(file_2, side=Side.LEFT, config=cfg)

        ids_1 = sorted(r.record_id for r in out_1.records)
        ids_2 = sorted(r.record_id for r in out_2.records)
        assert len(ids_1) == 3
        assert len(set(ids_1)) == 3
        assert ids_1 == ids_2
        assert any(rid.endswith("#1") for rid in ids_1)
        assert any(rid.endswith("#2") for rid in ids_1)


class TestOfxStructuralIntegrityAndMissingFields:
    @pytest.mark.parametrize("strict", [True, False])
    def test_sgml_consecutive_unclosed_stmttrn_rejected(
        self, tmp_path: Path, strict: bool
    ) -> None:
        sentinel_memo = "CONTA-SENSIVEL-9988"
        content = (
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
            + f"<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00<MEMO>{sentinel_memo}"
            + "<STMTTRN><DTPOSTED>20260316<TRNAMT>20.00</STMTTRN>"
            + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
        )
        path = tmp_path / f"unclosed_sgml_{strict}.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_info:
            OfxRecordLoader(OfxLoadOptions(strict=strict)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_info.value.code == "OFX_MALFORMED_STRUCTURE"
        assert sentinel_memo not in str(exc_info.value)

    @pytest.mark.parametrize("strict", [True, False])
    def test_xml_nested_unclosed_stmttrn_rejected(
        self, tmp_path: Path, strict: bool
    ) -> None:
        content = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF><BANKTRANLIST>"
            "<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>"
            "<STMTTRN><DTPOSTED>20260316</DTPOSTED><TRNAMT>20.00</TRNAMT></STMTTRN>"
            "</STMTTRN></BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
        )
        path = tmp_path / f"nested_xml_{strict}.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_info:
            OfxRecordLoader(OfxLoadOptions(strict=strict)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_info.value.code == "OFX_MALFORMED_STRUCTURE"

    @pytest.mark.parametrize(
        "closing_tail",
        [
            "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
            "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
            "</OFX>",
            "",
        ],
    )
    @pytest.mark.parametrize("strict", [True, False])
    def test_sgml_unclosed_stmttrn_at_parent_close_or_eof_rejected(
        self, tmp_path: Path, closing_tail: str, strict: bool
    ) -> None:
        content = (
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
            + "<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00"
            + closing_tail
        )
        path = tmp_path / "unclosed_tail.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_info:
            OfxRecordLoader(OfxLoadOptions(strict=strict)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_info.value.code == "OFX_MALFORMED_STRUCTURE"

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    @pytest.mark.parametrize(
        "empty_txn",
        ["<STMTTRN></STMTTRN>", "<STMTTRN>   </STMTTRN>", "<STMTTRN/>"],
    )
    def test_empty_stmttrn_counted_in_strict_and_permissive_modes(
        self, tmp_path: Path, fmt: str, empty_txn: str
    ) -> None:
        if fmt == "sgml":
            content = (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
                + "<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00<MEMO>PRIMEIRA</STMTTRN>"
                + empty_txn
                + "<STMTTRN><DTPOSTED>20260317<TRNAMT>30.00<MEMO>TERCEIRA</STMTTRN>"
                + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        else:
            content = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF><BANKTRANLIST>"
                "<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>"
                "<MEMO>PRIMEIRA</MEMO></STMTTRN>"
                + empty_txn
                + "<STMTTRN><DTPOSTED>20260317</DTPOSTED><TRNAMT>30.00</TRNAMT>"
                "<MEMO>TERCEIRA</MEMO></STMTTRN>"
                "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        path = tmp_path / f"empty_{fmt}.ofx"
        path.write_text(content, encoding="utf-8")

        # Strict mode rejects with OFX_MISSING_REQUIRED_FIELD
        with pytest.raises(InputSecurityError) as exc_strict:
            OfxRecordLoader(OfxLoadOptions(strict=True)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_strict.value.code == "OFX_MISSING_REQUIRED_FIELD"
        assert exc_strict.value.safe_context.get("row_number") == 2

        # Permissive mode quarantines empty block and preserves neighbor counts/row_numbers
        out_perm = OfxRecordLoader(OfxLoadOptions(strict=False)).load(
            path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert len(out_perm.records) == 2
        assert [r.money.amount_minor for r in out_perm.records] == [1_000, 3_000]
        assert [r.provenance.row_number for r in out_perm.records if r.provenance] == [1, 3]
        assert len(out_perm.quarantined) == 1
        q = out_perm.quarantined[0]
        assert q.row_number == 2
        assert q.error_code == "OFX_MISSING_REQUIRED_FIELD"
        assert q.field_name == "TRNAMT"
        assert "PRIMEIRA" not in repr(q)
        assert "TERCEIRA" not in repr(q)

        # Empty <STMTTRN> also counts toward max_rows_per_side
        budget_cfg = ReconciliationConfig(budgets=ResourceBudgets(max_rows_per_side=2))
        with pytest.raises(ResourceLimitError) as exc_budget:
            OfxRecordLoader(OfxLoadOptions(strict=False)).load(
                path, side=Side.LEFT, config=budget_cfg
            )
        assert exc_budget.value.code == "ROW_COUNT_LIMIT_EXCEEDED"


class TestOfxDuplicateFieldsAndOutOfOrderCurdef:
    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    def test_duplicate_trnamt_rejected_in_strict_and_quarantined_in_permissive(
        self, tmp_path: Path, fmt: str
    ) -> None:
        cpf = "123.456.789-01"
        if fmt == "sgml":
            content = (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
                + "<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00<TRNAMT>20.00"
                + f"<MEMO>PIX {cpf}</STMTTRN>"
                + "<STMTTRN><DTPOSTED>20260316<TRNAMT>50.00<MEMO>VALIDA</STMTTRN>"
                + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        else:
            content = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF><BANKTRANLIST>"
                "<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>"
                f"<TRNAMT>20.00</TRNAMT><MEMO>PIX {cpf}</MEMO></STMTTRN>"
                "<STMTTRN><DTPOSTED>20260316</DTPOSTED><TRNAMT>50.00</TRNAMT>"
                "<MEMO>VALIDA</MEMO></STMTTRN>"
                "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        path = tmp_path / f"dup_trnamt_{fmt}.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_strict:
            OfxRecordLoader(OfxLoadOptions(strict=True)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_strict.value.code == "OFX_DUPLICATE_FIELD"
        assert exc_strict.value.safe_context.get("field") == "TRNAMT"
        err_text = str(exc_strict.value)
        assert "10.00" not in err_text
        assert "20.00" not in err_text
        assert cpf not in err_text

        out_perm = OfxRecordLoader(OfxLoadOptions(strict=False)).load(
            path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert len(out_perm.records) == 1
        assert out_perm.records[0].money.amount_minor == 5_000
        assert len(out_perm.quarantined) == 1
        q = out_perm.quarantined[0]
        assert q.row_number == 1
        assert q.error_code == "OFX_DUPLICATE_FIELD"
        assert q.field_name == "TRNAMT"
        q_repr = repr(q)
        assert "10.00" not in q_repr
        assert "20.00" not in q_repr
        assert cpf not in q_repr

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    @pytest.mark.parametrize(
        ("dup_snippet", "expected_field"),
        [
            ("<FITID>F1</FITID><FITID>F2</FITID>", "FITID"),
            ("<DTPOSTED>20260316</DTPOSTED>", "DTPOSTED"),
            ("<MEMO>A</MEMO><MEMO>B</MEMO>", "MEMO"),
            ("<CURRENCY><CURSYM>BRL</CURSYM><CURSYM>USD</CURSYM></CURRENCY>", "CURSYM"),
            (
                "<CURRENCY><CURSYM>BRL</CURSYM></CURRENCY>"
                "<CURRENCY><CURSYM>BRL</CURSYM></CURRENCY>",
                "CURRENCY",
            ),
            (
                "<ORIGCURRENCY><CURSYM>USD</CURSYM></ORIGCURRENCY>"
                "<ORIGCURRENCY><CURSYM>EUR</CURSYM></ORIGCURRENCY>",
                "ORIGCURRENCY",
            ),
        ],
    )
    def test_duplicate_other_txn_fields_and_containers_rejected(
        self, tmp_path: Path, fmt: str, dup_snippet: str, expected_field: str
    ) -> None:
        txn = f"<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>{dup_snippet}</STMTTRN>"
        if fmt == "sgml":
            content = (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
                + txn
                + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        else:
            content = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF><BANKTRANLIST>"
                + txn
                + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        path = tmp_path / f"dup_{fmt}_{expected_field}.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_strict:
            OfxRecordLoader(OfxLoadOptions(strict=True)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_strict.value.code == "OFX_DUPLICATE_FIELD"
        assert exc_strict.value.safe_context.get("field") == expected_field

        out_perm = OfxRecordLoader(OfxLoadOptions(strict=False)).load(
            path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert out_perm.records == ()
        assert len(out_perm.quarantined) == 1
        assert out_perm.quarantined[0].error_code == "OFX_DUPLICATE_FIELD"
        assert out_perm.quarantined[0].field_name == expected_field

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    def test_curdef_after_banktranlist_applies_to_all_block_transactions(
        self, tmp_path: Path, fmt: str
    ) -> None:
        if fmt == "sgml":
            content = (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
                + "<BANKTRANLIST>"
                + "<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00</STMTTRN>"
                + "<STMTTRN><DTPOSTED>20260316<TRNAMT>25.50</STMTTRN>"
                + "</BANKTRANLIST>"
                + "<CURDEF>USD\r\n"
                + "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        else:
            content = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
                "<BANKTRANLIST>"
                "<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT></STMTTRN>"
                "<STMTTRN><DTPOSTED>20260316</DTPOSTED><TRNAMT>25.50</TRNAMT></STMTTRN>"
                "</BANKTRANLIST>"
                "<CURDEF>USD</CURDEF>"
                "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        path = tmp_path / f"late_curdef_{fmt}.ofx"
        path.write_text(content, encoding="utf-8")

        # Even when default_currency=BRL is passed (like CLI fallback), <CURDEF>USD wins
        out = OfxRecordLoader(OfxLoadOptions(default_currency=_BRL)).load(
            path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert len(out.records) == 2
        assert [r.money.currency for r in out.records] == [_USD, _USD]
        assert [r.money.amount_minor for r in out.records] == [1_000, 2_550]

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    @pytest.mark.parametrize("second_curdef", ["BRL", "USD"])
    @pytest.mark.parametrize("strict", [True, False])
    def test_duplicate_curdef_rejected_in_both_modes(
        self, tmp_path: Path, fmt: str, second_curdef: str, strict: bool
    ) -> None:
        if fmt == "sgml":
            content = (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
                + "<CURDEF>BRL\r\n"
                + "<BANKTRANLIST><STMTTRN><DTPOSTED>20260315<TRNAMT>10.00</STMTTRN></BANKTRANLIST>"
                + f"<CURDEF>{second_curdef}\r\n"
                + "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        else:
            content = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
                "<CURDEF>BRL</CURDEF>"
                "<BANKTRANLIST>"
                "<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT></STMTTRN>"
                "</BANKTRANLIST>"
                f"<CURDEF>{second_curdef}</CURDEF>"
                "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        path = tmp_path / f"dup_curdef_{fmt}_{second_curdef}_{strict}.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_info:
            OfxRecordLoader(OfxLoadOptions(strict=strict)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_info.value.code == "OFX_DUPLICATE_CURDEF"

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    @pytest.mark.parametrize("strict", [True, False])
    def test_unclosed_statement_block_eof_rejected(
        self, tmp_path: Path, fmt: str, strict: bool
    ) -> None:
        if fmt == "sgml":
            content = (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
                + "<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00</STMTTRN>"
                + "</BANKTRANLIST>"
            )
        else:
            content = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF><BANKTRANLIST>"
                "<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT></STMTTRN>"
                "</BANKTRANLIST>"
            )
        path = tmp_path / f"eof_stmt_{fmt}_{strict}.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_info:
            OfxRecordLoader(OfxLoadOptions(strict=strict)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_info.value.code == "OFX_MALFORMED_STRUCTURE"


class TestOfxIncrementalStreamingAndEarlyStop:
    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    def test_early_stop_on_max_depth_before_malformed_tail(
        self, tmp_path: Path, fmt: str
    ) -> None:
        cfg = ReconciliationConfig(budgets=ResourceBudgets(max_xml_depth=6))
        deep_open = "".join(f"<N{i}>" for i in range(8))
        # Malformed garbage immediately after the depth violation; parser must abort BEFORE it
        malformed_tail = "<<<BROKEN_TAG </UNMATCHED_CLOSER>"
        if fmt == "sgml":
            content = (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + f"<OFX>{deep_open}{malformed_tail}"
            )
        else:
            content = f'<?xml version="1.0" encoding="UTF-8"?><OFX>{deep_open}{malformed_tail}'

        path = tmp_path / f"early_depth_{fmt}.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(ResourceLimitError) as exc_info:
            OfxRecordLoader().load(path, side=Side.LEFT, config=cfg)
        assert exc_info.value.code == "OFX_MAX_DEPTH_EXCEEDED"

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    def test_early_stop_on_max_rows_before_malformed_tail(
        self, tmp_path: Path, fmt: str
    ) -> None:
        cfg = ReconciliationConfig(budgets=ResourceBudgets(max_rows_per_side=2))
        malformed_tail = "<<<UNPARSABLE_GARBAGE_AFTER_3RD_TXN"
        if fmt == "sgml":
            content = (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL<BANKTRANLIST>"
                + "<STMTTRN><DTPOSTED>20260315<TRNAMT>10.00</STMTTRN>"
                + "<STMTTRN><DTPOSTED>20260316<TRNAMT>20.00</STMTTRN>"
                + f"<STMTTRN>{malformed_tail}"
            )
        else:
            content = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF><BANKTRANLIST>"
                "<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT></STMTTRN>"
                "<STMTTRN><DTPOSTED>20260316</DTPOSTED><TRNAMT>20.00</TRNAMT></STMTTRN>"
                f"<STMTTRN>{malformed_tail}"
            )

        path = tmp_path / f"early_rows_{fmt}.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(ResourceLimitError) as exc_info:
            OfxRecordLoader().load(path, side=Side.LEFT, config=cfg)
        assert exc_info.value.code == "ROW_COUNT_LIMIT_EXCEEDED"


class TestOfxAccountScopedIdentity:
    @staticmethod
    def _build_scoped_ofx(
        *,
        fmt: str,
        org: str = "BANCO ALFA",
        fid: str = "341",
        bank_id: str = "0341",
        branch_id: str = "4321",
        acct_id: str = "998877-6",
        acct_type: str = "CHECKING",
        statement_kind: str = "BANK",
        fitid: str | None = "FIT-SENSITIVE-001",
    ) -> str:
        fitid_xml = f"<FITID>{fitid}</FITID>" if fitid is not None else ""
        fitid_sgml = f"<FITID>{fitid}\r\n" if fitid is not None else ""

        if fmt == "xml":
            if statement_kind == "BANK":
                stmt = (
                    "<BANKMSGSRSV1><STMTTRNRS><STMTRS>"
                    "<CURDEF>BRL</CURDEF>"
                    f"<BANKACCTFROM><BANKID>{bank_id}</BANKID>"
                    f"<BRANCHID>{branch_id}</BRANCHID>"
                    f"<ACCTID>{acct_id}</ACCTID>"
                    f"<ACCTTYPE>{acct_type}</ACCTTYPE></BANKACCTFROM>"
                    "<BANKTRANLIST><STMTTRN>"
                    "<DTPOSTED>20260315</DTPOSTED><TRNAMT>-100.00</TRNAMT>"
                    f"{fitid_xml}<NAME>FORNECEDOR</NAME>"
                    "</STMTTRN></BANKTRANLIST>"
                    "</STMTRS></STMTTRNRS></BANKMSGSRSV1>"
                )
            else:
                stmt = (
                    "<CREDITCARDMSGSRSV1><CCSTMTTRNRS><CCSTMTRS>"
                    "<CURDEF>BRL</CURDEF>"
                    f"<CCACCTFROM><ACCTID>{acct_id}</ACCTID></CCACCTFROM>"
                    "<BANKTRANLIST><STMTTRN>"
                    "<DTPOSTED>20260315</DTPOSTED><TRNAMT>-100.00</TRNAMT>"
                    f"{fitid_xml}<NAME>FORNECEDOR</NAME>"
                    "</STMTTRN></BANKTRANLIST>"
                    "</CCSTMTRS></CCSTMTTRNRS></CREDITCARDMSGSRSV1>"
                )
            return (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX>"
                f"<SIGNONMSGSRSV1><SONRS><FI><ORG>{org}</ORG><FID>{fid}</FID></FI>"
                "</SONRS></SIGNONMSGSRSV1>"
                f"{stmt}"
                "</OFX>"
            )

        if statement_kind == "BANK":
            stmt_sgml = (
                "<BANKMSGSRSV1><STMTTRNRS><STMTRS>\r\n"
                "<CURDEF>BRL\r\n"
                "<BANKACCTFROM>\r\n"
                f"<BANKID>{bank_id}\r\n"
                f"<BRANCHID>{branch_id}\r\n"
                f"<ACCTID>{acct_id}\r\n"
                f"<ACCTTYPE>{acct_type}\r\n"
                "</BANKACCTFROM>\r\n"
                "<BANKTRANLIST><STMTTRN>\r\n"
                "<DTPOSTED>20260315\r\n<TRNAMT>-100.00\r\n"
                f"{fitid_sgml}<NAME>FORNECEDOR\r\n"
                "</STMTTRN></BANKTRANLIST>\r\n"
                "</STMTRS></STMTTRNRS></BANKMSGSRSV1>"
            )
        else:
            stmt_sgml = (
                "<CREDITCARDMSGSRSV1><CCSTMTTRNRS><CCSTMTRS>\r\n"
                "<CURDEF>BRL\r\n"
                f"<CCACCTFROM><ACCTID>{acct_id}</CCACCTFROM>\r\n"
                "<BANKTRANLIST><STMTTRN>\r\n"
                "<DTPOSTED>20260315\r\n<TRNAMT>-100.00\r\n"
                f"{fitid_sgml}<NAME>FORNECEDOR\r\n"
                "</STMTTRN></BANKTRANLIST>\r\n"
                "</CCSTMTRS></CCSTMTTRNRS></CREDITCARDMSGSRSV1>"
            )
        return (
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX>"
            + f"<SIGNONMSGSRSV1><SONRS><FI><ORG>{org}\r\n<FID>{fid}\r\n</FI>"
            + "</SONRS></SIGNONMSGSRSV1>"
            + stmt_sgml
            + "</OFX>"
        )

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    def test_changing_acctid_bankid_fi_or_statement_type_changes_all_identities(
        self, tmp_path: Path, fmt: str
    ) -> None:
        cfg = ReconciliationConfig()
        loader = OfxRecordLoader()

        def _load(name: str, **kwargs: str) -> tuple[str | None, str, str]:
            p = tmp_path / f"{name}_{fmt}.ofx"
            p.write_text(self._build_scoped_ofx(fmt=fmt, **kwargs), encoding="utf-8")
            rec = loader.load(p, side=Side.LEFT, config=cfg).records[0]
            assert rec.provenance is not None
            return rec.strong_key, rec.record_id, rec.provenance.raw_fingerprint_sha256

        base = _load("base")
        diff_acct = _load("diff_acct", acct_id="112233-4")
        diff_bank = _load("diff_bank", bank_id="0237")
        diff_org = _load("diff_org", org="BANCO BETA")
        diff_fid = _load("diff_fid", fid="237")
        diff_cc = _load("diff_cc", statement_kind="CREDITCARD")

        for variant in (diff_acct, diff_bank, diff_org, diff_fid, diff_cc):
            assert variant[0] != base[0]  # strong_key
            assert variant[1] != base[1]  # record_id
            assert variant[2] != base[2]  # raw_fingerprint_sha256

        # Even without FITID / with use_fitid_as_strong_key=False, changing ACCTID
        # changes record_id and raw_fingerprint_sha256
        loader_no_fitid = OfxRecordLoader(OfxLoadOptions(use_fitid_as_strong_key=False))
        p_a = tmp_path / f"nofitid_a_{fmt}.ofx"
        p_b = tmp_path / f"nofitid_b_{fmt}.ofx"
        p_a.write_text(
            self._build_scoped_ofx(fmt=fmt, acct_id="ACC-A", fitid=None),
            encoding="utf-8",
        )
        p_b.write_text(
            self._build_scoped_ofx(fmt=fmt, acct_id="ACC-B", fitid=None),
            encoding="utf-8",
        )
        rec_a = loader_no_fitid.load(p_a, side=Side.LEFT, config=cfg).records[0]
        rec_b = loader_no_fitid.load(p_b, side=Side.LEFT, config=cfg).records[0]
        assert rec_a.strong_key is None
        assert rec_b.strong_key is None
        assert rec_a.record_id != rec_b.record_id
        assert rec_a.provenance is not None and rec_b.provenance is not None
        assert rec_a.provenance.raw_fingerprint_sha256 != rec_b.provenance.raw_fingerprint_sha256

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    def test_raw_account_and_fitid_values_never_leak_and_reimport_is_stable(
        self, tmp_path: Path, fmt: str
    ) -> None:
        sentinel_acct = "99887766-5"
        sentinel_bank = "0341"
        sentinel_branch = "4321"
        sentinel_org = "BANCO_SENSIVEL_XYZ"
        sentinel_fitid = "FITID-CPF-12345678901"

        p1 = tmp_path / f"reimport_1_{fmt}.ofx"
        p2 = tmp_path / f"reimport_2_{fmt}.ofx"
        text = self._build_scoped_ofx(
            fmt=fmt,
            org=sentinel_org,
            fid="9999",
            bank_id=sentinel_bank,
            branch_id=sentinel_branch,
            acct_id=sentinel_acct,
            fitid=sentinel_fitid,
        )
        p1.write_text(text, encoding="utf-8")
        p2.write_text(text, encoding="utf-8")

        cfg = ReconciliationConfig()
        r1 = OfxRecordLoader().load(p1, side=Side.LEFT, config=cfg).records[0]
        r2 = OfxRecordLoader().load(p2, side=Side.LEFT, config=cfg).records[0]

        assert r1.strong_key == r2.strong_key
        assert r1.record_id == r2.record_id
        assert r1.provenance is not None and r2.provenance is not None
        assert r1.provenance.raw_fingerprint_sha256 == r2.provenance.raw_fingerprint_sha256
        assert r1.strong_key is not None
        assert _SCOPED_STRONG_KEY_RE.match(r1.strong_key)

        exposed_surfaces = f"{r1.strong_key} {r1.record_id} {r1.provenance.raw_fingerprint_sha256}"
        for sentinel in (
            sentinel_acct,
            sentinel_bank,
            sentinel_branch,
            sentinel_org,
            sentinel_fitid,
        ):
            assert sentinel not in exposed_surfaces

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    def test_duplicate_account_fields_rejected_without_leaking_values(
        self, tmp_path: Path, fmt: str
    ) -> None:
        acct_a = "ACCT-SECRET-1111"
        acct_b = "ACCT-SECRET-2222"
        if fmt == "sgml":
            content = (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL"
                + f"<BANKACCTFROM><BANKID>0341<ACCTID>{acct_a}<ACCTID>{acct_b}</BANKACCTFROM>"
                + "<BANKTRANLIST><STMTTRN><DTPOSTED>20260315<TRNAMT>10.00</STMTTRN></BANKTRANLIST>"
                + "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        else:
            content = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>"
                f"<BANKACCTFROM><BANKID>0341</BANKID><ACCTID>{acct_a}</ACCTID>"
                f"<ACCTID>{acct_b}</ACCTID></BANKACCTFROM>"
                "<BANKTRANLIST><STMTTRN><DTPOSTED>20260315</DTPOSTED>"
                "<TRNAMT>10.00</TRNAMT></STMTTRN></BANKTRANLIST>"
                "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )
        path = tmp_path / f"dup_acct_{fmt}.ofx"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_info:
            OfxRecordLoader().load(path, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_info.value.code == "OFX_DUPLICATE_ACCOUNT_FIELD"
        assert acct_a not in str(exc_info.value)
        assert acct_b not in str(exc_info.value)

    def test_reimport_with_permuted_transactions_preserves_scoped_identities(
        self, tmp_path: Path
    ) -> None:
        t1 = (
            "<STMTTRN><DTPOSTED>20260315</DTPOSTED>"
            "<TRNAMT>-10.00</TRNAMT><FITID>K1</FITID></STMTTRN>"
        )
        t2 = (
            "<STMTTRN><DTPOSTED>20260316</DTPOSTED>"
            "<TRNAMT>-20.00</TRNAMT><FITID>K2</FITID></STMTTRN>"
        )
        tpl = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<OFX><SIGNONMSGSRSV1><SONRS><FI><ORG>BANCO</ORG><FID>1</FID></FI></SONRS></SIGNONMSGSRSV1>"
            "<BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>"
            "<BANKACCTFROM><BANKID>0001</BANKID><ACCTID>55555</ACCTID></BANKACCTFROM>"
            "<BANKTRANLIST>{body}</BANKTRANLIST>"
            "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
        )
        p1 = tmp_path / "perm1.ofx"
        p2 = tmp_path / "perm2.ofx"
        p1.write_text(tpl.format(body=t1 + t2), encoding="utf-8")
        p2.write_text(tpl.format(body=t2 + t1), encoding="utf-8")

        cfg = ReconciliationConfig()
        out1 = OfxRecordLoader().load(p1, side=Side.LEFT, config=cfg)
        out2 = OfxRecordLoader().load(p2, side=Side.LEFT, config=cfg)

        sig1 = sorted(
            (r.record_id, r.strong_key, r.provenance.raw_fingerprint_sha256)
            for r in out1.records
            if r.provenance is not None
        )
        sig2 = sorted(
            (r.record_id, r.strong_key, r.provenance.raw_fingerprint_sha256)
            for r in out2.records
            if r.provenance is not None
        )
        assert len(sig1) == 2
        assert sig1 == sig2

    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    @pytest.mark.parametrize("acct_mode", ["missing_block", "missing_acctid", "blank_acctid"])
    def test_missing_or_blank_acctid_keeps_strong_key_none_and_preserves_tie_in_pipeline(
        self, tmp_path: Path, fmt: str, acct_mode: str
    ) -> None:
        def _build_doc(txns: list[tuple[str, str]]) -> str:
            if fmt == "xml":
                if acct_mode == "missing_block":
                    acct_xml = ""
                elif acct_mode == "missing_acctid":
                    acct_xml = "<BANKACCTFROM><BANKID>0341</BANKID></BANKACCTFROM>"
                else:
                    acct_xml = (
                        "<BANKACCTFROM><BANKID>0341</BANKID>"
                        "<ACCTID>   </ACCTID></BANKACCTFROM>"
                    )
                body = "".join(
                    "<STMTTRN>"
                    f"<DTPOSTED>20260315</DTPOSTED><TRNAMT>{amt}</TRNAMT>"
                    f"<FITID>{fitid}</FITID><NAME>PIX</NAME>"
                    "</STMTTRN>"
                    for amt, fitid in txns
                )
                return (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
                    f"<CURDEF>BRL</CURDEF>{acct_xml}"
                    f"<BANKTRANLIST>{body}</BANKTRANLIST>"
                    "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
                )

            if acct_mode == "missing_block":
                acct_sgml = ""
            elif acct_mode == "missing_acctid":
                acct_sgml = "<BANKACCTFROM><BANKID>0341\r\n</BANKACCTFROM>"
            else:
                acct_sgml = "<BANKACCTFROM><BANKID>0341\r\n<ACCTID>   </ACCTID></BANKACCTFROM>"
            body_sgml = "".join(
                "<STMTTRN>"
                f"<DTPOSTED>20260315\r\n<TRNAMT>{amt}\r\n"
                f"<FITID>{fitid}\r\n<NAME>PIX\r\n"
                "</STMTTRN>"
                for amt, fitid in txns
            )
            return (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL\r\n"
                + acct_sgml
                + f"<BANKTRANLIST>{body_sgml}</BANKTRANLIST>"
                + "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )

        left_path = tmp_path / f"left_no_acct_{fmt}_{acct_mode}.ofx"
        right_path = tmp_path / f"right_no_acct_{fmt}_{acct_mode}.ofx"
        left_path.write_text(_build_doc([("100.00", "A"), ("100.00", "B")]), encoding="utf-8")
        right_path.write_text(_build_doc([("100.00", "A")]), encoding="utf-8")

        cfg = ReconciliationConfig()
        loader = OfxRecordLoader(OfxLoadOptions(use_fitid_as_strong_key=True))
        left_out = loader.load(left_path, side=Side.LEFT, config=cfg)
        right_out = loader.load(right_path, side=Side.RIGHT, config=cfg)

        assert len(left_out.records) == 2
        assert len(right_out.records) == 1
        for rec in (*left_out.records, *right_out.records):
            assert rec.strong_key is None
            assert rec.record_id
            assert rec.provenance is not None
            assert len(rec.provenance.raw_fingerprint_sha256) == 64

        result = global_pipeline().run(left_out.records, right_out.records, cfg)
        assert len(result.confirmed) == 0
        assert len(result.ambiguous) == 1
        assert result.ambiguous[0].kind is AmbiguityKind.TIE_WITHIN_EPSILON


class TestOfxXmlNestedElementsInScalars:
    @pytest.mark.parametrize("strict", [True, False])
    @pytest.mark.parametrize(
        ("label", "xml_doc", "expected_field"),
        [
            (
                "nested_curdef",
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
                "<CURDEF><CODE>USD</CODE></CURDEF>"
                "<BANKTRANLIST><STMTTRN>"
                "<DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>"
                "</STMTTRN></BANKTRANLIST>"
                "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
                "CURDEF",
            ),
            (
                "nested_acctid",
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>"
                "<CURDEF>BRL</CURDEF>"
                "<BANKACCTFROM><BANKID>0341</BANKID>"
                "<ACCTID><NUM>12345</NUM></ACCTID></BANKACCTFROM>"
                "<BANKTRANLIST><STMTTRN>"
                "<DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>"
                "</STMTTRN></BANKTRANLIST>"
                "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
                "ACCTID",
            ),
            (
                "nested_fi_org",
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<OFX><SIGNONMSGSRSV1><SONRS>"
                "<FI><ORG><NAME>BANCO</NAME></ORG><FID>1</FID></FI>"
                "</SONRS></SIGNONMSGSRSV1>"
                "<BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>"
                "<BANKTRANLIST><STMTTRN>"
                "<DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>"
                "</STMTTRN></BANKTRANLIST>"
                "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
                "ORG",
            ),
        ],
    )
    def test_nested_element_in_header_or_account_scalar_rejected_both_modes(
        self,
        tmp_path: Path,
        strict: bool,
        label: str,
        xml_doc: str,
        expected_field: str,
    ) -> None:
        path = tmp_path / f"{label}_{strict}.ofx"
        path.write_text(xml_doc, encoding="utf-8")

        with pytest.raises(InputSecurityError) as exc_info:
            OfxRecordLoader(
                OfxLoadOptions(default_currency=_BRL, strict=strict)
            ).load(path, side=Side.LEFT, config=ReconciliationConfig())
        assert exc_info.value.code == "OFX_MALFORMED_STRUCTURE"
        assert exc_info.value.safe_context.get("field") == expected_field

    @pytest.mark.parametrize(
        ("label", "bad_txn_xml", "expected_field"),
        [
            (
                "dup_nested_trnamt",
                "<STMTTRN><DTPOSTED>20260315</DTPOSTED>"
                "<TRNAMT>10.00</TRNAMT><TRNAMT><VALUE>20.00</VALUE></TRNAMT></STMTTRN>",
                "TRNAMT",
            ),
            (
                "single_nested_trnamt",
                "<STMTTRN><DTPOSTED>20260315</DTPOSTED>"
                "<TRNAMT><VALUE>20.00</VALUE></TRNAMT></STMTTRN>",
                "TRNAMT",
            ),
            (
                "nested_dtposted",
                "<STMTTRN><DTPOSTED><DAY>20260315</DAY></DTPOSTED>"
                "<TRNAMT>10.00</TRNAMT></STMTTRN>",
                "DTPOSTED",
            ),
            (
                "nested_cursym",
                "<STMTTRN><DTPOSTED>20260315</DTPOSTED><TRNAMT>10.00</TRNAMT>"
                "<CURRENCY><CURSYM><ISO>USD</ISO></CURSYM></CURRENCY></STMTTRN>",
                "CURSYM",
            ),
        ],
    )
    def test_nested_element_in_stmttrn_scalar_rejected_strict_and_quarantined_permissive(
        self,
        tmp_path: Path,
        label: str,
        bad_txn_xml: str,
        expected_field: str,
    ) -> None:
        xml_doc = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF><BANKTRANLIST>"
            f"{bad_txn_xml}"
            "<STMTTRN><DTPOSTED>20260316</DTPOSTED><TRNAMT>50.00</TRNAMT></STMTTRN>"
            "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
        )
        path = tmp_path / f"{label}.ofx"
        path.write_text(xml_doc, encoding="utf-8")

        # Strict mode rejects with OFX_MALFORMED_STRUCTURE
        with pytest.raises(InputSecurityError) as exc_strict:
            OfxRecordLoader(OfxLoadOptions(strict=True)).load(
                path, side=Side.LEFT, config=ReconciliationConfig()
            )
        assert exc_strict.value.code == "OFX_MALFORMED_STRUCTURE"
        assert exc_strict.value.safe_context.get("field") == expected_field

        # Permissive mode quarantines the bad txn (never accepts 10.00) and keeps valid neighbor
        out_perm = OfxRecordLoader(OfxLoadOptions(strict=False)).load(
            path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert len(out_perm.records) == 1
        assert out_perm.records[0].money.amount_minor == 5_000
        assert len(out_perm.quarantined) == 1
        q = out_perm.quarantined[0]
        assert q.row_number == 1
        assert q.error_code == "OFX_MALFORMED_STRUCTURE"
        assert q.field_name == expected_field

    def test_legitimate_nested_currency_and_origcurrency_preserved_in_xml(
        self, tmp_path: Path
    ) -> None:
        xml_doc = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<OFX><SIGNONMSGSRSV1><SONRS>"
            "<FI><ORG>BANCO</ORG><FID>1</FID></FI></SONRS></SIGNONMSGSRSV1>"
            "<BANKMSGSRSV1><STMTTRNRS><STMTRS>"
            "<CURDEF>USD</CURDEF>"
            "<BANKACCTFROM><BANKID>0001</BANKID><ACCTID>7788</ACCTID></BANKACCTFROM>"
            "<BANKTRANLIST><STMTTRN>"
            "<DTPOSTED>20260315</DTPOSTED><TRNAMT>125.00</TRNAMT><FITID>FX-1</FITID>"
            "<CURRENCY><CURSYM>USD</CURSYM><CURRATE>1.0</CURRATE></CURRENCY>"
            "<ORIGCURRENCY><CURSYM>EUR</CURSYM><CURRATE>1.1</CURRATE></ORIGCURRENCY>"
            "</STMTTRN></BANKTRANLIST>"
            "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
        )
        path = tmp_path / "legit_nested.ofx"
        path.write_text(xml_doc, encoding="utf-8")

        out = OfxRecordLoader(OfxLoadOptions(strict=True)).load(
            path, side=Side.LEFT, config=ReconciliationConfig()
        )
        assert out.quarantined == ()
        assert len(out.records) == 1
        rec = out.records[0]
        assert rec.money.currency == _USD
        assert rec.money.amount_minor == 12_500
        assert rec.strong_key is not None
        assert _SCOPED_STRONG_KEY_RE.match(rec.strong_key)


class TestOfxRepeatedAndPlaceholderFitid:
    @pytest.mark.parametrize("fmt", ["sgml", "xml"])
    def test_repeated_and_placeholder_fitids_not_promoted_while_unique_valid_preserved(
        self, tmp_path: Path, fmt: str
    ) -> None:
        txns = [
            ("100.00", "000000", "REP ZERO 1"),
            ("200.00", "000000", "REP ZERO 2"),
            ("300.00", "0", "SHORT ZERO 1"),
            ("400.00", "0", "SHORT ZERO 2"),
            ("500.00", "DUP-NONZERO", "DUP 1"),
            ("600.00", "DUP-NONZERO", "DUP 2"),
            ("700.00", "0000", "SINGLE ZEROS"),
            ("800.00", "N/A", "PLACEHOLDER NA SLASH"),
            ("900.00", "na", "PLACEHOLDER NA LOWER"),
            ("1000.00", "None", "PLACEHOLDER NONE"),
            ("1100.00", "NULL", "PLACEHOLDER NULL"),
            ("1200.00", "-", "PLACEHOLDER DASH"),
            ("1300.00", "VALID-001", "UNIQUE VALID 1"),
            ("1400.00", "VALID-002", "UNIQUE VALID 2"),
        ]

        def _render(items: list[tuple[str, str, str]]) -> str:
            if fmt == "xml":
                body = "".join(
                    f"<STMTTRN><DTPOSTED>20260504</DTPOSTED><TRNAMT>{amt}</TRNAMT>"
                    f"<FITID>{fid}</FITID><MEMO>{memo}</MEMO></STMTTRN>"
                    for amt, fid, memo in items
                )
                return (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>"
                    "<BANKACCTFROM><BANKID>001</BANKID><ACCTID>12345678-9</ACCTID></BANKACCTFROM>"
                    f"<BANKTRANLIST>{body}</BANKTRANLIST>"
                    "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
                )
            body = "".join(
                f"<STMTTRN>\r\n<DTPOSTED>20260504\r\n<TRNAMT>{amt}\r\n"
                f"<FITID>{fid}\r\n<MEMO>{memo}\r\n</STMTTRN>\r\n"
                for amt, fid, memo in items
            )
            return (
                _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
                + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL\r\n"
                + "<BANKACCTFROM><BANKID>001\r\n<ACCTID>12345678-9\r\n</BANKACCTFROM>\r\n"
                + f"<BANKTRANLIST>\r\n{body}</BANKTRANLIST>\r\n"
                + "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
            )

        p1 = tmp_path / f"fitids_{fmt}_1.ofx"
        p2 = tmp_path / f"fitids_{fmt}_2.ofx"
        p1.write_text(_render(txns), encoding="utf-8")
        p2.write_text(_render(list(reversed(txns))), encoding="utf-8")

        loader = OfxRecordLoader(OfxLoadOptions(use_fitid_as_strong_key=True))
        cfg = ReconciliationConfig()
        out1 = loader.load(p1, side=Side.LEFT, config=cfg)
        out2 = loader.load(p2, side=Side.LEFT, config=cfg)

        assert out1.quarantined == ()
        assert len(out1.records) == len(txns)
        assert sorted(r.record_id for r in out1.records) == sorted(
            r.record_id for r in out2.records
        )

        by_amount = {r.money.amount_minor: r for r in out1.records}
        for amt_minor in (130_000, 140_000):
            rec = by_amount[amt_minor]
            assert rec.strong_key is not None
            assert _SCOPED_STRONG_KEY_RE.match(rec.strong_key)
        assert by_amount[130_000].strong_key != by_amount[140_000].strong_key

        for amt_minor in (
            10_000,
            20_000,
            30_000,
            40_000,
            50_000,
            60_000,
            70_000,
            80_000,
            90_000,
            100_000,
            110_000,
            120_000,
        ):
            rec = by_amount[amt_minor]
            assert rec.strong_key is None
            assert rec.record_id.startswith("left-")
            assert rec.provenance is not None
            assert len(rec.provenance.raw_fingerprint_sha256) == 64

    def test_repeated_fitid_in_bb_style_ofx_reconciles_without_strong_key_conflict(
        self, tmp_path: Path
    ) -> None:
        ofx_path = tmp_path / "bb_repeated.ofx"
        ofx_path.write_text(
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL\r\n"
            + "<BANKACCTFROM><BANKID>001\r\n<ACCTID>12345678-9\r\n</BANKACCTFROM>\r\n"
            + "<BANKTRANLIST>\r\n"
            + "<STMTTRN><DTPOSTED>20260504<TRNAMT>1250.00<FITID>000000<MEMO>PIX A</STMTTRN>\r\n"
            + "<STMTTRN><DTPOSTED>20260504<TRNAMT>-350.45<FITID>0<MEMO>BOL B</STMTTRN>\r\n"
            + "<STMTTRN><DTPOSTED>20260506<TRNAMT>2400.00<FITID>000000<MEMO>TED C</STMTTRN>\r\n"
            + "<STMTTRN><DTPOSTED>20260508<TRNAMT>540.30<FITID>0<MEMO>PIX D</STMTTRN>\r\n"
            + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
            encoding="utf-8",
        )
        other_ofx = tmp_path / "counterpart.ofx"
        other_ofx.write_text(
            _ofx_v1_header(encoding="UTF-8", charset="UTF-8")
            + "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL\r\n"
            + "<BANKACCTFROM><BANKID>001\r\n<ACCTID>12345678-9\r\n</BANKACCTFROM>\r\n"
            + "<BANKTRANLIST>\r\n"
            + "<STMTTRN><DTPOSTED>20260504<TRNAMT>1250.00<MEMO>PIX A</STMTTRN>\r\n"
            + "<STMTTRN><DTPOSTED>20260504<TRNAMT>-350.45<MEMO>BOL B</STMTTRN>\r\n"
            + "<STMTTRN><DTPOSTED>20260506<TRNAMT>2400.00<MEMO>TED C</STMTTRN>\r\n"
            + "<STMTTRN><DTPOSTED>20260508<TRNAMT>540.30<MEMO>PIX D</STMTTRN>\r\n"
            + "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
            encoding="utf-8",
        )
        cfg = ReconciliationConfig()
        loader = OfxRecordLoader(OfxLoadOptions(use_fitid_as_strong_key=True))
        left_out = loader.load(ofx_path, side=Side.LEFT, config=cfg)
        right_out = loader.load(other_ofx, side=Side.RIGHT, config=cfg)

        assert all(r.strong_key is None for r in left_out.records)
        result = global_pipeline().run(left_out.records, right_out.records, cfg)
        assert result.metrics.confirmed_groups == 4
        assert result.metrics.ambiguous_cases == 0
        assert not any(c.kind is AmbiguityKind.STRONG_KEY_CONFLICT for c in result.ambiguous)
        assert result.metrics.left_unmatched == 0
        assert result.metrics.right_unmatched == 0
