"""Unit and property-based tests for `lastro.io.normalizer`."""

from __future__ import annotations

import ast
import sys
from datetime import date, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from lastro.domain.config import ReconciliationConfig
from lastro.domain.errors import ConfigurationError, CurrencyMismatchError, InputSecurityError
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, Side
from lastro.io.normalizer import (
    DateFormatMode,
    DecimalConvention,
    DefaultRecordNormalizer,
    build_raw_fingerprint,
    build_record_id,
    default_decimal_places,
    normalize_description,
    normalize_optional_identifier,
    parse_date,
    parse_money,
    resolve_timezone,
)
from lastro.ports.ingestion import RecordNormalizer

BRL = CurrencyCode("BRL")
USD = CurrencyCode("USD")
EUR = CurrencyCode("EUR")
JPY = CurrencyCode("JPY")
KWD = CurrencyCode("KWD")


def _format_grouped(amount_minor: int, *, thousands_sep: str, decimal_sep: str) -> str:
    sign = "-" if amount_minor < 0 else ""
    abs_val = abs(amount_minor)
    whole, frac = divmod(abs_val, 100)
    whole_str = f"{whole:,}".replace(",", thousands_sep)
    return f"{sign}{whole_str}{decimal_sep}{frac:02d}"


class TestIoStdlibDiscipline:
    def test_io_package_uses_only_python_stdlib(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        io_dir = repo_root / "src" / "lastro" / "io"
        allowed_roots = set(sys.stdlib_module_names) | {"lastro"}

        violations: list[str] = []
        for py_file in sorted(io_dir.glob("*.py")):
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


class TestParseMoney:
    @pytest.mark.parametrize(
        ("raw", "expected_minor"),
        [
            ("1.234,56", 123_456),
            ("0,00", 0),
            ("(0,00)", 0),
            ("10,5", 1_050),
            ("1.000.000,05", 100_000_005),
            ("-450,00", -45_000),
            ("+450,00", 45_000),
            ("\u2212450,00", -45_000),
            ("(450,00)", -45_000),
            ("450,00-", -45_000),
            ("450,00+", 45_000),
            ("450,00 -", -45_000),
            ("R$ 10,50", 1_050),
            ("R$\u00a01.234,56", 123_456),
            ("-R$ 10,50", -1_050),
            ("R$ -10,50", -1_050),
            ("(R$ 10,50)", -1_050),
            ("R$ (10,50)", -1_050),
            ("10,50 BRL", 1_050),
            ("BRL 10,50", 1_050),
            ("100,00- BRL", -10_000),
            ("100,00 BRL-", -10_000),
            ("100,00 BRL+", 10_000),
            ("100,00 D", -10_000),
            ("100,00 C", 10_000),
            ("100,00D", -10_000),
            ("100,00C", 10_000),
            ("100,00 DEB", -10_000),
            ("100,00 CRED", 10_000),
            ("100,00 DÉBITO", -10_000),
            ("100,00 CRÉDITO", 10_000),
            ("R$ 100,00 D", -10_000),
            ("1.234", 123_400),
        ],
    )
    def test_br_formats(self, raw: str, expected_minor: int) -> None:
        result = parse_money(raw, currency=BRL, convention=DecimalConvention.BR)
        assert result == Money(expected_minor, BRL)
        assert type(result.amount_minor) is int

    @pytest.mark.parametrize(
        ("raw", "expected_minor"),
        [
            ("1,234.56", 123_456),
            ("-10.50", -1_050),
            ("+10.50", 1_050),
            ("(1,234.56)", -123_456),
            ("1,234.56-", -123_456),
            ("$1,234.56", 123_456),
            ("US$ 99.99", 9_999),
            ("USD 1,234.56", 123_456),
            ("1,234.56 USD", 123_456),
            ("1,234", 123_400),
        ],
    )
    def test_us_formats(self, raw: str, expected_minor: int) -> None:
        result = parse_money(raw, currency=USD, convention=DecimalConvention.US)
        assert result == Money(expected_minor, USD)

    def test_iso_format_strict(self) -> None:
        assert parse_money("1234.56", currency=USD, convention=DecimalConvention.ISO) == Money(
            123_456, USD
        )
        assert parse_money("-1234", currency=USD, convention=DecimalConvention.ISO) == Money(
            -123_400, USD
        )
        with pytest.raises(InputSecurityError) as exc_info:
            parse_money("1,234.56", currency=USD, convention=DecimalConvention.ISO)
        assert exc_info.value.code == "INVALID_AMOUNT_FORMAT"

    def test_auto_mode_accepts_unambiguous_and_rejects_ambiguous(self) -> None:
        assert parse_money("1.234,56", currency=BRL, convention=DecimalConvention.AUTO) == Money(
            123_456, BRL
        )
        assert parse_money("1,234.56", currency=USD, convention=DecimalConvention.AUTO) == Money(
            123_456, USD
        )
        assert parse_money("1234.56", currency=USD, convention=DecimalConvention.AUTO) == Money(
            123_456, USD
        )
        assert parse_money("1234,56", currency=BRL, convention=DecimalConvention.AUTO) == Money(
            123_456, BRL
        )
        assert parse_money("1234", currency=BRL, convention=DecimalConvention.AUTO) == Money(
            123_400, BRL
        )

        for ambiguous in ("1.234", "1,234", "10.000", "10,000", "1.234.567", "1,234,567"):
            with pytest.raises(InputSecurityError) as exc_info:
                parse_money(ambiguous, currency=BRL, convention=DecimalConvention.AUTO)
            assert exc_info.value.code == "AMBIGUOUS_AMOUNT_FORMAT"

    @pytest.mark.parametrize(
        "conflicting",
        [
            "(-450,00)",
            "(+450,00)",
            "(450,00-)",
            "(450,00)-",
            "(450,00) D",
            "(450,00) C",
            "-450,00 C",
            "-450,00 D",
            "+450,00 C",
            "+450,00 D",
            "+450,00-",
            "-450,00-",
            "--450,00",
            "+-450,00",
            "((450,00))",
            "450,00- D",
            "-100,00 BRL-",
            "(100,00) BRL-",
            "+100,00 BRL-",
            "100,00- BRL-",
        ],
    )
    def test_rejects_conflicting_signs(self, conflicting: str) -> None:
        with pytest.raises(InputSecurityError) as exc_info:
            parse_money(conflicting, currency=BRL, convention=DecimalConvention.BR)
        assert exc_info.value.code == "CONFLICTING_AMOUNT_SIGN"

    def test_external_dc_marker_and_conflict(self) -> None:
        assert parse_money(
            "450,00",
            currency=BRL,
            convention=DecimalConvention.BR,
            external_dc_marker="D",
        ) == Money(-45_000, BRL)
        assert parse_money(
            "450,00",
            currency=BRL,
            convention=DecimalConvention.BR,
            external_dc_marker="C",
        ) == Money(45_000, BRL)
        with pytest.raises(InputSecurityError) as exc_info:
            parse_money(
                "-450,00",
                currency=BRL,
                convention=DecimalConvention.BR,
                external_dc_marker="C",
            )
        assert exc_info.value.code == "CONFLICTING_AMOUNT_SIGN"

    def test_rejects_excess_decimals_special_literals_control_chars_and_scientific(self) -> None:
        for excess in ("10,555", "10,001", "10,0000"):
            with pytest.raises(InputSecurityError) as exc_info:
                parse_money(excess, currency=BRL, convention=DecimalConvention.BR)
            assert exc_info.value.code == "EXCESS_DECIMAL_PLACES"

        for bad in (
            "NaN",
            "-NaN",
            "Infinity",
            "-Infinity",
            "inf",
            "1e5",
            "1E-2",
            "1.5e2",
            "12.34,56",
            "1234.56",
            ",50",
            "100,",
            "abc",
        ):
            with pytest.raises(InputSecurityError):
                parse_money(bad, currency=BRL, convention=DecimalConvention.BR)

        with pytest.raises(InputSecurityError) as empty_exc:
            parse_money("   ", currency=BRL, convention=DecimalConvention.BR)
        assert empty_exc.value.code == "EMPTY_AMOUNT"

        with pytest.raises(InputSecurityError) as ctrl_exc:
            parse_money("10,00\n", currency=BRL, convention=DecimalConvention.BR)
        assert ctrl_exc.value.code == "CONTROL_CHAR_IN_AMOUNT"

        with pytest.raises(TypeError):
            parse_money(10.50, currency=BRL)  # type: ignore[arg-type]

    def test_currency_symbol_conflict_and_policy_flags(self) -> None:
        for raw, expected in (
            ("USD 100.00", BRL),
            ("R$ 100,00", USD),
            ("€ 100,00", BRL),
            ("$ 100.00", BRL),
            ("100.00 EUR", USD),
        ):
            with pytest.raises(CurrencyMismatchError) as exc_info:
                parse_money(raw, currency=expected, convention=DecimalConvention.AUTO)
            assert exc_info.value.code == "CURRENCY_SYMBOL_MISMATCH"

        with pytest.raises(InputSecurityError) as sym_exc:
            parse_money(
                "R$ 100,00",
                currency=BRL,
                convention=DecimalConvention.BR,
                allow_currency_symbol=False,
            )
        assert sym_exc.value.code == "CURRENCY_SYMBOL_NOT_ALLOWED"

        with pytest.raises(InputSecurityError) as dc_exc:
            parse_money(
                "100,00 D",
                currency=BRL,
                convention=DecimalConvention.BR,
                allow_dc_markers=False,
            )
        assert dc_exc.value.code == "DC_MARKER_NOT_ALLOWED"

    def test_zero_and_three_decimal_currencies(self) -> None:
        assert default_decimal_places(JPY) == 0
        assert default_decimal_places(KWD) == 3
        assert default_decimal_places(BRL) == 2

        assert parse_money("1500", currency=JPY, convention=DecimalConvention.ISO) == Money(
            1500, JPY
        )
        with pytest.raises(InputSecurityError) as exc_info:
            parse_money("1500.50", currency=JPY, convention=DecimalConvention.ISO)
        assert exc_info.value.code == "EXCESS_DECIMAL_PLACES"

        assert parse_money("12.345", currency=KWD, convention=DecimalConvention.ISO) == Money(
            12_345, KWD
        )

    def test_error_never_leaks_raw_payload(self) -> None:
        sensitive_payload = "CPF 123.456.789-01 alice@example.com 99999999"
        with pytest.raises(InputSecurityError) as exc_info:
            parse_money(sensitive_payload, currency=BRL, convention=DecimalConvention.BR)
        err = exc_info.value
        for text in (err.message, str(err), repr(err), repr(err.safe_context)):
            assert "123.456.789-01" not in text
            assert "alice@example.com" not in text
            assert "99999999" not in text

    def test_rejects_huge_and_overlong_monetary_amounts_without_leaking_digits(self) -> None:
        huge = "9" * 5_000
        with pytest.raises(InputSecurityError) as huge_exc:
            parse_money(huge, currency=BRL, convention=DecimalConvention.ISO)
        assert huge_exc.value.code == "AMOUNT_OUT_OF_RANGE"
        for text in (
            huge_exc.value.message,
            str(huge_exc.value),
            repr(huge_exc.value),
            repr(huge_exc.value.safe_context),
        ):
            assert "99999999" not in text

        over_digits = "9" * 31
        with pytest.raises(InputSecurityError) as digits_exc:
            parse_money(over_digits, currency=BRL, convention=DecimalConvention.ISO)
        assert digits_exc.value.code == "AMOUNT_OUT_OF_RANGE"
        assert "99999999" not in str(digits_exc.value)

        # Exact boundary of 30 integer digits remains supported
        max_ok = parse_money("9" * 30, currency=BRL, convention=DecimalConvention.ISO)
        assert max_ok == Money(int("9" * 30) * 100, BRL)

    @given(st.integers(min_value=-10**15, max_value=10**15))
    def test_hypothesis_roundtrip_br(self, amount_minor: int) -> None:
        formatted = _format_grouped(amount_minor, thousands_sep=".", decimal_sep=",")
        parsed = parse_money(formatted, currency=BRL, convention=DecimalConvention.BR)
        assert parsed == Money(amount_minor, BRL)

    @given(st.integers(min_value=-10**15, max_value=10**15))
    def test_hypothesis_roundtrip_us(self, amount_minor: int) -> None:
        formatted = _format_grouped(amount_minor, thousands_sep=",", decimal_sep=".")
        parsed = parse_money(formatted, currency=USD, convention=DecimalConvention.US)
        assert parsed == Money(amount_minor, USD)

    @given(st.integers(min_value=-10**15, max_value=10**15))
    def test_hypothesis_roundtrip_iso(self, amount_minor: int) -> None:
        sign = "-" if amount_minor < 0 else ""
        whole, frac = divmod(abs(amount_minor), 100)
        formatted = f"{sign}{whole}.{frac:02d}"
        parsed = parse_money(formatted, currency=USD, convention=DecimalConvention.ISO)
        assert parsed == Money(amount_minor, USD)


class TestParseDateAndTimezone:
    def test_iso_br_us_and_custom_formats(self) -> None:
        assert parse_date("2026-03-15", mode=DateFormatMode.ISO) == date(2026, 3, 15)
        assert parse_date("2026-03-15", mode=DateFormatMode.AUTO) == date(2026, 3, 15)
        assert parse_date("15/03/2026", mode=DateFormatMode.BR) == date(2026, 3, 15)
        assert parse_date("03/15/2026", mode=DateFormatMode.US) == date(2026, 3, 15)
        assert parse_date("20260315", custom_format="%Y%m%d") == date(2026, 3, 15)

    def test_auto_rejects_ambiguous_slash_date(self) -> None:
        with pytest.raises(InputSecurityError) as exc_info:
            parse_date("03/04/2026", mode=DateFormatMode.AUTO)
        assert exc_info.value.code == "AMBIGUOUS_DATE_FORMAT"

    def test_timezone_conversion_aligns_offsets_to_same_reference_date(self) -> None:
        # Both timestamps represent the exact same instant: 2026-03-15 23:30:00 in UTC-03:00.
        brt_ts = "2026-03-15T23:30:00-03:00"
        utc_ts = "2026-03-16T02:30:00Z"

        assert parse_date(brt_ts, timezone_name="America/Sao_Paulo") == date(2026, 3, 15)
        assert parse_date(utc_ts, timezone_name="America/Sao_Paulo") == date(2026, 3, 15)

        fixed_brt = timezone(timedelta(hours=-3))
        assert parse_date(brt_ts, tz_offset=fixed_brt) == date(2026, 3, 15)
        assert parse_date(utc_ts, tz_offset=fixed_brt) == date(2026, 3, 15)

        assert parse_date(brt_ts, timezone_name="UTC") == date(2026, 3, 16)
        assert parse_date(utc_ts, timezone_name="UTC") == date(2026, 3, 16)

    def test_rejects_naive_timestamps_invalid_dates_and_locale_directives(self) -> None:
        with pytest.raises(InputSecurityError) as naive_exc:
            parse_date("2026-03-15T23:30:00", mode=DateFormatMode.AUTO)
        assert naive_exc.value.code == "NAIVE_TIMESTAMP_NOT_ALLOWED"

        assert parse_date(
            "2026-03-15T23:30:00",
            mode=DateFormatMode.AUTO,
            allow_naive_timestamp=True,
        ) == date(2026, 3, 15)

        with pytest.raises(InputSecurityError) as invalid_exc:
            parse_date("2026-02-30", mode=DateFormatMode.ISO)
        assert invalid_exc.value.code == "INVALID_DATE_VALUE"

        with pytest.raises(InputSecurityError) as invalid_br:
            parse_date("31/02/2026", mode=DateFormatMode.BR)
        assert invalid_br.value.code == "INVALID_DATE_VALUE"

        with pytest.raises(ConfigurationError) as locale_exc:
            parse_date("15-Mar-2026", custom_format="%d-%b-%Y")
        assert locale_exc.value.code == "LOCALE_DEPENDENT_DATE_FORMAT"

        assert resolve_timezone("UTC-03:00") == timezone(timedelta(hours=-3))
        assert resolve_timezone("Etc/GMT+3") == timezone(timedelta(hours=-3))

    def test_pure_calendar_dates_do_not_require_tzdata_while_offsets_still_resolve_timezone(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from zoneinfo import ZoneInfoNotFoundError

        import lastro.io.normalizer as norm_mod

        def fail_zoneinfo(name: str) -> object:
            raise ZoneInfoNotFoundError(name)

        monkeypatch.setattr(norm_mod, "available_timezones", lambda: set())
        monkeypatch.setattr(norm_mod, "ZoneInfo", fail_zoneinfo)

        # Pure calendar dates require no timezone conversion and succeed without tzdata
        assert parse_date("2026-01-05", timezone_name="Europe/London") == date(2026, 1, 5)
        assert (
            parse_date("05/01/2026", mode=DateFormatMode.BR, timezone_name="Europe/London")
            == date(2026, 1, 5)
        )
        assert (
            parse_date("20260105", custom_format="%Y%m%d", timezone_name="Europe/London")
            == date(2026, 1, 5)
        )

        # Offset timestamps still convert via fixed-offset fallback for America/Sao_Paulo
        assert parse_date(
            "2026-03-16T02:30:00Z", timezone_name="America/Sao_Paulo"
        ) == date(2026, 3, 15)

        # Offset timestamps targeting an unavailable DST zone without tzdata fail cleanly
        with pytest.raises(ConfigurationError) as exc_info:
            parse_date("2026-03-16T02:30:00Z", timezone_name="Europe/London")
        assert exc_info.value.code == "TIMEZONE_DATA_UNAVAILABLE"


class TestTextNormalizationAndIdentity:
    def test_normalize_description_nfkc_controls_and_idempotence(self) -> None:
        raw = "  \x00Pix\t\u00a0João   —  \r\nCafé\u200b  \uff21\uff22\uff23  "
        cleaned = normalize_description(raw)
        assert cleaned == "PIX JOÃO — CAFÉ ABC"
        assert normalize_description(cleaned) == cleaned

    @given(st.text(max_size=120))
    def test_hypothesis_normalize_description_idempotent(self, text: str) -> None:
        once = normalize_description(text)
        twice = normalize_description(once)
        assert once == twice

    def test_normalize_optional_identifier(self) -> None:
        assert normalize_optional_identifier(None) is None
        assert normalize_optional_identifier("  \t\x00  ") is None
        assert normalize_optional_identifier("  NSU-123\u00a0456 ") == "NSU-123 456"

    def test_raw_fingerprint_is_deterministic_and_key_order_independent(self) -> None:
        fp1 = build_raw_fingerprint({"b": "2", "a": "1"})
        fp2 = build_raw_fingerprint({"a": "1", "b": "2"})
        assert fp1 == fp2
        assert len(fp1) == 64

    def test_record_id_duplicates_permutation_invariance_and_no_pii(self) -> None:
        money = Money(5_000, BRL)
        day = date(2026, 3, 15)
        pii_desc = "PIX CPF 123.456.789-01 ALICE@EXAMPLE.COM"

        id1 = build_record_id(
            side=Side.LEFT,
            money=money,
            booking_date=day,
            occurrence=1,
            description_normalized=pii_desc,
        )
        id2 = build_record_id(
            side=Side.LEFT,
            money=money,
            booking_date=day,
            occurrence=2,
            description_normalized=pii_desc,
        )
        assert id1 != id2
        assert id1.endswith("#1")
        assert id2.endswith("#2")
        assert "123.456.789-01" not in id1
        assert "ALICE" not in id1
        assert "EXAMPLE" not in id1

        # Distinct records produce identical IDs independently of physical row position.
        id_a = build_record_id(
            side=Side.LEFT, money=Money(10_000, BRL), booking_date=day, occurrence=1
        )
        id_b = build_record_id(
            side=Side.LEFT, money=Money(20_000, BRL), booking_date=day, occurrence=1
        )
        assert id_a != id_b
        assert (
            build_record_id(
                side=Side.LEFT, money=Money(10_000, BRL), booking_date=day, occurrence=1
            )
            == id_a
        )

    def test_default_record_normalizer_conforms_to_protocol(self) -> None:
        normalizer: RecordNormalizer = DefaultRecordNormalizer()
        config = ReconciliationConfig()
        record = CanonicalRecord(
            record_id="left-abc#1",
            side=Side.LEFT,
            money=Money(5_000, BRL),
            booking_date=date(2026, 3, 15),
            description_normalized="  café   do  joão ",
            counterparty="padaria  central",
            strong_key="NSU\u00a0\u00a0001",
            tags=(("z_tag", "  val "), ("a_tag", " foo  bar ")),
        )
        normalized = normalizer.normalize(record, config=config)
        assert normalized.description_normalized == "CAFÉ DO JOÃO"
        assert normalized.counterparty == "PADARIA CENTRAL"
        assert normalized.strong_key == "NSU 001"
        assert normalized.tags == (("a_tag", "FOO BAR"), ("z_tag", "VAL"))
        assert normalizer.normalize(normalized, config=config) == normalized
