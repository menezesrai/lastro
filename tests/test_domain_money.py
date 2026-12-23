"""Unit tests for CurrencyCode, Money, FeeRule, and canonical record value objects."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import date, datetime
from typing import cast

import pytest

from lastro.domain.errors import ConfigurationError, CurrencyMismatchError
from lastro.domain.money import CurrencyCode, FeeRule, Money, RoundingMode
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side, SourceProvenance


class TestCurrencyCode:
    def test_accepts_valid_iso4217_codes(self) -> None:
        brl = CurrencyCode("BRL")
        usd = CurrencyCode("USD")
        assert str(brl) == "BRL"
        assert brl < usd
        assert brl == CurrencyCode("BRL")

    @pytest.mark.parametrize("raw", ["brl", "BrL", "BR", "BRLA", "BR1", "BRL ", " BRL", "", "R$ "])
    def test_rejects_invalid_currency_strings(self, raw: str) -> None:
        with pytest.raises(ValueError):
            CurrencyCode(raw)

    def test_rejects_non_string_currency(self) -> None:
        with pytest.raises(TypeError):
            CurrencyCode(cast(str, 986))


class TestMoney:
    def test_rejects_float_and_bool_at_runtime(self) -> None:
        brl = CurrencyCode("BRL")
        with pytest.raises(TypeError):
            Money(amount_minor=cast(int, 10.50), currency=brl)
        with pytest.raises(TypeError):
            Money(amount_minor=cast(int, True), currency=brl)
        with pytest.raises(TypeError):
            Money(amount_minor=cast(int, False), currency=brl)
        with pytest.raises(TypeError):
            Money(amount_minor=cast(int, "100"), currency=brl)

    def test_same_currency_arithmetic_and_ordering(self) -> None:
        brl = CurrencyCode("BRL")
        a = Money(1_050, brl)
        b = Money(250, brl)

        assert a.add(b) == Money(1_300, brl)
        assert a + b == Money(1_300, brl)
        assert a.sub(b) == Money(800, brl)
        assert a - b == Money(800, brl)
        assert (-a) == Money(-1_050, brl)
        assert a.neg() == Money(-1_050, brl)
        assert abs(-a) == a
        assert (-a).abs() == a
        assert Money.zero(brl) == Money(0, brl)
        assert b < a
        assert b <= a
        assert a > b
        assert a >= b

    def test_cross_currency_operations_raise_without_leaking_amounts(self) -> None:
        brl = Money(98_765_432, CurrencyCode("BRL"))
        usd = Money(12_345_678, CurrencyCode("USD"))

        with pytest.raises(CurrencyMismatchError) as exc_info:
            _ = brl + usd
        err = exc_info.value
        assert err.code == "CURRENCY_MISMATCH"
        assert err.safe_context["left_currency"] == "BRL"
        assert err.safe_context["right_currency"] == "USD"
        assert "98765432" not in str(err)
        assert "12345678" not in str(err)

        with pytest.raises(CurrencyMismatchError):
            _ = brl - usd
        with pytest.raises(CurrencyMismatchError):
            _ = brl < usd

    def test_money_is_immutable(self) -> None:
        m = Money(100, CurrencyCode("BRL"))
        with pytest.raises(FrozenInstanceError):
            m.amount_minor = 200  # type: ignore[misc]


class TestFeeRule:
    def test_deterministic_rounding_modes_without_float(self) -> None:
        # 50 * 500 / 10_000 = 2.5 minor units (exact tie)
        rule = FeeRule(name="mdr", rate_bps=500)
        assert rule.compute_fee_minor(50, RoundingMode.HALF_EVEN) == 2
        assert rule.compute_fee_minor(50, RoundingMode.HALF_UP) == 3
        assert rule.compute_fee_minor(50, RoundingMode.FLOOR) == 2
        assert rule.compute_fee_minor(50, RoundingMode.CEILING) == 3

        # 70 * 500 / 10_000 = 3.5 minor units (exact tie -> even is 4)
        assert rule.compute_fee_minor(70, RoundingMode.HALF_EVEN) == 4
        assert rule.compute_fee_minor(70, RoundingMode.HALF_UP) == 4
        assert rule.compute_fee_minor(70, RoundingMode.FLOOR) == 3
        assert rule.compute_fee_minor(70, RoundingMode.CEILING) == 4

    def test_fixed_fee_and_min_max_clamping(self) -> None:
        rule = FeeRule(
            name="card_gateway",
            rate_bps=279,
            fixed_minor=50,
            min_fee_minor=100,
            max_fee_minor=500,
        )
        assert rule.compute_fee_minor(100, RoundingMode.HALF_UP) == 100
        assert rule.compute_fee_minor(10_000, RoundingMode.HALF_UP) == 329
        assert rule.compute_fee_minor(1_000_000, RoundingMode.HALF_UP) == 500

    def test_rejects_invalid_inputs(self) -> None:
        rule = FeeRule(name="pix", rate_bps=100)
        with pytest.raises(TypeError):
            rule.compute_fee_minor(cast(int, 100.0))
        with pytest.raises(TypeError):
            rule.compute_fee_minor(cast(int, True))
        with pytest.raises(ValueError):
            rule.compute_fee_minor(-1)

        with pytest.raises(ConfigurationError):
            FeeRule(name="bad_rate", rate_bps=-1)
        with pytest.raises(ConfigurationError):
            FeeRule(name="bad_bool", rate_bps=cast(int, True))
        with pytest.raises(ValueError):
            FeeRule(name="bad_bounds", min_fee_minor=500, max_fee_minor=100)


class TestRecordValidation:
    def test_rejects_datetime_for_dates_and_validates_provenance(self) -> None:
        brl = CurrencyCode("BRL")
        valid_hash = "a" * 64
        prov = SourceProvenance(
            source_name="bank.csv",
            row_number=1,
            raw_fingerprint_sha256=valid_hash,
        )
        rec = CanonicalRecord(
            record_id="L-1",
            side=Side.LEFT,
            money=Money(500, brl),
            booking_date=date(2026, 12, 1),
            provenance=prov,
            tags=(("channel", "pix"),),
        )
        assert rec.record_id == "L-1"

        with pytest.raises(TypeError):
            CanonicalRecord(
                record_id="L-2",
                side=Side.LEFT,
                money=Money(500, brl),
                booking_date=datetime(2026, 12, 1, 10, 0, 0),
            )

        with pytest.raises(ValueError):
            CanonicalRecord(
                record_id=" L-3 ",
                side=Side.LEFT,
                money=Money(500, brl),
                booking_date=date(2026, 12, 1),
            )

        with pytest.raises(ValueError):
            SourceProvenance(
                source_name="bank.csv",
                row_number=0,
                raw_fingerprint_sha256=valid_hash,
            )

        with pytest.raises(ValueError):
            SourceProvenance(source_name="bank.csv", row_number=1, raw_fingerprint_sha256="not-hex")

        q = QuarantineRecord(
            side=Side.RIGHT,
            source_name="erp.csv",
            row_number=7,
            error_code="INVALID_AMOUNT",
            field_name="valor",
            raw_fingerprint_sha256=valid_hash,
        )
        assert q.row_number == 7
