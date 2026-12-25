"""Tests for banking holidays, business-day distance, and engine window integration."""

from __future__ import annotations

import ast
import sys
from datetime import date, datetime
from pathlib import Path
from typing import cast

import pytest

from lastro.domain.config import CalendarMode, DateWindowPolicy, ReconciliationConfig
from lastro.domain.decisions import UnmatchedReasonCode
from lastro.domain.errors import ConfigurationError
from lastro.domain.holidays import (
    SUPPORTED_HOLIDAY_PRESETS,
    brazil_national_holidays,
    business_day_distance,
    business_day_ordinal,
    easter_sunday,
    is_business_day,
)
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.exact import exact_pipeline
from lastro.engine.global_pipeline import global_pipeline

BRL = CurrencyCode("BRL")


def _rec(
    record_id: str,
    side: Side,
    amount_minor: int,
    booking_date: date,
    description: str = "",
) -> CanonicalRecord:
    return CanonicalRecord(
        record_id=record_id,
        side=side,
        money=Money(amount_minor=amount_minor, currency=BRL),
        booking_date=booking_date,
        description_normalized=description,
    )


class TestBrazilHolidaysCalendar:
    @pytest.mark.parametrize(
        ("year", "expected"),
        [
            (2024, date(2024, 3, 31)),
            (2025, date(2025, 4, 20)),
            (2026, date(2026, 4, 5)),
            (2027, date(2027, 3, 28)),
            (2028, date(2028, 4, 16)),
        ],
    )
    def test_easter_sunday_algorithm(self, year: int, expected: date) -> None:
        assert easter_sunday(year) == expected

    def test_brazil_national_holidays_2026_contains_fixed_and_movable_dates(self) -> None:
        holidays_2026 = brazil_national_holidays(2026)
        assert "br_national" in SUPPORTED_HOLIDAY_PRESETS
        assert len(holidays_2026) == 13

        expected = {
            date(2026, 1, 1),  # Confraternizacao Universal
            date(2026, 2, 16),  # Segunda de Carnaval
            date(2026, 2, 17),  # Terca de Carnaval
            date(2026, 4, 3),  # Sexta-feira Santa
            date(2026, 4, 21),  # Tiradentes
            date(2026, 5, 1),  # Dia do Trabalho
            date(2026, 6, 4),  # Corpus Christi
            date(2026, 9, 7),  # Independencia
            date(2026, 10, 12),  # N. Sra. Aparecida
            date(2026, 11, 2),  # Finados
            date(2026, 11, 15),  # Proclamacao da Republica
            date(2026, 11, 20),  # Consciencia Negra
            date(2026, 12, 25),  # Natal
        }
        assert holidays_2026 == frozenset(expected)

    def test_is_business_day_handles_weekends_and_holidays(self) -> None:
        br_2026 = brazil_national_holidays(2026)
        assert is_business_day(date(2026, 4, 20), holidays=br_2026) is True
        assert is_business_day(date(2026, 4, 21), holidays=br_2026) is False
        assert is_business_day(date(2026, 4, 18), holidays=br_2026) is False
        assert is_business_day(date(2026, 4, 19), holidays=br_2026) is False
        assert is_business_day(date(2026, 2, 16), holidays=br_2026) is False
        assert is_business_day(date(2026, 2, 18), holidays=br_2026) is True

        with pytest.raises(TypeError):
            is_business_day(datetime(2026, 4, 20, 10, 0))


class TestBusinessDayDistance:
    def test_crossing_weekend_and_tiradentes_2026(self) -> None:
        br_2026 = brazil_national_holidays(2026)
        friday = date(2026, 4, 17)
        wednesday = date(2026, 4, 22)

        assert business_day_distance(friday, wednesday) == 3
        assert business_day_distance(friday, wednesday, holidays=br_2026) == 2
        assert business_day_distance(wednesday, friday, holidays=br_2026) == -2
        assert business_day_distance(friday, friday, holidays=br_2026) == 0

    def test_crossing_carnaval_2026(self) -> None:
        br_2026 = brazil_national_holidays(2026)
        friday_pre_carnaval = date(2026, 2, 13)
        thursday_post_ash = date(2026, 2, 19)

        assert business_day_distance(friday_pre_carnaval, thursday_post_ash) == 4
        assert business_day_distance(friday_pre_carnaval, thursday_post_ash, holidays=br_2026) == 2
        assert (
            business_day_distance(thursday_post_ash, friday_pre_carnaval, holidays=br_2026) == -2
        )

    def test_ordinal_matches_distance_across_years_and_avoids_double_counting(self) -> None:
        # Cross-year New Year holiday (2026-01-01 is Thursday)
        d1 = date(2025, 12, 31)
        d2 = date(2026, 1, 2)
        all_h = brazil_national_holidays(2025) | brazil_national_holidays(2026)
        assert business_day_distance(d1, d2, holidays=all_h) == 1
        assert (
            business_day_ordinal(d2, preset="br_national")
            - business_day_ordinal(d1, preset="br_national")
            == 1
        )

        # Duplicate custom holiday already in preset + weekend holiday must not double-subtract
        policy = DateWindowPolicy(
            days_before=0,
            days_after=2,
            calendar_mode=CalendarMode.BUSINESS_DAYS,
            holidays=(date(2026, 4, 21), date(2026, 4, 18), date(2026, 7, 9)),
            holidays_preset="br_national",
        )
        assert policy.day_distance(date(2026, 4, 17), date(2026, 4, 22)) == 2
        assert policy.day_distance(date(2026, 7, 8), date(2026, 7, 10)) == 1

    def test_multi_year_distance_matches_day_by_day_count(self) -> None:
        holidays = frozenset().union(*(brazil_national_holidays(y) for y in range(2020, 2031)))
        start = date(2020, 1, 2)
        end = date(2030, 1, 2)
        dist = business_day_distance(start, end, holidays=holidays)
        ord_dist = business_day_ordinal(end, preset="br_national") - business_day_ordinal(
            start, preset="br_national"
        )
        assert dist == ord_dist
        assert dist > 2_400


class TestDateWindowPolicyValidationAndFingerprint:
    def test_validation_and_fingerprint_backward_compatibility(self) -> None:
        base_cfg = ReconciliationConfig()
        default_window_dict = base_cfg.to_canonical_dict()["window"]
        assert isinstance(default_window_dict, dict)
        assert "holidays" not in default_window_dict
        assert "holidays_preset" not in default_window_dict

        # Deduplication and ordering produce identical fingerprints
        p1 = DateWindowPolicy(
            calendar_mode=CalendarMode.BUSINESS_DAYS,
            holidays=(date(2026, 7, 9), date(2026, 1, 25), date(2026, 7, 9)),
            holidays_preset="br_national",
        )
        p2 = DateWindowPolicy(
            calendar_mode=CalendarMode.BUSINESS_DAYS,
            holidays=(date(2026, 1, 25), date(2026, 7, 9)),
            holidays_preset="br_national",
        )
        assert p1.holidays == (date(2026, 1, 25), date(2026, 7, 9))
        assert ReconciliationConfig(window=p1).fingerprint() == ReconciliationConfig(
            window=p2
        ).fingerprint()
        assert ReconciliationConfig(window=p1).fingerprint() != base_cfg.fingerprint()

        with pytest.raises(ConfigurationError) as preset_exc:
            DateWindowPolicy(holidays_preset="us_federal")
        assert preset_exc.value.code == "INVALID_HOLIDAYS_PRESET"

        with pytest.raises(ConfigurationError) as dt_exc:
            DateWindowPolicy(holidays=(cast(date, datetime(2026, 4, 21, 0, 0)),))
        assert dt_exc.value.code == "INVALID_HOLIDAYS"

        with pytest.raises(ConfigurationError) as list_exc:
            DateWindowPolicy(holidays=cast(tuple[date, ...], [date(2026, 4, 21)]))
        assert list_exc.value.code == "INVALID_HOLIDAYS"


class TestEngineIntegrationWithHolidays:
    @pytest.mark.parametrize("engine_kind", ["global", "exact"])
    def test_d_plus_2_business_days_across_carnaval_matches_only_with_br_national(
        self, engine_kind: str
    ) -> None:
        left = (_rec("L1", Side.LEFT, 150_00, date(2026, 2, 13), "venda pre carnaval"),)
        right = (_rec("R1", Side.RIGHT, 150_00, date(2026, 2, 19), "liquidacao pos cinzas"),)

        pipeline = global_pipeline() if engine_kind == "global" else exact_pipeline()

        cfg_without = ReconciliationConfig(
            window=DateWindowPolicy(
                days_before=0,
                days_after=2,
                calendar_mode=CalendarMode.BUSINESS_DAYS,
            )
        )
        res_without = pipeline.run(left, right, cfg_without)
        assert len(res_without.confirmed) == 0
        assert len(res_without.unmatched) == 2
        assert all(
            item.reason_code is UnmatchedReasonCode.OUTSIDE_DATE_WINDOW
            for item in res_without.unmatched
        )

        cfg_with_preset = ReconciliationConfig(
            window=DateWindowPolicy(
                days_before=0,
                days_after=2,
                calendar_mode=CalendarMode.BUSINESS_DAYS,
                holidays_preset="br_national",
            )
        )
        res_with_preset = pipeline.run(left, right, cfg_with_preset)
        assert len(res_with_preset.confirmed) == 1
        assert res_with_preset.confirmed[0].left_ids == ("L1",)
        assert res_with_preset.confirmed[0].right_ids == ("R1",)

    @pytest.mark.parametrize("engine_kind", ["global", "exact"])
    def test_d_plus_2_business_days_across_tiradentes_with_explicit_custom_holiday(
        self, engine_kind: str
    ) -> None:
        left = (_rec("L1", Side.LEFT, 89_90, date(2026, 4, 17), "venda sexta"),)
        right = (_rec("R1", Side.RIGHT, 89_90, date(2026, 4, 22), "liquidacao quarta"),)

        pipeline = global_pipeline() if engine_kind == "global" else exact_pipeline()
        cfg = ReconciliationConfig(
            window=DateWindowPolicy(
                days_before=0,
                days_after=2,
                calendar_mode=CalendarMode.BUSINESS_DAYS,
                holidays=(date(2026, 4, 21),),
            )
        )
        result = pipeline.run(left, right, cfg)
        assert len(result.confirmed) == 1
        assert result.confirmed[0].left_ids == ("L1",)
        assert result.confirmed[0].right_ids == ("R1",)

    def test_global_pipeline_batch_matches_across_carnaval_holiday(self) -> None:
        left = (
            _rec("L1", Side.LEFT, 100_00, date(2026, 2, 13), "venda 1"),
            _rec("L2", Side.LEFT, 200_00, date(2026, 2, 13), "venda 2"),
        )
        right = (_rec("R1", Side.RIGHT, 300_00, date(2026, 2, 19), "lote adquirente"),)
        cfg = ReconciliationConfig(
            window=DateWindowPolicy(
                days_before=0,
                days_after=2,
                calendar_mode=CalendarMode.BUSINESS_DAYS,
                holidays_preset="br_national",
            )
        )
        result = global_pipeline().run(left, right, cfg)
        assert len(result.confirmed) == 1
        assert set(result.confirmed[0].left_ids) == {"L1", "L2"}
        assert result.confirmed[0].right_ids == ("R1",)


def test_domain_holidays_uses_only_python_stdlib() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    target = repo_root / "src" / "lastro" / "domain" / "holidays.py"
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
