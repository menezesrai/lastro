"""Pure-stdlib business-day calendar and banking holiday calculations."""

from __future__ import annotations

from bisect import bisect_right
from datetime import date, timedelta
from functools import lru_cache

from lastro.domain._validation import require_plain_date, require_strict_int
from lastro.domain.errors import ConfigurationError

SUPPORTED_HOLIDAY_PRESETS: frozenset[str] = frozenset({"br_national"})

_PRESET_EPOCH_YEAR = 2000


def easter_sunday(year: int) -> date:
    """Return Gregorian Easter Sunday for `year` using Meeus/Jones/Butcher integer math."""
    yr = require_strict_int(year, "year", minimum=1, maximum=9999)
    a = yr % 19
    b = yr // 100
    c = yr % 100
    d = b // 4
    e = b % 4
    f = (b + 8) // 25
    g = (b - f + 1) // 3
    h = (19 * a + b - d - g + 15) % 30
    i = c // 4
    k = c % 4
    ell = (32 + 2 * e + 2 * i - h - k) % 7
    m = (a + 11 * h + 22 * ell) // 451
    month = (h + ell - 7 * m + 114) // 31
    day = ((h + ell - 7 * m + 114) % 31) + 1
    return date(yr, month, day)


@lru_cache(maxsize=256)
def _brazil_national_holidays_cached(year: int) -> frozenset[date]:
    easter = easter_sunday(year)
    return frozenset(
        {
            # Fixed national holidays (Brazil)
            date(year, 1, 1),  # Confraternizacao Universal
            date(year, 4, 21),  # Tiradentes
            date(year, 5, 1),  # Dia do Trabalho
            date(year, 9, 7),  # Independencia do Brasil
            date(year, 10, 12),  # Nossa Senhora Aparecida
            date(year, 11, 2),  # Finados
            date(year, 11, 15),  # Proclamacao da Republica
            date(year, 11, 20),  # Dia Nacional de Zumbi e da Consciencia Negra
            date(year, 12, 25),  # Natal
            # Movable FEBRABAN banking holidays
            easter - timedelta(days=48),  # Segunda-feira de Carnaval
            easter - timedelta(days=47),  # Terca-feira de Carnaval
            easter - timedelta(days=2),  # Sexta-feira Santa
            easter + timedelta(days=60),  # Corpus Christi
        }
    )


def brazil_national_holidays(year: int) -> frozenset[date]:
    """Return Brazilian national and FEBRABAN banking holidays for `year`."""
    yr = require_strict_int(year, "year", minimum=1, maximum=9999)
    return _brazil_national_holidays_cached(yr)


def preset_holidays(preset: str, year: int) -> frozenset[date]:
    """Return the holiday set for a supported preset name and `year`."""
    if not isinstance(preset, str) or preset not in SUPPORTED_HOLIDAY_PRESETS:
        raise ConfigurationError(
            "Unsupported holidays_preset value",
            code="INVALID_HOLIDAYS_PRESET",
            safe_context={"field": "holidays_preset"},
        )
    if preset == "br_national":
        return brazil_national_holidays(year)
    raise ConfigurationError(
        "Unsupported holidays_preset value",
        code="INVALID_HOLIDAYS_PRESET",
        safe_context={"field": "holidays_preset"},
    )


def _mon_fri_ordinal(day: date) -> int:
    """Count Mon-Fri days in `[date(1, 1, 1), day]` in O(1) integer math."""
    ordinal = day.toordinal()
    weeks, weekday = divmod(ordinal, 7)
    return weeks * 5 + min(weekday, 5)


@lru_cache(maxsize=512)
def _preset_weekday_holidays_sorted(preset: str, year: int) -> tuple[date, ...]:
    return tuple(sorted(h for h in preset_holidays(preset, year) if h.weekday() < 5))


@lru_cache(maxsize=512)
def _preset_weekday_holidays_before_year(preset: str, year: int) -> int:
    if year == _PRESET_EPOCH_YEAR:
        return 0
    if year > _PRESET_EPOCH_YEAR:
        return sum(
            len(_preset_weekday_holidays_sorted(preset, yr))
            for yr in range(_PRESET_EPOCH_YEAR, year)
        )
    return -sum(
        len(_preset_weekday_holidays_sorted(preset, yr))
        for yr in range(year, _PRESET_EPOCH_YEAR)
    )


def _preset_holidays_up_to(preset: str, day: date) -> int:
    year_holidays = _preset_weekday_holidays_sorted(preset, day.year)
    return _preset_weekday_holidays_before_year(preset, day.year) + bisect_right(
        year_holidays, day
    )


@lru_cache(maxsize=64)
def _extra_weekday_holidays_sorted(
    holidays: tuple[date, ...],
    preset: str | None,
) -> tuple[date, ...]:
    filtered: list[date] = []
    for item in holidays:
        if item.weekday() >= 5:
            continue
        if preset is not None and item in preset_holidays(preset, item.year):
            continue
        filtered.append(item)
    return tuple(sorted(set(filtered)))


@lru_cache(maxsize=64)
def _sorted_weekday_frozenset(holidays: frozenset[date]) -> tuple[date, ...]:
    validated: list[date] = []
    for item in holidays:
        plain = require_plain_date(item, "holidays element")
        if plain.weekday() < 5:
            validated.append(plain)
    return tuple(sorted(validated))


def is_business_day(
    day: date,
    *,
    holidays: frozenset[date] = frozenset(),
) -> bool:
    """Return True when `day` is Mon-Fri and not present in `holidays`."""
    plain = require_plain_date(day, "day")
    if not isinstance(holidays, frozenset):
        raise TypeError(f"holidays must be a frozenset[date], got {type(holidays).__name__}")
    return plain.weekday() < 5 and plain not in holidays


def business_day_ordinal(
    day: date,
    *,
    holidays: tuple[date, ...] = (),
    preset: str | None = None,
) -> int:
    """Return a monotonic integer business-day ordinal excluding weekends and holidays."""
    plain = require_plain_date(day, "day")
    if not isinstance(holidays, tuple):
        raise TypeError(f"holidays must be a tuple[date, ...], got {type(holidays).__name__}")
    if preset is not None and (
        not isinstance(preset, str) or preset not in SUPPORTED_HOLIDAY_PRESETS
    ):
        raise ConfigurationError(
            "Unsupported holidays_preset value",
            code="INVALID_HOLIDAYS_PRESET",
            safe_context={"field": "holidays_preset"},
        )

    ordinal = _mon_fri_ordinal(plain)
    if preset is not None:
        ordinal -= _preset_holidays_up_to(preset, plain)
    if holidays:
        extra = _extra_weekday_holidays_sorted(holidays, preset)
        if extra:
            ordinal -= bisect_right(extra, plain)
    return ordinal


def business_day_distance(
    start: date,
    end: date,
    *,
    holidays: frozenset[date] = frozenset(),
) -> int:
    """Return signed business-day distance between `start` and `end` excluding holidays.

    When `holidays` is empty, matches the Mon-Fri ordinal difference exactly.
    Positive when `end > start`, negative when `end < start`, and 0 when equal.
    """
    plain_start = require_plain_date(start, "start")
    plain_end = require_plain_date(end, "end")
    if not isinstance(holidays, frozenset):
        raise TypeError(f"holidays must be a frozenset[date], got {type(holidays).__name__}")

    if plain_start == plain_end:
        return 0

    base = _mon_fri_ordinal(plain_end) - _mon_fri_ordinal(plain_start)
    if not holidays:
        return base

    sorted_weekdays = _sorted_weekday_frozenset(holidays)
    if not sorted_weekdays:
        return base

    lo, hi = (plain_start, plain_end) if plain_start < plain_end else (plain_end, plain_start)
    hits = bisect_right(sorted_weekdays, hi) - bisect_right(sorted_weekdays, lo)
    return base - hits if plain_start < plain_end else base + hits


__all__ = [
    "SUPPORTED_HOLIDAY_PRESETS",
    "brazil_national_holidays",
    "business_day_distance",
    "business_day_ordinal",
    "easter_sunday",
    "is_business_day",
    "preset_holidays",
]
