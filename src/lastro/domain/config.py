"""Reconciliation configuration policies, resource budgets, and deterministic fingerprinting."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import StrEnum
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from lastro.domain._validation import require_non_empty_str, require_plain_date, require_strict_int
from lastro.domain.errors import ConfigurationError
from lastro.domain.holidays import SUPPORTED_HOLIDAY_PRESETS, business_day_ordinal
from lastro.domain.money import FeeCalculationOrder, FeeRule, RoundingMode

_IANA_TZ_RE = re.compile(r"^[A-Za-z0-9_+\-]+(?:/[A-Za-z0-9_+\-]+)*$")
_FIXED_OFFSET_TZ_RE = re.compile(r"^(?:UTC)?([+-])(\d{2}):?(\d{2})$")
_ETC_GMT_TZ_RE = re.compile(r"^Etc/GMT([+-])(\d{1,2})$")

# Non-DST IANA zones supported via deterministic fixed-offset fallback when tzdata is absent.
_FIXED_OFFSET_FALLBACK_TIMEZONES: frozenset[str] = frozenset(
    {
        "UTC",
        "Etc/UTC",
        "Etc/GMT",
        "America/Sao_Paulo",
        "America/Fortaleza",
        "America/Recife",
        "America/Bahia",
        "America/Belem",
        "America/Araguaina",
        "America/Maceio",
        "America/Santarem",
        "America/Manaus",
        "America/Cuiaba",
        "America/Porto_Velho",
        "America/Boa_Vista",
        "America/Campo_Grande",
        "America/Rio_Branco",
        "America/Eirunepe",
        "America/Noronha",
        "America/Argentina/Buenos_Aires",
        "America/Montevideo",
        "America/Bogota",
        "America/Lima",
        "Asia/Tokyo",
        "Asia/Singapore",
        "Asia/Shanghai",
    }
)


class CalendarMode(StrEnum):
    """Date-window counting semantics."""

    CALENDAR_DAYS = "CALENDAR_DAYS"
    BUSINESS_DAYS = "BUSINESS_DAYS"


def _validate_timezone_name(timezone_name: str) -> None:
    require_non_empty_str(timezone_name, "timezone_name", use_config_error=True)
    if timezone_name in {"UTC", "Etc/UTC", "Etc/GMT", "Z"}:
        return

    fixed_match = _FIXED_OFFSET_TZ_RE.match(timezone_name)
    if fixed_match is not None:
        _, hh_str, mm_str = fixed_match.groups()
        if int(hh_str) > 23 or int(mm_str) > 59:
            raise ConfigurationError(
                "Fixed timezone offset is out of valid range",
                code="INVALID_TIMEZONE",
                safe_context={"field": "timezone_name"},
            )
        return

    etc_match = _ETC_GMT_TZ_RE.match(timezone_name)
    if etc_match is not None:
        _, hh_str = etc_match.groups()
        if int(hh_str) > 14:
            raise ConfigurationError(
                "Etc/GMT offset is out of valid range",
                code="INVALID_TIMEZONE",
                safe_context={"field": "timezone_name"},
            )
        return

    if ".." in timezone_name or _IANA_TZ_RE.match(timezone_name) is None:
        raise ConfigurationError(
            "timezone_name is not a valid IANA timezone identifier",
            code="INVALID_TIMEZONE",
            safe_context={"field": "timezone_name"},
        )

    try:
        ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError as exc:
        if available_timezones():
            raise ConfigurationError(
                "Unknown IANA timezone identifier",
                code="UNKNOWN_TIMEZONE",
                safe_context={"field": "timezone_name"},
            ) from exc
        if timezone_name in _FIXED_OFFSET_FALLBACK_TIMEZONES:
            return
        raise ConfigurationError(
            "IANA timezone database is unavailable and timezone is not in fixed-offset fallbacks",
            code="TIMEZONE_DATA_UNAVAILABLE",
            safe_context={"field": "timezone_name"},
        ) from exc


@dataclass(frozen=True, slots=True)
class ResourceBudgets:
    """Hard resource, complexity, and security caps enforced across ingestion and matching."""

    max_file_bytes: int = 100 * 1024 * 1024
    max_rows_per_side: int = 500_000
    max_component_size: int = 128
    max_group_size: int = 6
    max_search_nodes: int = 50_000
    component_timeout_ms: int = 2_000
    max_zip_expansion_ratio: int = 100
    max_xml_depth: int = 64

    def __post_init__(self) -> None:
        require_strict_int(self.max_file_bytes, "max_file_bytes", minimum=1, use_config_error=True)
        require_strict_int(
            self.max_rows_per_side, "max_rows_per_side", minimum=1, use_config_error=True
        )
        require_strict_int(
            self.max_component_size, "max_component_size", minimum=2, use_config_error=True
        )
        require_strict_int(self.max_group_size, "max_group_size", minimum=2, use_config_error=True)
        require_strict_int(
            self.max_search_nodes, "max_search_nodes", minimum=1, use_config_error=True
        )
        require_strict_int(
            self.component_timeout_ms, "component_timeout_ms", minimum=1, use_config_error=True
        )
        require_strict_int(
            self.max_zip_expansion_ratio,
            "max_zip_expansion_ratio",
            minimum=1,
            use_config_error=True,
        )
        require_strict_int(self.max_xml_depth, "max_xml_depth", minimum=1, use_config_error=True)
        if self.max_group_size > self.max_component_size:
            raise ConfigurationError(
                "max_group_size must be <= max_component_size",
                code="INCOHERENT_BUDGETS",
                safe_context={
                    "max_group_size": self.max_group_size,
                    "max_component_size": self.max_component_size,
                },
            )


@dataclass(frozen=True, slots=True)
class DateWindowPolicy:
    """Allowed date window between left and right records."""

    days_before: int = 1
    days_after: int = 3
    calendar_mode: CalendarMode = CalendarMode.CALENDAR_DAYS
    timezone_name: str = "UTC"
    holidays: tuple[date, ...] = ()
    holidays_preset: str | None = None

    def __post_init__(self) -> None:
        require_strict_int(self.days_before, "days_before", minimum=0, use_config_error=True)
        require_strict_int(self.days_after, "days_after", minimum=0, use_config_error=True)
        if not isinstance(self.calendar_mode, CalendarMode):
            raise ConfigurationError(
                "calendar_mode must be a CalendarMode enum value",
                code="INVALID_CALENDAR_MODE",
                safe_context={"actual_type": type(self.calendar_mode).__name__},
            )
        _validate_timezone_name(self.timezone_name)

        if not isinstance(self.holidays, tuple):
            raise ConfigurationError(
                "holidays must be a tuple of datetime.date instances",
                code="INVALID_HOLIDAYS",
                safe_context={"field": "holidays"},
            )
        validated_holidays: set[date] = set()
        for item in self.holidays:
            if isinstance(item, datetime) or not isinstance(item, date):
                raise ConfigurationError(
                    "Each entry in holidays must be a plain datetime.date (not datetime)",
                    code="INVALID_HOLIDAYS",
                    safe_context={"field": "holidays", "actual_type": type(item).__name__},
                )
            validated_holidays.add(item)
        object.__setattr__(self, "holidays", tuple(sorted(validated_holidays)))

        if self.holidays_preset is not None and (
            not isinstance(self.holidays_preset, str)
            or self.holidays_preset not in SUPPORTED_HOLIDAY_PRESETS
        ):
            raise ConfigurationError(
                "Unsupported holidays_preset value",
                code="INVALID_HOLIDAYS_PRESET",
                safe_context={"field": "holidays_preset"},
            )

    def day_ordinal(self, day: date) -> int:
        """Return a monotonic integer day index respecting calendar mode and holidays."""
        plain = require_plain_date(day, "day")
        if self.calendar_mode is CalendarMode.CALENDAR_DAYS:
            return plain.toordinal()
        return business_day_ordinal(
            plain,
            holidays=self.holidays,
            preset=self.holidays_preset,
        )

    def day_distance(self, left_date: date, right_date: date) -> int:
        """Return signed day distance `right_date - left_date` under this window policy."""
        return self.day_ordinal(right_date) - self.day_ordinal(left_date)

    def in_window(self, left_date: date, right_date: date) -> bool:
        """Return True when `right_date` falls in `[-days_before, +days_after]` of `left_date`."""
        delta = self.day_distance(left_date, right_date)
        return -self.days_before <= delta <= self.days_after


@dataclass(frozen=True, slots=True)
class TolerancePolicy:
    """Amount residual and tie-arbitration tolerances in integer units."""

    max_residual_minor: int = 0
    tie_epsilon: int = 0
    allow_cross_currency: bool = False

    def __post_init__(self) -> None:
        require_strict_int(
            self.max_residual_minor, "max_residual_minor", minimum=0, use_config_error=True
        )
        require_strict_int(self.tie_epsilon, "tie_epsilon", minimum=0, use_config_error=True)
        if not isinstance(self.allow_cross_currency, bool):
            raise ConfigurationError(
                "allow_cross_currency must be a bool",
                code="INVALID_BOOLEAN_CONFIG",
                safe_context={"field": "allow_cross_currency"},
            )
        if self.allow_cross_currency:
            raise ConfigurationError(
                "Cross-currency reconciliation is not supported in v1",
                code="UNSUPPORTED_CROSS_CURRENCY",
                safe_context={"allow_cross_currency": True},
            )


@dataclass(frozen=True, slots=True)
class ReconciliationConfig:
    """Complete immutable configuration for a deterministic reconciliation run."""

    window: DateWindowPolicy = field(default_factory=DateWindowPolicy)
    tolerance: TolerancePolicy = field(default_factory=TolerancePolicy)
    budgets: ResourceBudgets = field(default_factory=ResourceBudgets)
    rounding_mode: RoundingMode = RoundingMode.HALF_UP
    fee_calculation_order: FeeCalculationOrder = FeeCalculationOrder.BEFORE_SUM
    fee_rules: tuple[FeeRule, ...] = ()
    enable_strong_key_fast_path: bool = True
    seed: int = 0
    strict_invariants: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.window, DateWindowPolicy):
            raise ConfigurationError("window must be a DateWindowPolicy")
        if not isinstance(self.tolerance, TolerancePolicy):
            raise ConfigurationError("tolerance must be a TolerancePolicy")
        if not isinstance(self.budgets, ResourceBudgets):
            raise ConfigurationError("budgets must be a ResourceBudgets")
        if not isinstance(self.rounding_mode, RoundingMode):
            raise ConfigurationError("rounding_mode must be a RoundingMode")
        if not isinstance(self.fee_calculation_order, FeeCalculationOrder):
            raise ConfigurationError("fee_calculation_order must be a FeeCalculationOrder")
        if not isinstance(self.fee_rules, tuple):
            raise ConfigurationError("fee_rules must be a tuple of FeeRule instances")

        seen_names: set[str] = set()
        for rule in self.fee_rules:
            if not isinstance(rule, FeeRule):
                raise ConfigurationError("every item in fee_rules must be a FeeRule")
            if rule.name in seen_names:
                raise ConfigurationError(
                    "Duplicate fee rule name in configuration",
                    code="DUPLICATE_FEE_RULE",
                    safe_context={"field": "fee_rules"},
                )
            seen_names.add(rule.name)

        if not isinstance(self.enable_strong_key_fast_path, bool):
            raise ConfigurationError("enable_strong_key_fast_path must be a bool")
        require_strict_int(self.seed, "seed", use_config_error=True)
        if not isinstance(self.strict_invariants, bool):
            raise ConfigurationError("strict_invariants must be a bool")

    def to_canonical_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-serializable representation of this config."""
        return {
            "budgets": {
                "component_timeout_ms": self.budgets.component_timeout_ms,
                "max_component_size": self.budgets.max_component_size,
                "max_file_bytes": self.budgets.max_file_bytes,
                "max_group_size": self.budgets.max_group_size,
                "max_rows_per_side": self.budgets.max_rows_per_side,
                "max_search_nodes": self.budgets.max_search_nodes,
                "max_xml_depth": self.budgets.max_xml_depth,
                "max_zip_expansion_ratio": self.budgets.max_zip_expansion_ratio,
            },
            "enable_strong_key_fast_path": self.enable_strong_key_fast_path,
            "fee_calculation_order": self.fee_calculation_order.value,
            "fee_rules": [
                {
                    "bps_scale": rule.bps_scale,
                    "fixed_minor": rule.fixed_minor,
                    "max_fee_minor": rule.max_fee_minor,
                    "min_fee_minor": rule.min_fee_minor,
                    "name": rule.name,
                    "rate_bps": rule.rate_bps,
                }
                for rule in self.fee_rules
            ],
            "rounding_mode": self.rounding_mode.value,
            "seed": self.seed,
            "strict_invariants": self.strict_invariants,
            "tolerance": {
                "allow_cross_currency": self.tolerance.allow_cross_currency,
                "max_residual_minor": self.tolerance.max_residual_minor,
                "tie_epsilon": self.tolerance.tie_epsilon,
            },
            "window": self._canonical_window_dict(),
        }

    def _canonical_window_dict(self) -> dict[str, object]:
        window_dict: dict[str, object] = {
            "calendar_mode": self.window.calendar_mode.value,
            "days_after": self.window.days_after,
            "days_before": self.window.days_before,
            "timezone_name": self.window.timezone_name,
        }
        if self.window.holidays:
            window_dict["holidays"] = [day.isoformat() for day in self.window.holidays]
        if self.window.holidays_preset is not None:
            window_dict["holidays_preset"] = self.window.holidays_preset
        return window_dict

    def fingerprint(self) -> str:
        """Return the SHA-256 hex digest of the canonical JSON configuration."""
        encoded = json.dumps(
            self.to_canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


__all__ = [
    "CalendarMode",
    "DateWindowPolicy",
    "ReconciliationConfig",
    "ResourceBudgets",
    "TolerancePolicy",
]
