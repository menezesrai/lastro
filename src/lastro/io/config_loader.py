"""Strict, stdlib-only (`tomllib`) loader for `lastro.toml` run configuration files."""

from __future__ import annotations

import codecs
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from lastro.domain.config import DateWindowPolicy
from lastro.domain.errors import ConfigurationError, InputSecurityError
from lastro.domain.holidays import SUPPORTED_HOLIDAY_PRESETS
from lastro.domain.money import CurrencyCode, FeeRule
from lastro.io.normalizer import normalize_description
from lastro.security.limits import check_file_size
from lastro.security.paths import resolve_safe_path

MAX_CONFIG_BYTES = 1_048_576  # 1 MiB

_ALLOWED_TOP_SECTIONS: frozenset[str] = frozenset(
    {"run", "window", "tolerance", "matching", "budgets", "fees", "left", "right", "output"}
)
_ALLOWED_RUN_KEYS: frozenset[str] = frozenset(
    {
        "engine",
        "currency",
        "timezone",
        "permissive",
        "no_ofx_fitid_key",
        "allow_naive_timestamps",
        "seed",
        "decisions_file",
    }
)
_ALLOWED_WINDOW_KEYS: frozenset[str] = frozenset(
    {"days_before", "days_after", "calendar_mode", "holidays", "holidays_preset"}
)
_ALLOWED_TOLERANCE_KEYS: frozenset[str] = frozenset({"max_residual_minor", "tie_epsilon"})
_ALLOWED_MATCHING_KEYS: frozenset[str] = frozenset({"description_weight"})
_ALLOWED_BUDGET_KEYS: frozenset[str] = frozenset(
    {
        "max_component_size",
        "max_group_size",
        "max_search_nodes",
        "component_timeout_ms",
    }
)
_ALLOWED_FEE_KEYS: frozenset[str] = frozenset({"rounding", "order", "rules"})
_ALLOWED_FEE_RULE_KEYS: frozenset[str] = frozenset(
    {"name", "rate_bps", "fixed_minor", "min_fee_minor", "max_fee_minor"}
)
_ALLOWED_SIDE_KEYS: frozenset[str] = frozenset(
    {
        "format",
        "sheet",
        "encoding",
        "delimiter",
        "skip_rows",
        "date_format",
        "decimal_convention",
        "date_col",
        "value_date_col",
        "amount_col",
        "credit_col",
        "debit_col",
        "desc_col",
        "currency_col",
        "strong_key_col",
        "counterparty_col",
        "id_col",
        "record_id_col",
        "ignore_description_patterns",
    }
)
_ALLOWED_OUTPUT_KEYS: frozenset[str] = frozenset(
    {"overwrite", "redact_html", "redact_csv", "redact_json", "csv_delimiter"}
)

_ALLOWED_ENGINES: frozenset[str] = frozenset({"global", "exact"})
_ALLOWED_CALENDAR_MODES: frozenset[str] = frozenset({"calendar", "business"})
_ALLOWED_ROUNDING_MODES: frozenset[str] = frozenset(
    {"half_up", "half_even", "floor", "ceiling"}
)
_ALLOWED_FEE_ORDERS: frozenset[str] = frozenset({"before_sum", "after_sum"})
_ALLOWED_SIDE_FORMATS: frozenset[str] = frozenset({"auto", "csv", "ofx", "xlsx"})
_ISO_DATE_STR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ALLOWED_DATE_FORMATS: frozenset[str] = frozenset({"auto", "iso", "br", "us"})
_ALLOWED_DECIMAL_CONVENTIONS: frozenset[str] = frozenset({"auto", "br", "us", "iso"})
_ALLOWED_INPUT_DELIMITERS: frozenset[str] = frozenset({",", ";", "\t", "|"})
_ALLOWED_CSV_OUTPUT_DELIMITERS: frozenset[str] = frozenset({",", ";", "\t"})


@dataclass(frozen=True, slots=True)
class SideFileConfig:
    """Structured per-side ingestion overrides loaded from `[left]` or `[right]`."""

    format: str | None = None
    sheet: str | None = None
    encoding: str | None = None
    delimiter: str | None = None
    skip_rows: int | None = None
    date_format: str | None = None
    decimal_convention: str | None = None
    date_col: str | None = None
    value_date_col: str | None = None
    amount_col: str | None = None
    credit_col: str | None = None
    debit_col: str | None = None
    desc_col: str | None = None
    currency_col: str | None = None
    strong_key_col: str | None = None
    counterparty_col: str | None = None
    id_col: str | None = None
    ignore_description_patterns: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True)
class RunFileConfig:
    """Immutable structured configuration loaded from a `lastro.toml` file."""

    # [run]
    engine: str | None = None
    currency: CurrencyCode | None = None
    timezone: str | None = None
    permissive: bool | None = None
    no_ofx_fitid_key: bool | None = None
    allow_naive_timestamps: bool | None = None
    seed: int | None = None
    decisions_file: str | None = None

    # [window]
    days_before: int | None = None
    days_after: int | None = None
    calendar_mode: str | None = None
    holidays: tuple[date, ...] | None = None
    holidays_preset: str | None = None

    # [tolerance]
    max_residual_minor: int | None = None
    tie_epsilon: int | None = None

    # [matching]
    description_weight: int | None = None

    # [budgets]
    max_component_size: int | None = None
    max_group_size: int | None = None
    max_search_nodes: int | None = None
    component_timeout_ms: int | None = None

    # [fees]
    rounding: str | None = None
    fee_order: str | None = None
    fee_rules: tuple[FeeRule, ...] | None = None

    # [left] / [right]
    left: SideFileConfig = field(default_factory=SideFileConfig)
    right: SideFileConfig = field(default_factory=SideFileConfig)

    # [output]
    overwrite: bool | None = None
    redact_html: bool | None = None
    redact_csv: bool | None = None
    redact_json: bool | None = None
    csv_delimiter: str | None = None


def _check_allowed_keys(
    table: Mapping[str, object],
    allowed: frozenset[str],
    *,
    section: str,
) -> None:
    for key in sorted(table):
        if key not in allowed:
            raise ConfigurationError(
                "Unknown configuration key in TOML file",
                code="UNKNOWN_CONFIG_KEY",
                safe_context={"section": section, "key": key},
            )


def _require_table(
    root: Mapping[str, object],
    section: str,
) -> Mapping[str, object] | None:
    if section not in root:
        return None
    value = root[section]
    if not isinstance(value, Mapping):
        raise ConfigurationError(
            "Configuration section must be a TOML table",
            code="INVALID_TOML_CONFIG",
            safe_context={"section": section},
        )
    return value


def _require_toml_int(
    value: object,
    *,
    field: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigurationError(
            "Configuration field must be an integer (not bool or float)",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": field},
        )
    if minimum is not None and value < minimum:
        raise ConfigurationError(
            "Configuration integer field is below allowed minimum",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": field, "minimum": minimum},
        )
    if maximum is not None and value > maximum:
        raise ConfigurationError(
            "Configuration integer field exceeds allowed maximum",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": field, "maximum": maximum},
        )
    return value


def _require_toml_bool(value: object, *, field: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigurationError(
            "Configuration field must be a boolean",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": field},
        )
    return value


def _require_toml_str(
    value: object,
    *,
    field: str,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise ConfigurationError(
            "Configuration field must be a string",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": field},
        )
    if not allow_empty and not value.strip():
        raise ConfigurationError(
            "Configuration string field cannot be empty",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": field},
        )
    return value


def _require_toml_choice(
    value: object,
    *,
    field: str,
    choices: frozenset[str],
) -> str:
    text = _require_toml_str(value, field=field)
    if text not in choices:
        raise ConfigurationError(
            "Configuration field has an unsupported choice value",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": field},
        )
    return text


def _normalize_delimiter_value(
    value: object,
    *,
    field: str,
    allowed: frozenset[str],
) -> str:
    text = _require_toml_str(value, field=field, allow_empty=True)
    normalized = "\t" if text in {"\\t", "tab", "TAB"} else text
    if normalized not in allowed:
        raise ConfigurationError(
            "Unsupported CSV delimiter in configuration file",
            code="INVALID_CSV_DELIMITER",
            safe_context={"field": field},
        )
    return normalized


def _validate_encoding_text(encoding: str, *, field: str) -> str:
    try:
        codec_info = codecs.lookup(encoding)
    except LookupError as exc:
        raise ConfigurationError(
            "Unknown text encoding in configuration file",
            code="INVALID_ENCODING",
            safe_context={"field": field},
        ) from exc
    if not getattr(codec_info, "_is_text_encoding", True):
        raise ConfigurationError(
            "Configured encoding is not a text encoding",
            code="INVALID_ENCODING",
            safe_context={"field": field},
        )
    return encoding


def _parse_fee_rules(raw_rules: object) -> tuple[FeeRule, ...]:
    if not isinstance(raw_rules, list):
        raise ConfigurationError(
            "fees.rules must be an array of tables ([[fees.rules]])",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": "fees.rules"},
        )
    parsed: list[FeeRule] = []
    seen_names: set[str] = set()
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, Mapping):
            raise ConfigurationError(
                "Each entry in fees.rules must be a TOML table",
                code="INVALID_CONFIG_VALUE",
                safe_context={"field": f"fees.rules[{idx}]"},
            )
        _check_allowed_keys(item, _ALLOWED_FEE_RULE_KEYS, section="fees.rules")
        if "name" not in item or "rate_bps" not in item:
            raise ConfigurationError(
                "Each fees.rules entry requires 'name' and 'rate_bps'",
                code="INVALID_FEE_RULE",
                safe_context={"field": "fees.rules"},
            )
        name = _require_toml_str(item["name"], field="fees.rules.name").strip()
        if name in seen_names:
            raise ConfigurationError(
                "Duplicate fee rule name in configuration file",
                code="DUPLICATE_FEE_RULE",
                safe_context={"field": "fees.rules"},
            )
        seen_names.add(name)

        rate_bps = _require_toml_int(item["rate_bps"], field="fees.rules.rate_bps", minimum=0)
        fixed_minor = (
            _require_toml_int(item["fixed_minor"], field="fees.rules.fixed_minor", minimum=0)
            if "fixed_minor" in item
            else 0
        )
        min_fee_minor = (
            _require_toml_int(
                item["min_fee_minor"], field="fees.rules.min_fee_minor", minimum=0
            )
            if "min_fee_minor" in item
            else None
        )
        max_fee_minor = (
            _require_toml_int(
                item["max_fee_minor"], field="fees.rules.max_fee_minor", minimum=0
            )
            if "max_fee_minor" in item
            else None
        )
        try:
            rule = FeeRule(
                name=name,
                rate_bps=rate_bps,
                fixed_minor=fixed_minor,
                min_fee_minor=min_fee_minor,
                max_fee_minor=max_fee_minor,
            )
        except ValueError as exc:
            raise ConfigurationError(
                "Invalid fee rule bounds (min_fee_minor must be <= max_fee_minor)",
                code="INVALID_FEE_RULE",
                safe_context={"field": "fees.rules"},
            ) from exc
        parsed.append(rule)
    return tuple(parsed)


def _parse_side_section(
    table: Mapping[str, object] | None,
    *,
    section: str,
) -> SideFileConfig:
    if table is None:
        return SideFileConfig()

    _check_allowed_keys(table, _ALLOWED_SIDE_KEYS, section=section)

    side_format = (
        _require_toml_choice(
            table["format"], field=f"{section}.format", choices=_ALLOWED_SIDE_FORMATS
        )
        if "format" in table
        else None
    )
    sheet = (
        _require_toml_str(table["sheet"], field=f"{section}.sheet")
        if "sheet" in table
        else None
    )
    encoding = (
        _validate_encoding_text(
            _require_toml_str(table["encoding"], field=f"{section}.encoding"),
            field=f"{section}.encoding",
        )
        if "encoding" in table
        else None
    )
    delimiter = (
        _normalize_delimiter_value(
            table["delimiter"],
            field=f"{section}.delimiter",
            allowed=_ALLOWED_INPUT_DELIMITERS,
        )
        if "delimiter" in table
        else None
    )
    skip_rows = (
        _require_toml_int(table["skip_rows"], field=f"{section}.skip_rows", minimum=0)
        if "skip_rows" in table
        else None
    )
    date_format = (
        _require_toml_choice(
            table["date_format"], field=f"{section}.date_format", choices=_ALLOWED_DATE_FORMATS
        )
        if "date_format" in table
        else None
    )
    decimal_convention = (
        _require_toml_choice(
            table["decimal_convention"],
            field=f"{section}.decimal_convention",
            choices=_ALLOWED_DECIMAL_CONVENTIONS,
        )
        if "decimal_convention" in table
        else None
    )
    date_col = (
        _require_toml_str(table["date_col"], field=f"{section}.date_col")
        if "date_col" in table
        else None
    )
    value_date_col = (
        _require_toml_str(table["value_date_col"], field=f"{section}.value_date_col")
        if "value_date_col" in table
        else None
    )
    amount_col = (
        _require_toml_str(table["amount_col"], field=f"{section}.amount_col")
        if "amount_col" in table
        else None
    )
    credit_col = (
        _require_toml_str(table["credit_col"], field=f"{section}.credit_col")
        if "credit_col" in table
        else None
    )
    debit_col = (
        _require_toml_str(table["debit_col"], field=f"{section}.debit_col")
        if "debit_col" in table
        else None
    )
    desc_col = (
        _require_toml_str(table["desc_col"], field=f"{section}.desc_col", allow_empty=True)
        if "desc_col" in table
        else None
    )
    currency_col = (
        _require_toml_str(table["currency_col"], field=f"{section}.currency_col")
        if "currency_col" in table
        else None
    )
    strong_key_col = (
        _require_toml_str(table["strong_key_col"], field=f"{section}.strong_key_col")
        if "strong_key_col" in table
        else None
    )
    counterparty_col = (
        _require_toml_str(table["counterparty_col"], field=f"{section}.counterparty_col")
        if "counterparty_col" in table
        else None
    )
    raw_id_col = (
        _require_toml_str(table["id_col"], field=f"{section}.id_col")
        if "id_col" in table
        else None
    )
    raw_record_id_col = (
        _require_toml_str(table["record_id_col"], field=f"{section}.record_id_col")
        if "record_id_col" in table
        else None
    )
    if raw_id_col is not None and raw_record_id_col is not None:
        raise ConfigurationError(
            "Cannot configure id_col together with record_id_col",
            code="INVALID_COLUMN_MAPPING",
            safe_context={"section": section},
        )
    id_col = raw_id_col if raw_id_col is not None else raw_record_id_col

    if amount_col is not None and (credit_col is not None or debit_col is not None):
        raise ConfigurationError(
            "Cannot configure amount_col together with credit_col or debit_col",
            code="INVALID_COLUMN_MAPPING",
            safe_context={"section": section},
        )
    if (credit_col is None) != (debit_col is None):
        raise ConfigurationError(
            "Both credit_col and debit_col must be configured together",
            code="INVALID_COLUMN_MAPPING",
            safe_context={"section": section},
        )
    if credit_col is not None and debit_col is not None and credit_col.strip() == debit_col.strip():
        raise ConfigurationError(
            "credit_col and debit_col must be distinct columns",
            code="INVALID_COLUMN_MAPPING",
            safe_context={"section": section},
        )

    ignore_patterns: tuple[str, ...] | None = None
    if "ignore_description_patterns" in table:
        raw_patterns = table["ignore_description_patterns"]
        if not isinstance(raw_patterns, list):
            raise ConfigurationError(
                "ignore_description_patterns must be a list of non-empty strings",
                code="INVALID_CONFIG_VALUE",
                safe_context={"field": f"{section}.ignore_description_patterns"},
            )
        cleaned_patterns: list[str] = []
        for item in raw_patterns:
            if not isinstance(item, str) or not normalize_description(item):
                raise ConfigurationError(
                    "ignore_description_patterns elements must be non-empty strings",
                    code="INVALID_CONFIG_VALUE",
                    safe_context={"field": f"{section}.ignore_description_patterns"},
                )
            cleaned_patterns.append(item)
        ignore_patterns = tuple(cleaned_patterns)

    return SideFileConfig(
        format=side_format,
        sheet=sheet,
        encoding=encoding,
        delimiter=delimiter,
        skip_rows=skip_rows,
        date_format=date_format,
        decimal_convention=decimal_convention,
        date_col=date_col,
        value_date_col=value_date_col,
        amount_col=amount_col,
        credit_col=credit_col,
        debit_col=debit_col,
        desc_col=desc_col,
        currency_col=currency_col,
        strong_key_col=strong_key_col,
        counterparty_col=counterparty_col,
        id_col=id_col,
        ignore_description_patterns=ignore_patterns,
    )


def _read_config_bytes(resolved_path: Path) -> bytes:
    try:
        stat_size = resolved_path.stat().st_size
    except OSError as exc:
        raise InputSecurityError(
            "Unable to inspect configuration file",
            code="SOURCE_IO_ERROR",
            safe_context={"os_error_type": type(exc).__name__},
        ) from exc

    check_file_size(stat_size, MAX_CONFIG_BYTES)

    try:
        with resolved_path.open("rb") as handle:
            raw_bytes = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise InputSecurityError(
            "Failed while reading configuration file",
            code="SOURCE_IO_ERROR",
            safe_context={"os_error_type": type(exc).__name__},
        ) from exc

    check_file_size(len(raw_bytes), MAX_CONFIG_BYTES)
    return raw_bytes


def load_run_config(
    path: Path,
    *,
    base_dir: Path | None = None,
    allow_symlinks: bool = False,
) -> RunFileConfig:
    """Safely load and strictly validate a `lastro.toml` configuration file."""
    if not isinstance(path, Path):
        raise TypeError(f"path must be pathlib.Path, got {type(path).__name__}")
    if base_dir is not None and not isinstance(base_dir, Path):
        raise TypeError(f"base_dir must be pathlib.Path | None, got {type(base_dir).__name__}")
    if not isinstance(allow_symlinks, bool):
        raise TypeError(f"allow_symlinks must be bool, got {type(allow_symlinks).__name__}")

    resolved_path = resolve_safe_path(
        path,
        base_dir=base_dir,
        allow_symlinks=allow_symlinks,
    )
    if not resolved_path.exists():
        raise InputSecurityError(
            "Configuration file does not exist",
            code="SOURCE_NOT_FOUND",
            safe_context={"field": "config"},
        )
    if resolved_path.is_dir():
        raise InputSecurityError(
            "Configuration path points to a directory",
            code="SOURCE_IS_DIRECTORY",
            safe_context={"field": "config"},
        )

    raw_bytes = _read_config_bytes(resolved_path)
    if b"\x00" in raw_bytes:
        raise ConfigurationError(
            "Configuration file contains forbidden null byte",
            code="INVALID_TOML_CONFIG",
        )

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        raw_parsed: Mapping[str, object] = tomllib.loads(text)
    except (UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigurationError(
            "Invalid TOML syntax or UTF-8 encoding in configuration file",
            code="INVALID_TOML_CONFIG",
        ) from exc

    _check_allowed_keys(raw_parsed, _ALLOWED_TOP_SECTIONS, section="root")

    # [run]
    run_tbl = _require_table(raw_parsed, "run")
    engine: str | None = None
    currency: CurrencyCode | None = None
    timezone_name: str | None = None
    permissive: bool | None = None
    no_ofx_fitid_key: bool | None = None
    allow_naive_timestamps: bool | None = None
    seed: int | None = None
    decisions_file: str | None = None
    if run_tbl is not None:
        _check_allowed_keys(run_tbl, _ALLOWED_RUN_KEYS, section="run")
        if "engine" in run_tbl:
            engine = _require_toml_choice(
                run_tbl["engine"], field="run.engine", choices=_ALLOWED_ENGINES
            )
        if "currency" in run_tbl:
            raw_curr = _require_toml_str(run_tbl["currency"], field="run.currency").strip().upper()
            try:
                currency = CurrencyCode(raw_curr)
            except (TypeError, ValueError) as exc:
                raise ConfigurationError(
                    "Invalid ISO 4217 currency code in run.currency",
                    code="INVALID_CURRENCY_CONFIG",
                    safe_context={"field": "run.currency"},
                ) from exc
        if "timezone" in run_tbl:
            tz_val = _require_toml_str(run_tbl["timezone"], field="run.timezone")
            # Delegate IANA / fixed-offset validation to domain DateWindowPolicy.
            DateWindowPolicy(timezone_name=tz_val)
            timezone_name = tz_val
        if "permissive" in run_tbl:
            permissive = _require_toml_bool(run_tbl["permissive"], field="run.permissive")
        if "no_ofx_fitid_key" in run_tbl:
            no_ofx_fitid_key = _require_toml_bool(
                run_tbl["no_ofx_fitid_key"], field="run.no_ofx_fitid_key"
            )
        if "allow_naive_timestamps" in run_tbl:
            allow_naive_timestamps = _require_toml_bool(
                run_tbl["allow_naive_timestamps"], field="run.allow_naive_timestamps"
            )
        if "seed" in run_tbl:
            seed = _require_toml_int(run_tbl["seed"], field="run.seed")
        if "decisions_file" in run_tbl:
            decisions_file = _require_toml_str(
                run_tbl["decisions_file"], field="run.decisions_file"
            ).strip()

    # [window]
    win_tbl = _require_table(raw_parsed, "window")
    days_before: int | None = None
    days_after: int | None = None
    calendar_mode: str | None = None
    holidays: tuple[date, ...] | None = None
    holidays_preset: str | None = None
    if win_tbl is not None:
        _check_allowed_keys(win_tbl, _ALLOWED_WINDOW_KEYS, section="window")
        if "days_before" in win_tbl:
            days_before = _require_toml_int(
                win_tbl["days_before"], field="window.days_before", minimum=0
            )
        if "days_after" in win_tbl:
            days_after = _require_toml_int(
                win_tbl["days_after"], field="window.days_after", minimum=0
            )
        if "calendar_mode" in win_tbl:
            calendar_mode = _require_toml_choice(
                win_tbl["calendar_mode"],
                field="window.calendar_mode",
                choices=_ALLOWED_CALENDAR_MODES,
            )
        if "holidays" in win_tbl:
            raw_holidays = win_tbl["holidays"]
            if not isinstance(raw_holidays, list):
                raise ConfigurationError(
                    "window.holidays must be a list of ISO YYYY-MM-DD strings",
                    code="INVALID_CONFIG_VALUE",
                    safe_context={"field": "window.holidays"},
                )
            parsed_holidays: set[date] = set()
            for item in raw_holidays:
                if not isinstance(item, str) or _ISO_DATE_STR_RE.match(item) is None:
                    raise ConfigurationError(
                        "Each entry in window.holidays must be an ISO YYYY-MM-DD string",
                        code="INVALID_CONFIG_VALUE",
                        safe_context={"field": "window.holidays"},
                    )
                try:
                    parsed_holidays.add(date.fromisoformat(item))
                except ValueError as exc:
                    raise ConfigurationError(
                        "Invalid calendar date in window.holidays",
                        code="INVALID_CONFIG_VALUE",
                        safe_context={"field": "window.holidays"},
                    ) from exc
            holidays = tuple(sorted(parsed_holidays))
        if "holidays_preset" in win_tbl:
            raw_preset = _require_toml_str(
                win_tbl["holidays_preset"], field="window.holidays_preset"
            )
            if raw_preset not in SUPPORTED_HOLIDAY_PRESETS:
                raise ConfigurationError(
                    "Unsupported holidays_preset in window configuration",
                    code="INVALID_HOLIDAYS_PRESET",
                    safe_context={"field": "window.holidays_preset"},
                )
            holidays_preset = raw_preset

    # [tolerance]
    tol_tbl = _require_table(raw_parsed, "tolerance")
    max_residual_minor: int | None = None
    tie_epsilon: int | None = None
    if tol_tbl is not None:
        _check_allowed_keys(tol_tbl, _ALLOWED_TOLERANCE_KEYS, section="tolerance")
        if "max_residual_minor" in tol_tbl:
            max_residual_minor = _require_toml_int(
                tol_tbl["max_residual_minor"], field="tolerance.max_residual_minor", minimum=0
            )
        if "tie_epsilon" in tol_tbl:
            tie_epsilon = _require_toml_int(
                tol_tbl["tie_epsilon"], field="tolerance.tie_epsilon", minimum=0
            )

    # [matching]
    match_tbl = _require_table(raw_parsed, "matching")
    description_weight: int | None = None
    if match_tbl is not None:
        _check_allowed_keys(match_tbl, _ALLOWED_MATCHING_KEYS, section="matching")
        if "description_weight" in match_tbl:
            description_weight = _require_toml_int(
                match_tbl["description_weight"],
                field="matching.description_weight",
                minimum=0,
            )

    # [budgets]
    bud_tbl = _require_table(raw_parsed, "budgets")
    max_component_size: int | None = None
    max_group_size: int | None = None
    max_search_nodes: int | None = None
    component_timeout_ms: int | None = None
    if bud_tbl is not None:
        _check_allowed_keys(bud_tbl, _ALLOWED_BUDGET_KEYS, section="budgets")
        if "max_component_size" in bud_tbl:
            max_component_size = _require_toml_int(
                bud_tbl["max_component_size"], field="budgets.max_component_size", minimum=2
            )
        if "max_group_size" in bud_tbl:
            max_group_size = _require_toml_int(
                bud_tbl["max_group_size"], field="budgets.max_group_size", minimum=2
            )
        if "max_search_nodes" in bud_tbl:
            max_search_nodes = _require_toml_int(
                bud_tbl["max_search_nodes"], field="budgets.max_search_nodes", minimum=1
            )
        if "component_timeout_ms" in bud_tbl:
            component_timeout_ms = _require_toml_int(
                bud_tbl["component_timeout_ms"], field="budgets.component_timeout_ms", minimum=1
            )
        if (
            max_group_size is not None
            and max_component_size is not None
            and max_group_size > max_component_size
        ):
            raise ConfigurationError(
                "budgets.max_group_size must be <= budgets.max_component_size",
                code="INCOHERENT_BUDGETS",
                safe_context={
                    "max_group_size": max_group_size,
                    "max_component_size": max_component_size,
                },
            )

    # [fees]
    fees_tbl = _require_table(raw_parsed, "fees")
    rounding: str | None = None
    fee_order: str | None = None
    fee_rules: tuple[FeeRule, ...] | None = None
    if fees_tbl is not None:
        _check_allowed_keys(fees_tbl, _ALLOWED_FEE_KEYS, section="fees")
        if "rounding" in fees_tbl:
            rounding = _require_toml_choice(
                fees_tbl["rounding"], field="fees.rounding", choices=_ALLOWED_ROUNDING_MODES
            )
        if "order" in fees_tbl:
            fee_order = _require_toml_choice(
                fees_tbl["order"], field="fees.order", choices=_ALLOWED_FEE_ORDERS
            )
        if "rules" in fees_tbl:
            fee_rules = _parse_fee_rules(fees_tbl["rules"])

    # [left] / [right]
    left_cfg = _parse_side_section(_require_table(raw_parsed, "left"), section="left")
    right_cfg = _parse_side_section(_require_table(raw_parsed, "right"), section="right")

    # [output]
    out_tbl = _require_table(raw_parsed, "output")
    overwrite: bool | None = None
    redact_html: bool | None = None
    redact_csv: bool | None = None
    redact_json: bool | None = None
    csv_delimiter: str | None = None
    if out_tbl is not None:
        _check_allowed_keys(out_tbl, _ALLOWED_OUTPUT_KEYS, section="output")
        if "overwrite" in out_tbl:
            overwrite = _require_toml_bool(out_tbl["overwrite"], field="output.overwrite")
        if "redact_html" in out_tbl:
            redact_html = _require_toml_bool(out_tbl["redact_html"], field="output.redact_html")
        if "redact_csv" in out_tbl:
            redact_csv = _require_toml_bool(out_tbl["redact_csv"], field="output.redact_csv")
        if "redact_json" in out_tbl:
            redact_json = _require_toml_bool(out_tbl["redact_json"], field="output.redact_json")
        if "csv_delimiter" in out_tbl:
            csv_delimiter = _normalize_delimiter_value(
                out_tbl["csv_delimiter"],
                field="output.csv_delimiter",
                allowed=_ALLOWED_CSV_OUTPUT_DELIMITERS,
            )

    return RunFileConfig(
        engine=engine,
        currency=currency,
        timezone=timezone_name,
        permissive=permissive,
        no_ofx_fitid_key=no_ofx_fitid_key,
        allow_naive_timestamps=allow_naive_timestamps,
        seed=seed,
        decisions_file=decisions_file,
        days_before=days_before,
        days_after=days_after,
        calendar_mode=calendar_mode,
        holidays=holidays,
        holidays_preset=holidays_preset,
        max_residual_minor=max_residual_minor,
        tie_epsilon=tie_epsilon,
        description_weight=description_weight,
        max_component_size=max_component_size,
        max_group_size=max_group_size,
        max_search_nodes=max_search_nodes,
        component_timeout_ms=component_timeout_ms,
        rounding=rounding,
        fee_order=fee_order,
        fee_rules=fee_rules,
        left=left_cfg,
        right=right_cfg,
        overwrite=overwrite,
        redact_html=redact_html,
        redact_csv=redact_csv,
        redact_json=redact_json,
        csv_delimiter=csv_delimiter,
    )


__all__ = [
    "MAX_CONFIG_BYTES",
    "RunFileConfig",
    "SideFileConfig",
    "load_run_config",
]
