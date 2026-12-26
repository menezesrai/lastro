"""Official stdlib CLI for Lastro (`ui`, `run`, `inspect`, `init`, and `bench`)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections.abc import Sequence
from dataclasses import replace
from datetime import date
from pathlib import Path
from typing import NoReturn

from lastro import __version__
from lastro.bench.evaluation import Evaluation, Ratio, Scores, evaluate
from lastro.bench.generator import generate_dataset
from lastro.bench.scale import (
    ScaleBenchmarkReport,
    format_scale_table,
    generate_dense_window_dataset,
    generate_sparse_scale_dataset,
    run_scale_benchmark,
)
from lastro.domain.config import (
    CalendarMode,
    DateWindowPolicy,
    ReconciliationConfig,
    ResourceBudgets,
    TolerancePolicy,
)
from lastro.domain.decisions import ReconciliationResult
from lastro.domain.errors import (
    ConfigurationError,
    CurrencyMismatchError,
    InputSecurityError,
    InvariantViolationError,
    LastroError,
    ResourceLimitError,
)
from lastro.domain.money import CurrencyCode, FeeCalculationOrder, FeeRule, RoundingMode
from lastro.domain.overrides import ManualDecisions
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.exact import exact_pipeline
from lastro.engine.global_pipeline import global_pipeline
from lastro.engine.pairwise import PairwiseCostPolicy
from lastro.engine.pipeline import ReconciliationPipeline
from lastro.io.config_loader import RunFileConfig, SideFileConfig, load_run_config
from lastro.io.csv_exporter import CsvExportOptions, CsvResultExporter
from lastro.io.csv_loader import CsvColumnMapping, CsvLoadOptions, CsvRecordLoader
from lastro.io.decisions_loader import load_manual_decisions
from lastro.io.html_exporter import HtmlExportOptions, HtmlResultExporter
from lastro.io.inspector import SourceInspection, inspect_source
from lastro.io.json_exporter import JsonResultExporter
from lastro.io.normalizer import DateFormatMode, DecimalConvention
from lastro.io.ofx_loader import OfxLoadOptions, OfxRecordLoader
from lastro.io.xlsx_loader import XlsxLoadOptions, XlsxRecordLoader
from lastro.ports.ingestion import LoadOutput
from lastro.security.paths import atomic_write_bytes, resolve_safe_path
from lastro.security.redaction import redact_text
from lastro.ui.desktop import run_ui_desktop
from lastro.ui.server import UIServerConfig, run_ui_server

EXIT_OK = 0
EXIT_CONFIG_ERROR = 2
EXIT_INPUT_OR_SECURITY_ERROR = 3
EXIT_INVARIANT_ERROR = 4

_FLAG_TOKEN_RE = re.compile(r"--[a-z][a-z0-9-]*")
_ISO_HOLIDAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class _SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that never echoes raw user values on CLI errors."""

    def error(self, message: str) -> NoReturn:
        known_flags = {
            flag
            for flag in _FLAG_TOKEN_RE.findall(message)
            if flag in self._option_string_actions
        }
        lower = message.lower()

        if "unrecognized arguments:" in lower:
            safe_msg = "Argumento de linha de comando desconhecido ou inválido"
        elif "the following arguments are required:" in lower:
            if known_flags:
                ordered = ", ".join(sorted(known_flags))
                safe_msg = f"Argumentos obrigatórios ausentes: {ordered}"
            else:
                safe_msg = "Argumentos obrigatórios ausentes na linha de comando"
        elif "invalid choice:" in lower:
            if known_flags:
                ordered = ", ".join(sorted(known_flags))
                safe_msg = f"Valor inválido para a opção {ordered}"
            else:
                safe_msg = "Subcomando ou opção inválida na linha de comando"
        elif known_flags:
            ordered = ", ".join(sorted(known_flags))
            safe_msg = f"Valor inválido ou ausente para a opção {ordered}"
        else:
            safe_msg = "Argumentos de linha de comando inválidos"

        raise ConfigurationError(
            safe_msg,
            code="CLI_ARGUMENT_ERROR",
            safe_context={"parser": self.prog},
        )

_DECIMAL_CONVENTION_MAP: dict[str, DecimalConvention] = {
    "auto": DecimalConvention.AUTO,
    "br": DecimalConvention.BR,
    "us": DecimalConvention.US,
    "iso": DecimalConvention.ISO,
}

_DATE_FORMAT_MAP: dict[str, DateFormatMode] = {
    "auto": DateFormatMode.AUTO,
    "iso": DateFormatMode.ISO,
    "br": DateFormatMode.BR,
    "us": DateFormatMode.US,
}

_CALENDAR_MODE_MAP: dict[str, CalendarMode] = {
    "calendar": CalendarMode.CALENDAR_DAYS,
    "business": CalendarMode.BUSINESS_DAYS,
}

_ROUNDING_MAP: dict[str, RoundingMode] = {
    "half_up": RoundingMode.HALF_UP,
    "half_even": RoundingMode.HALF_EVEN,
    "floor": RoundingMode.FLOOR,
    "ceiling": RoundingMode.CEILING,
}

_FEE_ORDER_MAP: dict[str, FeeCalculationOrder] = {
    "before_sum": FeeCalculationOrder.BEFORE_SUM,
    "after_sum": FeeCalculationOrder.AFTER_SUM,
}


def _parse_currency(raw: str) -> CurrencyCode:
    cleaned = raw.strip().upper()
    try:
        return CurrencyCode(cleaned)
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(
            "Invalid ISO 4217 currency code in --currency",
            code="INVALID_CURRENCY_CONFIG",
            safe_context={"field": "currency"},
        ) from exc


def _parse_delimiter(raw: str | None) -> str | None:
    if raw is None:
        return None
    if raw in {"\\t", "tab", "TAB"}:
        return "\t"
    return raw


def _parse_non_negative_int_token(token: str, field_name: str) -> int:
    stripped = token.strip()
    if not stripped or not stripped.isascii() or not stripped.isdigit():
        raise ConfigurationError(
            f"Invalid integer value for {field_name} in --fee-rule",
            code="INVALID_FEE_RULE",
            safe_context={"field": field_name},
        )
    return int(stripped)


def _parse_fee_rule(spec: str) -> FeeRule:
    parts = spec.split(":")
    if len(parts) not in {2, 3}:
        raise ConfigurationError(
            "Invalid --fee-rule format; expected name:rate_bps[:fixed_minor]",
            code="INVALID_FEE_RULE",
            safe_context={"field": "fee_rule"},
        )
    name = parts[0].strip()
    if not name:
        raise ConfigurationError(
            "Fee rule name cannot be empty in --fee-rule",
            code="INVALID_FEE_RULE",
            safe_context={"field": "fee_rule"},
        )
    rate_bps = _parse_non_negative_int_token(parts[1], "rate_bps")
    fixed_minor = _parse_non_negative_int_token(parts[2], "fixed_minor") if len(parts) == 3 else 0
    try:
        return FeeRule(name=name, rate_bps=rate_bps, fixed_minor=fixed_minor)
    except ValueError as exc:
        raise ConfigurationError(
            "Invalid fee rule parameters",
            code="INVALID_FEE_RULE",
            safe_context={"field": "fee_rule"},
        ) from exc


def _parse_holiday_date(raw: str) -> date:
    cleaned = raw.strip()
    if _ISO_HOLIDAY_RE.match(cleaned) is None:
        raise ConfigurationError(
            "Invalid holiday date in --holiday; expected ISO YYYY-MM-DD",
            code="INVALID_HOLIDAY_DATE",
            safe_context={"field": "holiday"},
        )
    try:
        return date.fromisoformat(cleaned)
    except ValueError as exc:
        raise ConfigurationError(
            "Invalid calendar date in --holiday; expected ISO YYYY-MM-DD",
            code="INVALID_HOLIDAY_DATE",
            safe_context={"field": "holiday"},
        ) from exc


def _resolve_input_format(path: Path, requested: str) -> str:
    if requested in {"csv", "ofx", "xlsx"}:
        return requested
    suffix = path.suffix.lower()
    if suffix in {".ofx", ".qfx"}:
        return "ofx"
    if suffix == ".xlsx":
        return "xlsx"
    return "csv"


def _load_side_xlsx(
    *,
    path: Path,
    side: Side,
    config: ReconciliationConfig,
    columns: CsvColumnMapping,
    desc_is_implicit: bool,
    sheet_name: str | None,
    default_currency: CurrencyCode,
    decimal_convention: DecimalConvention,
    date_format: DateFormatMode,
    allow_naive_timestamps: bool,
    timezone_name: str,
    skip_rows: int,
    strict: bool,
    base_dir: Path | None,
    ignore_description_patterns: tuple[str, ...] = (),
) -> LoadOutput:
    options = XlsxLoadOptions(
        mapping=columns,
        sheet_name=sheet_name,
        default_currency=default_currency,
        decimal_convention=decimal_convention,
        date_format=date_format,
        timezone_name=timezone_name,
        allow_naive_timestamps=allow_naive_timestamps,
        skip_rows=skip_rows,
        ignore_description_patterns=ignore_description_patterns,
        strict=strict,
        base_dir=base_dir,
    )
    try:
        return XlsxRecordLoader(options).load(path, side=side, config=config)
    except InputSecurityError as exc:
        if (
            desc_is_implicit
            and exc.code == "MISSING_REQUIRED_COLUMNS"
            and exc.safe_context.get("missing_roles") == "description"
        ):
            fallback_columns = replace(columns, description=None)
            fallback_options = replace(options, mapping=fallback_columns)
            return XlsxRecordLoader(fallback_options).load(path, side=side, config=config)
        raise


def _load_side_ofx(
    *,
    path: Path,
    side: Side,
    config: ReconciliationConfig,
    default_currency: CurrencyCode,
    encoding: str | None,
    strict: bool,
    use_fitid_as_strong_key: bool,
    base_dir: Path | None,
) -> LoadOutput:
    options = OfxLoadOptions(
        default_currency=default_currency,
        timezone_name=config.window.timezone_name,
        encoding=encoding,
        strict=strict,
        use_fitid_as_strong_key=use_fitid_as_strong_key,
        base_dir=base_dir,
    )
    return OfxRecordLoader(options).load(path, side=side, config=config)


def _load_side_csv(
    *,
    path: Path,
    side: Side,
    config: ReconciliationConfig,
    columns: CsvColumnMapping,
    desc_is_implicit: bool,
    default_currency: CurrencyCode,
    decimal_convention: DecimalConvention,
    date_mode: DateFormatMode,
    allow_naive_timestamps: bool,
    timezone_name: str,
    delimiter: str | None,
    encoding: str,
    skip_rows: int,
    strict: bool,
    base_dir: Path | None,
    ignore_description_patterns: tuple[str, ...] = (),
) -> LoadOutput:
    options = CsvLoadOptions(
        columns=columns,
        default_currency=default_currency,
        decimal_convention=decimal_convention,
        date_mode=date_mode,
        allow_naive_timestamps=allow_naive_timestamps,
        timezone_name=timezone_name,
        delimiter=delimiter,
        encoding=encoding,
        skip_rows=skip_rows,
        strict=strict,
        base_dir=base_dir,
        ignore_description_patterns=ignore_description_patterns,
    )
    try:
        return CsvRecordLoader(options).load(path, side=side, config=config)
    except InputSecurityError as exc:
        if (
            desc_is_implicit
            and exc.code == "MISSING_REQUIRED_COLUMNS"
            and exc.safe_context.get("missing_roles") == "description"
        ):
            fallback_columns = replace(columns, description=None)
            fallback_options = replace(options, columns=fallback_columns)
            return CsvRecordLoader(fallback_options).load(path, side=side, config=config)
        raise


def _select_pipeline(
    engine_name: str,
    *,
    description_weight: int = 0,
) -> ReconciliationPipeline:
    policy = PairwiseCostPolicy(description_mismatch_weight=description_weight)
    if engine_name == "exact":
        if description_weight > 0:
            raise ConfigurationError(
                "description_weight requer o motor 'global'",
                code="UNSUPPORTED_ENGINE_OPTION",
                safe_context={"field": "description_weight"},
            )
        return exact_pipeline()
    if engine_name == "global":
        return global_pipeline(policy=policy)
    raise ConfigurationError(
        "Unknown reconciliation engine requested",
        code="INVALID_ENGINE",
        safe_context={"field": "engine"},
    )


def _paths_collide(first: Path, second: Path) -> bool:
    if os.path.normcase(str(first)) == os.path.normcase(str(second)):
        return True
    if first.exists() and second.exists():
        try:
            return os.path.samefile(first, second)
        except OSError:
            return False
    return False


def _validate_output_paths(
    *,
    input_paths: Sequence[Path],
    json_out: Path | None,
    html_out: Path | None,
    csv_out: Path | None = None,
    base_dir: Path | None,
    overwrite: bool,
) -> tuple[Path | None, Path | None, Path | None]:
    """Resolve and pre-validate all output destinations before any write occurs."""
    resolved_inputs = [
        resolve_safe_path(in_path, base_dir=base_dir, allow_symlinks=False)
        for in_path in input_paths
    ]
    resolved_json = (
        resolve_safe_path(json_out, base_dir=base_dir, allow_symlinks=False)
        if json_out is not None
        else None
    )
    resolved_html = (
        resolve_safe_path(html_out, base_dir=base_dir, allow_symlinks=False)
        if html_out is not None
        else None
    )
    resolved_csv = (
        resolve_safe_path(csv_out, base_dir=base_dir, allow_symlinks=False)
        if csv_out is not None
        else None
    )

    active_outputs: list[tuple[str, Path]] = []
    for label, out_path in (
        ("json_out", resolved_json),
        ("html_out", resolved_html),
        ("csv_out", resolved_csv),
    ):
        if out_path is not None:
            active_outputs.append((label, out_path))

    for i in range(len(active_outputs)):
        _, path_a = active_outputs[i]
        for j in range(i + 1, len(active_outputs)):
            _, path_b = active_outputs[j]
            if (
                _paths_collide(path_a, path_b)
                or any(_paths_collide(path_a, p) for p in path_b.parents)
                or any(_paths_collide(path_b, p) for p in path_a.parents)
            ):
                raise InputSecurityError(
                    "Output paths collide; output files must target distinct paths",
                    code="OUTPUT_PATH_COLLISION",
                    safe_context={"collision": "output_output"},
                )

    for output_label, out_path in active_outputs:
        for in_path in resolved_inputs:
            if _paths_collide(out_path, in_path):
                raise InputSecurityError(
                    "Output path collides with an input file",
                    code="OUTPUT_PATH_COLLISION",
                    safe_context={"collision": "input_output", "target": output_label},
                )
        if out_path.is_symlink():
            raise InputSecurityError(
                "Symbolic links are not permitted as output destinations",
                code="SYMLINK_NOT_ALLOWED",
                safe_context={"target": output_label},
            )
        if out_path.is_dir():
            raise InputSecurityError(
                "Output path points to an existing directory",
                code="OUTPUT_IS_DIRECTORY",
                safe_context={"target": output_label},
            )
        if not overwrite and out_path.exists():
            raise InputSecurityError(
                "Destination file already exists and overwrite is disabled",
                code="OVERWRITE_NOT_ALLOWED",
                safe_context={"target": output_label, "overwrite": False},
            )
        for parent in out_path.parents:
            if parent.exists():
                if not parent.is_dir():
                    raise InputSecurityError(
                        "Output parent path exists and is not a directory",
                        code="OUTPUT_PARENT_NOT_DIRECTORY",
                        safe_context={"target": output_label},
                    )
                break

    return resolved_json, resolved_html, resolved_csv


def _export_artifacts(
    result: ReconciliationResult,
    *,
    input_paths: Sequence[Path] = (),
    json_out: Path | None,
    html_out: Path | None,
    csv_out: Path | None = None,
    overwrite: bool,
    base_dir: Path | None,
    redact_html_pii: bool,
    redact_csv_pii: bool = True,
    redact_json_pii: bool = False,
    csv_delimiter: str = ";",
    html_title: str,
    records: Sequence[CanonicalRecord] | None = None,
    trusted_record_ids: frozenset[str] = frozenset(),
) -> tuple[Path | None, Path | None, Path | None]:
    csv_options = CsvExportOptions(
        delimiter=csv_delimiter,
        overwrite=overwrite,
        base_dir=base_dir,
        redact_pii=redact_csv_pii,
        trusted_record_ids=trusted_record_ids,
    )
    _validate_output_paths(
        input_paths=input_paths,
        json_out=json_out,
        html_out=html_out,
        csv_out=csv_out,
        base_dir=base_dir,
        overwrite=overwrite,
    )
    written_json: Path | None = None
    written_html: Path | None = None
    written_csv: Path | None = None
    if json_out is not None:
        written_json = JsonResultExporter(
            base_dir=base_dir,
            redact_pii=redact_json_pii,
            trusted_record_ids=trusted_record_ids,
        ).export(result, json_out, overwrite=overwrite)
    if html_out is not None:
        html_options = HtmlExportOptions(
            title=html_title,
            overwrite=overwrite,
            base_dir=base_dir,
            redact_pii=redact_html_pii,
            trusted_record_ids=trusted_record_ids,
        )
        written_html = HtmlResultExporter(html_options).export(
            result, html_out, overwrite=overwrite, records=records
        )
    if csv_out is not None:
        written_csv = CsvResultExporter(csv_options).export(
            result, csv_out, overwrite=overwrite, records=records
        )
    return written_json, written_html, written_csv


def _resolve_str(
    args: argparse.Namespace,
    attr: str,
    toml_val: str | None,
    default: str,
) -> str:
    cli_val: object = getattr(args, attr, None)
    if isinstance(cli_val, str):
        return cli_val
    if toml_val is not None:
        return toml_val
    return default


def _resolve_int(
    args: argparse.Namespace,
    attr: str,
    toml_val: int | None,
    default: int,
) -> int:
    cli_val: object = getattr(args, attr, None)
    if isinstance(cli_val, int) and not isinstance(cli_val, bool):
        return cli_val
    if toml_val is not None:
        return toml_val
    return default


def _resolve_bool_flag(
    args: argparse.Namespace,
    attr: str,
    toml_val: bool | None,
    default: bool,
) -> bool:
    cli_val: object = getattr(args, attr, None)
    if isinstance(cli_val, bool):
        return cli_val
    if toml_val is not None:
        return toml_val
    return default


def _resolve_side_str(
    args: argparse.Namespace,
    side_attr: str,
    shared_attr: str,
    toml_val: str | None,
    default: str,
) -> str:
    side_val: object = getattr(args, side_attr, None)
    if isinstance(side_val, str):
        return side_val
    shared_val: object = getattr(args, shared_attr, None)
    if isinstance(shared_val, str):
        return shared_val
    if toml_val is not None:
        return toml_val
    return default


def _resolve_side_opt_str(
    args: argparse.Namespace,
    side_attr: str,
    shared_attr: str,
    toml_val: str | None,
) -> str | None:
    side_val: object = getattr(args, side_attr, None)
    if isinstance(side_val, str):
        return side_val or None
    shared_val: object = getattr(args, shared_attr, None)
    if isinstance(shared_val, str):
        return shared_val or None
    if toml_val is not None:
        return toml_val or None
    return None


def _resolve_side_int(
    args: argparse.Namespace,
    side_attr: str,
    shared_attr: str,
    toml_val: int | None,
    default: int,
) -> int:
    side_val: object = getattr(args, side_attr, None)
    if isinstance(side_val, int) and not isinstance(side_val, bool):
        return side_val
    shared_val: object = getattr(args, shared_attr, None)
    if isinstance(shared_val, int) and not isinstance(shared_val, bool):
        return shared_val
    if toml_val is not None:
        return toml_val
    return default


def _resolve_side_desc(
    args: argparse.Namespace,
    side_attr: str,
    shared_attr: str,
    toml_val: str | None,
) -> tuple[str | None, bool]:
    side_val: object = getattr(args, side_attr, None)
    if isinstance(side_val, str):
        return (side_val or None), True
    shared_val: object = getattr(args, shared_attr, None)
    if isinstance(shared_val, str):
        return (shared_val or None), True
    if toml_val is not None:
        return (toml_val or None), True
    return "description", False


def _resolve_side_amount_columns(
    args: argparse.Namespace,
    *,
    side_prefix: str,
    toml_side: SideFileConfig,
) -> tuple[str | None, str | None, str | None]:
    side_amount: object = getattr(args, f"{side_prefix}_amount_col", None)
    side_credit: object = getattr(args, f"{side_prefix}_credit_col", None)
    side_debit: object = getattr(args, f"{side_prefix}_debit_col", None)
    if (
        isinstance(side_amount, str)
        or isinstance(side_credit, str)
        or isinstance(side_debit, str)
    ):
        return (
            side_amount if isinstance(side_amount, str) else None,
            side_credit if isinstance(side_credit, str) else None,
            side_debit if isinstance(side_debit, str) else None,
        )

    shared_amount: object = getattr(args, "amount_col", None)
    shared_credit: object = getattr(args, "credit_col", None)
    shared_debit: object = getattr(args, "debit_col", None)
    if (
        isinstance(shared_amount, str)
        or isinstance(shared_credit, str)
        or isinstance(shared_debit, str)
    ):
        return (
            shared_amount if isinstance(shared_amount, str) else None,
            shared_credit if isinstance(shared_credit, str) else None,
            shared_debit if isinstance(shared_debit, str) else None,
        )

    if (
        toml_side.amount_col is not None
        or toml_side.credit_col is not None
        or toml_side.debit_col is not None
    ):
        return toml_side.amount_col, toml_side.credit_col, toml_side.debit_col

    return "amount", None, None


def _resolve_side_ignore_patterns(
    args: argparse.Namespace,
    side_attr: str,
    shared_attr: str,
    toml_val: tuple[str, ...] | None,
) -> tuple[str, ...]:
    side_val: object = getattr(args, side_attr, None)
    if isinstance(side_val, list):
        return tuple(str(item) for item in side_val)
    shared_val: object = getattr(args, shared_attr, None)
    if isinstance(shared_val, list):
        return tuple(str(item) for item in shared_val)
    if toml_val is not None:
        return toml_val
    return ()


def _handle_run(args: argparse.Namespace) -> int:
    config_path: Path | None = args.config
    toml_cfg = (
        load_run_config(config_path, base_dir=args.base_dir)
        if config_path is not None
        else RunFileConfig()
    )

    cli_currency: object = getattr(args, "currency", None)
    if isinstance(cli_currency, str):
        currency = _parse_currency(cli_currency)
    elif toml_cfg.currency is not None:
        currency = toml_cfg.currency
    else:
        currency = _parse_currency("BRL")

    cli_fee_rules: object = getattr(args, "fee_rule", None)
    if isinstance(cli_fee_rules, list):
        fee_rules = tuple(_parse_fee_rule(str(spec)) for spec in cli_fee_rules)
    elif toml_cfg.fee_rules is not None:
        fee_rules = toml_cfg.fee_rules
    else:
        fee_rules = ()

    engine_name = _resolve_str(args, "engine", toml_cfg.engine, "global")
    timezone_name = _resolve_str(args, "timezone", toml_cfg.timezone, "UTC")
    days_before = _resolve_int(args, "days_before", toml_cfg.days_before, 1)
    days_after = _resolve_int(args, "days_after", toml_cfg.days_after, 3)
    calendar_mode = _resolve_str(args, "calendar_mode", toml_cfg.calendar_mode, "calendar")

    cli_holidays_preset: object = getattr(args, "holidays_preset", None)
    if isinstance(cli_holidays_preset, str):
        holidays_preset: str | None = (
            None if cli_holidays_preset == "none" else cli_holidays_preset
        )
    else:
        holidays_preset = toml_cfg.holidays_preset

    cli_holidays: object = getattr(args, "holiday", None)
    if isinstance(cli_holidays, list):
        holidays: tuple[date, ...] = tuple(
            sorted({_parse_holiday_date(str(raw)) for raw in cli_holidays})
        )
    elif toml_cfg.holidays is not None:
        holidays = toml_cfg.holidays
    else:
        holidays = ()
    max_residual_minor = _resolve_int(
        args, "max_residual_minor", toml_cfg.max_residual_minor, 0
    )
    tie_epsilon = _resolve_int(args, "tie_epsilon", toml_cfg.tie_epsilon, 0)
    description_weight = _resolve_int(
        args, "description_weight", toml_cfg.description_weight, 0
    )
    max_group_size = _resolve_int(args, "max_group_size", toml_cfg.max_group_size, 6)
    max_component_size = _resolve_int(
        args, "max_component_size", toml_cfg.max_component_size, 128
    )
    max_search_nodes = _resolve_int(args, "max_search_nodes", toml_cfg.max_search_nodes, 50_000)
    component_timeout_ms = _resolve_int(
        args, "component_timeout_ms", toml_cfg.component_timeout_ms, 2_000
    )
    rounding = _resolve_str(args, "rounding", toml_cfg.rounding, "half_up")
    fee_order = _resolve_str(args, "fee_order", toml_cfg.fee_order, "before_sum")
    seed = _resolve_int(args, "seed", toml_cfg.seed, 0)

    permissive = _resolve_bool_flag(args, "permissive", toml_cfg.permissive, False)
    no_ofx_fitid_key = _resolve_bool_flag(
        args, "no_ofx_fitid_key", toml_cfg.no_ofx_fitid_key, False
    )
    allow_naive_timestamps = _resolve_bool_flag(
        args, "allow_naive_timestamps", toml_cfg.allow_naive_timestamps, False
    )
    overwrite = _resolve_bool_flag(args, "overwrite", toml_cfg.overwrite, False)

    redact_html = True if toml_cfg.redact_html is None else toml_cfg.redact_html
    if getattr(args, "no_redact_html", False):
        redact_html = False

    redact_csv = True if toml_cfg.redact_csv is None else toml_cfg.redact_csv
    if getattr(args, "no_redact_csv", False):
        redact_csv = False

    redact_json = _resolve_bool_flag(args, "redact_json", toml_cfg.redact_json, False)

    raw_csv_delim = _resolve_str(args, "csv_delimiter", toml_cfg.csv_delimiter, ";")
    csv_delimiter = _parse_delimiter(raw_csv_delim)
    if csv_delimiter is None:
        csv_delimiter = ";"

    config = ReconciliationConfig(
        window=DateWindowPolicy(
            days_before=days_before,
            days_after=days_after,
            calendar_mode=_CALENDAR_MODE_MAP[calendar_mode],
            timezone_name=timezone_name,
            holidays=holidays,
            holidays_preset=holidays_preset,
        ),
        tolerance=TolerancePolicy(
            max_residual_minor=max_residual_minor,
            tie_epsilon=tie_epsilon,
        ),
        budgets=ResourceBudgets(
            max_group_size=max_group_size,
            max_component_size=max_component_size,
            max_search_nodes=max_search_nodes,
            component_timeout_ms=component_timeout_ms,
        ),
        rounding_mode=_ROUNDING_MAP[rounding],
        fee_calculation_order=_FEE_ORDER_MAP[fee_order],
        fee_rules=fee_rules,
        seed=seed,
    )

    left_desc, left_desc_explicit = _resolve_side_desc(
        args, "left_desc_col", "desc_col", toml_cfg.left.desc_col
    )
    right_desc, right_desc_explicit = _resolve_side_desc(
        args, "right_desc_col", "desc_col", toml_cfg.right.desc_col
    )

    left_amount, left_credit, left_debit = _resolve_side_amount_columns(
        args, side_prefix="left", toml_side=toml_cfg.left
    )
    right_amount, right_credit, right_debit = _resolve_side_amount_columns(
        args, side_prefix="right", toml_side=toml_cfg.right
    )

    left_columns = CsvColumnMapping(
        booking_date=_resolve_side_str(
            args, "left_date_col", "date_col", toml_cfg.left.date_col, "date"
        ),
        amount=left_amount,
        credit_column=left_credit,
        debit_column=left_debit,
        description=left_desc,
        currency=_resolve_side_opt_str(
            args, "left_currency_col", "currency_col", toml_cfg.left.currency_col
        ),
        strong_key=_resolve_side_opt_str(
            args, "left_strong_key_col", "strong_key_col", toml_cfg.left.strong_key_col
        ),
        counterparty=_resolve_side_opt_str(
            args, "left_counterparty_col", "counterparty_col", toml_cfg.left.counterparty_col
        ),
        value_date=_resolve_side_opt_str(
            args, "left_value_date_col", "value_date_col", toml_cfg.left.value_date_col
        ),
        record_id=_resolve_side_opt_str(
            args, "left_id_col", "id_col", toml_cfg.left.id_col
        ),
    )
    right_columns = CsvColumnMapping(
        booking_date=_resolve_side_str(
            args, "right_date_col", "date_col", toml_cfg.right.date_col, "date"
        ),
        amount=right_amount,
        credit_column=right_credit,
        debit_column=right_debit,
        description=right_desc,
        currency=_resolve_side_opt_str(
            args, "right_currency_col", "currency_col", toml_cfg.right.currency_col
        ),
        strong_key=_resolve_side_opt_str(
            args, "right_strong_key_col", "strong_key_col", toml_cfg.right.strong_key_col
        ),
        counterparty=_resolve_side_opt_str(
            args, "right_counterparty_col", "counterparty_col", toml_cfg.right.counterparty_col
        ),
        value_date=_resolve_side_opt_str(
            args, "right_value_date_col", "value_date_col", toml_cfg.right.value_date_col
        ),
        record_id=_resolve_side_opt_str(
            args, "right_id_col", "id_col", toml_cfg.right.id_col
        ),
    )

    left_dec = _DECIMAL_CONVENTION_MAP[
        _resolve_side_str(
            args,
            "left_decimal_convention",
            "decimal_convention",
            toml_cfg.left.decimal_convention,
            "auto",
        )
    ]
    right_dec = _DECIMAL_CONVENTION_MAP[
        _resolve_side_str(
            args,
            "right_decimal_convention",
            "decimal_convention",
            toml_cfg.right.decimal_convention,
            "auto",
        )
    ]
    left_date_fmt = _DATE_FORMAT_MAP[
        _resolve_side_str(
            args, "left_date_format", "date_format", toml_cfg.left.date_format, "auto"
        )
    ]
    right_date_fmt = _DATE_FORMAT_MAP[
        _resolve_side_str(
            args, "right_date_format", "date_format", toml_cfg.right.date_format, "auto"
        )
    ]
    left_delim = _parse_delimiter(
        _resolve_side_opt_str(args, "left_delimiter", "delimiter", toml_cfg.left.delimiter)
    )
    right_delim = _parse_delimiter(
        _resolve_side_opt_str(args, "right_delimiter", "delimiter", toml_cfg.right.delimiter)
    )

    strict_mode = not permissive
    use_fitid_as_strong_key = not no_ofx_fitid_key

    raw_shared_skip: object = getattr(args, "skip_rows", None)
    left_skip_rows = _resolve_side_int(
        args, "left_skip_rows", "skip_rows", toml_cfg.left.skip_rows, 0
    )
    right_skip_rows = _resolve_side_int(
        args, "right_skip_rows", "skip_rows", toml_cfg.right.skip_rows, 0
    )
    skip_checks: list[object] = [left_skip_rows, right_skip_rows]
    if raw_shared_skip is not None:
        skip_checks.append(raw_shared_skip)
    for skip_val in skip_checks:
        if isinstance(skip_val, bool) or not isinstance(skip_val, int) or skip_val < 0:
            raise ConfigurationError(
                "skip_rows must be a non-negative integer",
                code="INVALID_SKIP_ROWS",
                safe_context={"field": "skip_rows"},
            )

    left_encoding = _resolve_side_opt_str(
        args, "left_encoding", "encoding", toml_cfg.left.encoding
    )
    right_encoding = _resolve_side_opt_str(
        args, "right_encoding", "encoding", toml_cfg.right.encoding
    )
    left_csv_encoding = left_encoding if left_encoding is not None else "utf-8-sig"
    right_csv_encoding = right_encoding if right_encoding is not None else "utf-8-sig"

    left_format_req = _resolve_str(args, "left_format", toml_cfg.left.format, "auto")
    right_format_req = _resolve_str(args, "right_format", toml_cfg.right.format, "auto")
    left_format = _resolve_input_format(args.left, left_format_req)
    right_format = _resolve_input_format(args.right, right_format_req)
    left_sheet = _resolve_side_opt_str(args, "left_sheet", "sheet", toml_cfg.left.sheet)
    right_sheet = _resolve_side_opt_str(args, "right_sheet", "sheet", toml_cfg.right.sheet)

    left_ignore_patterns = _resolve_side_ignore_patterns(
        args,
        "left_ignore_desc",
        "ignore_desc",
        toml_cfg.left.ignore_description_patterns,
    )
    right_ignore_patterns = _resolve_side_ignore_patterns(
        args,
        "right_ignore_desc",
        "ignore_desc",
        toml_cfg.right.ignore_description_patterns,
    )

    if left_format == "ofx":
        left_load = _load_side_ofx(
            path=args.left,
            side=Side.LEFT,
            config=config,
            default_currency=currency,
            encoding=left_encoding,
            strict=strict_mode,
            use_fitid_as_strong_key=use_fitid_as_strong_key,
            base_dir=args.base_dir,
        )
    elif left_format == "xlsx":
        left_load = _load_side_xlsx(
            path=args.left,
            side=Side.LEFT,
            config=config,
            columns=left_columns,
            desc_is_implicit=not left_desc_explicit,
            sheet_name=left_sheet,
            default_currency=currency,
            decimal_convention=left_dec,
            date_format=left_date_fmt,
            allow_naive_timestamps=allow_naive_timestamps,
            timezone_name=timezone_name,
            skip_rows=left_skip_rows,
            strict=strict_mode,
            base_dir=args.base_dir,
            ignore_description_patterns=left_ignore_patterns,
        )
    else:
        left_load = _load_side_csv(
            path=args.left,
            side=Side.LEFT,
            config=config,
            columns=left_columns,
            desc_is_implicit=not left_desc_explicit,
            default_currency=currency,
            decimal_convention=left_dec,
            date_mode=left_date_fmt,
            allow_naive_timestamps=allow_naive_timestamps,
            timezone_name=timezone_name,
            delimiter=left_delim,
            encoding=left_csv_encoding,
            skip_rows=left_skip_rows,
            strict=strict_mode,
            base_dir=args.base_dir,
            ignore_description_patterns=left_ignore_patterns,
        )

    if right_format == "ofx":
        right_load = _load_side_ofx(
            path=args.right,
            side=Side.RIGHT,
            config=config,
            default_currency=currency,
            encoding=right_encoding,
            strict=strict_mode,
            use_fitid_as_strong_key=use_fitid_as_strong_key,
            base_dir=args.base_dir,
        )
    elif right_format == "xlsx":
        right_load = _load_side_xlsx(
            path=args.right,
            side=Side.RIGHT,
            config=config,
            columns=right_columns,
            desc_is_implicit=not right_desc_explicit,
            sheet_name=right_sheet,
            default_currency=currency,
            decimal_convention=right_dec,
            date_format=right_date_fmt,
            allow_naive_timestamps=allow_naive_timestamps,
            timezone_name=timezone_name,
            skip_rows=right_skip_rows,
            strict=strict_mode,
            base_dir=args.base_dir,
            ignore_description_patterns=right_ignore_patterns,
        )
    else:
        right_load = _load_side_csv(
            path=args.right,
            side=Side.RIGHT,
            config=config,
            columns=right_columns,
            desc_is_implicit=not right_desc_explicit,
            default_currency=currency,
            decimal_convention=right_dec,
            date_mode=right_date_fmt,
            allow_naive_timestamps=allow_naive_timestamps,
            timezone_name=timezone_name,
            delimiter=right_delim,
            encoding=right_csv_encoding,
            skip_rows=right_skip_rows,
            strict=strict_mode,
            base_dir=args.base_dir,
            ignore_description_patterns=right_ignore_patterns,
        )

    decisions_path: Path | None = None
    if args.decisions is not None:
        decisions_path = args.decisions
    elif toml_cfg.decisions_file is not None:
        raw_dec_path = Path(toml_cfg.decisions_file)
        if not raw_dec_path.is_absolute() and config_path is not None:
            decisions_path = config_path.parent / raw_dec_path
        else:
            decisions_path = raw_dec_path

    pipeline = _select_pipeline(engine_name, description_weight=description_weight)
    manual_decisions: ManualDecisions | None = (
        load_manual_decisions(
            decisions_path,
            base_dir=args.base_dir,
            allow_symlinks=False,
        )
        if decisions_path is not None
        else None
    )
    quarantined = (*left_load.quarantined, *right_load.quarantined)
    result = pipeline.run(
        left_load.records,
        right_load.records,
        config,
        quarantined=quarantined,
        left_source_sha256=left_load.source_sha256,
        right_source_sha256=right_load.source_sha256,
        manual_decisions=manual_decisions,
    )

    trusted_ids_list: list[str] = []
    if left_format == "ofx" or left_columns.record_id is None:
        trusted_ids_list.extend(rec.record_id for rec in left_load.records)
    if right_format == "ofx" or right_columns.record_id is None:
        trusted_ids_list.extend(rec.record_id for rec in right_load.records)
    trusted_record_ids = frozenset(trusted_ids_list)
    all_records = (*left_load.records, *right_load.records)
    input_paths_list: list[Path] = [args.left, args.right]
    if config_path is not None:
        input_paths_list.append(config_path)
    if decisions_path is not None:
        input_paths_list.append(decisions_path)
    input_paths: tuple[Path, ...] = tuple(input_paths_list)
    written_json, written_html, written_csv = _export_artifacts(
        result,
        input_paths=input_paths,
        json_out=args.json_out,
        html_out=args.html_out,
        csv_out=args.csv_out,
        overwrite=overwrite,
        base_dir=args.base_dir,
        redact_html_pii=redact_html,
        redact_csv_pii=redact_csv,
        redact_json_pii=redact_json,
        csv_delimiter=csv_delimiter,
        html_title="Relatório de Conciliação",
        records=all_records,
        trusted_record_ids=trusted_record_ids,
    )

    metrics = result.metrics
    lines = [
        f"Lastro ({engine_name}) | seed={result.audit.seed} | "
        f"config={result.audit.config_fingerprint[:12]}",
        f"  Confirmados : {metrics.confirmed_groups} grupo(s) "
        f"(E={metrics.left_confirmed}, D={metrics.right_confirmed})",
        f"  Em revisão  : {metrics.ambiguous_cases} caso(s) "
        f"(E={metrics.left_ambiguous}, D={metrics.right_ambiguous})",
        f"  Sem vínculo : {metrics.left_unmatched + metrics.right_unmatched} registro(s) "
        f"(E={metrics.left_unmatched}, D={metrics.right_unmatched})",
        f"  Quarentena  : {metrics.quarantined_total} linha(s)",
    ]
    total_ignored = left_load.ignored_rows + right_load.ignored_rows
    if total_ignored > 0:
        lines.append(
            f"  linhas ignoradas (filtro): {total_ignored} "
            f"(E={left_load.ignored_rows}, D={right_load.ignored_rows})"
        )
    if manual_decisions is not None and not manual_decisions.is_empty:
        lines.append(
            f"  overrides manuais: {len(manual_decisions.confirms)} confirmados, "
            f"{len(manual_decisions.acknowledgements)} reconhecidos"
        )
    if metrics.quarantined_total > 0:
        lines.append(
            f"AVISO: resultado parcial — {metrics.quarantined_total} linha(s) em quarentena."
        )
    if written_json is not None:
        lines.append("  json_output : written")
    if written_html is not None:
        lines.append("  html_output : written")
    if written_csv is not None:
        lines.append("  csv_output  : written")

    sys.stdout.write("\n".join(lines) + "\n")
    return EXIT_OK


def _fmt_ratio(ratio: Ratio) -> str:
    return f"{ratio.numerator}/{ratio.denominator}"


def _format_bench_rows(
    seed: int,
    engine_name: str,
    evaluation: Evaluation,
    elapsed_ms: float,
) -> list[tuple[str, str, str, str, str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str, str, str, str, str]] = []
    time_str = f"{elapsed_ms:.2f}"
    unit_pairs: tuple[tuple[str, Scores], ...] = (
        ("Grupos", evaluation.groups),
        ("Registros", evaluation.records),
    )
    for unit_label, score in unit_pairs:
        rows.append(
            (
                str(seed),
                engine_name,
                unit_label,
                _fmt_ratio(score.precision),
                _fmt_ratio(score.recall),
                _fmt_ratio(score.false_positive_share),
                _fmt_ratio(score.review_rate),
                _fmt_ratio(score.orphan_rate),
                time_str,
            )
        )
    return rows


def _handle_scale_bench(args: argparse.Namespace) -> int:
    if args.json_out is not None or args.html_out is not None:
        raise ConfigurationError(
            "Benchmark de escala (--scale) não suporta --json-out ou --html-out",
            code="SCALE_OUTPUT_UNSUPPORTED",
            safe_context={"field": "scale"},
        )
    if args.engine == "exact":
        raise ConfigurationError(
            "Benchmark de escala (--scale) suporta apenas o motor 'global'",
            code="SCALE_ENGINE_UNSUPPORTED",
            safe_context={"field": "engine"},
        )

    seeds: tuple[int, ...] = tuple(args.seed) if args.seed else (0,)
    include_fees = not args.no_fee and args.fee_bps > 0
    fee_bps = 0 if args.no_fee else args.fee_bps
    if fee_bps < 0:
        raise ConfigurationError(
            "fee_bps must be >= 0",
            code="INVALID_FEE_RULE",
            safe_context={"field": "fee_bps"},
        )

    engine_name = "global"
    custom_counts: tuple[int, ...] | None = tuple(args.pair_count) if args.pair_count else None
    if custom_counts is not None:
        for count in custom_counts:
            if count < 1:
                raise ConfigurationError(
                    "--pair-count must be >= 1",
                    code="INVALID_SCALE_PAIR_COUNT",
                    safe_context={"field": "pair_count"},
                )

    reports: list[ScaleBenchmarkReport] = []
    for seed in seeds:
        if args.scale_profile in {"sparse", "both"}:
            sparse_counts = custom_counts if custom_counts is not None else (100, 1_000)
            for pair_count in sparse_counts:
                dataset = generate_sparse_scale_dataset(
                    pair_count,
                    seed=seed,
                    include_fees=include_fees,
                    include_batches=True,
                )
                reports.append(
                    run_scale_benchmark(
                        dataset,
                        profile="sparse",
                        pair_count=pair_count,
                        include_fees=include_fees,
                        include_batches=True,
                        engine=engine_name,
                        fee_bps=fee_bps,
                    )
                )
        if args.scale_profile in {"dense", "both"}:
            dense_counts = custom_counts if custom_counts is not None else (10, 20)
            for pair_count in dense_counts:
                dataset = generate_dense_window_dataset(
                    pair_count,
                    seed=seed,
                    include_fee=include_fees,
                )
                reports.append(
                    run_scale_benchmark(
                        dataset,
                        profile="dense",
                        pair_count=pair_count,
                        include_fees=include_fees,
                        include_batches=False,
                        engine=engine_name,
                        fee_bps=fee_bps,
                    )
                )

    sys.stdout.write(f"Benchmark de escala (motor: {engine_name})\n")
    sys.stdout.write(format_scale_table(reports) + "\n")
    return EXIT_OK


def _handle_bench(args: argparse.Namespace) -> int:
    if args.scale:
        return _handle_scale_bench(args)

    seeds: tuple[int, ...] = tuple(args.seed) if args.seed else (0,)
    if args.no_fee or args.fee_bps == 0:
        fee_rules: tuple[FeeRule, ...] = ()
    else:
        fee_rules = (FeeRule(name="mdr", rate_bps=args.fee_bps),)

    engines: tuple[tuple[str, ReconciliationPipeline], ...]
    if args.engine == "exact":
        engines = (("exact", exact_pipeline()),)
    elif args.engine == "global":
        engines = (("global", global_pipeline()),)
    else:
        engines = (("exact", exact_pipeline()), ("global", global_pipeline()))

    table_rows: list[tuple[str, str, str, str, str, str, str, str, str]] = []
    export_result: ReconciliationResult | None = None
    export_records: tuple[CanonicalRecord, ...] = ()
    export_trusted_ids: frozenset[str] = frozenset()
    export_engine = ""
    export_seed = seeds[-1]

    for seed in seeds:
        dataset = generate_dataset(seed)
        dataset_records = (*dataset.left, *dataset.right)
        dataset_ids = frozenset(rec.record_id for rec in dataset_records)
        base_config = ReconciliationConfig(seed=seed)
        fee_config = replace(base_config, fee_rules=fee_rules)
        for engine_name, pipeline in engines:
            run_config = base_config if engine_name == "exact" else fee_config
            t0 = time.perf_counter_ns()
            result = pipeline.run(dataset.left, dataset.right, run_config)
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
            evaluation = evaluate(result, dataset.truth)
            table_rows.extend(_format_bench_rows(seed, engine_name, evaluation, elapsed_ms))
            export_result = result
            export_records = dataset_records
            export_trusted_ids = dataset_ids
            export_engine = engine_name
            export_seed = seed

    headers = (
        "Seed",
        "Motor",
        "Unidade",
        "Precisão",
        "Recall",
        "FP",
        "Revisão",
        "Órfãos",
        "Tempo (ms)",
    )
    widths = [
        max(len(headers[col]), *(len(row[col]) for row in table_rows))
        for col in range(len(headers))
    ]
    header_line = " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))
    sep_line = "-+-".join("-" * widths[i] for i in range(len(headers)))
    output_lines = [header_line, sep_line]
    for row in table_rows:
        output_lines.append(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))

    if export_result is not None and (args.json_out is not None or args.html_out is not None):
        written_json, written_html, _ = _export_artifacts(
            export_result,
            json_out=args.json_out,
            html_out=args.html_out,
            overwrite=args.overwrite,
            base_dir=args.base_dir,
            redact_html_pii=True,
            html_title=f"Benchmark ({export_engine}, seed {export_seed})",
            records=export_records,
            trusted_record_ids=export_trusted_ids,
        )
        if written_json is not None:
            output_lines.append("json_output: written")
        if written_html is not None:
            output_lines.append("html_output: written")

    sys.stdout.write("\n".join(output_lines) + "\n")
    return EXIT_OK


_ALLOWED_CANONICAL_ROLES: frozenset[str] = frozenset(
    {
        "amount",
        "booking_date",
        "counterparty",
        "credit_column",
        "currency",
        "debit_column",
        "description",
        "record_id",
        "strong_key",
        "value_date",
    }
)

_CLI_EXAMPLES = (
    "Exemplos:\n"
    "  lastro ui\n"
    "  lastro init --preset bradesco --out lastro.toml\n"
    "  lastro run --left erp.xlsx --right extrato.ofx --fee-rule mdr:279 "
    "--html-out relatorio.html\n"
    "  lastro bench --seed 0 --html-out demo.html"
)

_INIT_PRESETS: dict[str, str] = {
    "default": (
        "# Configuração de execução do Lastro (preset: default)\n"
        "# Ajuste colunas, janela de datas e taxas conforme seu ERP e extrato.\n"
        "\n"
        "[run]\n"
        'engine = "global"\n'
        'currency = "BRL"\n'
        'timezone = "America/Sao_Paulo"\n'
        "permissive = false\n"
        '# decisions_file = "decisions.json"\n'
        "\n"
        "[window]\n"
        "# Janela de conciliação em dias úteis considerando feriados bancários BR (FEBRABAN)\n"
        "days_before = 1\n"
        "days_after = 3\n"
        'calendar_mode = "business"\n'
        'holidays_preset = "br_national"\n'
        "# Para feriados municipais/estaduais extras, adicione datas ISO YYYY-MM-DD:\n"
        '# holidays = ["2026-01-25", "2026-07-09"]\n'
        "\n"
        "[tolerance]\n"
        "max_residual_minor = 0\n"
        "tie_epsilon = 0\n"
        "\n"
        "# [matching]\n"
        "# Peso inteiro opcional para desempate por descrição/contraparte (0 = desativado):\n"
        "# description_weight = 0\n"
        "\n"
        "[left]\n"
        "# Lado esquerdo: normalmente ERP, planilha Excel (.xlsx) ou relatório de vendas\n"
        'format = "auto"\n'
        'date_col = "date"\n'
        'amount_col = "amount"\n'
        'desc_col = "description"\n'
        "\n"
        "[right]\n"
        "# Lado direito: normalmente extrato bancário (.ofx, .csv ou .xlsx)\n"
        'format = "auto"\n'
        'date_col = "date"\n'
        'amount_col = "amount"\n'
        'desc_col = "description"\n'
        "\n"
        "[output]\n"
        "overwrite = false\n"
        "redact_html = true\n"
        "redact_csv = true\n"
        'csv_delimiter = ";"\n'
    ),
    "bradesco": (
        "# Configuração do Lastro para conciliação com extrato CSV do Bradesco\n"
        "# Lado esquerdo (--left): ERP/planilha | Lado direito (--right): extrato Bradesco\n"
        "\n"
        "[run]\n"
        'engine = "global"\n'
        'currency = "BRL"\n'
        'timezone = "America/Sao_Paulo"\n'
        "permissive = false\n"
        "\n"
        "[window]\n"
        "days_before = 1\n"
        "days_after = 3\n"
        'calendar_mode = "business"\n'
        'holidays_preset = "br_national"\n'
        "\n"
        "[tolerance]\n"
        "max_residual_minor = 0\n"
        "tie_epsilon = 0\n"
        "\n"
        "[left]\n"
        "# ERP ou planilha financeira interna\n"
        'format = "auto"\n'
        'date_format = "br"\n'
        'decimal_convention = "br"\n'
        'date_col = "Data"\n'
        'amount_col = "Valor"\n'
        'desc_col = "Descricao"\n'
        "\n"
        "[right]\n"
        "# Extrato Bradesco CSV (cp1252, separador ';', colunas Crédito/Débito separadas)\n"
        'format = "csv"\n'
        'encoding = "cp1252"\n'
        'delimiter = ";"\n'
        "skip_rows = 1\n"
        'date_format = "br"\n'
        'decimal_convention = "br"\n'
        'date_col = "Data"\n'
        'credit_col = "Credito"\n'
        'debit_col = "Debito"\n'
        'desc_col = "Historico"\n'
        'ignore_description_patterns = ["saldo anterior", "total"]\n'
        "\n"
        "[output]\n"
        "overwrite = false\n"
        "redact_html = true\n"
        "redact_csv = true\n"
        'csv_delimiter = ";"\n'
    ),
    "inter": (
        "# Configuração do Lastro para conciliação com extrato CSV do Banco Inter\n"
        "# Lado esquerdo (--left): ERP/planilha | Lado direito (--right): extrato Inter\n"
        "\n"
        "[run]\n"
        'engine = "global"\n'
        'currency = "BRL"\n'
        'timezone = "America/Sao_Paulo"\n'
        "permissive = false\n"
        "\n"
        "[window]\n"
        "days_before = 1\n"
        "days_after = 3\n"
        'calendar_mode = "business"\n'
        'holidays_preset = "br_national"\n'
        "\n"
        "[tolerance]\n"
        "max_residual_minor = 0\n"
        "tie_epsilon = 0\n"
        "\n"
        "[left]\n"
        "# ERP ou planilha financeira interna\n"
        'format = "auto"\n'
        'date_format = "br"\n'
        'decimal_convention = "br"\n'
        'date_col = "Data"\n'
        'amount_col = "Valor"\n'
        'desc_col = "Descricao"\n'
        "\n"
        "[right]\n"
        "# Extrato Banco Inter CSV (pula 4 linhas de cabeçalho de conta)\n"
        'format = "csv"\n'
        'encoding = "utf-8-sig"\n'
        'delimiter = ";"\n'
        "skip_rows = 4\n"
        'date_format = "br"\n'
        'decimal_convention = "br"\n'
        'date_col = "Data Lançamento"\n'
        'amount_col = "Valor"\n'
        'desc_col = "Descrição"\n'
        'ignore_description_patterns = ["saldo anterior", "saldo do dia"]\n'
        "\n"
        "[output]\n"
        "overwrite = false\n"
        "redact_html = true\n"
        "redact_csv = true\n"
        'csv_delimiter = ";"\n'
    ),
    "stone": (
        "# Configuração do Lastro para recebíveis de cartão (Stone vs Extrato Bancário)\n"
        "# Ajuste as taxas MDR em basis points (ex.: 279 = 2,79%) conforme seu contrato.\n"
        "\n"
        "[run]\n"
        'engine = "global"\n'
        'currency = "BRL"\n'
        'timezone = "America/Sao_Paulo"\n'
        "permissive = false\n"
        "\n"
        "[window]\n"
        "# Liquidação bancária em dias úteis considerando feriados nacionais BR\n"
        "days_before = 0\n"
        "days_after = 3\n"
        'calendar_mode = "business"\n'
        'holidays_preset = "br_national"\n'
        "\n"
        "[tolerance]\n"
        "max_residual_minor = 0\n"
        "tie_epsilon = 0\n"
        "\n"
        "[fees]\n"
        'rounding = "half_up"\n'
        'order = "before_sum"\n'
        "\n"
        "[[fees.rules]]\n"
        'name = "mdr_debito"\n'
        "rate_bps = 149\n"
        "\n"
        "[[fees.rules]]\n"
        'name = "mdr_credito"\n'
        "rate_bps = 279\n"
        "\n"
        "[left]\n"
        "# Relatório de vendas/transações Stone (CSV ou XLSX)\n"
        'format = "auto"\n'
        'date_format = "br"\n'
        'decimal_convention = "br"\n'
        'date_col = "Data da Venda"\n'
        'amount_col = "Valor Bruto"\n'
        'desc_col = "Bandeira"\n'
        "\n"
        "[right]\n"
        "# Extrato bancário onde caem os lotes liquidados (OFX, CSV ou XLSX)\n"
        'format = "auto"\n'
        'date_format = "br"\n'
        'decimal_convention = "br"\n'
        'date_col = "Data"\n'
        'amount_col = "Valor"\n'
        'desc_col = "Descricao"\n'
        "\n"
        "[output]\n"
        "overwrite = false\n"
        "redact_html = true\n"
        "redact_csv = true\n"
        'csv_delimiter = ";"\n'
    ),
    "stripe": (
        "# Configuração do Lastro para conciliação Stripe (Balance Transactions vs Banco)\n"
        "# Padrão USD com taxa 2,90% + $0,30 (ajuste rate_bps/fixed_minor para sua conta).\n"
        "\n"
        "[run]\n"
        'engine = "global"\n'
        'currency = "USD"\n'
        'timezone = "UTC"\n'
        "allow_naive_timestamps = true\n"
        "permissive = false\n"
        "\n"
        "[window]\n"
        "days_before = 0\n"
        "days_after = 5\n"
        'calendar_mode = "business"\n'
        "\n"
        "[tolerance]\n"
        "max_residual_minor = 0\n"
        "tie_epsilon = 0\n"
        "\n"
        "[fees]\n"
        'rounding = "half_up"\n'
        'order = "before_sum"\n'
        "\n"
        "[[fees.rules]]\n"
        'name = "stripe_card"\n'
        "rate_bps = 290\n"
        "fixed_minor = 30\n"
        "\n"
        "[left]\n"
        "# Exportação CSV de transações do Stripe\n"
        'format = "csv"\n'
        'encoding = "utf-8-sig"\n'
        'delimiter = ","\n'
        'date_format = "iso"\n'
        'decimal_convention = "us"\n'
        'date_col = "Created (UTC)"\n'
        'amount_col = "Amount"\n'
        'desc_col = "Description"\n'
        "\n"
        "[right]\n"
        "# Extrato bancário de liquidação (OFX, CSV ou XLSX)\n"
        'format = "auto"\n'
        'date_format = "iso"\n'
        'decimal_convention = "us"\n'
        'date_col = "date"\n'
        'amount_col = "amount"\n'
        'desc_col = "description"\n'
        "\n"
        "[output]\n"
        "overwrite = false\n"
        "redact_html = true\n"
        "redact_csv = true\n"
        'csv_delimiter = ","\n'
    ),
}


def _format_inspect_text(inspection: SourceInspection) -> str:
    """Format a safe pt-BR summary of `SourceInspection` without local paths or PII."""
    lines = [
        "Lastro inspect",
        f"  Formato           : {inspection.detected_format}",
        f"  Encoding          : {inspection.encoding}",
    ]
    if inspection.detected_format == "csv":
        if inspection.delimiter == "\t":
            delim_label = "\\t (tab)"
        elif inspection.delimiter is not None:
            delim_label = inspection.delimiter
        else:
            delim_label = "não detectado"
        lines.append(f"  Delimitador       : {delim_label}")
    if inspection.detected_format == "xlsx":
        sheets_str = ", ".join(inspection.sheet_names) if inspection.sheet_names else "—"
        lines.append(f"  Abas              : {sheets_str}")
        lines.append(f"  Aba selecionada   : {inspection.selected_sheet or '—'}")
    if inspection.detected_format == "ofx":
        lines.append(f"  Versão OFX        : {inspection.ofx_version or '—'}")
    if inspection.detected_format in {"csv", "xlsx"}:
        lines.append(f"  skip_rows         : {inspection.skip_rows}")
    lines.append(f"  Linhas na amostra : {inspection.sample_row_count}")
    if inspection.detected_currency is not None:
        lines.append(f"  Moeda detectada   : {inspection.detected_currency}")
    if inspection.headers:
        safe_headers = ", ".join(redact_text(h, max_len=80) for h in inspection.headers)
        lines.append(f"  Cabeçalhos        : {safe_headers}")

    cols = inspection.suggested_columns
    suggested_pairs = [
        ("date_col", cols.date_col),
        ("amount_col", cols.amount_col),
        ("credit_col", cols.credit_col),
        ("debit_col", cols.debit_col),
        ("description_col", cols.description_col),
        ("currency_col", cols.currency_col),
        ("record_id_col", cols.record_id_col),
        ("counterparty_col", cols.counterparty_col),
    ]
    present_cols = [(k, v) for k, v in suggested_pairs if v is not None]
    if present_cols:
        lines.append("  Colunas sugeridas :")
        for role, col_name in present_cols:
            lines.append(f"    {role:<16}: {redact_text(col_name, max_len=80)}")
    elif inspection.detected_format in {"csv", "xlsx"}:
        lines.append("  Colunas sugeridas : nenhuma identificada automaticamente")

    if inspection.suggested_ignore_patterns:
        patterns_str = ", ".join(inspection.suggested_ignore_patterns)
        lines.append(f"  Padrões de saldo  : {patterns_str}")
    if inspection.warnings:
        lines.append("  Avisos            :")
        for warn in inspection.warnings:
            lines.append(f"    - {redact_text(warn, max_len=160)}")
    return "\n".join(lines) + "\n"


def _handle_inspect(args: argparse.Namespace) -> int:
    inspection = inspect_source(
        args.file,
        sheet_name=args.sheet,
        base_dir=args.base_dir,
        allow_symlinks=False,
    ).redacted()
    if args.as_json:
        rendered = json.dumps(
            inspection.to_dict(),
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        sys.stdout.write(f"{rendered}\n")
    else:
        sys.stdout.write(_format_inspect_text(inspection))
    return EXIT_OK


def _handle_init(args: argparse.Namespace) -> int:
    preset: str = args.preset
    template = _INIT_PRESETS.get(preset)
    if template is None:
        raise ConfigurationError(
            "Preset desconhecido para lastro init",
            code="INVALID_INIT_PRESET",
            safe_context={"field": "preset"},
        )
    atomic_write_bytes(
        args.out,
        template.encode("utf-8"),
        base_dir=args.base_dir,
        overwrite=args.overwrite,
    )
    sys.stdout.write(f"Lastro init | preset={preset} | config_output: written\n")
    return EXIT_OK


def _handle_ui(args: argparse.Namespace) -> int:
    is_frozen = bool(getattr(sys, "frozen", False))
    config = UIServerConfig(
        host=args.host,
        port=args.port,
        allow_shutdown=is_frozen,
    )

    def _announce_server(url: str) -> None:
        sys.stdout.write(
            f"Lastro UI rodando localmente em {url}\n"
            "Seus arquivos são processados 100% neste computador.\n"
            "Pressione Ctrl+C para encerrar.\n"
        )
        sys.stdout.flush()

    def _announce_desktop(url: str) -> None:
        sys.stdout.write(
            f"Lastro aberto em janela local ({url})\n"
            "Seus arquivos são processados 100% neste computador.\n"
        )
        sys.stdout.flush()

    def _announce_fallback(message: str) -> None:
        sys.stdout.write(f"{message}\n")
        sys.stdout.flush()

    if args.no_browser:
        run_ui_server(
            config,
            open_browser=False,
            on_ready=_announce_server,
        )
        return EXIT_OK

    if args.browser:
        run_ui_server(
            config,
            open_browser=True,
            on_ready=_announce_server,
        )
        return EXIT_OK

    run_ui_desktop(
        config,
        on_ready=_announce_desktop,
        on_fallback=_announce_fallback,
        fallback_to_browser=True,
    )
    return EXIT_OK


def _extract_safe_field_label(err: LastroError, *, has_input_location: bool) -> str | None:
    raw_field = err.safe_context.get("field_name")
    if raw_field is None and has_input_location:
        raw_field = err.safe_context.get("field")
    if not isinstance(raw_field, str):
        return None
    cleaned = redact_text(raw_field, max_len=64)
    return cleaned or None


def _format_lastro_error(err: LastroError) -> str:
    """Format a safe user-facing CLI error line without leaking raw inputs or PII."""
    base = f"[{err.code}] {err.message}"

    raw_side = err.safe_context.get("side")
    side_label: str | None = None
    if isinstance(raw_side, str):
        side_lower = raw_side.lower()
        if side_lower in {"left", "right"}:
            side_label = side_lower

    raw_row = err.safe_context.get("row_number")
    row_number: int | None = None
    if isinstance(raw_row, int) and not isinstance(raw_row, bool) and raw_row >= 1:
        row_number = raw_row

    has_input_location = side_label is not None or row_number is not None
    field_label = _extract_safe_field_label(err, has_input_location=has_input_location)

    if err.code == "AMBIGUOUS_DATE_FORMAT":
        details: list[str] = []
        if side_label is not None:
            details.append(f"lado={side_label}")
        if row_number is not None:
            details.append(f"linha={row_number}")
        if field_label is not None:
            details.append(f"campo={field_label}")
        details.append("use --date-format br|us ou --left-date-format/--right-date-format")
        return f"{base} ({'; '.join(details)})"

    if err.code == "MISSING_REQUIRED_COLUMNS":
        details = []
        if side_label is not None:
            details.append(f"lado={side_label}")

        raw_roles = err.safe_context.get("missing_roles")
        if isinstance(raw_roles, str):
            safe_roles = [
                role
                for role in (token.strip() for token in raw_roles.split(","))
                if role in _ALLOWED_CANONICAL_ROLES
            ]
            if safe_roles:
                details.append(f"campos={', '.join(safe_roles)}")

        if details:
            return f"{base} ({'; '.join(details)})"
        return base

    details = []
    if side_label is not None:
        details.append(f"lado={side_label}")
    if row_number is not None:
        details.append(f"linha={row_number}")
    if field_label is not None:
        details.append(f"campo={field_label}")

    if details:
        return f"{base} ({'; '.join(details)})"
    return base


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argparse CLI parser for Lastro."""
    parser = _SafeArgumentParser(
        prog="lastro",
        description="Conciliação financeira determinística e auditável sem chave única comum.",
        epilog=_CLI_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"lastro {__version__}",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
        parser_class=_SafeArgumentParser,
    )

    run_parser = subparsers.add_parser(
        "run",
        help="Executa a conciliação entre dois arquivos CSV/OFX/XLSX e exporta JSON/HTML/CSV.",
        description=(
            "Concilia dois arquivos CSV/OFX/XLSX com regras explícitas de janela, taxas e lotes.\n"
            "Referência de janela: data_right - data_left em [-days-before, +days-after] "
            "(usualmente ERP/lançamento em --left e extrato/liquidação em --right; "
            "ajuste --days-before se passar o extrato em --left)."
        ),
        epilog=_CLI_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    input_group = run_parser.add_argument_group("Entrada")
    input_group.add_argument(
        "--left",
        type=Path,
        required=True,
        help="Arquivo do lado esquerdo (data de referência da janela; usualmente ERP/lançamento).",
    )
    input_group.add_argument(
        "--right",
        type=Path,
        required=True,
        help=(
            "Arquivo do lado direito (usualmente extrato bancário/liquidação; "
            "comparado contra --left)."
        ),
    )
    input_group.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Arquivo TOML de configuração (ex.: lastro.toml). Flags da CLI têm precedência.",
    )
    input_group.add_argument(
        "--decisions",
        type=Path,
        default=None,
        help="Arquivo JSON de revisões manuais auditáveis (confirmações e reconhecimentos).",
    )
    input_group.add_argument(
        "--left-format",
        choices=("auto", "csv", "ofx", "xlsx"),
        default=argparse.SUPPRESS,
        help=(
            "Formato do lado esquerdo: auto (.xlsx -> XLSX, .ofx/.qfx -> OFX, demais -> CSV), "
            "csv, ofx ou xlsx."
        ),
    )
    input_group.add_argument(
        "--right-format",
        choices=("auto", "csv", "ofx", "xlsx"),
        default=argparse.SUPPRESS,
        help=(
            "Formato do lado direito: auto (.xlsx -> XLSX, .ofx/.qfx -> OFX, demais -> CSV), "
            "csv, ofx ou xlsx."
        ),
    )
    input_group.add_argument(
        "--sheet",
        default=argparse.SUPPRESS,
        help="Nome da aba de planilha Excel (.xlsx) para ambos os lados (padrão: primeira aba).",
    )
    input_group.add_argument(
        "--left-sheet",
        default=argparse.SUPPRESS,
        help="Override do nome da aba Excel (.xlsx) do lado esquerdo.",
    )
    input_group.add_argument(
        "--right-sheet",
        default=argparse.SUPPRESS,
        help="Override do nome da aba Excel (.xlsx) do lado direito.",
    )
    input_group.add_argument(
        "--no-ofx-fitid-key",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Não promove <FITID> de arquivos OFX para chave forte.",
    )

    columns_group = run_parser.add_argument_group("Colunas CSV")
    columns_group.add_argument(
        "--date-col", default=argparse.SUPPRESS, help="Coluna de data (padrão: date)."
    )
    columns_group.add_argument(
        "--amount-col", default=argparse.SUPPRESS, help="Coluna de valor (padrão: amount)."
    )
    columns_group.add_argument(
        "--credit-col",
        default=argparse.SUPPRESS,
        help="Coluna de crédito (usar junto com --debit-col no lugar de --amount-col).",
    )
    columns_group.add_argument(
        "--debit-col",
        default=argparse.SUPPRESS,
        help="Coluna de débito (usar junto com --credit-col no lugar de --amount-col).",
    )
    columns_group.add_argument(
        "--desc-col",
        default=argparse.SUPPRESS,
        help="Coluna de descrição (padrão: description, se presente; '' desativa).",
    )
    columns_group.add_argument(
        "--currency-col", default=argparse.SUPPRESS, help="Coluna opcional de moeda."
    )
    columns_group.add_argument(
        "--strong-key-col", default=argparse.SUPPRESS, help="Coluna opcional de chave forte."
    )
    columns_group.add_argument(
        "--counterparty-col", default=argparse.SUPPRESS, help="Coluna opcional de contraparte."
    )
    columns_group.add_argument(
        "--value-date-col", default=argparse.SUPPRESS, help="Coluna opcional de data-valor."
    )
    columns_group.add_argument(
        "--id-col",
        default=argparse.SUPPRESS,
        help="Coluna opcional de identificador único (record_id).",
    )

    for side_prefix, side_label in (("left", "esquerdo"), ("right", "direito")):
        columns_group.add_argument(
            f"--{side_prefix}-date-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de data do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-amount-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de valor do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-credit-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de crédito do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-debit-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de débito do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-desc-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de descrição do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-currency-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de moeda do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-strong-key-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de chave forte do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-counterparty-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de contraparte do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-value-date-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de data-valor do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-id-col",
            default=argparse.SUPPRESS,
            help=f"Override da coluna de identificador único do lado {side_label}.",
        )

    csv_format_group = run_parser.add_argument_group("Formato CSV")
    csv_format_group.add_argument(
        "--currency", default=argparse.SUPPRESS, help="Moeda padrão ISO 4217 (BRL)."
    )
    csv_format_group.add_argument(
        "--decimal-convention",
        choices=("auto", "br", "us", "iso"),
        default=argparse.SUPPRESS,
        help="Convenção decimal dos valores (padrão: auto).",
    )
    csv_format_group.add_argument(
        "--date-format",
        choices=("auto", "iso", "br", "us"),
        default=argparse.SUPPRESS,
        help="Formato de data dos CSVs (padrão: auto).",
    )
    csv_format_group.add_argument(
        "--delimiter", default=argparse.SUPPRESS, help="Delimitador CSV opcional."
    )
    csv_format_group.add_argument(
        "--encoding",
        default=argparse.SUPPRESS,
        help="Encoding de leitura (padrão: utf-8-sig para CSV; autodetectado para OFX).",
    )
    csv_format_group.add_argument(
        "--skip-rows",
        type=int,
        default=argparse.SUPPRESS,
        help="Linhas iniciais a ignorar antes do cabeçalho CSV (padrão: 0).",
    )
    csv_format_group.add_argument(
        "--ignore-desc",
        action="append",
        default=argparse.SUPPRESS,
        help=(
            "Padrão de descrição para ignorar linhas não-transacionais/saldo "
            "(repetível; ex.: --ignore-desc 'saldo anterior')."
        ),
    )
    csv_format_group.add_argument(
        "--allow-naive-timestamps",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Aceita timestamps ISO sem fuso explícito em CSVs (desligado por padrão).",
    )
    csv_format_group.add_argument(
        "--permissive",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Desliga modo strict e isola linhas inválidas em quarentena.",
    )
    for side_prefix, side_label in (("left", "esquerdo"), ("right", "direito")):
        csv_format_group.add_argument(
            f"--{side_prefix}-decimal-convention",
            choices=("auto", "br", "us", "iso"),
            default=argparse.SUPPRESS,
            help=f"Override da convenção decimal do lado {side_label}.",
        )
        csv_format_group.add_argument(
            f"--{side_prefix}-date-format",
            choices=("auto", "iso", "br", "us"),
            default=argparse.SUPPRESS,
            help=f"Override do formato de data do lado {side_label}.",
        )
        csv_format_group.add_argument(
            f"--{side_prefix}-delimiter",
            default=argparse.SUPPRESS,
            help=f"Override do delimitador CSV do lado {side_label}.",
        )
        csv_format_group.add_argument(
            f"--{side_prefix}-encoding",
            default=argparse.SUPPRESS,
            help=f"Override do encoding de leitura do lado {side_label}.",
        )
        csv_format_group.add_argument(
            f"--{side_prefix}-skip-rows",
            type=int,
            default=argparse.SUPPRESS,
            help=(
                "Override de linhas iniciais ignoradas antes do cabeçalho CSV "
                f"do lado {side_label}."
            ),
        )
        csv_format_group.add_argument(
            f"--{side_prefix}-ignore-desc",
            action="append",
            default=argparse.SUPPRESS,
            help=f"Override de padrões de descrição ignorados do lado {side_label} (repetível).",
        )

    policy_group = run_parser.add_argument_group("Janela e taxas")
    policy_group.add_argument(
        "--engine",
        choices=("global", "exact"),
        default=argparse.SUPPRESS,
        help="Motor de conciliação (padrão: global).",
    )
    policy_group.add_argument(
        "--days-before",
        type=int,
        default=argparse.SUPPRESS,
        help=(
            "Dias permitidos antes da data de --left (data_right - data_left >= -N; padrão: 1). "
            "Aumente se passar o extrato em --left."
        ),
    )
    policy_group.add_argument(
        "--days-after",
        type=int,
        default=argparse.SUPPRESS,
        help="Dias permitidos depois da data de --left (data_right - data_left <= +N; padrão: 3).",
    )
    policy_group.add_argument(
        "--calendar-mode",
        choices=("calendar", "business"),
        default=argparse.SUPPRESS,
        help="Contagem de janela de datas (padrão: calendar).",
    )
    policy_group.add_argument(
        "--holidays-preset",
        choices=("none", "br_national"),
        default=argparse.SUPPRESS,
        help="Preset de feriados bancários em modo business (none ou br_national).",
    )
    policy_group.add_argument(
        "--holiday",
        action="append",
        default=argparse.SUPPRESS,
        metavar="YYYY-MM-DD",
        help="Feriado adicional em formato ISO YYYY-MM-DD (repetível).",
    )
    policy_group.add_argument(
        "--timezone",
        default=argparse.SUPPRESS,
        help="Fuso horário IANA para timestamps com offset (padrão: UTC).",
    )
    policy_group.add_argument(
        "--max-residual-minor",
        type=int,
        default=argparse.SUPPRESS,
        help="Resíduo máximo em minor units (padrão: 0).",
    )
    policy_group.add_argument(
        "--tie-epsilon",
        type=int,
        default=argparse.SUPPRESS,
        help="Margem de empate em unidades de custo (0).",
    )
    policy_group.add_argument(
        "--description-weight",
        type=int,
        default=argparse.SUPPRESS,
        help=(
            "Peso inteiro opcional de dissimilaridade de descrição/contraparte "
            "para desempate (padrão: 0, desativado)."
        ),
    )
    policy_group.add_argument(
        "--fee-rule",
        action="append",
        default=argparse.SUPPRESS,
        metavar="NAME:RATE_BPS[:FIXED_MINOR]",
        help="Regra de taxa repetível (ex.: --fee-rule mdr:279 ou --fee-rule pix:0:50).",
    )
    policy_group.add_argument(
        "--rounding",
        choices=("half_up", "half_even", "floor", "ceiling"),
        default=argparse.SUPPRESS,
        help="Política de arredondamento de taxas (padrão: half_up).",
    )
    policy_group.add_argument(
        "--fee-order",
        choices=("before_sum", "after_sum"),
        default=argparse.SUPPRESS,
        help="Ordem de cálculo de taxa em lotes (padrão: before_sum).",
    )

    budget_group = run_parser.add_argument_group("Orçamento")
    budget_group.add_argument(
        "--max-group-size",
        type=int,
        default=argparse.SUPPRESS,
        help="Tamanho máximo de lote (padrão: 6).",
    )
    budget_group.add_argument(
        "--max-component-size",
        type=int,
        default=argparse.SUPPRESS,
        help="Tamanho máximo de componente (padrão: 128).",
    )
    budget_group.add_argument(
        "--max-search-nodes",
        type=int,
        default=argparse.SUPPRESS,
        help="Orçamento máximo de nós de busca por componente (padrão: 50000).",
    )
    budget_group.add_argument(
        "--component-timeout-ms",
        type=int,
        default=argparse.SUPPRESS,
        help="Tempo máximo em milissegundos por componente (padrão: 2000).",
    )
    budget_group.add_argument(
        "--seed", type=int, default=argparse.SUPPRESS, help="Seed de auditoria (padrão: 0)."
    )

    output_group = run_parser.add_argument_group("Saída")
    output_group.add_argument("--json-out", type=Path, default=None, help="Caminho de saída JSON.")
    output_group.add_argument("--html-out", type=Path, default=None, help="Caminho de saída HTML.")
    output_group.add_argument(
        "--csv-out", type=Path, default=None, help="Caminho de saída CSV seguro dos resultados."
    )
    output_group.add_argument(
        "--overwrite",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Permite sobrescrever arquivos de saída existentes.",
    )
    output_group.add_argument(
        "--no-redact-html",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Desliga redação de PII no relatório HTML (padrão: redação ativa).",
    )
    output_group.add_argument(
        "--no-redact-csv",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Desliga redação de PII no arquivo CSV de saída (padrão: redação ativa).",
    )
    output_group.add_argument(
        "--redact-json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Ativa redação de PII e IDs externos no arquivo JSON de saída (padrão: desativado).",
    )
    output_group.add_argument(
        "--csv-delimiter",
        default=argparse.SUPPRESS,
        help="Delimitador do CSV de saída: ';', ',' ou '\\t' (padrão: ';').",
    )
    output_group.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Diretório-base opcional para confinar leitura e escrita.",
    )

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Inspeciona um arquivo CSV, OFX ou XLSX e sugere colunas, abas e filtros de saldo.",
        description=(
            "Analisa defensivamente uma amostra limitada de um arquivo CSV, OFX ou XLSX "
            "para detectar formato, encoding, delimitador, abas, skip_rows, colunas e "
            "padrões de saldo, sem expor caminho local ou dados sensíveis."
        ),
        epilog=_CLI_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    inspect_parser.add_argument(
        "file",
        type=Path,
        help="Arquivo CSV, OFX ou XLSX a inspecionar.",
    )
    inspect_parser.add_argument(
        "--sheet",
        default=None,
        help="Nome explícito da aba Excel (.xlsx) a inspecionar.",
    )
    inspect_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=False,
        help="Emite o resumo estruturado em JSON seguro (sem caminho local nem PII).",
    )
    inspect_parser.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Diretório-base opcional para confinar a leitura do arquivo.",
    )

    init_parser = subparsers.add_parser(
        "init",
        help="Gera um arquivo lastro.toml comentado a partir de um preset pronto.",
        description=(
            "Cria um arquivo de configuração lastro.toml pronto para uso com `lastro run --config`."
        ),
        epilog=_CLI_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    init_parser.add_argument(
        "--out",
        "--output",
        dest="out",
        type=Path,
        default=Path("lastro.toml"),
        help="Caminho de saída do arquivo TOML (padrão: lastro.toml).",
    )
    init_parser.add_argument(
        "--preset",
        choices=("default", "bradesco", "inter", "stone", "stripe"),
        default="default",
        help="Preset inicial (default, bradesco, inter, stone ou stripe; padrão: default).",
    )
    init_parser.add_argument(
        "--overwrite",
        action="store_true",
        default=False,
        help="Permite sobrescrever um arquivo de configuração existente.",
    )
    init_parser.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Diretório-base opcional para confinar a escrita do arquivo.",
    )

    bench_parser = subparsers.add_parser(
        "bench",
        help="Executa o benchmark sintético com gabarito e exibe métricas comparativas.",
        epilog=_CLI_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    bench_parser.add_argument(
        "--seed",
        type=int,
        action="append",
        default=None,
        help="Seed sintética repetível (padrão: 0).",
    )
    bench_parser.add_argument(
        "--engine",
        choices=("global", "exact", "compare"),
        default="compare",
        help="Motor a avaliar (padrão: compare; com --scale executa global).",
    )
    bench_parser.add_argument(
        "--fee-bps",
        type=int,
        default=279,
        help="Taxa MDR em basis points para o cenário sintético (padrão: 279).",
    )
    bench_parser.add_argument(
        "--no-fee",
        action="store_true",
        default=False,
        help="Executa o benchmark sem regras de taxa.",
    )
    bench_parser.add_argument(
        "--scale",
        action="store_true",
        default=False,
        help="Executa o benchmark de escala (perfis esparso e/ou denso).",
    )
    bench_parser.add_argument(
        "--scale-profile",
        choices=("sparse", "dense", "both"),
        default="both",
        help="Perfil do benchmark de escala quando --scale está ativo (padrão: both).",
    )
    bench_parser.add_argument(
        "--pair-count",
        type=int,
        action="append",
        default=None,
        help="Quantidade de grupos/pares repetível para --scale.",
    )
    bench_parser.add_argument(
        "--json-out", type=Path, default=None, help="Salva resultado JSON da última execução."
    )
    bench_parser.add_argument(
        "--html-out", type=Path, default=None, help="Gera relatório HTML interativo offline."
    )
    bench_parser.add_argument(
        "--overwrite",
        action="store_true",
        default=False,
        help="Permite sobrescrever arquivos de saída existentes.",
    )
    bench_parser.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Diretório-base opcional para confinar escrita dos artefatos.",
    )

    ui_parser = subparsers.add_parser(
        "ui",
        help="Abre o aplicativo local do Lastro em janela nativa ou navegador (100%% offline).",
        description=(
            "Inicia o servidor local exclusivo em loopback para conciliar arquivos CSV, "
            "Excel (.xlsx) e OFX em janela nativa desktop ou no navegador padrão."
        ),
        epilog=_CLI_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ui_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help=(
            "Endereço local de escuta (apenas loopback: 127.0.0.1, localhost ou ::1; "
            "padrão: 127.0.0.1)."
        ),
    )
    ui_parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Porta TCP local (0 escolhe automaticamente uma porta livre; padrão: 0).",
    )
    ui_mode_group = ui_parser.add_mutually_exclusive_group()
    ui_mode_group.add_argument(
        "--browser",
        action="store_true",
        default=False,
        help="Abre no navegador padrão em vez da janela desktop nativa.",
    )
    ui_mode_group.add_argument(
        "--no-browser",
        action="store_true",
        default=False,
        help="Inicia o servidor local sem abrir janela desktop nem navegador automaticamente.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning deterministic integer exit codes."""
    parser = build_parser()
    try:
        try:
            args = parser.parse_args(list(argv) if argv is not None else None)
        except SystemExit as exc:
            if exc.code in (0, None):
                return EXIT_OK
            return EXIT_CONFIG_ERROR

        if args.command == "run":
            return _handle_run(args)
        if args.command == "inspect":
            return _handle_inspect(args)
        if args.command == "init":
            return _handle_init(args)
        if args.command == "bench":
            return _handle_bench(args)
        if args.command == "ui":
            return _handle_ui(args)
        raise ConfigurationError("Unknown CLI subcommand", code="UNKNOWN_SUBCOMMAND")
    except ConfigurationError as err:
        sys.stderr.write(f"{_format_lastro_error(err)}\n")
        return EXIT_CONFIG_ERROR
    except (InputSecurityError, ResourceLimitError, CurrencyMismatchError) as err:
        sys.stderr.write(f"{_format_lastro_error(err)}\n")
        return EXIT_INPUT_OR_SECURITY_ERROR
    except InvariantViolationError as err:
        sys.stderr.write(f"{_format_lastro_error(err)}\n")
        return EXIT_INVARIANT_ERROR
    except LastroError as err:
        sys.stderr.write(f"{_format_lastro_error(err)}\n")
        return EXIT_INPUT_OR_SECURITY_ERROR
    except UnicodeError:
        sys.stderr.write("[INPUT_DECODE_ERROR] Falha na decodificação de texto da entrada\n")
        return EXIT_INPUT_OR_SECURITY_ERROR
    except FileNotFoundError:
        sys.stderr.write("[SOURCE_NOT_FOUND] Arquivo solicitado não encontrado\n")
        return EXIT_INPUT_OR_SECURITY_ERROR
    except OSError as exc:
        sys.stderr.write(f"[IO_ERROR] Falha de sistema de arquivos ({type(exc).__name__})\n")
        return EXIT_INPUT_OR_SECURITY_ERROR


__all__ = [
    "EXIT_CONFIG_ERROR",
    "EXIT_INPUT_OR_SECURITY_ERROR",
    "EXIT_INVARIANT_ERROR",
    "EXIT_OK",
    "build_parser",
    "main",
]
