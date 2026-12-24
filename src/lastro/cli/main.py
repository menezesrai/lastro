"""Official stdlib command-line interface for Lastro (`lastro run` and `lastro bench`)."""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from collections.abc import Sequence
from dataclasses import replace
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
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.exact import exact_pipeline
from lastro.engine.global_pipeline import global_pipeline
from lastro.engine.pipeline import ReconciliationPipeline
from lastro.io.csv_loader import CsvColumnMapping, CsvLoadOptions, CsvRecordLoader
from lastro.io.html_exporter import HtmlExportOptions, HtmlResultExporter
from lastro.io.json_exporter import JsonResultExporter
from lastro.io.normalizer import DateFormatMode, DecimalConvention
from lastro.io.ofx_loader import OfxLoadOptions, OfxRecordLoader
from lastro.ports.ingestion import LoadOutput
from lastro.security.paths import resolve_safe_path

EXIT_OK = 0
EXIT_CONFIG_ERROR = 2
EXIT_INPUT_OR_SECURITY_ERROR = 3
EXIT_INVARIANT_ERROR = 4

_FLAG_TOKEN_RE = re.compile(r"--[a-z][a-z0-9-]*")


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


def _optional_col(override: str | None, shared: str | None) -> str | None:
    chosen = override if override is not None else shared
    if chosen is None or chosen == "":
        return None
    return chosen


def _resolve_input_format(path: Path, requested: str) -> str:
    if requested in {"csv", "ofx"}:
        return requested
    if path.suffix.lower() in {".ofx", ".qfx"}:
        return "ofx"
    return "csv"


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


def _select_pipeline(engine_name: str) -> ReconciliationPipeline:
    if engine_name == "exact":
        return exact_pipeline()
    if engine_name == "global":
        return global_pipeline()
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
    base_dir: Path | None,
    overwrite: bool,
) -> tuple[Path | None, Path | None]:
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

    if (
        resolved_json is not None
        and resolved_html is not None
        and (
            _paths_collide(resolved_json, resolved_html)
            or any(_paths_collide(resolved_json, p) for p in resolved_html.parents)
            or any(_paths_collide(resolved_html, p) for p in resolved_json.parents)
        )
    ):
        raise InputSecurityError(
            "Output paths collide; --json-out and --html-out must target distinct files",
            code="OUTPUT_PATH_COLLISION",
            safe_context={"collision": "output_output"},
        )

    for output_label, out_path in (("json_out", resolved_json), ("html_out", resolved_html)):
        if out_path is None:
            continue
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

    return resolved_json, resolved_html


def _export_artifacts(
    result: ReconciliationResult,
    *,
    input_paths: Sequence[Path] = (),
    json_out: Path | None,
    html_out: Path | None,
    overwrite: bool,
    base_dir: Path | None,
    redact_html_pii: bool,
    html_title: str,
    records: Sequence[CanonicalRecord] | None = None,
    trusted_record_ids: frozenset[str] = frozenset(),
) -> tuple[Path | None, Path | None]:
    _validate_output_paths(
        input_paths=input_paths,
        json_out=json_out,
        html_out=html_out,
        base_dir=base_dir,
        overwrite=overwrite,
    )
    written_json: Path | None = None
    written_html: Path | None = None
    if json_out is not None:
        written_json = JsonResultExporter(base_dir=base_dir).export(
            result, json_out, overwrite=overwrite
        )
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
    return written_json, written_html


def _handle_run(args: argparse.Namespace) -> int:
    currency = _parse_currency(args.currency)
    fee_rules = tuple(_parse_fee_rule(spec) for spec in (args.fee_rule or ()))

    config = ReconciliationConfig(
        window=DateWindowPolicy(
            days_before=args.days_before,
            days_after=args.days_after,
            calendar_mode=_CALENDAR_MODE_MAP[args.calendar_mode],
            timezone_name=args.timezone,
        ),
        tolerance=TolerancePolicy(
            max_residual_minor=args.max_residual_minor,
            tie_epsilon=args.tie_epsilon,
        ),
        budgets=ResourceBudgets(
            max_group_size=args.max_group_size,
            max_component_size=args.max_component_size,
            max_search_nodes=args.max_search_nodes,
            component_timeout_ms=args.component_timeout_ms,
        ),
        rounding_mode=_ROUNDING_MAP[args.rounding],
        fee_calculation_order=_FEE_ORDER_MAP[args.fee_order],
        fee_rules=fee_rules,
        seed=args.seed,
    )

    left_desc_explicit = args.left_desc_col is not None or args.desc_col is not None
    right_desc_explicit = args.right_desc_col is not None or args.desc_col is not None

    left_desc = _optional_col(
        args.left_desc_col, args.desc_col if args.desc_col is not None else "description"
    )
    right_desc = _optional_col(
        args.right_desc_col, args.desc_col if args.desc_col is not None else "description"
    )

    left_columns = CsvColumnMapping(
        booking_date=args.left_date_col or args.date_col,
        amount=args.left_amount_col or args.amount_col,
        description=left_desc,
        currency=_optional_col(args.left_currency_col, args.currency_col),
        strong_key=_optional_col(args.left_strong_key_col, args.strong_key_col),
        counterparty=_optional_col(args.left_counterparty_col, args.counterparty_col),
        value_date=_optional_col(args.left_value_date_col, args.value_date_col),
    )
    right_columns = CsvColumnMapping(
        booking_date=args.right_date_col or args.date_col,
        amount=args.right_amount_col or args.amount_col,
        description=right_desc,
        currency=_optional_col(args.right_currency_col, args.currency_col),
        strong_key=_optional_col(args.right_strong_key_col, args.strong_key_col),
        counterparty=_optional_col(args.right_counterparty_col, args.counterparty_col),
        value_date=_optional_col(args.right_value_date_col, args.value_date_col),
    )

    shared_dec = _DECIMAL_CONVENTION_MAP[args.decimal_convention]
    shared_date = _DATE_FORMAT_MAP[args.date_format]
    left_dec = (
        _DECIMAL_CONVENTION_MAP[args.left_decimal_convention]
        if args.left_decimal_convention is not None
        else shared_dec
    )
    right_dec = (
        _DECIMAL_CONVENTION_MAP[args.right_decimal_convention]
        if args.right_decimal_convention is not None
        else shared_dec
    )
    left_date_fmt = (
        _DATE_FORMAT_MAP[args.left_date_format]
        if args.left_date_format is not None
        else shared_date
    )
    right_date_fmt = (
        _DATE_FORMAT_MAP[args.right_date_format]
        if args.right_date_format is not None
        else shared_date
    )
    left_delim = _parse_delimiter(
        args.left_delimiter if args.left_delimiter is not None else args.delimiter
    )
    right_delim = _parse_delimiter(
        args.right_delimiter if args.right_delimiter is not None else args.delimiter
    )

    strict_mode = not args.permissive
    use_fitid_as_strong_key = not args.no_ofx_fitid_key
    left_skip_rows = args.left_skip_rows if args.left_skip_rows is not None else args.skip_rows
    right_skip_rows = args.right_skip_rows if args.right_skip_rows is not None else args.skip_rows
    for skip_val in (args.skip_rows, left_skip_rows, right_skip_rows):
        if isinstance(skip_val, bool) or not isinstance(skip_val, int) or skip_val < 0:
            raise ConfigurationError(
                "skip_rows must be a non-negative integer",
                code="INVALID_SKIP_ROWS",
                safe_context={"field": "skip_rows"},
            )

    left_encoding = args.left_encoding if args.left_encoding is not None else args.encoding
    right_encoding = args.right_encoding if args.right_encoding is not None else args.encoding
    left_csv_encoding = left_encoding if left_encoding is not None else "utf-8-sig"
    right_csv_encoding = right_encoding if right_encoding is not None else "utf-8-sig"
    left_format = _resolve_input_format(args.left, args.left_format)
    right_format = _resolve_input_format(args.right, args.right_format)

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
            allow_naive_timestamps=args.allow_naive_timestamps,
            timezone_name=args.timezone,
            delimiter=left_delim,
            encoding=left_csv_encoding,
            skip_rows=left_skip_rows,
            strict=strict_mode,
            base_dir=args.base_dir,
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
            allow_naive_timestamps=args.allow_naive_timestamps,
            timezone_name=args.timezone,
            delimiter=right_delim,
            encoding=right_csv_encoding,
            skip_rows=right_skip_rows,
            strict=strict_mode,
            base_dir=args.base_dir,
        )

    pipeline = _select_pipeline(args.engine)
    quarantined = (*left_load.quarantined, *right_load.quarantined)
    result = pipeline.run(
        left_load.records,
        right_load.records,
        config,
        quarantined=quarantined,
        left_source_sha256=left_load.source_sha256,
        right_source_sha256=right_load.source_sha256,
    )

    trusted_ids_list: list[str] = []
    if left_format == "ofx" or left_columns.record_id is None:
        trusted_ids_list.extend(rec.record_id for rec in left_load.records)
    if right_format == "ofx" or right_columns.record_id is None:
        trusted_ids_list.extend(rec.record_id for rec in right_load.records)
    trusted_record_ids = frozenset(trusted_ids_list)
    all_records = (*left_load.records, *right_load.records)
    written_json, written_html = _export_artifacts(
        result,
        input_paths=(args.left, args.right),
        json_out=args.json_out,
        html_out=args.html_out,
        overwrite=args.overwrite,
        base_dir=args.base_dir,
        redact_html_pii=not args.no_redact_html,
        html_title="Lastro — Relatório de Conciliação",
        records=all_records,
        trusted_record_ids=trusted_record_ids,
    )

    metrics = result.metrics
    lines = [
        f"Lastro ({args.engine}) | seed={result.audit.seed} | "
        f"config={result.audit.config_fingerprint[:12]}",
        f"  Confirmados : {metrics.confirmed_groups} grupo(s) "
        f"(E={metrics.left_confirmed}, D={metrics.right_confirmed})",
        f"  Em revisão  : {metrics.ambiguous_cases} caso(s) "
        f"(E={metrics.left_ambiguous}, D={metrics.right_ambiguous})",
        f"  Sem vínculo : {metrics.left_unmatched + metrics.right_unmatched} registro(s) "
        f"(E={metrics.left_unmatched}, D={metrics.right_unmatched})",
        f"  Quarentena  : {metrics.quarantined_total} linha(s)",
    ]
    if metrics.quarantined_total > 0:
        lines.append(
            f"AVISO: resultado parcial — {metrics.quarantined_total} linha(s) em quarentena."
        )
    if written_json is not None:
        lines.append("  json_output : written")
    if written_html is not None:
        lines.append("  html_output : written")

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
        written_json, written_html = _export_artifacts(
            export_result,
            json_out=args.json_out,
            html_out=args.html_out,
            overwrite=args.overwrite,
            base_dir=args.base_dir,
            redact_html_pii=True,
            html_title=f"Lastro — Benchmark ({export_engine}, seed {export_seed})",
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
        "currency",
        "description",
        "record_id",
        "strong_key",
        "value_date",
    }
)

_CLI_EXAMPLES = (
    "Exemplos:\n"
    "  lastro run --left erp.csv --right extrato.ofx --fee-rule mdr:279 --html-out relatorio.html\n"
    "  lastro bench --seed 0 --html-out demo.html"
)


def _format_lastro_error(err: LastroError) -> str:
    """Format a safe user-facing CLI error line without leaking raw inputs or PII."""
    base = f"[{err.code}] {err.message}"
    if err.code == "AMBIGUOUS_DATE_FORMAT":
        raw_side = err.safe_context.get("side")
        side_prefix = ""
        if isinstance(raw_side, str):
            side_lower = raw_side.lower()
            if side_lower in {"left", "right"}:
                side_prefix = f"lado={side_lower}; "
        return (
            f"{base} ({side_prefix}"
            "use --date-format br|us ou --left-date-format/--right-date-format)"
        )

    if err.code != "MISSING_REQUIRED_COLUMNS":
        return base

    details: list[str] = []
    raw_side = err.safe_context.get("side")
    if isinstance(raw_side, str):
        side_lower = raw_side.lower()
        if side_lower in {"left", "right"}:
            details.append(f"lado={side_lower}")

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
        help="Executa a conciliação entre dois arquivos CSV/OFX e exporta JSON/HTML.",
        description=(
            "Concilia dois arquivos CSV/OFX com regras explícitas de janela, taxas e lotes.\n"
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
        "--left-format",
        choices=("auto", "csv", "ofx"),
        default="auto",
        help="Formato do lado esquerdo: auto (.ofx/.qfx -> OFX, demais -> CSV), csv ou ofx.",
    )
    input_group.add_argument(
        "--right-format",
        choices=("auto", "csv", "ofx"),
        default="auto",
        help="Formato do lado direito: auto (.ofx/.qfx -> OFX, demais -> CSV), csv ou ofx.",
    )
    input_group.add_argument(
        "--no-ofx-fitid-key",
        action="store_true",
        default=False,
        help="Não promove <FITID> de arquivos OFX para chave forte.",
    )

    columns_group = run_parser.add_argument_group("Colunas CSV")
    columns_group.add_argument("--date-col", default="date", help="Coluna de data (padrão: date).")
    columns_group.add_argument(
        "--amount-col", default="amount", help="Coluna de valor (padrão: amount)."
    )
    columns_group.add_argument(
        "--desc-col",
        default=None,
        help="Coluna de descrição (padrão: description, se presente; '' desativa).",
    )
    columns_group.add_argument("--currency-col", default=None, help="Coluna opcional de moeda.")
    columns_group.add_argument(
        "--strong-key-col", default=None, help="Coluna opcional de chave forte."
    )
    columns_group.add_argument(
        "--counterparty-col", default=None, help="Coluna opcional de contraparte."
    )
    columns_group.add_argument(
        "--value-date-col", default=None, help="Coluna opcional de data-valor."
    )

    for side_prefix, side_label in (("left", "esquerdo"), ("right", "direito")):
        columns_group.add_argument(
            f"--{side_prefix}-date-col",
            default=None,
            help=f"Override da coluna de data do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-amount-col",
            default=None,
            help=f"Override da coluna de valor do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-desc-col",
            default=None,
            help=f"Override da coluna de descrição do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-currency-col",
            default=None,
            help=f"Override da coluna de moeda do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-strong-key-col",
            default=None,
            help=f"Override da coluna de chave forte do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-counterparty-col",
            default=None,
            help=f"Override da coluna de contraparte do lado {side_label}.",
        )
        columns_group.add_argument(
            f"--{side_prefix}-value-date-col",
            default=None,
            help=f"Override da coluna de data-valor do lado {side_label}.",
        )

    csv_format_group = run_parser.add_argument_group("Formato CSV")
    csv_format_group.add_argument("--currency", default="BRL", help="Moeda padrão ISO 4217 (BRL).")
    csv_format_group.add_argument(
        "--decimal-convention",
        choices=("auto", "br", "us", "iso"),
        default="auto",
        help="Convenção decimal dos valores (padrão: auto).",
    )
    csv_format_group.add_argument(
        "--date-format",
        choices=("auto", "iso", "br", "us"),
        default="auto",
        help="Formato de data dos CSVs (padrão: auto).",
    )
    csv_format_group.add_argument("--delimiter", default=None, help="Delimitador CSV opcional.")
    csv_format_group.add_argument(
        "--encoding",
        default=None,
        help="Encoding de leitura (padrão: utf-8-sig para CSV; autodetectado para OFX).",
    )
    csv_format_group.add_argument(
        "--skip-rows",
        type=int,
        default=0,
        help="Linhas iniciais a ignorar antes do cabeçalho CSV (padrão: 0).",
    )
    csv_format_group.add_argument(
        "--allow-naive-timestamps",
        action="store_true",
        default=False,
        help="Aceita timestamps ISO sem fuso explícito em CSVs (desligado por padrão).",
    )
    csv_format_group.add_argument(
        "--permissive",
        action="store_true",
        default=False,
        help="Desliga modo strict e isola linhas inválidas em quarentena.",
    )
    for side_prefix, side_label in (("left", "esquerdo"), ("right", "direito")):
        csv_format_group.add_argument(
            f"--{side_prefix}-decimal-convention",
            choices=("auto", "br", "us", "iso"),
            default=None,
            help=f"Override da convenção decimal do lado {side_label}.",
        )
        csv_format_group.add_argument(
            f"--{side_prefix}-date-format",
            choices=("auto", "iso", "br", "us"),
            default=None,
            help=f"Override do formato de data do lado {side_label}.",
        )
        csv_format_group.add_argument(
            f"--{side_prefix}-delimiter",
            default=None,
            help=f"Override do delimitador CSV do lado {side_label}.",
        )
        csv_format_group.add_argument(
            f"--{side_prefix}-encoding",
            default=None,
            help=f"Override do encoding de leitura do lado {side_label}.",
        )
        csv_format_group.add_argument(
            f"--{side_prefix}-skip-rows",
            type=int,
            default=None,
            help=(
                "Override de linhas iniciais ignoradas antes do cabeçalho CSV "
                f"do lado {side_label}."
            ),
        )

    policy_group = run_parser.add_argument_group("Janela e taxas")
    policy_group.add_argument(
        "--engine",
        choices=("global", "exact"),
        default="global",
        help="Motor de conciliação (padrão: global).",
    )
    policy_group.add_argument(
        "--days-before",
        type=int,
        default=1,
        help=(
            "Dias permitidos antes da data de --left (data_right - data_left >= -N; padrão: 1). "
            "Aumente se passar o extrato em --left."
        ),
    )
    policy_group.add_argument(
        "--days-after",
        type=int,
        default=3,
        help="Dias permitidos depois da data de --left (data_right - data_left <= +N; padrão: 3).",
    )
    policy_group.add_argument(
        "--calendar-mode",
        choices=("calendar", "business"),
        default="calendar",
        help="Contagem de janela de datas (padrão: calendar).",
    )
    policy_group.add_argument(
        "--timezone",
        default="UTC",
        help="Fuso horário IANA para timestamps com offset (padrão: UTC).",
    )
    policy_group.add_argument(
        "--max-residual-minor",
        type=int,
        default=0,
        help="Resíduo máximo em minor units (padrão: 0).",
    )
    policy_group.add_argument(
        "--tie-epsilon", type=int, default=0, help="Margem de empate em unidades de custo (0)."
    )
    policy_group.add_argument(
        "--fee-rule",
        action="append",
        default=None,
        metavar="NAME:RATE_BPS[:FIXED_MINOR]",
        help="Regra de taxa repetível (ex.: --fee-rule mdr:279 ou --fee-rule pix:0:50).",
    )
    policy_group.add_argument(
        "--rounding",
        choices=("half_up", "half_even", "floor", "ceiling"),
        default="half_up",
        help="Política de arredondamento de taxas (padrão: half_up).",
    )
    policy_group.add_argument(
        "--fee-order",
        choices=("before_sum", "after_sum"),
        default="before_sum",
        help="Ordem de cálculo de taxa em lotes (padrão: before_sum).",
    )

    budget_group = run_parser.add_argument_group("Orçamento")
    budget_group.add_argument(
        "--max-group-size", type=int, default=6, help="Tamanho máximo de lote (padrão: 6)."
    )
    budget_group.add_argument(
        "--max-component-size",
        type=int,
        default=128,
        help="Tamanho máximo de componente (padrão: 128).",
    )
    budget_group.add_argument(
        "--max-search-nodes",
        type=int,
        default=50_000,
        help="Orçamento máximo de nós de busca por componente (padrão: 50000).",
    )
    budget_group.add_argument(
        "--component-timeout-ms",
        type=int,
        default=2_000,
        help="Tempo máximo em milissegundos por componente (padrão: 2000).",
    )
    budget_group.add_argument("--seed", type=int, default=0, help="Seed de auditoria (padrão: 0).")

    output_group = run_parser.add_argument_group("Saída")
    output_group.add_argument("--json-out", type=Path, default=None, help="Caminho de saída JSON.")
    output_group.add_argument("--html-out", type=Path, default=None, help="Caminho de saída HTML.")
    output_group.add_argument(
        "--overwrite",
        action="store_true",
        default=False,
        help="Permite sobrescrever arquivos de saída existentes.",
    )
    output_group.add_argument(
        "--no-redact-html",
        action="store_true",
        default=False,
        help="Desliga redação de PII no relatório HTML (padrão: redação ativa).",
    )
    output_group.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Diretório-base opcional para confinar leitura e escrita.",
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
        if args.command == "bench":
            return _handle_bench(args)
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
