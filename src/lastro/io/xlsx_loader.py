"""Defensive, stdlib-only XLSX record loader adhering to `ports.ingestion.RecordLoader`."""

from __future__ import annotations

import hashlib
import posixpath
import re
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, timedelta, timezone
from decimal import ROUND_FLOOR, Decimal, InvalidOperation, localcontext
from pathlib import Path
from typing import NoReturn
from xml.parsers import expat

from lastro.domain._validation import require_non_empty_str, require_strict_int
from lastro.domain.config import ReconciliationConfig
from lastro.domain.errors import (
    ConfigurationError,
    CurrencyMismatchError,
    InputSecurityError,
    LastroError,
    ResourceLimitError,
)
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side, SourceProvenance
from lastro.io.csv_loader import CsvColumnMapping, _parse_currency_cell, _RowParseFailure
from lastro.io.normalizer import (
    MAX_MONEY_DIGITS,
    MAX_MONEY_INPUT_CHARS,
    DateFormatMode,
    DecimalConvention,
    DefaultRecordNormalizer,
    _parse_dc_marker,
    build_canonical_content_key,
    build_raw_fingerprint,
    build_record_id,
    default_decimal_places,
    normalize_description,
    normalize_optional_identifier,
    parse_date,
    parse_money,
)
from lastro.ports.ingestion import LoadOutput, RecordNormalizer
from lastro.security.limits import check_file_size, check_row_count, check_zip_expansion
from lastro.security.paths import resolve_safe_path

MAX_XLSX_ENTRIES = 2_000
_MAX_EXCEL_COLUMNS = 16_384
_STREAM_CHUNK_BYTES = 64 * 1024
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_BUILTIN_DATE_NUM_FMT_IDS: frozenset[int] = frozenset(
    {14, 15, 16, 17, 18, 19, 20, 21, 22, 45, 46, 47}
)
_QUOTED_OR_BRACKETED_RE = re.compile(r'"[^"]*"|\[[^\]]*\]|\\.')
_EXCEL_1900_EPOCH_BEFORE_BUG = date(1899, 12, 31)
_EXCEL_1900_EPOCH_AFTER_BUG = date(1899, 12, 30)
_EXCEL_1904_EPOCH = date(1904, 1, 1)
_MAX_EXCEL_1900_SERIAL = (date(9999, 12, 31) - _EXCEL_1900_EPOCH_AFTER_BUG).days
_MAX_EXCEL_1904_SERIAL = (date(9999, 12, 31) - _EXCEL_1904_EPOCH).days


@dataclass(frozen=True, slots=True)
class XlsxLoadOptions:
    """Explicit security, sheet, parsing, and strictness options for `XlsxRecordLoader`."""

    mapping: CsvColumnMapping = field(default_factory=CsvColumnMapping)
    sheet_name: str | None = None
    default_currency: CurrencyCode | None = None
    decimal_convention: DecimalConvention = DecimalConvention.AUTO
    date_format: DateFormatMode = DateFormatMode.AUTO
    timezone_name: str = "UTC"
    allow_naive_timestamps: bool = False
    skip_rows: int = 0
    ignore_description_patterns: tuple[str, ...] = ()
    strict: bool = True
    base_dir: Path | None = None
    allow_symlinks: bool = False
    custom_date_format: str | None = None
    tz_offset: timezone | None = None
    decimal_places: int | None = None
    allow_currency_symbol: bool = True
    allow_dc_markers: bool = True
    debit_is_negative: bool = True
    skip_blank_rows: bool = True
    batch_namespace: str = ""
    max_field_chars: int = 16_384

    def __post_init__(self) -> None:
        if not isinstance(self.mapping, CsvColumnMapping):
            raise ConfigurationError("mapping must be a CsvColumnMapping")
        if self.sheet_name is not None:
            require_non_empty_str(self.sheet_name, "sheet_name", use_config_error=True)
        if self.default_currency is not None and not isinstance(
            self.default_currency, CurrencyCode
        ):
            raise ConfigurationError("default_currency must be a CurrencyCode or None")
        if self.mapping.currency is None and self.default_currency is None:
            raise ConfigurationError(
                "Either mapping.currency or default_currency must be configured",
                code="MISSING_CURRENCY_SOURCE",
            )
        if not isinstance(self.decimal_convention, DecimalConvention):
            raise ConfigurationError("decimal_convention must be a DecimalConvention")
        if not isinstance(self.date_format, DateFormatMode):
            raise ConfigurationError("date_format must be a DateFormatMode")
        require_non_empty_str(self.timezone_name, "timezone_name", use_config_error=True)
        if _CONTROL_CHAR_RE.search(self.timezone_name) is not None or ".." in self.timezone_name:
            raise ConfigurationError(
                "timezone_name contains forbidden characters",
                code="INVALID_TIMEZONE",
                safe_context={"field": "timezone_name"},
            )
        if self.custom_date_format is not None:
            require_non_empty_str(
                self.custom_date_format, "custom_date_format", use_config_error=True
            )
        if self.tz_offset is not None and not isinstance(self.tz_offset, timezone):
            raise ConfigurationError("tz_offset must be datetime.timezone or None")
        if (
            isinstance(self.skip_rows, bool)
            or not isinstance(self.skip_rows, int)
            or self.skip_rows < 0
        ):
            raise ConfigurationError(
                "skip_rows must be a non-negative integer",
                code="INVALID_SKIP_ROWS",
                safe_context={"field": "skip_rows"},
            )
        if self.decimal_places is not None:
            require_strict_int(
                self.decimal_places, "decimal_places", minimum=0, maximum=6, use_config_error=True
            )
        for bool_field, bool_val in (
            ("allow_naive_timestamps", self.allow_naive_timestamps),
            ("strict", self.strict),
            ("allow_symlinks", self.allow_symlinks),
            ("allow_currency_symbol", self.allow_currency_symbol),
            ("allow_dc_markers", self.allow_dc_markers),
            ("debit_is_negative", self.debit_is_negative),
            ("skip_blank_rows", self.skip_blank_rows),
        ):
            if not isinstance(bool_val, bool):
                raise ConfigurationError(f"{bool_field} must be bool")
        if self.base_dir is not None and not isinstance(self.base_dir, Path):
            raise ConfigurationError("base_dir must be a pathlib.Path or None")
        if not isinstance(self.batch_namespace, str):
            raise ConfigurationError("batch_namespace must be str")
        require_strict_int(
            self.max_field_chars, "max_field_chars", minimum=64, use_config_error=True
        )
        if not isinstance(self.ignore_description_patterns, tuple):
            raise ConfigurationError(
                "ignore_description_patterns must be a tuple of non-empty strings",
                code="INVALID_IGNORE_PATTERNS",
            )
        for pattern in self.ignore_description_patterns:
            if not isinstance(pattern, str) or not normalize_description(pattern):
                raise ConfigurationError(
                    "ignore_description_patterns elements must be non-empty strings",
                    code="INVALID_IGNORE_PATTERNS",
                )


@dataclass(frozen=True, slots=True)
class _XlsxCell:
    value: str
    cell_type: str
    style_idx: int | None


class _XlsxArchiveBudget:
    """Tracks actual decompressed byte totals across streaming ZIP reads."""

    __slots__ = (
        "archive_file_bytes",
        "max_expansion_ratio",
        "max_uncompressed_bytes",
        "total_actual_uncompressed",
    )

    def __init__(
        self,
        *,
        archive_file_bytes: int,
        max_expansion_ratio: int,
        max_uncompressed_bytes: int,
    ) -> None:
        self.archive_file_bytes = archive_file_bytes
        self.max_expansion_ratio = max_expansion_ratio
        self.max_uncompressed_bytes = max_uncompressed_bytes
        self.total_actual_uncompressed = 0


def _local_name(tag: str) -> str:
    sep = tag.rfind(" ")
    if sep != -1:
        return tag[sep + 1 :]
    colon = tag.rfind(":")
    if colon != -1:
        return tag[colon + 1 :]
    return tag


def _validate_archive_entry_name(name: str, *, side: Side) -> None:
    if (
        not name
        or "\x00" in name
        or name.startswith("/")
        or "\\" in name
        or ":" in name
    ):
        raise InputSecurityError(
            "Unsafe entry path detected inside XLSX archive",
            code="XLSX_UNSAFE_ARCHIVE_PATH",
            safe_context={"side": side.value},
        )
    for segment in name.split("/"):
        if segment == "..":
            raise InputSecurityError(
                "Path traversal segment detected inside XLSX archive",
                code="XLSX_UNSAFE_ARCHIVE_PATH",
                safe_context={"side": side.value},
            )


def _resolve_rel_target(target: str, *, side: Side) -> str:
    if "\x00" in target or "\\" in target or ":" in target:
        raise InputSecurityError(
            "Unsafe relationship target inside XLSX archive",
            code="XLSX_UNSAFE_ARCHIVE_PATH",
            safe_context={"side": side.value},
        )
    if target.startswith("/"):
        normalized = posixpath.normpath(target.lstrip("/"))
    else:
        normalized = posixpath.normpath(f"xl/{target}")
    _validate_archive_entry_name(normalized, side=side)
    return normalized


def _stream_hash_and_check_archive_size(
    resolved_path: Path,
    *,
    max_file_bytes: int,
    side: Side,
) -> tuple[str, int]:
    try:
        stat_size = resolved_path.stat().st_size
    except OSError as exc:
        raise InputSecurityError(
            "Unable to inspect XLSX source file",
            code="SOURCE_IO_ERROR",
            safe_context={"side": side.value, "os_error_type": type(exc).__name__},
        ) from exc

    check_file_size(stat_size, max_file_bytes)

    digest = hashlib.sha256()
    total_bytes = 0
    try:
        with resolved_path.open("rb") as handle:
            while True:
                chunk = handle.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total_bytes += len(chunk)
                check_file_size(total_bytes, max_file_bytes)
                digest.update(chunk)
    except LastroError:
        raise
    except OSError as exc:
        raise InputSecurityError(
            "Failed while reading XLSX source bytes",
            code="SOURCE_IO_ERROR",
            safe_context={"side": side.value, "os_error_type": type(exc).__name__},
        ) from exc

    if total_bytes == 0:
        raise InputSecurityError(
            "XLSX source file is empty",
            code="INVALID_XLSX_ARCHIVE",
            safe_context={"side": side.value},
        )

    return digest.hexdigest(), total_bytes


def _inspect_zip_archive(
    zf: zipfile.ZipFile,
    *,
    archive_file_bytes: int,
    config: ReconciliationConfig,
    side: Side,
) -> dict[str, zipfile.ZipInfo]:
    infos = zf.infolist()
    if len(infos) > MAX_XLSX_ENTRIES:
        raise ResourceLimitError(
            "XLSX archive exceeds maximum permitted entry count",
            code="XLSX_TOO_MANY_ENTRIES",
            safe_context={
                "side": side.value,
                "entry_count": len(infos),
                "max_entries": MAX_XLSX_ENTRIES,
            },
        )

    ratio_limit = config.budgets.max_zip_expansion_ratio
    max_uncompressed = config.budgets.max_file_bytes
    total_compressed = 0
    total_uncompressed = 0
    entries: dict[str, zipfile.ZipInfo] = {}

    for info in infos:
        _validate_archive_entry_name(info.filename, side=side)
        if ((info.external_attr >> 16) & 0o170000) == 0o120000:
            raise InputSecurityError(
                "Symbolic link entry is not permitted inside XLSX archive",
                code="XLSX_UNSAFE_ARCHIVE_PATH",
                safe_context={"side": side.value},
            )
        effective_compress = min(info.compress_size, archive_file_bytes)
        check_zip_expansion(
            effective_compress,
            info.file_size,
            max_expansion_ratio=ratio_limit,
            max_uncompressed_bytes=max_uncompressed,
        )
        total_compressed += info.compress_size
        total_uncompressed += info.file_size
        entries[info.filename] = info

    check_zip_expansion(
        min(total_compressed, archive_file_bytes),
        total_uncompressed,
        max_expansion_ratio=ratio_limit,
        max_uncompressed_bytes=max_uncompressed,
    )
    return entries


def _stream_parse_xml_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    budget: _XlsxArchiveBudget,
    max_xml_depth: int,
    side: Side,
    on_start: Callable[[str, dict[str, str]], None],
    on_end: Callable[[str], None],
    on_char: Callable[[str], None] | None = None,
) -> None:
    parser = expat.ParserCreate(namespace_separator=" ")
    parser.buffer_text = True

    def _forbid_xml_dtd(*_args: object) -> NoReturn:
        raise InputSecurityError(
            "Forbidden XML DTD or entity declaration in XLSX archive",
            code="XLSX_UNSAFE_XML",
            safe_context={"side": side.value},
        )

    parser.StartDoctypeDeclHandler = _forbid_xml_dtd
    parser.EntityDeclHandler = _forbid_xml_dtd
    parser.UnparsedEntityDeclHandler = _forbid_xml_dtd
    parser.ExternalEntityRefHandler = _forbid_xml_dtd

    depth = 0

    def _handle_start(name: str, attrs: dict[str, str]) -> None:
        nonlocal depth
        depth += 1
        if depth > max_xml_depth:
            raise ResourceLimitError(
                "XLSX XML nesting exceeds configured max_xml_depth",
                code="XLSX_MAX_DEPTH_EXCEEDED",
                safe_context={"side": side.value, "max_xml_depth": max_xml_depth},
            )
        on_start(_local_name(name), attrs)

    def _handle_end(name: str) -> None:
        nonlocal depth
        on_end(_local_name(name))
        depth -= 1

    parser.StartElementHandler = _handle_start
    parser.EndElementHandler = _handle_end
    if on_char is not None:
        parser.CharacterDataHandler = on_char

    entry_compress = min(info.compress_size, budget.archive_file_bytes)
    entry_uncompressed = 0

    try:
        with zf.open(info, "r") as stream:
            while True:
                chunk = stream.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                entry_uncompressed += len(chunk)
                budget.total_actual_uncompressed += len(chunk)
                check_zip_expansion(
                    entry_compress,
                    entry_uncompressed,
                    max_expansion_ratio=budget.max_expansion_ratio,
                    max_uncompressed_bytes=budget.max_uncompressed_bytes,
                )
                check_zip_expansion(
                    budget.archive_file_bytes,
                    budget.total_actual_uncompressed,
                    max_expansion_ratio=budget.max_expansion_ratio,
                    max_uncompressed_bytes=budget.max_uncompressed_bytes,
                )
                parser.Parse(chunk, False)
        parser.Parse(b"", True)
    except LastroError:
        raise
    except expat.ExpatError as exc:
        raise InputSecurityError(
            "Malformed XML inside XLSX archive",
            code="INVALID_XLSX_XML",
            safe_context={"side": side.value},
        ) from exc
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, RuntimeError) as exc:
        raise InputSecurityError(
            "Corrupted or unsupported XLSX archive stream",
            code="INVALID_XLSX_ARCHIVE",
            safe_context={"side": side.value},
        ) from exc


def _parse_workbook(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    budget: _XlsxArchiveBudget,
    max_xml_depth: int,
    side: Side,
) -> tuple[list[tuple[str, str]], bool]:
    sheets: list[tuple[str, str]] = []
    date1904 = False

    def _on_start(tag: str, attrs: dict[str, str]) -> None:
        nonlocal date1904
        if tag == "workbookPr":
            raw_1904 = attrs.get("date1904", "").strip().lower()
            if raw_1904 in {"1", "true"}:
                date1904 = True
        elif tag == "sheet":
            name = attrs.get("name", "")
            rel_id = ""
            for key, value in attrs.items():
                if _local_name(key) == "id":
                    rel_id = value
                    break
            if name and rel_id:
                sheets.append((name, rel_id))

    def _on_end(_tag: str) -> None:
        return None

    _stream_parse_xml_member(
        zf,
        info,
        budget=budget,
        max_xml_depth=max_xml_depth,
        side=side,
        on_start=_on_start,
        on_end=_on_end,
    )
    return sheets, date1904


def _parse_workbook_rels(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    budget: _XlsxArchiveBudget,
    max_xml_depth: int,
    side: Side,
) -> dict[str, str]:
    rels: dict[str, str] = {}

    def _on_start(tag: str, attrs: dict[str, str]) -> None:
        if tag == "Relationship":
            rel_id = attrs.get("Id", "")
            target = attrs.get("Target", "")
            target_mode = attrs.get("TargetMode", "").strip().lower()
            if rel_id and target and target_mode != "external":
                rels[rel_id] = _resolve_rel_target(target, side=side)

    def _on_end(_tag: str) -> None:
        return None

    _stream_parse_xml_member(
        zf,
        info,
        budget=budget,
        max_xml_depth=max_xml_depth,
        side=side,
        on_start=_on_start,
        on_end=_on_end,
    )
    return rels


def _is_date_format_code(format_code: str) -> bool:
    cleaned = _QUOTED_OR_BRACKETED_RE.sub("", format_code).lower()
    if "y" in cleaned or "d" in cleaned:
        return True
    if "m" in cleaned and "#" not in cleaned and "0" not in cleaned:
        return True
    return "m" in cleaned and ("h" in cleaned or "s" in cleaned)


def _parse_styles(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    budget: _XlsxArchiveBudget,
    max_xml_depth: int,
    side: Side,
) -> frozenset[int]:
    custom_num_fmts: dict[int, str] = {}
    cell_xfs: list[int] = []
    in_cell_xfs = False

    def _on_start(tag: str, attrs: dict[str, str]) -> None:
        nonlocal in_cell_xfs
        if tag == "numFmt":
            raw_id = attrs.get("numFmtId", "").strip()
            code = attrs.get("formatCode", "")
            if raw_id.isascii() and raw_id.isdigit():
                custom_num_fmts[int(raw_id)] = code
        elif tag == "cellXfs":
            in_cell_xfs = True
        elif tag == "xf" and in_cell_xfs:
            raw_id = attrs.get("numFmtId", "0").strip()
            num_fmt_id = int(raw_id) if raw_id.isascii() and raw_id.isdigit() else 0
            cell_xfs.append(num_fmt_id)

    def _on_end(tag: str) -> None:
        nonlocal in_cell_xfs
        if tag == "cellXfs":
            in_cell_xfs = False

    _stream_parse_xml_member(
        zf,
        info,
        budget=budget,
        max_xml_depth=max_xml_depth,
        side=side,
        on_start=_on_start,
        on_end=_on_end,
    )

    date_styles: set[int] = set()
    for idx, num_fmt_id in enumerate(cell_xfs):
        if num_fmt_id in _BUILTIN_DATE_NUM_FMT_IDS:
            date_styles.add(idx)
        else:
            custom_code = custom_num_fmts.get(num_fmt_id)
            if custom_code is not None and _is_date_format_code(custom_code):
                date_styles.add(idx)
    return frozenset(date_styles)


def _parse_shared_strings(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    budget: _XlsxArchiveBudget,
    max_xml_depth: int,
    side: Side,
) -> list[str]:
    strings: list[str] = []
    in_si = False
    in_t = False
    in_rph = False
    chunks: list[str] = []

    def _on_start(tag: str, _attrs: dict[str, str]) -> None:
        nonlocal in_si, in_t, in_rph
        if tag == "si":
            in_si = True
            chunks.clear()
        elif tag == "rPh" and in_si:
            in_rph = True
        elif tag == "t" and in_si and not in_rph:
            in_t = True

    def _on_end(tag: str) -> None:
        nonlocal in_si, in_t, in_rph
        if tag == "t":
            in_t = False
        elif tag == "rPh":
            in_rph = False
        elif tag == "si":
            strings.append("".join(chunks))
            chunks.clear()
            in_si = False

    def _on_char(text: str) -> None:
        if in_si and in_t and not in_rph:
            chunks.append(text)

    _stream_parse_xml_member(
        zf,
        info,
        budget=budget,
        max_xml_depth=max_xml_depth,
        side=side,
        on_start=_on_start,
        on_end=_on_end,
        on_char=_on_char,
    )
    return strings


def _parse_col_index(cell_ref: str, *, side: Side) -> int:
    col = 0
    idx = 0
    length = len(cell_ref)
    while idx < length and cell_ref[idx].isascii() and cell_ref[idx].isalpha():
        col = col * 26 + (ord(cell_ref[idx].upper()) - ord("A") + 1)
        idx += 1
    if col == 0:
        raise InputSecurityError(
            "Invalid cell reference in XLSX worksheet",
            code="INVALID_XLSX_XML",
            safe_context={"side": side.value},
        )
    if col > _MAX_EXCEL_COLUMNS:
        raise ResourceLimitError(
            "XLSX cell column index exceeds Excel maximum",
            code="XLSX_COLUMN_LIMIT_EXCEEDED",
            safe_context={"side": side.value, "max_columns": _MAX_EXCEL_COLUMNS},
        )
    return col - 1


def _parse_excel_serial_date(raw_value: str, *, date1904: bool) -> date:
    if len(raw_value) > MAX_MONEY_INPUT_CHARS:
        raise InputSecurityError(
            "Excel serial date exceeds maximum length", code="INVALID_DATE_FORMAT"
        )
    if _CONTROL_CHAR_RE.search(raw_value) is not None:
        raise InputSecurityError(
            "Excel serial date contains control characters", code="INVALID_DATE_FORMAT"
        )
    cleaned = raw_value.strip()
    if not cleaned:
        raise InputSecurityError("Excel date cell is empty", code="INVALID_DATE_FORMAT")

    with localcontext() as ctx:
        ctx.prec = 50
        try:
            parsed = Decimal(cleaned)
        except InvalidOperation as exc:
            raise InputSecurityError(
                "Invalid numeric Excel serial date", code="INVALID_DATE_FORMAT"
            ) from exc
        if not parsed.is_finite():
            raise InputSecurityError(
                "Non-finite Excel serial date", code="INVALID_DATE_FORMAT"
            )
        serial_days = int(parsed.to_integral_value(rounding=ROUND_FLOOR))

    if date1904:
        if serial_days < 0 or serial_days > _MAX_EXCEL_1904_SERIAL:
            raise InputSecurityError(
                "Excel 1904 serial date out of range", code="INVALID_DATE_FORMAT"
            )
        return _EXCEL_1904_EPOCH + timedelta(days=serial_days)

    if serial_days < 1 or serial_days == 60 or serial_days > _MAX_EXCEL_1900_SERIAL:
        raise InputSecurityError("Excel 1900 serial date out of range", code="INVALID_DATE_FORMAT")
    if serial_days < 60:
        return _EXCEL_1900_EPOCH_BEFORE_BUG + timedelta(days=serial_days)
    return _EXCEL_1900_EPOCH_AFTER_BUG + timedelta(days=serial_days)


def _parse_native_numeric_money(
    raw_value: str,
    *,
    currency: CurrencyCode,
    decimal_places: int | None,
    external_dc: str | None,
    debit_is_negative: bool,
) -> Money:
    if len(raw_value) > MAX_MONEY_INPUT_CHARS:
        raise InputSecurityError(
            "Monetary amount exceeds maximum input length",
            code="AMOUNT_OUT_OF_RANGE",
            safe_context={"max_input_chars": MAX_MONEY_INPUT_CHARS},
        )
    if _CONTROL_CHAR_RE.search(raw_value) is not None:
        raise InputSecurityError(
            "Monetary amount contains forbidden control characters",
            code="CONTROL_CHAR_IN_AMOUNT",
        )
    cleaned = raw_value.strip()
    if not cleaned:
        raise InputSecurityError("Monetary amount is empty", code="EMPTY_AMOUNT")

    expected_scale = (
        default_decimal_places(currency)
        if decimal_places is None
        else require_strict_int(decimal_places, "decimal_places", minimum=0, maximum=6)
    )
    max_magnitude = Decimal(10) ** MAX_MONEY_DIGITS
    scale_factor = Decimal(10) ** expected_scale

    with localcontext() as ctx:
        ctx.prec = max(64, MAX_MONEY_DIGITS + expected_scale + 16)
        try:
            parsed = Decimal(cleaned)
        except InvalidOperation as exc:
            raise InputSecurityError(
                "Invalid numeric literal in XLSX amount cell",
                code="INVALID_AMOUNT_FORMAT",
            ) from exc

        if not parsed.is_finite():
            raise InputSecurityError(
                "Non-finite numeric value is not allowed in monetary amounts",
                code="INVALID_AMOUNT_FORMAT",
            )

        if abs(parsed) >= max_magnitude:
            raise InputSecurityError(
                "Monetary amount exceeds maximum allowed digit count",
                code="AMOUNT_OUT_OF_RANGE",
                safe_context={"max_digits": MAX_MONEY_DIGITS},
            )

        scaled = parsed * scale_factor
        if scaled != scaled.to_integral_value():
            raise InputSecurityError(
                "Monetary amount exceeds allowed decimal places",
                code="EXCESS_DECIMAL_PLACES",
                safe_context={"max_decimal_places": expected_scale},
            )
        minor_units = int(scaled)

    if external_dc is not None:
        marker = _parse_dc_marker(external_dc)
        dc_sign = (
            (-1 if marker == "D" else 1)
            if debit_is_negative
            else (1 if marker == "D" else -1)
        )
        if minor_units < 0:
            raise InputSecurityError(
                "Conflicting sign indicators between numeric cell and D/C column",
                code="CONFLICTING_AMOUNT_SIGN",
            )
        if dc_sign < 0:
            minor_units = -minor_units

    return Money(amount_minor=minor_units, currency=currency)


class XlsxRecordLoader:
    """Defensive stdlib-only XLSX ingestion adapter adhering to `ports.ingestion.RecordLoader`."""

    def __init__(
        self,
        options: XlsxLoadOptions,
        *,
        normalizer: RecordNormalizer | None = None,
    ) -> None:
        if not isinstance(options, XlsxLoadOptions):
            raise ConfigurationError("options must be an XlsxLoadOptions instance")
        self._options = options
        self._normalizer: RecordNormalizer = (
            DefaultRecordNormalizer() if normalizer is None else normalizer
        )

    @property
    def options(self) -> XlsxLoadOptions:
        return self._options

    def load(
        self,
        source: Path,
        *,
        side: Side,
        config: ReconciliationConfig,
    ) -> LoadOutput:
        """Read, validate, and normalize XLSX records respecting all security and resource caps."""
        if not isinstance(source, Path):
            raise TypeError(f"source must be pathlib.Path, got {type(source).__name__}")
        if not isinstance(side, Side):
            raise TypeError(f"side must be Side, got {type(side).__name__}")
        if not isinstance(config, ReconciliationConfig):
            raise TypeError(f"config must be ReconciliationConfig, got {type(config).__name__}")

        resolved_path = resolve_safe_path(
            source,
            base_dir=self._options.base_dir,
            allow_symlinks=self._options.allow_symlinks,
        )

        if not resolved_path.exists():
            raise InputSecurityError(
                "XLSX source file does not exist",
                code="SOURCE_NOT_FOUND",
                safe_context={"side": side.value},
            )
        if resolved_path.is_dir():
            raise InputSecurityError(
                "XLSX source path points to a directory",
                code="SOURCE_IS_DIRECTORY",
                safe_context={"side": side.value},
            )

        source_sha256, archive_file_bytes = _stream_hash_and_check_archive_size(
            resolved_path,
            max_file_bytes=config.budgets.max_file_bytes,
            side=side,
        )
        source_name = resolved_path.name

        try:
            zf = zipfile.ZipFile(resolved_path, "r")
        except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError) as exc:
            raise InputSecurityError(
                "Source file is not a valid XLSX ZIP archive",
                code="INVALID_XLSX_ARCHIVE",
                safe_context={"side": side.value},
            ) from exc
        except OSError as exc:
            raise InputSecurityError(
                "Failed while opening XLSX archive",
                code="SOURCE_IO_ERROR",
                safe_context={"side": side.value, "os_error_type": type(exc).__name__},
            ) from exc

        with zf:
            entries = _inspect_zip_archive(
                zf,
                archive_file_bytes=archive_file_bytes,
                config=config,
                side=side,
            )
            budget = _XlsxArchiveBudget(
                archive_file_bytes=archive_file_bytes,
                max_expansion_ratio=config.budgets.max_zip_expansion_ratio,
                max_uncompressed_bytes=config.budgets.max_file_bytes,
            )
            max_depth = config.budgets.max_xml_depth

            workbook_info = entries.get("xl/workbook.xml")
            rels_info = entries.get("xl/_rels/workbook.xml.rels")
            if workbook_info is None or rels_info is None:
                raise InputSecurityError(
                    "XLSX archive is missing workbook metadata",
                    code="INVALID_XLSX_WORKBOOK",
                    safe_context={"side": side.value},
                )

            sheets, date1904 = _parse_workbook(
                zf, workbook_info, budget=budget, max_xml_depth=max_depth, side=side
            )
            if not sheets:
                raise InputSecurityError(
                    "XLSX workbook contains no worksheets",
                    code="INVALID_XLSX_WORKBOOK",
                    safe_context={"side": side.value},
                )

            selected_rel_id: str | None = None
            if self._options.sheet_name is None:
                selected_rel_id = sheets[0][1]
            else:
                for name, rel_id in sheets:
                    if name == self._options.sheet_name:
                        selected_rel_id = rel_id
                        break
                if selected_rel_id is None:
                    raise ConfigurationError(
                        "Requested worksheet was not found in XLSX workbook",
                        code="XLSX_SHEET_NOT_FOUND",
                        safe_context={"side": side.value},
                    )

            rels = _parse_workbook_rels(
                zf, rels_info, budget=budget, max_xml_depth=max_depth, side=side
            )
            sheet_path = rels.get(selected_rel_id)
            if sheet_path is None or sheet_path not in entries:
                raise InputSecurityError(
                    "XLSX worksheet target is missing from archive",
                    code="INVALID_XLSX_WORKBOOK",
                    safe_context={"side": side.value},
                )

            shared_strings: list[str] = []
            shared_info = entries.get("xl/sharedStrings.xml")
            if shared_info is not None:
                shared_strings = _parse_shared_strings(
                    zf, shared_info, budget=budget, max_xml_depth=max_depth, side=side
                )

            date_style_indices: frozenset[int] = frozenset()
            styles_info = entries.get("xl/styles.xml")
            if styles_info is not None:
                date_style_indices = _parse_styles(
                    zf, styles_info, budget=budget, max_xml_depth=max_depth, side=side
                )

            records, quarantined, ignored_rows = self._consume_worksheet(
                zf=zf,
                sheet_info=entries[sheet_path],
                budget=budget,
                shared_strings=shared_strings,
                date_style_indices=date_style_indices,
                date1904=date1904,
                side=side,
                source_name=source_name,
                config=config,
            )

        return LoadOutput(
            records=tuple(records),
            quarantined=tuple(quarantined),
            source_sha256=source_sha256,
            source_name=source_name,
            ignored_rows=ignored_rows,
        )

    def _validate_header(
        self,
        raw_header: list[str],
        *,
        roles_to_columns: dict[str, str],
        side: Side,
    ) -> tuple[tuple[str, ...], dict[str, int]]:
        trimmed = list(raw_header)
        while trimmed and not trimmed[-1].strip():
            trimmed.pop()

        if not trimmed:
            raise InputSecurityError(
                "XLSX worksheet is missing a header row",
                code="MISSING_XLSX_HEADER",
                safe_context={"side": side.value},
            )

        cleaned_headers: list[str] = []
        header_index: dict[str, int] = {}
        duplicate_count = 0

        for idx, cell in enumerate(trimmed):
            if _CONTROL_CHAR_RE.search(cell) is not None:
                raise InputSecurityError(
                    "XLSX header contains forbidden control characters",
                    code="INVALID_XLSX_HEADER",
                    safe_context={"side": side.value, "column_index": idx},
                )
            name = cell.strip()
            if not name:
                raise InputSecurityError(
                    "XLSX header contains an empty column name",
                    code="INVALID_XLSX_HEADER",
                    safe_context={"side": side.value, "column_index": idx},
                )
            if name in header_index:
                duplicate_count += 1
            else:
                header_index[name] = idx
            cleaned_headers.append(name)

        if duplicate_count > 0:
            raise InputSecurityError(
                "XLSX header contains duplicate column names",
                code="DUPLICATE_XLSX_HEADER",
                safe_context={"side": side.value, "duplicate_count": duplicate_count},
            )

        missing_roles = sorted(
            role for role, col_name in roles_to_columns.items() if col_name not in header_index
        )
        if missing_roles:
            raise InputSecurityError(
                "XLSX header is missing required mapped columns",
                code="MISSING_REQUIRED_COLUMNS",
                safe_context={
                    "side": side.value,
                    "missing_count": len(missing_roles),
                    "missing_roles": ",".join(missing_roles),
                },
            )

        return tuple(cleaned_headers), header_index

    def _consume_worksheet(
        self,
        *,
        zf: zipfile.ZipFile,
        sheet_info: zipfile.ZipInfo,
        budget: _XlsxArchiveBudget,
        shared_strings: list[str],
        date_style_indices: frozenset[int],
        date1904: bool,
        side: Side,
        source_name: str,
        config: ReconciliationConfig,
    ) -> tuple[list[CanonicalRecord], list[QuarantineRecord], int]:
        roles_to_columns = self._options.mapping.required_column_roles()
        normalized_ignore_patterns = tuple(
            normalize_description(pattern)
            for pattern in self._options.ignore_description_patterns
        )
        desc_col_name = self._options.mapping.description

        records: list[CanonicalRecord] = []
        quarantined: list[QuarantineRecord] = []
        occurrence_counts: dict[str, int] = {}
        seen_explicit_ids: set[str] = set()
        ignored_rows = 0
        data_row_count = 0

        headers: tuple[str, ...] | None = None
        header_index: dict[str, int] | None = None
        header_row_number: int | None = None

        in_row = False
        current_row_num = 0
        last_row_num = 0
        row_cells_by_col: dict[int, _XlsxCell] = {}
        next_col_idx = 0

        in_cell = False
        cell_col_idx = 0
        cell_type = ""
        cell_style_idx: int | None = None
        in_v = False
        in_is = False
        in_t = False
        in_rph = False
        cell_chunks: list[str] = []

        def _process_completed_row(excel_row_num: int, cells_map: dict[int, _XlsxCell]) -> None:
            nonlocal headers, header_index, header_row_number, data_row_count, ignored_rows

            if excel_row_num <= self._options.skip_rows:
                check_row_count(excel_row_num, config.budgets.max_rows_per_side)
                return

            max_col = max(cells_map.keys()) if cells_map else -1
            if headers is None:
                if max_col < 0:
                    if self._options.skip_blank_rows:
                        return
                    raise InputSecurityError(
                        "XLSX worksheet is missing a header row",
                        code="MISSING_XLSX_HEADER",
                        safe_context={"side": side.value},
                    )
                raw_header = [
                    cells_map[col].value if col in cells_map else ""
                    for col in range(max_col + 1)
                ]
                if all(not cell.strip() for cell in raw_header) and self._options.skip_blank_rows:
                    return
                headers, header_index = self._validate_header(
                    raw_header,
                    roles_to_columns=roles_to_columns,
                    side=side,
                )
                header_row_number = excel_row_num
                return

            if header_index is None:
                raise InputSecurityError(
                    "XLSX worksheet is missing a header row",
                    code="MISSING_XLSX_HEADER",
                    safe_context={"side": side.value},
                )
            expected_col_count = len(headers)
            empty_cell = _XlsxCell(value="", cell_type="", style_idx=None)
            aligned_cells = [
                cells_map.get(col, empty_cell) for col in range(expected_col_count)
            ]
            is_blank = all(not cell.value.strip() for cell in aligned_cells)
            if is_blank and self._options.skip_blank_rows:
                return

            data_row_count += 1
            check_row_count(
                self._options.skip_rows + data_row_count,
                config.budgets.max_rows_per_side,
            )

            if normalized_ignore_patterns and desc_col_name is not None and not is_blank:
                raw_desc = aligned_cells[header_index[desc_col_name]].value
                if len(raw_desc) <= self._options.max_field_chars:
                    norm_desc = normalize_description(raw_desc)
                    if any(pattern in norm_desc for pattern in normalized_ignore_patterns):
                        ignored_rows += 1
                        return

            raw_fingerprint = build_raw_fingerprint(
                dict(zip(headers, (cell.value for cell in aligned_cells), strict=True))
            )

            try:
                record = self._parse_row(
                    aligned_cells=aligned_cells,
                    is_blank=is_blank,
                    header_index=header_index,
                    date_style_indices=date_style_indices,
                    date1904=date1904,
                    side=side,
                    source_name=source_name,
                    row_number=excel_row_num,
                    raw_fingerprint=raw_fingerprint,
                    config=config,
                    occurrence_counts=occurrence_counts,
                    seen_explicit_ids=seen_explicit_ids,
                )
            except _RowParseFailure as failure:
                if self._options.strict:
                    context: dict[str, str | int | bool] = {
                        "side": side.value,
                        "row_number": excel_row_num,
                        "error_code": failure.error_code,
                    }
                    if failure.field_name is not None:
                        context["field"] = failure.field_name
                    if failure.is_currency_mismatch:
                        if failure.expected_currency is not None:
                            context["expected_currency"] = failure.expected_currency
                        if failure.detected_symbol is not None:
                            context["detected_symbol"] = failure.detected_symbol
                        raise CurrencyMismatchError(
                            failure.message,
                            code=failure.error_code,
                            safe_context=context,
                        ) from None
                    raise InputSecurityError(
                        failure.message,
                        code=failure.error_code,
                        safe_context=context,
                    ) from None

                quarantined.append(
                    QuarantineRecord(
                        side=side,
                        source_name=source_name,
                        row_number=excel_row_num,
                        error_code=failure.error_code,
                        field_name=failure.field_name,
                        raw_fingerprint_sha256=raw_fingerprint,
                    )
                )
                return

            normalized = self._normalizer.normalize(record, config=config)
            records.append(normalized)

        def _on_start(tag: str, attrs: dict[str, str]) -> None:
            nonlocal in_row, current_row_num, last_row_num, next_col_idx
            nonlocal in_cell, cell_col_idx, cell_type, cell_style_idx
            nonlocal in_v, in_is, in_t, in_rph

            if tag == "row":
                in_row = True
                row_cells_by_col.clear()
                next_col_idx = 0
                raw_r = attrs.get("r")
                if raw_r is not None:
                    stripped_r = raw_r.strip()
                    if not stripped_r.isascii() or not stripped_r.isdigit():
                        raise InputSecurityError(
                            "Invalid row number attribute in XLSX worksheet",
                            code="INVALID_XLSX_XML",
                            safe_context={"side": side.value},
                        )
                    parsed_row = int(stripped_r)
                    if parsed_row < 1 or parsed_row <= last_row_num:
                        raise InputSecurityError(
                            "Non-monotonic or invalid row number in XLSX worksheet",
                            code="INVALID_XLSX_XML",
                            safe_context={"side": side.value},
                        )
                    current_row_num = parsed_row
                else:
                    current_row_num = last_row_num + 1
                last_row_num = current_row_num
            elif tag == "c" and in_row:
                in_cell = True
                raw_ref = attrs.get("r")
                if raw_ref:
                    cell_col_idx = _parse_col_index(raw_ref, side=side)
                else:
                    cell_col_idx = next_col_idx
                    if cell_col_idx >= _MAX_EXCEL_COLUMNS:
                        raise ResourceLimitError(
                            "XLSX cell column index exceeds Excel maximum",
                            code="XLSX_COLUMN_LIMIT_EXCEEDED",
                            safe_context={"side": side.value, "max_columns": _MAX_EXCEL_COLUMNS},
                        )
                next_col_idx = cell_col_idx + 1
                cell_type = attrs.get("t", "").strip()
                raw_s = attrs.get("s")
                if raw_s is not None and raw_s.strip().isascii() and raw_s.strip().isdigit():
                    cell_style_idx = int(raw_s.strip())
                else:
                    cell_style_idx = None
                cell_chunks.clear()
                in_v = False
                in_is = False
                in_t = False
                in_rph = False
            elif in_cell:
                if tag == "v":
                    in_v = True
                elif tag == "is":
                    in_is = True
                elif tag == "rPh" and in_is:
                    in_rph = True
                elif tag == "t" and in_is and not in_rph:
                    in_t = True

        def _on_end(tag: str) -> None:
            nonlocal in_row, in_cell, in_v, in_is, in_t, in_rph

            if tag == "v" and in_cell:
                in_v = False
            elif tag == "t" and in_cell:
                in_t = False
            elif tag == "rPh" and in_cell:
                in_rph = False
            elif tag == "is" and in_cell:
                in_is = False
            elif tag == "c" and in_cell:
                raw_text = "".join(cell_chunks)
                cell_chunks.clear()
                if cell_type == "s":
                    stripped = raw_text.strip()
                    if not stripped:
                        resolved_value = ""
                    else:
                        if not stripped.isascii() or not stripped.isdigit():
                            raise InputSecurityError(
                                "Invalid shared string index in XLSX worksheet",
                                code="INVALID_XLSX_XML",
                                safe_context={"side": side.value, "row_number": current_row_num},
                            )
                        idx = int(stripped)
                        if idx >= len(shared_strings):
                            raise InputSecurityError(
                                "Out-of-bounds shared string index in XLSX worksheet",
                                code="INVALID_XLSX_XML",
                                safe_context={"side": side.value, "row_number": current_row_num},
                            )
                        resolved_value = shared_strings[idx]
                elif cell_type == "b":
                    resolved_value = "TRUE" if raw_text.strip() == "1" else "FALSE"
                else:
                    resolved_value = raw_text

                row_cells_by_col[cell_col_idx] = _XlsxCell(
                    value=resolved_value,
                    cell_type=cell_type,
                    style_idx=cell_style_idx,
                )
                in_cell = False
            elif tag == "row" and in_row:
                in_row = False
                _process_completed_row(current_row_num, row_cells_by_col)
                row_cells_by_col.clear()

        def _on_char(text: str) -> None:
            if in_cell and (in_v or (in_is and in_t and not in_rph)):
                cell_chunks.append(text)

        _stream_parse_xml_member(
            zf,
            sheet_info,
            budget=budget,
            max_xml_depth=config.budgets.max_xml_depth,
            side=side,
            on_start=_on_start,
            on_end=_on_end,
            on_char=_on_char,
        )

        if header_row_number is None:
            raise InputSecurityError(
                "XLSX worksheet is missing a header row",
                code="MISSING_XLSX_HEADER",
                safe_context={"side": side.value},
            )

        return records, quarantined, ignored_rows

    def _parse_row(
        self,
        *,
        aligned_cells: list[_XlsxCell],
        is_blank: bool,
        header_index: dict[str, int],
        date_style_indices: frozenset[int],
        date1904: bool,
        side: Side,
        source_name: str,
        row_number: int,
        raw_fingerprint: str,
        config: ReconciliationConfig,
        occurrence_counts: dict[str, int],
        seen_explicit_ids: set[str],
    ) -> CanonicalRecord:
        if is_blank:
            raise _RowParseFailure(
                error_code="EMPTY_XLSX_ROW",
                field_name=None,
                message="Unexpected blank row in XLSX input",
            )

        cols = self._options.mapping
        max_chars = self._options.max_field_chars

        for col_name, col_idx in header_index.items():
            if len(aligned_cells[col_idx].value) > max_chars:
                raise _RowParseFailure(
                    error_code="FIELD_LENGTH_EXCEEDED",
                    field_name=col_name,
                    message="XLSX cell exceeds maximum allowed character length",
                )

        # 1. Currency
        currency: CurrencyCode
        if cols.currency is not None:
            raw_currency = aligned_cells[header_index[cols.currency]].value
            try:
                currency = _parse_currency_cell(raw_currency)
            except InputSecurityError as exc:
                raise _RowParseFailure(
                    error_code=exc.code,
                    field_name=cols.currency,
                    message="Invalid or missing currency code in XLSX row",
                ) from exc
        else:
            if self._options.default_currency is None:
                raise ConfigurationError(
                    "default_currency must be configured when currency column is unmapped",
                    code="MISSING_CURRENCY_SOURCE",
                )
            currency = self._options.default_currency

        # 2. Optional external D/C indicator column
        external_dc: str | None = None
        if cols.dc_indicator is not None:
            raw_dc = aligned_cells[header_index[cols.dc_indicator]].value.strip()
            if raw_dc:
                external_dc = raw_dc

        # 3. Amount (single column or separate credit/debit columns)
        if cols.amount is not None:
            amount_cell = aligned_cells[header_index[cols.amount]]
            money = self._parse_amount_cell(
                amount_cell,
                currency=currency,
                field_name=cols.amount,
                external_dc=external_dc,
                dc_indicator_col=cols.dc_indicator,
            )
        else:
            money = self._parse_credit_debit_amount(
                aligned_cells=aligned_cells,
                header_index=header_index,
                currency=currency,
            )

        # 4. Booking date
        effective_timezone = self._options.timezone_name or config.window.timezone_name
        booking_cell = aligned_cells[header_index[cols.booking_date]]
        booking_date = self._parse_date_cell(
            booking_cell,
            field_name=cols.booking_date,
            date_style_indices=date_style_indices,
            date1904=date1904,
            effective_timezone=effective_timezone,
        )

        # 5. Optional value date
        value_date: date | None = None
        if cols.value_date is not None:
            value_cell = aligned_cells[header_index[cols.value_date]]
            if value_cell.value.strip():
                value_date = self._parse_date_cell(
                    value_cell,
                    field_name=cols.value_date,
                    date_style_indices=date_style_indices,
                    date1904=date1904,
                    effective_timezone=effective_timezone,
                )

        # 6. Optional text fields
        description_normalized = (
            normalize_description(aligned_cells[header_index[cols.description]].value)
            if cols.description is not None
            else ""
        )
        strong_key = (
            normalize_optional_identifier(aligned_cells[header_index[cols.strong_key]].value)
            if cols.strong_key is not None
            else None
        )
        counterparty: str | None = None
        if cols.counterparty is not None:
            normalized_cp = normalize_description(
                aligned_cells[header_index[cols.counterparty]].value
            )
            counterparty = normalized_cp or None

        tags = tuple(
            sorted(
                (col_name, normalize_description(aligned_cells[header_index[col_name]].value))
                for col_name in cols.tag_columns
            )
        )

        # 7. Deterministic canonical record_id
        if cols.record_id is not None:
            raw_id = aligned_cells[header_index[cols.record_id]].value
            if _CONTROL_CHAR_RE.search(raw_id) is not None:
                raise _RowParseFailure(
                    error_code="INVALID_RECORD_ID",
                    field_name=cols.record_id,
                    message="Record identifier contains forbidden control characters",
                )
            record_id = raw_id.strip()
            if not record_id:
                raise _RowParseFailure(
                    error_code="EMPTY_RECORD_ID",
                    field_name=cols.record_id,
                    message="Record identifier is empty",
                )
            if record_id in seen_explicit_ids:
                raise _RowParseFailure(
                    error_code="DUPLICATE_RECORD_ID",
                    field_name=cols.record_id,
                    message="Duplicate explicit record identifier in XLSX source",
                )
            seen_explicit_ids.add(record_id)
        else:
            content_key = build_canonical_content_key(
                side=side,
                money=money,
                booking_date=booking_date,
                batch_namespace=self._options.batch_namespace,
                value_date=value_date,
                description_normalized=description_normalized,
                strong_key=strong_key,
                counterparty=counterparty,
                tags=tags,
            )
            occurrence = occurrence_counts.get(content_key, 0) + 1
            occurrence_counts[content_key] = occurrence
            record_id = build_record_id(
                side=side,
                money=money,
                booking_date=booking_date,
                occurrence=occurrence,
                batch_namespace=self._options.batch_namespace,
                value_date=value_date,
                description_normalized=description_normalized,
                strong_key=strong_key,
                counterparty=counterparty,
                tags=tags,
            )

        return CanonicalRecord(
            record_id=record_id,
            side=side,
            money=money,
            booking_date=booking_date,
            value_date=value_date,
            description_normalized=description_normalized,
            strong_key=strong_key,
            counterparty=counterparty,
            provenance=SourceProvenance(
                source_name=source_name,
                row_number=row_number,
                raw_fingerprint_sha256=raw_fingerprint,
            ),
            tags=tags,
        )

    def _parse_date_cell(
        self,
        cell: _XlsxCell,
        *,
        field_name: str,
        date_style_indices: frozenset[int],
        date1904: bool,
        effective_timezone: str,
    ) -> date:
        if cell.cell_type in {"e", "b"}:
            raise _RowParseFailure(
                error_code="INVALID_DATE_FORMAT",
                field_name=field_name,
                message="Invalid date cell type in XLSX row",
            )
        if cell.cell_type in {"", "n"}:
            if cell.style_idx is not None and cell.style_idx in date_style_indices:
                try:
                    return _parse_excel_serial_date(cell.value, date1904=date1904)
                except InputSecurityError as exc:
                    raise _RowParseFailure(
                        error_code=exc.code,
                        field_name=field_name,
                        message="Invalid Excel serial date in XLSX row",
                    ) from exc
            raise _RowParseFailure(
                error_code="INVALID_DATE_FORMAT",
                field_name=field_name,
                message="Numeric cell without date style in XLSX date column",
            )

        try:
            return parse_date(
                cell.value,
                mode=self._options.date_format,
                timezone_name=effective_timezone,
                tz_offset=self._options.tz_offset,
                custom_format=self._options.custom_date_format,
                allow_naive_timestamp=self._options.allow_naive_timestamps,
            )
        except InputSecurityError as exc:
            raise _RowParseFailure(
                error_code=exc.code,
                field_name=field_name,
                message="Invalid or ambiguous date in XLSX row",
            ) from exc

    def _parse_amount_cell(
        self,
        cell: _XlsxCell,
        *,
        currency: CurrencyCode,
        field_name: str,
        external_dc: str | None,
        dc_indicator_col: str | None = None,
    ) -> Money:
        if cell.cell_type in {"e", "b"}:
            raise _RowParseFailure(
                error_code="INVALID_AMOUNT_FORMAT",
                field_name=field_name,
                message="Invalid amount cell type in XLSX row",
            )

        try:
            if cell.cell_type in {"", "n"}:
                return _parse_native_numeric_money(
                    cell.value,
                    currency=currency,
                    decimal_places=self._options.decimal_places,
                    external_dc=external_dc,
                    debit_is_negative=self._options.debit_is_negative,
                )
            return parse_money(
                cell.value,
                currency=currency,
                convention=self._options.decimal_convention,
                decimal_places=self._options.decimal_places,
                allow_currency_symbol=self._options.allow_currency_symbol,
                allow_dc_markers=self._options.allow_dc_markers,
                debit_is_negative=self._options.debit_is_negative,
                external_dc_marker=external_dc,
            )
        except CurrencyMismatchError as exc:
            expected_curr = exc.safe_context.get("expected_currency")
            detected_sym = exc.safe_context.get("detected_symbol")
            raise _RowParseFailure(
                error_code=exc.code,
                field_name=field_name,
                message="Currency symbol in amount cell conflicts with row currency",
                is_currency_mismatch=True,
                expected_currency=expected_curr if isinstance(expected_curr, str) else None,
                detected_symbol=detected_sym if isinstance(detected_sym, str) else None,
            ) from exc
        except InputSecurityError as exc:
            resolved_field = (
                dc_indicator_col
                if exc.code in ("INVALID_DC_MARKER", "CONTROL_CHAR_IN_DC_MARKER")
                and dc_indicator_col is not None
                else field_name
            )
            raise _RowParseFailure(
                error_code=exc.code,
                field_name=resolved_field,
                message="Invalid monetary amount in XLSX row",
            ) from exc

    def _parse_credit_debit_amount(
        self,
        *,
        aligned_cells: list[_XlsxCell],
        header_index: dict[str, int],
        currency: CurrencyCode,
    ) -> Money:
        cols = self._options.mapping
        credit_col = cols.credit_column
        debit_col = cols.debit_column
        if credit_col is None or debit_col is None:
            raise ConfigurationError(
                "credit_column and debit_column must be configured when amount is None",
                code="INVALID_COLUMN_MAPPING",
            )

        credit_cell = aligned_cells[header_index[credit_col]]
        debit_cell = aligned_cells[header_index[debit_col]]
        has_credit_cell = bool(credit_cell.value.strip())
        has_debit_cell = bool(debit_cell.value.strip())

        if not has_credit_cell and not has_debit_cell:
            raise _RowParseFailure(
                error_code="EMPTY_AMOUNT",
                field_name=credit_col,
                message="Both credit and debit amount cells are empty",
            )

        credit_money: Money | None = None
        if has_credit_cell:
            credit_money = self._parse_amount_cell(
                credit_cell,
                currency=currency,
                field_name=credit_col,
                external_dc=None,
            )
            if credit_money.amount_minor < 0:
                raise _RowParseFailure(
                    error_code="CONFLICTING_CREDIT_DEBIT",
                    field_name=credit_col,
                    message="Negative amount is not allowed in credit column",
                )

        debit_money: Money | None = None
        if has_debit_cell:
            debit_money = self._parse_amount_cell(
                debit_cell,
                currency=currency,
                field_name=debit_col,
                external_dc=None,
            )

        if (
            credit_money is not None
            and credit_money.amount_minor > 0
            and debit_money is not None
            and debit_money.amount_minor != 0
        ):
            raise _RowParseFailure(
                error_code="CONFLICTING_CREDIT_DEBIT",
                field_name=credit_col,
                message="Both credit and debit columns contain non-zero values",
            )

        if credit_money is not None and credit_money.amount_minor > 0:
            return credit_money
        if debit_money is not None and debit_money.amount_minor != 0:
            return Money(amount_minor=-abs(debit_money.amount_minor), currency=currency)
        return Money.zero(currency)


__all__ = [
    "MAX_XLSX_ENTRIES",
    "XlsxLoadOptions",
    "XlsxRecordLoader",
]
