"""Defensive, streaming CSV record loader adhering to `ports.ingestion.RecordLoader`."""

from __future__ import annotations

import codecs
import csv
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import date, timezone
from pathlib import Path

from lastro.domain._validation import require_non_empty_str, require_strict_int
from lastro.domain.config import ReconciliationConfig
from lastro.domain.errors import (
    ConfigurationError,
    CurrencyMismatchError,
    InputSecurityError,
    LastroError,
)
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side, SourceProvenance
from lastro.io.normalizer import (
    DateFormatMode,
    DecimalConvention,
    DefaultRecordNormalizer,
    build_canonical_content_key,
    build_raw_fingerprint,
    build_record_id,
    normalize_description,
    normalize_optional_identifier,
    parse_date,
    parse_money,
)
from lastro.ports.ingestion import LoadOutput, RecordNormalizer
from lastro.security.limits import check_file_size, check_row_count
from lastro.security.paths import resolve_safe_path

_STREAM_CHUNK_BYTES = 64 * 1024
_AUTO_DELIMITER_CANDIDATES: tuple[str, ...] = (",", ";", "\t")
_ALLOWED_EXPLICIT_DELIMITERS: frozenset[str] = frozenset({",", ";", "\t", "|"})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


@dataclass(frozen=True, slots=True)
class CsvColumnMapping:
    """Column-name mapping from CSV header columns to canonical financial record fields."""

    booking_date: str = "booking_date"
    amount: str | None = "amount"
    currency: str | None = None
    value_date: str | None = None
    description: str | None = None
    strong_key: str | None = None
    counterparty: str | None = None
    record_id: str | None = None
    dc_indicator: str | None = None
    tag_columns: tuple[str, ...] = ()
    credit_column: str | None = None
    debit_column: str | None = None

    def __post_init__(self) -> None:
        require_non_empty_str(self.booking_date, "booking_date", use_config_error=True)

        has_amount = self.amount is not None
        has_credit = self.credit_column is not None
        has_debit = self.debit_column is not None

        if has_amount:
            if has_credit or has_debit:
                raise ConfigurationError(
                    "Cannot configure amount together with credit_column or debit_column",
                    code="INVALID_COLUMN_MAPPING",
                )
            if not isinstance(self.amount, str) or not self.amount.strip():
                raise ConfigurationError(
                    "amount column name must be a non-empty string",
                    code="INVALID_COLUMN_MAPPING",
                )
        else:
            if not (has_credit and has_debit):
                raise ConfigurationError(
                    "Must configure either amount or both credit_column and debit_column",
                    code="INVALID_COLUMN_MAPPING",
                )
            if not isinstance(self.credit_column, str) or not self.credit_column.strip():
                raise ConfigurationError(
                    "credit_column must be a non-empty string",
                    code="INVALID_COLUMN_MAPPING",
                )
            if not isinstance(self.debit_column, str) or not self.debit_column.strip():
                raise ConfigurationError(
                    "debit_column must be a non-empty string",
                    code="INVALID_COLUMN_MAPPING",
                )
            if self.credit_column.strip() == self.debit_column.strip():
                raise ConfigurationError(
                    "credit_column and debit_column must be distinct columns",
                    code="INVALID_COLUMN_MAPPING",
                )

        for field_name, value in (
            ("currency", self.currency),
            ("value_date", self.value_date),
            ("description", self.description),
            ("strong_key", self.strong_key),
            ("counterparty", self.counterparty),
            ("record_id", self.record_id),
            ("dc_indicator", self.dc_indicator),
        ):
            if value is not None:
                require_non_empty_str(value, field_name, use_config_error=True)

        if not isinstance(self.tag_columns, tuple):
            raise ConfigurationError(
                "tag_columns must be a tuple of column names",
                code="INVALID_TAG_COLUMNS",
            )
        seen_tags: set[str] = set()
        for col in self.tag_columns:
            require_non_empty_str(col, "tag_columns element", use_config_error=True)
            if col in seen_tags:
                raise ConfigurationError(
                    "Duplicate column in tag_columns",
                    code="DUPLICATE_TAG_COLUMN",
                )
            seen_tags.add(col)

    def required_column_roles(self) -> dict[str, str]:
        """Return `{logical_role: csv_column_name}` for all configured mapped columns."""
        roles: dict[str, str] = {
            "booking_date": self.booking_date,
        }
        if self.amount is not None:
            roles["amount"] = self.amount
        elif self.credit_column is not None and self.debit_column is not None:
            roles["credit_column"] = self.credit_column
            roles["debit_column"] = self.debit_column
        optional_pairs: tuple[tuple[str, str | None], ...] = (
            ("currency", self.currency),
            ("value_date", self.value_date),
            ("description", self.description),
            ("strong_key", self.strong_key),
            ("counterparty", self.counterparty),
            ("record_id", self.record_id),
            ("dc_indicator", self.dc_indicator),
        )
        for role, col_name in optional_pairs:
            if col_name is not None:
                roles[role] = col_name
        for idx, col_name in enumerate(self.tag_columns):
            roles[f"tag_{idx}"] = col_name
        return roles


@dataclass(frozen=True, slots=True)
class CsvLoadOptions:
    """Explicit security, parsing, encoding, and strictness options for `CsvRecordLoader`."""

    columns: CsvColumnMapping = field(default_factory=CsvColumnMapping)
    default_currency: CurrencyCode | None = None
    decimal_convention: DecimalConvention = DecimalConvention.AUTO
    date_mode: DateFormatMode = DateFormatMode.AUTO
    custom_date_format: str | None = None
    allow_naive_timestamps: bool = False
    timezone_name: str | None = None
    tz_offset: timezone | None = None
    decimal_places: int | None = None
    allow_currency_symbol: bool = True
    allow_dc_markers: bool = True
    debit_is_negative: bool = True
    delimiter: str | None = None
    encoding: str = "utf-8-sig"
    fallback_encodings: tuple[str, ...] = ()
    strict: bool = True
    skip_rows: int = 0
    skip_blank_rows: bool = False
    base_dir: Path | None = None
    allow_symlinks: bool = False
    batch_namespace: str = ""
    max_field_chars: int = 16_384
    ignore_description_patterns: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.columns, CsvColumnMapping):
            raise ConfigurationError("columns must be a CsvColumnMapping")
        if self.default_currency is not None and not isinstance(
            self.default_currency, CurrencyCode
        ):
            raise ConfigurationError("default_currency must be a CurrencyCode or None")
        if self.columns.currency is None and self.default_currency is None:
            raise ConfigurationError(
                "Either columns.currency or default_currency must be configured",
                code="MISSING_CURRENCY_SOURCE",
            )
        if not isinstance(self.decimal_convention, DecimalConvention):
            raise ConfigurationError("decimal_convention must be a DecimalConvention")
        if not isinstance(self.date_mode, DateFormatMode):
            raise ConfigurationError("date_mode must be a DateFormatMode")
        if self.custom_date_format is not None:
            require_non_empty_str(
                self.custom_date_format, "custom_date_format", use_config_error=True
            )
        if not isinstance(self.allow_naive_timestamps, bool):
            raise ConfigurationError("allow_naive_timestamps must be bool")
        if self.timezone_name is not None:
            require_non_empty_str(self.timezone_name, "timezone_name", use_config_error=True)
            if (
                _CONTROL_CHAR_RE.search(self.timezone_name) is not None
                or ".." in self.timezone_name
            ):
                raise ConfigurationError(
                    "timezone_name contains forbidden characters",
                    code="INVALID_TIMEZONE",
                    safe_context={"field": "timezone_name"},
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
            ("allow_currency_symbol", self.allow_currency_symbol),
            ("allow_dc_markers", self.allow_dc_markers),
            ("debit_is_negative", self.debit_is_negative),
            ("strict", self.strict),
            ("skip_blank_rows", self.skip_blank_rows),
            ("allow_symlinks", self.allow_symlinks),
        ):
            if not isinstance(bool_val, bool):
                raise ConfigurationError(f"{bool_field} must be bool")

        if self.delimiter is not None and (
            not isinstance(self.delimiter, str)
            or self.delimiter not in _ALLOWED_EXPLICIT_DELIMITERS
        ):
            raise ConfigurationError(
                "delimiter must be None or one of ',', ';', '\\t', '|'",
                code="INVALID_CSV_DELIMITER",
            )

        require_non_empty_str(self.encoding, "encoding", use_config_error=True)
        _validate_encoding_name(self.encoding)

        if not isinstance(self.fallback_encodings, tuple):
            raise ConfigurationError("fallback_encodings must be a tuple of encoding names")
        for enc in self.fallback_encodings:
            require_non_empty_str(enc, "fallback_encodings element", use_config_error=True)
            _validate_encoding_name(enc)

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


def _validate_encoding_name(name: str) -> None:
    try:
        codec_info = codecs.lookup(name)
    except LookupError as exc:
        raise ConfigurationError(
            "Unknown text encoding configured for CSV loader",
            code="INVALID_ENCODING",
            safe_context={"field": "encoding"},
        ) from exc
    if not getattr(codec_info, "_is_text_encoding", True):
        raise ConfigurationError(
            "Configured encoding is not a text encoding",
            code="INVALID_ENCODING",
            safe_context={"field": "encoding"},
        )


def _stream_hash_and_check_file(
    resolved_path: Path,
    *,
    max_file_bytes: int,
    side: Side,
) -> tuple[str, int]:
    """Stream file in fixed chunks to compute SHA-256 and enforce byte cap and null-byte bans."""
    try:
        stat_size = resolved_path.stat().st_size
    except OSError as exc:
        raise InputSecurityError(
            "Unable to inspect CSV source file",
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
                if b"\x00" in chunk:
                    raise InputSecurityError(
                        "CSV file contains forbidden null byte",
                        code="NULL_BYTE_IN_CSV",
                        safe_context={"side": side.value},
                    )
                digest.update(chunk)
    except (InputSecurityError, LastroError):
        raise
    except OSError as exc:
        raise InputSecurityError(
            "Failed while reading CSV source bytes",
            code="SOURCE_IO_ERROR",
            safe_context={"side": side.value, "os_error_type": type(exc).__name__},
        ) from exc

    if total_bytes == 0:
        raise InputSecurityError(
            "CSV source file is empty",
            code="EMPTY_CSV_FILE",
            safe_context={"side": side.value},
        )

    return digest.hexdigest(), total_bytes


def _select_valid_encoding(
    resolved_path: Path,
    *,
    encodings: tuple[str, ...],
    side: Side,
) -> str:
    """Select the first configured encoding that decodes the full file strictly in streaming."""
    for enc in encodings:
        try:
            decoder = codecs.getincrementaldecoder(enc)(errors="strict")
        except LookupError as exc:
            raise ConfigurationError(
                "Unknown text encoding configured for CSV loader",
                code="INVALID_ENCODING",
                safe_context={"field": "encoding"},
            ) from exc
        try:
            with resolved_path.open("rb") as handle:
                while True:
                    chunk = handle.read(_STREAM_CHUNK_BYTES)
                    if not chunk:
                        decoder.decode(b"", final=True)
                        return enc
                    decoder.decode(chunk, final=False)
        except UnicodeError:
            continue
        except OSError as exc:
            raise InputSecurityError(
                "Failed while validating CSV encoding",
                code="SOURCE_IO_ERROR",
                safe_context={"side": side.value, "os_error_type": type(exc).__name__},
            ) from exc

    raise InputSecurityError(
        "CSV input could not be decoded with configured encoding policy",
        code="CSV_DECODE_ERROR",
        safe_context={"side": side.value, "encoding": encodings[0]},
    )


def _count_unquoted_delimiter(line: str, delimiter: str) -> int:
    in_quotes = False
    count = 0
    idx = 0
    length = len(line)
    while idx < length:
        ch = line[idx]
        if ch == '"':
            if in_quotes and idx + 1 < length and line[idx + 1] == '"':
                idx += 2
                continue
            in_quotes = not in_quotes
        elif ch == delimiter and not in_quotes:
            count += 1
        idx += 1
    return count


def _detect_delimiter_from_header(
    header_line: str,
    *,
    required_columns: set[str],
    side: Side,
) -> str:
    """Deterministically detect delimiter among ',', ';', '\\t' from the header line."""
    matched_candidates: list[str] = []
    counts: dict[str, int] = {}

    for delim in _AUTO_DELIMITER_CANDIDATES:
        count = _count_unquoted_delimiter(header_line, delim)
        counts[delim] = count
        if count == 0:
            continue
        try:
            parsed = next(csv.reader([header_line], delimiter=delim, strict=True))
        except (csv.Error, StopIteration):
            continue
        stripped = {col.strip() for col in parsed}
        if required_columns.issubset(stripped):
            matched_candidates.append(delim)

    if len(matched_candidates) == 1:
        return matched_candidates[0]
    if len(matched_candidates) > 1:
        # Prefer candidate with highest unquoted count; deterministic tiebreak by candidate order.
        return max(matched_candidates, key=lambda d: counts[d])

    best_delim = max(_AUTO_DELIMITER_CANDIDATES, key=lambda d: counts[d])
    if counts[best_delim] > 0:
        return best_delim

    raise InputSecurityError(
        "Could not detect a valid CSV delimiter in header",
        code="INVALID_CSV_HEADER",
        safe_context={"side": side.value},
    )


def _parse_currency_cell(raw_cell: str) -> CurrencyCode:
    if _CONTROL_CHAR_RE.search(raw_cell) is not None:
        raise InputSecurityError(
            "Currency cell contains forbidden control characters",
            code="CONTROL_CHAR_IN_CURRENCY",
        )
    cleaned = raw_cell.strip()
    if not cleaned:
        raise InputSecurityError("Currency value is empty", code="MISSING_CURRENCY")
    if len(cleaned) != 3 or not cleaned.isascii() or not cleaned.isalpha():
        raise InputSecurityError(
            "Currency value is not a valid 3-letter ISO 4217 code",
            code="INVALID_CURRENCY",
        )
    return CurrencyCode(cleaned.upper())


class _RowParseFailure(Exception):
    """Internal typed container carrying only redacted error metadata for a bad row."""

    def __init__(
        self,
        *,
        error_code: str,
        field_name: str | None,
        message: str,
        is_currency_mismatch: bool = False,
        expected_currency: str | None = None,
        detected_symbol: str | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.field_name = field_name
        self.message = message
        self.is_currency_mismatch = is_currency_mismatch
        self.expected_currency = expected_currency
        self.detected_symbol = detected_symbol


class CsvRecordLoader:
    """Defensive CSV ingestion adapter adhering to `ports.ingestion.RecordLoader`."""

    def __init__(
        self,
        options: CsvLoadOptions,
        *,
        normalizer: RecordNormalizer | None = None,
    ) -> None:
        if not isinstance(options, CsvLoadOptions):
            raise ConfigurationError("options must be a CsvLoadOptions instance")
        self._options = options
        self._normalizer: RecordNormalizer = (
            DefaultRecordNormalizer() if normalizer is None else normalizer
        )

    @property
    def options(self) -> CsvLoadOptions:
        return self._options

    def load(
        self,
        source: Path,
        *,
        side: Side,
        config: ReconciliationConfig,
    ) -> LoadOutput:
        """Read, validate, and normalize CSV records respecting all security and resource caps."""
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
                "CSV source file does not exist",
                code="SOURCE_NOT_FOUND",
                safe_context={"side": side.value},
            )
        if resolved_path.is_dir():
            raise InputSecurityError(
                "CSV source path points to a directory",
                code="SOURCE_IS_DIRECTORY",
                safe_context={"side": side.value},
            )

        source_sha256, _ = _stream_hash_and_check_file(
            resolved_path,
            max_file_bytes=config.budgets.max_file_bytes,
            side=side,
        )
        source_name = resolved_path.name

        candidate_encodings = (self._options.encoding, *self._options.fallback_encodings)
        chosen_encoding = _select_valid_encoding(
            resolved_path,
            encodings=candidate_encodings,
            side=side,
        )

        roles_to_columns = self._options.columns.required_column_roles()
        required_column_names = set(roles_to_columns.values())

        try:
            with resolved_path.open(
                "r", encoding=chosen_encoding, newline="", errors="strict"
            ) as fh:
                max_line_chars = self._options.max_field_chars * 16
                skipped_lines = 0
                for _ in range(self._options.skip_rows):
                    check_row_count(skipped_lines + 1, config.budgets.max_rows_per_side)
                    skipped_raw = fh.readline(max_line_chars)
                    if not skipped_raw:
                        raise InputSecurityError(
                            "CSV file has fewer lines than configured skip_rows",
                            code="INVALID_CSV_HEADER",
                            safe_context={"side": side.value, "skip_rows": self._options.skip_rows},
                        )
                    while not skipped_raw.endswith(("\n", "\r")):
                        chunk = fh.readline(max_line_chars)
                        if not chunk:
                            break
                        skipped_raw = chunk
                    skipped_lines += 1

                header_offset = fh.tell()
                first_line = fh.readline(max_line_chars)
                if not first_line or not first_line.strip():
                    raise InputSecurityError(
                        "CSV file is missing a header row",
                        code="MISSING_CSV_HEADER",
                        safe_context={"side": side.value},
                    )
                delimiter = (
                    self._options.delimiter
                    if self._options.delimiter is not None
                    else _detect_delimiter_from_header(
                        first_line,
                        required_columns=required_column_names,
                        side=side,
                    )
                )
                fh.seek(header_offset)
                reader = csv.reader(fh, delimiter=delimiter, strict=True)
                header_row_number = skipped_lines + 1
                try:
                    raw_header = next(reader)
                except StopIteration as exc:
                    raise InputSecurityError(
                        "CSV file is missing a header row",
                        code="MISSING_CSV_HEADER",
                        safe_context={"side": side.value},
                    ) from exc
                except csv.Error as exc:
                    raise InputSecurityError(
                        "Malformed CSV header syntax",
                        code="INVALID_CSV_HEADER",
                        safe_context={"side": side.value, "row_number": header_row_number},
                    ) from exc

                headers, header_index = self._validate_header(
                    raw_header,
                    roles_to_columns=roles_to_columns,
                    side=side,
                )

                records, quarantined, ignored_rows = self._consume_rows(
                    reader=reader,
                    headers=headers,
                    header_index=header_index,
                    side=side,
                    source_name=source_name,
                    config=config,
                    header_row_number=header_row_number,
                    skipped_rows=skipped_lines,
                )
        except LastroError:
            raise
        except LookupError as exc:
            raise ConfigurationError(
                "Unknown text encoding configured for CSV loader",
                code="INVALID_ENCODING",
                safe_context={"field": "encoding"},
            ) from exc
        except UnicodeError as exc:
            raise InputSecurityError(
                "CSV input failed strict decoding",
                code="CSV_DECODE_ERROR",
                safe_context={"side": side.value, "encoding": chosen_encoding},
            ) from exc
        except OSError as exc:
            raise InputSecurityError(
                "Failed while reading CSV file",
                code="SOURCE_IO_ERROR",
                safe_context={"side": side.value, "os_error_type": type(exc).__name__},
            ) from exc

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
        if not raw_header or all(not cell.strip() for cell in raw_header):
            raise InputSecurityError(
                "CSV file is missing a header row",
                code="MISSING_CSV_HEADER",
                safe_context={"side": side.value},
            )

        cleaned_headers: list[str] = []
        header_index: dict[str, int] = {}
        duplicate_count = 0

        for idx, cell in enumerate(raw_header):
            if _CONTROL_CHAR_RE.search(cell) is not None:
                raise InputSecurityError(
                    "CSV header contains forbidden control characters",
                    code="INVALID_CSV_HEADER",
                    safe_context={"side": side.value, "column_index": idx},
                )
            name = cell.strip()
            if not name:
                raise InputSecurityError(
                    "CSV header contains an empty column name",
                    code="INVALID_CSV_HEADER",
                    safe_context={"side": side.value, "column_index": idx},
                )
            if name in header_index:
                duplicate_count += 1
            else:
                header_index[name] = idx
            cleaned_headers.append(name)

        if duplicate_count > 0:
            raise InputSecurityError(
                "CSV header contains duplicate column names",
                code="DUPLICATE_CSV_HEADER",
                safe_context={"side": side.value, "duplicate_count": duplicate_count},
            )

        missing_roles = sorted(
            role for role, col_name in roles_to_columns.items() if col_name not in header_index
        )
        if missing_roles:
            raise InputSecurityError(
                "CSV header is missing required mapped columns",
                code="MISSING_REQUIRED_COLUMNS",
                safe_context={
                    "side": side.value,
                    "missing_count": len(missing_roles),
                    "missing_roles": ",".join(missing_roles),
                },
            )

        return tuple(cleaned_headers), header_index

    def _consume_rows(
        self,
        *,
        reader: Iterator[list[str]],
        headers: tuple[str, ...],
        header_index: dict[str, int],
        side: Side,
        source_name: str,
        config: ReconciliationConfig,
        header_row_number: int = 1,
        skipped_rows: int = 0,
    ) -> tuple[list[CanonicalRecord], list[QuarantineRecord], int]:
        records: list[CanonicalRecord] = []
        quarantined: list[QuarantineRecord] = []
        occurrence_counts: dict[str, int] = {}
        seen_explicit_ids: set[str] = set()
        expected_col_count = len(headers)
        data_row_count = 0
        ignored_rows = 0
        row_number = header_row_number  # Header is row 1 + skip_rows; first data row follows.
        normalized_ignore_patterns = tuple(
            normalize_description(pattern)
            for pattern in self._options.ignore_description_patterns
        )
        desc_col_name = self._options.columns.description

        while True:
            row_number += 1
            try:
                raw_row = next(reader)
            except StopIteration:
                break
            except csv.Error as exc:
                raise InputSecurityError(
                    "Malformed CSV row syntax",
                    code="MALFORMED_CSV_ROW",
                    safe_context={"side": side.value, "row_number": row_number},
                ) from exc

            is_blank = not raw_row or all(not cell.strip() for cell in raw_row)
            if is_blank and self._options.skip_blank_rows:
                continue

            data_row_count += 1
            check_row_count(skipped_rows + data_row_count, config.budgets.max_rows_per_side)

            if (
                normalized_ignore_patterns
                and desc_col_name is not None
                and not is_blank
                and len(raw_row) == expected_col_count
            ):
                raw_desc = raw_row[header_index[desc_col_name]]
                if len(raw_desc) <= self._options.max_field_chars:
                    norm_desc = normalize_description(raw_desc)
                    if any(pattern in norm_desc for pattern in normalized_ignore_patterns):
                        ignored_rows += 1
                        continue

            if len(raw_row) == expected_col_count:
                raw_fingerprint = build_raw_fingerprint(
                    dict(zip(headers, raw_row, strict=True))
                )
            else:
                raw_fingerprint = build_raw_fingerprint(raw_row)

            try:
                record = self._parse_row(
                    raw_row=raw_row,
                    expected_col_count=expected_col_count,
                    is_blank=is_blank,
                    header_index=header_index,
                    side=side,
                    source_name=source_name,
                    row_number=row_number,
                    raw_fingerprint=raw_fingerprint,
                    config=config,
                    occurrence_counts=occurrence_counts,
                    seen_explicit_ids=seen_explicit_ids,
                )
            except _RowParseFailure as failure:
                if self._options.strict:
                    context: dict[str, str | int | bool] = {
                        "side": side.value,
                        "row_number": row_number,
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
                        row_number=row_number,
                        error_code=failure.error_code,
                        field_name=failure.field_name,
                        raw_fingerprint_sha256=raw_fingerprint,
                    )
                )
                continue

            normalized = self._normalizer.normalize(record, config=config)
            records.append(normalized)

        return records, quarantined, ignored_rows

    def _parse_row(
        self,
        *,
        raw_row: list[str],
        expected_col_count: int,
        is_blank: bool,
        header_index: dict[str, int],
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
                error_code="EMPTY_CSV_ROW",
                field_name=None,
                message="Unexpected blank row in CSV input",
            )

        if len(raw_row) != expected_col_count:
            raise _RowParseFailure(
                error_code="COLUMN_COUNT_MISMATCH",
                field_name=None,
                message="CSV row column count does not match header",
            )

        cols = self._options.columns
        max_chars = self._options.max_field_chars

        for col_name, col_idx in header_index.items():
            if len(raw_row[col_idx]) > max_chars:
                raise _RowParseFailure(
                    error_code="FIELD_LENGTH_EXCEEDED",
                    field_name=col_name,
                    message="CSV cell exceeds maximum allowed character length",
                )

        # 1. Currency
        currency: CurrencyCode
        if cols.currency is not None:
            raw_currency = raw_row[header_index[cols.currency]]
            try:
                currency = _parse_currency_cell(raw_currency)
            except InputSecurityError as exc:
                raise _RowParseFailure(
                    error_code=exc.code,
                    field_name=cols.currency,
                    message="Invalid or missing currency code in CSV row",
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
            raw_dc = raw_row[header_index[cols.dc_indicator]].strip()
            if raw_dc:
                external_dc = raw_dc

        # 3. Amount (single column or separate credit/debit columns)
        if cols.amount is not None:
            raw_amount = raw_row[header_index[cols.amount]]
            money = self._parse_amount_cell(
                raw_amount,
                currency=currency,
                field_name=cols.amount,
                external_dc=external_dc,
                dc_indicator_col=cols.dc_indicator,
            )
        else:
            money = self._parse_credit_debit_amount(
                raw_row=raw_row,
                header_index=header_index,
                currency=currency,
            )

        # 4. Booking date
        effective_timezone = self._options.timezone_name or config.window.timezone_name
        raw_booking_date = raw_row[header_index[cols.booking_date]]
        try:
            booking_date = parse_date(
                raw_booking_date,
                mode=self._options.date_mode,
                timezone_name=effective_timezone,
                tz_offset=self._options.tz_offset,
                custom_format=self._options.custom_date_format,
                allow_naive_timestamp=self._options.allow_naive_timestamps,
            )
        except InputSecurityError as exc:
            raise _RowParseFailure(
                error_code=exc.code,
                field_name=cols.booking_date,
                message="Invalid or ambiguous booking date in CSV row",
            ) from exc

        # 5. Optional value date
        value_date: date | None = None
        if cols.value_date is not None:
            raw_value_date = raw_row[header_index[cols.value_date]]
            if raw_value_date.strip():
                try:
                    value_date = parse_date(
                        raw_value_date,
                        mode=self._options.date_mode,
                        timezone_name=effective_timezone,
                        tz_offset=self._options.tz_offset,
                        custom_format=self._options.custom_date_format,
                        allow_naive_timestamp=self._options.allow_naive_timestamps,
                    )
                except InputSecurityError as exc:
                    raise _RowParseFailure(
                        error_code=exc.code,
                        field_name=cols.value_date,
                        message="Invalid or ambiguous value date in CSV row",
                    ) from exc

        # 6. Optional text fields
        description_normalized = (
            normalize_description(raw_row[header_index[cols.description]])
            if cols.description is not None
            else ""
        )
        strong_key = (
            normalize_optional_identifier(raw_row[header_index[cols.strong_key]])
            if cols.strong_key is not None
            else None
        )
        counterparty: str | None = None
        if cols.counterparty is not None:
            normalized_cp = normalize_description(raw_row[header_index[cols.counterparty]])
            counterparty = normalized_cp or None

        tags = tuple(
            sorted(
                (col_name, normalize_description(raw_row[header_index[col_name]]))
                for col_name in cols.tag_columns
            )
        )

        # 7. Deterministic canonical record_id
        if cols.record_id is not None:
            raw_id = raw_row[header_index[cols.record_id]]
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
                    message="Duplicate explicit record identifier in CSV source",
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

    def _parse_amount_cell(
        self,
        raw_amount: str,
        *,
        currency: CurrencyCode,
        field_name: str,
        external_dc: str | None,
        dc_indicator_col: str | None = None,
    ) -> Money:
        try:
            return parse_money(
                raw_amount,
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
                message="Invalid monetary amount in CSV row",
            ) from exc

    def _parse_credit_debit_amount(
        self,
        *,
        raw_row: list[str],
        header_index: dict[str, int],
        currency: CurrencyCode,
    ) -> Money:
        cols = self._options.columns
        credit_col = cols.credit_column
        debit_col = cols.debit_column
        if credit_col is None or debit_col is None:
            raise ConfigurationError(
                "credit_column and debit_column must be configured when amount is None",
                code="INVALID_COLUMN_MAPPING",
            )

        raw_credit = raw_row[header_index[credit_col]]
        raw_debit = raw_row[header_index[debit_col]]
        has_credit_cell = bool(raw_credit.strip())
        has_debit_cell = bool(raw_debit.strip())

        if not has_credit_cell and not has_debit_cell:
            raise _RowParseFailure(
                error_code="EMPTY_AMOUNT",
                field_name=credit_col,
                message="Both credit and debit amount cells are empty",
            )

        credit_money: Money | None = None
        if has_credit_cell:
            credit_money = self._parse_amount_cell(
                raw_credit,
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
                raw_debit,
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
    "CsvColumnMapping",
    "CsvLoadOptions",
    "CsvRecordLoader",
]
