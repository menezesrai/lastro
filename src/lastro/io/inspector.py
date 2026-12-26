"""Defensive, bounded auto-inspection for CSV, OFX, and XLSX financial source files."""

from __future__ import annotations

import contextlib
import csv
import io
import re
import unicodedata
import zipfile
import zlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, NoReturn
from xml.parsers import expat

from lastro.domain._validation import require_strict_int
from lastro.domain.config import ReconciliationConfig, ResourceBudgets
from lastro.domain.errors import (
    ConfigurationError,
    InputSecurityError,
    LastroError,
    ResourceLimitError,
)
from lastro.domain.records import Side
from lastro.io.json_exporter import JsonValue
from lastro.io.normalizer import normalize_description
from lastro.io.ofx_loader import (
    _OFX_TAG_START_RE,
    _SGML_TAG_RE,
    _STRUCTURAL_CONTAINERS,
    _detect_format_and_encoding,
    _enforce_xml_security_barrier,
)
from lastro.io.xlsx_loader import (
    _inspect_zip_archive,
    _local_name,
    _parse_col_index,
    _parse_workbook,
    _parse_workbook_rels,
    _stream_parse_xml_member,
    _XlsxArchiveBudget,
)
from lastro.security.limits import check_file_size, check_zip_expansion
from lastro.security.paths import resolve_safe_path
from lastro.security.redaction import redact_text

DetectedFormat = Literal["csv", "ofx", "xlsx"]

DEFAULT_SAMPLE_ROWS = 64
DEFAULT_MAX_SAMPLE_BYTES = 256 * 1024  # 256 KiB bounded sample read
_HEADER_SCAN_LIMIT = 32
_MAX_SHEETS_TO_INSPECT = 32
_STREAM_CHUNK_BYTES = 64 * 1024

_CSV_CANDIDATE_DELIMITERS: tuple[str, ...] = (";", ",", "\t", "|")
_ISO_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_DATE_LIKE_RE = re.compile(
    r"^(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{2,4})(?:[T ]\d{2}:\d{2}.*)?$"
)
_NUMBER_LIKE_RE = re.compile(
    r"^[+-]?(?:R\$|\$|€|£)?\s*\d[\d.,\s]*(?:\s*[DC])?$",
    re.IGNORECASE,
)
_EMAIL_LIKE_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CPF_LIKE_RE = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")
_CNPJ_LIKE_RE = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)")
_LONG_DIGIT_OR_PHONE_RE = re.compile(r"(?<!\d)\d(?:[\s./()-]?\d){7,}(?!\d)")
_NO_CONFIDENT_HEADER_WARNING = "no_confident_header_detected"
_SHARED_STRINGS_TRUNCATED_WARNING = (
    "Tabela sharedStrings truncada pelo limite de amostragem; revise as colunas sugeridas."
)
_OFX_CURDEF_RE = re.compile(r"<CURDEF>\s*([A-Za-z]{3})\b", re.IGNORECASE)
_OFX_CURSYM_RE = re.compile(r"<CURSYM>\s*([A-Za-z]{3})\b", re.IGNORECASE)
_OFX_STMTTRN_RE = re.compile(r"<STMTTRN(?:\s*>|>|/)", re.IGNORECASE)

# Conservative, PII-free balance/subtotal phrases detected in sample descriptions.
# Stored as safe uppercase substrings compatible with both regex and Lastro's
# `ignore_description_patterns` (normalized substring matching).
_BALANCE_PATTERN_CATALOG: tuple[tuple[str, str], ...] = (
    ("SALDO ANTERIOR", "SALDO ANTERIOR"),
    ("SALDO DO DIA", "SALDO DO DIA"),
    ("SALDO PARCIAL", "SALDO PARCIAL"),
    ("SALDO FINAL", "SALDO FINAL"),
    ("SALDO INICIAL", "SALDO INICIAL"),
    ("SALDO ATUAL", "SALDO ATUAL"),
    ("SALDO DISPONIVEL", "SALDO DISPONIVEL"),
    ("SALDO BLOQUEADO", "SALDO BLOQUEADO"),
    ("SALDO TOTAL", "SALDO TOTAL"),
    ("TOTAL GERAL", "TOTAL GERAL"),
    ("PREVIOUS BALANCE", "PREVIOUS BALANCE"),
    ("OPENING BALANCE", "OPENING BALANCE"),
    ("CLOSING BALANCE", "CLOSING BALANCE"),
)

_SHEET_GOOD_HINTS: tuple[str, ...] = (
    "lancament",
    "extrato",
    "moviment",
    "transac",
    "vendas",
    "dados",
    "statement",
    "ledger",
    "entries",
    "financeir",
)
_SHEET_COVER_HINTS: tuple[str, ...] = (
    "capa",
    "resumo",
    "instruc",
    "cover",
    "readme",
    "summary",
    "indice",
    "info",
)


class _SampleLimitReached(Exception):
    """Internal control-flow signal to stop streaming XML parsing once sample is full."""


@dataclass(frozen=True, slots=True)
class SuggestedColumnMapping:
    """Deterministic column-role suggestions produced by `inspect_source`."""

    date_col: str | None = None
    amount_col: str | None = None
    credit_col: str | None = None
    debit_col: str | None = None
    description_col: str | None = None
    currency_col: str | None = None
    record_id_col: str | None = None
    counterparty_col: str | None = None

    def to_dict(self) -> dict[str, JsonValue]:
        """Serialize suggested columns to a JSON-safe dictionary."""
        return {
            "amount_col": self.amount_col,
            "counterparty_col": self.counterparty_col,
            "credit_col": self.credit_col,
            "currency_col": self.currency_col,
            "date_col": self.date_col,
            "debit_col": self.debit_col,
            "description_col": self.description_col,
            "record_id_col": self.record_id_col,
        }


@dataclass(frozen=True, slots=True)
class SourceInspection:
    """Immutable, PII-safe structural inspection summary of a CSV, OFX, or XLSX file."""

    detected_format: DetectedFormat
    encoding: str
    delimiter: str | None = None
    sheet_names: tuple[str, ...] = ()
    selected_sheet: str | None = None
    skip_rows: int = 0
    headers: tuple[str, ...] = ()
    suggested_columns: SuggestedColumnMapping = field(default_factory=SuggestedColumnMapping)
    suggested_ignore_patterns: tuple[str, ...] = ()
    ofx_version: str | None = None
    detected_currency: str | None = None
    sample_row_count: int = 0
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.detected_format not in ("csv", "ofx", "xlsx"):
            raise ValueError(f"Unsupported detected_format: {self.detected_format!r}")
        require_strict_int(self.skip_rows, "skip_rows", minimum=0)
        require_strict_int(self.sample_row_count, "sample_row_count", minimum=0)

    def to_dict(self) -> dict[str, JsonValue]:
        """Serialize inspection result to a canonical, path-free, PII-free JSON dict."""
        return {
            "detected_currency": self.detected_currency,
            "detected_format": self.detected_format,
            "delimiter": self.delimiter,
            "encoding": self.encoding,
            "headers": list(self.headers),
            "ofx_version": self.ofx_version,
            "sample_row_count": self.sample_row_count,
            "selected_sheet": self.selected_sheet,
            "sheet_names": list(self.sheet_names),
            "skip_rows": self.skip_rows,
            "suggested_columns": self.suggested_columns.to_dict(),
            "suggested_ignore_patterns": list(self.suggested_ignore_patterns),
            "warnings": list(self.warnings),
        }

    def redacted(self) -> SourceInspection:
        """Return a copy with conservative PII redaction on headers, sheet names, and warnings."""

        def _clean(text: str) -> str:
            return redact_text(text, max_len=max(120, len(text)))

        def _clean_opt(text: str | None) -> str | None:
            return None if text is None else _clean(text)

        cols = self.suggested_columns
        return SourceInspection(
            detected_format=self.detected_format,
            encoding=self.encoding,
            delimiter=self.delimiter,
            sheet_names=tuple(_clean(name) for name in self.sheet_names),
            selected_sheet=_clean_opt(self.selected_sheet),
            skip_rows=self.skip_rows,
            headers=tuple(_clean(h) for h in self.headers),
            suggested_columns=SuggestedColumnMapping(
                date_col=_clean_opt(cols.date_col),
                amount_col=_clean_opt(cols.amount_col),
                credit_col=_clean_opt(cols.credit_col),
                debit_col=_clean_opt(cols.debit_col),
                description_col=_clean_opt(cols.description_col),
                currency_col=_clean_opt(cols.currency_col),
                record_id_col=_clean_opt(cols.record_id_col),
                counterparty_col=_clean_opt(cols.counterparty_col),
            ),
            suggested_ignore_patterns=self.suggested_ignore_patterns,
            ofx_version=self.ofx_version,
            detected_currency=self.detected_currency,
            sample_row_count=self.sample_row_count,
            warnings=tuple(_clean(w) for w in self.warnings),
        )


def _fold_ascii(text: str) -> str:
    """Strip diacritics, lowercase, and normalize separators to single ASCII spaces."""
    decomposed = unicodedata.normalize("NFKD", text)
    ascii_only = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    cleaned = re.sub(r"[^a-z0-9]+", " ", ascii_only.lower()).strip()
    return cleaned


def _header_role_scores(header: str) -> dict[str, int]:
    """Return deterministic heuristic confidence scores for a single header cell."""
    norm = _fold_ascii(header)
    if not norm or len(norm) > 64:
        return {}
    tokens = set(norm.split())
    scores: dict[str, int] = {}

    # Date column (booking date preferred over value date)
    if norm in {
        "data",
        "dt",
        "date",
        "booking date",
        "data lancamento",
        "data do lancamento",
        "data da venda",
        "data venda",
        "data movimento",
        "data movimentacao",
        "data transacao",
        "data operacao",
        "data pgto",
        "data pagamento",
        "dt lancamento",
        "dt mov",
        "dt movimento",
        "posted date",
        "transaction date",
        "created",
        "created utc",
    }:
        scores["date_col"] = 100
    elif norm in {"data valor", "value date", "dt valor"}:
        scores["date_col"] = 55
    elif ("data" in tokens or "date" in tokens or "dt" in tokens) and "atualizacao" not in tokens:
        scores["date_col"] = 75

    # Credit column
    if norm in {
        "credito",
        "creditos",
        "credit",
        "entrada",
        "entradas",
        "valor credito",
        "vlr credito",
        "credit amount",
        "inflow",
    }:
        scores["credit_col"] = 100
    elif tokens & {"credito", "creditos", "credit", "entrada", "entradas"} and not (
        tokens & {"cartao", "card", "saldo", "balance"}
    ):
        scores["credit_col"] = 80

    # Debit column
    if norm in {
        "debito",
        "debitos",
        "debit",
        "saida",
        "saidas",
        "valor debito",
        "vlr debito",
        "debit amount",
        "outflow",
    }:
        scores["debit_col"] = 100
    elif tokens & {"debito", "debitos", "debit", "saida", "saidas"} and not (
        tokens & {"cartao", "card", "saldo", "balance"}
    ):
        scores["debit_col"] = 80

    # Single Amount column (explicitly exclude saldo/balance and credit/debit)
    if not (tokens & {"saldo", "balance", "credito", "credit", "debito", "debit"}):
        if norm in {
            "valor",
            "amount",
            "valor lancamento",
            "valor bruto",
            "valor liquido",
            "valor total",
            "valor transacao",
            "valor operacao",
            "vlr",
            "quantia",
            "montante",
            "transaction amount",
            "net amount",
            "gross amount",
            "value",
            "valor r",
            "valor brl",
        }:
            scores["amount_col"] = 100
        elif tokens & {"valor", "amount", "vlr", "montante", "quantia"}:
            scores["amount_col"] = 78

    # Description column
    if norm in {
        "descricao",
        "historico",
        "memo",
        "description",
        "detalhe",
        "detalhes",
        "lancamento",
        "observacao",
        "observacoes",
        "narrativa",
        "discriminacao",
        "complemento",
        "motivo",
        "titulo",
        "bandeira",
    }:
        scores["description_col"] = 100
    elif tokens & {
        "descricao",
        "historico",
        "memo",
        "description",
        "detalhe",
        "detalhes",
        "observacao",
        "narrativa",
    }:
        scores["description_col"] = 80

    # Currency column
    if norm in {"moeda", "currency", "curr", "divisa", "codigo moeda", "iso currency"}:
        scores["currency_col"] = 100
    elif tokens & {"moeda", "currency"}:
        scores["currency_col"] = 80

    # Record ID column
    if norm in {
        "id",
        "codigo",
        "cod",
        "ref",
        "referencia",
        "record id",
        "id registro",
        "id lancamento",
        "id transacao",
        "transaction id",
        "txn id",
        "fitid",
        "identificador",
        "codigo lancamento",
        "cod lancamento",
        "num doc",
        "nr doc",
        "documento",
        "doc",
        "nsu",
    }:
        scores["record_id_col"] = 95 if norm in {"id", "codigo", "ref", "record id"} else 85
    elif tokens & {"id", "codigo", "cod", "ref", "referencia", "identificador"} and not (
        tokens & {"cliente", "fornecedor", "conta", "agencia", "banco"}
    ):
        scores["record_id_col"] = 70

    # Counterparty column
    if norm in {
        "cliente",
        "contraparte",
        "favorecido",
        "counterparty",
        "fornecedor",
        "beneficiario",
        "pagador",
        "recebedor",
        "titular",
        "sacado",
        "cedente",
        "merchant",
        "payee",
        "payer",
        "razao social",
        "estabelecimento",
    }:
        scores["counterparty_col"] = 100
    elif tokens & {
        "cliente",
        "contraparte",
        "favorecido",
        "counterparty",
        "fornecedor",
        "beneficiario",
        "pagador",
        "recebedor",
    }:
        scores["counterparty_col"] = 80

    return scores


def _suggest_columns_from_headers(headers: Sequence[str]) -> tuple[SuggestedColumnMapping, int]:
    """Deterministically assign columns to roles and return `(mapping, total_score)`."""
    candidates: list[tuple[int, int, str, str]] = []
    for idx, raw_header in enumerate(headers):
        col_name = raw_header.strip()
        if not col_name:
            continue
        role_scores = _header_role_scores(col_name)
        for role, score in role_scores.items():
            candidates.append((score, -idx, role, col_name))

    # Deterministic greedy assignment: highest score first, leftmost column on ties.
    candidates.sort(key=lambda item: (-item[0], -item[1], item[2]))
    assigned_roles: dict[str, str] = {}
    used_indices: set[int] = set()
    role_scores_chosen: dict[str, int] = {}

    for score, neg_idx, role, col_name in candidates:
        col_idx = -neg_idx
        if role in assigned_roles or col_idx in used_indices:
            continue
        assigned_roles[role] = col_name
        role_scores_chosen[role] = score
        used_indices.add(col_idx)

    # Ensure mutual exclusivity between amount_col and (credit_col, debit_col)
    has_amount = "amount_col" in assigned_roles
    has_credit = "credit_col" in assigned_roles
    has_debit = "debit_col" in assigned_roles

    if has_credit and has_debit:
        if has_amount:
            # Prefer explicit single amount_col only if its score strictly beats credit/debit avg;
            # otherwise keep credit/debit when both are high-confidence.
            assigned_roles.pop("amount_col", None)
            role_scores_chosen.pop("amount_col", None)
    elif has_credit != has_debit:
        # Incomplete credit/debit pair: drop the orphan side so suggested mapping stays valid.
        assigned_roles.pop("credit_col", None)
        assigned_roles.pop("debit_col", None)
        role_scores_chosen.pop("credit_col", None)
        role_scores_chosen.pop("debit_col", None)

    mapping = SuggestedColumnMapping(
        date_col=assigned_roles.get("date_col"),
        amount_col=assigned_roles.get("amount_col"),
        credit_col=assigned_roles.get("credit_col"),
        debit_col=assigned_roles.get("debit_col"),
        description_col=assigned_roles.get("description_col"),
        currency_col=assigned_roles.get("currency_col"),
        record_id_col=assigned_roles.get("record_id_col"),
        counterparty_col=assigned_roles.get("counterparty_col"),
    )
    total_score = sum(role_scores_chosen.values())
    return mapping, total_score


def _looks_like_pii_cell(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    if (
        _EMAIL_LIKE_RE.search(stripped) is not None
        or _CPF_LIKE_RE.search(stripped) is not None
        or _CNPJ_LIKE_RE.search(stripped) is not None
    ):
        return True
    return _LONG_DIGIT_OR_PHONE_RE.search(stripped) is not None


def _looks_like_data_cell(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    if _DATE_LIKE_RE.match(stripped) is not None:
        return True
    if _NUMBER_LIKE_RE.match(stripped) is not None:
        return True
    return _looks_like_pii_cell(stripped)


def _trim_trailing_empty(cells: Sequence[str]) -> list[str]:
    trimmed = [cell.strip() for cell in cells]
    while trimmed and not trimmed[-1]:
        trimmed.pop()
    return trimmed


def _score_header_candidate(
    rows: Sequence[Sequence[str]],
    row_idx: int,
) -> tuple[int, SuggestedColumnMapping, list[str]]:
    """Score a candidate header row in a parsed table."""
    trimmed = _trim_trailing_empty(rows[row_idx])
    non_empty = [cell for cell in trimmed if cell]
    if len(non_empty) < 2:
        return -1_000, SuggestedColumnMapping(), trimmed

    # Reject rows containing obvious PII or transactional data values.
    if any(_looks_like_pii_cell(cell) for cell in non_empty):
        return -500, SuggestedColumnMapping(), trimmed

    unique_count = len(set(non_empty))
    duplicate_penalty = (len(non_empty) - unique_count) * 40
    data_like_count = sum(1 for cell in non_empty if _looks_like_data_cell(cell))
    if data_like_count * 2 >= len(non_empty):
        return -500, SuggestedColumnMapping(), trimmed

    mapping, kw_score = _suggest_columns_from_headers(trimmed)
    if data_like_count > 0 and kw_score < 60:
        return -500, SuggestedColumnMapping(), trimmed
    score = kw_score - duplicate_penalty - (data_like_count * 35)

    # Strong bonus for a complete date + monetary mapping
    has_money = mapping.amount_col is not None or (
        mapping.credit_col is not None and mapping.debit_col is not None
    )
    if mapping.date_col is not None and has_money:
        score += 120
    elif mapping.date_col is not None or has_money:
        score += 30

    # Bonus for multi-column structure
    score += min(len(non_empty), 10) * 6

    # Check consistency with subsequent non-blank rows
    expected_cols = len(trimmed)
    matching_rows = 0
    seen_data_rows = 0
    for next_row in rows[row_idx + 1 : row_idx + 17]:
        next_trimmed = _trim_trailing_empty(next_row)
        if not next_trimmed:
            continue
        seen_data_rows += 1
        if abs(len(next_trimmed) - expected_cols) <= 1 and len(next_trimmed) >= 2:
            matching_rows += 1
        if any(_looks_like_data_cell(cell) for cell in next_trimmed):
            score += 4

    if seen_data_rows > 0:
        score += matching_rows * 5

    # Mild penalty for very deep header rows to break ties toward the top
    score -= row_idx

    return score, mapping, trimmed


def _detect_balance_patterns(
    data_rows: Sequence[Sequence[str]],
    *,
    headers: Sequence[str],
    description_col: str | None,
) -> tuple[str, ...]:
    """Detect conservative balance/subtotal description patterns present in sample rows."""
    desc_idx: int | None = None
    if description_col is not None:
        for idx, name in enumerate(headers):
            if name == description_col:
                desc_idx = idx
                break

    matched: list[str] = []
    matched_set: set[str] = set()

    for row in data_rows:
        cells_to_scan: Sequence[str] = (
            (row[desc_idx],) if desc_idx is not None and desc_idx < len(row) else row
        )

        for cell in cells_to_scan:
            if not cell or not cell.strip():
                continue
            folded = _fold_ascii(cell).upper()
            normalized = normalize_description(cell)
            for needle_folded, canonical_pattern in _BALANCE_PATTERN_CATALOG:
                if canonical_pattern in matched_set:
                    continue
                if needle_folded in folded or canonical_pattern in normalized:
                    matched_set.add(canonical_pattern)
                    matched.append(canonical_pattern)

    return tuple(matched)


def _detect_currency_from_sample(
    data_rows: Sequence[Sequence[str]],
    *,
    headers: Sequence[str],
    currency_col: str | None,
) -> tuple[str | None, bool]:
    """Extract ISO 4217 currency from sample rows when `currency_col` is mapped.

    Returns `(detected_currency, has_multiple_currencies)`.
    """
    if currency_col is None:
        return None, False
    col_idx: int | None = None
    for idx, name in enumerate(headers):
        if name == currency_col:
            col_idx = idx
            break
    if col_idx is None:
        return None, False

    counts: dict[str, int] = {}
    for row in data_rows:
        if col_idx >= len(row):
            continue
        raw = row[col_idx].strip().upper()
        if _ISO_CURRENCY_RE.fullmatch(raw) is not None:
            counts[raw] = counts.get(raw, 0) + 1

    if not counts:
        return None, False

    # Deterministic: highest frequency, then alphabetical
    best_currency = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]
    return best_currency, len(counts) > 1


def _build_column_warnings(
    mapping: SuggestedColumnMapping,
    *,
    multiple_headers: bool,
    multi_currency: bool,
) -> list[str]:
    warnings: list[str] = []
    if multiple_headers:
        warnings.append(
            "Múltiplas linhas candidatas a cabeçalho detectadas na amostra; revise skip_rows."
        )
    if mapping.date_col is None:
        warnings.append("Coluna de data não identificada automaticamente.")
    if mapping.amount_col is None and (
        mapping.credit_col is None or mapping.debit_col is None
    ):
        warnings.append(
            "Coluna de valor (ou par crédito/débito) não identificada automaticamente."
        )
    if multi_currency:
        warnings.append("Múltiplas moedas observadas na amostra; confira currency_col.")
    return warnings


def _read_bounded_bytes(
    resolved_path: Path,
    *,
    max_file_bytes: int,
    max_sample_bytes: int,
    forbid_null_bytes: bool,
    null_error_code: str,
) -> tuple[bytes, bool, int]:
    """Read up to `max_sample_bytes` from `resolved_path` while enforcing `max_file_bytes`.

    Returns `(sample_bytes, was_truncated, file_size)`.
    """
    try:
        stat_size = resolved_path.stat().st_size
    except OSError as exc:
        raise InputSecurityError(
            "Unable to inspect source file",
            code="SOURCE_IO_ERROR",
            safe_context={"os_error_type": type(exc).__name__},
        ) from exc

    check_file_size(stat_size, max_file_bytes)
    if stat_size == 0:
        raise InputSecurityError(
            "Source file is empty",
            code="EMPTY_SOURCE_FILE",
        )

    byte_cap = min(max_sample_bytes, max_file_bytes)
    buffer = bytearray()
    was_truncated = False

    try:
        with resolved_path.open("rb") as handle:
            while len(buffer) < byte_cap:
                to_read = min(_STREAM_CHUNK_BYTES, byte_cap - len(buffer))
                chunk = handle.read(to_read)
                if not chunk:
                    break
                if forbid_null_bytes and b"\x00" in chunk:
                    raise InputSecurityError(
                        "Source file contains forbidden null byte",
                        code=null_error_code,
                    )
                buffer.extend(chunk)
            if len(buffer) == byte_cap:
                extra = handle.read(1)
                if extra:
                    was_truncated = True
    except LastroError:
        raise
    except OSError as exc:
        raise InputSecurityError(
            "Failed while reading source file sample",
            code="SOURCE_IO_ERROR",
            safe_context={"os_error_type": type(exc).__name__},
        ) from exc

    if not buffer:
        raise InputSecurityError("Source file is empty", code="EMPTY_SOURCE_FILE")

    return bytes(buffer), was_truncated, stat_size


def _decode_utf8_sample(raw_bytes: bytes, *, encoding: str, was_truncated: bool) -> str | None:
    """Strictly decode a bounded UTF-8/UTF-8-SIG sample, trimming incomplete trailing bytes."""
    for trim in range(4 if was_truncated else 1):
        candidate = raw_bytes if trim == 0 else raw_bytes[:-trim]
        if not candidate:
            return None
        try:
            return candidate.decode(encoding, errors="strict")
        except UnicodeDecodeError as exc:
            if was_truncated and exc.end == len(candidate):
                continue
            return None
    return None


def _detect_csv_encoding(raw_bytes: bytes, *, was_truncated: bool) -> tuple[str, str]:
    """Deterministically detect encoding and return `(encoding_name, decoded_text)`."""
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        decoded_bom = _decode_utf8_sample(
            raw_bytes, encoding="utf-8-sig", was_truncated=was_truncated
        )
        if decoded_bom is not None:
            return "utf-8-sig", decoded_bom

    decoded_utf8 = _decode_utf8_sample(raw_bytes, encoding="utf-8", was_truncated=was_truncated)
    if decoded_utf8 is not None:
        return "utf-8", decoded_utf8

    try:
        return "cp1252", raw_bytes.decode("cp1252", errors="strict")
    except UnicodeDecodeError:
        return "latin-1", raw_bytes.decode("latin-1", errors="strict")


def _parse_csv_sample_lines(
    raw_lines: Sequence[str],
    *,
    delimiter: str,
) -> list[list[str]]:
    parsed_rows: list[list[str]] = []
    for line in raw_lines:
        if not line.strip():
            parsed_rows.append([])
            continue
        try:
            row = next(csv.reader([line], delimiter=delimiter, strict=True))
        except (csv.Error, StopIteration):
            row = line.split(delimiter)
        parsed_rows.append(row)
    return parsed_rows


def _inspect_csv(
    resolved_path: Path,
    *,
    budgets: ResourceBudgets,
    sample_rows: int,
    max_sample_bytes: int,
) -> SourceInspection:
    sample_bytes, was_truncated, _ = _read_bounded_bytes(
        resolved_path,
        max_file_bytes=budgets.max_file_bytes,
        max_sample_bytes=max_sample_bytes,
        forbid_null_bytes=True,
        null_error_code="NULL_BYTE_IN_CSV",
    )
    encoding, text = _detect_csv_encoding(sample_bytes, was_truncated=was_truncated)
    raw_lines = text.splitlines()
    if was_truncated and len(raw_lines) > 1:
        # Drop potentially half-read final line at the byte boundary.
        raw_lines = raw_lines[:-1]

    max_lines_needed = _HEADER_SCAN_LIMIT + sample_rows
    bounded_lines = raw_lines[:max_lines_needed]

    best_score = -10_000
    best_delimiter: str | None = None
    best_header_idx = 0
    best_headers: list[str] = []
    best_mapping = SuggestedColumnMapping()
    best_parsed_rows: list[list[str]] = []
    best_multiple_headers = False

    fallback_delim: str | None = None
    fallback_delim_rows: list[list[str]] = []
    fallback_delim_cols = 0

    for delim_order, delim in enumerate(_CSV_CANDIDATE_DELIMITERS):
        parsed_rows = _parse_csv_sample_lines(bounded_lines, delimiter=delim)
        scan_end = min(len(parsed_rows), _HEADER_SCAN_LIMIT)
        delim_best_score = -10_000
        delim_best_idx = 0
        delim_best_headers: list[str] = []
        delim_best_mapping = SuggestedColumnMapping()
        high_score_candidates = 0

        multi_col_rows = [row for row in parsed_rows if len(_trim_trailing_empty(row)) >= 2]
        if multi_col_rows:
            avg_cols = sum(len(_trim_trailing_empty(row)) for row in multi_col_rows)
            if avg_cols > fallback_delim_cols:
                fallback_delim_cols = avg_cols
                fallback_delim = delim
                fallback_delim_rows = parsed_rows

        for idx in range(scan_end):
            if not parsed_rows[idx]:
                continue
            score, mapping, trimmed = _score_header_candidate(parsed_rows, idx)
            if score >= 120:
                high_score_candidates += 1
            if score > delim_best_score:
                delim_best_score = score
                delim_best_idx = idx
                delim_best_headers = trimmed
                delim_best_mapping = mapping

        # Only accept a delimiter's header when a confident (non-negative) header row exists.
        if delim_best_score < 0:
            continue

        # Deterministic tie-break: higher score wins, then candidate order (;, ,, \t, |)
        if delim_best_score > best_score or (
            delim_best_score == best_score and best_delimiter is None and delim_order >= 0
        ):
            best_score = delim_best_score
            best_delimiter = delim
            best_header_idx = delim_best_idx
            best_headers = delim_best_headers
            best_mapping = delim_best_mapping
            best_parsed_rows = parsed_rows
            best_multiple_headers = high_score_candidates > 1

    warnings: list[str] = []
    if best_delimiter is None:
        warnings.append(_NO_CONFIDENT_HEADER_WARNING)
        if fallback_delim is None:
            warnings.append("Não foi possível detectar automaticamente um delimitador CSV válido.")
            data_count = sum(1 for line in bounded_lines[:sample_rows] if line.strip())
        else:
            data_count = sum(
                1
                for row in fallback_delim_rows[:sample_rows]
                if row and any(cell.strip() for cell in row)
            )
        warnings.extend(
            _build_column_warnings(
                SuggestedColumnMapping(),
                multiple_headers=False,
                multi_currency=False,
            )
        )
        return SourceInspection(
            detected_format="csv",
            encoding=encoding,
            delimiter=fallback_delim,
            sheet_names=(),
            selected_sheet=None,
            skip_rows=0,
            headers=(),
            suggested_columns=SuggestedColumnMapping(),
            suggested_ignore_patterns=(),
            ofx_version=None,
            detected_currency=None,
            sample_row_count=data_count,
            warnings=tuple(warnings),
        )

    data_rows = [
        row
        for row in best_parsed_rows[best_header_idx + 1 :]
        if row and any(cell.strip() for cell in row)
    ][:sample_rows]

    ignore_patterns = _detect_balance_patterns(
        data_rows,
        headers=best_headers,
        description_col=best_mapping.description_col,
    )
    detected_currency, multi_currency = _detect_currency_from_sample(
        data_rows,
        headers=best_headers,
        currency_col=best_mapping.currency_col,
    )
    warnings.extend(
        _build_column_warnings(
            best_mapping,
            multiple_headers=best_multiple_headers,
            multi_currency=multi_currency,
        )
    )

    return SourceInspection(
        detected_format="csv",
        encoding=encoding,
        delimiter=best_delimiter,
        sheet_names=(),
        selected_sheet=None,
        skip_rows=best_header_idx,
        headers=tuple(best_headers),
        suggested_columns=best_mapping,
        suggested_ignore_patterns=ignore_patterns,
        ofx_version=None,
        detected_currency=detected_currency,
        sample_row_count=len(data_rows),
        warnings=tuple(warnings),
    )


def _sample_xlsx_shared_strings(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    budget: _XlsxArchiveBudget,
    max_xml_depth: int,
    max_sample_bytes: int,
    side: Side,
) -> tuple[list[str], bool]:
    """Stream-parse `xl/sharedStrings.xml` strictly bounded by `max_sample_bytes`."""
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

    strings: list[str] = []
    depth = 0
    in_si = False
    in_t = False
    in_rph = False
    root_closed = False
    chunks: list[str] = []

    def _on_start(name: str, _attrs: dict[str, str]) -> None:
        nonlocal depth, in_si, in_t, in_rph
        depth += 1
        if depth > max_xml_depth:
            raise ResourceLimitError(
                "XLSX XML nesting exceeds configured max_xml_depth",
                code="XLSX_MAX_DEPTH_EXCEEDED",
                safe_context={"side": side.value, "max_xml_depth": max_xml_depth},
            )
        tag = _local_name(name)
        if tag == "si":
            in_si = True
            chunks.clear()
        elif tag == "rPh" and in_si:
            in_rph = True
        elif tag == "t" and in_si and not in_rph:
            in_t = True

    def _on_end(name: str) -> None:
        nonlocal depth, in_si, in_t, in_rph, root_closed
        tag = _local_name(name)
        if tag == "t":
            in_t = False
        elif tag == "rPh":
            in_rph = False
        elif tag == "si":
            strings.append("".join(chunks))
            chunks.clear()
            in_si = False
        elif tag == "sst":
            root_closed = True
        depth -= 1

    def _on_char(text: str) -> None:
        if in_si and in_t and not in_rph:
            chunks.append(text)

    parser.StartElementHandler = _on_start
    parser.EndElementHandler = _on_end
    parser.CharacterDataHandler = _on_char

    entry_compress = min(info.compress_size, budget.archive_file_bytes)
    entry_uncompressed = 0
    was_truncated = False

    try:
        with zf.open(info, "r") as stream:
            while entry_uncompressed < max_sample_bytes:
                to_read = min(_STREAM_CHUNK_BYTES, max_sample_bytes - entry_uncompressed)
                chunk = stream.read(to_read)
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

            if entry_uncompressed >= max_sample_bytes and not root_closed:
                was_truncated = True
            else:
                parser.Parse(b"", True)
    except LastroError:
        raise
    except expat.ExpatError as exc:
        if not was_truncated:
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

    return strings, was_truncated


def _sample_xlsx_worksheet(
    zf: zipfile.ZipFile,
    sheet_info: zipfile.ZipInfo,
    *,
    budget: _XlsxArchiveBudget,
    shared_strings: list[str],
    max_xml_depth: int,
    max_rows: int,
) -> list[tuple[int, list[str]]]:
    """Stream up to `max_rows` rows from an XLSX worksheet with full security defenses."""
    sampled: list[tuple[int, list[str]]] = []

    in_row = False
    current_row_num = 0
    last_row_num = 0
    row_cells_by_col: dict[int, str] = {}
    next_col_idx = 0

    in_cell = False
    cell_col_idx = 0
    cell_type = ""
    in_v = False
    in_is = False
    in_t = False
    in_rph = False
    cell_chunks: list[str] = []

    def _on_start(tag: str, attrs: dict[str, str]) -> None:
        nonlocal in_row, current_row_num, last_row_num, next_col_idx
        nonlocal in_cell, cell_col_idx, cell_type, in_v, in_is, in_t, in_rph

        if tag == "row":
            in_row = True
            row_cells_by_col.clear()
            next_col_idx = 0
            raw_r = attrs.get("r", "").strip()
            if raw_r.isascii() and raw_r.isdigit() and int(raw_r) >= 1:
                current_row_num = int(raw_r)
            else:
                current_row_num = last_row_num + 1
            last_row_num = current_row_num
        elif tag == "c" and in_row:
            in_cell = True
            cell_type = attrs.get("t", "").strip()
            cell_chunks.clear()
            raw_ref = attrs.get("r", "").strip()
            cell_col_idx = _parse_col_index(raw_ref, side=Side.LEFT) if raw_ref else next_col_idx
            next_col_idx = cell_col_idx + 1
        elif in_cell and tag == "v":
            in_v = True
        elif in_cell and tag == "is":
            in_is = True
        elif in_cell and in_is and tag == "rPh":
            in_rph = True
        elif in_cell and in_is and tag == "t" and not in_rph:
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
            raw_val = "".join(cell_chunks)
            resolved_val = raw_val
            if cell_type == "s":
                stripped_idx = raw_val.strip()
                if stripped_idx.isascii() and stripped_idx.isdigit():
                    ss_idx = int(stripped_idx)
                    if 0 <= ss_idx < len(shared_strings):
                        resolved_val = shared_strings[ss_idx]
            row_cells_by_col[cell_col_idx] = resolved_val
            cell_chunks.clear()
            in_cell = False
            in_v = False
            in_is = False
            in_t = False
            in_rph = False
        elif tag == "row" and in_row:
            in_row = False
            if row_cells_by_col:
                max_col = min(max(row_cells_by_col.keys()), 255)
                row_values = [row_cells_by_col.get(col, "") for col in range(max_col + 1)]
                if any(cell.strip() for cell in row_values):
                    sampled.append((current_row_num, row_values))
                    if len(sampled) >= max_rows:
                        raise _SampleLimitReached()

    def _on_char(text: str) -> None:
        if in_cell and (in_v or (in_is and in_t and not in_rph)):
            cell_chunks.append(text)

    with contextlib.suppress(_SampleLimitReached):
        _stream_parse_xml_member(
            zf,
            sheet_info,
            budget=budget,
            max_xml_depth=max_xml_depth,
            side=Side.LEFT,
            on_start=_on_start,
            on_end=_on_end,
            on_char=_on_char,
        )

    return sampled


@dataclass(frozen=True, slots=True)
class _SheetCandidate:
    name: str
    score: int
    skip_rows: int
    headers: tuple[str, ...]
    suggested_columns: SuggestedColumnMapping
    suggested_ignore_patterns: tuple[str, ...]
    detected_currency: str | None
    sample_row_count: int
    warnings: tuple[str, ...]


def _evaluate_xlsx_sheet(
    name: str,
    sampled_rows: Sequence[tuple[int, list[str]]],
    *,
    sample_rows: int,
) -> _SheetCandidate:
    if not sampled_rows:
        return _SheetCandidate(
            name=name,
            score=-1_000,
            skip_rows=0,
            headers=(),
            suggested_columns=SuggestedColumnMapping(),
            suggested_ignore_patterns=(),
            detected_currency=None,
            sample_row_count=0,
            warnings=(
                "Aba selecionada não contém linhas de dados na amostra.",
                "Coluna de data não identificada automaticamente.",
                "Coluna de valor (ou par crédito/débito) não identificada automaticamente.",
            ),
        )

    just_rows = [row for _, row in sampled_rows]
    scan_end = min(len(just_rows), _HEADER_SCAN_LIMIT)

    best_score = -10_000
    best_pos = 0
    best_headers: list[str] = []
    best_mapping = SuggestedColumnMapping()
    high_score_candidates = 0

    for idx in range(scan_end):
        score, mapping, trimmed = _score_header_candidate(just_rows, idx)
        if score >= 120:
            high_score_candidates += 1
        if score > best_score:
            best_score = score
            best_pos = idx
            best_headers = trimmed
            best_mapping = mapping

    if best_score < 0:
        first_excel_row, first_cells = sampled_rows[0]
        trimmed_first = _trim_trailing_empty(first_cells)
        data_rows = just_rows[:sample_rows]
        sheet_score = -500 + len(trimmed_first) * 2
        return _SheetCandidate(
            name=name,
            score=sheet_score,
            skip_rows=max(0, first_excel_row - 1),
            headers=(),
            suggested_columns=SuggestedColumnMapping(),
            suggested_ignore_patterns=(),
            detected_currency=None,
            sample_row_count=len(data_rows),
            warnings=(
                _NO_CONFIDENT_HEADER_WARNING,
                *_build_column_warnings(
                    SuggestedColumnMapping(),
                    multiple_headers=False,
                    multi_currency=False,
                ),
            ),
        )

    header_excel_row = sampled_rows[best_pos][0]
    skip_rows = max(0, header_excel_row - 1)
    data_rows = just_rows[best_pos + 1 : best_pos + 1 + sample_rows]

    ignore_patterns = _detect_balance_patterns(
        data_rows,
        headers=best_headers,
        description_col=best_mapping.description_col,
    )
    detected_currency, multi_currency = _detect_currency_from_sample(
        data_rows,
        headers=best_headers,
        currency_col=best_mapping.currency_col,
    )
    warnings = _build_column_warnings(
        best_mapping,
        multiple_headers=high_score_candidates > 1,
        multi_currency=multi_currency,
    )

    # Sheet-level score combines header/column confidence, data presence, and gentle name hint.
    sheet_score = best_score + min(len(data_rows), 20) * 3
    folded_name = _fold_ascii(name)
    if any(hint in folded_name for hint in _SHEET_GOOD_HINTS):
        sheet_score += 8
    if any(hint in folded_name for hint in _SHEET_COVER_HINTS):
        sheet_score -= 12

    return _SheetCandidate(
        name=name,
        score=sheet_score,
        skip_rows=skip_rows,
        headers=tuple(best_headers),
        suggested_columns=best_mapping,
        suggested_ignore_patterns=ignore_patterns,
        detected_currency=detected_currency,
        sample_row_count=len(data_rows),
        warnings=tuple(warnings),
    )


def _inspect_xlsx(
    resolved_path: Path,
    *,
    sheet_name: str | None,
    budgets: ResourceBudgets,
    sample_rows: int,
    max_sample_bytes: int,
) -> SourceInspection:
    try:
        archive_file_bytes = resolved_path.stat().st_size
    except OSError as exc:
        raise InputSecurityError(
            "Unable to inspect XLSX source file",
            code="SOURCE_IO_ERROR",
            safe_context={"os_error_type": type(exc).__name__},
        ) from exc

    check_file_size(archive_file_bytes, budgets.max_file_bytes)
    if archive_file_bytes == 0:
        raise InputSecurityError(
            "XLSX source file is empty",
            code="INVALID_XLSX_ARCHIVE",
        )

    try:
        zf = zipfile.ZipFile(resolved_path, "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError) as exc:
        raise InputSecurityError(
            "Source file is not a valid XLSX ZIP archive",
            code="INVALID_XLSX_ARCHIVE",
        ) from exc
    except OSError as exc:
        raise InputSecurityError(
            "Failed while opening XLSX archive",
            code="SOURCE_IO_ERROR",
            safe_context={"os_error_type": type(exc).__name__},
        ) from exc

    cfg = ReconciliationConfig(budgets=budgets)
    with zf:
        entries = _inspect_zip_archive(
            zf,
            archive_file_bytes=archive_file_bytes,
            config=cfg,
            side=Side.LEFT,
        )
        budget = _XlsxArchiveBudget(
            archive_file_bytes=archive_file_bytes,
            max_expansion_ratio=budgets.max_zip_expansion_ratio,
            max_uncompressed_bytes=budgets.max_file_bytes,
        )
        max_depth = budgets.max_xml_depth

        workbook_info = entries.get("xl/workbook.xml")
        rels_info = entries.get("xl/_rels/workbook.xml.rels")
        if workbook_info is None or rels_info is None:
            raise InputSecurityError(
                "XLSX archive is missing workbook metadata",
                code="INVALID_XLSX_WORKBOOK",
            )

        sheets, _date1904 = _parse_workbook(
            zf, workbook_info, budget=budget, max_xml_depth=max_depth, side=Side.LEFT
        )
        if not sheets:
            raise InputSecurityError(
                "XLSX workbook contains no worksheets",
                code="INVALID_XLSX_WORKBOOK",
            )

        sheet_names = tuple(name for name, _ in sheets)
        rels = _parse_workbook_rels(
            zf, rels_info, budget=budget, max_xml_depth=max_depth, side=Side.LEFT
        )

        shared_strings: list[str] = []
        shared_strings_truncated = False
        shared_info = entries.get("xl/sharedStrings.xml")
        if shared_info is not None:
            shared_strings, shared_strings_truncated = _sample_xlsx_shared_strings(
                zf,
                shared_info,
                budget=budget,
                max_xml_depth=max_depth,
                max_sample_bytes=min(max_sample_bytes, budgets.max_file_bytes),
                side=Side.LEFT,
            )

        sheets_to_evaluate: list[tuple[str, str]]
        if sheet_name is not None:
            matched = [(name, rel_id) for name, rel_id in sheets if name == sheet_name]
            if not matched:
                raise ConfigurationError(
                    "Requested worksheet was not found in XLSX workbook",
                    code="XLSX_SHEET_NOT_FOUND",
                    safe_context={"field": "sheet_name"},
                )
            sheets_to_evaluate = matched
        else:
            sheets_to_evaluate = sheets[:_MAX_SHEETS_TO_INSPECT]

        candidates: list[_SheetCandidate] = []
        max_rows_per_sheet = _HEADER_SCAN_LIMIT + sample_rows
        for candidate_name, rel_id in sheets_to_evaluate:
            sheet_path = rels.get(rel_id)
            if sheet_path is None or sheet_path not in entries:
                raise InputSecurityError(
                    "XLSX worksheet target is missing from archive",
                    code="INVALID_XLSX_WORKBOOK",
                )
            sampled_rows = _sample_xlsx_worksheet(
                zf,
                entries[sheet_path],
                budget=budget,
                shared_strings=shared_strings,
                max_xml_depth=max_depth,
                max_rows=max_rows_per_sheet,
            )
            candidates.append(
                _evaluate_xlsx_sheet(
                    candidate_name,
                    sampled_rows,
                    sample_rows=sample_rows,
                )
            )

    best = max(candidates, key=lambda c: c.score)
    final_warnings = best.warnings
    if shared_strings_truncated:
        final_warnings = (*final_warnings, _SHARED_STRINGS_TRUNCATED_WARNING)
    return SourceInspection(
        detected_format="xlsx",
        encoding="utf-8",
        delimiter=None,
        sheet_names=sheet_names,
        selected_sheet=best.name,
        skip_rows=best.skip_rows,
        headers=best.headers,
        suggested_columns=best.suggested_columns,
        suggested_ignore_patterns=best.suggested_ignore_patterns,
        ofx_version=None,
        detected_currency=best.detected_currency,
        sample_row_count=best.sample_row_count,
        warnings=final_warnings,
    )


def _inspect_ofx_xml_sample(
    text: str,
    *,
    max_xml_depth: int,
    sample_rows: int,
    was_truncated: bool,
) -> tuple[str | None, int]:
    """Parse an OFX 2.x XML sample with strict DTD/XXE and depth protection."""
    parser = expat.ParserCreate()
    parser.buffer_text = True

    def _forbid_xml_dtd(*_args: object) -> NoReturn:
        raise InputSecurityError(
            "Forbidden XML DTD or entity declaration in OFX input",
            code="OFX_UNSAFE_XML",
            safe_context={"reason": "forbidden_declaration"},
        )

    parser.StartDoctypeDeclHandler = _forbid_xml_dtd
    parser.EntityDeclHandler = _forbid_xml_dtd
    parser.UnparsedEntityDeclHandler = _forbid_xml_dtd
    parser.ExternalEntityRefHandler = _forbid_xml_dtd

    depth = 0
    seen_ofx = False
    txn_count = 0
    curdef: str | None = None
    cursym: str | None = None
    active_currency_tag: str | None = None
    currency_chunks: list[str] = []

    def _on_start(name: str, _attrs: dict[str, str]) -> None:
        nonlocal depth, seen_ofx, txn_count, active_currency_tag
        depth += 1
        if depth > max_xml_depth:
            raise ResourceLimitError(
                "OFX XML nesting exceeds configured max_xml_depth",
                code="OFX_MAX_DEPTH_EXCEEDED",
                safe_context={"max_xml_depth": max_xml_depth},
            )
        upper = _local_name(name).upper()
        if upper == "OFX":
            seen_ofx = True
        elif upper == "STMTTRN":
            txn_count += 1
        elif upper in {"CURDEF", "CURSYM"}:
            active_currency_tag = upper
            currency_chunks.clear()

    def _on_end(name: str) -> None:
        nonlocal depth, curdef, cursym, active_currency_tag
        upper = _local_name(name).upper()
        if active_currency_tag == upper:
            candidate = "".join(currency_chunks).strip().upper()
            if _ISO_CURRENCY_RE.fullmatch(candidate) is not None:
                if upper == "CURDEF" and curdef is None:
                    curdef = candidate
                elif upper == "CURSYM" and cursym is None:
                    cursym = candidate
            active_currency_tag = None
            currency_chunks.clear()
        depth -= 1
        if upper == "STMTTRN" and txn_count >= sample_rows:
            raise _SampleLimitReached()

    def _on_char(data: str) -> None:
        if active_currency_tag is not None:
            currency_chunks.append(data)

    parser.StartElementHandler = _on_start
    parser.EndElementHandler = _on_end
    parser.CharacterDataHandler = _on_char

    # Strip <?OFX ...?> processing instructions that precede <OFX> in OFX 2.x
    xml_body = text
    try:
        encoded = xml_body.encode("utf-8")
        stream = io.BytesIO(encoded)
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            parser.Parse(chunk, False)
        if not was_truncated:
            parser.Parse(b"", True)
    except _SampleLimitReached:
        pass
    except LastroError:
        raise
    except expat.ExpatError as exc:
        if not was_truncated:
            raise InputSecurityError(
                "Malformed XML in OFX 2.x input",
                code="OFX_MALFORMED_STRUCTURE",
            ) from exc

    if not seen_ofx:
        raise InputSecurityError(
            "OFX document is missing <OFX> root element",
            code="OFX_MALFORMED_STRUCTURE",
        )

    return curdef or cursym, min(txn_count, sample_rows)


def _inspect_ofx_sgml_sample(
    text: str,
    *,
    max_xml_depth: int,
    sample_rows: int,
) -> tuple[str | None, int]:
    """Inspect an OFX 1.x SGML sample enforcing nesting depth bounds."""
    ofx_match = _OFX_TAG_START_RE.search(text)
    if ofx_match is None:
        raise InputSecurityError(
            "OFX document is missing <OFX> root element",
            code="OFX_MALFORMED_STRUCTURE",
        )

    body = text[ofx_match.start() :]
    stack: list[str] = []
    txn_count = 0

    for tag_match in _SGML_TAG_RE.finditer(body):
        is_close = bool(tag_match.group(1))
        tag_name = tag_match.group(2).upper()
        is_self_close = bool(tag_match.group(3))
        if is_close:
            if tag_name in stack:
                while stack and stack[-1] != tag_name:
                    stack.pop()
                if stack:
                    stack.pop()
        elif not is_self_close and tag_name in _STRUCTURAL_CONTAINERS:
            stack.append(tag_name)
            if len(stack) > max_xml_depth:
                raise ResourceLimitError(
                    "OFX SGML nesting exceeds configured max_xml_depth",
                    code="OFX_MAX_DEPTH_EXCEEDED",
                    safe_context={"max_xml_depth": max_xml_depth},
                )
            if tag_name == "STMTTRN":
                txn_count += 1
                if txn_count >= sample_rows:
                    break

    curdef_match = _OFX_CURDEF_RE.search(body)
    cursym_match = _OFX_CURSYM_RE.search(body)
    detected_currency: str | None = None
    if curdef_match is not None:
        detected_currency = curdef_match.group(1).upper()
    elif cursym_match is not None:
        detected_currency = cursym_match.group(1).upper()

    if txn_count == 0:
        txn_count = min(len(_OFX_STMTTRN_RE.findall(body)), sample_rows)

    return detected_currency, min(txn_count, sample_rows)


def _inspect_ofx(
    resolved_path: Path,
    *,
    budgets: ResourceBudgets,
    sample_rows: int,
    max_sample_bytes: int,
) -> SourceInspection:
    sample_bytes, was_truncated, _ = _read_bounded_bytes(
        resolved_path,
        max_file_bytes=budgets.max_file_bytes,
        max_sample_bytes=max_sample_bytes,
        forbid_null_bytes=True,
        null_error_code="OFX_UNSAFE_INPUT",
    )
    is_xml_v2, chosen_encoding = _detect_format_and_encoding(
        sample_bytes,
        explicit_encoding=None,
    )

    decoded: str | None
    if chosen_encoding.lower() in {"utf-8", "utf-8-sig"}:
        decoded = _decode_utf8_sample(
            sample_bytes, encoding=chosen_encoding, was_truncated=was_truncated
        )
        if decoded is None:
            raise InputSecurityError(
                "OFX input could not be decoded strictly with the detected encoding",
                code="OFX_DECODE_ERROR",
                safe_context={"encoding": chosen_encoding},
            )
    else:
        try:
            decoded = sample_bytes.decode(chosen_encoding, errors="strict")
        except UnicodeError as exc:
            raise InputSecurityError(
                "OFX input could not be decoded strictly with the detected encoding",
                code="OFX_DECODE_ERROR",
                safe_context={"encoding": chosen_encoding},
            ) from exc

    if "\x00" in decoded:
        raise InputSecurityError(
            "Decoded OFX text contains forbidden null character",
            code="OFX_UNSAFE_INPUT",
        )

    _enforce_xml_security_barrier(decoded, side=Side.LEFT)

    if is_xml_v2:
        detected_currency, txn_count = _inspect_ofx_xml_sample(
            decoded,
            max_xml_depth=budgets.max_xml_depth,
            sample_rows=sample_rows,
            was_truncated=was_truncated,
        )
        ofx_version = "2.x"
    else:
        detected_currency, txn_count = _inspect_ofx_sgml_sample(
            decoded,
            max_xml_depth=budgets.max_xml_depth,
            sample_rows=sample_rows,
        )
        ofx_version = "1.x"

    warnings: list[str] = []
    if detected_currency is None:
        warnings.append("Moeda não detectada no cabeçalho OFX; informe --currency se necessário.")
    if txn_count == 0:
        warnings.append("Nenhuma transação <STMTTRN> encontrada na amostra OFX.")

    return SourceInspection(
        detected_format="ofx",
        encoding=chosen_encoding,
        delimiter=None,
        sheet_names=(),
        selected_sheet=None,
        skip_rows=0,
        headers=(),
        suggested_columns=SuggestedColumnMapping(),
        suggested_ignore_patterns=(),
        ofx_version=ofx_version,
        detected_currency=detected_currency,
        sample_row_count=txn_count,
        warnings=tuple(warnings),
    )


def _detect_source_format(resolved_path: Path) -> DetectedFormat:
    """Detect whether `resolved_path` is XLSX, OFX, or CSV using extension and magic bytes."""
    suffix = resolved_path.suffix.lower()
    if suffix == ".xlsx":
        return "xlsx"
    if suffix in {".ofx", ".qfx"}:
        return "ofx"

    try:
        with resolved_path.open("rb") as handle:
            probe = handle.read(4096)
    except OSError as exc:
        raise InputSecurityError(
            "Unable to read source file header",
            code="SOURCE_IO_ERROR",
            safe_context={"os_error_type": type(exc).__name__},
        ) from exc

    if probe.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "xlsx"

    probe_text = probe.lstrip(b"\xef\xbb\xbf").decode("latin-1")
    stripped = probe_text.lstrip(" \t\r\n")
    upper_prefix = stripped[:256].upper()
    if (
        upper_prefix.startswith("OFXHEADER:")
        or upper_prefix.startswith("<?OFX")
        or _OFX_TAG_START_RE.search(probe_text) is not None
    ):
        return "ofx"

    return "csv"


def inspect_source(
    path: Path,
    *,
    sheet_name: str | None = None,
    base_dir: Path | None = None,
    allow_symlinks: bool = False,
    budgets: ResourceBudgets | None = None,
    sample_rows: int = DEFAULT_SAMPLE_ROWS,
    max_sample_bytes: int = DEFAULT_MAX_SAMPLE_BYTES,
) -> SourceInspection:
    """Safely inspect a CSV, OFX, or XLSX file using bounded reads and full security checks."""
    if not isinstance(path, Path):
        raise TypeError(f"path must be pathlib.Path, got {type(path).__name__}")
    if sheet_name is not None and (not isinstance(sheet_name, str) or not sheet_name.strip()):
        raise ConfigurationError(
            "sheet_name must be a non-empty string or None",
            code="INVALID_SHEET_NAME",
            safe_context={"field": "sheet_name"},
        )
    if base_dir is not None and not isinstance(base_dir, Path):
        raise TypeError(f"base_dir must be pathlib.Path | None, got {type(base_dir).__name__}")
    if not isinstance(allow_symlinks, bool):
        raise TypeError(f"allow_symlinks must be bool, got {type(allow_symlinks).__name__}")
    if budgets is not None and not isinstance(budgets, ResourceBudgets):
        raise TypeError(
            f"budgets must be ResourceBudgets | None, got {type(budgets).__name__}"
        )
    require_strict_int(sample_rows, "sample_rows", minimum=1, maximum=10_000)
    require_strict_int(max_sample_bytes, "max_sample_bytes", minimum=1024)

    effective_budgets = ResourceBudgets() if budgets is None else budgets

    resolved_path = resolve_safe_path(
        path,
        base_dir=base_dir,
        allow_symlinks=allow_symlinks,
    )
    if not resolved_path.exists():
        raise InputSecurityError(
            "Source file does not exist",
            code="SOURCE_NOT_FOUND",
        )
    if resolved_path.is_dir():
        raise InputSecurityError(
            "Source path points to a directory",
            code="SOURCE_IS_DIRECTORY",
        )

    detected_format = _detect_source_format(resolved_path)

    if detected_format == "xlsx":
        return _inspect_xlsx(
            resolved_path,
            sheet_name=sheet_name,
            budgets=effective_budgets,
            sample_rows=sample_rows,
            max_sample_bytes=max_sample_bytes,
        )
    if detected_format == "ofx":
        return _inspect_ofx(
            resolved_path,
            budgets=effective_budgets,
            sample_rows=sample_rows,
            max_sample_bytes=max_sample_bytes,
        )
    return _inspect_csv(
        resolved_path,
        budgets=effective_budgets,
        sample_rows=sample_rows,
        max_sample_bytes=max_sample_bytes,
    )


__all__ = [
    "DEFAULT_MAX_SAMPLE_BYTES",
    "DEFAULT_SAMPLE_ROWS",
    "DetectedFormat",
    "SourceInspection",
    "SuggestedColumnMapping",
    "inspect_source",
]
