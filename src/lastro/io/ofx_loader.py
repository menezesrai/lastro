"""Defensive OFX 1.x (SGML) and OFX 2.x (XML) loader adhering to `ports.ingestion.RecordLoader`."""

from __future__ import annotations

import codecs
import hashlib
import json
import re
import unicodedata
import xml.parsers.expat as expat
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

from lastro.domain._validation import require_non_empty_str, require_strict_int
from lastro.domain.config import ReconciliationConfig
from lastro.domain.errors import (
    ConfigurationError,
    CurrencyMismatchError,
    InputSecurityError,
    LastroError,
    ResourceLimitError,
)
from lastro.domain.money import CurrencyCode
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side, SourceProvenance
from lastro.io.normalizer import (
    MAX_MONEY_INPUT_CHARS,
    DecimalConvention,
    DefaultRecordNormalizer,
    build_canonical_content_key,
    build_raw_fingerprint,
    build_record_id,
    normalize_description,
    normalize_optional_identifier,
    parse_money,
    resolve_timezone,
)
from lastro.ports.ingestion import LoadOutput, RecordNormalizer
from lastro.security.limits import check_file_size, check_row_count
from lastro.security.paths import resolve_safe_path

_STREAM_CHUNK_BYTES = 64 * 1024
_XML_FEED_CHUNK_CHARS = 4 * 1024
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_FORBIDDEN_DECL_RE = re.compile(
    r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b",
    re.IGNORECASE,
)
_UNSAFE_BANG_RE = re.compile(r"<!(?!--|\[CDATA\[)", re.IGNORECASE)
_NAMED_ENTITY_RE = re.compile(r"&([A-Za-z_][A-Za-z0-9._:-]*);")
_NUMERIC_CHAR_REF_RE = re.compile(r"&#([^;]*);")
_UNCLOSED_CHAR_REF_RE = re.compile(r"&#(?![0-9]{1,7};|[xX][0-9A-Fa-f]{1,6};)")

_ALLOWED_NAMED_ENTITIES: dict[str, str] = {
    "amp": "&",
    "lt": "<",
    "gt": ">",
    "quot": '"',
    "apos": "'",
}

_XML_DECL_ENCODING_RE = re.compile(
    r"<\?xml\b[^>]*\bencoding\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
_OFX_TAG_START_RE = re.compile(r"<OFX(?:\s*>|>)", re.IGNORECASE)
_SGML_TAG_RE = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9._:-]*)\s*(/?)>")
_HEADER_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.*?)\s*$")

_OFX_DATE_RE = re.compile(
    r"^(?P<year>\d{4})(?P<month>\d{2})(?P<day>\d{2})"
    r"(?:(?P<hour>\d{2})(?P<minute>\d{2})(?:(?P<second>\d{2})(?:\.(?P<frac>\d{1,6}))?)?)?"
    r"(?:\[(?P<offset>[^\]]+)\])?$"
)
_OFX_OFFSET_HM_RE = re.compile(
    r"^(?P<sign>[+-]?)(?P<hours>\d{1,2}):(?P<minutes>\d{2})(?::[A-Za-z0-9_+\-]+)?$"
)
_OFX_OFFSET_DEC_RE = re.compile(
    r"^(?P<sign>[+-]?)(?P<hours>\d{1,2})(?:\.(?P<frac>\d{1,2}))?(?::[A-Za-z0-9_+\-]+)?$"
)

# Known OFX containers and leaf tags for SGML empty-leaf handling and strict structure checks.
_STATEMENT_CONTAINERS: frozenset[str] = frozenset({"STMTRS", "CCSTMTRS"})
_ACCOUNT_CONTAINERS: frozenset[str] = frozenset({"BANKACCTFROM", "CCACCTFROM"})
_TXN_CHILD_CONTAINERS: frozenset[str] = frozenset(
    {"CURRENCY", "ORIGCURRENCY", "BANKACCTTO", "CCACCTTO", "PAYEE"}
)
_STRUCTURAL_CONTAINERS: frozenset[str] = (
    frozenset(
        {
            "OFX",
            "SIGNONMSGSRSV1",
            "SONRS",
            "FI",
            "BANKMSGSRSV1",
            "STMTTRNRS",
            "CREDITCARDMSGSRSV1",
            "CCSTMTTRNRS",
            "BANKTRANLIST",
            "STMTTRN",
        }
    )
    | _STATEMENT_CONTAINERS
    | _ACCOUNT_CONTAINERS
    | _TXN_CHILD_CONTAINERS
)
_STRICT_CLOSE_CONTAINERS: frozenset[str] = (
    frozenset({"OFX", "SONRS", "FI", "BANKTRANLIST", "STMTTRN"})
    | _STATEMENT_CONTAINERS
    | _ACCOUNT_CONTAINERS
)
_FI_LEAF_TAGS: frozenset[str] = frozenset({"ORG", "FID"})
_ACCOUNT_LEAF_TAGS: frozenset[str] = frozenset(
    {"BANKID", "BRANCHID", "ACCTID", "ACCTTYPE", "ACCTKEY"}
)
_TXN_LEAF_TAGS: frozenset[str] = frozenset(
    {
        "TRNTYPE",
        "DTPOSTED",
        "DTUSER",
        "DTAVAIL",
        "TRNAMT",
        "FITID",
        "CORRECTFITID",
        "CORRECTACTION",
        "SRVRTID",
        "CHECKNUM",
        "REFNUM",
        "SIC",
        "PAYEEID",
        "NAME",
        "EXTDNAME",
        "MEMO",
        "CURSYM",
        "CURRATE",
    }
)
_STATEMENT_LEAF_TAGS: frozenset[str] = frozenset({"CURDEF", "MKTGINFO"})
_PLACEHOLDER_FITIDS: frozenset[str] = frozenset({"N/A", "NA", "NONE", "NULL", "-"})


def _is_placeholder_fitid(normalized_fitid: str) -> bool:
    """Return True when a normalized `<FITID>` is an obvious non-unique placeholder."""
    upper = normalized_fitid.upper()
    if upper in _PLACEHOLDER_FITIDS:
        return True
    return all(ch == "0" for ch in upper)

_ENCODING_ALIASES: dict[str, str] = {
    "UTF-8": "utf-8-sig",
    "UTF8": "utf-8-sig",
    "UTF_8": "utf-8-sig",
    "UNICODE": "utf-8-sig",
    "65001": "utf-8-sig",
    "1252": "cp1252",
    "CP1252": "cp1252",
    "WINDOWS-1252": "cp1252",
    "WINDOWS_1252": "cp1252",
    "WIN1252": "cp1252",
    "ISO-8859-1": "latin-1",
    "ISO_8859_1": "latin-1",
    "ISO8859-1": "latin-1",
    "8859-1": "latin-1",
    "LATIN-1": "latin-1",
    "LATIN1": "latin-1",
}


def _validate_encoding_name(name: str, *, use_config_error: bool) -> str:
    try:
        codec_info = codecs.lookup(name)
    except LookupError as exc:
        if use_config_error:
            raise ConfigurationError(
                "Unknown text encoding configured for OFX loader",
                code="INVALID_ENCODING",
                safe_context={"field": "encoding"},
            ) from exc
        raise InputSecurityError(
            "OFX header declares an unknown text encoding",
            code="OFX_DECODE_ERROR",
            safe_context={"reason": "unknown_header_encoding"},
        ) from exc

    if not getattr(codec_info, "_is_text_encoding", True):
        if use_config_error:
            raise ConfigurationError(
                "Configured encoding is not a text encoding",
                code="INVALID_ENCODING",
                safe_context={"field": "encoding"},
            )
        raise InputSecurityError(
            "OFX header declares a non-text encoding",
            code="OFX_DECODE_ERROR",
            safe_context={"reason": "non_text_header_encoding"},
        )
    return name


def _validate_timezone_syntax(timezone_name: str) -> None:
    require_non_empty_str(timezone_name, "timezone_name", use_config_error=True)
    if _CONTROL_CHAR_RE.search(timezone_name) is not None or ".." in timezone_name:
        raise ConfigurationError(
            "timezone_name contains forbidden characters",
            code="INVALID_TIMEZONE",
            safe_context={"field": "timezone_name"},
        )


@dataclass(frozen=True, slots=True)
class OfxLoadOptions:
    """Explicit security, encoding, timezone, and strictness options for `OfxRecordLoader`.

    Account-scoped identity and `strong_key` format:
        Every OFX statement block (`<STMTRS>` / `<CCSTMTRS>`) derives an opaque 16-hex-char
        `account_scope` digest (`sha256(canonical_json)[:16]`) from the institution metadata
        (`<SONRS>/<FI>` `<ORG>`, `<FID>`), statement type (`BANK` or `CREDITCARD`), and account
        metadata (`<BANKACCTFROM>` / `<CCACCTFROM>` `<BANKID>`, `<BRANCHID>`, `<ACCTID>`,
        `<ACCTTYPE>`, `<ACCTKEY>`). Raw account numbers, institution codes, and `<FITID>` values
        are never emitted in clear text.

        - `raw_fingerprint_sha256` and `record_id` incorporate `account_scope`, preventing
          cross-account collisions while preserving exact determinism across reimports.
        - When `use_fitid_as_strong_key=True`, `<FITID>` is present, **and** the statement
          block declares a non-empty `<ACCTID>` inside `<BANKACCTFROM>` / `<CCACCTFROM>`,
          **and** the normalized `<FITID>` is unique within that statement block and not an
          obvious placeholder (`0`, `000000`, `N/A`, `NA`, `NONE`, `NULL`, `-`),
          `strong_key` is emitted in the scoped opaque format
          ``ofx:<account_scope_16hex>:<fitid_sha256_20hex>``. Otherwise `strong_key` is
          kept as `None` so unscoped, repeated, or placeholder `<FITID>` values can never
          trigger spurious conflicts or break ties across transactions.
    """

    default_currency: CurrencyCode | None = None
    timezone_name: str = "UTC"
    encoding: str | None = None
    strict: bool = True
    use_fitid_as_strong_key: bool = True
    base_dir: Path | None = None
    allow_symlinks: bool = False
    batch_namespace: str = ""
    max_field_chars: int = 16_384

    def __post_init__(self) -> None:
        if self.default_currency is not None and not isinstance(
            self.default_currency, CurrencyCode
        ):
            raise ConfigurationError("default_currency must be a CurrencyCode or None")
        _validate_timezone_syntax(self.timezone_name)
        if self.encoding is not None:
            require_non_empty_str(self.encoding, "encoding", use_config_error=True)
            _validate_encoding_name(self.encoding, use_config_error=True)
        for field_name, value in (
            ("strict", self.strict),
            ("use_fitid_as_strong_key", self.use_fitid_as_strong_key),
            ("allow_symlinks", self.allow_symlinks),
        ):
            if not isinstance(value, bool):
                raise ConfigurationError(f"{field_name} must be bool")
        if self.base_dir is not None and not isinstance(self.base_dir, Path):
            raise ConfigurationError("base_dir must be a pathlib.Path or None")
        if not isinstance(self.batch_namespace, str):
            raise ConfigurationError("batch_namespace must be str")
        require_strict_int(
            self.max_field_chars, "max_field_chars", minimum=64, use_config_error=True
        )


@dataclass(frozen=True, slots=True)
class _PendingOfxTransaction:
    txn_index: int
    txn_cursym: str | None
    fields: dict[str, str]
    malformed_field: str | None = None
    duplicate_field: str | None = None
    exceeded_field: str | None = None
    exceeded_is_amount: bool = False


@dataclass(slots=True)
class _StatementBlock:
    statement_type: str
    curdef: str | None = None
    curdef_seen: bool = False
    account_fields: dict[str, str] = field(default_factory=dict)
    account_block_seen: bool = False
    pending_txns: list[_PendingOfxTransaction] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class _RawOfxTransaction:
    txn_index: int
    account_scope: str
    has_account_scope: bool
    fitid_is_unique_in_statement: bool
    block_curdef: str | None
    txn_cursym: str | None
    fields: dict[str, str]
    malformed_field: str | None = None
    duplicate_field: str | None = None
    exceeded_field: str | None = None
    exceeded_is_amount: bool = False


def _build_account_scope(
    *,
    statement_type: str,
    fi_fields: dict[str, str],
    account_fields: dict[str, str],
) -> str:
    """Return an opaque 16-hex SHA-256 scope digest for institution + statement type + account."""
    payload = {
        "acct_id": normalize_optional_identifier(account_fields.get("ACCTID")) or "",
        "acct_key": normalize_optional_identifier(account_fields.get("ACCTKEY")) or "",
        "acct_type": (normalize_optional_identifier(account_fields.get("ACCTTYPE")) or "").upper(),
        "bank_id": normalize_optional_identifier(account_fields.get("BANKID")) or "",
        "branch_id": normalize_optional_identifier(account_fields.get("BRANCHID")) or "",
        "fi_fid": normalize_optional_identifier(fi_fields.get("FID")) or "",
        "fi_org": normalize_optional_identifier(fi_fields.get("ORG")) or "",
        "statement_type": statement_type,
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


class _OfxDocumentBuilder:
    """Shared streaming state machine for OFX 1.x SGML and OFX 2.x XML parsing."""

    def __init__(
        self,
        *,
        side: Side,
        max_rows_per_side: int,
        max_field_chars: int,
    ) -> None:
        self._side = side
        self._max_rows_per_side = max_rows_per_side
        self._max_field_chars = max_field_chars

        self._fi_fields: dict[str, str] = {}
        self._fi_seen_tags: set[str] = set()
        self._fi_block_seen = False
        self._in_fi = False

        self._blocks: list[_StatementBlock] = []
        self._seen_curdefs: list[str] = []
        self._current_block: _StatementBlock | None = None
        self._in_account = False

        self._in_txn = False
        self._txn_count = 0
        self._txn_index = 0
        self._txn_fields: dict[str, str] = {}
        self._txn_seen_fields: set[str] = set()
        self._txn_seen_containers: set[str] = set()
        self._txn_cursym: str | None = None
        self._txn_malformed_field: str | None = None
        self._txn_duplicate_field: str | None = None
        self._txn_exceeded_field: str | None = None
        self._txn_exceeded_is_amount = False

    @property
    def in_statement(self) -> bool:
        return self._current_block is not None

    @property
    def in_txn(self) -> bool:
        return self._in_txn

    @property
    def in_account(self) -> bool:
        return self._in_account

    @property
    def in_fi(self) -> bool:
        return self._in_fi

    def mark_txn_malformed(self, field_name: str) -> None:
        if self._in_txn and self._txn_malformed_field is None:
            self._txn_malformed_field = field_name

    def _mark_txn_duplicate(self, field_name: str) -> None:
        if self._txn_duplicate_field is None:
            self._txn_duplicate_field = field_name

    def open_container(self, tag: str, parent: str) -> None:
        if tag in _STATEMENT_CONTAINERS:
            if self._current_block is not None or self._in_txn:
                raise InputSecurityError(
                    "Nested or unclosed OFX statement block",
                    code="OFX_MALFORMED_STRUCTURE",
                    safe_context={"side": self._side.value},
                )
            stmt_type = "BANK" if tag == "STMTRS" else "CREDITCARD"
            self._current_block = _StatementBlock(statement_type=stmt_type)
            self._in_account = False
            return

        if tag == "STMTTRN":
            if self._current_block is None:
                raise InputSecurityError(
                    "<STMTTRN> appeared outside a statement block",
                    code="OFX_MALFORMED_STRUCTURE",
                    safe_context={"side": self._side.value},
                )
            if self._in_txn:
                raise InputSecurityError(
                    "Nested or unclosed <STMTTRN> block in OFX input",
                    code="OFX_MALFORMED_STRUCTURE",
                    safe_context={"side": self._side.value},
                )
            self._txn_count += 1
            check_row_count(self._txn_count, self._max_rows_per_side)
            self._in_txn = True
            self._txn_index = self._txn_count
            self._txn_fields = {}
            self._txn_seen_fields = set()
            self._txn_seen_containers = set()
            self._txn_cursym = None
            self._txn_malformed_field = None
            self._txn_duplicate_field = None
            self._txn_exceeded_field = None
            self._txn_exceeded_is_amount = False
            return

        if self._in_txn and parent == "STMTTRN" and tag in _TXN_CHILD_CONTAINERS:
            if tag in self._txn_seen_containers:
                self._mark_txn_duplicate(tag)
            else:
                self._txn_seen_containers.add(tag)
            return

        if (
            self._current_block is not None
            and parent in _STATEMENT_CONTAINERS
            and tag in _ACCOUNT_CONTAINERS
        ):
            if self._in_account or self._current_block.account_block_seen:
                raise InputSecurityError(
                    "Duplicate account identification block in OFX statement",
                    code="OFX_DUPLICATE_ACCOUNT_FIELD",
                    safe_context={"side": self._side.value, "field": tag},
                )
            self._in_account = True
            return

        if tag == "FI" and parent == "SONRS":
            if self._in_fi or self._fi_block_seen:
                raise InputSecurityError(
                    "Duplicate <FI> institution block in OFX signon response",
                    code="OFX_DUPLICATE_ACCOUNT_FIELD",
                    safe_context={"side": self._side.value, "field": "FI"},
                )
            self._in_fi = True

    def record_empty_selfclose_txn(self) -> None:
        self.open_container("STMTTRN", "BANKTRANLIST")
        self.close_container("STMTTRN")

    def record_leaf(
        self,
        tag: str,
        parent: str,
        value: str,
        *,
        overflow_digest: str | None = None,
    ) -> None:
        if self._in_fi and parent == "FI":
            safe_field = tag if tag in _FI_LEAF_TAGS else "UNKNOWN_TAG"
            if tag in self._fi_seen_tags:
                raise InputSecurityError(
                    "Duplicate institution field in OFX <FI> block",
                    code="OFX_DUPLICATE_ACCOUNT_FIELD",
                    safe_context={"side": self._side.value, "field": safe_field},
                )
            self._fi_seen_tags.add(tag)
            if overflow_digest is not None or len(value) > self._max_field_chars:
                raise InputSecurityError(
                    "OFX institution field exceeds maximum allowed length",
                    code="FIELD_LENGTH_EXCEEDED",
                    safe_context={"side": self._side.value, "field": safe_field},
                )
            if tag in _FI_LEAF_TAGS:
                self._fi_fields[tag] = value
            return

        if self._in_account and parent in _ACCOUNT_CONTAINERS and self._current_block is not None:
            safe_field = tag if tag in _ACCOUNT_LEAF_TAGS else "UNKNOWN_TAG"
            if tag in self._current_block.account_fields:
                raise InputSecurityError(
                    "Duplicate account field in OFX account block",
                    code="OFX_DUPLICATE_ACCOUNT_FIELD",
                    safe_context={"side": self._side.value, "field": safe_field},
                )
            if overflow_digest is not None or len(value) > self._max_field_chars:
                raise InputSecurityError(
                    "OFX account field exceeds maximum allowed length",
                    code="FIELD_LENGTH_EXCEEDED",
                    safe_context={"side": self._side.value, "field": safe_field},
                )
            self._current_block.account_fields[tag] = value
            return

        if (
            self._current_block is not None
            and parent in _STATEMENT_CONTAINERS
            and tag == "CURDEF"
        ):
            if self._current_block.curdef_seen:
                raise InputSecurityError(
                    "Duplicate <CURDEF> element in OFX statement block",
                    code="OFX_DUPLICATE_CURDEF",
                    safe_context={"side": self._side.value, "field": "CURDEF"},
                )
            if overflow_digest is not None or len(value) > self._max_field_chars:
                raise InputSecurityError(
                    "OFX CURDEF field exceeds maximum allowed length",
                    code="FIELD_LENGTH_EXCEEDED",
                    safe_context={"side": self._side.value, "field": "CURDEF"},
                )
            self._current_block.curdef_seen = True
            self._current_block.curdef = value
            self._seen_curdefs.append(value)
            return

        if not self._in_txn:
            return

        if parent in {"CURRENCY", "ORIGCURRENCY"}:
            safe_field = tag if tag in _TXN_LEAF_TAGS else "UNKNOWN_TAG"
            seen_key = f"{parent}:{tag}"
            if seen_key in self._txn_seen_fields:
                self._mark_txn_duplicate(safe_field)
                return
            self._txn_seen_fields.add(seen_key)
            if parent == "CURRENCY" and tag == "CURSYM":
                if overflow_digest is not None or len(value) > self._max_field_chars:
                    if self._txn_exceeded_field is None:
                        self._txn_exceeded_field = "CURSYM"
                else:
                    self._txn_cursym = value
            return

        if parent == "STMTTRN" and tag not in _TXN_CHILD_CONTAINERS:
            safe_field = tag if tag in _TXN_LEAF_TAGS else "UNKNOWN_TAG"
            seen_key = f"STMTTRN:{tag}"
            if seen_key in self._txn_seen_fields:
                self._mark_txn_duplicate(safe_field)
                return
            self._txn_seen_fields.add(seen_key)
            if tag == "TRNAMT" and (
                overflow_digest is not None or len(value) > MAX_MONEY_INPUT_CHARS
            ):
                if self._txn_exceeded_field is None:
                    self._txn_exceeded_field = "TRNAMT"
                    self._txn_exceeded_is_amount = True
                self._txn_fields[tag] = (
                    overflow_digest
                    if overflow_digest is not None
                    else hashlib.sha256(value.encode("utf-8")).hexdigest()
                )
            elif overflow_digest is not None or len(value) > self._max_field_chars:
                if self._txn_exceeded_field is None:
                    self._txn_exceeded_field = safe_field
                self._txn_fields[tag] = (
                    overflow_digest
                    if overflow_digest is not None
                    else hashlib.sha256(value.encode("utf-8")).hexdigest()
                )
            else:
                self._txn_fields[tag] = value

    def close_container(self, tag: str) -> None:
        if tag == "STMTTRN" and self._in_txn:
            if self._current_block is None:
                raise InputSecurityError(
                    "<STMTTRN> closed outside an active statement block",
                    code="OFX_MALFORMED_STRUCTURE",
                    safe_context={"side": self._side.value},
                )
            self._current_block.pending_txns.append(
                _PendingOfxTransaction(
                    txn_index=self._txn_index,
                    txn_cursym=self._txn_cursym,
                    fields=self._txn_fields,
                    malformed_field=self._txn_malformed_field,
                    duplicate_field=self._txn_duplicate_field,
                    exceeded_field=self._txn_exceeded_field,
                    exceeded_is_amount=self._txn_exceeded_is_amount,
                )
            )
            self._in_txn = False
            self._txn_fields = {}
            self._txn_seen_fields = set()
            self._txn_seen_containers = set()
            self._txn_cursym = None
            self._txn_malformed_field = None
            self._txn_duplicate_field = None
            self._txn_exceeded_field = None
            self._txn_exceeded_is_amount = False
            return

        if tag in _ACCOUNT_CONTAINERS and self._in_account:
            self._in_account = False
            if self._current_block is not None:
                self._current_block.account_block_seen = True
            return

        if tag == "FI" and self._in_fi:
            self._in_fi = False
            self._fi_block_seen = True
            return

        if tag in _STATEMENT_CONTAINERS and self._current_block is not None:
            if self._in_txn:
                raise InputSecurityError(
                    "Unclosed <STMTTRN> block when closing statement container",
                    code="OFX_MALFORMED_STRUCTURE",
                    safe_context={"side": self._side.value},
                )
            self._blocks.append(self._current_block)
            self._current_block = None
            self._in_account = False

    def finalize(self) -> tuple[list[_RawOfxTransaction], list[str]]:
        if self._in_txn or self._current_block is not None or self._in_account or self._in_fi:
            raise InputSecurityError(
                "Premature EOF with unclosed OFX statement or transaction block",
                code="OFX_MALFORMED_STRUCTURE",
                safe_context={"side": self._side.value},
            )

        transactions: list[_RawOfxTransaction] = []
        for block in self._blocks:
            account_scope = _build_account_scope(
                statement_type=block.statement_type,
                fi_fields=self._fi_fields,
                account_fields=block.account_fields,
            )
            acct_id_norm = normalize_optional_identifier(block.account_fields.get("ACCTID"))
            has_account_scope = acct_id_norm is not None
            fitid_counts: dict[str, int] = {}
            for pending in block.pending_txns:
                if pending.exceeded_field == "FITID":
                    continue
                norm_fitid = normalize_optional_identifier(pending.fields.get("FITID"))
                if norm_fitid is not None:
                    fitid_counts[norm_fitid] = fitid_counts.get(norm_fitid, 0) + 1

            for pending in block.pending_txns:
                norm_fitid = (
                    None
                    if pending.exceeded_field == "FITID"
                    else normalize_optional_identifier(pending.fields.get("FITID"))
                )
                fitid_is_unique = norm_fitid is not None and fitid_counts.get(norm_fitid, 0) == 1
                transactions.append(
                    _RawOfxTransaction(
                        txn_index=pending.txn_index,
                        account_scope=account_scope,
                        has_account_scope=has_account_scope,
                        fitid_is_unique_in_statement=fitid_is_unique,
                        block_curdef=block.curdef,
                        txn_cursym=pending.txn_cursym,
                        fields=pending.fields,
                        malformed_field=pending.malformed_field,
                        duplicate_field=pending.duplicate_field,
                        exceeded_field=pending.exceeded_field,
                        exceeded_is_amount=pending.exceeded_is_amount,
                    )
                )

        return transactions, self._seen_curdefs


class _TokenStream:
    """Bounded lookahead stream over an incremental SGML token iterator."""

    def __init__(self, iterator: Iterator[tuple[str, str]]) -> None:
        self._it = iterator
        self._buf: list[tuple[str, str]] = []

    def peek(self, offset: int = 0) -> tuple[str, str] | None:
        while len(self._buf) <= offset:
            try:
                self._buf.append(next(self._it))
            except StopIteration:
                return None
        return self._buf[offset]

    def pop(self) -> tuple[str, str] | None:
        if self._buf:
            return self._buf.pop(0)
        try:
            return next(self._it)
        except StopIteration:
            return None


class _TxnParseFailure(Exception):
    """Internal redacted failure metadata for a single `<STMTTRN>` record."""

    def __init__(
        self,
        *,
        error_code: str,
        field_name: str | None,
        message: str,
        is_currency_mismatch: bool = False,
        expected_currency: str | None = None,
        actual_currency: str | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.field_name = field_name
        self.message = message
        self.is_currency_mismatch = is_currency_mismatch
        self.expected_currency = expected_currency
        self.actual_currency = actual_currency


def _stream_read_and_hash_ofx(
    resolved_path: Path,
    *,
    max_file_bytes: int,
    side: Side,
) -> tuple[bytes, str]:
    """Stream OFX bytes in fixed chunks enforcing `max_file_bytes`, SHA-256, and null-byte ban."""
    try:
        stat_size = resolved_path.stat().st_size
    except OSError as exc:
        raise InputSecurityError(
            "Unable to inspect OFX source file",
            code="SOURCE_IO_ERROR",
            safe_context={"side": side.value, "os_error_type": type(exc).__name__},
        ) from exc

    check_file_size(stat_size, max_file_bytes)

    digest = hashlib.sha256()
    buffer = bytearray()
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
                        "OFX file contains forbidden null byte",
                        code="OFX_UNSAFE_INPUT",
                        safe_context={"side": side.value},
                    )
                digest.update(chunk)
                buffer.extend(chunk)
    except LastroError:
        raise
    except OSError as exc:
        raise InputSecurityError(
            "Failed while reading OFX source bytes",
            code="SOURCE_IO_ERROR",
            safe_context={"side": side.value, "os_error_type": type(exc).__name__},
        ) from exc

    if total_bytes == 0:
        raise InputSecurityError(
            "OFX source file is empty",
            code="EMPTY_OFX_FILE",
            safe_context={"side": side.value},
        )

    return bytes(buffer), digest.hexdigest()


def _detect_format_and_encoding(
    raw_bytes: bytes,
    *,
    explicit_encoding: str | None,
) -> tuple[bool, str]:
    """Detect `(is_xml_v2, chosen_encoding)` safely from file bytes and headers."""
    has_utf8_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    probe_bytes = raw_bytes[3:4099] if has_utf8_bom else raw_bytes[:4096]
    probe_text = probe_bytes.decode("latin-1")
    stripped = probe_text.lstrip(" \t\r\n")
    lower_prefix = stripped[:16].lower()
    is_xml_v2 = lower_prefix.startswith("<?xml") or lower_prefix.startswith("<?ofx")

    if explicit_encoding is not None:
        return is_xml_v2, explicit_encoding

    if has_utf8_bom:
        return is_xml_v2, "utf-8-sig"

    if is_xml_v2:
        xml_enc_match = _XML_DECL_ENCODING_RE.search(stripped[:256])
        if xml_enc_match is not None:
            raw_enc = xml_enc_match.group(1).strip()
            mapped = _ENCODING_ALIASES.get(raw_enc.upper(), raw_enc)
            return True, _validate_encoding_name(mapped, use_config_error=False)
        return True, "utf-8-sig"

    # OFX 1.x header inspection up to <OFX
    ofx_match = _OFX_TAG_START_RE.search(probe_text)
    header_slice = probe_text[: ofx_match.start()] if ofx_match is not None else probe_text
    headers: dict[str, str] = {}
    for line in header_slice.splitlines():
        line_match = _HEADER_LINE_RE.match(line)
        if line_match is not None:
            headers[line_match.group(1).upper()] = line_match.group(2).strip().upper()

    encoding_hdr = headers.get("ENCODING", "")
    charset_hdr = headers.get("CHARSET", "")

    if encoding_hdr in {"UTF-8", "UTF8", "UTF_8", "UNICODE"}:
        return False, "utf-8-sig"
    if charset_hdr in _ENCODING_ALIASES:
        return False, _ENCODING_ALIASES[charset_hdr]
    if charset_hdr and charset_hdr != "NONE":
        return False, _validate_encoding_name(charset_hdr, use_config_error=False)
    if encoding_hdr and encoding_hdr not in {"USASCII", "ASCII", "NONE"}:
        mapped_hdr = _ENCODING_ALIASES.get(encoding_hdr, encoding_hdr)
        return False, _validate_encoding_name(mapped_hdr, use_config_error=False)

    # Default OFX 1.x charset when unspecified is Windows-1252.
    return False, "cp1252"


def _decode_ofx_bytes(
    raw_bytes: bytes,
    *,
    encoding: str,
    side: Side,
) -> str:
    try:
        text = raw_bytes.decode(encoding, errors="strict")
    except UnicodeError as exc:
        raise InputSecurityError(
            "OFX input could not be decoded strictly with the selected encoding",
            code="OFX_DECODE_ERROR",
            safe_context={"side": side.value, "encoding": encoding},
        ) from exc
    if "\x00" in text:
        raise InputSecurityError(
            "Decoded OFX text contains forbidden null character",
            code="OFX_UNSAFE_INPUT",
            safe_context={"side": side.value},
        )
    return text


def _is_allowed_xml_codepoint(codepoint: int) -> bool:
    if codepoint in (0x09, 0x0A, 0x0D):
        return True
    if 0x20 <= codepoint <= 0x7E:
        return True
    if 0xA0 <= codepoint <= 0xD7FF:
        return True
    if 0xE000 <= codepoint <= 0xFFFD:
        return True
    return 0x10000 <= codepoint <= 0x10FFFF


def _enforce_xml_security_barrier(text: str, *, side: Side) -> None:
    """Reject DTD/XXE declarations, unknown entities, and forbidden character references."""
    if _FORBIDDEN_DECL_RE.search(text) is not None or _UNSAFE_BANG_RE.search(text) is not None:
        raise InputSecurityError(
            "OFX input contains forbidden XML/DTD declaration",
            code="OFX_UNSAFE_XML",
            safe_context={"side": side.value, "reason": "forbidden_declaration"},
        )

    for match in _NAMED_ENTITY_RE.finditer(text):
        entity_name = match.group(1)
        if entity_name not in _ALLOWED_NAMED_ENTITIES:
            raise InputSecurityError(
                "OFX input contains disallowed named entity reference",
                code="OFX_UNSAFE_XML",
                safe_context={"side": side.value, "reason": "disallowed_entity"},
            )

    if _UNCLOSED_CHAR_REF_RE.search(text) is not None:
        raise InputSecurityError(
            "OFX input contains malformed numeric character reference",
            code="OFX_UNSAFE_XML",
            safe_context={"side": side.value, "reason": "malformed_char_ref"},
        )

    for match in _NUMERIC_CHAR_REF_RE.finditer(text):
        raw_ref = match.group(1)
        try:
            codepoint = (
                int(raw_ref[1:], 16) if raw_ref.startswith(("x", "X")) else int(raw_ref, 10)
            )
        except ValueError as exc:
            raise InputSecurityError(
                "OFX input contains invalid numeric character reference",
                code="OFX_UNSAFE_XML",
                safe_context={"side": side.value, "reason": "invalid_char_ref"},
            ) from exc
        if not _is_allowed_xml_codepoint(codepoint):
            raise InputSecurityError(
                "OFX input contains forbidden control or out-of-range character reference",
                code="OFX_UNSAFE_XML",
                safe_context={"side": side.value, "reason": "forbidden_char_ref"},
            )


def _unescape_safe_entities(text: str) -> str:
    """Unescape only the 5 standard XML entities and validated numeric character references."""
    if "&" not in text:
        return text

    def _replace_char_ref(match: re.Match[str]) -> str:
        raw_ref = match.group(1)
        codepoint = int(raw_ref[1:], 16) if raw_ref.startswith(("x", "X")) else int(raw_ref, 10)
        return chr(codepoint)

    def _replace_named(match: re.Match[str]) -> str:
        return _ALLOWED_NAMED_ENTITIES[match.group(1)]

    unescaped = _NUMERIC_CHAR_REF_RE.sub(_replace_char_ref, text)
    return _NAMED_ENTITY_RE.sub(_replace_named, unescaped)


def _strip_xml_namespace(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].upper()
    return tag.upper()


def _parse_ofx_xml_v2(
    text: str,
    *,
    side: Side,
    max_xml_depth: int,
    max_rows_per_side: int,
    max_field_chars: int,
) -> tuple[list[_RawOfxTransaction], list[str]]:
    """Parse OFX 2.x XML via streaming `expat` enforcing immediate depth and row caps."""
    parser = expat.ParserCreate("utf-8", "}")
    builder = _OfxDocumentBuilder(
        side=side,
        max_rows_per_side=max_rows_per_side,
        max_field_chars=max_field_chars,
    )

    stack: list[str] = []
    root_seen = False
    leaf_chunks: list[str] = []
    leaf_len = 0
    leaf_limit: int | None = None
    leaf_overflow_hasher: hashlib._Hash | None = None
    overflow_cap = max(max_field_chars, MAX_MONEY_INPUT_CHARS) + 4_096
    # Track active supported scalar elements so nested child tags are never silently ignored.
    active_header_scalar: tuple[int, str] | None = None
    active_txn_scalar: tuple[int, str] | None = None
    active_txn_scalar_had_child = False

    def _reject_unsafe_xml(*_args: object) -> int:
        raise InputSecurityError(
            "OFX input contains forbidden XML/DTD declaration",
            code="OFX_UNSAFE_XML",
            safe_context={"side": side.value, "reason": "forbidden_declaration"},
        )

    def _compute_leaf_limit(tag: str, parent: str) -> int | None:
        if builder.in_fi and parent == "FI":
            return max_field_chars
        if builder.in_account and parent in _ACCOUNT_CONTAINERS:
            return max_field_chars
        if builder.in_statement and parent in _STATEMENT_CONTAINERS and tag == "CURDEF":
            return max_field_chars
        if builder.in_txn:
            if parent in {"CURRENCY", "ORIGCURRENCY"}:
                return max_field_chars
            if parent == "STMTTRN" and tag not in _TXN_CHILD_CONTAINERS:
                return MAX_MONEY_INPUT_CHARS if tag == "TRNAMT" else max_field_chars
        return None

    def _classify_supported_scalar(tag: str, parent: str) -> tuple[str, str] | None:
        if builder.in_fi and parent == "FI" and tag in _FI_LEAF_TAGS:
            return ("header", tag)
        if builder.in_account and parent in _ACCOUNT_CONTAINERS and tag in _ACCOUNT_LEAF_TAGS:
            return ("header", tag)
        if builder.in_statement and parent in _STATEMENT_CONTAINERS and tag == "CURDEF":
            return ("header", "CURDEF")
        if builder.in_txn:
            if parent in {"CURRENCY", "ORIGCURRENCY"} and tag in _TXN_LEAF_TAGS:
                return ("txn", tag)
            if parent == "STMTTRN" and tag in _TXN_LEAF_TAGS:
                return ("txn", tag)
        return None

    def _on_start(name: str, _attrs: dict[str, str]) -> None:
        nonlocal root_seen, leaf_chunks, leaf_len, leaf_limit, leaf_overflow_hasher
        nonlocal active_header_scalar, active_txn_scalar, active_txn_scalar_had_child
        tag = _strip_xml_namespace(name)
        if not root_seen:
            root_seen = True
            if tag != "OFX":
                raise InputSecurityError(
                    "OFX 2.x XML root element must be <OFX>",
                    code="OFX_INVALID_STRUCTURE",
                    safe_context={"side": side.value},
                )
        parent = stack[-1] if stack else ""
        stack.append(tag)
        depth = len(stack)
        if depth > max_xml_depth:
            raise ResourceLimitError(
                "OFX XML nesting depth exceeds configured maximum",
                code="OFX_MAX_DEPTH_EXCEEDED",
                safe_context={"side": side.value, "max_xml_depth": max_xml_depth},
            )

        # Reject any nested element inside supported statement/header/account scalar fields.
        if active_header_scalar is not None and depth > active_header_scalar[0]:
            raise InputSecurityError(
                "Nested XML element inside scalar OFX statement or account field",
                code="OFX_MALFORMED_STRUCTURE",
                safe_context={"side": side.value, "field": active_header_scalar[1]},
            )

        # Flag nested element inside any supported <STMTTRN> scalar field (never ignore it).
        if active_txn_scalar is not None and depth > active_txn_scalar[0]:
            active_txn_scalar_had_child = True
            builder.mark_txn_malformed(active_txn_scalar[1])
            leaf_chunks = []
            leaf_len = 0
            leaf_limit = None
            leaf_overflow_hasher = None
            return

        builder.open_container(tag, parent)
        scalar_info = _classify_supported_scalar(tag, parent)
        if scalar_info is not None:
            scalar_kind, scalar_field = scalar_info
            if scalar_kind == "header":
                active_header_scalar = (depth, scalar_field)
            else:
                active_txn_scalar = (depth, scalar_field)
                active_txn_scalar_had_child = False

        leaf_chunks = []
        leaf_len = 0
        leaf_overflow_hasher = None
        leaf_limit = _compute_leaf_limit(tag, parent)

    def _on_char_data(data: str) -> None:
        nonlocal leaf_len, leaf_overflow_hasher
        if leaf_limit is None:
            return
        if leaf_overflow_hasher is not None:
            leaf_overflow_hasher.update(data.encode("utf-8"))
            return
        leaf_len += len(data)
        if leaf_len > overflow_cap:
            hasher = hashlib.sha256()
            for chunk in leaf_chunks:
                hasher.update(chunk.encode("utf-8"))
            hasher.update(data.encode("utf-8"))
            leaf_chunks.clear()
            leaf_overflow_hasher = hasher
        else:
            leaf_chunks.append(data)

    def _on_end(name: str) -> None:
        nonlocal leaf_chunks, leaf_len, leaf_limit, leaf_overflow_hasher
        nonlocal active_header_scalar, active_txn_scalar, active_txn_scalar_had_child
        tag = _strip_xml_namespace(name)
        depth = len(stack)
        parent = stack[-2] if depth >= 2 else ""

        if active_txn_scalar is not None and depth > active_txn_scalar[0]:
            if stack:
                stack.pop()
            leaf_chunks = []
            leaf_len = 0
            leaf_limit = None
            leaf_overflow_hasher = None
            return

        if active_txn_scalar is not None and depth == active_txn_scalar[0]:
            had_child = active_txn_scalar_had_child
            active_txn_scalar = None
            active_txn_scalar_had_child = False
            if not had_child and leaf_limit is not None:
                if leaf_overflow_hasher is not None:
                    builder.record_leaf(
                        tag,
                        parent,
                        "",
                        overflow_digest=leaf_overflow_hasher.hexdigest(),
                    )
                else:
                    builder.record_leaf(tag, parent, "".join(leaf_chunks).strip())
            builder.close_container(tag)
            if stack:
                stack.pop()
            leaf_chunks = []
            leaf_len = 0
            leaf_limit = None
            leaf_overflow_hasher = None
            return

        if active_header_scalar is not None and depth == active_header_scalar[0]:
            active_header_scalar = None

        if leaf_limit is not None:
            if leaf_overflow_hasher is not None:
                builder.record_leaf(
                    tag,
                    parent,
                    "",
                    overflow_digest=leaf_overflow_hasher.hexdigest(),
                )
            else:
                builder.record_leaf(tag, parent, "".join(leaf_chunks).strip())

        builder.close_container(tag)
        if stack:
            stack.pop()
        leaf_chunks = []
        leaf_len = 0
        leaf_limit = None
        leaf_overflow_hasher = None

    parser.StartElementHandler = _on_start
    parser.CharacterDataHandler = _on_char_data
    parser.EndElementHandler = _on_end
    parser.StartDoctypeDeclHandler = _reject_unsafe_xml
    parser.EntityDeclHandler = _reject_unsafe_xml
    parser.UnparsedEntityDeclHandler = _reject_unsafe_xml
    parser.ExternalEntityRefHandler = _reject_unsafe_xml

    try:
        for offset in range(0, len(text), _XML_FEED_CHUNK_CHARS):
            parser.Parse(text[offset : offset + _XML_FEED_CHUNK_CHARS], False)
        parser.Parse("", True)
    except LastroError:
        raise
    except expat.ExpatError as exc:
        if builder.in_txn or builder.in_statement or builder.in_account or builder.in_fi:
            raise InputSecurityError(
                "Malformed or unclosed OFX 2.x XML structure",
                code="OFX_MALFORMED_STRUCTURE",
                safe_context={"side": side.value},
            ) from exc
        raise InputSecurityError(
            "Malformed OFX 2.x XML syntax",
            code="OFX_MALFORMED_XML",
            safe_context={"side": side.value},
        ) from exc

    if not root_seen:
        raise InputSecurityError(
            "OFX 2.x XML document is missing root <OFX> element",
            code="OFX_INVALID_STRUCTURE",
            safe_context={"side": side.value},
        )

    return builder.finalize()


def _iter_sgml_tokens(
    body: str,
    *,
    side: Side,
) -> Iterator[tuple[str, str]]:
    """Yield `('open', TAG)`, `('close', TAG)`, `('selfclose', TAG)`, or `('text', value)`."""
    pos = 0
    length = len(body)
    while pos < length:
        lt_idx = body.find("<", pos)
        if lt_idx == -1:
            tail = body[pos:]
            if tail:
                yield ("text", tail)
            break

        if lt_idx > pos:
            yield ("text", body[pos:lt_idx])

        # Skip SGML comments <!-- ... -->
        if body.startswith("<!--", lt_idx):
            end_comment = body.find("-->", lt_idx + 4)
            if end_comment == -1:
                raise InputSecurityError(
                    "Unterminated comment in OFX 1.x SGML",
                    code="OFX_MALFORMED_SGML",
                    safe_context={"side": side.value},
                )
            pos = end_comment + 3
            continue

        # Support CDATA sections safely if present
        if body.startswith("<![CDATA[", lt_idx):
            end_cdata = body.find("]]>", lt_idx + 9)
            if end_cdata == -1:
                raise InputSecurityError(
                    "Unterminated CDATA section in OFX 1.x SGML",
                    code="OFX_MALFORMED_SGML",
                    safe_context={"side": side.value},
                )
            yield ("text", body[lt_idx + 9 : end_cdata])
            pos = end_cdata + 3
            continue

        tag_match = _SGML_TAG_RE.match(body, lt_idx)
        if tag_match is None:
            raise InputSecurityError(
                "Malformed SGML tag syntax in OFX 1.x input",
                code="OFX_MALFORMED_SGML",
                safe_context={"side": side.value},
            )

        is_close, raw_name, is_self_close = tag_match.groups()
        if is_close and is_self_close:
            raise InputSecurityError(
                "Malformed closing SGML tag in OFX 1.x input",
                code="OFX_MALFORMED_SGML",
                safe_context={"side": side.value},
            )
        tag_name = raw_name.upper()
        if is_close:
            yield ("close", tag_name)
        elif is_self_close:
            yield ("selfclose", tag_name)
        else:
            yield ("open", tag_name)
        pos = tag_match.end()


def _parse_ofx_sgml_v1(
    text: str,
    *,
    side: Side,
    max_xml_depth: int,
    max_rows_per_side: int,
    max_field_chars: int,
) -> tuple[list[_RawOfxTransaction], list[str]]:
    """Parse OFX 1.x SGML incrementally with header validation, strict structure, and caps."""
    ofx_match = _OFX_TAG_START_RE.search(text)
    if ofx_match is None:
        raise InputSecurityError(
            "OFX 1.x input is missing <OFX> root block",
            code="OFX_INVALID_STRUCTURE",
            safe_context={"side": side.value},
        )

    header_part = text[: ofx_match.start()]
    for raw_line in header_part.splitlines():
        stripped_line = raw_line.strip()
        if not stripped_line:
            continue
        if _HEADER_LINE_RE.match(stripped_line) is None:
            raise InputSecurityError(
                "Malformed OFX 1.x header line before <OFX>",
                code="OFX_INVALID_STRUCTURE",
                safe_context={"side": side.value},
            )

    body = text[ofx_match.start() :]
    stream = _TokenStream(_iter_sgml_tokens(body, side=side))
    builder = _OfxDocumentBuilder(
        side=side,
        max_rows_per_side=max_rows_per_side,
        max_field_chars=max_field_chars,
    )

    stack: list[str] = []

    def _is_known_leaf(tag: str, parent: str) -> bool:
        if builder.in_txn and parent in {"STMTTRN", "CURRENCY", "ORIGCURRENCY"}:
            return tag in _TXN_LEAF_TAGS
        if builder.in_account and parent in _ACCOUNT_CONTAINERS:
            return tag in _ACCOUNT_LEAF_TAGS
        if builder.in_fi and parent == "FI":
            return tag in _FI_LEAF_TAGS
        if builder.in_statement and parent in _STATEMENT_CONTAINERS:
            return tag in _STATEMENT_LEAF_TAGS
        return False

    while True:
        token = stream.pop()
        if token is None:
            break
        kind, value = token

        if kind == "text":
            if value.strip():
                if not stack:
                    raise InputSecurityError(
                        "Unexpected text outside <OFX> root block",
                        code="OFX_INVALID_STRUCTURE",
                        safe_context={"side": side.value},
                    )
                if stack[-1] == "STMTTRN":
                    raise InputSecurityError(
                        "Unexpected stray text directly inside <STMTTRN> container",
                        code="OFX_MALFORMED_STRUCTURE",
                        safe_context={"side": side.value},
                    )
            continue

        if kind == "selfclose":
            tag = value
            if len(stack) + 1 > max_xml_depth:
                raise ResourceLimitError(
                    "OFX SGML nesting depth exceeds configured maximum",
                    code="OFX_MAX_DEPTH_EXCEEDED",
                    safe_context={"side": side.value, "max_xml_depth": max_xml_depth},
                )
            parent = stack[-1] if stack else ""
            if tag == "STMTTRN":
                builder.record_empty_selfclose_txn()
            elif tag in _STRUCTURAL_CONTAINERS:
                builder.open_container(tag, parent)
                builder.close_container(tag)
            else:
                builder.record_leaf(tag, parent, "")
            continue

        if kind == "open":
            tag = value
            if len(stack) + 1 > max_xml_depth:
                raise ResourceLimitError(
                    "OFX SGML nesting depth exceeds configured maximum",
                    code="OFX_MAX_DEPTH_EXCEEDED",
                    safe_context={"side": side.value, "max_xml_depth": max_xml_depth},
                )

            parent = stack[-1] if stack else ""

            # Structural containers (e.g. <STMTTRN>, <STMTRS>, <BANKACCTFROM>, <CURRENCY>)
            # are never treated as empty leaves and check row/nesting limits immediately
            # before peeking ahead.
            if tag in _STRUCTURAL_CONTAINERS:
                builder.open_container(tag, parent)
                stack.append(tag)
                continue

            # Look ahead (bounded to 2 tokens) to determine whether this open tag is a leaf
            # or a generic container.
            next_tok = stream.peek(0)
            next_kind, next_val = next_tok if next_tok is not None else ("", "")

            if next_kind == "text" and next_val.strip():
                stream.pop()
                builder.record_leaf(tag, parent, _unescape_safe_entities(next_val.strip()))
                if stream.peek(0) == ("close", tag):
                    stream.pop()
                continue

            # Empty leaf closed immediately: <TAG></TAG> or <TAG>   </TAG>
            if next_kind == "close" and next_val == tag:
                stream.pop()
                builder.record_leaf(tag, parent, "")
                continue
            if (
                next_kind == "text"
                and not next_val.strip()
                and stream.peek(1) == ("close", tag)
            ):
                stream.pop()
                stream.pop()
                builder.record_leaf(tag, parent, "")
                continue

            # Known OFX leaf tag left empty without closing tag (common in BR bank exports).
            if _is_known_leaf(tag, parent):
                builder.record_leaf(tag, parent, "")
                continue

            # Generic container tag: push onto stack.
            builder.open_container(tag, parent)
            stack.append(tag)
            continue

        # kind == "close"
        close_tag = value
        if close_tag not in stack:
            raise InputSecurityError(
                "Unmatched closing tag in OFX 1.x SGML",
                code="OFX_MALFORMED_STRUCTURE",
                safe_context={"side": side.value},
            )

        while stack:
            popped = stack.pop()
            if popped != close_tag and popped in _STRICT_CLOSE_CONTAINERS:
                raise InputSecurityError(
                    "Unclosed OFX container block before parent closing tag",
                    code="OFX_MALFORMED_STRUCTURE",
                    safe_context={"side": side.value},
                )
            builder.close_container(popped)
            if popped == close_tag:
                break

    if stack:
        raise InputSecurityError(
            "Unclosed container tag in OFX 1.x SGML",
            code="OFX_MALFORMED_STRUCTURE",
            safe_context={"side": side.value},
        )

    return builder.finalize()


def _parse_iso_currency(raw: str) -> CurrencyCode:
    if _CONTROL_CHAR_RE.search(raw) is not None:
        raise InputSecurityError(
            "Currency code contains forbidden control characters",
            code="INVALID_CURRENCY",
        )
    cleaned = raw.strip()
    if len(cleaned) != 3 or not cleaned.isascii() or not cleaned.isalpha():
        raise InputSecurityError(
            "OFX currency code is not a valid 3-letter ISO 4217 code",
            code="INVALID_CURRENCY",
        )
    return CurrencyCode(cleaned.upper())


def _parse_ofx_offset(raw_offset: str) -> timezone:
    cleaned = raw_offset.strip()
    hm_match = _OFX_OFFSET_HM_RE.match(cleaned)
    if hm_match is not None:
        sign_s, hours_s, minutes_s = hm_match.groups()
        hours = int(hours_s)
        minutes = int(minutes_s)
        if hours > 23 or minutes > 59:
            raise InputSecurityError(
                "OFX timestamp timezone offset is out of valid range",
                code="INVALID_DATE_FORMAT",
            )
        delta = timedelta(hours=hours, minutes=minutes)
        return timezone(-delta if sign_s == "-" else delta)

    dec_match = _OFX_OFFSET_DEC_RE.match(cleaned)
    if dec_match is not None:
        sign_s, hours_s, frac_s = dec_match.groups()
        hours = int(hours_s)
        minutes = 0
        if frac_s is not None:
            exact_minutes = Decimal(f"0.{frac_s}") * Decimal(60)
            if exact_minutes != exact_minutes.to_integral_value():
                raise InputSecurityError(
                    "OFX timestamp fractional timezone offset is not whole minutes",
                    code="INVALID_DATE_FORMAT",
                )
            minutes = int(exact_minutes)
        if hours > 23 or minutes > 59 or (hours == 23 and minutes > 59):
            raise InputSecurityError(
                "OFX timestamp timezone offset is out of valid range",
                code="INVALID_DATE_FORMAT",
            )
        delta = timedelta(hours=hours, minutes=minutes)
        return timezone(-delta if sign_s == "-" else delta)

    raise InputSecurityError(
        "Malformed timezone offset in OFX timestamp",
        code="INVALID_DATE_FORMAT",
    )


def _parse_ofx_date(raw: str, *, timezone_name: str) -> date:
    """Parse an OFX date/timestamp deterministically without relying on OS timezone or tzdata."""
    if _CONTROL_CHAR_RE.search(raw) is not None:
        raise InputSecurityError(
            "OFX date contains forbidden control characters",
            code="CONTROL_CHAR_IN_DATE",
        )
    cleaned = unicodedata.normalize("NFKC", raw).strip()
    if not cleaned:
        raise InputSecurityError("OFX date is empty", code="EMPTY_DATE")

    match = _OFX_DATE_RE.match(cleaned)
    if match is None:
        raise InputSecurityError(
            "OFX date does not match valid YYYYMMDD[HHMM[SS[.XXX]]][offset] format",
            code="INVALID_DATE_FORMAT",
        )

    year = int(match.group("year"))
    month = int(match.group("month"))
    day = int(match.group("day"))
    hour_s = match.group("hour")
    minute_s = match.group("minute")
    second_s = match.group("second")
    frac_s = match.group("frac")
    offset_s = match.group("offset")

    # Pure YYYYMMDD date (or YYYYMMDD with optional offset but no clock component):
    # validate calendar date directly without requiring tzdata.
    if hour_s is None:
        if offset_s is not None:
            _parse_ofx_offset(offset_s)
        try:
            return date(year, month, day)
        except ValueError as exc:
            raise InputSecurityError(
                "OFX date is not a valid calendar date",
                code="INVALID_DATE_VALUE",
            ) from exc

    hour = int(hour_s)
    minute = int(minute_s)
    second = int(second_s) if second_s is not None else 0
    microsecond = int((frac_s + "000000")[:6]) if frac_s is not None else 0

    if offset_s is None:
        try:
            dt_naive = datetime(year, month, day, hour, minute, second, microsecond)
        except ValueError as exc:
            raise InputSecurityError(
                "OFX timestamp contains invalid calendar date or clock time",
                code="INVALID_DATE_VALUE",
            ) from exc
        return dt_naive.date()

    source_tz = _parse_ofx_offset(offset_s)
    try:
        dt_aware = datetime(year, month, day, hour, minute, second, microsecond, tzinfo=source_tz)
    except ValueError as exc:
        raise InputSecurityError(
            "OFX timestamp contains invalid calendar date or clock time",
            code="INVALID_DATE_VALUE",
        ) from exc

    target_tz = resolve_timezone(timezone_name)
    return dt_aware.astimezone(target_tz).date()


def _combine_description(raw_name: str | None, raw_memo: str | None) -> tuple[str, str | None]:
    norm_name = normalize_description(raw_name) if raw_name else ""
    norm_memo = normalize_description(raw_memo) if raw_memo else ""

    counterparty: str | None = norm_name or None

    if norm_name and norm_memo:
        if norm_name == norm_memo or norm_memo in norm_name:
            return norm_name, counterparty
        if norm_name in norm_memo:
            return norm_memo, counterparty
        return f"{norm_name} {norm_memo}", counterparty
    if norm_name:
        return norm_name, counterparty
    if norm_memo:
        return norm_memo, counterparty
    return "", None


class OfxRecordLoader:
    """Defensive OFX 1.x (SGML) / OFX 2.x (XML) loader adhering to `RecordLoader`."""

    def __init__(
        self,
        options: OfxLoadOptions | None = None,
        *,
        normalizer: RecordNormalizer | None = None,
    ) -> None:
        resolved_options = OfxLoadOptions() if options is None else options
        if not isinstance(resolved_options, OfxLoadOptions):
            raise ConfigurationError("options must be an OfxLoadOptions instance")
        self._options = resolved_options
        self._normalizer: RecordNormalizer = (
            DefaultRecordNormalizer() if normalizer is None else normalizer
        )

    @property
    def options(self) -> OfxLoadOptions:
        return self._options

    def load(
        self,
        source: Path,
        *,
        side: Side,
        config: ReconciliationConfig,
    ) -> LoadOutput:
        """Read, validate, and normalize OFX records obeying security and resource caps."""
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
                "OFX source file does not exist",
                code="SOURCE_NOT_FOUND",
                safe_context={"side": side.value},
            )
        if resolved_path.is_dir():
            raise InputSecurityError(
                "OFX source path points to a directory",
                code="SOURCE_IS_DIRECTORY",
                safe_context={"side": side.value},
            )

        raw_bytes, source_sha256 = _stream_read_and_hash_ofx(
            resolved_path,
            max_file_bytes=config.budgets.max_file_bytes,
            side=side,
        )
        source_name = resolved_path.name

        is_xml_v2, chosen_encoding = _detect_format_and_encoding(
            raw_bytes,
            explicit_encoding=self._options.encoding,
        )
        decoded_text = _decode_ofx_bytes(raw_bytes, encoding=chosen_encoding, side=side)

        # Mandatory pre-parse barrier against XXE, DTD, Billion Laughs, and unsafe entities.
        _enforce_xml_security_barrier(decoded_text, side=side)

        if is_xml_v2:
            raw_txns, seen_curdefs = _parse_ofx_xml_v2(
                decoded_text,
                side=side,
                max_xml_depth=config.budgets.max_xml_depth,
                max_rows_per_side=config.budgets.max_rows_per_side,
                max_field_chars=self._options.max_field_chars,
            )
        else:
            raw_txns, seen_curdefs = _parse_ofx_sgml_v1(
                decoded_text,
                side=side,
                max_xml_depth=config.budgets.max_xml_depth,
                max_rows_per_side=config.budgets.max_rows_per_side,
                max_field_chars=self._options.max_field_chars,
            )

        # If statement has no transactions, still validate any declared <CURDEF> in strict mode.
        if not raw_txns and self._options.strict:
            for raw_curdef in seen_curdefs:
                if raw_curdef.strip():
                    _parse_iso_currency(raw_curdef)

        records: list[CanonicalRecord] = []
        quarantined: list[QuarantineRecord] = []
        occurrence_counts: dict[str, int] = {}

        for raw_txn in raw_txns:
            fingerprint_payload: dict[str, str] = dict(raw_txn.fields)
            fingerprint_payload["_ACCOUNT_SCOPE"] = raw_txn.account_scope
            if raw_txn.block_curdef is not None:
                fingerprint_payload["_CURDEF"] = raw_txn.block_curdef
            if raw_txn.txn_cursym is not None:
                fingerprint_payload["_CURSYM"] = raw_txn.txn_cursym
            if raw_txn.malformed_field is not None:
                fingerprint_payload["_MALFORMED_FIELD"] = raw_txn.malformed_field
            if raw_txn.duplicate_field is not None:
                fingerprint_payload["_DUPLICATE_FIELD"] = raw_txn.duplicate_field
            raw_fingerprint = build_raw_fingerprint(fingerprint_payload)

            try:
                record = self._build_canonical_record(
                    raw_txn=raw_txn,
                    side=side,
                    source_name=source_name,
                    raw_fingerprint=raw_fingerprint,
                    occurrence_counts=occurrence_counts,
                )
            except _TxnParseFailure as failure:
                if self._options.strict:
                    context: dict[str, str | int | bool] = {
                        "side": side.value,
                        "row_number": raw_txn.txn_index,
                        "error_code": failure.error_code,
                    }
                    if failure.field_name is not None:
                        context["field"] = failure.field_name
                    if failure.is_currency_mismatch:
                        if failure.expected_currency is not None:
                            context["expected_currency"] = failure.expected_currency
                        if failure.actual_currency is not None:
                            context["actual_currency"] = failure.actual_currency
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
                        row_number=raw_txn.txn_index,
                        error_code=failure.error_code,
                        field_name=failure.field_name,
                        raw_fingerprint_sha256=raw_fingerprint,
                    )
                )
                continue

            normalized = self._normalizer.normalize(record, config=config)
            records.append(normalized)

        return LoadOutput(
            records=tuple(records),
            quarantined=tuple(quarantined),
            source_sha256=source_sha256,
            source_name=source_name,
        )

    def _resolve_transaction_currency(self, raw_txn: _RawOfxTransaction) -> CurrencyCode:
        block_currency: CurrencyCode | None = None
        if raw_txn.block_curdef is not None and raw_txn.block_curdef.strip():
            try:
                block_currency = _parse_iso_currency(raw_txn.block_curdef)
            except InputSecurityError as exc:
                raise _TxnParseFailure(
                    error_code=exc.code,
                    field_name="CURDEF",
                    message="Invalid currency code in OFX statement CURDEF",
                ) from exc

        txn_currency: CurrencyCode | None = None
        if raw_txn.txn_cursym is not None and raw_txn.txn_cursym.strip():
            try:
                txn_currency = _parse_iso_currency(raw_txn.txn_cursym)
            except InputSecurityError as exc:
                raise _TxnParseFailure(
                    error_code=exc.code,
                    field_name="CURSYM",
                    message="Invalid currency code in OFX transaction CURSYM",
                ) from exc

        if block_currency is not None and txn_currency is not None:
            if block_currency != txn_currency:
                raise _TxnParseFailure(
                    error_code="OFX_CURRENCY_MISMATCH",
                    field_name="CURSYM",
                    message="Transaction CURSYM conflicts with statement CURDEF",
                    is_currency_mismatch=True,
                    expected_currency=block_currency.code,
                    actual_currency=txn_currency.code,
                )
            return block_currency

        if txn_currency is not None:
            return txn_currency
        if block_currency is not None:
            return block_currency
        if self._options.default_currency is not None:
            return self._options.default_currency

        raise _TxnParseFailure(
            error_code="MISSING_CURRENCY",
            field_name="CURDEF",
            message="OFX transaction has no CURDEF/CURSYM and no default_currency configured",
        )

    def _build_canonical_record(
        self,
        *,
        raw_txn: _RawOfxTransaction,
        side: Side,
        source_name: str,
        raw_fingerprint: str,
        occurrence_counts: dict[str, int],
    ) -> CanonicalRecord:
        if raw_txn.malformed_field is not None:
            raise _TxnParseFailure(
                error_code="OFX_MALFORMED_STRUCTURE",
                field_name=raw_txn.malformed_field,
                message="OFX transaction contains nested element inside scalar field",
            )

        if raw_txn.duplicate_field is not None:
            raise _TxnParseFailure(
                error_code="OFX_DUPLICATE_FIELD",
                field_name=raw_txn.duplicate_field,
                message="OFX transaction contains duplicate field",
            )

        if raw_txn.exceeded_field is not None:
            if raw_txn.exceeded_is_amount:
                raise _TxnParseFailure(
                    error_code="AMOUNT_OUT_OF_RANGE",
                    field_name="TRNAMT",
                    message="OFX TRNAMT exceeds maximum allowed input length",
                )
            raise _TxnParseFailure(
                error_code="FIELD_LENGTH_EXCEEDED",
                field_name=raw_txn.exceeded_field,
                message="OFX transaction field exceeds maximum allowed length",
            )

        fields = raw_txn.fields

        # 1. Check presence of required transaction fields (<TRNAMT>, <DTPOSTED>)
        raw_amount = fields.get("TRNAMT")
        if raw_amount is None or not raw_amount.strip():
            raise _TxnParseFailure(
                error_code="OFX_MISSING_REQUIRED_FIELD",
                field_name="TRNAMT",
                message="OFX transaction is missing required TRNAMT field",
            )

        raw_dtposted = fields.get("DTPOSTED")
        if raw_dtposted is None or not raw_dtposted.strip():
            raise _TxnParseFailure(
                error_code="OFX_MISSING_REQUIRED_FIELD",
                field_name="DTPOSTED",
                message="OFX transaction is missing required DTPOSTED field",
            )

        currency = self._resolve_transaction_currency(raw_txn)

        try:
            money = parse_money(
                raw_amount,
                currency=currency,
                convention=DecimalConvention.AUTO,
                allow_currency_symbol=False,
                allow_dc_markers=False,
            )
        except CurrencyMismatchError as exc:
            raise _TxnParseFailure(
                error_code=exc.code,
                field_name="TRNAMT",
                message="OFX transaction amount currency conflicts with statement currency",
                is_currency_mismatch=True,
                expected_currency=currency.code,
            ) from exc
        except InputSecurityError as exc:
            raise _TxnParseFailure(
                error_code=exc.code,
                field_name="TRNAMT",
                message="Invalid monetary amount in OFX transaction",
            ) from exc

        # 2. Booking date (<DTPOSTED> required)
        try:
            booking_date = _parse_ofx_date(
                raw_dtposted,
                timezone_name=self._options.timezone_name,
            )
        except InputSecurityError as exc:
            raise _TxnParseFailure(
                error_code=exc.code,
                field_name="DTPOSTED",
                message="Invalid DTPOSTED date in OFX transaction",
            ) from exc

        # 3. Optional value date (<DTUSER> preferred, fallback <DTAVAIL>)
        value_date: date | None = None
        value_field_name: str | None = None
        raw_value_date: str | None = None
        if fields.get("DTUSER", "").strip():
            value_field_name = "DTUSER"
            raw_value_date = fields["DTUSER"]
        elif fields.get("DTAVAIL", "").strip():
            value_field_name = "DTAVAIL"
            raw_value_date = fields["DTAVAIL"]

        if raw_value_date is not None:
            try:
                value_date = _parse_ofx_date(
                    raw_value_date,
                    timezone_name=self._options.timezone_name,
                )
            except InputSecurityError as exc:
                raise _TxnParseFailure(
                    error_code=exc.code,
                    field_name=value_field_name,
                    message="Invalid optional value date in OFX transaction",
                ) from exc

        # 4. Description, counterparty, and account-scoped opaque strong key
        description_normalized, counterparty = _combine_description(
            fields.get("NAME"),
            fields.get("MEMO"),
        )

        strong_key: str | None = None
        if (
            self._options.use_fitid_as_strong_key
            and raw_txn.has_account_scope
            and raw_txn.fitid_is_unique_in_statement
        ):
            normalized_fitid = normalize_optional_identifier(fields.get("FITID"))
            if normalized_fitid is not None and not _is_placeholder_fitid(normalized_fitid):
                fitid_digest = hashlib.sha256(normalized_fitid.encode("utf-8")).hexdigest()[:20]
                strong_key = f"ofx:{raw_txn.account_scope}:{fitid_digest}"

        # 5. Deterministic, account-scoped, PII-free, permutation-invariant record_id
        effective_namespace = (
            f"{self._options.batch_namespace}|ofx:{raw_txn.account_scope}"
            if self._options.batch_namespace
            else f"ofx:{raw_txn.account_scope}"
        )
        content_key = build_canonical_content_key(
            side=side,
            money=money,
            booking_date=booking_date,
            batch_namespace=effective_namespace,
            value_date=value_date,
            description_normalized=description_normalized,
            strong_key=strong_key,
            counterparty=counterparty,
            tags=(),
        )
        occurrence = occurrence_counts.get(content_key, 0) + 1
        occurrence_counts[content_key] = occurrence
        record_id = build_record_id(
            side=side,
            money=money,
            booking_date=booking_date,
            occurrence=occurrence,
            batch_namespace=effective_namespace,
            value_date=value_date,
            description_normalized=description_normalized,
            strong_key=strong_key,
            counterparty=counterparty,
            tags=(),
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
                row_number=raw_txn.txn_index,
                raw_fingerprint_sha256=raw_fingerprint,
            ),
            tags=(),
        )


__all__ = [
    "OfxLoadOptions",
    "OfxRecordLoader",
]
