"""Hardened loopback-only stdlib HTTP server for the Lastro local web app (`lastro ui`)."""

from __future__ import annotations

import atexit
import codecs
import hmac
import json
import re
import secrets
import socket
import tempfile
import threading
import webbrowser
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import NoReturn
from urllib.parse import parse_qs, unquote, urlsplit

from lastro import __version__
from lastro.domain._validation import is_strict_int
from lastro.domain.config import (
    CalendarMode,
    DateWindowPolicy,
    ReconciliationConfig,
    ResourceBudgets,
    TolerancePolicy,
)
from lastro.domain.decisions import (
    AmbiguousCase,
    AmountExplanation,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    ReconciliationResult,
    UnmatchedRecord,
)
from lastro.domain.errors import (
    ConfigurationError,
    CurrencyMismatchError,
    InputSecurityError,
    InvariantViolationError,
    LastroError,
    ResourceLimitError,
)
from lastro.domain.holidays import SUPPORTED_HOLIDAY_PRESETS
from lastro.domain.money import CurrencyCode, FeeCalculationOrder, FeeRule, RoundingMode
from lastro.domain.overrides import (
    ManualAcknowledgeOverride,
    ManualConfirmOverride,
    ManualDecisions,
)
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side
from lastro.engine.exact import exact_pipeline
from lastro.engine.global_pipeline import global_pipeline
from lastro.engine.pairwise import PairwiseCostPolicy
from lastro.engine.pipeline import ReconciliationPipeline
from lastro.io.config_loader import RunFileConfig, SideFileConfig, load_run_config
from lastro.io.csv_exporter import CsvExportOptions, CsvResultExporter
from lastro.io.csv_loader import CsvColumnMapping, CsvLoadOptions, CsvRecordLoader
from lastro.io.decisions_loader import load_manual_decisions
from lastro.io.html_exporter import (
    HtmlExportOptions,
    HtmlResultExporter,
    _compute_financial_summary,
    format_amount_equation,
    format_minor_currency,
    format_signed_minor_currency,
)
from lastro.io.inspector import SourceInspection, inspect_source
from lastro.io.json_exporter import JsonValue
from lastro.io.normalizer import DateFormatMode, DecimalConvention, normalize_description
from lastro.io.ofx_loader import OfxLoadOptions, OfxRecordLoader
from lastro.io.xlsx_loader import XlsxLoadOptions, XlsxRecordLoader
from lastro.ports.ingestion import LoadOutput
from lastro.security.paths import atomic_write_bytes
from lastro.security.redaction import redact_text
from lastro.ui.assets import (
    load_app_css,
    load_app_ico,
    load_app_js,
    load_app_svg,
    render_index_html,
)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MiB
_DEFAULT_MAX_API_JSON_BYTES = 5 * 1024 * 1024  # 5 MiB
_READ_CHUNK_BYTES = 65_536

_GLOBAL_ALLOWED_EXTENSIONS: frozenset[str] = frozenset(
    {".csv", ".ofx", ".xlsx", ".json", ".toml"}
)
_SLOT_ALLOWED_EXTENSIONS: dict[str, frozenset[str]] = {
    "left": frozenset({".csv", ".ofx", ".xlsx"}),
    "right": frozenset({".csv", ".ofx", ".xlsx"}),
    "config": frozenset({".toml"}),
    "decisions": frozenset({".json"}),
}

_CSP_HEADER = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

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
_CARDINALITY_LABELS: dict[MatchCardinality, str] = {
    MatchCardinality.ONE_TO_ONE: "1:1",
    MatchCardinality.MANY_TO_ONE: "N:1",
    MatchCardinality.ONE_TO_MANY: "1:N",
}
_ALLOWED_CSV_DELIMITERS: frozenset[str] = frozenset({";", ",", "\t"})
_ALLOWED_INPUT_DELIMITERS: frozenset[str] = frozenset({";", ",", "\t", "|"})

_UI_PRESET_IDS: tuple[str, ...] = ("auto", "bradesco", "inter", "stone", "stripe")


def _build_preset_configs() -> dict[str, dict[str, JsonValue]]:
    """Return canonical preset defaults aligned with `lastro init --preset`."""
    return {
        "auto": {
            "currency": "BRL",
            "timezone": "America/Sao_Paulo",
            "days_before": 0,
            "days_after": 2,
            "calendar_mode": "business",
            "holidays_preset": "br_national",
            "holidays": [],
            "fee_order": "before_sum",
            "rounding": "half_up",
            "fee_rules": [],
            "description_weight": 0,
            "permissive": False,
            "no_ofx_fitid_key": False,
            "allow_naive_timestamps": False,
            "csv_delimiter": ";",
            "left": {},
            "right": {},
        },
        "bradesco": {
            "currency": "BRL",
            "timezone": "America/Sao_Paulo",
            "days_before": 1,
            "days_after": 3,
            "calendar_mode": "business",
            "holidays_preset": "br_national",
            "holidays": [],
            "fee_order": "before_sum",
            "rounding": "half_up",
            "fee_rules": [],
            "description_weight": 0,
            "permissive": False,
            "no_ofx_fitid_key": False,
            "allow_naive_timestamps": False,
            "csv_delimiter": ";",
            "left": {
                "format": "auto",
                "date_format": "br",
                "decimal_convention": "br",
                "date_col": "Data",
                "amount_mode": "single",
                "amount_col": "Valor",
                "desc_col": "Descricao",
            },
            "right": {
                "format": "csv",
                "encoding": "cp1252",
                "delimiter": ";",
                "skip_rows": 1,
                "date_format": "br",
                "decimal_convention": "br",
                "date_col": "Data",
                "amount_mode": "credit_debit",
                "credit_col": "Credito",
                "debit_col": "Debito",
                "desc_col": "Historico",
                "ignore_description_patterns": ["saldo anterior", "total"],
            },
        },
        "inter": {
            "currency": "BRL",
            "timezone": "America/Sao_Paulo",
            "days_before": 1,
            "days_after": 3,
            "calendar_mode": "business",
            "holidays_preset": "br_national",
            "holidays": [],
            "fee_order": "before_sum",
            "rounding": "half_up",
            "fee_rules": [],
            "description_weight": 0,
            "permissive": False,
            "no_ofx_fitid_key": False,
            "allow_naive_timestamps": False,
            "csv_delimiter": ";",
            "left": {
                "format": "auto",
                "date_format": "br",
                "decimal_convention": "br",
                "date_col": "Data",
                "amount_mode": "single",
                "amount_col": "Valor",
                "desc_col": "Descricao",
            },
            "right": {
                "format": "csv",
                "encoding": "utf-8-sig",
                "delimiter": ";",
                "skip_rows": 4,
                "date_format": "br",
                "decimal_convention": "br",
                "date_col": "Data Lançamento",
                "amount_mode": "single",
                "amount_col": "Valor",
                "desc_col": "Descrição",
                "ignore_description_patterns": ["saldo anterior", "saldo do dia"],
            },
        },
        "stone": {
            "currency": "BRL",
            "timezone": "America/Sao_Paulo",
            "days_before": 0,
            "days_after": 3,
            "calendar_mode": "business",
            "holidays_preset": "br_national",
            "holidays": [],
            "fee_order": "before_sum",
            "rounding": "half_up",
            "fee_rules": [
                {"name": "mdr_debito", "rate_bps": 149, "fixed_minor": 0},
                {"name": "mdr_credito", "rate_bps": 279, "fixed_minor": 0},
            ],
            "description_weight": 0,
            "permissive": False,
            "no_ofx_fitid_key": False,
            "allow_naive_timestamps": False,
            "csv_delimiter": ";",
            "left": {
                "format": "auto",
                "date_format": "br",
                "decimal_convention": "br",
                "date_col": "Data da Venda",
                "amount_mode": "single",
                "amount_col": "Valor Bruto",
                "desc_col": "Bandeira",
            },
            "right": {
                "format": "auto",
                "date_format": "br",
                "decimal_convention": "br",
                "date_col": "Data",
                "amount_mode": "single",
                "amount_col": "Valor",
                "desc_col": "Descricao",
            },
        },
        "stripe": {
            "currency": "USD",
            "timezone": "UTC",
            "days_before": 0,
            "days_after": 5,
            "calendar_mode": "business",
            "holidays_preset": None,
            "holidays": [],
            "fee_order": "before_sum",
            "rounding": "half_up",
            "fee_rules": [
                {"name": "stripe_card", "rate_bps": 290, "fixed_minor": 30},
            ],
            "description_weight": 0,
            "permissive": False,
            "no_ofx_fitid_key": False,
            "allow_naive_timestamps": True,
            "csv_delimiter": ",",
            "left": {
                "format": "csv",
                "encoding": "utf-8-sig",
                "delimiter": ",",
                "date_format": "iso",
                "decimal_convention": "us",
                "date_col": "Created (UTC)",
                "amount_mode": "single",
                "amount_col": "Amount",
                "desc_col": "Description",
            },
            "right": {
                "format": "auto",
                "date_format": "iso",
                "decimal_convention": "us",
                "date_col": "date",
                "amount_mode": "single",
                "amount_col": "amount",
                "desc_col": "description",
            },
        },
    }


@dataclass(frozen=True, slots=True)
class WindowControlCallbacks:
    """Optional desktop window action callbacks bound to `/api/window/*`."""

    on_minimize: Callable[[], None]
    on_toggle_maximize: Callable[[], bool]
    on_close: Callable[[], None]

    def __post_init__(self) -> None:
        if not callable(self.on_minimize):
            raise TypeError("on_minimize must be callable")
        if not callable(self.on_toggle_maximize):
            raise TypeError("on_toggle_maximize must be callable")
        if not callable(self.on_close):
            raise TypeError("on_close must be callable")


@dataclass(frozen=True, slots=True)
class UIServerConfig:
    """Validated loopback-only configuration for `LastroUIServer`."""

    host: str = "127.0.0.1"
    port: int = 0
    max_upload_bytes: int = _DEFAULT_MAX_UPLOAD_BYTES
    max_api_json_bytes: int = _DEFAULT_MAX_API_JSON_BYTES
    window_controls: bool = False
    window_callbacks: WindowControlCallbacks | None = None
    allow_shutdown: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ConfigurationError(
                "Endereço de escuta inválido; use apenas loopback (127.0.0.1, localhost ou ::1).",
                code="UI_NON_LOOPBACK_HOST",
                safe_context={"field": "host"},
            )
        normalized_host = self.host.strip().lower()
        if normalized_host not in _LOOPBACK_HOSTS:
            raise ConfigurationError(
                "O servidor local do Lastro aceita apenas endereços loopback "
                "(127.0.0.1, localhost ou ::1).",
                code="UI_NON_LOOPBACK_HOST",
                safe_context={"field": "host"},
            )
        object.__setattr__(self, "host", normalized_host)

        if not is_strict_int(self.port) or not (0 <= self.port <= 65_535):
            raise ConfigurationError(
                "Porta TCP inválida; informe um inteiro entre 0 e 65535.",
                code="INVALID_UI_PORT",
                safe_context={"field": "port"},
            )
        if not is_strict_int(self.max_upload_bytes) or self.max_upload_bytes < 1:
            raise ConfigurationError(
                "max_upload_bytes deve ser um inteiro positivo.",
                code="INVALID_UI_LIMIT",
                safe_context={"field": "max_upload_bytes"},
            )
        if not is_strict_int(self.max_api_json_bytes) or self.max_api_json_bytes < 1:
            raise ConfigurationError(
                "max_api_json_bytes deve ser um inteiro positivo.",
                code="INVALID_UI_LIMIT",
                safe_context={"field": "max_api_json_bytes"},
            )
        if not isinstance(self.window_controls, bool):
            raise TypeError(
                "window_controls must be bool, "
                f"got {type(self.window_controls).__name__}"
            )
        if self.window_callbacks is not None and not isinstance(
            self.window_callbacks, WindowControlCallbacks
        ):
            raise TypeError(
                "window_callbacks must be WindowControlCallbacks | None, "
                f"got {type(self.window_callbacks).__name__}"
            )
        if not isinstance(self.allow_shutdown, bool):
            raise TypeError(
                "allow_shutdown must be bool, "
                f"got {type(self.allow_shutdown).__name__}"
            )


@dataclass(slots=True)
class _UploadedSlot:
    file_id: str
    slot: str
    path: Path
    display_name: str
    size_bytes: int
    extension: str
    inspection: SourceInspection | None = None


@dataclass(frozen=True, slots=True)
class _LastReconciliation:
    state_version: int
    result: ReconciliationResult
    records: tuple[CanonicalRecord, ...]
    trusted_record_ids: frozenset[str]
    config: ReconciliationConfig
    left_ignored_rows: int
    right_ignored_rows: int
    applied_confirms: int
    applied_acks: int
    csv_delimiter: str


class _UISessionState:
    """Thread-safe isolated session state backed by a private temporary directory."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._temp_dir_obj = tempfile.TemporaryDirectory(prefix="lastro-ui-")
        self._temp_dir = Path(self._temp_dir_obj.name).resolve()
        self._closed = False
        self._slots: dict[str, _UploadedSlot] = {}
        self._uploaded_config: RunFileConfig | None = None
        self._uploaded_decisions: ManualDecisions | None = None
        self._last_reconciliation: _LastReconciliation | None = None
        self._state_version: int = 0

    @property
    def temp_dir(self) -> Path:
        return self._temp_dir

    def get_state_version(self) -> int:
        with self._lock:
            return self._state_version

    def set_slot(
        self,
        slot_obj: _UploadedSlot,
        *,
        loaded_config: RunFileConfig | None = None,
        loaded_decisions: ManualDecisions | None = None,
    ) -> int:
        paths_to_unlink: list[Path] = []
        with self._lock:
            previous = self._slots.get(slot_obj.slot)
            if previous is not None and previous.path != slot_obj.path:
                paths_to_unlink.append(previous.path)
            self._slots[slot_obj.slot] = slot_obj
            if slot_obj.slot in {"left", "right"}:
                self._last_reconciliation = None
                self._uploaded_decisions = None
                old_dec_slot = self._slots.pop("decisions", None)
                if old_dec_slot is not None and old_dec_slot.path != slot_obj.path:
                    paths_to_unlink.append(old_dec_slot.path)
                self._state_version += 1
            elif slot_obj.slot == "config":
                self._uploaded_config = loaded_config
                self._last_reconciliation = None
                self._state_version += 1
            elif slot_obj.slot == "decisions":
                self._uploaded_decisions = loaded_decisions
            version = self._state_version
        for old_path in paths_to_unlink:
            old_path.unlink(missing_ok=True)
        return version

    def get_slot(self, slot: str) -> _UploadedSlot | None:
        with self._lock:
            return self._slots.get(slot)

    def update_inspection(
        self, slot: str, inspection: SourceInspection
    ) -> tuple[_UploadedSlot | None, int]:
        with self._lock:
            existing = self._slots.get(slot)
            if existing is None:
                return None, self._state_version
            existing.inspection = inspection
            self._last_reconciliation = None
            self._state_version += 1
            return existing, self._state_version

    def get_uploaded_config(self) -> RunFileConfig | None:
        with self._lock:
            return self._uploaded_config

    def get_uploaded_decisions(self) -> ManualDecisions | None:
        with self._lock:
            return self._uploaded_decisions

    def set_last_reconciliation(self, snapshot: _LastReconciliation) -> None:
        with self._lock:
            if self._state_version == snapshot.state_version:
                self._last_reconciliation = snapshot

    def get_valid_reconciliation(
        self,
        *,
        expected_version: int | None = None,
    ) -> _LastReconciliation | None:
        with self._lock:
            snap = self._last_reconciliation
            if snap is None or snap.state_version != self._state_version:
                return None
            if expected_version is not None and snap.state_version != expected_version:
                return None
            return snap

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._slots.clear()
            self._uploaded_config = None
            self._uploaded_decisions = None
            self._last_reconciliation = None
        self._temp_dir_obj.cleanup()


def _reject_json_constant(_value: str) -> NoReturn:
    raise ConfigurationError(
        "Constantes JSON não padrão (NaN/Infinity) não são permitidas.",
        code="INVALID_JSON_PAYLOAD",
        safe_context={"field": "json"},
    )


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ConfigurationError(
                "Chave duplicada no payload JSON recebido.",
                code="INVALID_JSON_PAYLOAD",
                safe_context={"key": key},
            )
        obj[key] = value
    return obj


def _parse_json_object(raw_bytes: bytes) -> dict[str, object]:
    if not raw_bytes:
        return {}
    if b"\x00" in raw_bytes:
        raise ConfigurationError(
            "Payload JSON contém byte nulo proibido.",
            code="INVALID_JSON_PAYLOAD",
        )
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        parsed: object = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(
            "JSON inválido ou codificação UTF-8 malformada.",
            code="INVALID_JSON_PAYLOAD",
        ) from exc
    if not isinstance(parsed, dict):
        raise ConfigurationError(
            "O corpo JSON deve ser um objeto.",
            code="INVALID_JSON_PAYLOAD",
        )
    return parsed


def _sanitize_display_filename(raw_header: str | None, *, fallback_slot: str) -> str:
    if not raw_header:
        return f"{fallback_slot}.bin"
    decoded = unquote(raw_header)
    cleaned = decoded.replace("\x00", "")
    cleaned = cleaned.replace("\\", "/")
    basename = cleaned.rsplit("/", 1)[-1]
    basename = _CONTROL_CHARS_RE.sub("", basename).strip()
    if not basename or basename in {".", ".."}:
        return f"{fallback_slot}.bin"
    if len(basename) > 120:
        suffix = Path(basename).suffix
        stem_budget = max(1, 120 - len(suffix))
        basename = f"{basename[:stem_budget]}{suffix}"
    return basename


def _require_opt_str(
    data: Mapping[str, object],
    key: str,
    *,
    allow_empty: bool = False,
) -> str | None:
    if key not in data or data[key] is None:
        return None
    val = data[key]
    if not isinstance(val, str):
        raise ConfigurationError(
            f"O campo '{key}' deve ser texto.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": key},
        )
    if not allow_empty and not val.strip():
        return None
    return val


def _require_int_field(
    data: Mapping[str, object],
    key: str,
    *,
    default: int,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if key not in data or data[key] is None:
        return default
    val = data[key]
    if not is_strict_int(val):
        raise ConfigurationError(
            f"O campo '{key}' deve ser um número inteiro.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": key},
        )
    if minimum is not None and val < minimum:
        raise ConfigurationError(
            f"O campo '{key}' está abaixo do valor mínimo permitido.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": key, "minimum": minimum},
        )
    if maximum is not None and val > maximum:
        raise ConfigurationError(
            f"O campo '{key}' excede o valor máximo permitido.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": key, "maximum": maximum},
        )
    return val


def _require_bool_field(
    data: Mapping[str, object],
    key: str,
    *,
    default: bool,
) -> bool:
    if key not in data or data[key] is None:
        return default
    val = data[key]
    if not isinstance(val, bool):
        raise ConfigurationError(
            f"O campo '{key}' deve ser booleano (true/false).",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": key},
        )
    return val


def _parse_delimiter_value(raw: str | None, *, allowed: frozenset[str], field: str) -> str | None:
    if raw is None or raw == "":
        return None
    normalized = "\t" if raw in {"\\t", "tab", "TAB"} else raw
    if normalized not in allowed:
        raise ConfigurationError(
            "Delimitador CSV não suportado.",
            code="INVALID_CSV_DELIMITER",
            safe_context={"field": field},
        )
    return normalized


def _validate_encoding_name(encoding: str, *, field: str) -> str:
    try:
        codec_info = codecs.lookup(encoding)
    except LookupError as exc:
        raise ConfigurationError(
            "Encoding de texto desconhecido.",
            code="INVALID_ENCODING",
            safe_context={"field": field},
        ) from exc
    if not getattr(codec_info, "_is_text_encoding", True):
        raise ConfigurationError(
            "Encoding informado não é um encoding de texto válido.",
            code="INVALID_ENCODING",
            safe_context={"field": field},
        )
    return encoding


def _parse_holidays_list(raw: object) -> tuple[date, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigurationError(
            "O campo 'holidays' deve ser uma lista de datas ISO YYYY-MM-DD.",
            code="INVALID_HOLIDAY_DATE",
            safe_context={"field": "holidays"},
        )
    parsed: set[date] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ConfigurationError(
                "Cada feriado deve ser uma data ISO YYYY-MM-DD.",
                code="INVALID_HOLIDAY_DATE",
                safe_context={"field": "holidays"},
            )
        cleaned = item.strip()
        if not cleaned:
            continue
        if _ISO_DATE_RE.match(cleaned) is None:
            raise ConfigurationError(
                "Data de feriado inválida; use o formato YYYY-MM-DD.",
                code="INVALID_HOLIDAY_DATE",
                safe_context={"field": "holidays"},
            )
        try:
            parsed.add(date.fromisoformat(cleaned))
        except ValueError as exc:
            raise ConfigurationError(
                "Data de feriado inexistente no calendário.",
                code="INVALID_HOLIDAY_DATE",
                safe_context={"field": "holidays"},
            ) from exc
    return tuple(sorted(parsed))


def _parse_fee_rules_list(raw: object) -> tuple[FeeRule, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigurationError(
            "O campo 'fee_rules' deve ser uma lista de regras de taxa.",
            code="INVALID_FEE_RULE",
            safe_context={"field": "fee_rules"},
        )
    rules: list[FeeRule] = []
    seen_names: set[str] = set()
    for idx, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            raise ConfigurationError(
                "Cada regra de taxa deve ser um objeto.",
                code="INVALID_FEE_RULE",
                safe_context={"field": "fee_rules", "index": idx},
            )
        raw_name = entry.get("name")
        if raw_name is None or (isinstance(raw_name, str) and not raw_name.strip()):
            name = f"taxa_{idx + 1}"
        elif isinstance(raw_name, str):
            name = raw_name.strip()
        else:
            raise ConfigurationError(
                "O nome da regra de taxa deve ser texto.",
                code="INVALID_FEE_RULE",
                safe_context={"field": "fee_rules.name", "index": idx},
            )
        if name in seen_names:
            raise ConfigurationError(
                "Não é permitido repetir o mesmo nome em duas regras de taxa.",
                code="DUPLICATE_FEE_RULE",
                safe_context={"field": "fee_rules.name"},
            )
        seen_names.add(name)

        rate_bps = _require_int_field(entry, "rate_bps", default=0, minimum=0)
        fixed_minor = _require_int_field(entry, "fixed_minor", default=0, minimum=0)
        min_fee_raw = entry.get("min_fee_minor")
        max_fee_raw = entry.get("max_fee_minor")
        min_fee_minor: int | None = None
        max_fee_minor: int | None = None
        if min_fee_raw is not None:
            min_fee_minor = _require_int_field(
                entry, "min_fee_minor", default=0, minimum=0
            )
        if max_fee_raw is not None:
            max_fee_minor = _require_int_field(
                entry, "max_fee_minor", default=0, minimum=0
            )
        try:
            rules.append(
                FeeRule(
                    name=name,
                    rate_bps=rate_bps,
                    fixed_minor=fixed_minor,
                    min_fee_minor=min_fee_minor,
                    max_fee_minor=max_fee_minor,
                )
            )
        except ValueError as exc:
            raise ConfigurationError(
                "Parâmetros inválidos na regra de taxa.",
                code="INVALID_FEE_RULE",
                safe_context={"field": "fee_rules", "index": idx},
            ) from exc
    return tuple(rules)


def _parse_ignore_patterns(raw: object, *, field: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigurationError(
            "Os padrões de descrição ignorados devem ser uma lista de textos.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": field},
        )
    cleaned: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ConfigurationError(
                "Cada padrão de descrição ignorado deve ser texto.",
                code="INVALID_CONFIG_VALUE",
                safe_context={"field": field},
            )
        stripped = item.strip()
        if not stripped:
            continue
        if not normalize_description(stripped):
            continue
        cleaned.append(stripped)
    return tuple(cleaned)


def _parse_decisions_payload(raw_decisions: object) -> ManualDecisions:
    """Validate an in-memory JSON decisions object using the same rules as `decisions_loader`."""
    if not isinstance(raw_decisions, Mapping):
        raise ConfigurationError(
            "O bloco de revisões manuais deve ser um objeto JSON.",
            code="INVALID_DECISIONS_FILE",
            safe_context={"field": "decisions"},
        )

    raw_confirms = raw_decisions.get("confirm")
    if raw_confirms is None and "confirm_matches" in raw_decisions:
        raw_confirms = raw_decisions.get("confirm_matches")
    if raw_confirms is None:
        raw_confirms = []
    if not isinstance(raw_confirms, list):
        raise ConfigurationError(
            "O campo 'confirm' deve ser uma lista.",
            code="INVALID_DECISIONS_FILE",
            safe_context={"field": "confirm"},
        )

    confirms: list[ManualConfirmOverride] = []
    for idx, entry in enumerate(raw_confirms):
        if not isinstance(entry, Mapping):
            raise ConfigurationError(
                "Cada confirmação manual deve ser um objeto.",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "confirm", "index": idx},
            )
        left_raw = entry.get("left_ids")
        right_raw = entry.get("right_ids")
        if (
            not isinstance(left_raw, list)
            or not left_raw
            or not all(isinstance(x, str) and x.strip() for x in left_raw)
        ):
            raise ConfigurationError(
                "left_ids da confirmação manual deve ser uma lista não vazia de IDs.",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "confirm", "field": "left_ids", "index": idx},
            )
        if (
            not isinstance(right_raw, list)
            or not right_raw
            or not all(isinstance(x, str) and x.strip() for x in right_raw)
        ):
            raise ConfigurationError(
                "right_ids da confirmação manual deve ser uma lista não vazia de IDs.",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "confirm", "field": "right_ids", "index": idx},
            )
        fee_rule_name = _require_opt_str(entry, "fee_rule_name")
        fee_amount_minor: int | None = None
        if "fee_amount_minor" in entry and entry["fee_amount_minor"] is not None:
            raw_fee_amt = entry["fee_amount_minor"]
            if not is_strict_int(raw_fee_amt):
                raise ConfigurationError(
                    "O campo 'fee_amount_minor' da confirmação manual deve ser um inteiro.",
                    code="INVALID_DECISIONS_FILE",
                    safe_context={
                        "section": "confirm",
                        "field": "fee_amount_minor",
                        "index": idx,
                    },
                )
            fee_amount_minor = raw_fee_amt
        reason = _require_opt_str(entry, "reason", allow_empty=True) or ""
        reviewer = _require_opt_str(entry, "reviewer", allow_empty=True) or ""
        confirms.append(
            ManualConfirmOverride(
                left_ids=tuple(left_raw),
                right_ids=tuple(right_raw),
                fee_rule_name=fee_rule_name.strip() if fee_rule_name is not None else None,
                fee_amount_minor=fee_amount_minor,
                reason=reason,
                reviewer=reviewer,
            )
        )

    raw_acks = raw_decisions.get("acknowledge_unmatched", [])
    if raw_acks is None:
        raw_acks = []
    if not isinstance(raw_acks, list):
        raise ConfigurationError(
            "O campo 'acknowledge_unmatched' deve ser uma lista.",
            code="INVALID_DECISIONS_FILE",
            safe_context={"field": "acknowledge_unmatched"},
        )

    acks: list[ManualAcknowledgeOverride] = []
    for idx, entry in enumerate(raw_acks):
        if not isinstance(entry, Mapping):
            raise ConfigurationError(
                "Cada reconhecimento manual deve ser um objeto.",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "acknowledge_unmatched", "index": idx},
            )
        raw_side = entry.get("side")
        if not isinstance(raw_side, str) or raw_side.strip().upper() not in {"LEFT", "RIGHT"}:
            raise ConfigurationError(
                "O campo 'side' do reconhecimento deve ser 'LEFT' ou 'RIGHT'.",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "acknowledge_unmatched", "field": "side", "index": idx},
            )
        side = Side.LEFT if raw_side.strip().upper() == "LEFT" else Side.RIGHT
        rec_id = entry.get("record_id")
        if not isinstance(rec_id, str) or not rec_id.strip():
            raise ConfigurationError(
                "O campo 'record_id' do reconhecimento deve ser texto não vazio.",
                code="INVALID_DECISIONS_FILE",
                safe_context={
                    "section": "acknowledge_unmatched",
                    "field": "record_id",
                    "index": idx,
                },
            )
        reason = _require_opt_str(entry, "reason", allow_empty=True) or ""
        reviewer = _require_opt_str(entry, "reviewer", allow_empty=True) or ""
        acks.append(
            ManualAcknowledgeOverride(
                side=side,
                record_id=rec_id,
                reason=reason,
                reviewer=reviewer,
            )
        )

    return ManualDecisions(
        confirms=tuple(confirms),
        acknowledgements=tuple(acks),
    )


def _serialize_manual_decisions(decisions: ManualDecisions) -> dict[str, JsonValue]:
    confirms_json: list[JsonValue] = []
    for c in decisions.confirms:
        entry: dict[str, JsonValue] = {
            "left_ids": list(c.left_ids),
            "right_ids": list(c.right_ids),
        }
        if c.fee_rule_name is not None:
            entry["fee_rule_name"] = c.fee_rule_name
        if c.fee_amount_minor is not None:
            entry["fee_amount_minor"] = c.fee_amount_minor
        if c.reason:
            entry["reason"] = c.reason
        if c.reviewer:
            entry["reviewer"] = c.reviewer
        confirms_json.append(entry)

    acks_json: list[JsonValue] = []
    for a in decisions.acknowledgements:
        ack_entry: dict[str, JsonValue] = {
            "side": a.side.value,
            "record_id": a.record_id,
        }
        if a.reason:
            ack_entry["reason"] = a.reason
        if a.reviewer:
            ack_entry["reviewer"] = a.reviewer
        acks_json.append(ack_entry)

    return {
        "schema_version": "1.0",
        "confirm": confirms_json,
        "acknowledge_unmatched": acks_json,
    }


def _serialize_side_file_config(side_cfg: SideFileConfig) -> dict[str, JsonValue]:
    amount_mode = (
        "credit_debit"
        if (side_cfg.credit_col is not None or side_cfg.debit_col is not None)
        else "single"
    )
    out: dict[str, JsonValue] = {"amount_mode": amount_mode}
    if side_cfg.format is not None:
        out["format"] = side_cfg.format
    if side_cfg.sheet is not None:
        out["sheet"] = side_cfg.sheet
    if side_cfg.encoding is not None:
        out["encoding"] = side_cfg.encoding
    if side_cfg.delimiter is not None:
        out["delimiter"] = side_cfg.delimiter
    if side_cfg.skip_rows is not None:
        out["skip_rows"] = side_cfg.skip_rows
    if side_cfg.date_format is not None:
        out["date_format"] = side_cfg.date_format
    if side_cfg.decimal_convention is not None:
        out["decimal_convention"] = side_cfg.decimal_convention
    if side_cfg.date_col is not None:
        out["date_col"] = side_cfg.date_col
    if side_cfg.value_date_col is not None:
        out["value_date_col"] = side_cfg.value_date_col
    if side_cfg.amount_col is not None:
        out["amount_col"] = side_cfg.amount_col
    if side_cfg.credit_col is not None:
        out["credit_col"] = side_cfg.credit_col
    if side_cfg.debit_col is not None:
        out["debit_col"] = side_cfg.debit_col
    if side_cfg.desc_col is not None:
        out["desc_col"] = side_cfg.desc_col
    if side_cfg.currency_col is not None:
        out["currency_col"] = side_cfg.currency_col
    if side_cfg.strong_key_col is not None:
        out["strong_key_col"] = side_cfg.strong_key_col
    if side_cfg.counterparty_col is not None:
        out["counterparty_col"] = side_cfg.counterparty_col
    if side_cfg.id_col is not None:
        out["id_col"] = side_cfg.id_col
    if side_cfg.ignore_description_patterns is not None:
        out["ignore_description_patterns"] = list(side_cfg.ignore_description_patterns)
    return out


def _serialize_run_file_config(cfg: RunFileConfig) -> dict[str, JsonValue]:
    fee_rules_json: list[JsonValue] = []
    if cfg.fee_rules is not None:
        for rule in cfg.fee_rules:
            r_dict: dict[str, JsonValue] = {
                "name": rule.name,
                "rate_bps": rule.rate_bps,
                "fixed_minor": rule.fixed_minor,
            }
            if rule.min_fee_minor is not None:
                r_dict["min_fee_minor"] = rule.min_fee_minor
            if rule.max_fee_minor is not None:
                r_dict["max_fee_minor"] = rule.max_fee_minor
            fee_rules_json.append(r_dict)

    holidays_json: list[JsonValue] = (
        [d.isoformat() for d in cfg.holidays] if cfg.holidays is not None else []
    )
    return {
        "engine": cfg.engine or "global",
        "currency": cfg.currency.code if cfg.currency is not None else "BRL",
        "timezone": cfg.timezone or "UTC",
        "permissive": cfg.permissive if cfg.permissive is not None else False,
        "no_ofx_fitid_key": cfg.no_ofx_fitid_key if cfg.no_ofx_fitid_key is not None else False,
        "allow_naive_timestamps": (
            cfg.allow_naive_timestamps if cfg.allow_naive_timestamps is not None else False
        ),
        "seed": cfg.seed if cfg.seed is not None else 0,
        "days_before": cfg.days_before if cfg.days_before is not None else 1,
        "days_after": cfg.days_after if cfg.days_after is not None else 3,
        "calendar_mode": cfg.calendar_mode or "calendar",
        "holidays_preset": cfg.holidays_preset,
        "holidays": holidays_json,
        "max_residual_minor": cfg.max_residual_minor if cfg.max_residual_minor is not None else 0,
        "tie_epsilon": cfg.tie_epsilon if cfg.tie_epsilon is not None else 0,
        "description_weight": cfg.description_weight if cfg.description_weight is not None else 0,
        "max_group_size": cfg.max_group_size if cfg.max_group_size is not None else 6,
        "max_component_size": (
            cfg.max_component_size if cfg.max_component_size is not None else 128
        ),
        "max_search_nodes": cfg.max_search_nodes if cfg.max_search_nodes is not None else 50_000,
        "component_timeout_ms": (
            cfg.component_timeout_ms if cfg.component_timeout_ms is not None else 2_000
        ),
        "rounding": cfg.rounding or "half_up",
        "fee_order": cfg.fee_order or "before_sum",
        "fee_rules": fee_rules_json,
        "csv_delimiter": cfg.csv_delimiter or ";",
        "overwrite": cfg.overwrite if cfg.overwrite is not None else False,
        "redact_html": cfg.redact_html if cfg.redact_html is not None else True,
        "redact_csv": cfg.redact_csv if cfg.redact_csv is not None else True,
        "redact_json": cfg.redact_json if cfg.redact_json is not None else False,
        "left": _serialize_side_file_config(cfg.left),
        "right": _serialize_side_file_config(cfg.right),
    }


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_bool(value: bool) -> str:
    return "true" if value else "false"


def _render_side_toml_lines(section: str, raw_side: object) -> list[str]:
    if not isinstance(raw_side, Mapping):
        return []
    lines: list[str] = [f"[{section}]"]
    fmt = _require_opt_str(raw_side, "format")
    if fmt is not None and fmt in {"auto", "csv", "ofx", "xlsx"}:
        lines.append(f"format = {_toml_str(fmt)}")
    sheet = _require_opt_str(raw_side, "sheet")
    if sheet is not None:
        lines.append(f"sheet = {_toml_str(sheet)}")
    encoding = _require_opt_str(raw_side, "encoding")
    if encoding is not None:
        _validate_encoding_name(encoding, field=f"{section}.encoding")
        lines.append(f"encoding = {_toml_str(encoding)}")
    delim_raw = _require_opt_str(raw_side, "delimiter")
    if delim_raw is not None:
        delim = _parse_delimiter_value(
            delim_raw, allowed=_ALLOWED_INPUT_DELIMITERS, field=f"{section}.delimiter"
        )
        if delim is not None:
            delim_token = "\\t" if delim == "\t" else delim
            lines.append(f"delimiter = {_toml_str(delim_token)}")
    if "skip_rows" in raw_side and raw_side["skip_rows"] is not None:
        skip = _require_int_field(raw_side, "skip_rows", default=0, minimum=0)
        lines.append(f"skip_rows = {skip}")
    date_fmt = _require_opt_str(raw_side, "date_format")
    if date_fmt is not None and date_fmt in _DATE_FORMAT_MAP:
        lines.append(f"date_format = {_toml_str(date_fmt)}")
    dec_conv = _require_opt_str(raw_side, "decimal_convention")
    if dec_conv is not None and dec_conv in _DECIMAL_CONVENTION_MAP:
        lines.append(f"decimal_convention = {_toml_str(dec_conv)}")

    date_col = _require_opt_str(raw_side, "date_col")
    if date_col is not None:
        lines.append(f"date_col = {_toml_str(date_col)}")

    amount_mode = _require_opt_str(raw_side, "amount_mode") or "single"
    if amount_mode == "credit_debit":
        credit_col = _require_opt_str(raw_side, "credit_col")
        debit_col = _require_opt_str(raw_side, "debit_col")
        if credit_col is not None and debit_col is not None:
            lines.append(f"credit_col = {_toml_str(credit_col)}")
            lines.append(f"debit_col = {_toml_str(debit_col)}")
    else:
        amount_col = _require_opt_str(raw_side, "amount_col")
        if amount_col is not None:
            lines.append(f"amount_col = {_toml_str(amount_col)}")

    if "desc_col" in raw_side and raw_side["desc_col"] is not None:
        desc_col = _require_opt_str(raw_side, "desc_col", allow_empty=True)
        if desc_col is not None:
            lines.append(f"desc_col = {_toml_str(desc_col)}")

    for key in ("currency_col", "id_col", "counterparty_col", "strong_key_col", "value_date_col"):
        val = _require_opt_str(raw_side, key)
        if val is not None:
            lines.append(f"{key} = {_toml_str(val)}")

    patterns = _parse_ignore_patterns(
        raw_side.get("ignore_description_patterns"),
        field=f"{section}.ignore_description_patterns",
    )
    if patterns:
        arr = ", ".join(_toml_str(p) for p in patterns)
        lines.append(f"ignore_description_patterns = [{arr}]")

    return lines if len(lines) > 1 else []


def _render_toml_from_payload(
    payload: Mapping[str, object],
    *,
    base_config: RunFileConfig | None = None,
) -> str:
    """Build a clean, valid `lastro.toml` document from UI form JSON."""
    has_base = base_config is not None
    default_tz = (base_config.timezone or "UTC") if base_config is not None else "America/Sao_Paulo"
    default_days_before = (
        base_config.days_before
        if base_config is not None and base_config.days_before is not None
        else (1 if has_base else 0)
    )
    default_days_after = (
        base_config.days_after
        if base_config is not None and base_config.days_after is not None
        else (3 if has_base else 2)
    )
    default_cal = (
        base_config.calendar_mode
        if base_config is not None and base_config.calendar_mode is not None
        else ("calendar" if has_base else "business")
    )

    engine = _require_opt_str(payload, "engine") or (
        base_config.engine
        if base_config is not None and base_config.engine is not None
        else "global"
    )
    if engine not in {"global", "exact"}:
        raise ConfigurationError(
            "Motor de conciliação inválido; use 'global' ou 'exact'.",
            code="INVALID_ENGINE",
            safe_context={"field": "engine"},
        )
    raw_currency = (
        _require_opt_str(payload, "currency")
        or (
            base_config.currency.code
            if base_config is not None and base_config.currency is not None
            else "BRL"
        )
    ).strip().upper()
    try:
        currency = CurrencyCode(raw_currency)
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(
            "Código de moeda ISO 4217 inválido.",
            code="INVALID_CURRENCY_CONFIG",
            safe_context={"field": "currency"},
        ) from exc

    timezone_name = _require_opt_str(payload, "timezone") or default_tz
    permissive = _require_bool_field(
        payload,
        "permissive",
        default=(
            bool(base_config.permissive)
            if base_config is not None and base_config.permissive is not None
            else False
        ),
    )
    no_ofx_fitid_key = _require_bool_field(
        payload,
        "no_ofx_fitid_key",
        default=(
            bool(base_config.no_ofx_fitid_key)
            if base_config is not None and base_config.no_ofx_fitid_key is not None
            else False
        ),
    )
    allow_naive_timestamps = _require_bool_field(
        payload,
        "allow_naive_timestamps",
        default=(
            bool(base_config.allow_naive_timestamps)
            if base_config is not None and base_config.allow_naive_timestamps is not None
            else False
        ),
    )
    seed = _require_int_field(
        payload,
        "seed",
        default=(
            base_config.seed
            if base_config is not None and base_config.seed is not None
            else 0
        ),
    )

    days_before = _require_int_field(
        payload, "days_before", default=default_days_before, minimum=0
    )
    days_after = _require_int_field(
        payload, "days_after", default=default_days_after, minimum=0
    )
    calendar_mode = _require_opt_str(payload, "calendar_mode") or default_cal
    if calendar_mode not in _CALENDAR_MODE_MAP:
        raise ConfigurationError(
            "Modo de calendário inválido; use 'business' ou 'calendar'.",
            code="INVALID_CALENDAR_MODE",
            safe_context={"field": "calendar_mode"},
        )
    if "holidays_preset" in payload:
        raw_preset = _require_opt_str(payload, "holidays_preset")
        holidays_preset: str | None = (
            None if (raw_preset is None or raw_preset == "none") else raw_preset
        )
    else:
        holidays_preset = base_config.holidays_preset if base_config is not None else None
    if holidays_preset is not None and holidays_preset not in SUPPORTED_HOLIDAY_PRESETS:
        raise ConfigurationError(
            "Preset de feriados não suportado.",
            code="INVALID_HOLIDAYS_PRESET",
            safe_context={"field": "holidays_preset"},
        )
    if "holidays" in payload:
        holidays = _parse_holidays_list(payload.get("holidays"))
    elif base_config is not None and base_config.holidays is not None:
        holidays = base_config.holidays
    else:
        holidays = ()

    max_residual_minor = _require_int_field(
        payload,
        "max_residual_minor",
        default=(
            base_config.max_residual_minor
            if base_config is not None and base_config.max_residual_minor is not None
            else 0
        ),
        minimum=0,
    )
    tie_epsilon = _require_int_field(
        payload,
        "tie_epsilon",
        default=(
            base_config.tie_epsilon
            if base_config is not None and base_config.tie_epsilon is not None
            else 0
        ),
        minimum=0,
    )
    description_weight = _require_int_field(
        payload,
        "description_weight",
        default=(
            base_config.description_weight
            if base_config is not None and base_config.description_weight is not None
            else 0
        ),
        minimum=0,
    )
    max_group_size = _require_int_field(
        payload,
        "max_group_size",
        default=(
            base_config.max_group_size
            if base_config is not None and base_config.max_group_size is not None
            else 6
        ),
        minimum=2,
    )
    max_component_size = _require_int_field(
        payload,
        "max_component_size",
        default=(
            base_config.max_component_size
            if base_config is not None and base_config.max_component_size is not None
            else 128
        ),
        minimum=2,
    )
    max_search_nodes = _require_int_field(
        payload,
        "max_search_nodes",
        default=(
            base_config.max_search_nodes
            if base_config is not None and base_config.max_search_nodes is not None
            else 50_000
        ),
        minimum=1,
    )
    component_timeout_ms = _require_int_field(
        payload,
        "component_timeout_ms",
        default=(
            base_config.component_timeout_ms
            if base_config is not None and base_config.component_timeout_ms is not None
            else 2_000
        ),
        minimum=1,
    )

    rounding = _require_opt_str(payload, "rounding") or (
        base_config.rounding
        if base_config is not None and base_config.rounding is not None
        else "half_up"
    )
    if rounding not in _ROUNDING_MAP:
        raise ConfigurationError(
            "Modo de arredondamento inválido.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": "rounding"},
        )
    fee_order = _require_opt_str(payload, "fee_order") or (
        base_config.fee_order
        if base_config is not None and base_config.fee_order is not None
        else "before_sum"
    )
    if fee_order not in _FEE_ORDER_MAP:
        raise ConfigurationError(
            "Ordem de cálculo de taxa inválida.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": "fee_order"},
        )
    if "fee_rules" in payload:
        fee_rules = _parse_fee_rules_list(payload.get("fee_rules"))
    elif base_config is not None and base_config.fee_rules is not None:
        fee_rules = base_config.fee_rules
    else:
        fee_rules = ()

    csv_delim_raw = _require_opt_str(payload, "csv_delimiter") or (
        base_config.csv_delimiter
        if base_config is not None and base_config.csv_delimiter is not None
        else ";"
    )
    csv_delim = _parse_delimiter_value(
        csv_delim_raw, allowed=_ALLOWED_CSV_DELIMITERS, field="csv_delimiter"
    )
    if csv_delim is None:
        csv_delim = ";"
    redact_html = _require_bool_field(
        payload,
        "redact_html",
        default=(
            base_config.redact_html
            if base_config is not None and base_config.redact_html is not None
            else True
        ),
    )
    redact_csv = _require_bool_field(
        payload,
        "redact_csv",
        default=(
            base_config.redact_csv
            if base_config is not None and base_config.redact_csv is not None
            else True
        ),
    )
    default_redact_json = (
        base_config.redact_json
        if base_config is not None and base_config.redact_json is not None
        else redact_html
    )
    redact_json = _require_bool_field(payload, "redact_json", default=default_redact_json)

    lines: list[str] = [
        "# Configuração exportada pelo Lastro UI (app web local)",
        "",
        "[run]",
        f"engine = {_toml_str(engine)}",
        f"currency = {_toml_str(currency.code)}",
        f"timezone = {_toml_str(timezone_name)}",
        f"permissive = {_toml_bool(permissive)}",
        f"no_ofx_fitid_key = {_toml_bool(no_ofx_fitid_key)}",
        f"allow_naive_timestamps = {_toml_bool(allow_naive_timestamps)}",
    ]
    if seed != 0:
        lines.append(f"seed = {seed}")
    lines.extend(
        [
            "",
            "[window]",
            f"days_before = {days_before}",
            f"days_after = {days_after}",
            f"calendar_mode = {_toml_str(calendar_mode)}",
        ]
    )
    if holidays_preset is not None:
        lines.append(f"holidays_preset = {_toml_str(holidays_preset)}")
    if holidays:
        h_arr = ", ".join(_toml_str(d.isoformat()) for d in holidays)
        lines.append(f"holidays = [{h_arr}]")

    lines.extend(
        [
            "",
            "[tolerance]",
            f"max_residual_minor = {max_residual_minor}",
            f"tie_epsilon = {tie_epsilon}",
        ]
    )
    if description_weight > 0:
        lines.extend(["", "[matching]", f"description_weight = {description_weight}"])

    if (
        max_group_size != 6
        or max_component_size != 128
        or max_search_nodes != 50_000
        or component_timeout_ms != 2_000
    ):
        lines.extend(
            [
                "",
                "[budgets]",
                f"max_group_size = {max_group_size}",
                f"max_component_size = {max_component_size}",
                f"max_search_nodes = {max_search_nodes}",
                f"component_timeout_ms = {component_timeout_ms}",
            ]
        )

    if fee_rules or fee_order != "before_sum" or rounding != "half_up":
        lines.extend(
            [
                "",
                "[fees]",
                f"rounding = {_toml_str(rounding)}",
                f"order = {_toml_str(fee_order)}",
            ]
        )
        for rule in fee_rules:
            lines.extend(
                [
                    "",
                    "[[fees.rules]]",
                    f"name = {_toml_str(rule.name)}",
                    f"rate_bps = {rule.rate_bps}",
                ]
            )
            if rule.fixed_minor > 0:
                lines.append(f"fixed_minor = {rule.fixed_minor}")
            if rule.min_fee_minor is not None:
                lines.append(f"min_fee_minor = {rule.min_fee_minor}")
            if rule.max_fee_minor is not None:
                lines.append(f"max_fee_minor = {rule.max_fee_minor}")

    left_obj = payload.get("left")
    if left_obj is None and base_config is not None:
        left_obj = _serialize_side_file_config(base_config.left)
    left_lines = _render_side_toml_lines("left", left_obj)
    if left_lines:
        lines.append("")
        lines.extend(left_lines)

    right_obj = payload.get("right")
    if right_obj is None and base_config is not None:
        right_obj = _serialize_side_file_config(base_config.right)
    right_lines = _render_side_toml_lines("right", right_obj)
    if right_lines:
        lines.append("")
        lines.extend(right_lines)

    csv_delim_token = "\\t" if csv_delim == "\t" else csv_delim
    lines.extend(
        [
            "",
            "[output]",
            "overwrite = false",
            f"redact_html = {_toml_bool(redact_html)}",
            f"redact_csv = {_toml_bool(redact_csv)}",
            f"redact_json = {_toml_bool(redact_json)}",
            f"csv_delimiter = {_toml_str(csv_delim_token)}",
            "",
        ]
    )
    return "\n".join(lines)


def _select_pipeline(engine_name: str, *, description_weight: int) -> ReconciliationPipeline:
    if engine_name == "exact":
        if description_weight > 0:
            raise ConfigurationError(
                "O desempate por descrição requer o motor 'global'.",
                code="UNSUPPORTED_ENGINE_OPTION",
                safe_context={"field": "description_weight"},
            )
        return exact_pipeline()
    if engine_name == "global":
        return global_pipeline(
            policy=PairwiseCostPolicy(description_mismatch_weight=description_weight)
        )
    raise ConfigurationError(
        "Motor de conciliação desconhecido.",
        code="INVALID_ENGINE",
        safe_context={"field": "engine"},
    )


def _load_uploaded_side(
    *,
    uploaded: _UploadedSlot,
    side: Side,
    raw_side: Mapping[str, object],
    toml_side: SideFileConfig | None = None,
    config: ReconciliationConfig,
    default_currency: CurrencyCode,
    strict_mode: bool,
    use_fitid_as_strong_key: bool,
    allow_naive_timestamps: bool,
    temp_dir: Path,
) -> tuple[LoadOutput, str, bool]:
    """Load an uploaded side file respecting user overrides, imported TOML, and inspection defaults.

    Returns `(load_output, resolved_format, has_custom_id_col)`.
    """
    insp = uploaded.inspection
    requested_fmt = (
        _require_opt_str(raw_side, "format")
        or (toml_side.format if toml_side is not None and toml_side.format is not None else None)
        or "auto"
    )
    if requested_fmt not in {"auto", "csv", "ofx", "xlsx"}:
        raise ConfigurationError(
            "Formato de arquivo inválido.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": f"{side.value.lower()}.format"},
        )
    resolved_fmt: str
    if requested_fmt == "auto":
        if insp is not None:
            resolved_fmt = insp.detected_format
        elif uploaded.extension == ".ofx":
            resolved_fmt = "ofx"
        elif uploaded.extension == ".xlsx":
            resolved_fmt = "xlsx"
        else:
            resolved_fmt = "csv"
    else:
        resolved_fmt = requested_fmt

    encoding_opt = _require_opt_str(raw_side, "encoding") or (
        toml_side.encoding if toml_side is not None else None
    )
    if encoding_opt is not None:
        _validate_encoding_name(encoding_opt, field=f"{side.value.lower()}.encoding")

    if resolved_fmt == "ofx":
        load_out = OfxRecordLoader(
            OfxLoadOptions(
                default_currency=default_currency,
                timezone_name=config.window.timezone_name,
                encoding=encoding_opt,
                strict=strict_mode,
                use_fitid_as_strong_key=use_fitid_as_strong_key,
                base_dir=temp_dir,
            )
        ).load(uploaded.path, side=side, config=config)
        return load_out, "ofx", False

    suggested = insp.suggested_columns if insp is not None else None

    date_col = _require_opt_str(raw_side, "date_col")
    if date_col is None and toml_side is not None and toml_side.date_col is not None:
        date_col = toml_side.date_col
    if date_col is None:
        date_col = (suggested.date_col if suggested is not None else None) or "date"

    amount_mode = _require_opt_str(raw_side, "amount_mode")
    explicit_amount = _require_opt_str(raw_side, "amount_col")
    explicit_credit = _require_opt_str(raw_side, "credit_col")
    explicit_debit = _require_opt_str(raw_side, "debit_col")

    toml_has_split = toml_side is not None and (
        toml_side.credit_col is not None or toml_side.debit_col is not None
    )
    toml_has_amount = toml_side is not None and toml_side.amount_col is not None

    amount_col: str | None = None
    credit_col: str | None = None
    debit_col: str | None = None

    if amount_mode == "credit_debit" or (
        amount_mode is None and (explicit_credit is not None or explicit_debit is not None)
    ):
        credit_col = (
            explicit_credit
            or (toml_side.credit_col if toml_side is not None else None)
            or (suggested.credit_col if suggested is not None else None)
        )
        debit_col = (
            explicit_debit
            or (toml_side.debit_col if toml_side is not None else None)
            or (suggested.debit_col if suggested is not None else None)
        )
    elif explicit_amount is not None:
        amount_col = explicit_amount
    elif amount_mode == "single":
        amount_col = (
            (toml_side.amount_col if toml_side is not None else None)
            or (suggested.amount_col if suggested is not None else None)
            or "amount"
        )
    elif toml_has_split and toml_side is not None:
        credit_col = toml_side.credit_col
        debit_col = toml_side.debit_col
    elif toml_has_amount and toml_side is not None:
        amount_col = toml_side.amount_col
    else:
        if (
            suggested is not None
            and suggested.amount_col is None
            and suggested.credit_col is not None
            and suggested.debit_col is not None
        ):
            credit_col = suggested.credit_col
            debit_col = suggested.debit_col
        else:
            amount_col = (suggested.amount_col if suggested is not None else None) or "amount"

    desc_explicit = "desc_col" in raw_side and raw_side["desc_col"] is not None
    if desc_explicit:
        raw_desc = _require_opt_str(raw_side, "desc_col", allow_empty=True)
        desc_col: str | None = raw_desc if (raw_desc is not None and raw_desc.strip()) else None
    elif toml_side is not None and toml_side.desc_col is not None:
        desc_explicit = True
        desc_col = toml_side.desc_col if toml_side.desc_col.strip() else None
    elif suggested is not None and suggested.description_col is not None:
        desc_col = suggested.description_col
    else:
        desc_col = "description"

    currency_col = _require_opt_str(raw_side, "currency_col")
    if currency_col is None and toml_side is not None and toml_side.currency_col is not None:
        currency_col = toml_side.currency_col
    if currency_col is None and "currency_col" not in raw_side and suggested is not None:
        currency_col = suggested.currency_col

    id_col = _require_opt_str(raw_side, "id_col")
    if id_col is None and toml_side is not None and toml_side.id_col is not None:
        id_col = toml_side.id_col
    if id_col is None and "id_col" not in raw_side and suggested is not None:
        id_col = suggested.record_id_col

    counterparty_col = _require_opt_str(raw_side, "counterparty_col")
    if (
        counterparty_col is None
        and toml_side is not None
        and toml_side.counterparty_col is not None
    ):
        counterparty_col = toml_side.counterparty_col
    if counterparty_col is None and "counterparty_col" not in raw_side and suggested is not None:
        counterparty_col = suggested.counterparty_col

    strong_key_col = _require_opt_str(raw_side, "strong_key_col")
    if (
        strong_key_col is None
        and toml_side is not None
        and toml_side.strong_key_col is not None
    ):
        strong_key_col = toml_side.strong_key_col

    value_date_col = _require_opt_str(raw_side, "value_date_col")
    if (
        value_date_col is None
        and toml_side is not None
        and toml_side.value_date_col is not None
    ):
        value_date_col = toml_side.value_date_col

    columns = CsvColumnMapping(
        booking_date=date_col,
        amount=amount_col,
        credit_column=credit_col,
        debit_column=debit_col,
        description=desc_col,
        currency=currency_col,
        strong_key=strong_key_col,
        counterparty=counterparty_col,
        value_date=value_date_col,
        record_id=id_col,
    )

    date_fmt_key = (
        _require_opt_str(raw_side, "date_format")
        or (
            toml_side.date_format
            if toml_side is not None and toml_side.date_format is not None
            else None
        )
        or "auto"
    )
    if date_fmt_key not in _DATE_FORMAT_MAP:
        raise ConfigurationError(
            "Formato de data inválido.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": f"{side.value.lower()}.date_format"},
        )
    dec_key = (
        _require_opt_str(raw_side, "decimal_convention")
        or (
            toml_side.decimal_convention
            if toml_side is not None and toml_side.decimal_convention is not None
            else None
        )
        or "auto"
    )
    if dec_key not in _DECIMAL_CONVENTION_MAP:
        raise ConfigurationError(
            "Convenção decimal inválida.",
            code="INVALID_CONFIG_VALUE",
            safe_context={"field": f"{side.value.lower()}.decimal_convention"},
        )

    default_skip = (
        toml_side.skip_rows
        if toml_side is not None and toml_side.skip_rows is not None
        else (insp.skip_rows if insp is not None else 0)
    )
    skip_rows = _require_int_field(raw_side, "skip_rows", default=default_skip, minimum=0)

    if "ignore_description_patterns" in raw_side:
        ignore_patterns = _parse_ignore_patterns(
            raw_side.get("ignore_description_patterns"),
            field=f"{side.value.lower()}.ignore_description_patterns",
        )
    elif toml_side is not None and toml_side.ignore_description_patterns is not None:
        ignore_patterns = toml_side.ignore_description_patterns
    elif insp is not None:
        ignore_patterns = insp.suggested_ignore_patterns
    else:
        ignore_patterns = ()

    if resolved_fmt == "xlsx":
        sheet_name = _require_opt_str(raw_side, "sheet")
        if sheet_name is None and toml_side is not None and toml_side.sheet is not None:
            sheet_name = toml_side.sheet
        if sheet_name is None and insp is not None:
            sheet_name = insp.selected_sheet
        xlsx_opts = XlsxLoadOptions(
            mapping=columns,
            sheet_name=sheet_name,
            default_currency=default_currency,
            decimal_convention=_DECIMAL_CONVENTION_MAP[dec_key],
            date_format=_DATE_FORMAT_MAP[date_fmt_key],
            timezone_name=config.window.timezone_name,
            allow_naive_timestamps=allow_naive_timestamps,
            skip_rows=skip_rows,
            ignore_description_patterns=ignore_patterns,
            strict=strict_mode,
            base_dir=temp_dir,
        )
        try:
            load_out = XlsxRecordLoader(xlsx_opts).load(uploaded.path, side=side, config=config)
        except InputSecurityError as exc:
            if (
                not desc_explicit
                and exc.code == "MISSING_REQUIRED_COLUMNS"
                and exc.safe_context.get("missing_roles") == "description"
            ):
                fallback_opts = replace(xlsx_opts, mapping=replace(columns, description=None))
                load_out = XlsxRecordLoader(fallback_opts).load(
                    uploaded.path, side=side, config=config
                )
            else:
                raise
        return load_out, "xlsx", (id_col is not None)

    csv_encoding = encoding_opt or (insp.encoding if insp is not None else "utf-8-sig")
    raw_delim = _require_opt_str(raw_side, "delimiter")
    delimiter = _parse_delimiter_value(
        raw_delim,
        allowed=_ALLOWED_INPUT_DELIMITERS,
        field=f"{side.value.lower()}.delimiter",
    )
    if delimiter is None and toml_side is not None and toml_side.delimiter is not None:
        delimiter = toml_side.delimiter
    if delimiter is None and insp is not None:
        delimiter = insp.delimiter

    csv_opts = CsvLoadOptions(
        columns=columns,
        default_currency=default_currency,
        decimal_convention=_DECIMAL_CONVENTION_MAP[dec_key],
        date_mode=_DATE_FORMAT_MAP[date_fmt_key],
        allow_naive_timestamps=allow_naive_timestamps,
        timezone_name=config.window.timezone_name,
        delimiter=delimiter,
        encoding=csv_encoding,
        skip_rows=skip_rows,
        strict=strict_mode,
        base_dir=temp_dir,
        ignore_description_patterns=ignore_patterns,
    )
    try:
        load_out = CsvRecordLoader(csv_opts).load(uploaded.path, side=side, config=config)
    except InputSecurityError as exc:
        if (
            not desc_explicit
            and exc.code == "MISSING_REQUIRED_COLUMNS"
            and exc.safe_context.get("missing_roles") == "description"
        ):
            fallback_csv_opts = replace(csv_opts, columns=replace(columns, description=None))
            load_out = CsvRecordLoader(fallback_csv_opts).load(
                uploaded.path, side=side, config=config
            )
        else:
            raise
    return load_out, "csv", (id_col is not None)


def _serialize_local_record(
    record: CanonicalRecord | None,
    *,
    side: Side,
    record_id: str,
) -> dict[str, JsonValue]:
    if record is None:
        return {
            "record_id": record_id,
            "side": side.value,
            "date": "",
            "amount_minor": None,
            "amount_formatted": "",
            "currency": "",
            "description": "",
            "counterparty": None,
        }
    return {
        "record_id": record.record_id,
        "side": record.side.value,
        "date": record.booking_date.isoformat(),
        "amount_minor": record.money.amount_minor,
        "amount_formatted": format_minor_currency(record.money.amount_minor, record.money.currency),
        "currency": record.money.currency.code,
        "description": record.description_normalized,
        "counterparty": record.counterparty,
    }


def _serialize_explanation_ui(exp: AmountExplanation) -> dict[str, JsonValue]:
    return {
        "currency": exp.currency.code,
        "left_total_minor": exp.left_total_minor,
        "right_total_minor": exp.right_total_minor,
        "fee_minor": exp.fee_minor,
        "adjustment_minor": exp.adjustment_minor,
        "residual_minor": exp.residual_minor,
        "fee_rule_name": exp.fee_rule_name,
        "left_total_formatted": format_minor_currency(exp.left_total_minor, exp.currency),
        "right_total_formatted": format_minor_currency(exp.right_total_minor, exp.currency),
        "fee_formatted": format_minor_currency(exp.fee_minor, exp.currency),
        "fee_signed_formatted": format_signed_minor_currency(exp.fee_minor, exp.currency),
        "residual_formatted": format_minor_currency(exp.residual_minor, exp.currency),
        "equation": format_amount_equation(exp),
    }


def _serialize_hypothesis_ui(
    hyp: CandidateHypothesis,
    record_index: Mapping[tuple[Side, str], CanonicalRecord],
) -> dict[str, JsonValue]:
    left_recs: list[JsonValue] = [
        _serialize_local_record(record_index.get((Side.LEFT, lid)), side=Side.LEFT, record_id=lid)
        for lid in hyp.left_ids
    ]
    right_recs: list[JsonValue] = [
        _serialize_local_record(
            record_index.get((Side.RIGHT, rid)), side=Side.RIGHT, record_id=rid
        )
        for rid in hyp.right_ids
    ]
    return {
        "left_ids": list(hyp.left_ids),
        "right_ids": list(hyp.right_ids),
        "left_records": left_recs,
        "right_records": right_recs,
        "cardinality": _CARDINALITY_LABELS[hyp.cardinality],
        "rule_name": hyp.rule_name,
        "cost_units": hyp.cost_units,
        "evidence": list(hyp.evidence),
        "explanation": _serialize_explanation_ui(hyp.explanation),
    }


def _serialize_reconciliation_response(
    result: ReconciliationResult,
    *,
    records: Sequence[CanonicalRecord],
    state_version: int,
    left_ignored_rows: int,
    right_ignored_rows: int,
    applied_confirms: int,
    applied_acks: int,
) -> dict[str, JsonValue]:
    record_index: dict[tuple[Side, str], CanonicalRecord] = {
        (rec.side, rec.record_id): rec for rec in records
    }
    financial_summary = _compute_financial_summary(result, records)

    confirmed_items: list[JsonValue] = []
    for dec in sorted(result.confirmed, key=lambda d: (d.decision_id, d.left_ids, d.right_ids)):
        confirmed_items.append(
            _serialize_confirmed_item(dec, record_index)
        )

    ambiguous_items: list[JsonValue] = []
    for case in sorted(
        result.ambiguous, key=lambda a: (a.case_id, a.kind.value, a.left_ids, a.right_ids)
    ):
        ambiguous_items.append(_serialize_ambiguous_item(case, record_index))

    unmatched_items: list[JsonValue] = []
    for unm in sorted(result.unmatched, key=lambda u: (u.side.value, u.record_id)):
        unmatched_items.append(_serialize_unmatched_item(unm, record_index))

    quarantined_items: list[JsonValue] = []
    for qrec in sorted(
        result.quarantined,
        key=lambda q: (q.side.value, q.row_number, q.error_code, q.raw_fingerprint_sha256),
    ):
        quarantined_items.append(_serialize_quarantined_item(qrec))

    metrics = result.metrics
    audit = result.audit
    audit_payload: dict[str, JsonValue] = {
        "engine_version": audit.engine_version,
        "schema_version": audit.schema_version,
        "seed": audit.seed,
        "config_fingerprint": audit.config_fingerprint,
        "left_source_sha256": audit.left_source_sha256,
        "right_source_sha256": audit.right_source_sha256,
    }
    if audit.manual_decisions_hash is not None or audit.manual_overrides_count > 0:
        audit_payload["manual_decisions_hash"] = audit.manual_decisions_hash
        audit_payload["manual_overrides_count"] = audit.manual_overrides_count

    return {
        "state_version": state_version,
        "result_version": state_version,
        "summary": {
            "partial_result": bool(result.quarantined),
            "metrics": {
                "confirmed_groups": metrics.confirmed_groups,
                "ambiguous_cases": metrics.ambiguous_cases,
                "budget_exceeded_cases": metrics.budget_exceeded_cases,
                "left_total": metrics.left_total,
                "right_total": metrics.right_total,
                "left_confirmed": metrics.left_confirmed,
                "right_confirmed": metrics.right_confirmed,
                "left_ambiguous": metrics.left_ambiguous,
                "right_ambiguous": metrics.right_ambiguous,
                "left_unmatched": metrics.left_unmatched,
                "right_unmatched": metrics.right_unmatched,
                "quarantined_total": metrics.quarantined_total,
            },
            "financial_by_currency": list(financial_summary),
        },
        "confirmed": confirmed_items,
        "ambiguous": ambiguous_items,
        "unmatched": unmatched_items,
        "quarantined": quarantined_items,
        "applied_decisions_count": {
            "confirm_matches": applied_confirms,
            "acknowledge_unmatched": applied_acks,
        },
        "ignored_rows": {
            "left": left_ignored_rows,
            "right": right_ignored_rows,
        },
        "audit": audit_payload,
    }


def _serialize_confirmed_item(
    dec: MatchDecision,
    record_index: Mapping[tuple[Side, str], CanonicalRecord],
) -> dict[str, JsonValue]:
    left_recs: list[JsonValue] = [
        _serialize_local_record(record_index.get((Side.LEFT, lid)), side=Side.LEFT, record_id=lid)
        for lid in dec.left_ids
    ]
    right_recs: list[JsonValue] = [
        _serialize_local_record(
            record_index.get((Side.RIGHT, rid)), side=Side.RIGHT, record_id=rid
        )
        for rid in dec.right_ids
    ]
    return {
        "decision_id": dec.decision_id,
        "cardinality": _CARDINALITY_LABELS[dec.cardinality],
        "rule_name": dec.rule_name,
        "cost_units": dec.cost_units,
        "competing_candidates_count": dec.competing_candidates_count,
        "evidence": list(dec.evidence),
        "left_ids": list(dec.left_ids),
        "right_ids": list(dec.right_ids),
        "left_records": left_recs,
        "right_records": right_recs,
        "explanation": _serialize_explanation_ui(dec.explanation),
    }


def _serialize_ambiguous_item(
    case: AmbiguousCase,
    record_index: Mapping[tuple[Side, str], CanonicalRecord],
) -> dict[str, JsonValue]:
    sorted_hyps = sorted(
        case.hypotheses,
        key=lambda h: (
            h.cost_units,
            h.left_ids,
            h.right_ids,
            h.rule_name,
            h.explanation.fee_rule_name or "",
            h.explanation.fee_minor,
            h.explanation.residual_minor,
        ),
    )
    left_recs: list[JsonValue] = [
        _serialize_local_record(record_index.get((Side.LEFT, lid)), side=Side.LEFT, record_id=lid)
        for lid in case.left_ids
    ]
    right_recs: list[JsonValue] = [
        _serialize_local_record(
            record_index.get((Side.RIGHT, rid)), side=Side.RIGHT, record_id=rid
        )
        for rid in case.right_ids
    ]
    return {
        "case_id": case.case_id,
        "kind": case.kind.value,
        "reason": case.reason,
        "left_ids": list(case.left_ids),
        "right_ids": list(case.right_ids),
        "left_records": left_recs,
        "right_records": right_recs,
        "hypotheses": [_serialize_hypothesis_ui(h, record_index) for h in sorted_hyps],
    }


def _serialize_unmatched_item(
    unm: UnmatchedRecord,
    record_index: Mapping[tuple[Side, str], CanonicalRecord],
) -> dict[str, JsonValue]:
    rec_data = _serialize_local_record(
        record_index.get((unm.side, unm.record_id)),
        side=unm.side,
        record_id=unm.record_id,
    )
    rec_data["reason_code"] = unm.reason_code.value
    rec_data["detail"] = unm.detail
    rec_data["nearest_candidate_id"] = unm.nearest_candidate_id
    return rec_data


def _serialize_quarantined_item(qrec: QuarantineRecord) -> dict[str, JsonValue]:
    return {
        "side": qrec.side.value,
        "row_number": qrec.row_number,
        "error_code": redact_text(qrec.error_code, max_len=80),
        "field_name": redact_text(qrec.field_name, max_len=80) if qrec.field_name else None,
        "record_id": redact_text(qrec.record_id, max_len=80) if qrec.record_id else None,
    }


_PT_ERROR_MESSAGES: dict[str, str] = {
    "MISSING_REQUIRED_COLUMNS": (
        "Colunas obrigatórias não encontradas no arquivo. "
        "Abra 'Ajustar colunas e leitura' e selecione as colunas corretas."
    ),
    "AMBIGUOUS_DATE_FORMAT": (
        "Formato de data ambíguo no arquivo. "
        "Escolha explicitamente o formato de data (BR, ISO ou US) em 'Ajustar colunas e leitura'."
    ),
    "INVALID_AMOUNT_FORMAT": (
        "Um valor monetário não pôde ser lido. "
        "Verifique a coluna de valor ou ative o modo tolerante nas opções avançadas."
    ),
    "MANUAL_DECISION_AMOUNT_MISMATCH": (
        "A revisão manual escolhida não fecha a soma exata dos valores (invariante aritmética)."
    ),
    "MANUAL_DECISION_FEE_MISMATCH": (
        "O valor/sinal da taxa na revisão manual não corresponde à regra de taxa configurada."
    ),
    "MANUAL_DECISION_AMBIGUOUS_FEE_DIRECTION": (
        "A direção da taxa (+ ou -) é ambígua dentro da tolerância; informe fee_amount_minor."
    ),
    "MANUAL_DECISION_CONFLICT": (
        "Conflito nas revisões manuais: um mesmo lançamento foi usado em mais de uma decisão."
    ),
    "MANUAL_DECISION_UNKNOWN_RECORD": (
        "A revisão manual aponta para um lançamento que não existe nos arquivos atuais."
    ),
    "MANUAL_DECISION_CURRENCY_MISMATCH": (
        "A revisão manual mistura lançamentos de moedas diferentes."
    ),
    "MANUAL_DECISION_UNKNOWN_FEE_RULE": (
        "A revisão manual referencia uma regra de taxa que não está configurada."
    ),
    "MANUAL_DECISION_GROUP_SIZE_EXCEEDED": (
        "A revisão manual excede o tamanho máximo permitido de grupo."
    ),
    "ZIP_SLIP_DETECTED": "Arquivo Excel rejeitado por segurança (caminho interno inválido no ZIP).",
    "XXE_FORBIDDEN": "Arquivo rejeitado por segurança (declaração XML/XXE não permitida).",
    "ZIP_EXPANSION_RATIO_EXCEEDED": (
        "Arquivo Excel rejeitado por segurança (taxa de descompressão excessiva)."
    ),
    "ZIP_UNCOMPRESSED_LIMIT_EXCEEDED": (
        "Arquivo Excel rejeitado por segurança (tamanho descomprimido acima do limite)."
    ),
    "FILE_SIZE_LIMIT_EXCEEDED": "O arquivo excede o tamanho máximo permitido.",
    "INVALID_TOML_CONFIG": "Arquivo lastro.toml inválido ou com sintaxe incorreta.",
    "INVALID_DECISIONS_FILE": "Arquivo decisions.json inválido ou fora do formato esperado.",
}


def _http_status_for_lastro_error(err: LastroError) -> int:
    if isinstance(err, (InvariantViolationError, CurrencyMismatchError)):
        return int(HTTPStatus.UNPROCESSABLE_ENTITY)
    if err.code.startswith("MANUAL_DECISION_") or err.code == "INVALID_MANUAL_OVERRIDE":
        return int(HTTPStatus.UNPROCESSABLE_ENTITY)
    if isinstance(err, ResourceLimitError):
        if err.code == "FILE_SIZE_LIMIT_EXCEEDED":
            return int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        return int(HTTPStatus.UNPROCESSABLE_ENTITY)
    return int(HTTPStatus.BAD_REQUEST)


def _safe_error_message_pt(err: LastroError) -> str:
    mapped = _PT_ERROR_MESSAGES.get(err.code)
    if mapped is not None:
        return mapped
    return redact_text(err.message, max_len=240)


class _LastroHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: UIServerConfig,
        session_token: str,
        session: _UISessionState,
        on_shutdown: Callable[[], None] | None = None,
    ) -> None:
        self.ui_config = config
        self.session_token = session_token
        self.session = session
        self._on_shutdown = on_shutdown
        self._preset_configs = _build_preset_configs()
        self._window_callbacks_lock = threading.Lock()
        self._window_callbacks: WindowControlCallbacks | None = config.window_callbacks
        super().__init__(server_address, _LastroUIRequestHandler)

    def request_shutdown(self) -> None:
        if self._on_shutdown is not None:
            self._on_shutdown()

    def get_window_callbacks(self) -> WindowControlCallbacks | None:
        with self._window_callbacks_lock:
            return self._window_callbacks

    def set_window_callbacks(self, callbacks: WindowControlCallbacks | None) -> None:
        if callbacks is not None and not isinstance(callbacks, WindowControlCallbacks):
            raise TypeError(
                "callbacks must be WindowControlCallbacks | None, "
                f"got {type(callbacks).__name__}"
            )
        with self._window_callbacks_lock:
            self._window_callbacks = callbacks

    @property
    def allowed_hosts(self) -> frozenset[str]:
        port = self.server_port
        return frozenset({f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"})

    @property
    def allowed_origins(self) -> frozenset[str]:
        port = self.server_port
        return frozenset(
            {
                f"http://127.0.0.1:{port}",
                f"http://localhost:{port}",
                f"http://[::1]:{port}",
            }
        )


class _LastroIPv6HTTPServer(_LastroHTTPServer):
    address_family = socket.AF_INET6


class _LastroUIRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        # Never log request paths, tokens, filenames, or PII to stderr.
        return

    @property
    def _app_server(self) -> _LastroHTTPServer:
        if not isinstance(self.server, _LastroHTTPServer):
            raise RuntimeError("Request handler requires _LastroHTTPServer")
        return self.server

    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for header_name, header_val in extra_headers.items():
                self.send_header(header_name, header_val)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: Mapping[str, JsonValue]) -> None:
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
        self._send_bytes(status, encoded, content_type="application/json; charset=utf-8")

    def _send_error_json(self, status: int, code: str, message: str) -> None:
        self._send_json(
            status,
            {
                "error": {
                    "code": redact_text(code, max_len=64),
                    "message": redact_text(message, max_len=240),
                }
            },
        )

    def _check_host_header(self) -> bool:
        raw_host = self.headers.get("Host")
        if raw_host is None:
            self._send_error_json(
                int(HTTPStatus.FORBIDDEN),
                "FORBIDDEN_HOST",
                "Cabeçalho Host ausente ou não permitido.",
            )
            return False
        if raw_host.strip().lower() not in self._app_server.allowed_hosts:
            self._send_error_json(
                int(HTTPStatus.FORBIDDEN),
                "FORBIDDEN_HOST",
                "Requisição bloqueada: cabeçalho Host fora do loopback local.",
            )
            return False
        return True

    def _check_post_security(self) -> bool:
        provided_token = self.headers.get("X-Lastro-Token")
        if not provided_token or not hmac.compare_digest(
            provided_token, self._app_server.session_token
        ):
            self._send_error_json(
                int(HTTPStatus.FORBIDDEN),
                "INVALID_SESSION_TOKEN",
                "Token de sessão ausente ou inválido. Recarregue a página do Lastro.",
            )
            return False

        origin = self.headers.get("Origin")
        if origin is not None and origin.strip().lower() not in self._app_server.allowed_origins:
            self._send_error_json(
                int(HTTPStatus.FORBIDDEN),
                "FORBIDDEN_ORIGIN",
                "Requisição bloqueada: origem externa não permitida.",
            )
            return False

        sec_fetch_site = self.headers.get("Sec-Fetch-Site")
        if sec_fetch_site is not None and sec_fetch_site.strip().lower() not in {
            "same-origin",
            "none",
        }:
            self._send_error_json(
                int(HTTPStatus.FORBIDDEN),
                "FORBIDDEN_FETCH_SITE",
                "Requisição bloqueada: política Sec-Fetch-Site violada.",
            )
            return False

        return True

    def _read_bounded_body(self, *, max_bytes: int) -> bytes | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_error_json(
                int(HTTPStatus.LENGTH_REQUIRED),
                "LENGTH_REQUIRED",
                "Cabeçalho Content-Length obrigatório nesta operação.",
            )
            return None
        stripped_len = raw_len.strip()
        if not stripped_len.isascii() or not stripped_len.isdigit():
            self._send_error_json(
                int(HTTPStatus.BAD_REQUEST),
                "INVALID_CONTENT_LENGTH",
                "Cabeçalho Content-Length inválido.",
            )
            return None
        content_length = int(stripped_len)
        if content_length > max_bytes:
            self._send_error_json(
                int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE),
                "PAYLOAD_TOO_LARGE",
                "O tamanho do arquivo ou requisição excede o limite configurado.",
            )
            return None

        remaining = content_length
        chunks = bytearray()
        while remaining > 0:
            chunk = self.rfile.read(min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                self._send_error_json(
                    int(HTTPStatus.BAD_REQUEST),
                    "INCOMPLETE_REQUEST_BODY",
                    "Corpo da requisição encerrado antes do esperado.",
                )
                return None
            chunks.extend(chunk)
            remaining -= len(chunk)
            if len(chunks) > max_bytes:
                self._send_error_json(
                    int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE),
                    "PAYLOAD_TOO_LARGE",
                    "O tamanho do arquivo ou requisição excede o limite configurado.",
                )
                return None
        return bytes(chunks)

    def do_GET(self) -> None:
        if not self._check_host_header():
            return
        parsed = urlsplit(self.path)
        route = parsed.path

        try:
            if route == "/":
                html_bytes = render_index_html(
                    session_token=self._app_server.session_token,
                    version=__version__,
                    window_controls=self._app_server.ui_config.window_controls,
                    allow_shutdown=self._app_server.ui_config.allow_shutdown,
                )
                self._send_bytes(
                    int(HTTPStatus.OK),
                    html_bytes,
                    content_type="text/html; charset=utf-8",
                )
                return
            if route == "/static/app.css":
                self._send_bytes(
                    int(HTTPStatus.OK),
                    load_app_css(),
                    content_type="text/css; charset=utf-8",
                )
                return
            if route == "/static/app.js":
                self._send_bytes(
                    int(HTTPStatus.OK),
                    load_app_js(),
                    content_type="application/javascript; charset=utf-8",
                )
                return
            if route == "/static/lastro.svg":
                self._send_bytes(
                    int(HTTPStatus.OK),
                    load_app_svg(),
                    content_type="image/svg+xml",
                )
                return
            if route == "/static/lastro.ico":
                self._send_bytes(
                    int(HTTPStatus.OK),
                    load_app_ico(),
                    content_type="image/x-icon",
                )
                return
            if route == "/api/health":
                self._send_json(
                    int(HTTPStatus.OK),
                    {
                        "ok": True,
                        "version": __version__,
                        "presets": list(_UI_PRESET_IDS),
                        "preset_configs": dict(self._app_server._preset_configs),
                        "max_upload_bytes": self._app_server.ui_config.max_upload_bytes,
                        "window_controls": self._app_server.ui_config.window_controls,
                        "allow_shutdown": self._app_server.ui_config.allow_shutdown,
                    },
                )
                return
            self._send_error_json(
                int(HTTPStatus.NOT_FOUND),
                "NOT_FOUND",
                "Recurso não encontrado.",
            )
        except LastroError as err:
            self._send_error_json(
                _http_status_for_lastro_error(err),
                err.code,
                _safe_error_message_pt(err),
            )
        except Exception:
            self._send_error_json(
                int(HTTPStatus.INTERNAL_SERVER_ERROR),
                "INTERNAL_ERROR",
                "Erro interno inesperado ao atender a solicitação.",
            )

    def do_POST(self) -> None:
        if not self._check_host_header():
            return
        if not self._check_post_security():
            return

        parsed = urlsplit(self.path)
        route = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=False)

        try:
            if route == "/api/upload":
                self._handle_upload(query)
                return
            if route == "/api/inspect":
                self._handle_inspect()
                return
            if route == "/api/reconcile":
                self._handle_reconcile()
                return
            if route == "/api/export/html":
                self._handle_export_html()
                return
            if route == "/api/export/csv":
                self._handle_export_csv()
                return
            if route == "/api/export/decisions":
                self._handle_export_decisions()
                return
            if route == "/api/export/toml":
                self._handle_export_toml()
                return
            if route == "/api/shutdown":
                self._handle_shutdown()
                return
            if route in {
                "/api/window/minimize",
                "/api/window/toggle-maximize",
                "/api/window/close",
            }:
                self._handle_window_action(route)
                return
            self._send_error_json(
                int(HTTPStatus.NOT_FOUND),
                "NOT_FOUND",
                "Endpoint da API não encontrado.",
            )
        except LastroError as err:
            self._send_error_json(
                _http_status_for_lastro_error(err),
                err.code,
                _safe_error_message_pt(err),
            )
        except UnicodeError:
            self._send_error_json(
                int(HTTPStatus.BAD_REQUEST),
                "INPUT_DECODE_ERROR",
                "Falha ao decodificar o texto do arquivo. Tente alterar o encoding.",
            )
        except Exception:
            self._send_error_json(
                int(HTTPStatus.INTERNAL_SERVER_ERROR),
                "INTERNAL_ERROR",
                "Erro interno inesperado ao processar a solicitação.",
            )

    def _handle_upload(self, query: Mapping[str, list[str]]) -> None:
        slot_values = query.get("slot")
        slot = slot_values[0].strip().lower() if slot_values else ""
        if slot not in _SLOT_ALLOWED_EXTENSIONS:
            raise ConfigurationError(
                "Slot de envio inválido; use left, right, config ou decisions.",
                code="INVALID_UPLOAD_SLOT",
                safe_context={"field": "slot"},
            )

        body = self._read_bounded_body(
            max_bytes=self._app_server.ui_config.max_upload_bytes
        )
        if body is None:
            return
        if not body:
            raise InputSecurityError(
                "O arquivo enviado está vazio.",
                code="EMPTY_UPLOAD",
                safe_context={"slot": slot},
            )

        display_name = _sanitize_display_filename(
            self.headers.get("X-Lastro-Filename"),
            fallback_slot=slot,
        )
        ext = Path(display_name).suffix.lower()
        if ext not in _GLOBAL_ALLOWED_EXTENSIONS or ext not in _SLOT_ALLOWED_EXTENSIONS[slot]:
            allowed_str = ", ".join(sorted(_SLOT_ALLOWED_EXTENSIONS[slot]))
            raise InputSecurityError(
                f"Extensão de arquivo não permitida para este campo (use {allowed_str}).",
                code="UNSUPPORTED_FILE_EXTENSION",
                safe_context={"slot": slot},
            )

        session = self._app_server.session
        temp_dir = session.temp_dir
        random_name = f"upload_{secrets.token_hex(16)}{ext}"
        target_path = temp_dir / random_name
        atomic_write_bytes(target_path, body, base_dir=temp_dir, overwrite=False)

        try:
            file_id = secrets.token_hex(12)
            if slot in {"left", "right"}:
                inspection = inspect_source(
                    target_path,
                    base_dir=temp_dir,
                    allow_symlinks=False,
                )
                slot_obj = _UploadedSlot(
                    file_id=file_id,
                    slot=slot,
                    path=target_path,
                    display_name=display_name,
                    size_bytes=len(body),
                    extension=ext,
                    inspection=inspection,
                )
                state_version = session.set_slot(slot_obj)
                self._send_json(
                    int(HTTPStatus.OK),
                    {
                        "file_id": file_id,
                        "slot": slot,
                        "display_name": display_name,
                        "size_bytes": len(body),
                        "state_version": state_version,
                        "inspection": inspection.to_dict(),
                    },
                )
                return

            if slot == "config":
                loaded_cfg = load_run_config(
                    target_path,
                    base_dir=temp_dir,
                    allow_symlinks=False,
                )
                slot_obj = _UploadedSlot(
                    file_id=file_id,
                    slot=slot,
                    path=target_path,
                    display_name=display_name,
                    size_bytes=len(body),
                    extension=ext,
                )
                state_version = session.set_slot(slot_obj, loaded_config=loaded_cfg)
                self._send_json(
                    int(HTTPStatus.OK),
                    {
                        "file_id": file_id,
                        "slot": slot,
                        "display_name": display_name,
                        "size_bytes": len(body),
                        "state_version": state_version,
                        "config": _serialize_run_file_config(loaded_cfg),
                    },
                )
                return

            loaded_decisions = load_manual_decisions(
                target_path,
                base_dir=temp_dir,
                allow_symlinks=False,
            )
            slot_obj = _UploadedSlot(
                file_id=file_id,
                slot=slot,
                path=target_path,
                display_name=display_name,
                size_bytes=len(body),
                extension=ext,
            )
            state_version = session.set_slot(slot_obj, loaded_decisions=loaded_decisions)
            self._send_json(
                int(HTTPStatus.OK),
                {
                    "file_id": file_id,
                    "slot": slot,
                    "display_name": display_name,
                    "size_bytes": len(body),
                    "state_version": state_version,
                    "confirm_matches_count": len(loaded_decisions.confirms),
                    "acknowledge_unmatched_count": len(loaded_decisions.acknowledgements),
                    "decisions": _serialize_manual_decisions(loaded_decisions),
                },
            )
        except Exception:
            target_path.unlink(missing_ok=True)
            raise

    def _handle_inspect(self) -> None:
        body = self._read_bounded_body(
            max_bytes=self._app_server.ui_config.max_api_json_bytes
        )
        if body is None:
            return
        payload = _parse_json_object(body)
        slot = _require_opt_str(payload, "slot")
        if slot not in {"left", "right"}:
            raise ConfigurationError(
                "Informe slot 'left' ou 'right' para inspecionar.",
                code="INVALID_UPLOAD_SLOT",
                safe_context={"field": "slot"},
            )
        sheet_name = _require_opt_str(payload, "sheet_name")
        session = self._app_server.session
        slot_obj = session.get_slot(slot)
        if slot_obj is None:
            raise InputSecurityError(
                "Nenhum arquivo foi carregado neste lado ainda.",
                code="MISSING_UPLOADED_FILE",
                safe_context={"slot": slot},
            )

        inspection = inspect_source(
            slot_obj.path,
            sheet_name=sheet_name,
            base_dir=session.temp_dir,
            allow_symlinks=False,
        )
        _, state_version = session.update_inspection(slot, inspection)
        self._send_json(
            int(HTTPStatus.OK),
            {
                "file_id": slot_obj.file_id,
                "slot": slot,
                "display_name": slot_obj.display_name,
                "size_bytes": slot_obj.size_bytes,
                "state_version": state_version,
                "inspection": inspection.to_dict(),
            },
        )

    def _handle_reconcile(self) -> None:
        body = self._read_bounded_body(
            max_bytes=self._app_server.ui_config.max_api_json_bytes
        )
        if body is None:
            return
        payload = _parse_json_object(body)

        session = self._app_server.session
        run_state_version = session.get_state_version()
        left_slot = session.get_slot("left")
        right_slot = session.get_slot("right")
        if left_slot is None or right_slot is None:
            raise InputSecurityError(
                "Envie os dois arquivos (Planilha/ERP e Extrato bancário) antes de conciliar.",
                code="MISSING_UPLOADED_FILE",
            )

        ignore_uploaded = _require_bool_field(
            payload, "ignore_uploaded_config", default=False
        )
        base_cfg = None if ignore_uploaded else session.get_uploaded_config()
        has_base = base_cfg is not None

        engine_name = _require_opt_str(payload, "engine") or (
            base_cfg.engine if base_cfg is not None and base_cfg.engine is not None else "global"
        )
        raw_currency = (
            _require_opt_str(payload, "currency")
            or (
                base_cfg.currency.code
                if base_cfg is not None and base_cfg.currency is not None
                else "BRL"
            )
        ).strip().upper()
        try:
            currency = CurrencyCode(raw_currency)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(
                "Código de moeda ISO 4217 inválido.",
                code="INVALID_CURRENCY_CONFIG",
                safe_context={"field": "currency"},
            ) from exc

        default_tz = (base_cfg.timezone or "UTC") if base_cfg is not None else "America/Sao_Paulo"
        default_days_before = (
            base_cfg.days_before
            if base_cfg is not None and base_cfg.days_before is not None
            else (1 if has_base else 0)
        )
        default_days_after = (
            base_cfg.days_after
            if base_cfg is not None and base_cfg.days_after is not None
            else (3 if has_base else 2)
        )
        default_cal = (
            base_cfg.calendar_mode
            if base_cfg is not None and base_cfg.calendar_mode is not None
            else ("calendar" if has_base else "business")
        )

        timezone_name = _require_opt_str(payload, "timezone") or default_tz
        days_before = _require_int_field(
            payload, "days_before", default=default_days_before, minimum=0
        )
        days_after = _require_int_field(
            payload, "days_after", default=default_days_after, minimum=0
        )
        calendar_mode_key = _require_opt_str(payload, "calendar_mode") or default_cal
        if calendar_mode_key not in _CALENDAR_MODE_MAP:
            raise ConfigurationError(
                "Modo de calendário inválido; use 'business' ou 'calendar'.",
                code="INVALID_CALENDAR_MODE",
                safe_context={"field": "calendar_mode"},
            )
        if "holidays_preset" in payload:
            raw_preset = _require_opt_str(payload, "holidays_preset")
            holidays_preset: str | None = (
                None if (raw_preset is None or raw_preset == "none") else raw_preset
            )
        else:
            holidays_preset = base_cfg.holidays_preset if base_cfg is not None else None
        if "holidays" in payload:
            holidays = _parse_holidays_list(payload.get("holidays"))
        elif base_cfg is not None and base_cfg.holidays is not None:
            holidays = base_cfg.holidays
        else:
            holidays = ()

        max_residual_minor = _require_int_field(
            payload,
            "max_residual_minor",
            default=(
                base_cfg.max_residual_minor
                if base_cfg is not None and base_cfg.max_residual_minor is not None
                else 0
            ),
            minimum=0,
        )
        tie_epsilon = _require_int_field(
            payload,
            "tie_epsilon",
            default=(
                base_cfg.tie_epsilon
                if base_cfg is not None and base_cfg.tie_epsilon is not None
                else 0
            ),
            minimum=0,
        )
        description_weight = _require_int_field(
            payload,
            "description_weight",
            default=(
                base_cfg.description_weight
                if base_cfg is not None and base_cfg.description_weight is not None
                else 0
            ),
            minimum=0,
        )
        max_group_size = _require_int_field(
            payload,
            "max_group_size",
            default=(
                base_cfg.max_group_size
                if base_cfg is not None and base_cfg.max_group_size is not None
                else 6
            ),
            minimum=2,
        )
        max_component_size = _require_int_field(
            payload,
            "max_component_size",
            default=(
                base_cfg.max_component_size
                if base_cfg is not None and base_cfg.max_component_size is not None
                else 128
            ),
            minimum=2,
        )
        max_search_nodes = _require_int_field(
            payload,
            "max_search_nodes",
            default=(
                base_cfg.max_search_nodes
                if base_cfg is not None and base_cfg.max_search_nodes is not None
                else 50_000
            ),
            minimum=1,
        )
        component_timeout_ms = _require_int_field(
            payload,
            "component_timeout_ms",
            default=(
                base_cfg.component_timeout_ms
                if base_cfg is not None and base_cfg.component_timeout_ms is not None
                else 2_000
            ),
            minimum=1,
        )

        rounding_key = _require_opt_str(payload, "rounding") or (
            base_cfg.rounding
            if base_cfg is not None and base_cfg.rounding is not None
            else "half_up"
        )
        if rounding_key not in _ROUNDING_MAP:
            raise ConfigurationError(
                "Modo de arredondamento inválido.",
                code="INVALID_CONFIG_VALUE",
                safe_context={"field": "rounding"},
            )
        fee_order_key = _require_opt_str(payload, "fee_order") or (
            base_cfg.fee_order
            if base_cfg is not None and base_cfg.fee_order is not None
            else "before_sum"
        )
        if fee_order_key not in _FEE_ORDER_MAP:
            raise ConfigurationError(
                "Ordem de cálculo de taxa inválida.",
                code="INVALID_CONFIG_VALUE",
                safe_context={"field": "fee_order"},
            )
        if "fee_rules" in payload:
            fee_rules = _parse_fee_rules_list(payload.get("fee_rules"))
        elif base_cfg is not None and base_cfg.fee_rules is not None:
            fee_rules = base_cfg.fee_rules
        else:
            fee_rules = ()

        permissive = _require_bool_field(
            payload,
            "permissive",
            default=(
                bool(base_cfg.permissive)
                if base_cfg is not None and base_cfg.permissive is not None
                else False
            ),
        )
        no_ofx_fitid_key = _require_bool_field(
            payload,
            "no_ofx_fitid_key",
            default=(
                bool(base_cfg.no_ofx_fitid_key)
                if base_cfg is not None and base_cfg.no_ofx_fitid_key is not None
                else False
            ),
        )
        allow_naive_timestamps = _require_bool_field(
            payload,
            "allow_naive_timestamps",
            default=(
                bool(base_cfg.allow_naive_timestamps)
                if base_cfg is not None and base_cfg.allow_naive_timestamps is not None
                else False
            ),
        )
        seed = _require_int_field(
            payload,
            "seed",
            default=(base_cfg.seed if base_cfg is not None and base_cfg.seed is not None else 0),
        )

        csv_delim_raw = _require_opt_str(payload, "csv_delimiter") or (
            base_cfg.csv_delimiter
            if base_cfg is not None and base_cfg.csv_delimiter is not None
            else ";"
        )
        csv_delimiter = _parse_delimiter_value(
            csv_delim_raw, allowed=_ALLOWED_CSV_DELIMITERS, field="csv_delimiter"
        )
        if csv_delimiter is None:
            csv_delimiter = ";"

        config = ReconciliationConfig(
            window=DateWindowPolicy(
                days_before=days_before,
                days_after=days_after,
                calendar_mode=_CALENDAR_MODE_MAP[calendar_mode_key],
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
            rounding_mode=_ROUNDING_MAP[rounding_key],
            fee_calculation_order=_FEE_ORDER_MAP[fee_order_key],
            fee_rules=fee_rules,
            strict_invariants=True,
            seed=seed,
        )

        raw_left_obj = payload.get("left")
        raw_right_obj = payload.get("right")
        raw_left: Mapping[str, object] = (
            raw_left_obj if isinstance(raw_left_obj, Mapping) else {}
        )
        raw_right: Mapping[str, object] = (
            raw_right_obj if isinstance(raw_right_obj, Mapping) else {}
        )

        strict_mode = not permissive
        use_fitid_as_strong_key = not no_ofx_fitid_key

        left_load, left_fmt, left_has_custom_id = _load_uploaded_side(
            uploaded=left_slot,
            side=Side.LEFT,
            raw_side=raw_left,
            toml_side=base_cfg.left if base_cfg is not None else None,
            config=config,
            default_currency=currency,
            strict_mode=strict_mode,
            use_fitid_as_strong_key=use_fitid_as_strong_key,
            allow_naive_timestamps=allow_naive_timestamps,
            temp_dir=session.temp_dir,
        )
        right_load, right_fmt, right_has_custom_id = _load_uploaded_side(
            uploaded=right_slot,
            side=Side.RIGHT,
            raw_side=raw_right,
            toml_side=base_cfg.right if base_cfg is not None else None,
            config=config,
            default_currency=currency,
            strict_mode=strict_mode,
            use_fitid_as_strong_key=use_fitid_as_strong_key,
            allow_naive_timestamps=allow_naive_timestamps,
            temp_dir=session.temp_dir,
        )

        manual_decisions: ManualDecisions | None = None
        if "decisions" in payload and payload["decisions"] is not None:
            parsed_decisions = _parse_decisions_payload(payload["decisions"])
            manual_decisions = None if parsed_decisions.is_empty else parsed_decisions
        else:
            uploaded_dec = session.get_uploaded_decisions()
            if uploaded_dec is not None and not uploaded_dec.is_empty:
                manual_decisions = uploaded_dec

        pipeline = _select_pipeline(engine_name, description_weight=description_weight)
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

        trusted_ids: list[str] = []
        if left_fmt == "ofx" or not left_has_custom_id:
            trusted_ids.extend(rec.record_id for rec in left_load.records)
        if right_fmt == "ofx" or not right_has_custom_id:
            trusted_ids.extend(rec.record_id for rec in right_load.records)

        all_records = (*left_load.records, *right_load.records)
        applied_confirms = len(manual_decisions.confirms) if manual_decisions is not None else 0
        applied_acks = (
            len(manual_decisions.acknowledgements) if manual_decisions is not None else 0
        )

        snapshot = _LastReconciliation(
            state_version=run_state_version,
            result=result,
            records=all_records,
            trusted_record_ids=frozenset(trusted_ids),
            config=config,
            left_ignored_rows=left_load.ignored_rows,
            right_ignored_rows=right_load.ignored_rows,
            applied_confirms=applied_confirms,
            applied_acks=applied_acks,
            csv_delimiter=csv_delimiter,
        )
        session.set_last_reconciliation(snapshot)

        response_payload = _serialize_reconciliation_response(
            result,
            records=all_records,
            state_version=run_state_version,
            left_ignored_rows=left_load.ignored_rows,
            right_ignored_rows=right_load.ignored_rows,
            applied_confirms=applied_confirms,
            applied_acks=applied_acks,
        )
        self._send_json(int(HTTPStatus.OK), response_payload)

    def _extract_expected_state_version(self, payload: Mapping[str, object]) -> int | None:
        raw_ver = payload.get("state_version")
        if raw_ver is None:
            raw_ver = payload.get("result_version")
        if raw_ver is None:
            return None
        if not is_strict_int(raw_ver) or raw_ver < 0:
            raise ConfigurationError(
                "state_version deve ser um inteiro não negativo.",
                code="INVALID_CONFIG_VALUE",
                safe_context={"field": "state_version"},
            )
        return raw_ver

    def _require_current_snapshot(
        self, payload: Mapping[str, object]
    ) -> _LastReconciliation | None:
        expected_version = self._extract_expected_state_version(payload)
        snapshot = self._app_server.session.get_valid_reconciliation(
            expected_version=expected_version
        )
        if snapshot is None:
            self._send_error_json(
                int(HTTPStatus.CONFLICT),
                "STALE_RECONCILIATION_RESULT",
                "Nenhum resultado atual disponível para os arquivos carregados. "
                "Execute a conciliação novamente antes de exportar.",
            )
            return None
        return snapshot

    def _handle_export_html(self) -> None:
        body = self._read_bounded_body(
            max_bytes=self._app_server.ui_config.max_api_json_bytes
        )
        if body is None:
            return
        payload = _parse_json_object(body)
        redact_pii = _require_bool_field(payload, "redact_pii", default=True)

        snapshot = self._require_current_snapshot(payload)
        if snapshot is None:
            return

        html_text = HtmlResultExporter(
            HtmlExportOptions(
                redact_pii=redact_pii,
                trusted_record_ids=snapshot.trusted_record_ids,
            )
        ).render_html(snapshot.result, records=snapshot.records)
        self._send_bytes(
            int(HTTPStatus.OK),
            html_text.encode("utf-8"),
            content_type="text/html; charset=utf-8",
            extra_headers={
                "Content-Disposition": 'attachment; filename="relatorio-lastro.html"',
            },
        )

    def _handle_export_csv(self) -> None:
        body = self._read_bounded_body(
            max_bytes=self._app_server.ui_config.max_api_json_bytes
        )
        if body is None:
            return
        payload = _parse_json_object(body)
        redact_pii = _require_bool_field(payload, "redact_pii", default=True)

        snapshot = self._require_current_snapshot(payload)
        if snapshot is None:
            return

        raw_delim = _require_opt_str(payload, "delimiter")
        delimiter = (
            _parse_delimiter_value(
                raw_delim, allowed=_ALLOWED_CSV_DELIMITERS, field="delimiter"
            )
            if raw_delim is not None
            else snapshot.csv_delimiter
        )
        if delimiter is None:
            delimiter = snapshot.csv_delimiter

        csv_text = CsvResultExporter(
            CsvExportOptions(
                delimiter=delimiter,
                redact_pii=redact_pii,
                trusted_record_ids=snapshot.trusted_record_ids,
            )
        ).render_csv(snapshot.result, records=snapshot.records)
        self._send_bytes(
            int(HTTPStatus.OK),
            csv_text.encode("utf-8-sig"),
            content_type="text/csv; charset=utf-8",
            extra_headers={
                "Content-Disposition": 'attachment; filename="conciliacao-lastro.csv"',
            },
        )

    def _handle_export_decisions(self) -> None:
        body = self._read_bounded_body(
            max_bytes=self._app_server.ui_config.max_api_json_bytes
        )
        if body is None:
            return
        payload = _parse_json_object(body)
        snapshot = self._require_current_snapshot(payload)
        if snapshot is None:
            return

        decisions_obj: object = payload.get("decisions") if "decisions" in payload else payload
        parsed = _parse_decisions_payload(decisions_obj)
        canonical = _serialize_manual_decisions(parsed)
        rendered_bytes = (
            json.dumps(canonical, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        ).encode("utf-8")

        temp_dir = self._app_server.session.temp_dir
        verify_path = temp_dir / f"verify_decisions_{secrets.token_hex(12)}.json"
        try:
            atomic_write_bytes(verify_path, rendered_bytes, base_dir=temp_dir, overwrite=False)
            load_manual_decisions(verify_path, base_dir=temp_dir, allow_symlinks=False)
        finally:
            verify_path.unlink(missing_ok=True)

        self._send_bytes(
            int(HTTPStatus.OK),
            rendered_bytes,
            content_type="application/json; charset=utf-8",
            extra_headers={
                "Content-Disposition": 'attachment; filename="decisions.json"',
            },
        )

    def _handle_export_toml(self) -> None:
        body = self._read_bounded_body(
            max_bytes=self._app_server.ui_config.max_api_json_bytes
        )
        if body is None:
            return
        payload = _parse_json_object(body)
        ignore_uploaded = _require_bool_field(
            payload, "ignore_uploaded_config", default=False
        )
        base_cfg = None if ignore_uploaded else self._app_server.session.get_uploaded_config()
        toml_text = _render_toml_from_payload(payload, base_config=base_cfg)
        toml_bytes = toml_text.encode("utf-8")

        temp_dir = self._app_server.session.temp_dir
        verify_path = temp_dir / f"verify_config_{secrets.token_hex(12)}.toml"
        try:
            atomic_write_bytes(verify_path, toml_bytes, base_dir=temp_dir, overwrite=False)
            load_run_config(verify_path, base_dir=temp_dir, allow_symlinks=False)
        finally:
            verify_path.unlink(missing_ok=True)

        self._send_bytes(
            int(HTTPStatus.OK),
            toml_bytes,
            content_type="application/toml; charset=utf-8",
            extra_headers={
                "Content-Disposition": 'attachment; filename="lastro.toml"',
            },
        )

    def _handle_shutdown(self) -> None:
        if self.headers.get("Content-Length") is not None:
            drained = self._read_bounded_body(max_bytes=4_096)
            if drained is None:
                return

        if not self._app_server.ui_config.allow_shutdown:
            self._send_error_json(
                int(HTTPStatus.NOT_FOUND),
                "SHUTDOWN_DISABLED",
                "Encerramento remoto pela interface não está ativo nesta sessão.",
            )
            return

        self._send_json(int(HTTPStatus.OK), {"ok": True})
        self.wfile.flush()
        self._app_server.request_shutdown()

    def _handle_window_action(self, route: str) -> None:
        if self.headers.get("Content-Length") is not None:
            drained = self._read_bounded_body(max_bytes=4_096)
            if drained is None:
                return

        callbacks = self._app_server.get_window_callbacks()
        if not self._app_server.ui_config.window_controls or callbacks is None:
            self._send_error_json(
                int(HTTPStatus.NOT_FOUND),
                "WINDOW_CONTROLS_DISABLED",
                "Controles de janela nativa não estão ativos nesta sessão.",
            )
            return

        if route == "/api/window/minimize":
            callbacks.on_minimize()
            self._send_json(int(HTTPStatus.OK), {"ok": True})
            return

        if route == "/api/window/toggle-maximize":
            maximized = bool(callbacks.on_toggle_maximize())
            self._send_json(int(HTTPStatus.OK), {"ok": True, "maximized": maximized})
            return

        callbacks.on_close()
        self._send_json(int(HTTPStatus.OK), {"ok": True})


class LastroUIServer:
    """Managed loopback-only local web server with isolated temporary session storage."""

    def __init__(self, config: UIServerConfig | None = None) -> None:
        resolved_cfg = UIServerConfig() if config is None else config
        if not isinstance(resolved_cfg, UIServerConfig):
            raise TypeError(
                f"config must be UIServerConfig | None, got {type(resolved_cfg).__name__}"
            )
        self._config = resolved_cfg
        self._session_token = secrets.token_urlsafe(32)
        self._session = _UISessionState()
        self._close_lock = threading.Lock()
        self._closed = False
        self._serving_sync = False
        self._shutdown_requested = False
        self._thread: threading.Thread | None = None

        server_cls = _LastroIPv6HTTPServer if resolved_cfg.host == "::1" else _LastroHTTPServer
        try:
            self._httpd = server_cls(
                (resolved_cfg.host, resolved_cfg.port),
                resolved_cfg,
                self._session_token,
                self._session,
                on_shutdown=self.request_shutdown,
            )
        except Exception:
            self._session.close()
            raise

        atexit.register(self._session.close)

    @property
    def config(self) -> UIServerConfig:
        return self._config

    @property
    def host(self) -> str:
        return self._config.host

    @property
    def port(self) -> int:
        return int(self._httpd.server_port)

    @property
    def url(self) -> str:
        if self._config.host == "::1":
            return f"http://[::1]:{self.port}"
        return f"http://{self._config.host}:{self.port}"

    @property
    def session_token(self) -> str:
        return self._session_token

    @property
    def temp_dir(self) -> Path:
        return self._session.temp_dir

    def set_window_callbacks(self, callbacks: WindowControlCallbacks | None) -> None:
        """Bind or clear native desktop window callbacks for `/api/window/*`."""
        self._httpd.set_window_callbacks(callbacks)

    def start_background(self) -> None:
        """Start serving HTTP requests in a daemon background thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="lastro-ui-server",
            daemon=True,
        )
        thread.start()
        self._thread = thread

    def serve_forever(self) -> None:
        """Serve HTTP requests synchronously until interrupted or shut down."""
        self._serving_sync = True
        try:
            self._httpd.serve_forever(poll_interval=0.2)
        finally:
            self._serving_sync = False

    def request_shutdown(self) -> None:
        """Initiate clean asynchronous server shutdown and temporary directory cleanup."""
        with self._close_lock:
            if self._shutdown_requested or self._closed:
                return
            self._shutdown_requested = True

        def _do_shutdown() -> None:
            if self._serving_sync:
                self._httpd.shutdown()
            else:
                self.close()

        threading.Thread(
            target=_do_shutdown,
            name="lastro-ui-shutdown",
            daemon=True,
        ).start()

    def close(self) -> None:
        """Shut down the HTTP server and remove the isolated session temporary directory."""
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        try:
            if self._thread is not None and self._thread.is_alive():
                self._httpd.shutdown()
                self._thread.join(timeout=5.0)
            self._httpd.server_close()
        finally:
            self._session.close()

    def __enter__(self) -> LastroUIServer:
        self.start_background()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def create_ui_server(config: UIServerConfig | None = None) -> LastroUIServer:
    """Create a configured loopback-only `LastroUIServer` instance."""
    return LastroUIServer(config=config)


def run_ui_server(
    config: UIServerConfig | None = None,
    *,
    open_browser: bool = True,
    on_ready: Callable[[str], None] | None = None,
) -> None:
    """Start the local Lastro web UI, optionally open the browser, and block until Ctrl+C."""
    server = create_ui_server(config=config)
    try:
        url = server.url
        if on_ready is not None:
            on_ready(url)
        if open_browser:
            webbrowser.open(url)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()


__all__ = [
    "LastroUIServer",
    "UIServerConfig",
    "WindowControlCallbacks",
    "create_ui_server",
    "run_ui_server",
]
