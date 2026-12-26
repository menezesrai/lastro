"""Defensive stdlib-only loader for auditable manual review decision JSON files."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import NoReturn

from lastro.domain.errors import ConfigurationError, InputSecurityError
from lastro.domain.overrides import (
    ManualAcknowledgeOverride,
    ManualConfirmOverride,
    ManualDecisions,
)
from lastro.domain.records import Side
from lastro.security.limits import check_file_size
from lastro.security.paths import resolve_safe_path

MAX_DECISIONS_BYTES = 5 * 1024 * 1024  # 5 MiB
_CHUNK_BYTES = 65_536
_SUPPORTED_SCHEMA_VERSION = "1.0"

_ALLOWED_ROOT_KEYS: frozenset[str] = frozenset(
    {"schema_version", "confirm", "acknowledge_unmatched"}
)
_ALLOWED_CONFIRM_KEYS: frozenset[str] = frozenset(
    {"left_ids", "right_ids", "fee_rule_name", "fee_amount_minor", "reason", "reviewer"}
)
_ALLOWED_ACK_KEYS: frozenset[str] = frozenset({"side", "record_id", "reason", "reviewer"})


def _reject_json_constant(_value: str) -> NoReturn:
    raise ConfigurationError(
        "Non-standard JSON constant (NaN/Infinity) is forbidden in decisions file",
        code="INVALID_DECISIONS_FILE",
        safe_context={"field": "json_constant"},
    )


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ConfigurationError(
                "Duplicate JSON object key in decisions file",
                code="INVALID_DECISIONS_FILE",
                safe_context={"key": key},
            )
        obj[key] = value
    return obj


def _check_allowed_keys(
    table: Mapping[str, object],
    allowed: frozenset[str],
    *,
    section: str,
    index: int | None = None,
) -> None:
    for key in sorted(table):
        if key not in allowed:
            ctx: dict[str, str | int | bool] = {"section": section, "key": key}
            if index is not None:
                ctx["index"] = index
            raise ConfigurationError(
                "Unknown key in manual decisions JSON file",
                code="INVALID_DECISIONS_FILE",
                safe_context=ctx,
            )


def _require_non_empty_id_list(
    value: object,
    *,
    field: str,
    index: int,
) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigurationError(
            "Manual decision ID list must be a non-empty JSON array of strings",
            code="INVALID_DECISIONS_FILE",
            safe_context={"field": field, "index": index},
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConfigurationError(
                "Manual decision IDs must be non-empty strings",
                code="INVALID_DECISIONS_FILE",
                safe_context={"field": field, "index": index},
            )
        if item in seen:
            raise ConfigurationError(
                "Duplicate record_id inside manual confirm entry",
                code="INVALID_DECISIONS_FILE",
                safe_context={"field": field, "index": index},
            )
        seen.add(item)
        cleaned.append(item)
    return tuple(cleaned)


def _require_optional_str(
    table: Mapping[str, object],
    key: str,
    *,
    section: str,
    index: int,
) -> str:
    if key not in table:
        return ""
    value = table[key]
    if not isinstance(value, str):
        raise ConfigurationError(
            f"{section}.{key} must be a string",
            code="INVALID_DECISIONS_FILE",
            safe_context={"section": section, "field": key, "index": index},
        )
    return value


def _parse_side(value: object, *, index: int) -> Side:
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError(
            "acknowledge_unmatched.side must be 'LEFT' or 'RIGHT'",
            code="INVALID_DECISIONS_FILE",
            safe_context={"section": "acknowledge_unmatched", "field": "side", "index": index},
        )
    normalized = value.strip().upper()
    if normalized == Side.LEFT.value:
        return Side.LEFT
    if normalized == Side.RIGHT.value:
        return Side.RIGHT
    raise ConfigurationError(
        "acknowledge_unmatched.side must be 'LEFT' or 'RIGHT'",
        code="INVALID_DECISIONS_FILE",
        safe_context={"section": "acknowledge_unmatched", "field": "side", "index": index},
    )


def _read_decisions_bytes_and_sha256(resolved_path: Path) -> tuple[bytes, str]:
    try:
        stat_size = resolved_path.stat().st_size
    except OSError as exc:
        raise InputSecurityError(
            "Unable to inspect manual decisions file",
            code="SOURCE_IO_ERROR",
            safe_context={"os_error_type": type(exc).__name__},
        ) from exc

    check_file_size(stat_size, MAX_DECISIONS_BYTES)

    hasher = hashlib.sha256()
    chunks = bytearray()
    total_read = 0
    try:
        with resolved_path.open("rb") as handle:
            while True:
                chunk = handle.read(_CHUNK_BYTES)
                if not chunk:
                    break
                total_read += len(chunk)
                check_file_size(total_read, MAX_DECISIONS_BYTES)
                hasher.update(chunk)
                chunks.extend(chunk)
    except OSError as exc:
        raise InputSecurityError(
            "Failed while reading manual decisions file",
            code="SOURCE_IO_ERROR",
            safe_context={"os_error_type": type(exc).__name__},
        ) from exc

    return bytes(chunks), hasher.hexdigest()


def load_manual_decisions(
    path: Path,
    *,
    base_dir: Path | None = None,
    allow_symlinks: bool = False,
) -> ManualDecisions:
    """Safely load and strictly validate a manual review decisions JSON file."""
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
            "Manual decisions file does not exist",
            code="SOURCE_NOT_FOUND",
            safe_context={"field": "decisions"},
        )
    if resolved_path.is_dir():
        raise InputSecurityError(
            "Manual decisions path points to a directory",
            code="SOURCE_IS_DIRECTORY",
            safe_context={"field": "decisions"},
        )

    raw_bytes, source_sha256 = _read_decisions_bytes_and_sha256(resolved_path)
    if b"\x00" in raw_bytes:
        raise ConfigurationError(
            "Manual decisions file contains forbidden null byte",
            code="INVALID_DECISIONS_FILE",
        )

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        raw_parsed: object = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(
            "Invalid JSON syntax or UTF-8 encoding in manual decisions file",
            code="INVALID_DECISIONS_FILE",
        ) from exc

    if not isinstance(raw_parsed, Mapping):
        raise ConfigurationError(
            "Manual decisions JSON root must be an object",
            code="INVALID_DECISIONS_FILE",
        )

    _check_allowed_keys(raw_parsed, _ALLOWED_ROOT_KEYS, section="root")

    schema_version = raw_parsed.get("schema_version")
    if not isinstance(schema_version, str) or schema_version != _SUPPORTED_SCHEMA_VERSION:
        raise ConfigurationError(
            "Manual decisions file must declare schema_version == '1.0'",
            code="INVALID_DECISIONS_FILE",
            safe_context={"field": "schema_version"},
        )

    confirms: list[ManualConfirmOverride] = []
    raw_confirms = raw_parsed.get("confirm", [])
    if not isinstance(raw_confirms, list):
        raise ConfigurationError(
            "confirm must be a JSON array",
            code="INVALID_DECISIONS_FILE",
            safe_context={"field": "confirm"},
        )
    for idx, entry in enumerate(raw_confirms):
        if not isinstance(entry, Mapping):
            raise ConfigurationError(
                "Each confirm entry must be a JSON object",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "confirm", "index": idx},
            )
        _check_allowed_keys(entry, _ALLOWED_CONFIRM_KEYS, section="confirm", index=idx)
        if "left_ids" not in entry or "right_ids" not in entry:
            raise ConfigurationError(
                "Each confirm entry requires left_ids and right_ids",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "confirm", "index": idx},
            )
        left_ids = _require_non_empty_id_list(entry["left_ids"], field="left_ids", index=idx)
        right_ids = _require_non_empty_id_list(entry["right_ids"], field="right_ids", index=idx)
        if len(left_ids) > 1 and len(right_ids) > 1:
            raise ConfigurationError(
                "M:N cardinality is not supported in manual confirm overrides",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "confirm", "index": idx},
            )

        fee_rule_name: str | None = None
        if "fee_rule_name" in entry and entry["fee_rule_name"] is not None:
            raw_fee_name = entry["fee_rule_name"]
            if not isinstance(raw_fee_name, str) or not raw_fee_name.strip():
                raise ConfigurationError(
                    "confirm.fee_rule_name must be a non-empty string or null",
                    code="INVALID_DECISIONS_FILE",
                    safe_context={"section": "confirm", "field": "fee_rule_name", "index": idx},
                )
            fee_rule_name = raw_fee_name.strip()

        fee_amount_minor: int | None = None
        if "fee_amount_minor" in entry and entry["fee_amount_minor"] is not None:
            raw_fee_amount = entry["fee_amount_minor"]
            if isinstance(raw_fee_amount, bool) or not isinstance(raw_fee_amount, int):
                raise ConfigurationError(
                    "confirm.fee_amount_minor must be an integer or null",
                    code="INVALID_DECISIONS_FILE",
                    safe_context={
                        "section": "confirm",
                        "field": "fee_amount_minor",
                        "index": idx,
                    },
                )
            fee_amount_minor = raw_fee_amount

        reason = _require_optional_str(entry, "reason", section="confirm", index=idx)
        reviewer = _require_optional_str(entry, "reviewer", section="confirm", index=idx)
        confirms.append(
            ManualConfirmOverride(
                left_ids=left_ids,
                right_ids=right_ids,
                fee_rule_name=fee_rule_name,
                fee_amount_minor=fee_amount_minor,
                reason=reason,
                reviewer=reviewer,
            )
        )

    acknowledgements: list[ManualAcknowledgeOverride] = []
    raw_acks = raw_parsed.get("acknowledge_unmatched", [])
    if not isinstance(raw_acks, list):
        raise ConfigurationError(
            "acknowledge_unmatched must be a JSON array",
            code="INVALID_DECISIONS_FILE",
            safe_context={"field": "acknowledge_unmatched"},
        )
    for idx, entry in enumerate(raw_acks):
        if not isinstance(entry, Mapping):
            raise ConfigurationError(
                "Each acknowledge_unmatched entry must be a JSON object",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "acknowledge_unmatched", "index": idx},
            )
        _check_allowed_keys(
            entry, _ALLOWED_ACK_KEYS, section="acknowledge_unmatched", index=idx
        )
        if "side" not in entry or "record_id" not in entry:
            raise ConfigurationError(
                "Each acknowledge_unmatched entry requires side and record_id",
                code="INVALID_DECISIONS_FILE",
                safe_context={"section": "acknowledge_unmatched", "index": idx},
            )
        side = _parse_side(entry["side"], index=idx)
        raw_rec_id = entry["record_id"]
        if not isinstance(raw_rec_id, str) or not raw_rec_id.strip():
            raise ConfigurationError(
                "acknowledge_unmatched.record_id must be a non-empty string",
                code="INVALID_DECISIONS_FILE",
                safe_context={
                    "section": "acknowledge_unmatched",
                    "field": "record_id",
                    "index": idx,
                },
            )
        reason = _require_optional_str(
            entry, "reason", section="acknowledge_unmatched", index=idx
        )
        reviewer = _require_optional_str(
            entry, "reviewer", section="acknowledge_unmatched", index=idx
        )
        acknowledgements.append(
            ManualAcknowledgeOverride(
                side=side,
                record_id=raw_rec_id,
                reason=reason,
                reviewer=reviewer,
            )
        )

    return ManualDecisions(
        confirms=tuple(confirms),
        acknowledgements=tuple(acknowledgements),
        source_sha256=source_sha256,
    )


__all__ = [
    "MAX_DECISIONS_BYTES",
    "load_manual_decisions",
]
