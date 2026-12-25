"""Internal shared PII-aware identifier and metadata redaction helpers for IO exporters."""

from __future__ import annotations

import re
from collections.abc import Sequence

from lastro.domain.decisions import ReconciliationResult
from lastro.domain.records import CanonicalRecord, Side
from lastro.security.redaction import redact_text

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SCHEMA_VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}(?:\.\d{1,4})?$")
_PEP440_BASE_RE = re.compile(
    r"^\d{1,4}(?:\.\d{1,4}){1,3}(?:(?:a|b|rc)\d{1,4})?(?:\.post\d{1,4})?(?:\.dev\d{1,4})?$"
)
_ENGINE_LOCAL_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_LONG_DIGIT_RUN_RE = re.compile(r"\d{8,}")
_EMBEDDED_PAN_RUN_RE = re.compile(r"\d{15,}")
_ENGINE_CASE_ID_RE = re.compile(r"^(?:exact|global|review|budget|manual)-([0-9a-f]{16})$")
_NORMALIZER_RECORD_ID_RE = re.compile(r"^(?:left|right)-([0-9a-f]{20})#[1-9]\d{0,6}$")
_BENCH_RECORD_ID_RE = re.compile(r"^([0-9a-f]{24})$")


def _has_safe_hex_distribution(hex_part: str) -> bool:
    """Reject pure-digit or PAN-like hex lookalikes disguised as internal digests."""
    if sum(1 for ch in hex_part if ch in "abcdef") < 2:
        return False
    return _EMBEDDED_PAN_RUN_RE.search(hex_part) is None


def _is_safe_engine_version(value: str) -> bool:
    """Return True only for PEP 440 versions with strict technical local segments."""
    if not value or len(value) > 160 or "@" in value or "/" in value:
        return False
    base, sep, local = value.partition("+")
    if _PEP440_BASE_RE.fullmatch(base) is None:
        return False
    if not sep:
        return True
    if not local or "+" in local:
        return False
    for segment in local.split("."):
        if not segment:
            return False
        if _SHA256_HEX_RE.fullmatch(segment) is not None:
            if sum(1 for ch in segment if ch in "abcdef") < 2:
                return False
            continue
        if (
            _ENGINE_LOCAL_TOKEN_RE.fullmatch(segment) is not None
            and _LONG_DIGIT_RUN_RE.search(segment) is None
        ):
            continue
        return False
    return True


def _is_safe_internal_identifier(value: str) -> bool:
    """Return True only for exact internal engine/normalizer/benchmark hex formats."""
    if not value or len(value) > 128 or "@" in value or "/" in value:
        return False
    for pattern in (
        _ENGINE_CASE_ID_RE,
        _NORMALIZER_RECORD_ID_RE,
        _BENCH_RECORD_ID_RE,
        _SHA256_HEX_RE,
    ):
        match = pattern.fullmatch(value)
        if match is not None:
            hex_part = match.group(1) if match.lastindex else value
            return _has_safe_hex_distribution(hex_part)
    return False


def _clean_text(value: str, *, redact_pii: bool) -> str:
    if not redact_pii:
        return value
    if not value:
        return ""
    return redact_text(value, max_len=max(120, len(value)))


def _clean_optional_text(value: str | None, *, redact_pii: bool) -> str | None:
    if value is None:
        return None
    return _clean_text(value, redact_pii=redact_pii)


def _clean_sha256_metadata(value: str, *, redact_pii: bool) -> str:
    if not redact_pii or _SHA256_HEX_RE.fullmatch(value) is not None:
        return value
    return _clean_text(value, redact_pii=True)


def _clean_schema_version(value: str, *, redact_pii: bool) -> str:
    if not redact_pii or _SCHEMA_VERSION_RE.fullmatch(value) is not None:
        return value
    return _clean_text(value, redact_pii=True)


def _clean_engine_version(value: str, *, redact_pii: bool) -> str:
    if not redact_pii or _is_safe_engine_version(value):
        return value
    return _clean_text(value, redact_pii=True)


def _clean_identifier(
    value: str,
    *,
    redact_pii: bool,
    trusted_record_ids: frozenset[str] = frozenset(),
) -> str:
    if not redact_pii or value in trusted_record_ids or _is_safe_internal_identifier(value):
        return value
    return _clean_text(value, redact_pii=True)


def _opposite_side(side: Side) -> Side:
    return Side.RIGHT if side is Side.LEFT else Side.LEFT


def _build_record_display_id_map(
    result: ReconciliationResult,
    records: Sequence[CanonicalRecord] | None = None,
    *,
    redact_pii: bool,
    trusted_record_ids: frozenset[str] = frozenset(),
) -> dict[tuple[Side, str], str]:
    """Map every `(side, raw_record_id)` to a deterministic, collision-free safe display ID."""
    ids_by_side: dict[Side, set[str]] = {Side.LEFT: set(), Side.RIGHT: set()}

    for dec in result.confirmed:
        ids_by_side[Side.LEFT].update(dec.left_ids)
        ids_by_side[Side.RIGHT].update(dec.right_ids)
    for case in result.ambiguous:
        ids_by_side[Side.LEFT].update(case.left_ids)
        ids_by_side[Side.RIGHT].update(case.right_ids)
        for hyp in case.hypotheses:
            ids_by_side[Side.LEFT].update(hyp.left_ids)
            ids_by_side[Side.RIGHT].update(hyp.right_ids)
    for unm in result.unmatched:
        ids_by_side[unm.side].add(unm.record_id)
        if unm.nearest_candidate_id is not None:
            ids_by_side[_opposite_side(unm.side)].add(unm.nearest_candidate_id)
    if records is not None:
        for rec in records:
            if not isinstance(rec, CanonicalRecord):
                raise TypeError(
                    f"records elements must be CanonicalRecord, got {type(rec).__name__}"
                )
            ids_by_side[rec.side].add(rec.record_id)

    resolved_map: dict[tuple[Side, str], str] = {}
    for side in (Side.LEFT, Side.RIGHT):
        grouped: dict[str, list[str]] = {}
        for raw_id in sorted(ids_by_side[side]):
            base_id = _clean_identifier(
                raw_id,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            grouped.setdefault(base_id, []).append(raw_id)

        used_ids: set[str] = {
            base_id for base_id, raw_list in grouped.items() if len(raw_list) == 1
        }
        for base_id in sorted(grouped):
            raw_list = grouped[base_id]
            if len(raw_list) == 1:
                resolved_map[(side, raw_list[0])] = base_id
                continue
            counter = 1
            for raw_id in raw_list:
                candidate = f"{base_id} #{counter}"
                while candidate in used_ids:
                    counter += 1
                    candidate = f"{base_id} #{counter}"
                used_ids.add(candidate)
                resolved_map[(side, raw_id)] = candidate
                counter += 1

    return resolved_map


def _resolve_display_id(
    side: Side,
    raw_id: str,
    *,
    id_map: dict[tuple[Side, str], str],
    redact_pii: bool,
    trusted_record_ids: frozenset[str] = frozenset(),
) -> str:
    mapped = id_map.get((side, raw_id))
    if mapped is not None:
        return mapped
    return _clean_identifier(
        raw_id, redact_pii=redact_pii, trusted_record_ids=trusted_record_ids
    )
