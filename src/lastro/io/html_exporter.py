"""Offline, self-contained, XSS-safe interactive HTML report exporter."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from lastro.domain._validation import is_strict_int
from lastro.domain.decisions import (
    AmbiguousCase,
    AmountExplanation,
    AuditMetadata,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    ReconciliationMetrics,
    ReconciliationResult,
    UnmatchedRecord,
)
from lastro.domain.errors import ConfigurationError, InputSecurityError
from lastro.domain.money import CurrencyCode
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side
from lastro.io.json_exporter import JsonValue
from lastro.io.normalizer import default_decimal_places
from lastro.security.paths import atomic_write_bytes
from lastro.security.redaction import redact_text
from lastro.security.sanitization import escape_html_text, safe_json_for_html_script

_CSP_POLICY = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "img-src data:; "
    "base-uri 'none'; "
    "form-action 'none';"
)

_CARDINALITY_LABELS: dict[MatchCardinality, str] = {
    MatchCardinality.ONE_TO_ONE: "1:1",
    MatchCardinality.MANY_TO_ONE: "N:1",
    MatchCardinality.ONE_TO_MANY: "1:N",
}


@dataclass(frozen=True, slots=True)
class HtmlExportOptions:
    """Immutable configuration options for `HtmlResultExporter`.

    Privacy-by-default (`redact_pii=True`):
        Free-text descriptions (`description`) and counterparties (`counterparty`) from
        enrichment `CanonicalRecord`s are completely suppressed (emitted as `""` / `None`)
        across the static DOM, embedded JSON payload (`<script id="lastro-report-data">`),
        and client-side search index. Dates, integer minor-unit amounts, formatted amounts,
        currencies, sides, reasons, rule names, accounting equations, audit metadata, and
        safe technical identifiers remain intact. Setting `redact_pii=False` (`--no-redact-html`
        in the CLI) enables local display of `description` and `counterparty`, still strictly
        escaped against XSS.
    """

    title: str = "Lastro — Relatório de Conciliação"
    overwrite: bool = False
    base_dir: Path | None = None
    redact_pii: bool = True
    trusted_record_ids: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.title, str):
            raise TypeError(f"title must be str, got {type(self.title).__name__}")
        if not self.title.strip():
            raise ConfigurationError(
                "title must be a non-empty string",
                code="EMPTY_HTML_TITLE",
                safe_context={"field": "title"},
            )
        if not isinstance(self.overwrite, bool):
            raise TypeError(f"overwrite must be bool, got {type(self.overwrite).__name__}")
        if self.base_dir is not None and not isinstance(self.base_dir, Path):
            raise TypeError(
                f"base_dir must be pathlib.Path | None, got {type(self.base_dir).__name__}"
            )
        if not isinstance(self.redact_pii, bool):
            raise TypeError(f"redact_pii must be bool, got {type(self.redact_pii).__name__}")
        if not isinstance(self.trusted_record_ids, frozenset):
            raise TypeError(
                "trusted_record_ids must be frozenset[str], "
                f"got {type(self.trusted_record_ids).__name__}"
            )
        for trusted_id in self.trusted_record_ids:
            if not isinstance(trusted_id, str) or not trusted_id:
                raise TypeError("trusted_record_ids elements must be non-empty strings")


def format_minor_currency(amount_minor: int, currency: CurrencyCode) -> str:
    """Format an integer minor-unit amount with its ISO 4217 currency code without float."""
    if not is_strict_int(amount_minor):
        raise TypeError(f"amount_minor must be int, got {type(amount_minor).__name__}")
    if not isinstance(currency, CurrencyCode):
        raise TypeError(f"currency must be CurrencyCode, got {type(currency).__name__}")

    places = default_decimal_places(currency)
    sign = "-" if amount_minor < 0 else ""
    abs_minor = abs(amount_minor)

    if places == 0:
        grouped = f"{abs_minor:,}".replace(",", ".")
        return f"{currency.code} {sign}{grouped}"

    scale = 10**places
    whole, frac = divmod(abs_minor, scale)
    grouped_whole = f"{whole:,}".replace(",", ".")
    frac_str = f"{frac:0{places}d}"
    return f"{currency.code} {sign}{grouped_whole},{frac_str}"


def format_amount_equation(explanation: AmountExplanation) -> str:
    """Format the exact integer accounting identity `left - right = fee + adjustment + residual`."""
    if not isinstance(explanation, AmountExplanation):
        raise TypeError(
            f"explanation must be AmountExplanation, got {type(explanation).__name__}"
        )
    currency = explanation.currency
    left_s = format_minor_currency(explanation.left_total_minor, currency)
    right_s = format_minor_currency(explanation.right_total_minor, currency)
    fee_s = format_minor_currency(explanation.fee_minor, currency)
    res_s = format_minor_currency(explanation.residual_minor, currency)

    rhs_parts = [f"taxa {fee_s}"]
    if explanation.adjustment_minor != 0:
        adj_s = format_minor_currency(explanation.adjustment_minor, currency)
        rhs_parts.append(f"ajuste {adj_s}")
    rhs_parts.append(f"residual {res_s}")
    return f"{left_s} - {right_s} = {' + '.join(rhs_parts)}"


def _esc(value: str) -> str:
    """Escape text for HTML and neutralize JS line-separator characters."""
    return (
        escape_html_text(value)
        .replace("\u2028", "&#x2028;")
        .replace("\u2029", "&#x2029;")
    )


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SCHEMA_VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}(?:\.\d{1,4})?$")
_PEP440_BASE_RE = re.compile(
    r"^\d{1,4}(?:\.\d{1,4}){1,3}(?:(?:a|b|rc)\d{1,4})?(?:\.post\d{1,4})?(?:\.dev\d{1,4})?$"
)
_ENGINE_LOCAL_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_LONG_DIGIT_RUN_RE = re.compile(r"\d{8,}")
_EMBEDDED_PAN_RUN_RE = re.compile(r"\d{15,}")
_ENGINE_CASE_ID_RE = re.compile(r"^(?:exact|global|review|budget)-([0-9a-f]{16})$")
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


def _clean_optional_identifier(
    value: str | None,
    *,
    redact_pii: bool,
    trusted_record_ids: frozenset[str] = frozenset(),
) -> str | None:
    if value is None:
        return None
    return _clean_identifier(
        value, redact_pii=redact_pii, trusted_record_ids=trusted_record_ids
    )


def _serialize_explanation(
    explanation: AmountExplanation,
    *,
    redact_pii: bool,
) -> dict[str, JsonValue]:
    currency = explanation.currency
    return {
        "adjustment_formatted": format_minor_currency(explanation.adjustment_minor, currency),
        "adjustment_minor": explanation.adjustment_minor,
        "currency": currency.code,
        "equation": format_amount_equation(explanation),
        "fee_formatted": format_minor_currency(explanation.fee_minor, currency),
        "fee_minor": explanation.fee_minor,
        "fee_rule_name": _clean_optional_text(explanation.fee_rule_name, redact_pii=redact_pii),
        "left_total_formatted": format_minor_currency(explanation.left_total_minor, currency),
        "left_total_minor": explanation.left_total_minor,
        "residual_formatted": format_minor_currency(explanation.residual_minor, currency),
        "residual_minor": explanation.residual_minor,
        "right_total_formatted": format_minor_currency(explanation.right_total_minor, currency),
        "right_total_minor": explanation.right_total_minor,
    }


def _opposite_side(side: Side) -> Side:
    return Side.RIGHT if side is Side.LEFT else Side.LEFT


def _build_record_display_id_map(
    result: ReconciliationResult,
    records: Sequence[CanonicalRecord] | None,
    *,
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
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
    trusted_record_ids: frozenset[str],
) -> str:
    mapped = id_map.get((side, raw_id))
    if mapped is not None:
        return mapped
    return _clean_identifier(
        raw_id, redact_pii=redact_pii, trusted_record_ids=trusted_record_ids
    )


def _serialize_hypothesis(
    hypothesis: CandidateHypothesis,
    *,
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
    id_map: dict[tuple[Side, str], str],
) -> dict[str, JsonValue]:
    evidence: list[JsonValue] = [
        _clean_text(item, redact_pii=redact_pii) for item in hypothesis.evidence
    ]
    left_ids: list[JsonValue] = [
        _resolve_display_id(
            Side.LEFT,
            item,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
        for item in hypothesis.left_ids
    ]
    right_ids: list[JsonValue] = [
        _resolve_display_id(
            Side.RIGHT,
            item,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
        for item in hypothesis.right_ids
    ]
    return {
        "cardinality": hypothesis.cardinality.value,
        "cardinality_label": _CARDINALITY_LABELS[hypothesis.cardinality],
        "cost_units": hypothesis.cost_units,
        "evidence": evidence,
        "explanation": _serialize_explanation(hypothesis.explanation, redact_pii=redact_pii),
        "left_ids": left_ids,
        "right_ids": right_ids,
        "rule_name": _clean_text(hypothesis.rule_name, redact_pii=redact_pii),
    }


def _serialize_decision(
    decision: MatchDecision,
    *,
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
    id_map: dict[tuple[Side, str], str],
) -> dict[str, JsonValue]:
    evidence: list[JsonValue] = [
        _clean_text(item, redact_pii=redact_pii) for item in decision.evidence
    ]
    left_ids: list[JsonValue] = [
        _resolve_display_id(
            Side.LEFT,
            item,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
        for item in decision.left_ids
    ]
    right_ids: list[JsonValue] = [
        _resolve_display_id(
            Side.RIGHT,
            item,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
        for item in decision.right_ids
    ]
    return {
        "cardinality": decision.cardinality.value,
        "cardinality_label": _CARDINALITY_LABELS[decision.cardinality],
        "competing_candidates_count": decision.competing_candidates_count,
        "cost_units": decision.cost_units,
        "decision_id": _clean_identifier(decision.decision_id, redact_pii=redact_pii),
        "evidence": evidence,
        "explanation": _serialize_explanation(decision.explanation, redact_pii=redact_pii),
        "left_ids": left_ids,
        "right_ids": right_ids,
        "rule_name": _clean_text(decision.rule_name, redact_pii=redact_pii),
    }


def _serialize_ambiguous(
    case: AmbiguousCase,
    *,
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
    id_map: dict[tuple[Side, str], str],
) -> dict[str, JsonValue]:
    sorted_hypotheses = sorted(
        case.hypotheses,
        key=lambda h: (h.cost_units, h.left_ids, h.right_ids, h.rule_name),
    )
    hypotheses: list[JsonValue] = [
        _serialize_hypothesis(
            h,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
            id_map=id_map,
        )
        for h in sorted_hypotheses
    ]
    left_ids: list[JsonValue] = [
        _resolve_display_id(
            Side.LEFT,
            item,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
        for item in case.left_ids
    ]
    right_ids: list[JsonValue] = [
        _resolve_display_id(
            Side.RIGHT,
            item,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
        for item in case.right_ids
    ]
    return {
        "case_id": _clean_identifier(case.case_id, redact_pii=redact_pii),
        "hypotheses": hypotheses,
        "kind": case.kind.value,
        "left_ids": left_ids,
        "reason": _clean_text(case.reason, redact_pii=redact_pii),
        "right_ids": right_ids,
    }


def _serialize_unmatched(
    record: UnmatchedRecord,
    *,
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
    id_map: dict[tuple[Side, str], str],
) -> dict[str, JsonValue]:
    nearest_clean: str | None = None
    if record.nearest_candidate_id is not None:
        nearest_clean = _resolve_display_id(
            _opposite_side(record.side),
            record.nearest_candidate_id,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
    return {
        "detail": _clean_text(record.detail, redact_pii=redact_pii),
        "nearest_candidate_id": nearest_clean,
        "reason_code": record.reason_code.value,
        "record_id": _resolve_display_id(
            record.side,
            record.record_id,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        ),
        "side": record.side.value,
    }


def _serialize_quarantined(
    record: QuarantineRecord,
    *,
    redact_pii: bool,
) -> dict[str, JsonValue]:
    return {
        "error_code": _clean_text(record.error_code, redact_pii=redact_pii),
        "field_name": _clean_optional_text(record.field_name, redact_pii=redact_pii),
        "raw_fingerprint_sha256": record.raw_fingerprint_sha256,
        "record_id": _clean_optional_text(record.record_id, redact_pii=redact_pii),
        "row_number": record.row_number,
        "side": record.side.value,
        "source_name": _clean_text(record.source_name, redact_pii=redact_pii),
    }


def _serialize_audit(audit: AuditMetadata, *, redact_pii: bool) -> dict[str, JsonValue]:
    return {
        "config_fingerprint": _clean_sha256_metadata(
            audit.config_fingerprint, redact_pii=redact_pii
        ),
        "engine_version": _clean_engine_version(
            audit.engine_version, redact_pii=redact_pii
        ),
        "left_source_sha256": _clean_sha256_metadata(
            audit.left_source_sha256, redact_pii=redact_pii
        ),
        "right_source_sha256": _clean_sha256_metadata(
            audit.right_source_sha256, redact_pii=redact_pii
        ),
        "schema_version": _clean_schema_version(
            audit.schema_version, redact_pii=redact_pii
        ),
        "seed": audit.seed,
    }


def _serialize_metrics(metrics: ReconciliationMetrics) -> dict[str, JsonValue]:
    return {
        "ambiguous_cases": metrics.ambiguous_cases,
        "budget_exceeded_cases": metrics.budget_exceeded_cases,
        "confirmed_groups": metrics.confirmed_groups,
        "left_ambiguous": metrics.left_ambiguous,
        "left_confirmed": metrics.left_confirmed,
        "left_total": metrics.left_total,
        "left_unmatched": metrics.left_unmatched,
        "quarantined_total": metrics.quarantined_total,
        "right_ambiguous": metrics.right_ambiguous,
        "right_confirmed": metrics.right_confirmed,
        "right_total": metrics.right_total,
        "right_unmatched": metrics.right_unmatched,
    }


def _serialize_record_enrichment(
    records: Sequence[CanonicalRecord] | None,
    *,
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
    id_map: dict[tuple[Side, str], str],
) -> dict[str, dict[str, JsonValue]]:
    if not records:
        return {}
    sorted_records = sorted(records, key=lambda r: (r.side.value, r.record_id))
    enrichment: dict[str, dict[str, JsonValue]] = {}
    for rec in sorted_records:
        if not isinstance(rec, CanonicalRecord):
            raise TypeError(
                f"records elements must be CanonicalRecord, got {type(rec).__name__}"
            )
        clean_id = _resolve_display_id(
            rec.side,
            rec.record_id,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
        key = f"{rec.side.value}:{clean_id}"
        enrichment[key] = {
            "amount_formatted": format_minor_currency(rec.money.amount_minor, rec.money.currency),
            "amount_minor": rec.money.amount_minor,
            "booking_date": rec.booking_date.isoformat(),
            "counterparty": None if redact_pii else rec.counterparty,
            "currency": rec.money.currency.code,
            "description": "" if redact_pii else rec.description_normalized,
            "record_id": clean_id,
            "side": rec.side.value,
            "value_date": rec.value_date.isoformat() if rec.value_date is not None else None,
        }
    return enrichment


def _render_static_side_records(
    side: Side,
    raw_ids: Sequence[str],
    *,
    enrichment: dict[str, dict[str, JsonValue]],
    id_map: dict[tuple[Side, str], str],
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
) -> str:
    if not raw_ids:
        return '<span class="mono">—</span>'
    side_label = "Registros da esquerda" if side is Side.LEFT else "Registros da direita"
    display_ids = [
        _resolve_display_id(
            side,
            raw_id,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
        for raw_id in raw_ids
    ]
    has_any_enrichment = any(f"{side.value}:{did}" in enrichment for did in display_ids)
    if not has_any_enrichment:
        return f'<span class="mono">{", ".join(_esc(did) for did in display_ids)}</span>'

    items_html: list[str] = []
    for did in display_ids:
        rec = enrichment.get(f"{side.value}:{did}")
        if rec is None:
            items_html.append(f'<li class="record-item"><span class="mono">{_esc(did)}</span></li>')
            continue
        bdate_str = str(rec.get("booking_date") or "")
        bdate = _esc(bdate_str)
        vdate_val = rec.get("value_date")
        vdate_html = (
            f' <span class="record-vdate mono">(val. {_esc(str(vdate_val))})</span>'
            if isinstance(vdate_val, str) and vdate_val and vdate_val != bdate_str
            else ""
        )
        amt = _esc(str(rec.get("amount_formatted") or ""))
        desc_val = rec.get("description")
        desc_html = (
            f'<div class="record-desc">{_esc(str(desc_val))}</div>'
            if isinstance(desc_val, str) and desc_val
            else ""
        )
        cp_val = rec.get("counterparty")
        cp_html = (
            f'<div class="record-cp">Contraparte: {_esc(str(cp_val))}</div>'
            if isinstance(cp_val, str) and cp_val
            else ""
        )
        items_html.append(
            '<li class="record-item">'
            '<div class="record-item-top">'
            f'<span class="record-date mono">{bdate}{vdate_html}</span>'
            f'<span class="record-amount mono">{amt}</span>'
            "</div>"
            f"{desc_html}"
            f"{cp_html}"
            f'<div class="record-id-sub mono">{_esc(did)}</div>'
            "</li>"
        )
    return f'<ul class="record-list" aria-label="{side_label}">{"".join(items_html)}</ul>'


def _render_static_fallback_sections(
    *,
    confirmed: Sequence[MatchDecision],
    ambiguous: Sequence[AmbiguousCase],
    unmatched: Sequence[UnmatchedRecord],
    quarantined: Sequence[QuarantineRecord],
    enrichment: dict[str, dict[str, JsonValue]],
    id_map: dict[tuple[Side, str], str],
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
) -> str:
    """Render initial escaped HTML items so the report is readable even without JS."""
    blocks: list[str] = []

    if confirmed:
        cards: list[str] = []
        for dec in confirmed:
            dec_id = _esc(_clean_identifier(dec.decision_id, redact_pii=redact_pii))
            card_label = _esc(_CARDINALITY_LABELS[dec.cardinality])
            rule = _esc(_clean_text(dec.rule_name, redact_pii=redact_pii))
            eq = _esc(format_amount_equation(dec.explanation))
            left_html = _render_static_side_records(
                Side.LEFT,
                dec.left_ids,
                enrichment=enrichment,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            right_html = _render_static_side_records(
                Side.RIGHT,
                dec.right_ids,
                enrichment=enrichment,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            ev_html = ""
            if dec.evidence:
                ev_tags = "".join(
                    f'<span class="chip">{_esc(_clean_text(e, redact_pii=redact_pii))}</span>'
                    for e in dec.evidence
                )
                ev_html = f'<div class="chips">{ev_tags}</div>'
            cards.append(
                '<article class="item-card status-confirmed">'
                '<div class="item-head">'
                f'<span class="mono strong">{dec_id}</span>'
                '<div class="badges">'
                f'<span class="badge badge-confirmed">{card_label}</span>'
                f'<span class="badge badge-neutral">{rule}</span>'
                f'<span class="badge badge-neutral">custo {dec.cost_units}</span>'
                "</div></div>"
                f'<div class="equation mono">{eq}</div>'
                '<div class="sides-grid">'
                f'<div><span class="field-label">Esquerda</span>{left_html}</div>'
                f'<div><span class="field-label">Direita</span>{right_html}</div>'
                "</div>"
                f"{ev_html}"
                "</article>"
            )
        blocks.append(
            '<section class="report-section">'
            f'<h2 class="section-title">Confirmados ({len(confirmed)})</h2>'
            f'<div class="card-list">{"".join(cards)}</div>'
            "</section>"
        )

    if ambiguous:
        cards = []
        for case in ambiguous:
            case_id = _esc(_clean_identifier(case.case_id, redact_pii=redact_pii))
            kind = _esc(case.kind.value)
            reason = _esc(_clean_text(case.reason, redact_pii=redact_pii))
            left_html = _render_static_side_records(
                Side.LEFT,
                case.left_ids,
                enrichment=enrichment,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            right_html = _render_static_side_records(
                Side.RIGHT,
                case.right_ids,
                enrichment=enrichment,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            sorted_hyps = sorted(
                case.hypotheses,
                key=lambda h: (h.cost_units, h.left_ids, h.right_ids, h.rule_name),
            )
            hyp_rows: list[str] = []
            for idx, hyp in enumerate(sorted_hyps, start=1):
                h_rule = _esc(_clean_text(hyp.rule_name, redact_pii=redact_pii))
                h_card = _esc(_CARDINALITY_LABELS[hyp.cardinality])
                h_eq = _esc(format_amount_equation(hyp.explanation))
                h_left_html = _render_static_side_records(
                    Side.LEFT,
                    hyp.left_ids,
                    enrichment=enrichment,
                    id_map=id_map,
                    redact_pii=redact_pii,
                    trusted_record_ids=trusted_record_ids,
                )
                h_right_html = _render_static_side_records(
                    Side.RIGHT,
                    hyp.right_ids,
                    enrichment=enrichment,
                    id_map=id_map,
                    redact_pii=redact_pii,
                    trusted_record_ids=trusted_record_ids,
                )
                hyp_rows.append(
                    '<div class="hyp-item">'
                    f'<div class="hyp-head"><span class="strong">Hipótese {idx}</span>'
                    f'<span class="badge badge-neutral">{h_card}</span>'
                    f'<span class="badge badge-neutral">{h_rule}</span>'
                    f'<span class="badge badge-neutral">custo {hyp.cost_units}</span></div>'
                    f'<div class="equation mono">{h_eq}</div>'
                    '<div class="sides-grid hyp-sides">'
                    f'<div><span class="field-label">Esquerda</span>{h_left_html}</div>'
                    f'<div><span class="field-label">Direita</span>{h_right_html}</div>'
                    "</div>"
                    "</div>"
                )
            hyp_block = (
                f'<details class="hyp-details">'
                f"<summary>Hipóteses concorrentes ({len(sorted_hyps)})</summary>"
                f'<div class="hyp-list">{"".join(hyp_rows)}</div>'
                "</details>"
                if sorted_hyps
                else '<p class="muted">Nenhuma hipótese enumerada para este caso.</p>'
            )
            cards.append(
                '<article class="item-card status-ambiguous">'
                '<div class="item-head">'
                f'<span class="mono strong">{case_id}</span>'
                '<div class="badges">'
                f'<span class="badge badge-ambiguous">{kind}</span>'
                "</div></div>"
                f'<p class="item-reason">{reason}</p>'
                '<div class="sides-grid">'
                f'<div><span class="field-label">Esquerda</span>{left_html}</div>'
                f'<div><span class="field-label">Direita</span>{right_html}</div>'
                "</div>"
                f"{hyp_block}"
                "</article>"
            )
        blocks.append(
            '<section class="report-section">'
            f'<h2 class="section-title">Em revisão ({len(ambiguous)})</h2>'
            f'<div class="card-list">{"".join(cards)}</div>'
            "</section>"
        )

    if unmatched:
        unmatched_display_ids = [
            _resolve_display_id(
                rec.side,
                rec.record_id,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            for rec in unmatched
        ]
        has_unmatched_enrichment = any(
            f"{rec.side.value}:{did}" in enrichment
            for rec, did in zip(unmatched, unmatched_display_ids, strict=True)
        )
        show_desc_col = has_unmatched_enrichment and not redact_pii
        rows: list[str] = []
        for rec, did in zip(unmatched, unmatched_display_ids, strict=True):
            rid = _esc(did)
            side = _esc(rec.side.value)
            reason_code = _esc(rec.reason_code.value)
            nearest = (
                _esc(
                    _resolve_display_id(
                        _opposite_side(rec.side),
                        rec.nearest_candidate_id,
                        id_map=id_map,
                        redact_pii=redact_pii,
                        trusted_record_ids=trusted_record_ids,
                    )
                )
                if rec.nearest_candidate_id is not None
                else "—"
            )
            detail = _esc(_clean_text(rec.detail, redact_pii=redact_pii)) if rec.detail else "—"
            if has_unmatched_enrichment:
                info = enrichment.get(f"{rec.side.value}:{did}")
                bdate = _esc(str(info.get("booking_date"))) if info else "—"
                amt = _esc(str(info.get("amount_formatted"))) if info else "—"
                desc_td = ""
                if show_desc_col:
                    desc_str = str(info.get("description") or "") if info else ""
                    cp_str = str(info.get("counterparty") or "") if info else ""
                    desc_cell = _esc(desc_str) if desc_str else "—"
                    if cp_str:
                        desc_cell += f'<div class="record-cp">Contraparte: {_esc(cp_str)}</div>'
                    desc_td = f"<td>{desc_cell}</td>"
                rows.append(
                    "<tr>"
                    f'<td class="mono">{rid}</td>'
                    f'<td><span class="badge badge-unmatched">{side}</span></td>'
                    f'<td class="mono nowrap">{bdate}</td>'
                    f'<td class="mono strong nowrap">{amt}</td>'
                    f"{desc_td}"
                    f'<td class="mono">{reason_code}</td>'
                    f'<td class="mono">{nearest}</td>'
                    f"<td>{detail}</td>"
                    "</tr>"
                )
            else:
                rows.append(
                    "<tr>"
                    f'<td class="mono">{rid}</td>'
                    f'<td><span class="badge badge-unmatched">{side}</span></td>'
                    f'<td class="mono">{reason_code}</td>'
                    f'<td class="mono">{nearest}</td>'
                    f"<td>{detail}</td>"
                    "</tr>"
                )
        extra_headers = (
            "<th>Data</th><th>Valor</th><th>Descrição</th>"
            if show_desc_col
            else ("<th>Data</th><th>Valor</th>" if has_unmatched_enrichment else "")
        )
        blocks.append(
            '<section class="report-section">'
            f'<h2 class="section-title">Sem vínculo ({len(unmatched)})</h2>'
            '<div class="table-wrap"><table class="data-table"><thead><tr>'
            f"<th>Registro</th><th>Lado</th>{extra_headers}<th>Motivo</th>"
            "<th>Candidato mais próximo</th><th>Detalhe</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
            "</section>"
        )

    if quarantined:
        rows = []
        for qrec in quarantined:
            q_side = _esc(qrec.side.value)
            q_src = _esc(_clean_text(qrec.source_name, redact_pii=redact_pii))
            q_err = _esc(_clean_text(qrec.error_code, redact_pii=redact_pii))
            q_field = (
                _esc(_clean_text(qrec.field_name, redact_pii=redact_pii))
                if qrec.field_name is not None
                else "—"
            )
            rows.append(
                "<tr>"
                f'<td><span class="badge badge-quarantined">{q_side}</span></td>'
                f'<td class="mono">{q_src}</td>'
                f'<td class="mono">{qrec.row_number}</td>'
                f'<td class="mono">{q_err}</td>'
                f'<td class="mono">{q_field}</td>'
                "</tr>"
            )
        blocks.append(
            '<section class="report-section">'
            f'<h2 class="section-title">Quarentena ({len(quarantined)})</h2>'
            '<div class="table-wrap"><table class="data-table"><thead><tr>'
            "<th>Lado</th><th>Arquivo</th><th>Linha</th><th>Código de erro</th><th>Campo</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
            "</section>"
        )

    if not blocks:
        return '<div class="empty-state">Nenhum registro neste relatório.</div>'
    return "".join(blocks)


_CSS = """
:root {
  --bg: #f5f7fa;
  --surface: #ffffff;
  --surface-subtle: #f8fafc;
  --border: #dce2ec;
  --ink: #111827;
  --muted: #4b5563;
  --accent: #1d4ed8;
  --confirmed-ink: #065f46;
  --confirmed-bg: #ecfdf5;
  --confirmed-border: #a7f3d0;
  --ambiguous-ink: #92400e;
  --ambiguous-bg: #fffbeb;
  --ambiguous-border: #fcd34d;
  --unmatched-ink: #1e3a8a;
  --unmatched-bg: #eff6ff;
  --unmatched-border: #bfdbfe;
  --quarantined-ink: #991b1b;
  --quarantined-bg: #fef2f2;
  --quarantined-border: #fecaca;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.page {
  max-width: 1180px;
  margin: 0 auto;
  padding: 28px 20px 56px;
}
.header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-end;
  gap: 16px;
  padding-bottom: 20px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 22px;
}
.brand-kicker {
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--accent);
  margin-bottom: 4px;
}
h1 {
  margin: 0;
  font-size: 26px;
  line-height: 1.2;
  letter-spacing: -0.02em;
}
.header-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 12px;
  color: var(--muted);
}
.meta-pill {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 4px 10px;
}
.meta-pill-privacy {
  background: var(--unmatched-bg);
  border-color: var(--unmatched-border);
  color: var(--unmatched-ink);
  font-weight: 600;
}
.banner-partial {
  background: var(--quarantined-bg);
  border: 1px solid var(--quarantined-border);
  border-left: 4px solid var(--quarantined-ink);
  color: var(--quarantined-ink);
  border-radius: 8px;
  padding: 14px 16px;
  margin-bottom: 22px;
  font-size: 14px;
}
.banner-partial strong {
  display: block;
  margin-bottom: 2px;
}
.summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  gap: 16px;
  margin-bottom: 24px;
}
.summary-panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
}
.summary-panel-title {
  margin: 0 0 12px;
  font-size: 13px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
.kpi-row {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}
.kpi-card {
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px;
}
.kpi-card.is-confirmed {
  background: var(--confirmed-bg);
  border-color: var(--confirmed-border);
}
.kpi-card.is-ambiguous {
  background: var(--ambiguous-bg);
  border-color: var(--ambiguous-border);
}
.kpi-card.is-unmatched {
  background: var(--unmatched-bg);
  border-color: var(--unmatched-border);
}
.kpi-card.is-quarantined {
  background: var(--quarantined-bg);
  border-color: var(--quarantined-border);
}
.kpi-label {
  font-size: 11px;
  font-weight: 600;
  color: var(--muted);
  margin-bottom: 4px;
}
.kpi-value {
  font-size: 20px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}
.kpi-sub {
  font-size: 11px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
  margin-top: 2px;
}
.toolbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
  margin-bottom: 22px;
}
.tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.tab-btn {
  appearance: none;
  border: 1px solid var(--border);
  background: var(--surface-subtle);
  color: var(--ink);
  border-radius: 7px;
  padding: 7px 12px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
.tab-btn:hover {
  border-color: var(--accent);
}
.tab-btn.is-active {
  background: var(--ink);
  border-color: var(--ink);
  color: #ffffff;
}
.search-box {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1 1 260px;
  max-width: 420px;
}
.search-input {
  width: 100%;
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 8px 11px;
  font-size: 13px;
  color: var(--ink);
  background: var(--surface);
}
.search-input:focus {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
}
.report-section {
  margin-bottom: 26px;
}
.section-title {
  margin: 0 0 12px;
  font-size: 16px;
  font-weight: 700;
}
.card-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.item-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left-width: 4px;
  border-radius: 10px;
  padding: 14px 16px;
}
.item-card.status-confirmed { border-left-color: var(--confirmed-ink); }
.item-card.status-ambiguous { border-left-color: var(--ambiguous-ink); }
.item-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}
.badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.badge {
  display: inline-block;
  font-size: 11px;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid transparent;
}
.badge-confirmed {
  color: var(--confirmed-ink);
  background: var(--confirmed-bg);
  border-color: var(--confirmed-border);
}
.badge-ambiguous {
  color: var(--ambiguous-ink);
  background: var(--ambiguous-bg);
  border-color: var(--ambiguous-border);
}
.badge-unmatched {
  color: var(--unmatched-ink);
  background: var(--unmatched-bg);
  border-color: var(--unmatched-border);
}
.badge-quarantined {
  color: var(--quarantined-ink);
  background: var(--quarantined-bg);
  border-color: var(--quarantined-border);
}
.badge-neutral {
  color: var(--muted);
  background: var(--surface-subtle);
  border-color: var(--border);
}
.equation {
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 8px 10px;
  font-size: 13px;
  margin-bottom: 10px;
  overflow-x: auto;
}
.item-reason {
  margin: 0 0 10px;
  font-size: 13px;
  color: var(--ink);
}
.sides-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 10px;
  font-size: 13px;
}
.hyp-sides {
  margin-top: 6px;
}
.record-list {
  list-style: none;
  margin: 4px 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.record-item {
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 9px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.record-item-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: baseline;
  gap: 6px;
}
.record-date {
  font-size: 12px;
  font-weight: 600;
  color: var(--muted);
}
.record-vdate {
  font-size: 11px;
  font-weight: 400;
  color: var(--muted);
}
.record-amount {
  font-size: 13px;
  font-weight: 700;
  color: var(--ink);
}
.record-desc {
  font-size: 12px;
  color: var(--ink);
  word-break: break-word;
}
.record-cp {
  font-size: 11px;
  color: var(--muted);
  word-break: break-word;
}
.record-id-sub {
  font-size: 11px;
  color: var(--muted);
  word-break: break-all;
}
.field-label {
  display: block;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
  margin-bottom: 2px;
}
.chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 10px;
}
.chip {
  font-size: 11px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  color: var(--muted);
  border-radius: 6px;
  padding: 2px 7px;
}
.hyp-details {
  margin-top: 12px;
  border-top: 1px solid var(--border);
  padding-top: 10px;
}
.hyp-details summary {
  cursor: pointer;
  font-size: 13px;
  font-weight: 600;
  color: var(--ambiguous-ink);
}
.hyp-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 10px;
}
.hyp-item {
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  font-size: 13px;
}
.hyp-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-bottom: 6px;
}
.table-wrap {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow-x: auto;
}
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.data-table th,
.data-table td {
  text-align: left;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
.data-table th {
  background: var(--surface-subtle);
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
.data-table tr:last-child td {
  border-bottom: none;
}
.audit-details {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
  margin-top: 28px;
}
.audit-details summary {
  cursor: pointer;
  font-size: 14px;
  font-weight: 700;
}
.audit-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 10px;
  margin-top: 12px;
}
.audit-item {
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 8px 10px;
  word-break: break-all;
  font-size: 12px;
}
.empty-state {
  background: var(--surface);
  border: 1px dashed var(--border);
  border-radius: 10px;
  padding: 24px;
  text-align: center;
  color: var(--muted);
  font-size: 14px;
}
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-variant-numeric: tabular-nums;
}
.strong { font-weight: 700; }
.nowrap { white-space: nowrap; }
.muted { color: var(--muted); font-size: 12px; }
@media (max-width: 720px) {
  .kpi-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
""".strip()

_JS = """
(function () {
  "use strict";
  var dataNode = document.getElementById("lastro-report-data");
  var root = document.getElementById("lastro-items");
  var tabButtons = document.querySelectorAll("[data-tab]");
  var searchInput = document.getElementById("lastro-search");
  if (!dataNode || !root) {
    return;
  }
  var report = JSON.parse(dataNode.textContent || "{}");
  var recordsMap = report.records || {};
  var privacyMode = Boolean(report.privacy_mode);
  var state = { tab: "all", query: "" };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function norm(value) {
    return String(value || "").toLowerCase();
  }

  function getRecord(side, recordId) {
    if (!recordId) {
      return null;
    }
    return recordsMap[side + ":" + recordId] || null;
  }

  function oppositeSide(side) {
    return side === "LEFT" ? "RIGHT" : "LEFT";
  }

  function recordSearchParts(side, ids) {
    var parts = [];
    (ids || []).forEach(function (rid) {
      parts.push(rid);
      var rec = getRecord(side, rid);
      if (rec) {
        parts.push(rec.booking_date || "");
        parts.push(rec.value_date || "");
        parts.push(rec.amount_formatted || "");
        parts.push(rec.currency || "");
        if (!privacyMode) {
          parts.push(rec.description || "");
          parts.push(rec.counterparty || "");
        }
      }
    });
    return parts;
  }

  function renderSideRecords(side, ids) {
    var listIds = ids || [];
    if (!listIds.length) {
      return el("span", "mono", "—");
    }
    var hasAny = listIds.some(function (rid) {
      return Boolean(getRecord(side, rid));
    });
    if (!hasAny) {
      return el("span", "mono", listIds.join(", "));
    }
    var ul = el("ul", "record-list");
    ul.setAttribute(
      "aria-label",
      side === "LEFT" ? "Registros da esquerda" : "Registros da direita"
    );
    listIds.forEach(function (rid) {
      var li = el("li", "record-item");
      var rec = getRecord(side, rid);
      if (!rec) {
        li.appendChild(el("span", "mono", rid));
        ul.appendChild(li);
        return;
      }
      var top = el("div", "record-item-top");
      var dateSpan = el("span", "record-date mono", rec.booking_date || "");
      if (rec.value_date && rec.value_date !== rec.booking_date) {
        dateSpan.appendChild(el("span", "record-vdate mono", " (val. " + rec.value_date + ")"));
      }
      top.appendChild(dateSpan);
      top.appendChild(el("span", "record-amount mono", rec.amount_formatted || ""));
      li.appendChild(top);
      if (!privacyMode && rec.description) {
        li.appendChild(el("div", "record-desc", rec.description));
      }
      if (!privacyMode && rec.counterparty) {
        li.appendChild(el("div", "record-cp", "Contraparte: " + rec.counterparty));
      }
      li.appendChild(el("div", "record-id-sub mono", rid));
      ul.appendChild(li);
    });
    return ul;
  }

  function matchesQuery(parts, query) {
    if (!query) {
      return true;
    }
    var haystack = parts.join(" ").toLowerCase();
    return haystack.indexOf(query) !== -1;
  }

  function renderConfirmed(items, query) {
    var filtered = items.filter(function (item) {
      var exp = item.explanation || {};
      var parts = [
        item.decision_id,
        item.cardinality,
        item.cardinality_label,
        item.rule_name,
        exp.currency,
        exp.fee_rule_name,
        exp.equation,
        (item.evidence || []).join(" ")
      ]
        .concat(recordSearchParts("LEFT", item.left_ids))
        .concat(recordSearchParts("RIGHT", item.right_ids));
      return matchesQuery(parts, query);
    });
    if (!filtered.length) {
      return null;
    }
    var section = el("section", "report-section");
    section.appendChild(el("h2", "section-title", "Confirmados (" + filtered.length + ")"));
    var list = el("div", "card-list");
    filtered.forEach(function (item) {
      var card = el("article", "item-card status-confirmed");
      var head = el("div", "item-head");
      head.appendChild(el("span", "mono strong", item.decision_id));
      var badges = el("div", "badges");
      badges.appendChild(el("span", "badge badge-confirmed", item.cardinality_label));
      badges.appendChild(el("span", "badge badge-neutral", item.rule_name));
      badges.appendChild(el("span", "badge badge-neutral", "custo " + item.cost_units));
      var exp = item.explanation || {};
      if (exp.fee_rule_name) {
        badges.appendChild(el("span", "badge badge-neutral", "taxa: " + exp.fee_rule_name));
      }
      head.appendChild(badges);
      card.appendChild(head);

      card.appendChild(el("div", "equation mono", exp.equation || ""));

      var sides = el("div", "sides-grid");
      var leftBox = el("div", "");
      leftBox.appendChild(el("span", "field-label", "Esquerda"));
      leftBox.appendChild(renderSideRecords("LEFT", item.left_ids));
      var rightBox = el("div", "");
      rightBox.appendChild(el("span", "field-label", "Direita"));
      rightBox.appendChild(renderSideRecords("RIGHT", item.right_ids));
      sides.appendChild(leftBox);
      sides.appendChild(rightBox);
      card.appendChild(sides);

      if (item.evidence && item.evidence.length) {
        var chips = el("div", "chips");
        item.evidence.forEach(function (ev) {
          chips.appendChild(el("span", "chip", ev));
        });
        card.appendChild(chips);
      }
      list.appendChild(card);
    });
    section.appendChild(list);
    return section;
  }

  function renderAmbiguous(items, query) {
    var filtered = items.filter(function (item) {
      var hypParts = [];
      (item.hypotheses || []).forEach(function (h) {
        var exp = h.explanation || {};
        hypParts.push(h.rule_name, h.cardinality_label, exp.currency, exp.equation);
        hypParts = hypParts
          .concat(recordSearchParts("LEFT", h.left_ids))
          .concat(recordSearchParts("RIGHT", h.right_ids));
      });
      var parts = [item.case_id, item.kind, item.reason]
        .concat(recordSearchParts("LEFT", item.left_ids))
        .concat(recordSearchParts("RIGHT", item.right_ids))
        .concat(hypParts);
      return matchesQuery(parts, query);
    });
    if (!filtered.length) {
      return null;
    }
    var section = el("section", "report-section");
    section.appendChild(el("h2", "section-title", "Em revisão (" + filtered.length + ")"));
    var list = el("div", "card-list");
    filtered.forEach(function (item) {
      var card = el("article", "item-card status-ambiguous");
      var head = el("div", "item-head");
      head.appendChild(el("span", "mono strong", item.case_id));
      var badges = el("div", "badges");
      badges.appendChild(el("span", "badge badge-ambiguous", item.kind));
      head.appendChild(badges);
      card.appendChild(head);

      card.appendChild(el("p", "item-reason", item.reason));

      var sides = el("div", "sides-grid");
      var leftBox = el("div", "");
      leftBox.appendChild(el("span", "field-label", "Esquerda"));
      leftBox.appendChild(renderSideRecords("LEFT", item.left_ids));
      var rightBox = el("div", "");
      rightBox.appendChild(el("span", "field-label", "Direita"));
      rightBox.appendChild(renderSideRecords("RIGHT", item.right_ids));
      sides.appendChild(leftBox);
      sides.appendChild(rightBox);
      card.appendChild(sides);

      var hyps = item.hypotheses || [];
      if (hyps.length) {
        var details = el("details", "hyp-details");
        details.appendChild(el("summary", "", "Hipóteses concorrentes (" + hyps.length + ")"));
        var hList = el("div", "hyp-list");
        hyps.forEach(function (hyp, idx) {
          var hCard = el("div", "hyp-item");
          var hHead = el("div", "hyp-head");
          hHead.appendChild(el("span", "strong", "Hipótese " + (idx + 1)));
          hHead.appendChild(el("span", "badge badge-neutral", hyp.cardinality_label));
          hHead.appendChild(el("span", "badge badge-neutral", hyp.rule_name));
          hHead.appendChild(el("span", "badge badge-neutral", "custo " + hyp.cost_units));
          hCard.appendChild(hHead);
          var exp = hyp.explanation || {};
          hCard.appendChild(el("div", "equation mono", exp.equation || ""));
          var hSides = el("div", "sides-grid hyp-sides");
          var hLeft = el("div", "");
          hLeft.appendChild(el("span", "field-label", "Esquerda"));
          hLeft.appendChild(renderSideRecords("LEFT", hyp.left_ids));
          var hRight = el("div", "");
          hRight.appendChild(el("span", "field-label", "Direita"));
          hRight.appendChild(renderSideRecords("RIGHT", hyp.right_ids));
          hSides.appendChild(hLeft);
          hSides.appendChild(hRight);
          hCard.appendChild(hSides);
          hList.appendChild(hCard);
        });
        details.appendChild(hList);
        card.appendChild(details);
      } else {
        card.appendChild(el("p", "muted", "Nenhuma hipótese enumerada para este caso."));
      }
      list.appendChild(card);
    });
    section.appendChild(list);
    return section;
  }

  function renderUnmatched(items, query) {
    var filtered = items.filter(function (item) {
      var parts = [
        item.record_id,
        item.side,
        item.reason_code,
        item.nearest_candidate_id,
        item.detail
      ].concat(recordSearchParts(item.side, [item.record_id]));
      if (item.nearest_candidate_id) {
        parts = parts.concat(
          recordSearchParts(oppositeSide(item.side), [item.nearest_candidate_id])
        );
      }
      return matchesQuery(parts, query);
    });
    if (!filtered.length) {
      return null;
    }
    var hasEnrichment = filtered.some(function (item) {
      return Boolean(getRecord(item.side, item.record_id));
    });
    var showDescCol = hasEnrichment && !privacyMode;
    var section = el("section", "report-section");
    section.appendChild(el("h2", "section-title", "Sem vínculo (" + filtered.length + ")"));
    var wrap = el("div", "table-wrap");
    var table = el("table", "data-table");
    var thead = el("thead", "");
    var hRow = el("tr", "");
    var headers = showDescCol
      ? [
          "Registro",
          "Lado",
          "Data",
          "Valor",
          "Descrição",
          "Motivo",
          "Candidato mais próximo",
          "Detalhe"
        ]
      : hasEnrichment
        ? ["Registro", "Lado", "Data", "Valor", "Motivo", "Candidato mais próximo", "Detalhe"]
        : ["Registro", "Lado", "Motivo", "Candidato mais próximo", "Detalhe"];
    headers.forEach(function (label) {
      hRow.appendChild(el("th", "", label));
    });
    thead.appendChild(hRow);
    table.appendChild(thead);

    var tbody = el("tbody", "");
    filtered.forEach(function (item) {
      var tr = el("tr", "");
      tr.appendChild(el("td", "mono", item.record_id));
      var sideTd = el("td", "");
      sideTd.appendChild(el("span", "badge badge-unmatched", item.side));
      tr.appendChild(sideTd);
      if (hasEnrichment) {
        var rec = getRecord(item.side, item.record_id);
        tr.appendChild(el("td", "mono nowrap", rec && rec.booking_date ? rec.booking_date : "—"));
        var recAmt = rec && rec.amount_formatted ? rec.amount_formatted : "—";
        tr.appendChild(el("td", "mono strong nowrap", recAmt));
        if (showDescCol) {
          var descTd = el("td", "");
          descTd.appendChild(el("div", "", rec && rec.description ? rec.description : "—"));
          if (rec && rec.counterparty) {
            descTd.appendChild(el("div", "record-cp", "Contraparte: " + rec.counterparty));
          }
          tr.appendChild(descTd);
        }
      }
      tr.appendChild(el("td", "mono", item.reason_code));
      var nearTd = el("td", "mono");
      nearTd.appendChild(el("div", "", item.nearest_candidate_id || "—"));
      if (item.nearest_candidate_id) {
        var nearRec = getRecord(oppositeSide(item.side), item.nearest_candidate_id);
        if (nearRec) {
          nearTd.appendChild(
            el(
              "div",
              "record-cp",
              (nearRec.booking_date || "") + " · " + (nearRec.amount_formatted || "")
            )
          );
        }
      }
      tr.appendChild(nearTd);
      tr.appendChild(el("td", "", item.detail || "—"));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    section.appendChild(wrap);
    return section;
  }

  function renderQuarantined(items, query) {
    var filtered = items.filter(function (item) {
      return matchesQuery(
        [item.side, item.source_name, item.row_number, item.error_code, item.field_name],
        query
      );
    });
    if (!filtered.length) {
      return null;
    }
    var section = el("section", "report-section");
    section.appendChild(el("h2", "section-title", "Quarentena (" + filtered.length + ")"));
    var wrap = el("div", "table-wrap");
    var table = el("table", "data-table");
    var thead = el("thead", "");
    var hRow = el("tr", "");
    ["Lado", "Arquivo", "Linha", "Código de erro", "Campo"].forEach(function (label) {
      hRow.appendChild(el("th", "", label));
    });
    thead.appendChild(hRow);
    table.appendChild(thead);

    var tbody = el("tbody", "");
    filtered.forEach(function (item) {
      var tr = el("tr", "");
      var sideTd = el("td", "");
      sideTd.appendChild(el("span", "badge badge-quarantined", item.side));
      tr.appendChild(sideTd);
      tr.appendChild(el("td", "mono", item.source_name));
      tr.appendChild(el("td", "mono", item.row_number));
      tr.appendChild(el("td", "mono", item.error_code));
      tr.appendChild(el("td", "mono", item.field_name || "—"));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    section.appendChild(wrap);
    return section;
  }

  function render() {
    var q = norm(state.query).trim();
    var sections = [];
    if (state.tab === "all" || state.tab === "confirmed") {
      var s1 = renderConfirmed(report.confirmed || [], q);
      if (s1) { sections.push(s1); }
    }
    if (state.tab === "all" || state.tab === "ambiguous") {
      var s2 = renderAmbiguous(report.ambiguous || [], q);
      if (s2) { sections.push(s2); }
    }
    if (state.tab === "all" || state.tab === "unmatched") {
      var s3 = renderUnmatched(report.unmatched || [], q);
      if (s3) { sections.push(s3); }
    }
    if (state.tab === "all" || state.tab === "quarantined") {
      var s4 = renderQuarantined(report.quarantined || [], q);
      if (s4) { sections.push(s4); }
    }
    root.replaceChildren();
    if (!sections.length) {
      root.appendChild(
        el("div", "empty-state", "Nenhum item encontrado para o filtro selecionado.")
      );
      return;
    }
    sections.forEach(function (sec) {
      root.appendChild(sec);
    });
  }

  tabButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      state.tab = btn.getAttribute("data-tab") || "all";
      tabButtons.forEach(function (other) {
        var active = other === btn;
        other.classList.toggle("is-active", active);
        other.setAttribute("aria-selected", active ? "true" : "false");
      });
      render();
    });
  });

  if (searchInput) {
    searchInput.addEventListener("input", function () {
      state.query = searchInput.value || "";
      render();
    });
  }

  render();
})();
""".strip()


class HtmlResultExporter:
    """Offline interactive HTML report exporter adhering to `ports.export.ResultExporter`."""

    def __init__(self, options: HtmlExportOptions | None = None) -> None:
        if options is None:
            options = HtmlExportOptions()
        elif not isinstance(options, HtmlExportOptions):
            raise TypeError(
                f"options must be HtmlExportOptions | None, got {type(options).__name__}"
            )
        self._options = options

    @property
    def options(self) -> HtmlExportOptions:
        return self._options

    def build_payload(
        self,
        result: ReconciliationResult,
        *,
        records: Sequence[CanonicalRecord] | None = None,
    ) -> dict[str, JsonValue]:
        """Build the canonical, sanitized JSON payload embedded in the HTML report."""
        if not isinstance(result, ReconciliationResult):
            raise TypeError(
                f"result must be ReconciliationResult, got {type(result).__name__}"
            )

        redact = self._options.redact_pii
        trusted_ids = self._options.trusted_record_ids
        id_map = _build_record_display_id_map(
            result,
            records,
            redact_pii=redact,
            trusted_record_ids=trusted_ids,
        )
        enrichment = _serialize_record_enrichment(
            records,
            redact_pii=redact,
            trusted_record_ids=trusted_ids,
            id_map=id_map,
        )
        sorted_confirmed = sorted(
            result.confirmed,
            key=lambda d: (d.decision_id, d.left_ids, d.right_ids),
        )
        sorted_ambiguous = sorted(
            result.ambiguous,
            key=lambda a: (a.case_id, a.kind.value, a.left_ids, a.right_ids),
        )
        sorted_unmatched = sorted(
            result.unmatched,
            key=lambda u: (u.side.value, u.record_id),
        )
        sorted_quarantined = sorted(
            result.quarantined,
            key=lambda q: (
                q.side.value,
                _clean_text(q.source_name, redact_pii=redact),
                q.row_number,
                q.error_code,
                q.raw_fingerprint_sha256,
            ),
        )

        confirmed_list: list[JsonValue] = [
            _serialize_decision(
                d, redact_pii=redact, trusted_record_ids=trusted_ids, id_map=id_map
            )
            for d in sorted_confirmed
        ]
        ambiguous_list: list[JsonValue] = [
            _serialize_ambiguous(
                a, redact_pii=redact, trusted_record_ids=trusted_ids, id_map=id_map
            )
            for a in sorted_ambiguous
        ]
        unmatched_list: list[JsonValue] = [
            _serialize_unmatched(
                u, redact_pii=redact, trusted_record_ids=trusted_ids, id_map=id_map
            )
            for u in sorted_unmatched
        ]
        quarantined_list: list[JsonValue] = [
            _serialize_quarantined(q, redact_pii=redact) for q in sorted_quarantined
        ]
        records_json: dict[str, JsonValue] = {
            key: value for key, value in enrichment.items()
        }

        return {
            "ambiguous": ambiguous_list,
            "audit": _serialize_audit(result.audit, redact_pii=redact),
            "confirmed": confirmed_list,
            "metrics": _serialize_metrics(result.metrics),
            "partial_result": len(result.quarantined) > 0,
            "privacy_mode": redact,
            "quarantined": quarantined_list,
            "records": records_json,
            "schema_version": _clean_schema_version(
                result.audit.schema_version, redact_pii=redact
            ),
            "title": _clean_text(self._options.title, redact_pii=redact),
            "unmatched": unmatched_list,
        }

    def render_html(
        self,
        result: ReconciliationResult,
        *,
        records: Sequence[CanonicalRecord] | None = None,
    ) -> str:
        """Render a deterministic, offline, XSS-safe HTML document for `result`."""
        payload = self.build_payload(result, records=records)
        safe_json = safe_json_for_html_script(payload)

        redact = self._options.redact_pii
        trusted_ids = self._options.trusted_record_ids
        id_map = _build_record_display_id_map(
            result,
            records,
            redact_pii=redact,
            trusted_record_ids=trusted_ids,
        )
        enrichment = _serialize_record_enrichment(
            records,
            redact_pii=redact,
            trusted_record_ids=trusted_ids,
            id_map=id_map,
        )
        clean_title = _clean_text(self._options.title, redact_pii=redact)
        esc_title = _esc(clean_title)
        audit = result.audit
        metrics = result.metrics

        sorted_confirmed = sorted(
            result.confirmed,
            key=lambda d: (d.decision_id, d.left_ids, d.right_ids),
        )
        sorted_ambiguous = sorted(
            result.ambiguous,
            key=lambda a: (a.case_id, a.kind.value, a.left_ids, a.right_ids),
        )
        sorted_unmatched = sorted(
            result.unmatched,
            key=lambda u: (u.side.value, u.record_id),
        )
        sorted_quarantined = sorted(
            result.quarantined,
            key=lambda q: (
                q.side.value,
                _clean_text(q.source_name, redact_pii=redact),
                q.row_number,
                q.error_code,
                q.raw_fingerprint_sha256,
            ),
        )

        partial_banner = ""
        if sorted_quarantined:
            q_count = len(sorted_quarantined)
            banner_msg = _esc(
                f"Resultado parcial: {q_count} linha(s) de entrada foram enviadas para "
                "quarentena por erro de formato ou validação e não participaram da conciliação."
            )
            partial_banner = (
                '<div class="banner-partial" role="alert">'
                "<strong>Atenção — Resultado Parcial</strong>"
                f"<span>{banner_msg}</span>"
                "</div>"
            )

        total_items = (
            len(sorted_confirmed)
            + len(sorted_ambiguous)
            + len(sorted_unmatched)
            + len(sorted_quarantined)
        )
        unmatched_total = metrics.left_unmatched + metrics.right_unmatched
        confirmed_records = metrics.left_confirmed + metrics.right_confirmed
        ambiguous_records = metrics.left_ambiguous + metrics.right_ambiguous

        fallback_html = _render_static_fallback_sections(
            confirmed=sorted_confirmed,
            ambiguous=sorted_ambiguous,
            unmatched=sorted_unmatched,
            quarantined=sorted_quarantined,
            enrichment=enrichment,
            id_map=id_map,
            redact_pii=redact,
            trusted_record_ids=trusted_ids,
        )

        esc_engine = _esc(_clean_engine_version(audit.engine_version, redact_pii=redact))
        esc_schema = _esc(_clean_schema_version(audit.schema_version, redact_pii=redact))
        esc_cfg_fp = _esc(_clean_sha256_metadata(audit.config_fingerprint, redact_pii=redact))
        esc_left_sha = _esc(_clean_sha256_metadata(audit.left_source_sha256, redact_pii=redact))
        esc_right_sha = _esc(_clean_sha256_metadata(audit.right_source_sha256, redact_pii=redact))

        privacy_pill = (
            '<span class="meta-pill meta-pill-privacy">'
            "privacidade: ativa (texto livre oculto)</span>\n"
            if redact
            else ""
        )
        search_placeholder = (
            "Filtrar por ID, data, valor, regra ou motivo..."
            if redact
            else "Filtrar por ID, data, valor, descrição, regra ou motivo..."
        )

        document = (
            "<!DOCTYPE html>\n"
            '<html lang="pt-BR">\n'
            "<head>\n"
            '<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f'<meta http-equiv="Content-Security-Policy" content="{_CSP_POLICY}">\n'
            f"<title>{esc_title}</title>\n"
            f"<style>\n{_CSS}\n</style>\n"
            "</head>\n"
            "<body>\n"
            '<main class="page">\n'
            '<header class="header">\n'
            "<div>\n"
            '<div class="brand-kicker">Lastro · Conciliação Determinística Offline</div>\n'
            f"<h1>{esc_title}</h1>\n"
            "</div>\n"
            '<div class="header-meta">\n'
            f'<span class="meta-pill mono">motor: {esc_engine}</span>\n'
            f'<span class="meta-pill mono">schema: {esc_schema}</span>\n'
            f'<span class="meta-pill mono">seed: {audit.seed}</span>\n'
            f"{privacy_pill}"
            "</div>\n"
            "</header>\n"
            f"{partial_banner}\n"
            '<section class="summary-grid" aria-label="Resumo da conciliação">\n'
            '<div class="summary-panel">\n'
            '<h2 class="summary-panel-title">Grupos e Casos</h2>\n'
            '<div class="kpi-row">\n'
            '<div class="kpi-card is-confirmed">'
            '<div class="kpi-label">Confirmados</div>'
            f'<div class="kpi-value">{metrics.confirmed_groups}</div>'
            '<div class="kpi-sub">grupos</div></div>\n'
            '<div class="kpi-card is-ambiguous">'
            '<div class="kpi-label">Em revisão</div>'
            f'<div class="kpi-value">{metrics.ambiguous_cases}</div>'
            f'<div class="kpi-sub">orçamento: {metrics.budget_exceeded_cases}</div></div>\n'
            '<div class="kpi-card is-unmatched">'
            '<div class="kpi-label">Sem vínculo</div>'
            f'<div class="kpi-value">{unmatched_total}</div>'
            '<div class="kpi-sub">órfãos</div></div>\n'
            '<div class="kpi-card is-quarantined">'
            '<div class="kpi-label">Quarentena</div>'
            f'<div class="kpi-value">{metrics.quarantined_total}</div>'
            '<div class="kpi-sub">linhas</div></div>\n'
            "</div>\n"
            "</div>\n"
            '<div class="summary-panel">\n'
            '<h2 class="summary-panel-title">Registros (Esquerda / Direita)</h2>\n'
            '<div class="kpi-row">\n'
            '<div class="kpi-card is-confirmed">'
            '<div class="kpi-label">Confirmados</div>'
            f'<div class="kpi-value">{confirmed_records}</div>'
            f'<div class="kpi-sub">E {metrics.left_confirmed} · '
            f"D {metrics.right_confirmed}</div></div>\n"
            '<div class="kpi-card is-ambiguous">'
            '<div class="kpi-label">Em revisão</div>'
            f'<div class="kpi-value">{ambiguous_records}</div>'
            f'<div class="kpi-sub">E {metrics.left_ambiguous} · '
            f"D {metrics.right_ambiguous}</div></div>\n"
            '<div class="kpi-card is-unmatched">'
            '<div class="kpi-label">Sem vínculo</div>'
            f'<div class="kpi-value">{unmatched_total}</div>'
            f'<div class="kpi-sub">E {metrics.left_unmatched} · '
            f"D {metrics.right_unmatched}</div></div>\n"
            '<div class="kpi-card">'
            '<div class="kpi-label">Total ativo</div>'
            f'<div class="kpi-value">{metrics.left_total + metrics.right_total}</div>'
            f'<div class="kpi-sub">E {metrics.left_total} · '
            f"D {metrics.right_total}</div></div>\n"
            "</div>\n"
            "</div>\n"
            "</section>\n"
            '<section class="toolbar" aria-label="Filtros do relatório">\n'
            '<div class="tabs" role="tablist">\n'
            f'<button type="button" class="tab-btn is-active" role="tab" aria-selected="true" '
            f'data-tab="all">Todos ({total_items})</button>\n'
            f'<button type="button" class="tab-btn" role="tab" aria-selected="false" '
            f'data-tab="confirmed">Confirmados ({len(sorted_confirmed)})</button>\n'
            f'<button type="button" class="tab-btn" role="tab" aria-selected="false" '
            f'data-tab="ambiguous">Em revisão ({len(sorted_ambiguous)})</button>\n'
            f'<button type="button" class="tab-btn" role="tab" aria-selected="false" '
            f'data-tab="unmatched">Sem vínculo ({len(sorted_unmatched)})</button>\n'
            f'<button type="button" class="tab-btn" role="tab" aria-selected="false" '
            f'data-tab="quarantined">Quarentena ({len(sorted_quarantined)})</button>\n'
            "</div>\n"
            '<div class="search-box">\n'
            '<input id="lastro-search" class="search-input" type="search" '
            f'placeholder="{search_placeholder}" '
            'aria-label="Filtrar itens do relatório">\n'
            "</div>\n"
            "</section>\n"
            f'<div id="lastro-items">{fallback_html}</div>\n'
            '<details class="audit-details">\n'
            "<summary>Auditoria e Reprodutibilidade</summary>\n"
            '<div class="audit-grid">\n'
            '<div class="audit-item"><span class="field-label">Versão do motor</span>'
            f'<span class="mono">{esc_engine}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Versão do schema</span>'
            f'<span class="mono">{esc_schema}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Seed</span>'
            f'<span class="mono">{audit.seed}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Config fingerprint (SHA-256)</span>'
            f'<span class="mono">{esc_cfg_fp}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Fonte esquerda (SHA-256)</span>'
            f'<span class="mono">{esc_left_sha}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Fonte direita (SHA-256)</span>'
            f'<span class="mono">{esc_right_sha}</span></div>\n'
            "</div>\n"
            "</details>\n"
            "</main>\n"
            f'<script id="lastro-report-data" type="application/json">{safe_json}</script>\n'
            f"<script>\n{_JS}\n</script>\n"
            "</body>\n"
            "</html>\n"
        )
        return document

    def export(
        self,
        result: ReconciliationResult,
        destination: Path,
        *,
        overwrite: bool | None = None,
        records: Sequence[CanonicalRecord] | None = None,
    ) -> Path:
        """Persist the rendered HTML report atomically to `destination`."""
        if not isinstance(result, ReconciliationResult):
            raise TypeError(
                f"result must be ReconciliationResult, got {type(result).__name__}"
            )
        if not isinstance(destination, Path):
            raise TypeError(
                f"destination must be pathlib.Path, got {type(destination).__name__}"
            )
        effective_overwrite = self._options.overwrite if overwrite is None else overwrite
        if not isinstance(effective_overwrite, bool):
            raise TypeError(
                f"overwrite must be bool, got {type(effective_overwrite).__name__}"
            )

        payload_bytes = self.render_html(result, records=records).encode("utf-8")
        try:
            return atomic_write_bytes(
                destination,
                payload_bytes,
                base_dir=self._options.base_dir,
                overwrite=effective_overwrite,
            )
        except InputSecurityError:
            raise
        except OSError as exc:
            raise InputSecurityError(
                "Failed to persist reconciliation HTML report artifact",
                code="EXPORT_IO_ERROR",
                safe_context={"os_error_type": type(exc).__name__},
            ) from exc


__all__ = [
    "HtmlExportOptions",
    "HtmlResultExporter",
    "format_amount_equation",
    "format_minor_currency",
]
