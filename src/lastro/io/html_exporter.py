"""Offline, self-contained, XSS-safe interactive HTML report exporter."""

from __future__ import annotations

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
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.errors import ConfigurationError, InputSecurityError
from lastro.domain.money import CurrencyCode
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side
from lastro.io._redaction import (
    _build_record_display_id_map,
    _clean_engine_version,
    _clean_identifier,
    _clean_optional_text,
    _clean_schema_version,
    _clean_sha256_metadata,
    _clean_text,
    _opposite_side,
    _resolve_display_id,
)
from lastro.io.json_exporter import JsonValue
from lastro.io.normalizer import default_decimal_places
from lastro.security.paths import atomic_write_bytes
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

_AMBIGUITY_KIND_PT: dict[str, str] = {
    "TIE_WITHIN_EPSILON": "Empate de custo",
    "COMPETING_HYPOTHESES": "Combinações concorrentes",
    "SEARCH_BUDGET_EXCEEDED": "Limite de busca",
    "STRONG_KEY_CONFLICT": "Conflito de chave",
}

_UNMATCHED_REASON_PT: dict[UnmatchedReasonCode, str] = {
    UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW: "Sem par na janela",
    UnmatchedReasonCode.OUTSIDE_DATE_WINDOW: "Fora da janela",
    UnmatchedReasonCode.AMOUNT_OUTSIDE_TOLERANCE: "Fora da tolerância",
    UnmatchedReasonCode.CURRENCY_MISMATCH: "Moeda distinta",
    UnmatchedReasonCode.FEE_OUTSIDE_RANGE: "Taxa fora da faixa",
    UnmatchedReasonCode.BLOCKED_BY_CONFIRMED_PEER: "Par já confirmado",
    UnmatchedReasonCode.COMPONENT_BUDGET_EXCEEDED: "Lote acima do limite",
    UnmatchedReasonCode.MANUAL_ACKNOWLEDGED: "Reconhecido",
    UnmatchedReasonCode.UNSPECIFIED: "Sem vínculo",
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

    title: str = "Relatório de Conciliação"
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


def format_signed_minor_currency(amount_minor: int, currency: CurrencyCode) -> str:
    """Format an integer minor-unit amount with an explicit `+` / `-` sign for non-zero values."""
    formatted = format_minor_currency(amount_minor, currency)
    if amount_minor > 0:
        prefix = f"{currency.code} "
        if formatted.startswith(prefix):
            return f"{prefix}+{formatted[len(prefix):]}"
        return f"+{formatted}"
    return formatted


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


def _id_was_redacted(
    side: Side,
    raw_id: str,
    *,
    id_map: dict[tuple[Side, str], str],
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
) -> bool:
    """Return True if redacting `raw_id` changed its value (never exposing the raw ID)."""
    if not redact_pii:
        return False
    display_id = _resolve_display_id(
        side,
        raw_id,
        id_map=id_map,
        redact_pii=redact_pii,
        trusted_record_ids=trusted_record_ids,
    )
    return display_id != raw_id


@dataclass(slots=True)
class _CurrencyAccumulator:
    currency: CurrencyCode
    confirmed_groups: int = 0
    confirmed_left_minor: int = 0
    confirmed_right_minor: int = 0
    confirmed_fee_minor: int = 0
    confirmed_adjustment_minor: int = 0
    confirmed_residual_minor: int = 0
    ambiguous_left_count: int = 0
    ambiguous_right_count: int = 0
    ambiguous_left_minor: int = 0
    ambiguous_right_minor: int = 0
    ambiguous_complete: bool = True
    unmatched_left_count: int = 0
    unmatched_right_count: int = 0
    unmatched_left_minor: int = 0
    unmatched_right_minor: int = 0
    unmatched_acknowledged_count: int = 0
    unmatched_acknowledged_left_count: int = 0
    unmatched_acknowledged_right_count: int = 0
    unmatched_acknowledged_left_minor: int = 0
    unmatched_acknowledged_right_minor: int = 0
    unmatched_complete: bool = True


def _compute_financial_summary(
    result: ReconciliationResult,
    records: Sequence[CanonicalRecord] | None,
) -> list[dict[str, JsonValue]]:
    """Compute exact integer per-currency totals across confirmed, ambiguous, and unmatched."""
    record_index: dict[tuple[Side, str], CanonicalRecord] = {}
    if records is not None:
        for rec in records:
            if not isinstance(rec, CanonicalRecord):
                raise TypeError(
                    f"records elements must be CanonicalRecord, got {type(rec).__name__}"
                )
            record_index[(rec.side, rec.record_id)] = rec

    by_currency: dict[str, _CurrencyAccumulator] = {}

    def _get(currency: CurrencyCode) -> _CurrencyAccumulator:
        acc = by_currency.get(currency.code)
        if acc is None:
            acc = _CurrencyAccumulator(currency=currency)
            by_currency[currency.code] = acc
        return acc

    for dec in result.confirmed:
        exp = dec.explanation
        acc = _get(exp.currency)
        acc.confirmed_groups += 1
        acc.confirmed_left_minor += exp.left_total_minor
        acc.confirmed_right_minor += exp.right_total_minor
        acc.confirmed_fee_minor += exp.fee_minor
        acc.confirmed_adjustment_minor += exp.adjustment_minor
        acc.confirmed_residual_minor += exp.residual_minor

    # Collect unique ambiguous record IDs per side to prevent double counting across hypotheses.
    unique_amb_left: set[str] = set()
    unique_amb_right: set[str] = set()
    inferred_amb_amounts: dict[tuple[Side, str], tuple[CurrencyCode, int]] = {}
    for case in result.ambiguous:
        unique_amb_left.update(case.left_ids)
        unique_amb_right.update(case.right_ids)
        for hyp in case.hypotheses:
            unique_amb_left.update(hyp.left_ids)
            unique_amb_right.update(hyp.right_ids)
            if len(hyp.left_ids) == 1:
                inferred_amb_amounts.setdefault(
                    (Side.LEFT, hyp.left_ids[0]),
                    (hyp.explanation.currency, hyp.explanation.left_total_minor),
                )
            if len(hyp.right_ids) == 1:
                inferred_amb_amounts.setdefault(
                    (Side.RIGHT, hyp.right_ids[0]),
                    (hyp.explanation.currency, hyp.explanation.right_total_minor),
                )

    ambiguous_missing = 0
    for raw_lid in sorted(unique_amb_left):
        found_left = record_index.get((Side.LEFT, raw_lid))
        if found_left is not None:
            acc = _get(found_left.money.currency)
            acc.ambiguous_left_count += 1
            acc.ambiguous_left_minor += found_left.money.amount_minor
        elif (Side.LEFT, raw_lid) in inferred_amb_amounts:
            curr, amt = inferred_amb_amounts[(Side.LEFT, raw_lid)]
            acc = _get(curr)
            acc.ambiguous_left_count += 1
            acc.ambiguous_left_minor += amt
        else:
            ambiguous_missing += 1

    for raw_rid in sorted(unique_amb_right):
        found_right = record_index.get((Side.RIGHT, raw_rid))
        if found_right is not None:
            acc = _get(found_right.money.currency)
            acc.ambiguous_right_count += 1
            acc.ambiguous_right_minor += found_right.money.amount_minor
        elif (Side.RIGHT, raw_rid) in inferred_amb_amounts:
            curr, amt = inferred_amb_amounts[(Side.RIGHT, raw_rid)]
            acc = _get(curr)
            acc.ambiguous_right_count += 1
            acc.ambiguous_right_minor += amt
        else:
            ambiguous_missing += 1

    seen_unmatched: set[tuple[Side, str]] = set()
    unmatched_missing = 0
    for unm in result.unmatched:
        key = (unm.side, unm.record_id)
        if key in seen_unmatched:
            continue
        seen_unmatched.add(key)
        is_ack = unm.reason_code is UnmatchedReasonCode.MANUAL_ACKNOWLEDGED
        found_unm = record_index.get(key)
        if found_unm is None:
            unmatched_missing += 1
            continue
        acc = _get(found_unm.money.currency)
        if unm.side is Side.LEFT:
            acc.unmatched_left_count += 1
            acc.unmatched_left_minor += found_unm.money.amount_minor
            if is_ack:
                acc.unmatched_acknowledged_count += 1
                acc.unmatched_acknowledged_left_count += 1
                acc.unmatched_acknowledged_left_minor += found_unm.money.amount_minor
        else:
            acc.unmatched_right_count += 1
            acc.unmatched_right_minor += found_unm.money.amount_minor
            if is_ack:
                acc.unmatched_acknowledged_count += 1
                acc.unmatched_acknowledged_right_count += 1
                acc.unmatched_acknowledged_right_minor += found_unm.money.amount_minor

    summary_rows: list[dict[str, JsonValue]] = []
    for code in sorted(by_currency):
        acc = by_currency[code]
        curr = acc.currency
        amb_complete = ambiguous_missing == 0
        unm_complete = unmatched_missing == 0
        summary_rows.append(
            {
                "ambiguous_complete": amb_complete,
                "ambiguous_left_count": acc.ambiguous_left_count,
                "ambiguous_left_formatted": format_minor_currency(
                    acc.ambiguous_left_minor, curr
                ),
                "ambiguous_left_minor": acc.ambiguous_left_minor,
                "ambiguous_right_count": acc.ambiguous_right_count,
                "ambiguous_right_formatted": format_minor_currency(
                    acc.ambiguous_right_minor, curr
                ),
                "ambiguous_right_minor": acc.ambiguous_right_minor,
                "confirmed_adjustment_formatted": format_minor_currency(
                    acc.confirmed_adjustment_minor, curr
                ),
                "confirmed_adjustment_minor": acc.confirmed_adjustment_minor,
                "confirmed_fee_formatted": format_minor_currency(
                    acc.confirmed_fee_minor, curr
                ),
                "confirmed_fee_minor": acc.confirmed_fee_minor,
                "confirmed_groups": acc.confirmed_groups,
                "confirmed_left_formatted": format_minor_currency(
                    acc.confirmed_left_minor, curr
                ),
                "confirmed_left_minor": acc.confirmed_left_minor,
                "confirmed_residual_formatted": format_minor_currency(
                    acc.confirmed_residual_minor, curr
                ),
                "confirmed_residual_minor": acc.confirmed_residual_minor,
                "confirmed_right_formatted": format_minor_currency(
                    acc.confirmed_right_minor, curr
                ),
                "confirmed_right_minor": acc.confirmed_right_minor,
                "currency": code,
                "unmatched_acknowledged_count": acc.unmatched_acknowledged_count,
                "unmatched_acknowledged_left_count": acc.unmatched_acknowledged_left_count,
                "unmatched_acknowledged_left_formatted": format_minor_currency(
                    acc.unmatched_acknowledged_left_minor, curr
                ),
                "unmatched_acknowledged_left_minor": acc.unmatched_acknowledged_left_minor,
                "unmatched_acknowledged_right_count": acc.unmatched_acknowledged_right_count,
                "unmatched_acknowledged_right_formatted": format_minor_currency(
                    acc.unmatched_acknowledged_right_minor, curr
                ),
                "unmatched_acknowledged_right_minor": acc.unmatched_acknowledged_right_minor,
                "unmatched_complete": unm_complete,
                "unmatched_left_count": acc.unmatched_left_count,
                "unmatched_left_formatted": format_minor_currency(
                    acc.unmatched_left_minor, curr
                ),
                "unmatched_left_minor": acc.unmatched_left_minor,
                "unmatched_right_count": acc.unmatched_right_count,
                "unmatched_right_formatted": format_minor_currency(
                    acc.unmatched_right_minor, curr
                ),
                "unmatched_right_minor": acc.unmatched_right_minor,
            }
        )
    return summary_rows


def _render_financial_summary_html(summary_rows: Sequence[dict[str, JsonValue]]) -> str:
    """Render a compact, borderless primary total per currency with details in tooltip."""
    if not summary_rows:
        return ""
    totals: list[str] = []
    for row in summary_rows:
        c_left = _esc(str(row["confirmed_left_formatted"]))
        c_right = _esc(str(row["confirmed_right_formatted"]))
        c_fee_minor = row["confirmed_fee_minor"]
        c_res_minor = row["confirmed_residual_minor"]
        c_adj_minor = row["confirmed_adjustment_minor"]
        right_neg_cls = " is-neg" if "-" in str(row["confirmed_right_formatted"]) else ""

        tip_parts: list[str] = [f"Bruto {c_left}"]
        if isinstance(c_fee_minor, int) and c_fee_minor != 0:
            tip_parts.append(f"Taxas {_esc(str(row['confirmed_fee_formatted']))}")
        if isinstance(c_adj_minor, int) and c_adj_minor != 0:
            tip_parts.append(f"Ajuste {_esc(str(row['confirmed_adjustment_formatted']))}")
        if isinstance(c_res_minor, int) and c_res_minor != 0:
            tip_parts.append(f"Residual {_esc(str(row['confirmed_residual_formatted']))}")

        tooltip = " · ".join(tip_parts)
        totals.append(
            f'<span class="summary-total{right_neg_cls}" title="{tooltip}">{c_right}</span>'
        )

    return (
        '<div class="summary-values" aria-label="Resumo Financeiro">'
        '<span class="sr-only">Resumo Financeiro</span>'
        f'{"".join(totals)}'
        "</div>\n"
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
        "fee_signed_formatted": format_signed_minor_currency(explanation.fee_minor, currency),
        "left_total_formatted": format_minor_currency(explanation.left_total_minor, currency),
        "left_total_minor": explanation.left_total_minor,
        "residual_formatted": format_minor_currency(explanation.residual_minor, currency),
        "residual_minor": explanation.residual_minor,
        "right_total_formatted": format_minor_currency(explanation.right_total_minor, currency),
        "right_total_minor": explanation.right_total_minor,
    }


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
    raw_fee_name = hypothesis.explanation.fee_rule_name
    clean_fee_name = _clean_optional_text(raw_fee_name, redact_pii=redact_pii)
    has_redacted = (
        (raw_fee_name is not None and clean_fee_name != raw_fee_name)
        or any(
            _id_was_redacted(
                Side.LEFT,
                item,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            for item in hypothesis.left_ids
        )
        or any(
            _id_was_redacted(
                Side.RIGHT,
                item,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            for item in hypothesis.right_ids
        )
    )
    return {
        "cardinality": hypothesis.cardinality.value,
        "cardinality_label": _CARDINALITY_LABELS[hypothesis.cardinality],
        "cost_units": hypothesis.cost_units,
        "evidence": evidence,
        "explanation": _serialize_explanation(hypothesis.explanation, redact_pii=redact_pii),
        "has_redacted_ids": has_redacted,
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
        "has_redacted_ids": _id_was_redacted(
            record.side,
            record.record_id,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        ),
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
    out: dict[str, JsonValue] = {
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
    if audit.manual_decisions_hash is not None or audit.manual_overrides_count > 0:
        out["manual_decisions_hash"] = (
            _clean_sha256_metadata(audit.manual_decisions_hash, redact_pii=redact_pii)
            if audit.manual_decisions_hash is not None
            else None
        )
        out["manual_overrides_count"] = audit.manual_overrides_count
    return out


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


def _render_trunc_id(display_id: str, extra_cls: str = "") -> str:
    esc_id = _esc(display_id)
    cls = f"id-trunc mono {extra_cls}".strip() if extra_cls else "id-trunc mono"
    return f'<span class="{cls}" title="{esc_id}">{esc_id}</span>'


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
        return '<span class="muted">—</span>'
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
        return ", ".join(_render_trunc_id(did) for did in display_ids)

    items_html: list[str] = []
    for did in display_ids:
        rec = enrichment.get(f"{side.value}:{did}")
        if rec is None:
            items_html.append(f'<li class="record-item">{_render_trunc_id(did)}</li>')
            continue
        bdate_str = str(rec.get("booking_date") or "")
        bdate = _esc(bdate_str)
        vdate_val = rec.get("value_date")
        vdate_html = (
            f' <span class="record-vdate">(val. {_esc(str(vdate_val))})</span>'
            if isinstance(vdate_val, str) and vdate_val and vdate_val != bdate_str
            else ""
        )
        amt_raw = str(rec.get("amount_formatted") or "")
        amt = _esc(amt_raw)
        neg_cls = " val-neg" if "-" in amt_raw else ""
        desc_val = rec.get("description")
        desc_html = (
            f'<div class="record-desc">{_esc(str(desc_val))}</div>'
            if isinstance(desc_val, str) and desc_val
            else ""
        )
        cp_val = rec.get("counterparty")
        cp_html = (
            f'<div class="record-cp">{_esc(str(cp_val))}</div>'
            if isinstance(cp_val, str) and cp_val
            else ""
        )
        items_html.append(
            '<li class="record-item">'
            '<div class="record-item-top">'
            f'<span class="record-date tabular">{bdate}{vdate_html}</span>'
            f'<span class="record-amount tabular{neg_cls}">{amt}</span>'
            "</div>"
            f"{desc_html}"
            f"{cp_html}"
            f'<div class="record-id-sub">{_render_trunc_id(did)}</div>'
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
    """Render initial escaped tabular HTML so the report is readable even without JS."""
    blocks: list[str] = []

    if confirmed:
        rows: list[str] = []
        for dec in confirmed:
            dec_id = _clean_identifier(dec.decision_id, redact_pii=redact_pii)
            card_label = _esc(_CARDINALITY_LABELS[dec.cardinality])
            rule = _esc(_clean_text(dec.rule_name, redact_pii=redact_pii))
            eq = _esc(format_amount_equation(dec.explanation))
            right_amt = _esc(
                format_minor_currency(
                    dec.explanation.right_total_minor, dec.explanation.currency
                )
            )
            fee_amt = (
                _esc(
                    format_minor_currency(
                        dec.explanation.fee_minor, dec.explanation.currency
                    )
                )
                if dec.explanation.fee_minor != 0
                else "—"
            )
            neg_cls = " val-neg" if dec.explanation.right_total_minor < 0 else ""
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
            ev_title = (
                _esc(
                    " · ".join(
                        _clean_text(e, redact_pii=redact_pii) for e in dec.evidence
                    )
                )
                if dec.evidence
                else ""
            )
            eq_title_attr = f' title="{ev_title}"' if ev_title else ""
            rows.append(
                "<tr>"
                "<td>"
                f'<div class="status-ok">Confirmado · {card_label}</div>'
                f'<div class="cell-sub">{_render_trunc_id(dec_id)} · {rule}</div>'
                "</td>"
                f"<td>{left_html}</td>"
                f"<td>{right_html}</td>"
                f'<td{eq_title_attr}><div class="mono cell-eq">{eq}</div></td>'
                f'<td class="col-num muted">{fee_amt}</td>'
                f'<td class="col-num strong{neg_cls}">{right_amt}</td>'
                "</tr>"
            )
        blocks.append(
            '<section class="report-section">'
            f'<div class="section-head"><span>Confirmados</span>'
            f'<span class="muted tabular">{len(confirmed)}</span></div>'
            '<div class="table-wrap"><table class="data-table"><thead><tr>'
            "<th>Status</th><th>Planilha / ERP</th><th>Extrato</th>"
            '<th>Equação</th><th class="col-num">Taxa</th><th class="col-num">Valor</th>'
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
            "</section>"
        )

    if ambiguous:
        rows = []
        for case in ambiguous:
            case_id = _clean_identifier(case.case_id, redact_pii=redact_pii)
            kind_raw = case.kind.value
            kind_pt = _esc(_AMBIGUITY_KIND_PT.get(kind_raw, "Revisão"))
            reason_clean = _clean_text(case.reason, redact_pii=redact_pii)
            kind_title = _esc(f"{kind_raw}: {reason_clean}" if reason_clean else kind_raw)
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
            rows.append(
                '<tr class="row-case">'
                "<td>"
                f'<div class="status-warn" title="{kind_title}">Revisão · {kind_pt}</div>'
                f'<div class="cell-sub">{_render_trunc_id(case_id)}</div>'
                "</td>"
                f"<td>{left_html}</td>"
                f"<td>{right_html}</td>"
                f'<td class="muted" title="{kind_title}">{kind_pt}</td>'
                f'<td class="col-action muted">{len(sorted_hyps)} opções</td>'
                "</tr>"
            )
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
                h_redacted = any(
                    _id_was_redacted(
                        Side.LEFT,
                        item,
                        id_map=id_map,
                        redact_pii=redact_pii,
                        trusted_record_ids=trusted_record_ids,
                    )
                    for item in hyp.left_ids
                ) or any(
                    _id_was_redacted(
                        Side.RIGHT,
                        item,
                        id_map=id_map,
                        redact_pii=redact_pii,
                        trusted_record_ids=trusted_record_ids,
                    )
                    for item in hyp.right_ids
                )
                redacted_note = (
                    ' <span class="status-warn">· ID mascarado</span>' if h_redacted else ""
                )
                h_signed_fee = format_signed_minor_currency(
                    hyp.explanation.fee_minor, hyp.explanation.currency
                )
                h_fee_note = (
                    f" · taxa {_esc(h_signed_fee)}"
                    if (hyp.explanation.fee_minor != 0 or hyp.explanation.fee_rule_name is not None)
                    else ""
                )
                rows.append(
                    '<tr class="row-hyp">'
                    "<td>"
                    f'<div class="muted">Opção {idx} · {h_card}{h_fee_note}{redacted_note}</div>'
                    f'<div class="cell-sub mono">{h_rule} · custo {hyp.cost_units}</div>'
                    "</td>"
                    f"<td>{h_left_html}</td>"
                    f"<td>{h_right_html}</td>"
                    f'<td><div class="mono cell-eq">{h_eq}</div></td>'
                    '<td class="col-action">'
                    '<div class="row-action-stack">'
                    '<button type="button" class="btn-seg btn-row btn-select-hyp" '
                    'aria-pressed="false">Escolher</button>'
                    '<input type="text" class="reason-input" '
                    'placeholder="Motivo" aria-label="Motivo">'
                    "</div>"
                    "</td>"
                    "</tr>"
                )
        blocks.append(
            '<section class="report-section">'
            f'<div class="section-head"><span>Revisão</span>'
            f'<span class="muted tabular">{len(ambiguous)}</span></div>'
            '<div class="table-wrap"><table class="data-table"><thead><tr>'
            "<th>Caso / Opção</th><th>Planilha / ERP</th><th>Extrato</th>"
            '<th>Detalhe</th><th class="col-action"></th>'
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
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
        rows = []
        for rec, did in zip(unmatched, unmatched_display_ids, strict=True):
            side_text = "Planilha" if rec.side is Side.LEFT else "Extrato"
            side_raw = _esc(rec.side.value)
            reason_code_raw = rec.reason_code.value
            reason_pt = _esc(_UNMATCHED_REASON_PT.get(rec.reason_code, "Sem vínculo"))
            detail_clean = _clean_text(rec.detail, redact_pii=redact_pii) if rec.detail else ""
            reason_title = _esc(
                f"{reason_code_raw}: {detail_clean}" if detail_clean else reason_code_raw
            )
            nearest_html = (
                _render_trunc_id(
                    _resolve_display_id(
                        _opposite_side(rec.side),
                        rec.nearest_candidate_id,
                        id_map=id_map,
                        redact_pii=redact_pii,
                        trusted_record_ids=trusted_record_ids,
                    )
                )
                if rec.nearest_candidate_id is not None
                else '<span class="muted">—</span>'
            )
            is_ack = rec.reason_code is UnmatchedReasonCode.MANUAL_ACKNOWLEDGED
            reason_cls = "status-ok" if is_ack else "status-neg"
            action_cell = (
                '<span class="badge badge-confirmed">Reconhecido</span>'
                if is_ack
                else (
                    '<button type="button" class="btn-seg btn-row btn-ack" '
                    'aria-pressed="false">Reconhecer</button>'
                )
            )
            if has_unmatched_enrichment:
                info = enrichment.get(f"{rec.side.value}:{did}")
                bdate = _esc(str(info.get("booking_date"))) if info else "—"
                amt_raw = str(info.get("amount_formatted")) if info else "—"
                amt = _esc(amt_raw)
                neg_cls = " val-neg" if "-" in amt_raw else ""
                desc_td = ""
                if show_desc_col:
                    desc_str = str(info.get("description") or "") if info else ""
                    cp_str = str(info.get("counterparty") or "") if info else ""
                    desc_cell = _esc(desc_str) if desc_str else "—"
                    if cp_str:
                        desc_cell += f'<div class="cell-sub">{_esc(cp_str)}</div>'
                    desc_td = f"<td>{desc_cell}</td>"
                rows.append(
                    "<tr>"
                    f'<td class="col-date">{bdate}</td>'
                    f'<td title="{side_raw}">{side_text}</td>'
                    f"<td>{_render_trunc_id(did)}</td>"
                    f"{desc_td}"
                    f'<td class="{reason_cls}" title="{reason_title}">{reason_pt}</td>'
                    f'<td class="muted">{nearest_html}</td>'
                    f'<td class="col-num strong{neg_cls}">{amt}</td>'
                    f'<td class="col-action">{action_cell}</td>'
                    "</tr>"
                )
            else:
                rows.append(
                    "<tr>"
                    f'<td title="{side_raw}">{side_text}</td>'
                    f"<td>{_render_trunc_id(did)}</td>"
                    f'<td class="{reason_cls}" title="{reason_title}">{reason_pt}</td>'
                    f'<td class="muted">{nearest_html}</td>'
                    f'<td class="col-action">{action_cell}</td>'
                    "</tr>"
                )
        if has_unmatched_enrichment:
            desc_th = "<th>Descrição</th>" if show_desc_col else ""
            header_cols = (
                f"<th>Data</th><th>Origem</th><th>Registro</th>{desc_th}"
                '<th>Motivo</th><th>Mais próximo</th><th class="col-num">Valor</th>'
                '<th class="col-action"></th>'
            )
        else:
            header_cols = (
                "<th>Origem</th><th>Registro</th><th>Motivo</th>"
                '<th>Mais próximo</th><th class="col-action"></th>'
            )
        blocks.append(
            '<section class="report-section">'
            f'<div class="section-head"><span>Sem vínculo</span>'
            f'<span class="muted tabular">{len(unmatched)}</span></div>'
            '<div class="table-wrap"><table class="data-table"><thead><tr>'
            f"{header_cols}"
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
                f'<td class="status-neg">{q_side}</td>'
                f'<td class="mono">{q_src}</td>'
                f'<td class="col-num">{qrec.row_number}</td>'
                f'<td class="mono">{q_err}</td>'
                f'<td class="mono muted">{q_field}</td>'
                "</tr>"
            )
        blocks.append(
            '<section class="report-section">'
            f'<div class="section-head"><span>Quarentena</span>'
            f'<span class="muted tabular">{len(quarantined)}</span></div>'
            '<div class="table-wrap"><table class="data-table"><thead><tr>'
            '<th>Lado</th><th>Arquivo</th><th class="col-num">Linha</th>'
            "<th>Erro</th><th>Campo</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
            "</section>"
        )

    if not blocks:
        return '<div class="empty-state">Nenhum registro neste relatório.</div>'
    return "".join(blocks)


_CSS = """
:root {
  --bg: #141414;
  --surface: #1c1c1c;
  --surface-sub: #191919;
  --surface-input: #212121;
  --surface-ctl: #1c1c1c;
  --hover: #242424;
  --hover-ctl: #262626;
  --hover-alt: #2a2a2a;
  --row-selected: #2a2a2a;
  --border-bar: #262626;
  --border-grid: #262626;
  --border: #2e2e2e;
  --border-ctl: #323232;
  --border-hover: #3e3e3e;
  --text: #f0f0f0;
  --text-2: #999999;
  --text-3: #6b6b6b;
  --seg-active-bg: #2e2e2e;
  --seg-active-border: #525252;
  --seg-active-text: #f5f5f5;
  --focus: #737373;
  --primary-bg: #ededed;
  --primary-hover: #ffffff;
  --primary-text: #141414;
  --warn: #d99b38;
  --neg: #e06c53;
  --radius: 7px;
}
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html, body { height: 100%; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", sans-serif;
  font-size: 14px;
  line-height: 1.45;
  -webkit-font-smoothing: antialiased;
  display: flex;
  flex-direction: column;
  min-height: 100vh;
}
.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}
.topbar {
  height: 56px;
  background: var(--surface);
  border-bottom: 1px solid var(--border-bar);
  flex-shrink: 0;
}
.topbar-inner {
  max-width: 1120px;
  height: 100%;
  margin: 0 auto;
  padding: 0 28px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}
.topbar-left {
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
}
.brand {
  display: inline-flex;
  align-items: center;
  flex-shrink: 0;
}
.brand-name {
  margin: 0;
  font-size: 18px;
  font-weight: 700;
  letter-spacing: -0.025em;
  color: var(--text);
}
.topbar-sep {
  width: 1px;
  height: 16px;
  background: var(--border-ctl);
  flex-shrink: 0;
}
.topbar-title {
  margin: 0;
  font-size: 13.5px;
  font-weight: 500;
  color: var(--text-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.privacy-status {
  font-size: 12.5px;
  color: var(--text-3);
  white-space: nowrap;
}
.page {
  flex: 1 0 auto;
  width: 100%;
  max-width: 1120px;
  margin: 0 auto;
  padding: 36px 28px 48px;
}
.banner-partial {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 8px;
  padding: 10px 14px;
  margin-bottom: 24px;
  background: var(--surface);
  border: 1px solid var(--border-grid);
  border-left: 2px solid var(--neg);
  border-radius: var(--radius);
  font-size: 13px;
}
.banner-partial strong { color: var(--neg); font-weight: 600; }
.banner-partial span { color: var(--text-2); }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px 20px;
  margin-bottom: 18px;
}
.toolbar-left {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 10px 20px;
  min-width: 0;
}
.summary-values {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 14px;
}
.summary-total {
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.02em;
  color: var(--text);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.summary-total.is-neg { color: var(--neg); }
.search-input {
  width: 200px;
  max-width: 100%;
  height: 34px;
  padding: 0 2px;
  border: none;
  border-bottom: 1px solid transparent;
  border-radius: 0;
  background: transparent;
  color: var(--text);
  font-family: inherit;
  font-size: 14px;
}
.search-input::placeholder { color: var(--text-3); }
.search-input:hover { border-bottom-color: var(--border-ctl); }
.search-input:focus { outline: none; border-bottom-color: var(--focus); }
.review-input::placeholder,
.reason-input::placeholder { color: var(--text-3); }
.review-input:focus-visible,
.reason-input:focus-visible,
button:focus-visible,
summary:focus-visible {
  outline: 1px solid var(--focus);
  outline-offset: 2px;
}
.tabs { display: flex; flex-wrap: wrap; gap: 8px; }
.tab-btn,
.btn-seg {
  appearance: none;
  height: 34px;
  padding: 0 14px;
  border-radius: var(--radius);
  border: 1px solid var(--border);
  background: var(--surface-ctl);
  color: var(--text);
  font-family: inherit;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
}
.tab-btn:hover,
.btn-seg:hover:not(:disabled) { background: var(--hover-ctl); border-color: var(--border-hover); }
.tab-btn.is-active,
.tab-btn.is-active:hover,
.btn-seg.is-selected,
.btn-seg.is-selected:hover:not(:disabled) {
  background: var(--seg-active-bg);
  border-color: var(--seg-active-border);
  color: var(--seg-active-text);
}
.btn-seg:disabled { opacity: 0.4; cursor: not-allowed; }
.btn-row { height: 28px; padding: 0 10px; font-size: 12.5px; }
.btn-ghost {
  appearance: none;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--radius);
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-2);
  font-family: inherit;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  white-space: nowrap;
}
.btn-ghost:hover:not(:disabled) { color: var(--text); background: var(--hover-alt); }
.btn-ghost:disabled { opacity: 0.35; cursor: not-allowed; }
.btn-primary {
  appearance: none;
  height: 38px;
  padding: 0 18px;
  border-radius: var(--radius);
  border: 1px solid var(--primary-bg);
  background: var(--primary-bg);
  color: var(--primary-text);
  font-family: inherit;
  font-size: 13.5px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}
.btn-primary:hover:not(:disabled) { background: var(--primary-hover); }
.btn-primary:disabled { opacity: 0.35; cursor: not-allowed; }
.report-section { margin-bottom: 28px; }
.section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 10px;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--text-2);
}
.table-wrap {
  border: 1px solid var(--border-grid);
  border-radius: 2px;
  overflow-x: auto;
  background: var(--bg);
}
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 14px;
}
.data-table th,
.data-table td {
  padding: 14px 16px;
  border-bottom: 1px solid var(--border-grid);
  border-right: 1px solid var(--border-grid);
  text-align: left;
  vertical-align: top;
}
.data-table th:last-child,
.data-table td:last-child { border-right: none; }
.data-table tbody tr:last-child td { border-bottom: none; }
.data-table th {
  background: var(--surface-sub);
  color: var(--text-2);
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
}
.data-table tbody tr:hover { background: var(--hover); }
.col-num,
.data-table th.col-num,
.data-table td.col-num {
  text-align: right;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.col-date {
  white-space: nowrap;
  color: var(--text-2);
  font-variant-numeric: tabular-nums;
}
.col-action {
  text-align: right;
  white-space: nowrap;
  width: 1%;
}
.id-trunc {
  display: inline-block;
  max-width: 140px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  vertical-align: bottom;
}
.status-ok { color: var(--text-2); }
.status-warn { color: var(--warn); }
.status-neg { color: var(--neg); }
.badge {
  display: inline-block;
  font-size: 13px;
  font-weight: 500;
  color: var(--text-2);
}
.badge-confirmed { color: var(--text-2); }
.cell-sub { margin-top: 3px; font-size: 12px; color: var(--text-3); }
.cell-eq { font-size: 12.5px; color: var(--text-2); }
.val-neg { color: var(--neg); }
.row-case { background: var(--surface); }
.row-hyp td { background: var(--bg); }
.row-hyp.is-selected td { background: var(--row-selected); }
.row-hyp td:first-child { padding-left: 28px; }
.row-action-stack {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 6px;
}
.reason-input,
.review-input {
  height: 30px;
  padding: 0 9px;
  border: 1px solid var(--border-ctl);
  border-radius: var(--radius);
  background: var(--surface-input);
  color: var(--text);
  font-family: inherit;
  font-size: 12.5px;
}
.reason-input { width: 150px; }
.review-input { width: 156px; }
.record-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.record-item { display: flex; flex-direction: column; gap: 2px; }
.record-item + .record-item { padding-top: 6px; border-top: 1px solid var(--border-grid); }
.record-item-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 10px;
}
.record-date { font-size: 13px; color: var(--text-2); }
.record-vdate { font-size: 11.5px; color: var(--text-3); }
.record-amount { font-size: 13.5px; font-weight: 600; color: var(--text); }
.record-desc { font-size: 13.5px; color: var(--text); word-break: break-word; }
.record-cp { font-size: 12px; color: var(--text-2); word-break: break-word; }
.record-id-sub { font-size: 11.5px; color: var(--text-3); }
.empty-state {
  border: 1px solid var(--border-grid);
  border-radius: 2px;
  padding: 40px 16px;
  text-align: center;
  color: var(--text-3);
  font-size: 14px;
}
/* Footer (64px, clean Fluxo. bar with upward Audit popover) */
.report-footer {
  position: sticky;
  bottom: 0;
  z-index: 30;
  min-height: 64px;
  background: var(--surface);
  border-top: 1px solid var(--border-bar);
  flex-shrink: 0;
  display: flex;
  align-items: center;
}
.footer-inner {
  width: 100%;
  max-width: 1120px;
  margin: 0 auto;
  padding: 12px 28px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.footer-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.footer-left,
.footer-right,
.review-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}
.footer-count { font-size: 14px; color: var(--text-2); font-variant-numeric: tabular-nums; }
.audit-pop { position: relative; }
.audit-pop > summary { list-style: none; }
.audit-pop > summary::-webkit-details-marker { display: none; }
.audit-panel {
  position: absolute;
  right: 0;
  bottom: calc(100% + 10px);
  width: 560px;
  max-width: calc(100vw - 36px);
  background: var(--surface);
  border: 1px solid var(--border-ctl);
  border-radius: 8px;
  padding: 14px;
  z-index: 50;
}
.audit-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
.audit-item {
  background: var(--bg);
  border: 1px solid var(--border-grid);
  border-radius: 6px;
  padding: 8px 10px;
  word-break: break-all;
  font-size: 12px;
}
.field-label {
  display: block;
  font-size: 11px;
  color: var(--text-3);
  margin-bottom: 2px;
}
.review-warning {
  padding: 8px 12px;
  background: var(--surface);
  border: 1px solid var(--border-grid);
  border-left: 2px solid var(--warn);
  border-radius: var(--radius);
  color: var(--warn);
  font-size: 12.5px;
}
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-variant-numeric: tabular-nums;
}
.tabular { font-variant-numeric: tabular-nums; }
.strong { font-weight: 600; }
.muted { color: var(--text-2); }
@media (max-width: 720px) {
  .topbar-inner, .page, .footer-inner { padding-left: 18px; padding-right: 18px; }
  .search-input { width: 100%; }
  .reason-input, .review-input { width: 128px; }
  .audit-grid { grid-template-columns: 1fr; }
}
""".strip()

_JS = """
(function () {
  "use strict";
  var dataNode = document.getElementById("lastro-report-data");
  var root = document.getElementById("lastro-items");
  var tabButtons = document.querySelectorAll("[data-tab]");
  var searchInput = document.getElementById("lastro-search");
  var reviewCountNode = document.getElementById("lastro-review-count");
  var reviewControlsWrap = document.getElementById("lastro-review-controls");
  var reviewerInput = document.getElementById("lastro-reviewer");
  var reviewWarningNode = document.getElementById("lastro-review-warning");
  var clearBtn = document.getElementById("lastro-review-clear");
  var downloadBtn = document.getElementById("lastro-download-decisions");
  var auditPop = document.getElementById("lastro-audit-pop");
  if (!dataNode || !root) {
    return;
  }
  var report = JSON.parse(dataNode.textContent || "{}");
  var recordsMap = report.records || {};
  var privacyMode = Boolean(report.privacy_mode);
  var totalReportItems =
    (report.confirmed || []).length +
    (report.ambiguous || []).length +
    (report.unmatched || []).length +
    (report.quarantined || []).length;
  var state = { tab: "all", query: "" };
  var selectedConfirms = {};
  var selectedAcks = {};
  var hypReasons = {};
  var ackReasons = {};

  var AMBIGUITY_KIND_PT = {
    TIE_WITHIN_EPSILON: "Empate de custo",
    COMPETING_HYPOTHESES: "Combinações concorrentes",
    SEARCH_BUDGET_EXCEEDED: "Limite de busca",
    STRONG_KEY_CONFLICT: "Conflito de chave"
  };

  var UNMATCHED_REASON_PT = {
    NO_CANDIDATE_IN_WINDOW: "Sem par na janela",
    OUTSIDE_DATE_WINDOW: "Fora da janela",
    AMOUNT_OUTSIDE_TOLERANCE: "Fora da tolerância",
    CURRENCY_MISMATCH: "Moeda distinta",
    NO_COUNTERPART_IN_CURRENCY: "Moeda distinta",
    FEE_OUTSIDE_RANGE: "Taxa fora da faixa",
    BLOCKED_BY_CONFIRMED_PEER: "Par já confirmado",
    COMPONENT_BUDGET_EXCEEDED: "Lote acima do limite",
    MANUAL_ACKNOWLEDGED: "Reconhecido",
    UNSPECIFIED: "Sem vínculo"
  };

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

  function truncIdNode(idText) {
    var span = el("span", "id-trunc mono", idText);
    span.title = String(idText || "");
    return span;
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

  function arraySharesItem(listA, listB) {
    var i, j;
    for (i = 0; i < listA.length; i += 1) {
      for (j = 0; j < listB.length; j += 1) {
        if (listA[i] === listB[j]) {
          return true;
        }
      }
    }
    return false;
  }

  function hypKey(caseId, hypIdx) {
    return String(caseId) + "::" + String(hypIdx);
  }

  function ackKey(side, recordId) {
    return String(side) + ":" + String(recordId);
  }

  function toggleHypothesisSelection(caseId, hypIdx, hyp) {
    var key = hypKey(caseId, hypIdx);
    if (selectedConfirms[key]) {
      delete selectedConfirms[key];
      updateReviewBar();
      render();
      return;
    }
    var leftIds = (hyp.left_ids || []).slice();
    var rightIds = (hyp.right_ids || []).slice();
    Object.keys(selectedConfirms).forEach(function (otherKey) {
      var other = selectedConfirms[otherKey];
      if (
        arraySharesItem(leftIds, other.left_ids) ||
        arraySharesItem(rightIds, other.right_ids)
      ) {
        delete selectedConfirms[otherKey];
      }
    });
    leftIds.forEach(function (lid) {
      delete selectedAcks[ackKey("LEFT", lid)];
    });
    rightIds.forEach(function (rid) {
      delete selectedAcks[ackKey("RIGHT", rid)];
    });
    var exp = hyp.explanation || {};
    var hasFee = Boolean(
      exp.fee_rule_name || (typeof exp.fee_minor === "number" && exp.fee_minor !== 0)
    );
    selectedConfirms[key] = {
      caseId: caseId,
      hypIdx: hypIdx,
      left_ids: leftIds,
      right_ids: rightIds,
      fee_rule_name: exp.fee_rule_name || null,
      fee_amount_minor: hasFee && typeof exp.fee_minor === "number" ? exp.fee_minor : null,
      has_redacted_ids: Boolean(hyp.has_redacted_ids)
    };
    updateReviewBar();
    render();
  }

  function toggleAckSelection(item) {
    var key = ackKey(item.side, item.record_id);
    if (selectedAcks[key]) {
      delete selectedAcks[key];
      updateReviewBar();
      render();
      return;
    }
    Object.keys(selectedConfirms).forEach(function (cKey) {
      var other = selectedConfirms[cKey];
      if (item.side === "LEFT" && other.left_ids.indexOf(item.record_id) !== -1) {
        delete selectedConfirms[cKey];
      } else if (item.side === "RIGHT" && other.right_ids.indexOf(item.record_id) !== -1) {
        delete selectedConfirms[cKey];
      }
    });
    selectedAcks[key] = {
      side: item.side,
      record_id: item.record_id,
      has_redacted_ids: Boolean(item.has_redacted_ids)
    };
    updateReviewBar();
    render();
  }

  function buildDecisionsPayload() {
    var reviewer = reviewerInput ? String(reviewerInput.value || "").trim() : "";
    var confirmList = [];
    Object.keys(selectedConfirms)
      .sort()
      .forEach(function (key) {
        var item = selectedConfirms[key];
        var entry = {
          left_ids: item.left_ids.slice(),
          right_ids: item.right_ids.slice()
        };
        if (item.fee_rule_name) {
          entry.fee_rule_name = item.fee_rule_name;
        }
        if (typeof item.fee_amount_minor === "number") {
          entry.fee_amount_minor = item.fee_amount_minor;
        }
        var reasonText = String(hypReasons[key] || "").trim();
        if (reasonText) {
          entry.reason = reasonText;
        }
        if (reviewer) {
          entry.reviewer = reviewer;
        }
        confirmList.push(entry);
      });

    var ackList = [];
    Object.keys(selectedAcks)
      .sort()
      .forEach(function (key) {
        var item = selectedAcks[key];
        var entry = {
          side: item.side,
          record_id: item.record_id
        };
        var reasonText = String(ackReasons[key] || "").trim();
        if (reasonText) {
          entry.reason = reasonText;
        }
        if (reviewer) {
          entry.reviewer = reviewer;
        }
        ackList.push(entry);
      });

    return {
      schema_version: "1.0",
      confirm: confirmList,
      acknowledge_unmatched: ackList
    };
  }

  function updateReviewBar() {
    var confirmKeys = Object.keys(selectedConfirms);
    var ackKeys = Object.keys(selectedAcks);
    var confirmCount = confirmKeys.length;
    var ackCount = ackKeys.length;
    var totalCount = confirmCount + ackCount;
    var redactedCount = 0;
    confirmKeys.forEach(function (key) {
      if (selectedConfirms[key].has_redacted_ids) {
        redactedCount += 1;
      }
    });
    ackKeys.forEach(function (key) {
      if (selectedAcks[key].has_redacted_ids) {
        redactedCount += 1;
      }
    });

    if (reviewCountNode) {
      if (totalCount === 0) {
        reviewCountNode.textContent =
          totalReportItems === 1 ? "1 item" : String(totalReportItems) + " itens";
      } else {
        reviewCountNode.textContent =
          totalCount +
          (totalCount === 1 ? " revisão" : " revisões") +
          " (" +
          confirmCount +
          " conf. · " +
          ackCount +
          " rec.)";
      }
    }
    if (reviewControlsWrap) {
      reviewControlsWrap.hidden = totalCount === 0;
    }
    if (clearBtn) {
      clearBtn.disabled = totalCount === 0;
    }
    if (reviewWarningNode) {
      if (redactedCount > 0) {
        reviewWarningNode.textContent =
          redactedCount +
          " seleção(ões) com ID mascarado. Exporte com --no-redact-html " +
          "para baixar decisions.json.";
        reviewWarningNode.hidden = false;
      } else {
        reviewWarningNode.textContent = "";
        reviewWarningNode.hidden = true;
      }
    }
    if (downloadBtn) {
      downloadBtn.hidden = totalCount === 0;
      downloadBtn.disabled = totalCount === 0 || redactedCount > 0;
    }
  }

  function downloadDecisionsJson() {
    var payload = buildDecisionsPayload();
    if (!payload.confirm.length && !payload.acknowledge_unmatched.length) {
      return;
    }
    var jsonText = JSON.stringify(payload, null, 2) + "\\n";
    var blob = new Blob([jsonText], { type: "application/json;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url;
    link.download = "decisions.json";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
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
      return el("span", "muted", "—");
    }
    var hasAny = listIds.some(function (rid) {
      return Boolean(getRecord(side, rid));
    });
    if (!hasAny) {
      var wrap = el("span", "");
      listIds.forEach(function (rid, idx) {
        if (idx > 0) {
          wrap.appendChild(document.createTextNode(", "));
        }
        wrap.appendChild(truncIdNode(rid));
      });
      return wrap;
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
        li.appendChild(truncIdNode(rid));
        ul.appendChild(li);
        return;
      }
      var top = el("div", "record-item-top");
      var dateSpan = el("span", "record-date tabular", rec.booking_date || "");
      if (rec.value_date && rec.value_date !== rec.booking_date) {
        dateSpan.appendChild(el("span", "record-vdate", " (val. " + rec.value_date + ")"));
      }
      top.appendChild(dateSpan);
      var amtStr = rec.amount_formatted || "";
      top.appendChild(
        el("span", "record-amount tabular" + (amtStr.indexOf("-") !== -1 ? " val-neg" : ""), amtStr)
      );
      li.appendChild(top);
      if (!privacyMode && rec.description) {
        li.appendChild(el("div", "record-desc", rec.description));
      }
      if (!privacyMode && rec.counterparty) {
        li.appendChild(el("div", "record-cp", rec.counterparty));
      }
      var subId = el("div", "record-id-sub");
      subId.appendChild(truncIdNode(rid));
      li.appendChild(subId);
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

  function makeSectionHead(title, count) {
    var head = el("div", "section-head");
    head.appendChild(el("span", "", title));
    head.appendChild(el("span", "muted tabular", String(count)));
    return head;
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
    section.appendChild(makeSectionHead("Confirmados", filtered.length));
    var wrap = el("div", "table-wrap");
    var table = el("table", "data-table");
    var thead = el("thead", "");
    var hRow = el("tr", "");
    [
      { label: "Status", cls: "" },
      { label: "Planilha / ERP", cls: "" },
      { label: "Extrato", cls: "" },
      { label: "Equação", cls: "" },
      { label: "Taxa", cls: "col-num" },
      { label: "Valor", cls: "col-num" }
    ].forEach(function (c) {
      hRow.appendChild(el("th", c.cls, c.label));
    });
    thead.appendChild(hRow);
    table.appendChild(thead);

    var tbody = el("tbody", "");
    filtered.forEach(function (item) {
      var exp = item.explanation || {};
      var tr = el("tr", "");

      var tipoTd = el("td", "");
      tipoTd.appendChild(el("div", "status-ok", "Confirmado · " + item.cardinality_label));
      var subDiv = el("div", "cell-sub");
      subDiv.appendChild(truncIdNode(item.decision_id));
      subDiv.appendChild(document.createTextNode(" · " + item.rule_name));
      tipoTd.appendChild(subDiv);
      tr.appendChild(tipoTd);

      var lTd = el("td", "");
      lTd.appendChild(renderSideRecords("LEFT", item.left_ids));
      tr.appendChild(lTd);

      var rTd = el("td", "");
      rTd.appendChild(renderSideRecords("RIGHT", item.right_ids));
      tr.appendChild(rTd);

      var eqTd = el("td", "");
      if (item.evidence && item.evidence.length) {
        eqTd.title = item.evidence.join(" · ");
      }
      eqTd.appendChild(el("div", "mono cell-eq", exp.equation || ""));
      tr.appendChild(eqTd);

      var feeStr = exp.fee_minor && exp.fee_minor !== 0 ? exp.fee_formatted || "—" : "—";
      tr.appendChild(el("td", "col-num muted", feeStr));

      var valStr = exp.right_total_formatted || "—";
      tr.appendChild(
        el("td", "col-num strong" + (valStr.indexOf("-") !== -1 ? " val-neg" : ""), valStr)
      );
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    section.appendChild(wrap);
    return section;
  }

  function renderAmbiguous(items, query) {
    var filtered = items.filter(function (item) {
      var kindPt = AMBIGUITY_KIND_PT[item.kind] || "";
      var hypParts = [];
      (item.hypotheses || []).forEach(function (h) {
        var exp = h.explanation || {};
        hypParts.push(h.rule_name, h.cardinality_label, exp.currency, exp.equation);
        hypParts = hypParts
          .concat(recordSearchParts("LEFT", h.left_ids))
          .concat(recordSearchParts("RIGHT", h.right_ids));
      });
      var parts = [item.case_id, item.kind, kindPt, item.reason]
        .concat(recordSearchParts("LEFT", item.left_ids))
        .concat(recordSearchParts("RIGHT", item.right_ids))
        .concat(hypParts);
      return matchesQuery(parts, query);
    });
    if (!filtered.length) {
      return null;
    }
    var section = el("section", "report-section");
    section.appendChild(makeSectionHead("Revisão", filtered.length));
    var wrap = el("div", "table-wrap");
    var table = el("table", "data-table");
    var thead = el("thead", "");
    var hRow = el("tr", "");
    [
      { label: "Caso / Opção", cls: "" },
      { label: "Planilha / ERP", cls: "" },
      { label: "Extrato", cls: "" },
      { label: "Detalhe", cls: "" },
      { label: "", cls: "col-action" }
    ].forEach(function (c) {
      hRow.appendChild(el("th", c.cls, c.label));
    });
    thead.appendChild(hRow);
    table.appendChild(thead);

    var tbody = el("tbody", "");
    filtered.forEach(function (item) {
      var hyps = item.hypotheses || [];
      var kindPt = AMBIGUITY_KIND_PT[item.kind] || "Revisão";
      var kindTitle = item.reason ? item.kind + ": " + item.reason : item.kind;
      var caseTr = el("tr", "row-case");

      var cTd = el("td", "");
      var stDiv = el("div", "status-warn", "Revisão · " + kindPt);
      stDiv.title = kindTitle || "";
      cTd.appendChild(stDiv);
      var subDiv = el("div", "cell-sub");
      subDiv.appendChild(truncIdNode(item.case_id));
      cTd.appendChild(subDiv);
      caseTr.appendChild(cTd);

      var lTd = el("td", "");
      lTd.appendChild(renderSideRecords("LEFT", item.left_ids));
      caseTr.appendChild(lTd);

      var rTd = el("td", "");
      rTd.appendChild(renderSideRecords("RIGHT", item.right_ids));
      caseTr.appendChild(rTd);

      var detTd = el("td", "muted", kindPt);
      detTd.title = kindTitle || "";
      caseTr.appendChild(detTd);

      caseTr.appendChild(
        el("td", "col-action muted", hyps.length ? hyps.length + " opções" : "—")
      );
      tbody.appendChild(caseTr);

      hyps.forEach(function (hyp, idx) {
        var key = hypKey(item.case_id, idx);
        var isSelected = Boolean(selectedConfirms[key]);
        var hTr = el("tr", isSelected ? "row-hyp is-selected" : "row-hyp");

        var exp = hyp.explanation || {};
        var hTd = el("td", "");
        var hFeePart =
          exp.fee_minor && exp.fee_minor !== 0
            ? " · taxa " + (exp.fee_signed_formatted || exp.fee_formatted || "")
            : exp.fee_rule_name
              ? " · taxa " + (exp.fee_signed_formatted || exp.fee_formatted || "")
              : "";
        var hLabel = el(
          "div",
          "muted",
          "Opção " + (idx + 1) + " · " + hyp.cardinality_label + hFeePart
        );
        if (hyp.has_redacted_ids) {
          hLabel.appendChild(el("span", "status-warn", " · ID mascarado"));
        }
        hTd.appendChild(hLabel);
        hTd.appendChild(
          el("div", "cell-sub mono", hyp.rule_name + " · custo " + hyp.cost_units)
        );
        hTr.appendChild(hTd);

        var hlTd = el("td", "");
        hlTd.appendChild(renderSideRecords("LEFT", hyp.left_ids));
        hTr.appendChild(hlTd);

        var hrTd = el("td", "");
        hrTd.appendChild(renderSideRecords("RIGHT", hyp.right_ids));
        hTr.appendChild(hrTd);

        hTr.appendChild(el("td", "mono cell-eq", exp.equation || ""));

        var actTd = el("td", "col-action");
        var stack = el("div", "row-action-stack");
        var pickCls = isSelected
          ? "btn-seg btn-row btn-select-hyp is-selected"
          : "btn-seg btn-row btn-select-hyp";
        var chooseBtn = el(
          "button",
          pickCls,
          isSelected ? "Selecionada" : "Escolher"
        );
        chooseBtn.type = "button";
        chooseBtn.setAttribute("aria-pressed", isSelected ? "true" : "false");
        chooseBtn.addEventListener("click", function () {
          toggleHypothesisSelection(item.case_id, idx, hyp);
        });
        stack.appendChild(chooseBtn);

        if (isSelected) {
          var reasonInput = el("input", "reason-input");
          reasonInput.type = "text";
          reasonInput.placeholder = "Motivo";
          reasonInput.setAttribute("aria-label", "Motivo");
          reasonInput.value = hypReasons[key] || "";
          reasonInput.addEventListener("input", function () {
            hypReasons[key] = reasonInput.value || "";
          });
          stack.appendChild(reasonInput);
        }
        actTd.appendChild(stack);
        hTr.appendChild(actTd);

        tbody.appendChild(hTr);
      });
    });

    table.appendChild(tbody);
    wrap.appendChild(table);
    section.appendChild(wrap);
    return section;
  }

  function renderUnmatched(items, query) {
    var filtered = items.filter(function (item) {
      var reasonPt = UNMATCHED_REASON_PT[item.reason_code] || "";
      var parts = [
        item.record_id,
        item.side,
        item.reason_code,
        reasonPt,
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
    section.appendChild(makeSectionHead("Sem vínculo", filtered.length));
    var wrap = el("div", "table-wrap");
    var table = el("table", "data-table");
    var thead = el("thead", "");
    var hRow = el("tr", "");
    var cols = [];
    if (hasEnrichment) {
      cols.push({ label: "Data", cls: "" });
    }
    cols.push({ label: "Origem", cls: "" });
    cols.push({ label: "Registro", cls: "" });
    if (showDescCol) {
      cols.push({ label: "Descrição", cls: "" });
    }
    cols.push({ label: "Motivo", cls: "" });
    cols.push({ label: "Mais próximo", cls: "" });
    if (hasEnrichment) {
      cols.push({ label: "Valor", cls: "col-num" });
    }
    cols.push({ label: "", cls: "col-action" });
    cols.forEach(function (c) {
      hRow.appendChild(el("th", c.cls, c.label));
    });
    thead.appendChild(hRow);
    table.appendChild(thead);

    var tbody = el("tbody", "");
    filtered.forEach(function (item) {
      var tr = el("tr", "");
      var rec = hasEnrichment ? getRecord(item.side, item.record_id) : null;
      if (hasEnrichment) {
        tr.appendChild(el("td", "col-date", rec && rec.booking_date ? rec.booking_date : "—"));
      }
      var sideTd = el("td", "", item.side === "LEFT" ? "Planilha" : "Extrato");
      sideTd.title = item.side;
      tr.appendChild(sideTd);

      var idTd = el("td", "");
      idTd.appendChild(truncIdNode(item.record_id));
      tr.appendChild(idTd);

      if (showDescCol) {
        var descTd = el("td", "");
        descTd.appendChild(el("div", "", rec && rec.description ? rec.description : "—"));
        if (rec && rec.counterparty) {
          descTd.appendChild(el("div", "cell-sub", rec.counterparty));
        }
        tr.appendChild(descTd);
      }

      var isAckApplied = item.reason_code === "MANUAL_ACKNOWLEDGED";
      var reasonPt = UNMATCHED_REASON_PT[item.reason_code] || "Sem vínculo";
      var reasonTd = el("td", isAckApplied ? "status-ok" : "status-neg", reasonPt);
      reasonTd.title = item.detail ? item.reason_code + ": " + item.detail : item.reason_code;
      tr.appendChild(reasonTd);

      var nearTd = el("td", "muted");
      if (item.nearest_candidate_id) {
        nearTd.appendChild(truncIdNode(item.nearest_candidate_id));
        var nearRec = getRecord(oppositeSide(item.side), item.nearest_candidate_id);
        if (nearRec) {
          nearTd.appendChild(
            el(
              "div",
              "cell-sub tabular",
              (nearRec.booking_date || "") + " · " + (nearRec.amount_formatted || "")
            )
          );
        }
      } else {
        nearTd.textContent = "—";
      }
      tr.appendChild(nearTd);

      if (hasEnrichment) {
        var recAmt = rec && rec.amount_formatted ? rec.amount_formatted : "—";
        tr.appendChild(
          el("td", "col-num strong" + (recAmt.indexOf("-") !== -1 ? " val-neg" : ""), recAmt)
        );
      }

      var revTd = el("td", "col-action");
      if (isAckApplied) {
        revTd.appendChild(el("span", "badge badge-confirmed", "Reconhecido"));
      } else {
        var aKey = ackKey(item.side, item.record_id);
        var isAcked = Boolean(selectedAcks[aKey]);
        var ackWrap = el("div", "row-action-stack");
        var ackBtn = el(
          "button",
          isAcked ? "btn-seg btn-row btn-ack is-selected" : "btn-seg btn-row btn-ack",
          isAcked ? "Reconhecido" : "Reconhecer"
        );
        ackBtn.type = "button";
        ackBtn.setAttribute("aria-pressed", isAcked ? "true" : "false");
        ackBtn.addEventListener("click", function () {
          toggleAckSelection(item);
        });
        ackWrap.appendChild(ackBtn);
        if (isAcked) {
          var ackReason = el("input", "reason-input");
          ackReason.type = "text";
          ackReason.placeholder = "Motivo";
          ackReason.setAttribute("aria-label", "Motivo");
          ackReason.value = ackReasons[aKey] || "";
          ackReason.addEventListener("input", function () {
            ackReasons[aKey] = ackReason.value || "";
          });
          ackWrap.appendChild(ackReason);
        }
        if (item.has_redacted_ids) {
          ackWrap.appendChild(el("span", "cell-sub status-warn", "ID mascarado"));
        }
        revTd.appendChild(ackWrap);
      }
      tr.appendChild(revTd);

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
    section.appendChild(makeSectionHead("Quarentena", filtered.length));
    var wrap = el("div", "table-wrap");
    var table = el("table", "data-table");
    var thead = el("thead", "");
    var hRow = el("tr", "");
    [
      { label: "Lado", cls: "" },
      { label: "Arquivo", cls: "" },
      { label: "Linha", cls: "col-num" },
      { label: "Erro", cls: "" },
      { label: "Campo", cls: "" }
    ].forEach(function (c) {
      hRow.appendChild(el("th", c.cls, c.label));
    });
    thead.appendChild(hRow);
    table.appendChild(thead);

    var tbody = el("tbody", "");
    filtered.forEach(function (item) {
      var tr = el("tr", "");
      tr.appendChild(el("td", "status-neg", item.side));
      tr.appendChild(el("td", "mono", item.source_name));
      tr.appendChild(el("td", "col-num", item.row_number));
      tr.appendChild(el("td", "mono", item.error_code));
      tr.appendChild(el("td", "mono muted", item.field_name || "—"));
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
    if (state.tab === "all" || state.tab === "ambiguous") {
      var sAmb = renderAmbiguous(report.ambiguous || [], q);
      if (sAmb) { sections.push(sAmb); }
    }
    if (state.tab === "all" || state.tab === "confirmed") {
      var sConf = renderConfirmed(report.confirmed || [], q);
      if (sConf) { sections.push(sConf); }
    }
    if (state.tab === "all" || state.tab === "unmatched") {
      var sUnm = renderUnmatched(report.unmatched || [], q);
      if (sUnm) { sections.push(sUnm); }
    }
    if (state.tab === "all" || state.tab === "quarantined") {
      var sQ = renderQuarantined(report.quarantined || [], q);
      if (sQ) { sections.push(sQ); }
    }
    root.replaceChildren();
    if (!sections.length) {
      root.appendChild(el("div", "empty-state", "Nenhum item encontrado."));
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

  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      selectedConfirms = {};
      selectedAcks = {};
      updateReviewBar();
      render();
    });
  }

  if (downloadBtn) {
    downloadBtn.addEventListener("click", function () {
      downloadDecisionsJson();
    });
  }

  document.addEventListener("click", function (ev) {
    if (auditPop && auditPop.open && !auditPop.contains(ev.target)) {
      auditPop.open = false;
    }
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && auditPop && auditPop.open) {
      auditPop.open = false;
    }
  });

  updateReviewBar();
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

        financial_summary: list[JsonValue] = list(
            _compute_financial_summary(result, records)
        )
        any_redacted_ids = False
        for amb_entry in ambiguous_list:
            if isinstance(amb_entry, dict):
                hyps_val = amb_entry.get("hypotheses")
                if isinstance(hyps_val, list) and any(
                    isinstance(h, dict) and bool(h.get("has_redacted_ids")) for h in hyps_val
                ):
                    any_redacted_ids = True
                    break
        if not any_redacted_ids:
            any_redacted_ids = any(
                isinstance(u, dict)
                and bool(u.get("has_redacted_ids"))
                and u.get("reason_code") != UnmatchedReasonCode.MANUAL_ACKNOWLEDGED.value
                for u in unmatched_list
            )

        return {
            "ambiguous": ambiguous_list,
            "audit": _serialize_audit(result.audit, redact_pii=redact),
            "confirmed": confirmed_list,
            "financial_summary": financial_summary,
            "has_redacted_ids": any_redacted_ids,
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
            banner_msg = _esc(f"{q_count} linha(s) em quarentena.")
            partial_banner = (
                '<div class="banner-partial" role="alert">'
                "<strong>Resultado Parcial</strong>"
                f"<span>{banner_msg}</span>"
                "</div>"
            )

        total_items = (
            len(sorted_confirmed)
            + len(sorted_ambiguous)
            + len(sorted_unmatched)
            + len(sorted_quarantined)
        )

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

        financial_summary_rows = _compute_financial_summary(result, records)
        financial_summary_html = _render_financial_summary_html(financial_summary_rows)

        has_reviewables = bool(sorted_ambiguous or sorted_unmatched)
        count_label = "1 item" if total_items == 1 else f"{total_items} itens"
        review_controls_html = (
            '<div id="lastro-review-controls" class="review-controls" hidden>\n'
            '<input id="lastro-reviewer" class="review-input" type="text" '
            'placeholder="Revisor" aria-label="Revisor">\n'
            '<button type="button" id="lastro-review-clear" class="btn-ghost" '
            "disabled>Limpar</button>\n"
            "</div>\n"
            if has_reviewables
            else ""
        )
        download_btn_html = (
            '<button type="button" id="lastro-download-decisions" class="btn-primary" '
            "hidden disabled>Baixar decisions.json</button>\n"
            if has_reviewables
            else ""
        )
        quarantined_tab_html = (
            '<button type="button" class="tab-btn" role="tab" aria-selected="false" '
            f'data-tab="quarantined">Quarentena ({len(sorted_quarantined)})</button>\n'
            if sorted_quarantined
            else ""
        )

        esc_engine = _esc(_clean_engine_version(audit.engine_version, redact_pii=redact))
        esc_schema = _esc(_clean_schema_version(audit.schema_version, redact_pii=redact))
        esc_cfg_fp = _esc(_clean_sha256_metadata(audit.config_fingerprint, redact_pii=redact))
        esc_left_sha = _esc(_clean_sha256_metadata(audit.left_source_sha256, redact_pii=redact))
        esc_right_sha = _esc(_clean_sha256_metadata(audit.right_source_sha256, redact_pii=redact))
        manual_audit_html = ""
        if audit.manual_decisions_hash is not None or audit.manual_overrides_count > 0:
            esc_manual_sha = (
                _esc(_clean_sha256_metadata(audit.manual_decisions_hash, redact_pii=redact))
                if audit.manual_decisions_hash is not None
                else "—"
            )
            manual_audit_html = (
                '<div class="audit-item"><span class="field-label">Revisões manuais</span>'
                f'<span class="mono">{audit.manual_overrides_count}</span></div>\n'
                '<div class="audit-item"><span class="field-label">Revisões SHA-256</span>'
                f'<span class="mono">{esc_manual_sha}</span></div>\n'
            )

        privacy_indicator = (
            '<span class="privacy-status">Privacidade ativa</span>\n'
            if redact
            else '<span class="privacy-status">Texto completo</span>\n'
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
            '<header class="topbar">\n'
            '<div class="topbar-inner">\n'
            '<div class="topbar-left">\n'
            '<div class="brand">\n'
            '<span class="brand-name">Lastro</span>\n'
            "</div>\n"
            '<span class="topbar-sep" aria-hidden="true"></span>\n'
            f'<h1 class="topbar-title">{esc_title}</h1>\n'
            "</div>\n"
            f"{privacy_indicator}"
            "</div>\n"
            "</header>\n"
            '<main class="page">\n'
            f"{partial_banner}\n"
            '<section class="toolbar" aria-label="Filtros do relatório">\n'
            '<div class="toolbar-left">\n'
            f"{financial_summary_html}"
            '<input id="lastro-search" class="search-input" type="search" '
            'placeholder="Filtrar..." aria-label="Filtrar itens do relatório">\n'
            "</div>\n"
            '<div class="tabs" role="tablist">\n'
            f'<button type="button" class="tab-btn is-active" role="tab" aria-selected="true" '
            f'data-tab="all">Todos ({total_items})</button>\n'
            f'<button type="button" class="tab-btn" role="tab" aria-selected="false" '
            f'data-tab="confirmed">Confirmados ({len(sorted_confirmed)})</button>\n'
            f'<button type="button" class="tab-btn" role="tab" aria-selected="false" '
            f'data-tab="ambiguous">Revisão ({len(sorted_ambiguous)})</button>\n'
            f'<button type="button" class="tab-btn" role="tab" aria-selected="false" '
            f'data-tab="unmatched">Sem vínculo ({len(sorted_unmatched)})</button>\n'
            f"{quarantined_tab_html}"
            "</div>\n"
            "</section>\n"
            f'<div id="lastro-items">{fallback_html}</div>\n'
            "</main>\n"
            '<footer class="report-footer">\n'
            '<div class="footer-inner">\n'
            '<div class="footer-row">\n'
            '<div class="footer-left">\n'
            f'<span id="lastro-review-count" class="footer-count" aria-live="polite">'
            f"{count_label}</span>\n"
            f"{review_controls_html}"
            "</div>\n"
            '<div class="footer-right">\n'
            '<details id="lastro-audit-pop" class="audit-pop">\n'
            '<summary class="btn-ghost">Auditoria</summary>\n'
            '<div class="audit-panel">\n'
            '<div class="audit-grid">\n'
            '<div class="audit-item"><span class="field-label">Motor</span>'
            f'<span class="mono">{esc_engine}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Schema</span>'
            f'<span class="mono">{esc_schema}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Seed</span>'
            f'<span class="mono">{audit.seed}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Config SHA-256</span>'
            f'<span class="mono">{esc_cfg_fp}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Esquerda SHA-256</span>'
            f'<span class="mono">{esc_left_sha}</span></div>\n'
            '<div class="audit-item"><span class="field-label">Direita SHA-256</span>'
            f'<span class="mono">{esc_right_sha}</span></div>\n'
            f"{manual_audit_html}"
            "</div>\n"
            "</div>\n"
            "</details>\n"
            f"{download_btn_html}"
            "</div>\n"
            "</div>\n"
            '<div id="lastro-review-warning" class="review-warning" '
            'role="alert" hidden></div>\n'
            "</div>\n"
            "</footer>\n"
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
    "format_signed_minor_currency",
]
