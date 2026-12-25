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
    """Render the static per-currency Financial Summary section below the count cards."""
    if not summary_rows:
        return ""
    blocks: list[str] = []
    for row in summary_rows:
        curr = _esc(str(row["currency"]))
        c_groups = row["confirmed_groups"]
        c_left = _esc(str(row["confirmed_left_formatted"]))
        c_right = _esc(str(row["confirmed_right_formatted"]))
        c_fee = _esc(str(row["confirmed_fee_formatted"]))
        c_res = _esc(str(row["confirmed_residual_formatted"]))
        c_adj_minor = row["confirmed_adjustment_minor"]
        adj_extra = (
            f' · Ajuste <span class="mono">{_esc(str(row["confirmed_adjustment_formatted"]))}'
            "</span>"
            if isinstance(c_adj_minor, int) and c_adj_minor != 0
            else ""
        )

        amb_complete = bool(row["ambiguous_complete"])
        amb_l_cnt = row["ambiguous_left_count"]
        amb_r_cnt = row["ambiguous_right_count"]
        if amb_complete or (
            isinstance(amb_l_cnt, int)
            and isinstance(amb_r_cnt, int)
            and (amb_l_cnt > 0 or amb_r_cnt > 0)
        ):
            a_left = _esc(str(row["ambiguous_left_formatted"]))
            a_right = _esc(str(row["ambiguous_right_formatted"]))
            amb_note = "" if amb_complete else ' <span class="muted">(parcial)</span>'
            amb_body = (
                f'<div class="fin-line">Esquerda: <span class="mono strong">{a_left}</span></div>'
                f'<div class="fin-line">Direita: <span class="mono strong">{a_right}</span>'
                f"{amb_note}</div>"
            )
        else:
            amb_body = '<div class="fin-line muted">Valores indisponíveis sem registros</div>'

        unm_complete = bool(row["unmatched_complete"])
        unm_l_cnt = row["unmatched_left_count"]
        unm_r_cnt = row["unmatched_right_count"]
        ack_cnt = row["unmatched_acknowledged_count"]
        if unm_complete or (
            isinstance(unm_l_cnt, int)
            and isinstance(unm_r_cnt, int)
            and (unm_l_cnt > 0 or unm_r_cnt > 0)
        ):
            u_left = _esc(str(row["unmatched_left_formatted"]))
            u_right = _esc(str(row["unmatched_right_formatted"]))
            ack_html = ""
            if isinstance(ack_cnt, int) and ack_cnt > 0:
                ack_l = _esc(str(row["unmatched_acknowledged_left_formatted"]))
                ack_r = _esc(str(row["unmatched_acknowledged_right_formatted"]))
                ack_html = (
                    f'<div class="fin-sub">Reconhecidos manualmente: '
                    f'<span class="strong">{ack_cnt}</span> '
                    f'(E <span class="mono">{ack_l}</span> · '
                    f'D <span class="mono">{ack_r}</span>)</div>'
                )
            unm_body = (
                f'<div class="fin-line">Esquerda: <span class="mono strong">{u_left}</span></div>'
                f'<div class="fin-line">Direita: <span class="mono strong">{u_right}</span></div>'
                f"{ack_html}"
            )
        else:
            unm_body = '<div class="fin-line muted">Valores indisponíveis sem registros</div>'

        blocks.append(
            '<div class="fin-currency-block">'
            f'<div class="fin-currency-head"><span class="badge badge-neutral mono">{curr}</span>'
            f'<span class="muted">{c_groups} grupo(s) confirmado(s)</span></div>'
            '<div class="fin-grid">'
            '<div class="fin-card is-confirmed">'
            '<div class="kpi-label">Confirmados</div>'
            f'<div class="fin-line">Esquerda: <span class="mono strong">{c_left}</span></div>'
            f'<div class="fin-line">Direita: <span class="mono strong">{c_right}</span></div>'
            f'<div class="fin-sub">Taxas: <span class="mono">{c_fee}</span>'
            f' · Residual: <span class="mono">{c_res}</span>{adj_extra}</div>'
            "</div>"
            '<div class="fin-card is-ambiguous">'
            '<div class="kpi-label">Em revisão (registros únicos)</div>'
            f"{amb_body}"
            "</div>"
            '<div class="fin-card is-unmatched">'
            '<div class="kpi-label">Sem vínculo (órfãos)</div>'
            f"{unm_body}"
            "</div>"
            "</div>"
            "</div>"
        )

    return (
        '<section class="financial-summary" aria-label="Resumo Financeiro">\n'
        '<h2 class="summary-panel-title">Resumo Financeiro</h2>\n'
        f'{"".join(blocks)}\n'
        "</section>\n"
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
                redacted_badge = (
                    '<span class="badge badge-ambiguous">ID mascarado</span>'
                    if h_redacted
                    else ""
                )
                hyp_rows.append(
                    '<div class="hyp-item">'
                    f'<div class="hyp-head"><span class="strong">Hipótese {idx}</span>'
                    f'<span class="badge badge-neutral">{h_card}</span>'
                    f'<span class="badge badge-neutral">{h_rule}</span>'
                    f'<span class="badge badge-neutral">custo {hyp.cost_units}</span>'
                    f"{redacted_badge}</div>"
                    f'<div class="equation mono">{h_eq}</div>'
                    '<div class="sides-grid hyp-sides">'
                    f'<div><span class="field-label">Esquerda</span>{h_left_html}</div>'
                    f'<div><span class="field-label">Direita</span>{h_right_html}</div>'
                    "</div>"
                    '<div class="hyp-actions">'
                    '<button type="button" class="btn-select-hyp" aria-pressed="false">'
                    "Escolher esta hipótese</button>"
                    '<input type="text" class="reason-input" '
                    'placeholder="Motivo (opcional)" aria-label="Motivo (opcional)">'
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
            action_cell = (
                '<span class="badge badge-confirmed">Reconhecido</span>'
                if rec.reason_code is UnmatchedReasonCode.MANUAL_ACKNOWLEDGED
                else (
                    '<button type="button" class="btn-ack" aria-pressed="false">'
                    "Reconhecer</button>"
                )
            )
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
                    f"<td>{action_cell}</td>"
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
                    f"<td>{action_cell}</td>"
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
            "<th>Candidato mais próximo</th><th>Detalhe</th><th>Revisão</th>"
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
.financial-summary {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
  margin-bottom: 24px;
}
.fin-currency-block + .fin-currency-block {
  margin-top: 14px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
}
.fin-currency-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
}
.fin-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 12px;
}
.fin-card {
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  font-size: 13px;
}
.fin-card.is-confirmed {
  background: var(--confirmed-bg);
  border-color: var(--confirmed-border);
}
.fin-card.is-ambiguous {
  background: var(--ambiguous-bg);
  border-color: var(--ambiguous-border);
}
.fin-card.is-unmatched {
  background: var(--unmatched-bg);
  border-color: var(--unmatched-border);
}
.fin-line {
  font-size: 13px;
  margin-top: 2px;
}
.fin-sub {
  font-size: 11px;
  color: var(--muted);
  margin-top: 5px;
}
.review-bar {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 4px solid var(--accent);
  border-radius: 10px;
  padding: 14px 16px;
  margin-bottom: 22px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.review-bar-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.review-count {
  font-size: 13px;
  font-weight: 700;
  color: var(--ink);
}
.review-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.review-input,
.reason-input {
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 6px 10px;
  font-size: 12px;
  color: var(--ink);
  background: var(--surface);
}
.review-input:focus,
.reason-input:focus {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
}
.review-input {
  min-width: 190px;
}
.reason-input {
  min-width: 180px;
  flex: 1 1 180px;
}
.btn-primary,
.btn-secondary,
.btn-select-hyp,
.btn-ack {
  appearance: none;
  border-radius: 7px;
  padding: 7px 12px;
  font-size: 12px;
  font-weight: 700;
  cursor: pointer;
  border: 1px solid var(--border);
}
.btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}
.btn-primary:disabled,
.btn-secondary:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.btn-secondary {
  background: var(--surface-subtle);
  color: var(--ink);
}
.btn-select-hyp,
.btn-ack {
  background: var(--surface);
  color: var(--ink);
}
.btn-select-hyp:hover,
.btn-ack:hover {
  border-color: var(--accent);
}
.btn-select-hyp.is-selected,
.btn-ack.is-selected {
  background: var(--confirmed-ink);
  border-color: var(--confirmed-ink);
  color: #ffffff;
}
.hyp-item.is-selected {
  background: var(--confirmed-bg);
  border-color: var(--confirmed-ink);
}
.hyp-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 10px;
}
.ack-cell {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 150px;
}
.review-warning {
  background: var(--ambiguous-bg);
  border: 1px solid var(--ambiguous-border);
  color: var(--ambiguous-ink);
  border-radius: 7px;
  padding: 8px 10px;
  font-size: 12px;
  font-weight: 600;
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
  var reviewCountNode = document.getElementById("lastro-review-count");
  var reviewerInput = document.getElementById("lastro-reviewer");
  var reviewWarningNode = document.getElementById("lastro-review-warning");
  var clearBtn = document.getElementById("lastro-review-clear");
  var downloadBtn = document.getElementById("lastro-download-decisions");
  if (!dataNode || !root) {
    return;
  }
  var report = JSON.parse(dataNode.textContent || "{}");
  var recordsMap = report.records || {};
  var privacyMode = Boolean(report.privacy_mode);
  var state = { tab: "all", query: "" };
  var selectedConfirms = {};
  var selectedAcks = {};
  var hypReasons = {};
  var ackReasons = {};
  var openDetails = {};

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
    selectedConfirms[key] = {
      caseId: caseId,
      hypIdx: hypIdx,
      left_ids: leftIds,
      right_ids: rightIds,
      fee_rule_name: exp.fee_rule_name || null,
      has_redacted_ids: Boolean(hyp.has_redacted_ids)
    };
    openDetails[caseId] = true;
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
      reviewCountNode.textContent =
        totalCount +
        " decisões selecionadas: " +
        confirmCount +
        " confirmações, " +
        ackCount +
        " reconhecimentos";
    }
    if (clearBtn) {
      clearBtn.disabled = totalCount === 0;
    }
    if (reviewWarningNode) {
      if (redactedCount > 0) {
        reviewWarningNode.textContent =
          "Atenção: " +
          redactedCount +
          " seleção(ões) contém(êm) IDs mascarados pelo modo de privacidade. " +
          "Para gerar decisions.json válido com esses registros, exporte localmente com " +
          "--no-redact-html.";
        reviewWarningNode.hidden = false;
      } else {
        reviewWarningNode.textContent = "";
        reviewWarningNode.hidden = true;
      }
    }
    if (downloadBtn) {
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
        if (openDetails[item.case_id]) {
          details.open = true;
        }
        details.addEventListener("toggle", function () {
          openDetails[item.case_id] = details.open;
        });
        details.appendChild(el("summary", "", "Hipóteses concorrentes (" + hyps.length + ")"));
        var hList = el("div", "hyp-list");
        hyps.forEach(function (hyp, idx) {
          var key = hypKey(item.case_id, idx);
          var isSelected = Boolean(selectedConfirms[key]);
          var hCard = el("div", isSelected ? "hyp-item is-selected" : "hyp-item");
          var hHead = el("div", "hyp-head");
          hHead.appendChild(el("span", "strong", "Hipótese " + (idx + 1)));
          hHead.appendChild(el("span", "badge badge-neutral", hyp.cardinality_label));
          hHead.appendChild(el("span", "badge badge-neutral", hyp.rule_name));
          hHead.appendChild(el("span", "badge badge-neutral", "custo " + hyp.cost_units));
          if (hyp.has_redacted_ids) {
            hHead.appendChild(el("span", "badge badge-ambiguous", "ID mascarado"));
          }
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

          var actions = el("div", "hyp-actions");
          var chooseBtn = el(
            "button",
            isSelected ? "btn-select-hyp is-selected" : "btn-select-hyp",
            isSelected ? "Selecionada ✓" : "Escolher esta hipótese"
          );
          chooseBtn.type = "button";
          chooseBtn.setAttribute("aria-pressed", isSelected ? "true" : "false");
          chooseBtn.addEventListener("click", function () {
            toggleHypothesisSelection(item.case_id, idx, hyp);
          });
          actions.appendChild(chooseBtn);

          var reasonInput = el("input", "reason-input");
          reasonInput.type = "text";
          reasonInput.placeholder = "Motivo (opcional)";
          reasonInput.setAttribute("aria-label", "Motivo (opcional)");
          reasonInput.value = hypReasons[key] || "";
          reasonInput.addEventListener("input", function () {
            hypReasons[key] = reasonInput.value || "";
          });
          actions.appendChild(reasonInput);
          hCard.appendChild(actions);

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
          "Detalhe",
          "Revisão"
        ]
      : hasEnrichment
        ? [
            "Registro",
            "Lado",
            "Data",
            "Valor",
            "Motivo",
            "Candidato mais próximo",
            "Detalhe",
            "Revisão"
          ]
        : ["Registro", "Lado", "Motivo", "Candidato mais próximo", "Detalhe", "Revisão"];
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

      var revTd = el("td", "");
      if (item.reason_code === "MANUAL_ACKNOWLEDGED") {
        revTd.appendChild(el("span", "badge badge-confirmed", "Reconhecido"));
      } else {
        var aKey = ackKey(item.side, item.record_id);
        var isAcked = Boolean(selectedAcks[aKey]);
        var ackWrap = el("div", "ack-cell");
        var ackBtn = el(
          "button",
          isAcked ? "btn-ack is-selected" : "btn-ack",
          isAcked ? "Reconhecido ✓" : "Reconhecer"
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
          ackReason.placeholder = "Motivo (opcional)";
          ackReason.setAttribute("aria-label", "Motivo (opcional)");
          ackReason.value = ackReasons[aKey] || "";
          ackReason.addEventListener("input", function () {
            ackReasons[aKey] = ackReason.value || "";
          });
          ackWrap.appendChild(ackReason);
        }
        if (item.has_redacted_ids) {
          ackWrap.appendChild(el("span", "muted", "ID mascarado"));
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

        financial_summary_rows = _compute_financial_summary(result, records)
        financial_summary_html = _render_financial_summary_html(financial_summary_rows)

        review_bar_html = ""
        if sorted_ambiguous or sorted_unmatched:
            review_bar_html = (
                '<section id="lastro-review-bar" class="review-bar" '
                'aria-label="Revisão interativa">\n'
                '<div class="review-bar-row">\n'
                '<span id="lastro-review-count" class="review-count" aria-live="polite">'
                "0 decisões selecionadas: 0 confirmações, 0 reconhecimentos</span>\n"
                '<div class="review-controls">\n'
                '<input id="lastro-reviewer" class="review-input" type="text" '
                'placeholder="Revisor (opcional)" aria-label="Revisor (opcional)">\n'
                '<button type="button" id="lastro-review-clear" class="btn-secondary" '
                "disabled>Limpar seleções</button>\n"
                '<button type="button" id="lastro-download-decisions" class="btn-primary" '
                "disabled>Baixar decisions.json</button>\n"
                "</div>\n"
                "</div>\n"
                '<div id="lastro-review-warning" class="review-warning" '
                'role="alert" hidden></div>\n'
                "</section>\n"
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
            f"{financial_summary_html}"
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
            f"{review_bar_html}"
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
