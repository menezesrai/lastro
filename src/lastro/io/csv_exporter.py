"""Safe, deterministic CSV result exporter adhering to `ports.export.ResultExporter`."""

from __future__ import annotations

import csv
import io
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from lastro.domain.decisions import (
    AmbiguousCase,
    MatchDecision,
    ReconciliationResult,
    UnmatchedRecord,
)
from lastro.domain.errors import ConfigurationError, InputSecurityError
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side
from lastro.io._redaction import (
    _build_record_display_id_map,
    _clean_identifier,
    _clean_text,
    _opposite_side,
    _resolve_display_id,
)
from lastro.io.html_exporter import (
    _CARDINALITY_LABELS,
    format_minor_currency,
)
from lastro.security.paths import atomic_write_bytes
from lastro.security.redaction import redact_text
from lastro.security.sanitization import neutralize_spreadsheet_formula

_ALLOWED_CSV_EXPORT_DELIMITERS: frozenset[str] = frozenset({";", ",", "\t"})

CSV_EXPORT_COLUMNS: tuple[str, ...] = (
    "status",
    "group_id",
    "cardinality",
    "rule_or_reason",
    "side",
    "record_id",
    "booking_date",
    "currency",
    "amount_minor",
    "amount_formatted",
    "group_left_total_minor",
    "group_right_total_minor",
    "fee_minor",
    "residual_minor",
    "description",
    "counterparty",
    "detail",
)


@dataclass(frozen=True, slots=True)
class CsvExportOptions:
    """Immutable options for `CsvResultExporter`.

    Privacy-by-default (`redact_pii=True`) mirrors `HtmlExportOptions`: free-text
    descriptions and counterparties are suppressed, and non-internal record/case IDs
    are redacted. Spreadsheet formula neutralization (`neutralize_spreadsheet_formula`)
    is enforced unconditionally on all textual cells, even when `redact_pii=False`.
    """

    delimiter: str = ";"
    include_bom: bool = True
    overwrite: bool = False
    base_dir: Path | None = None
    redact_pii: bool = True
    trusted_record_ids: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.delimiter, str)
            or self.delimiter not in _ALLOWED_CSV_EXPORT_DELIMITERS
        ):
            raise ConfigurationError(
                "CSV export delimiter must be one of ';', ',', or '\\t'",
                code="INVALID_CSV_DELIMITER",
                safe_context={"field": "delimiter"},
            )
        if not isinstance(self.include_bom, bool):
            raise TypeError(f"include_bom must be bool, got {type(self.include_bom).__name__}")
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


def _redact_always(text: str) -> str:
    if not text:
        return ""
    return redact_text(text, max_len=max(120, len(text)))


def _safe_text(value: str) -> str:
    return neutralize_spreadsheet_formula(value)


def _format_row(
    *,
    status: str,
    group_id: str = "",
    cardinality: str = "",
    rule_or_reason: str = "",
    side: str = "",
    record_id: str = "",
    booking_date: str = "",
    currency: str = "",
    amount_minor: int | None = None,
    amount_formatted: str = "",
    group_left_total_minor: int | None = None,
    group_right_total_minor: int | None = None,
    fee_minor: int | None = None,
    residual_minor: int | None = None,
    description: str = "",
    counterparty: str = "",
    detail: str = "",
) -> list[str]:
    return [
        _safe_text(status),
        _safe_text(group_id),
        _safe_text(cardinality),
        _safe_text(rule_or_reason),
        _safe_text(side),
        _safe_text(record_id),
        _safe_text(booking_date),
        _safe_text(currency),
        "" if amount_minor is None else str(amount_minor),
        _safe_text(amount_formatted),
        "" if group_left_total_minor is None else str(group_left_total_minor),
        "" if group_right_total_minor is None else str(group_right_total_minor),
        "" if fee_minor is None else str(fee_minor),
        "" if residual_minor is None else str(residual_minor),
        _safe_text(description),
        _safe_text(counterparty),
        _safe_text(detail),
    ]


def _extract_enrichment(
    record: CanonicalRecord | None,
    *,
    redact_pii: bool,
    fallback_currency: str = "",
) -> tuple[str, str, int | None, str, str, str]:
    if record is None:
        return "", fallback_currency, None, "", "", ""
    return (
        record.booking_date.isoformat(),
        record.money.currency.code,
        record.money.amount_minor,
        format_minor_currency(record.money.amount_minor, record.money.currency),
        "" if redact_pii else record.description_normalized,
        "" if (redact_pii or record.counterparty is None) else record.counterparty,
    )


def _build_confirmed_detail(decision: MatchDecision, *, redact_pii: bool) -> str:
    parts: list[str] = []
    if decision.explanation.fee_rule_name is not None:
        fee_rule_clean = _clean_text(decision.explanation.fee_rule_name, redact_pii=redact_pii)
        parts.append(f"fee_rule={fee_rule_clean}")
    for item in decision.evidence:
        cleaned = _clean_text(item, redact_pii=redact_pii)
        if cleaned:
            parts.append(cleaned)
    return "; ".join(parts)


def _build_ambiguous_detail(
    case: AmbiguousCase,
    *,
    id_map: dict[tuple[Side, str], str],
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
) -> str:
    reason_clean = _clean_text(case.reason, redact_pii=redact_pii)
    sorted_hyps = sorted(
        case.hypotheses,
        key=lambda h: (h.cost_units, h.left_ids, h.right_ids, h.rule_name),
    )
    if not sorted_hyps:
        return reason_clean

    hyp_summaries: list[str] = []
    for idx, hyp in enumerate(sorted_hyps, start=1):
        left_display = [
            _resolve_display_id(
                Side.LEFT,
                raw_id,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            for raw_id in hyp.left_ids
        ]
        right_display = [
            _resolve_display_id(
                Side.RIGHT,
                raw_id,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_record_ids,
            )
            for raw_id in hyp.right_ids
        ]
        rule_clean = _clean_text(hyp.rule_name, redact_pii=redact_pii)
        card_label = _CARDINALITY_LABELS[hyp.cardinality]
        hyp_summaries.append(
            f"H{idx}:{card_label}[{','.join(left_display)}<->{','.join(right_display)}] "
            f"rule={rule_clean} cost={hyp.cost_units}"
        )
    summary = f"hypotheses({len(sorted_hyps)}): {' | '.join(hyp_summaries)}"
    if reason_clean:
        return f"{reason_clean} | {summary}"
    return summary


def _build_unmatched_detail(
    record: UnmatchedRecord,
    *,
    id_map: dict[tuple[Side, str], str],
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
) -> str:
    parts: list[str] = []
    detail_clean = _clean_text(record.detail, redact_pii=redact_pii)
    if detail_clean:
        parts.append(detail_clean)
    if record.nearest_candidate_id is not None:
        nearest_clean = _resolve_display_id(
            _opposite_side(record.side),
            record.nearest_candidate_id,
            id_map=id_map,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_record_ids,
        )
        parts.append(f"nearest={nearest_clean}")
    return "; ".join(parts)


def _build_quarantined_detail(record: QuarantineRecord) -> str:
    parts = [
        f"source={_redact_always(record.source_name)}",
        f"row={record.row_number}",
    ]
    if record.field_name is not None:
        parts.append(f"field={_redact_always(record.field_name)}")
    return "; ".join(parts)


class CsvResultExporter:
    """Deterministic, formula-safe, PII-aware CSV exporter adhering to `ResultExporter`."""

    def __init__(self, options: CsvExportOptions | None = None) -> None:
        resolved = CsvExportOptions() if options is None else options
        if not isinstance(resolved, CsvExportOptions):
            raise TypeError(
                f"options must be CsvExportOptions | None, got {type(resolved).__name__}"
            )
        self._options = resolved

    @property
    def options(self) -> CsvExportOptions:
        return self._options

    def render_csv(
        self,
        result: ReconciliationResult,
        *,
        records: Sequence[CanonicalRecord] | None = None,
    ) -> str:
        """Render `result` as a deterministic CSV document with formula neutralization."""
        if not isinstance(result, ReconciliationResult):
            raise TypeError(
                f"result must be ReconciliationResult, got {type(result).__name__}"
            )

        record_index: dict[tuple[Side, str], CanonicalRecord] = {}
        if records is not None:
            for rec in records:
                if not isinstance(rec, CanonicalRecord):
                    raise TypeError(
                        f"records elements must be CanonicalRecord, got {type(rec).__name__}"
                    )
                record_index[(rec.side, rec.record_id)] = rec

        redact_pii = self._options.redact_pii
        trusted_ids = self._options.trusted_record_ids
        id_map = _build_record_display_id_map(
            result,
            records,
            redact_pii=redact_pii,
            trusted_record_ids=trusted_ids,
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
                _redact_always(q.source_name),
                q.row_number,
                q.error_code,
                q.raw_fingerprint_sha256,
            ),
        )

        buffer = io.StringIO()
        writer = csv.writer(
            buffer,
            delimiter=self._options.delimiter,
            lineterminator="\n",
            quoting=csv.QUOTE_MINIMAL,
        )
        writer.writerow(CSV_EXPORT_COLUMNS)

        for dec in sorted_confirmed:
            group_id = _clean_identifier(dec.decision_id, redact_pii=redact_pii)
            card_label = _CARDINALITY_LABELS[dec.cardinality]
            rule = _clean_text(dec.rule_name, redact_pii=redact_pii)
            detail = _build_confirmed_detail(dec, redact_pii=redact_pii)
            exp = dec.explanation
            for side, raw_ids in (
                (Side.LEFT, sorted(dec.left_ids)),
                (Side.RIGHT, sorted(dec.right_ids)),
            ):
                for raw_id in raw_ids:
                    display_id = _resolve_display_id(
                        side,
                        raw_id,
                        id_map=id_map,
                        redact_pii=redact_pii,
                        trusted_record_ids=trusted_ids,
                    )
                    bdate, curr, amt_minor, amt_fmt, desc, cp = _extract_enrichment(
                        record_index.get((side, raw_id)),
                        redact_pii=redact_pii,
                        fallback_currency=exp.currency.code,
                    )
                    writer.writerow(
                        _format_row(
                            status="CONFIRMED",
                            group_id=group_id,
                            cardinality=card_label,
                            rule_or_reason=rule,
                            side=side.value,
                            record_id=display_id,
                            booking_date=bdate,
                            currency=curr,
                            amount_minor=amt_minor,
                            amount_formatted=amt_fmt,
                            group_left_total_minor=exp.left_total_minor,
                            group_right_total_minor=exp.right_total_minor,
                            fee_minor=exp.fee_minor,
                            residual_minor=exp.residual_minor,
                            description=desc,
                            counterparty=cp,
                            detail=detail,
                        )
                    )

        for case in sorted_ambiguous:
            group_id = _clean_identifier(case.case_id, redact_pii=redact_pii)
            detail = _build_ambiguous_detail(
                case,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_ids,
            )
            for side, raw_ids in (
                (Side.LEFT, sorted(case.left_ids)),
                (Side.RIGHT, sorted(case.right_ids)),
            ):
                for raw_id in raw_ids:
                    display_id = _resolve_display_id(
                        side,
                        raw_id,
                        id_map=id_map,
                        redact_pii=redact_pii,
                        trusted_record_ids=trusted_ids,
                    )
                    bdate, curr, amt_minor, amt_fmt, desc, cp = _extract_enrichment(
                        record_index.get((side, raw_id)),
                        redact_pii=redact_pii,
                    )
                    writer.writerow(
                        _format_row(
                            status="AMBIGUOUS",
                            group_id=group_id,
                            rule_or_reason=case.kind.value,
                            side=side.value,
                            record_id=display_id,
                            booking_date=bdate,
                            currency=curr,
                            amount_minor=amt_minor,
                            amount_formatted=amt_fmt,
                            description=desc,
                            counterparty=cp,
                            detail=detail,
                        )
                    )

        for unm in sorted_unmatched:
            display_id = _resolve_display_id(
                unm.side,
                unm.record_id,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_ids,
            )
            bdate, curr, amt_minor, amt_fmt, desc, cp = _extract_enrichment(
                record_index.get((unm.side, unm.record_id)),
                redact_pii=redact_pii,
            )
            detail = _build_unmatched_detail(
                unm,
                id_map=id_map,
                redact_pii=redact_pii,
                trusted_record_ids=trusted_ids,
            )
            writer.writerow(
                _format_row(
                    status="UNMATCHED",
                    rule_or_reason=unm.reason_code.value,
                    side=unm.side.value,
                    record_id=display_id,
                    booking_date=bdate,
                    currency=curr,
                    amount_minor=amt_minor,
                    amount_formatted=amt_fmt,
                    description=desc,
                    counterparty=cp,
                    detail=detail,
                )
            )

        for qrec in sorted_quarantined:
            q_record_id = _redact_always(qrec.record_id) if qrec.record_id is not None else ""
            writer.writerow(
                _format_row(
                    status="QUARANTINED",
                    rule_or_reason=_redact_always(qrec.error_code),
                    side=qrec.side.value,
                    record_id=q_record_id,
                    detail=_build_quarantined_detail(qrec),
                )
            )

        return buffer.getvalue()

    def export(
        self,
        result: ReconciliationResult,
        destination: Path,
        *,
        overwrite: bool | None = None,
        records: Sequence[CanonicalRecord] | None = None,
    ) -> Path:
        """Persist the rendered CSV artifact atomically to `destination`."""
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

        encoding = "utf-8-sig" if self._options.include_bom else "utf-8"
        payload_bytes = self.render_csv(result, records=records).encode(encoding)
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
                "Failed to persist reconciliation CSV artifact",
                code="EXPORT_IO_ERROR",
                safe_context={"os_error_type": type(exc).__name__},
            ) from exc


__all__ = [
    "CSV_EXPORT_COLUMNS",
    "CsvExportOptions",
    "CsvResultExporter",
]
