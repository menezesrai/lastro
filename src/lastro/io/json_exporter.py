"""Canonical, auditable JSON exporter adhering to `ports.export.ResultExporter`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TypeAlias

from lastro.domain.decisions import (
    AmbiguousCase,
    AmountExplanation,
    AuditMetadata,
    CandidateHypothesis,
    MatchDecision,
    ReconciliationMetrics,
    ReconciliationResult,
    UnmatchedRecord,
)
from lastro.domain.errors import InputSecurityError
from lastro.domain.records import QuarantineRecord
from lastro.security.paths import atomic_write_bytes
from lastro.security.redaction import redact_text

# Float is intentionally omitted from JsonPrimitive so monetary values remain exact integers.
JsonPrimitive: TypeAlias = str | int | bool | None
JsonValue: TypeAlias = JsonPrimitive | list["JsonValue"] | dict[str, "JsonValue"]


def _serialize_audit(audit: AuditMetadata) -> dict[str, JsonValue]:
    return {
        "config_fingerprint": audit.config_fingerprint,
        "engine_version": audit.engine_version,
        "left_source_sha256": audit.left_source_sha256,
        "right_source_sha256": audit.right_source_sha256,
        "schema_version": audit.schema_version,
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


def _serialize_explanation(explanation: AmountExplanation) -> dict[str, JsonValue]:
    return {
        "adjustment_minor": explanation.adjustment_minor,
        "currency": explanation.currency.code,
        "fee_minor": explanation.fee_minor,
        "fee_rule_name": explanation.fee_rule_name,
        "left_total_minor": explanation.left_total_minor,
        "residual_minor": explanation.residual_minor,
        "right_total_minor": explanation.right_total_minor,
    }


def _maybe_redact(text: str, *, redact: bool) -> str:
    if not redact:
        return text
    if not text:
        return ""
    return redact_text(text, max_len=max(120, len(text)))


def _serialize_hypothesis(
    hypothesis: CandidateHypothesis,
    *,
    redact_descriptions: bool,
) -> dict[str, JsonValue]:
    evidence: list[JsonValue] = [
        _maybe_redact(item, redact=redact_descriptions) for item in hypothesis.evidence
    ]
    left_ids: list[JsonValue] = list(hypothesis.left_ids)
    right_ids: list[JsonValue] = list(hypothesis.right_ids)
    return {
        "cardinality": hypothesis.cardinality.value,
        "cost_units": hypothesis.cost_units,
        "evidence": evidence,
        "explanation": _serialize_explanation(hypothesis.explanation),
        "left_ids": left_ids,
        "right_ids": right_ids,
        "rule_name": hypothesis.rule_name,
    }


def _serialize_decision(
    decision: MatchDecision,
    *,
    redact_descriptions: bool,
) -> dict[str, JsonValue]:
    evidence: list[JsonValue] = [
        _maybe_redact(item, redact=redact_descriptions) for item in decision.evidence
    ]
    left_ids: list[JsonValue] = list(decision.left_ids)
    right_ids: list[JsonValue] = list(decision.right_ids)
    return {
        "cardinality": decision.cardinality.value,
        "competing_candidates_count": decision.competing_candidates_count,
        "cost_units": decision.cost_units,
        "decision_id": decision.decision_id,
        "evidence": evidence,
        "explanation": _serialize_explanation(decision.explanation),
        "left_ids": left_ids,
        "right_ids": right_ids,
        "rule_name": decision.rule_name,
    }


def _serialize_ambiguous(
    case: AmbiguousCase,
    *,
    redact_descriptions: bool,
) -> dict[str, JsonValue]:
    sorted_hypotheses = sorted(
        case.hypotheses,
        key=lambda h: (h.cost_units, h.left_ids, h.right_ids, h.rule_name),
    )
    hypotheses_serialized: list[JsonValue] = [
        _serialize_hypothesis(h, redact_descriptions=redact_descriptions)
        for h in sorted_hypotheses
    ]
    left_ids: list[JsonValue] = list(case.left_ids)
    right_ids: list[JsonValue] = list(case.right_ids)
    return {
        "case_id": case.case_id,
        "hypotheses": hypotheses_serialized,
        "kind": case.kind.value,
        "left_ids": left_ids,
        "reason": _maybe_redact(case.reason, redact=redact_descriptions),
        "right_ids": right_ids,
    }


def _serialize_unmatched(
    record: UnmatchedRecord,
    *,
    redact_descriptions: bool,
) -> dict[str, JsonValue]:
    return {
        "detail": _maybe_redact(record.detail, redact=redact_descriptions),
        "nearest_candidate_id": record.nearest_candidate_id,
        "reason_code": record.reason_code.value,
        "record_id": record.record_id,
        "side": record.side.value,
    }


def _redact_always(text: str) -> str:
    if not text:
        return ""
    return redact_text(text, max_len=max(120, len(text)))


def _redact_optional(text: str | None) -> str | None:
    if text is None:
        return None
    return _redact_always(text)


def _serialize_quarantined(record: QuarantineRecord) -> dict[str, JsonValue]:
    return {
        "error_code": _redact_always(record.error_code),
        "field_name": _redact_optional(record.field_name),
        "raw_fingerprint_sha256": record.raw_fingerprint_sha256,
        "record_id": _redact_optional(record.record_id),
        "row_number": record.row_number,
        "side": record.side.value,
        "source_name": _redact_always(record.source_name),
    }


class JsonResultExporter:
    """Deterministic, auditable JSON exporter adhering to `ports.export.ResultExporter`."""

    def __init__(
        self,
        *,
        base_dir: Path | None = None,
        redact_descriptions: bool = False,
    ) -> None:
        if base_dir is not None and not isinstance(base_dir, Path):
            raise TypeError(f"base_dir must be pathlib.Path | None, got {type(base_dir).__name__}")
        if not isinstance(redact_descriptions, bool):
            raise TypeError(
                f"redact_descriptions must be bool, got {type(redact_descriptions).__name__}"
            )
        self._base_dir = base_dir
        self._redact_descriptions = redact_descriptions

    @property
    def base_dir(self) -> Path | None:
        return self._base_dir

    @property
    def redact_descriptions(self) -> bool:
        return self._redact_descriptions

    def serialize_to_dict(self, result: ReconciliationResult) -> dict[str, JsonValue]:
        """Build a canonical, deterministic dictionary representation of `result`."""
        if not isinstance(result, ReconciliationResult):
            raise TypeError(
                f"result must be ReconciliationResult, got {type(result).__name__}"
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

        confirmed_list: list[JsonValue] = [
            _serialize_decision(d, redact_descriptions=self._redact_descriptions)
            for d in sorted_confirmed
        ]
        ambiguous_list: list[JsonValue] = [
            _serialize_ambiguous(a, redact_descriptions=self._redact_descriptions)
            for a in sorted_ambiguous
        ]
        unmatched_list: list[JsonValue] = [
            _serialize_unmatched(u, redact_descriptions=self._redact_descriptions)
            for u in sorted_unmatched
        ]
        quarantined_list: list[JsonValue] = [
            _serialize_quarantined(q) for q in sorted_quarantined
        ]

        return {
            "ambiguous": ambiguous_list,
            "audit": _serialize_audit(result.audit),
            "confirmed": confirmed_list,
            "metrics": _serialize_metrics(result.metrics),
            "partial_result": len(result.quarantined) > 0,
            "quarantined": quarantined_list,
            "schema_version": result.audit.schema_version,
            "unmatched": unmatched_list,
        }

    def serialize_to_json(self, result: ReconciliationResult) -> str:
        """Render `result` as canonical, indented UTF-8 JSON with trailing newline."""
        payload = self.serialize_to_dict(result)
        rendered = json.dumps(
            payload,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        return f"{rendered}\n"

    def export(
        self,
        result: ReconciliationResult,
        destination: Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        """Persist `result` atomically as canonical JSON to `destination`."""
        if not isinstance(result, ReconciliationResult):
            raise TypeError(
                f"result must be ReconciliationResult, got {type(result).__name__}"
            )
        if not isinstance(destination, Path):
            raise TypeError(
                f"destination must be pathlib.Path, got {type(destination).__name__}"
            )
        if not isinstance(overwrite, bool):
            raise TypeError(f"overwrite must be bool, got {type(overwrite).__name__}")

        payload_bytes = self.serialize_to_json(result).encode("utf-8")
        try:
            return atomic_write_bytes(
                destination,
                payload_bytes,
                base_dir=self._base_dir,
                overwrite=overwrite,
            )
        except InputSecurityError:
            raise
        except OSError as exc:
            raise InputSecurityError(
                "Failed to persist reconciliation result JSON artifact",
                code="EXPORT_IO_ERROR",
                safe_context={"os_error_type": type(exc).__name__},
            ) from exc


__all__ = [
    "JsonPrimitive",
    "JsonResultExporter",
    "JsonValue",
]
