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
from lastro.domain.records import QuarantineRecord, Side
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
from lastro.security.paths import atomic_write_bytes
from lastro.security.redaction import redact_text

# Float is intentionally omitted from JsonPrimitive so monetary values remain exact integers.
JsonPrimitive: TypeAlias = str | int | bool | None
JsonValue: TypeAlias = JsonPrimitive | list["JsonValue"] | dict[str, "JsonValue"]


def _serialize_audit(audit: AuditMetadata, *, redact_pii: bool) -> dict[str, JsonValue]:
    out: dict[str, JsonValue] = {
        "config_fingerprint": _clean_sha256_metadata(
            audit.config_fingerprint, redact_pii=redact_pii
        ),
        "engine_version": _clean_engine_version(audit.engine_version, redact_pii=redact_pii),
        "left_source_sha256": _clean_sha256_metadata(
            audit.left_source_sha256, redact_pii=redact_pii
        ),
        "right_source_sha256": _clean_sha256_metadata(
            audit.right_source_sha256, redact_pii=redact_pii
        ),
        "schema_version": _clean_schema_version(audit.schema_version, redact_pii=redact_pii),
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


def _serialize_explanation(
    explanation: AmountExplanation,
    *,
    redact_pii: bool,
) -> dict[str, JsonValue]:
    return {
        "adjustment_minor": explanation.adjustment_minor,
        "currency": explanation.currency.code,
        "fee_minor": explanation.fee_minor,
        "fee_rule_name": _clean_optional_text(explanation.fee_rule_name, redact_pii=redact_pii),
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
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
    id_map: dict[tuple[Side, str], str],
) -> dict[str, JsonValue]:
    redact_text_flag = redact_descriptions or redact_pii
    evidence: list[JsonValue] = [
        _maybe_redact(item, redact=redact_text_flag) for item in hypothesis.evidence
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
    redact_descriptions: bool,
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
    id_map: dict[tuple[Side, str], str],
) -> dict[str, JsonValue]:
    redact_text_flag = redact_descriptions or redact_pii
    evidence: list[JsonValue] = [
        _maybe_redact(item, redact=redact_text_flag) for item in decision.evidence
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
    redact_descriptions: bool,
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
    id_map: dict[tuple[Side, str], str],
) -> dict[str, JsonValue]:
    redact_text_flag = redact_descriptions or redact_pii
    sorted_hypotheses = sorted(
        case.hypotheses,
        key=lambda h: (h.cost_units, h.left_ids, h.right_ids, h.rule_name),
    )
    hypotheses_serialized: list[JsonValue] = [
        _serialize_hypothesis(
            h,
            redact_descriptions=redact_descriptions,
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
        "hypotheses": hypotheses_serialized,
        "kind": case.kind.value,
        "left_ids": left_ids,
        "reason": _maybe_redact(case.reason, redact=redact_text_flag),
        "right_ids": right_ids,
    }


def _serialize_unmatched(
    record: UnmatchedRecord,
    *,
    redact_descriptions: bool,
    redact_pii: bool,
    trusted_record_ids: frozenset[str],
    id_map: dict[tuple[Side, str], str],
) -> dict[str, JsonValue]:
    redact_text_flag = redact_descriptions or redact_pii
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
        "detail": _maybe_redact(record.detail, redact=redact_text_flag),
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
        redact_pii: bool = False,
        trusted_record_ids: frozenset[str] = frozenset(),
    ) -> None:
        if base_dir is not None and not isinstance(base_dir, Path):
            raise TypeError(f"base_dir must be pathlib.Path | None, got {type(base_dir).__name__}")
        if not isinstance(redact_descriptions, bool):
            raise TypeError(
                f"redact_descriptions must be bool, got {type(redact_descriptions).__name__}"
            )
        if not isinstance(redact_pii, bool):
            raise TypeError(f"redact_pii must be bool, got {type(redact_pii).__name__}")
        if not isinstance(trusted_record_ids, frozenset):
            raise TypeError(
                "trusted_record_ids must be frozenset[str], "
                f"got {type(trusted_record_ids).__name__}"
            )
        for trusted_id in trusted_record_ids:
            if not isinstance(trusted_id, str) or not trusted_id:
                raise TypeError("trusted_record_ids elements must be non-empty strings")
        self._base_dir = base_dir
        self._redact_descriptions = redact_descriptions
        self._redact_pii = redact_pii
        self._trusted_record_ids = trusted_record_ids

    @property
    def base_dir(self) -> Path | None:
        return self._base_dir

    @property
    def redact_descriptions(self) -> bool:
        return self._redact_descriptions

    @property
    def redact_pii(self) -> bool:
        return self._redact_pii

    @property
    def trusted_record_ids(self) -> frozenset[str]:
        return self._trusted_record_ids

    def serialize_to_dict(self, result: ReconciliationResult) -> dict[str, JsonValue]:
        """Build a canonical, deterministic dictionary representation of `result`."""
        if not isinstance(result, ReconciliationResult):
            raise TypeError(
                f"result must be ReconciliationResult, got {type(result).__name__}"
            )

        id_map = _build_record_display_id_map(
            result,
            redact_pii=self._redact_pii,
            trusted_record_ids=self._trusted_record_ids,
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
            _serialize_decision(
                d,
                redact_descriptions=self._redact_descriptions,
                redact_pii=self._redact_pii,
                trusted_record_ids=self._trusted_record_ids,
                id_map=id_map,
            )
            for d in sorted_confirmed
        ]
        ambiguous_list: list[JsonValue] = [
            _serialize_ambiguous(
                a,
                redact_descriptions=self._redact_descriptions,
                redact_pii=self._redact_pii,
                trusted_record_ids=self._trusted_record_ids,
                id_map=id_map,
            )
            for a in sorted_ambiguous
        ]
        unmatched_list: list[JsonValue] = [
            _serialize_unmatched(
                u,
                redact_descriptions=self._redact_descriptions,
                redact_pii=self._redact_pii,
                trusted_record_ids=self._trusted_record_ids,
                id_map=id_map,
            )
            for u in sorted_unmatched
        ]
        quarantined_list: list[JsonValue] = [
            _serialize_quarantined(q) for q in sorted_quarantined
        ]

        return {
            "ambiguous": ambiguous_list,
            "audit": _serialize_audit(result.audit, redact_pii=self._redact_pii),
            "confirmed": confirmed_list,
            "metrics": _serialize_metrics(result.metrics),
            "partial_result": len(result.quarantined) > 0,
            "quarantined": quarantined_list,
            "schema_version": _clean_schema_version(
                result.audit.schema_version, redact_pii=self._redact_pii
            ),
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
