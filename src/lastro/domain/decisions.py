"""Reconciliation decision, ambiguity, diagnostics, audit metadata, and result models."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from lastro.domain._validation import (
    is_strict_int,
    require_non_empty_str,
    require_sha256_hex,
    require_strict_int,
)
from lastro.domain.errors import InvariantViolationError
from lastro.domain.money import CurrencyCode
from lastro.domain.records import QuarantineRecord, Side


class DecisionStatus(StrEnum):
    """High-level reconciliation status for a record."""

    CONFIRMED = "CONFIRMED"
    AMBIGUOUS = "AMBIGUOUS"
    UNMATCHED = "UNMATCHED"


class AmbiguityKind(StrEnum):
    """Explicit classification of why a component or candidate set remained ambiguous."""

    TIE_WITHIN_EPSILON = "TIE_WITHIN_EPSILON"
    COMPETING_HYPOTHESES = "COMPETING_HYPOTHESES"
    SEARCH_BUDGET_EXCEEDED = "SEARCH_BUDGET_EXCEEDED"
    STRONG_KEY_CONFLICT = "STRONG_KEY_CONFLICT"


class MatchCardinality(StrEnum):
    """Supported match group cardinalities."""

    ONE_TO_ONE = "ONE_TO_ONE"
    MANY_TO_ONE = "MANY_TO_ONE"
    ONE_TO_MANY = "ONE_TO_MANY"


class UnmatchedReasonCode(StrEnum):
    """Structured diagnostic reason explaining why a record remained unmatched."""

    NO_CANDIDATE_IN_WINDOW = "NO_CANDIDATE_IN_WINDOW"
    OUTSIDE_DATE_WINDOW = "OUTSIDE_DATE_WINDOW"
    AMOUNT_OUTSIDE_TOLERANCE = "AMOUNT_OUTSIDE_TOLERANCE"
    CURRENCY_MISMATCH = "CURRENCY_MISMATCH"
    FEE_OUTSIDE_RANGE = "FEE_OUTSIDE_RANGE"
    BLOCKED_BY_CONFIRMED_PEER = "BLOCKED_BY_CONFIRMED_PEER"
    COMPONENT_BUDGET_EXCEEDED = "COMPONENT_BUDGET_EXCEEDED"
    MANUAL_ACKNOWLEDGED = "MANUAL_ACKNOWLEDGED"
    UNSPECIFIED = "UNSPECIFIED"


@dataclass(frozen=True, slots=True)
class AuditMetadata:
    """Reproducibility and audit fingerprint attached to every reconciliation result."""

    engine_version: str
    schema_version: str
    config_fingerprint: str
    left_source_sha256: str
    right_source_sha256: str
    seed: int
    manual_decisions_hash: str | None = None
    manual_overrides_count: int = 0

    def __post_init__(self) -> None:
        require_non_empty_str(self.engine_version, "engine_version")
        require_non_empty_str(self.schema_version, "schema_version")
        require_sha256_hex(self.config_fingerprint, "config_fingerprint")
        require_sha256_hex(self.left_source_sha256, "left_source_sha256")
        require_sha256_hex(self.right_source_sha256, "right_source_sha256")
        require_strict_int(self.seed, "seed")
        if self.manual_decisions_hash is not None:
            require_sha256_hex(self.manual_decisions_hash, "manual_decisions_hash")
        require_strict_int(self.manual_overrides_count, "manual_overrides_count", minimum=0)


@dataclass(frozen=True, slots=True)
class AmountExplanation:
    """Exact minor-unit accounting breakdown of a candidate or confirmed match.

    Invariant enforced at construction:
    `left_total_minor - right_total_minor == fee_minor + adjustment_minor + residual_minor`
    """

    currency: CurrencyCode
    left_total_minor: int
    right_total_minor: int
    fee_minor: int = 0
    adjustment_minor: int = 0
    residual_minor: int = 0
    fee_rule_name: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.currency, CurrencyCode):
            raise TypeError(f"currency must be CurrencyCode, got {type(self.currency).__name__}")

        for field_name, value in (
            ("left_total_minor", self.left_total_minor),
            ("right_total_minor", self.right_total_minor),
            ("fee_minor", self.fee_minor),
            ("adjustment_minor", self.adjustment_minor),
            ("residual_minor", self.residual_minor),
        ):
            if not is_strict_int(value):
                raise InvariantViolationError(
                    "AmountExplanation fields must be integer minor units",
                    code="AMOUNT_EXPLANATION_NON_INT",
                    safe_context={
                        "field": field_name,
                        "actual_type": type(value).__name__,
                    },
                )

        if self.fee_rule_name is not None:
            require_non_empty_str(self.fee_rule_name, "fee_rule_name")

        if (
            self.left_total_minor - self.right_total_minor
            != self.fee_minor + self.adjustment_minor + self.residual_minor
        ):
            raise InvariantViolationError(
                "AmountExplanation balance equation does not hold",
                code="AMOUNT_EXPLANATION_BALANCE_MISMATCH",
                safe_context={"currency": self.currency.code},
            )


def _validate_id_tuple(values: object, field_name: str) -> None:
    if not isinstance(values, tuple):
        raise TypeError(f"{field_name} must be a tuple of strings")
    for item in values:
        require_non_empty_str(item, f"{field_name} element")


def _validate_str_tuple(values: object, field_name: str) -> None:
    if not isinstance(values, tuple):
        raise TypeError(f"{field_name} must be a tuple of strings")
    for item in values:
        if not isinstance(item, str):
            raise TypeError(f"{field_name} elements must be strings")


@dataclass(frozen=True, slots=True)
class CandidateHypothesis:
    """Proposed match hypothesis emitted before global arbitration/confirmation."""

    left_ids: tuple[str, ...]
    right_ids: tuple[str, ...]
    cardinality: MatchCardinality
    rule_name: str
    cost_units: int
    explanation: AmountExplanation
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_id_tuple(self.left_ids, "left_ids")
        _validate_id_tuple(self.right_ids, "right_ids")
        if not isinstance(self.cardinality, MatchCardinality):
            raise TypeError("cardinality must be MatchCardinality")
        require_non_empty_str(self.rule_name, "rule_name")
        require_strict_int(self.cost_units, "cost_units", minimum=0)
        if not isinstance(self.explanation, AmountExplanation):
            raise TypeError("explanation must be AmountExplanation")
        _validate_str_tuple(self.evidence, "evidence")


@dataclass(frozen=True, slots=True)
class MatchDecision:
    """Confirmed match decision produced by the resolver."""

    decision_id: str
    left_ids: tuple[str, ...]
    right_ids: tuple[str, ...]
    cardinality: MatchCardinality
    rule_name: str
    cost_units: int
    explanation: AmountExplanation
    evidence: tuple[str, ...] = ()
    competing_candidates_count: int = 0

    def __post_init__(self) -> None:
        require_non_empty_str(self.decision_id, "decision_id")
        _validate_id_tuple(self.left_ids, "left_ids")
        _validate_id_tuple(self.right_ids, "right_ids")
        if not isinstance(self.cardinality, MatchCardinality):
            raise TypeError("cardinality must be MatchCardinality")
        require_non_empty_str(self.rule_name, "rule_name")
        require_strict_int(self.cost_units, "cost_units", minimum=0)
        if not isinstance(self.explanation, AmountExplanation):
            raise TypeError("explanation must be AmountExplanation")
        _validate_str_tuple(self.evidence, "evidence")
        require_strict_int(
            self.competing_candidates_count, "competing_candidates_count", minimum=0
        )


@dataclass(frozen=True, slots=True)
class AmbiguousCase:
    """Group of records that cannot be deterministically confirmed and needs review."""

    case_id: str
    kind: AmbiguityKind
    left_ids: tuple[str, ...]
    right_ids: tuple[str, ...]
    hypotheses: tuple[CandidateHypothesis, ...]
    reason: str

    def __post_init__(self) -> None:
        require_non_empty_str(self.case_id, "case_id")
        if not isinstance(self.kind, AmbiguityKind):
            raise TypeError("kind must be AmbiguityKind")
        _validate_id_tuple(self.left_ids, "left_ids")
        _validate_id_tuple(self.right_ids, "right_ids")
        if not isinstance(self.hypotheses, tuple):
            raise TypeError("hypotheses must be a tuple of CandidateHypothesis")
        for hypothesis in self.hypotheses:
            if not isinstance(hypothesis, CandidateHypothesis):
                raise TypeError("every hypothesis must be a CandidateHypothesis")
        require_non_empty_str(self.reason, "reason")


@dataclass(frozen=True, slots=True)
class UnmatchedRecord:
    """Record left unmatched after resolution, enriched with diagnostic reason."""

    record_id: str
    side: Side
    reason_code: UnmatchedReasonCode
    detail: str = ""
    nearest_candidate_id: str | None = None

    def __post_init__(self) -> None:
        require_non_empty_str(self.record_id, "record_id")
        if not isinstance(self.side, Side):
            raise TypeError("side must be Side")
        if not isinstance(self.reason_code, UnmatchedReasonCode):
            raise TypeError("reason_code must be UnmatchedReasonCode")
        if not isinstance(self.detail, str):
            raise TypeError("detail must be str")
        if self.nearest_candidate_id is not None:
            require_non_empty_str(self.nearest_candidate_id, "nearest_candidate_id")


@dataclass(frozen=True, slots=True)
class ReconciliationMetrics:
    """Explicit record-level and group-level summary counters."""

    left_total: int
    right_total: int
    left_confirmed: int
    right_confirmed: int
    left_ambiguous: int
    right_ambiguous: int
    left_unmatched: int
    right_unmatched: int
    quarantined_total: int
    confirmed_groups: int
    ambiguous_cases: int
    budget_exceeded_cases: int

    def __post_init__(self) -> None:
        for field_name, value in (
            ("left_total", self.left_total),
            ("right_total", self.right_total),
            ("left_confirmed", self.left_confirmed),
            ("right_confirmed", self.right_confirmed),
            ("left_ambiguous", self.left_ambiguous),
            ("right_ambiguous", self.right_ambiguous),
            ("left_unmatched", self.left_unmatched),
            ("right_unmatched", self.right_unmatched),
            ("quarantined_total", self.quarantined_total),
            ("confirmed_groups", self.confirmed_groups),
            ("ambiguous_cases", self.ambiguous_cases),
            ("budget_exceeded_cases", self.budget_exceeded_cases),
        ):
            require_strict_int(value, field_name, minimum=0)


@dataclass(frozen=True, slots=True)
class ReconciliationResult:
    """Complete immutable output of a reconciliation pipeline run."""

    audit: AuditMetadata
    confirmed: tuple[MatchDecision, ...]
    ambiguous: tuple[AmbiguousCase, ...]
    unmatched: tuple[UnmatchedRecord, ...]
    quarantined: tuple[QuarantineRecord, ...]
    metrics: ReconciliationMetrics

    def __post_init__(self) -> None:
        if not isinstance(self.audit, AuditMetadata):
            raise TypeError("audit must be AuditMetadata")
        if not isinstance(self.confirmed, tuple):
            raise TypeError("confirmed must be a tuple of MatchDecision")
        if not isinstance(self.ambiguous, tuple):
            raise TypeError("ambiguous must be a tuple of AmbiguousCase")
        if not isinstance(self.unmatched, tuple):
            raise TypeError("unmatched must be a tuple of UnmatchedRecord")
        if not isinstance(self.quarantined, tuple):
            raise TypeError("quarantined must be a tuple of QuarantineRecord")
        if not isinstance(self.metrics, ReconciliationMetrics):
            raise TypeError("metrics must be ReconciliationMetrics")


__all__ = [
    "AmbiguityKind",
    "AmbiguousCase",
    "AmountExplanation",
    "AuditMetadata",
    "CandidateHypothesis",
    "DecisionStatus",
    "MatchCardinality",
    "MatchDecision",
    "ReconciliationMetrics",
    "ReconciliationResult",
    "UnmatchedReasonCode",
    "UnmatchedRecord",
]
