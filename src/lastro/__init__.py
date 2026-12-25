"""Lastro: deterministic and auditable financial reconciliation without a shared key."""

from lastro._version import __version__
from lastro.domain.config import (
    CalendarMode,
    DateWindowPolicy,
    ReconciliationConfig,
    ResourceBudgets,
    TolerancePolicy,
)
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    AmountExplanation,
    AuditMetadata,
    CandidateHypothesis,
    DecisionStatus,
    MatchCardinality,
    MatchDecision,
    ReconciliationMetrics,
    ReconciliationResult,
    UnmatchedReasonCode,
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
from lastro.domain.invariants import (
    ComponentInvariantScope,
    verify_quarantine_invariants,
    verify_reconciliation_invariants,
)
from lastro.domain.money import (
    CurrencyCode,
    FeeCalculationOrder,
    FeeRule,
    Money,
    RoundingMode,
)
from lastro.domain.overrides import (
    ManualAcknowledgeOverride,
    ManualConfirmOverride,
    ManualDecisions,
)
from lastro.domain.records import (
    CanonicalRecord,
    QuarantineRecord,
    Side,
    SourceProvenance,
)
from lastro.engine.exact import exact_pipeline
from lastro.engine.global_pipeline import global_pipeline
from lastro.engine.pipeline import ReconciliationPipeline

__all__ = [
    "AmbiguityKind",
    "AmbiguousCase",
    "AmountExplanation",
    "AuditMetadata",
    "CalendarMode",
    "CandidateHypothesis",
    "CanonicalRecord",
    "ComponentInvariantScope",
    "ConfigurationError",
    "CurrencyCode",
    "CurrencyMismatchError",
    "DateWindowPolicy",
    "DecisionStatus",
    "FeeCalculationOrder",
    "FeeRule",
    "InputSecurityError",
    "InvariantViolationError",
    "LastroError",
    "ManualAcknowledgeOverride",
    "ManualConfirmOverride",
    "ManualDecisions",
    "MatchCardinality",
    "MatchDecision",
    "Money",
    "QuarantineRecord",
    "ReconciliationConfig",
    "ReconciliationMetrics",
    "ReconciliationPipeline",
    "ReconciliationResult",
    "ResourceBudgets",
    "ResourceLimitError",
    "RoundingMode",
    "Side",
    "SourceProvenance",
    "TolerancePolicy",
    "UnmatchedReasonCode",
    "UnmatchedRecord",
    "__version__",
    "exact_pipeline",
    "global_pipeline",
    "verify_quarantine_invariants",
    "verify_reconciliation_invariants",
]
