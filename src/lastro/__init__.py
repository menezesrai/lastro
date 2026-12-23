"""Lastro: deterministic and auditable financial reconciliation without a shared key."""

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
    AdapterNotImplementedError,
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
from lastro.domain.records import (
    CanonicalRecord,
    QuarantineRecord,
    Side,
    SourceProvenance,
)
from lastro.engine.pipeline import ReconciliationPipeline

__version__ = "0.1.0.dev0"

__all__ = [
    "AdapterNotImplementedError",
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
    "verify_quarantine_invariants",
    "verify_reconciliation_invariants",
]
