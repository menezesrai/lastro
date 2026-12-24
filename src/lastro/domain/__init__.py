"""Pure-stdlib domain models, policies, errors, and executable invariants."""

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
    SafeContextValue,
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
    "MatchCardinality",
    "MatchDecision",
    "Money",
    "QuarantineRecord",
    "ReconciliationConfig",
    "ReconciliationMetrics",
    "ReconciliationResult",
    "ResourceBudgets",
    "ResourceLimitError",
    "RoundingMode",
    "SafeContextValue",
    "Side",
    "SourceProvenance",
    "TolerancePolicy",
    "UnmatchedReasonCode",
    "UnmatchedRecord",
    "verify_quarantine_invariants",
    "verify_reconciliation_invariants",
]
