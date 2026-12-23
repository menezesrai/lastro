"""Matching ports separating blocking, candidate generation, resolution, and diagnostics."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from lastro.domain._validation import require_non_empty_str
from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import (
    AmbiguousCase,
    CandidateHypothesis,
    MatchDecision,
    UnmatchedRecord,
)
from lastro.domain.records import CanonicalRecord
from lastro.security.limits import SearchBudgetTracker


@dataclass(frozen=True, slots=True)
class BlockingComponent:
    """Connected component of left and right records eligible for joint resolution."""

    component_id: str
    left_records: tuple[CanonicalRecord, ...]
    right_records: tuple[CanonicalRecord, ...]

    def __post_init__(self) -> None:
        require_non_empty_str(self.component_id, "component_id")
        if not isinstance(self.left_records, tuple):
            raise TypeError("left_records must be a tuple of CanonicalRecord")
        for rec in self.left_records:
            if not isinstance(rec, CanonicalRecord):
                raise TypeError("every item in left_records must be a CanonicalRecord")
        if not isinstance(self.right_records, tuple):
            raise TypeError("right_records must be a tuple of CanonicalRecord")
        for rec in self.right_records:
            if not isinstance(rec, CanonicalRecord):
                raise TypeError("every item in right_records must be a CanonicalRecord")

    @property
    def size(self) -> int:
        """Total number of records across both sides in this component."""
        return len(self.left_records) + len(self.right_records)


@dataclass(frozen=True, slots=True)
class ComponentResolution:
    """Resolution output for a single blocking component.

    Every record belonging to the component should be accounted for across
    `confirmed`, `ambiguous`, or `unmatched_*_ids`.
    """

    confirmed: tuple[MatchDecision, ...] = ()
    ambiguous: tuple[AmbiguousCase, ...] = ()
    unmatched_left_ids: tuple[str, ...] = ()
    unmatched_right_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.confirmed, tuple):
            raise TypeError("confirmed must be a tuple of MatchDecision")
        for decision in self.confirmed:
            if not isinstance(decision, MatchDecision):
                raise TypeError("every item in confirmed must be a MatchDecision")
        if not isinstance(self.ambiguous, tuple):
            raise TypeError("ambiguous must be a tuple of AmbiguousCase")
        for case in self.ambiguous:
            if not isinstance(case, AmbiguousCase):
                raise TypeError("every item in ambiguous must be an AmbiguousCase")
        if not isinstance(self.unmatched_left_ids, tuple):
            raise TypeError("unmatched_left_ids must be a tuple of str")
        for item in self.unmatched_left_ids:
            require_non_empty_str(item, "unmatched_left_ids element")
        if not isinstance(self.unmatched_right_ids, tuple):
            raise TypeError("unmatched_right_ids must be a tuple of str")
        for item in self.unmatched_right_ids:
            require_non_empty_str(item, "unmatched_right_ids element")


class ComponentBlocker(Protocol):
    """Port for partitioning records into independent connected components."""

    def build_components(
        self,
        left: Sequence[CanonicalRecord],
        right: Sequence[CanonicalRecord],
        config: ReconciliationConfig,
    ) -> Sequence[BlockingComponent]:
        """Partition `left` and `right` records into blocking components."""
        ...


class CandidateGenerator(Protocol):
    """Port for generating match hypotheses inside a blocking component."""

    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> Sequence[CandidateHypothesis]:
        """Emit candidate hypotheses without confirming or arbitrating them."""
        ...


class MatchResolver(Protocol):
    """Port for global resolution and ambiguity arbitration over candidate hypotheses."""

    def resolve(
        self,
        component: BlockingComponent,
        candidates: Sequence[CandidateHypothesis],
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> ComponentResolution:
        """Arbitrate candidates into confirmed matches, ambiguous cases, and unmatched IDs."""
        ...


class DiagnosticAnalyzer(Protocol):
    """Port for explaining why residual records remained unmatched."""

    def diagnose(
        self,
        unmatched_left: Sequence[CanonicalRecord],
        unmatched_right: Sequence[CanonicalRecord],
        all_left: Sequence[CanonicalRecord],
        all_right: Sequence[CanonicalRecord],
        confirmed: Sequence[MatchDecision],
        config: ReconciliationConfig,
    ) -> Sequence[UnmatchedRecord]:
        """Produce structured `UnmatchedRecord` diagnostics for residual records."""
        ...


__all__ = [
    "BlockingComponent",
    "CandidateGenerator",
    "ComponentBlocker",
    "ComponentResolution",
    "DiagnosticAnalyzer",
    "MatchResolver",
]
