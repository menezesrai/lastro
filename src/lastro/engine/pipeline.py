"""Deterministic reconciliation pipeline orchestrating ports and runtime invariants."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Sequence
from typing import Protocol, runtime_checkable

from lastro._version import __version__
from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    CandidateHypothesis,
    MatchDecision,
    ReconciliationMetrics,
    ReconciliationResult,
    UnmatchedRecord,
)
from lastro.domain.errors import (
    InvariantViolationError,
    ResourceLimitError,
    fingerprint_identifier,
)
from lastro.domain.invariants import (
    ComponentInvariantScope,
    verify_quarantine_invariants,
    verify_reconciliation_invariants,
)
from lastro.domain.overrides import ManualDecisions
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side
from lastro.engine.audit import SCHEMA_VERSION, build_audit_metadata
from lastro.engine.manual_overrides import resolve_manual_decisions
from lastro.ports.matching import (
    BlockingComponent,
    CandidateGenerator,
    ComponentBlocker,
    ComponentResolution,
    DiagnosticAnalyzer,
    MatchResolver,
)
from lastro.security.limits import SearchBudgetTracker

_DEFAULT_ENGINE_VERSION = __version__


def _stable_case_id(prefix: str, left_ids: tuple[str, ...], right_ids: tuple[str, ...]) -> str:
    payload = json.dumps(
        {"left": left_ids, "prefix": prefix, "right": right_ids},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:16]
    return f"{prefix}-{digest}"


def _canonicalize_component(component: BlockingComponent) -> BlockingComponent:
    sorted_left = tuple(sorted(component.left_records, key=lambda r: r.record_id))
    sorted_right = tuple(sorted(component.right_records, key=lambda r: r.record_id))
    return BlockingComponent(
        component_id=component.component_id,
        left_records=sorted_left,
        right_records=sorted_right,
    )


def _component_sort_key(
    component: BlockingComponent,
) -> tuple[tuple[str, ...], tuple[str, ...], str]:
    return (
        tuple(r.record_id for r in component.left_records),
        tuple(r.record_id for r in component.right_records),
        component.component_id,
    )


def _hypothesis_sort_key(
    hypothesis: CandidateHypothesis,
) -> tuple[
    int,
    str,
    str,
    tuple[str, ...],
    tuple[str, ...],
    str,
    int,
    int,
    int,
    int,
    int,
    str,
    tuple[str, ...],
]:
    exp = hypothesis.explanation
    return (
        hypothesis.cost_units,
        hypothesis.cardinality.value,
        hypothesis.rule_name,
        hypothesis.left_ids,
        hypothesis.right_ids,
        exp.currency.code,
        exp.left_total_minor,
        exp.right_total_minor,
        exp.fee_minor,
        exp.adjustment_minor,
        exp.residual_minor,
        exp.fee_rule_name or "",
        hypothesis.evidence,
    )


def _validate_and_sort_inputs(
    records: Sequence[CanonicalRecord],
    expected_side: Side,
) -> tuple[tuple[CanonicalRecord, ...], dict[str, CanonicalRecord]]:
    indexed: dict[str, CanonicalRecord] = {}
    for record in records:
        if record.side is not expected_side:
            raise InvariantViolationError(
                "Input record belongs to the wrong reconciliation side",
                code="INPUT_SIDE_MISMATCH",
                safe_context={
                    "expected_side": expected_side.value,
                    "actual_side": record.side.value,
                    "record_fingerprint": fingerprint_identifier(record.record_id),
                },
            )
        if record.record_id in indexed:
            raise InvariantViolationError(
                "Duplicate record_id detected in pipeline input",
                code="DUPLICATE_INPUT_RECORD_ID",
                safe_context={
                    "side": expected_side.value,
                    "record_fingerprint": fingerprint_identifier(record.record_id),
                },
            )
        indexed[record.record_id] = record

    sorted_records = tuple(sorted(records, key=lambda r: r.record_id))
    return sorted_records, indexed


def _build_budget_exceeded_case(
    component: BlockingComponent,
    reason: str,
) -> AmbiguousCase:
    left_ids = tuple(r.record_id for r in component.left_records)
    right_ids = tuple(r.record_id for r in component.right_records)
    return AmbiguousCase(
        case_id=_stable_case_id("budget", left_ids, right_ids),
        kind=AmbiguityKind.SEARCH_BUDGET_EXCEEDED,
        left_ids=left_ids,
        right_ids=right_ids,
        hypotheses=(),
        reason=reason,
    )


def _interruption_reason_text(budget: SearchBudgetTracker, stage: str) -> str:
    cause = budget.interruption_reason()
    if cause == "timeout":
        return f"Component {stage} interrupted: monotonic timeout budget exceeded"
    return f"Component {stage} interrupted: search node budget exceeded"


def _validate_component_membership(
    component: BlockingComponent,
    comp_idx: int,
    left_by_id: dict[str, CanonicalRecord],
    right_by_id: dict[str, CanonicalRecord],
    covered_left_ids: set[str],
    covered_right_ids: set[str],
) -> tuple[frozenset[str], frozenset[str]]:
    comp_left_ids: set[str] = set()
    for rec in component.left_records:
        if rec.side is not Side.LEFT:
            raise InvariantViolationError(
                "Blocking component contains record with wrong side",
                code="INPUT_SIDE_MISMATCH",
                safe_context={
                    "component_index": comp_idx,
                    "expected_side": Side.LEFT.value,
                    "actual_side": rec.side.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        expected = left_by_id.get(rec.record_id)
        if expected is None:
            raise InvariantViolationError(
                "Blocking component references unknown left record_id",
                code="PHANTOM_RECORD_ID",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.LEFT.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        if rec != expected:
            raise InvariantViolationError(
                "Blocking component altered an input left record",
                code="COMPONENT_RECORD_MISMATCH",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.LEFT.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        if rec.record_id in comp_left_ids:
            raise InvariantViolationError(
                "Duplicate left record_id inside blocking component",
                code="DUPLICATE_ID_IN_COMPONENT",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.LEFT.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        if rec.record_id in covered_left_ids:
            raise InvariantViolationError(
                "Left record appears in multiple blocking components",
                code="COMPONENT_RECORD_OVERLAP",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.LEFT.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        comp_left_ids.add(rec.record_id)
        covered_left_ids.add(rec.record_id)

    comp_right_ids: set[str] = set()
    for rec in component.right_records:
        if rec.side is not Side.RIGHT:
            raise InvariantViolationError(
                "Blocking component contains record with wrong side",
                code="INPUT_SIDE_MISMATCH",
                safe_context={
                    "component_index": comp_idx,
                    "expected_side": Side.RIGHT.value,
                    "actual_side": rec.side.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        expected = right_by_id.get(rec.record_id)
        if expected is None:
            raise InvariantViolationError(
                "Blocking component references unknown right record_id",
                code="PHANTOM_RECORD_ID",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.RIGHT.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        if rec != expected:
            raise InvariantViolationError(
                "Blocking component altered an input right record",
                code="COMPONENT_RECORD_MISMATCH",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.RIGHT.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        if rec.record_id in comp_right_ids:
            raise InvariantViolationError(
                "Duplicate right record_id inside blocking component",
                code="DUPLICATE_ID_IN_COMPONENT",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.RIGHT.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        if rec.record_id in covered_right_ids:
            raise InvariantViolationError(
                "Right record appears in multiple blocking components",
                code="COMPONENT_RECORD_OVERLAP",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.RIGHT.value,
                    "record_fingerprint": fingerprint_identifier(rec.record_id),
                },
            )
        comp_right_ids.add(rec.record_id)
        covered_right_ids.add(rec.record_id)

    return frozenset(comp_left_ids), frozenset(comp_right_ids)


def _validate_candidates_in_component(
    candidates: Sequence[CandidateHypothesis],
    comp_idx: int,
    comp_left_ids: frozenset[str],
    comp_right_ids: frozenset[str],
    left_by_id: dict[str, CanonicalRecord],
    right_by_id: dict[str, CanonicalRecord],
) -> None:
    for candidate in candidates:
        for left_id in candidate.left_ids:
            if left_id not in left_by_id:
                raise InvariantViolationError(
                    "Candidate hypothesis references unknown left record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        "component_index": comp_idx,
                        "side": Side.LEFT.value,
                        "record_fingerprint": fingerprint_identifier(left_id),
                    },
                )
            if left_id not in comp_left_ids:
                raise InvariantViolationError(
                    "Candidate hypothesis references left record outside component",
                    code="CANDIDATE_OUTSIDE_COMPONENT",
                    safe_context={"component_index": comp_idx, "side": Side.LEFT.value},
                )
        for right_id in candidate.right_ids:
            if right_id not in right_by_id:
                raise InvariantViolationError(
                    "Candidate hypothesis references unknown right record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        "component_index": comp_idx,
                        "side": Side.RIGHT.value,
                        "record_fingerprint": fingerprint_identifier(right_id),
                    },
                )
            if right_id not in comp_right_ids:
                raise InvariantViolationError(
                    "Candidate hypothesis references right record outside component",
                    code="CANDIDATE_OUTSIDE_COMPONENT",
                    safe_context={"component_index": comp_idx, "side": Side.RIGHT.value},
                )


def _validate_resolution_in_component(
    resolution: ComponentResolution,
    comp_idx: int,
    comp_left_ids: frozenset[str],
    comp_right_ids: frozenset[str],
    left_by_id: dict[str, CanonicalRecord],
    right_by_id: dict[str, CanonicalRecord],
) -> None:
    for decision in resolution.confirmed:
        decision_fp = fingerprint_identifier(decision.decision_id)
        for left_id in decision.left_ids:
            if left_id not in left_by_id:
                raise InvariantViolationError(
                    "Confirmed decision references unknown left record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        "decision_fingerprint": decision_fp,
                        "component_index": comp_idx,
                        "side": Side.LEFT.value,
                        "record_fingerprint": fingerprint_identifier(left_id),
                    },
                )
            if left_id not in comp_left_ids:
                raise InvariantViolationError(
                    "Confirmed decision references left record outside its component",
                    code="CROSS_COMPONENT_DECISION",
                    safe_context={
                        "decision_fingerprint": decision_fp,
                        "component_index": comp_idx,
                        "side": Side.LEFT.value,
                    },
                )
        for right_id in decision.right_ids:
            if right_id not in right_by_id:
                raise InvariantViolationError(
                    "Confirmed decision references unknown right record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        "decision_fingerprint": decision_fp,
                        "component_index": comp_idx,
                        "side": Side.RIGHT.value,
                        "record_fingerprint": fingerprint_identifier(right_id),
                    },
                )
            if right_id not in comp_right_ids:
                raise InvariantViolationError(
                    "Confirmed decision references right record outside its component",
                    code="CROSS_COMPONENT_DECISION",
                    safe_context={
                        "decision_fingerprint": decision_fp,
                        "component_index": comp_idx,
                        "side": Side.RIGHT.value,
                    },
                )

    has_budget_exceeded_case = False
    for case in resolution.ambiguous:
        case_fp = fingerprint_identifier(case.case_id)
        if case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED:
            has_budget_exceeded_case = True
        for left_id in case.left_ids:
            if left_id not in left_by_id:
                raise InvariantViolationError(
                    "Ambiguous case references unknown left record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        "case_fingerprint": case_fp,
                        "component_index": comp_idx,
                        "side": Side.LEFT.value,
                        "record_fingerprint": fingerprint_identifier(left_id),
                    },
                )
            if left_id not in comp_left_ids:
                raise InvariantViolationError(
                    "Ambiguous case references left record outside its component",
                    code="CROSS_COMPONENT_AMBIGUOUS_CASE",
                    safe_context={
                        "case_fingerprint": case_fp,
                        "component_index": comp_idx,
                        "side": Side.LEFT.value,
                    },
                )
        for right_id in case.right_ids:
            if right_id not in right_by_id:
                raise InvariantViolationError(
                    "Ambiguous case references unknown right record_id",
                    code="PHANTOM_RECORD_ID",
                    safe_context={
                        "case_fingerprint": case_fp,
                        "component_index": comp_idx,
                        "side": Side.RIGHT.value,
                        "record_fingerprint": fingerprint_identifier(right_id),
                    },
                )
            if right_id not in comp_right_ids:
                raise InvariantViolationError(
                    "Ambiguous case references right record outside its component",
                    code="CROSS_COMPONENT_AMBIGUOUS_CASE",
                    safe_context={
                        "case_fingerprint": case_fp,
                        "component_index": comp_idx,
                        "side": Side.RIGHT.value,
                    },
                )

    if has_budget_exceeded_case and resolution.confirmed:
        raise InvariantViolationError(
            "Confirmed decision is prohibited for a component with SEARCH_BUDGET_EXCEEDED",
            code="CONFIRMED_WITH_SEARCH_BUDGET_EXCEEDED",
            safe_context={"component_index": comp_idx},
        )

    for left_id in resolution.unmatched_left_ids:
        if left_id not in left_by_id:
            raise InvariantViolationError(
                "Resolver returned unknown unmatched left record_id",
                code="PHANTOM_RECORD_ID",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.LEFT.value,
                    "record_fingerprint": fingerprint_identifier(left_id),
                },
            )
        if left_id not in comp_left_ids:
            raise InvariantViolationError(
                "Resolver returned unmatched left record outside its component",
                code="CROSS_COMPONENT_UNMATCHED",
                safe_context={"component_index": comp_idx, "side": Side.LEFT.value},
            )

    for right_id in resolution.unmatched_right_ids:
        if right_id not in right_by_id:
            raise InvariantViolationError(
                "Resolver returned unknown unmatched right record_id",
                code="PHANTOM_RECORD_ID",
                safe_context={
                    "component_index": comp_idx,
                    "side": Side.RIGHT.value,
                    "record_fingerprint": fingerprint_identifier(right_id),
                },
            )
        if right_id not in comp_right_ids:
            raise InvariantViolationError(
                "Resolver returned unmatched right record outside its component",
                code="CROSS_COMPONENT_UNMATCHED",
                safe_context={"component_index": comp_idx, "side": Side.RIGHT.value},
            )


def _compute_metrics(
    *,
    left_total: int,
    right_total: int,
    confirmed: tuple[MatchDecision, ...],
    ambiguous: tuple[AmbiguousCase, ...],
    unmatched: tuple[UnmatchedRecord, ...],
    quarantined: tuple[QuarantineRecord, ...],
) -> ReconciliationMetrics:
    confirmed_left = {rid for d in confirmed for rid in d.left_ids}
    confirmed_right = {rid for d in confirmed for rid in d.right_ids}
    ambiguous_left = {rid for c in ambiguous for rid in c.left_ids}
    ambiguous_right = {rid for c in ambiguous for rid in c.right_ids}
    unmatched_left = {u.record_id for u in unmatched if u.side is Side.LEFT}
    unmatched_right = {u.record_id for u in unmatched if u.side is Side.RIGHT}
    budget_exceeded_cases = sum(
        1 for case in ambiguous if case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
    )

    return ReconciliationMetrics(
        left_total=left_total,
        right_total=right_total,
        left_confirmed=len(confirmed_left),
        right_confirmed=len(confirmed_right),
        left_ambiguous=len(ambiguous_left),
        right_ambiguous=len(ambiguous_right),
        left_unmatched=len(unmatched_left),
        right_unmatched=len(unmatched_right),
        quarantined_total=len(quarantined),
        confirmed_groups=len(confirmed),
        ambiguous_cases=len(ambiguous),
        budget_exceeded_cases=budget_exceeded_cases,
    )


@runtime_checkable
class _UsesCandidates(Protocol):
    """Optional run-local evidence for diagnostics, without retaining a previous run."""

    def with_candidates(self, candidates: Iterable[CandidateHypothesis]) -> DiagnosticAnalyzer: ...


class ReconciliationPipeline:
    """Deterministic orchestration pipeline enforcing budgets and runtime invariants."""

    def __init__(
        self,
        *,
        blocker: ComponentBlocker,
        candidate_generator: CandidateGenerator,
        resolver: MatchResolver,
        diagnostics: DiagnosticAnalyzer,
        engine_version: str = _DEFAULT_ENGINE_VERSION,
        schema_version: str = SCHEMA_VERSION,
        clock_ns: Callable[[], int] | None = None,
    ) -> None:
        self._blocker = blocker
        self._candidate_generator = candidate_generator
        self._resolver = resolver
        self._diagnostics = diagnostics
        self._engine_version = engine_version
        self._schema_version = schema_version
        self._clock_ns = clock_ns

    @property
    def engine_version(self) -> str:
        """Version identifier stamped onto audit metadata for runs of this pipeline."""
        return self._engine_version

    def run(
        self,
        left: Sequence[CanonicalRecord],
        right: Sequence[CanonicalRecord],
        config: ReconciliationConfig,
        *,
        quarantined: Sequence[QuarantineRecord] = (),
        left_source_sha256: str | None = None,
        right_source_sha256: str | None = None,
        manual_decisions: ManualDecisions | None = None,
    ) -> ReconciliationResult:
        """Execute Blocking -> Candidate Generation -> Resolution -> Diagnostics -> Invariants."""
        sorted_left, left_by_id = _validate_and_sort_inputs(left, Side.LEFT)
        sorted_right, right_by_id = _validate_and_sort_inputs(right, Side.RIGHT)
        verify_quarantine_invariants(sorted_left, sorted_right, quarantined)

        manual_confirmed: tuple[MatchDecision, ...] = ()
        manual_unmatched: tuple[UnmatchedRecord, ...] = ()
        if manual_decisions is not None:
            resolved_manual = resolve_manual_decisions(
                left_by_id,
                right_by_id,
                quarantined,
                config,
                manual_decisions,
            )
            manual_confirmed = resolved_manual.confirmed
            manual_unmatched = resolved_manual.unmatched
            remaining_left = tuple(
                rec for rec in sorted_left if rec.record_id not in resolved_manual.consumed_left_ids
            )
            remaining_right = tuple(
                rec
                for rec in sorted_right
                if rec.record_id not in resolved_manual.consumed_right_ids
            )
            remaining_left_by_id = {rec.record_id: rec for rec in remaining_left}
            remaining_right_by_id = {rec.record_id: rec for rec in remaining_right}
        else:
            remaining_left = sorted_left
            remaining_right = sorted_right
            remaining_left_by_id = left_by_id
            remaining_right_by_id = right_by_id

        raw_components = self._blocker.build_components(remaining_left, remaining_right, config)
        canonical_components = sorted(
            (_canonicalize_component(comp) for comp in raw_components),
            key=_component_sort_key,
        )

        confirmed_list: list[MatchDecision] = list(manual_confirmed)
        ambiguous_list: list[AmbiguousCase] = []
        covered_left_ids: set[str] = set()
        covered_right_ids: set[str] = set()
        residual_left_records: list[CanonicalRecord] = []
        residual_right_records: list[CanonicalRecord] = []
        component_scopes: list[ComponentInvariantScope] = []

        for comp_idx, component in enumerate(canonical_components):
            comp_left_ids, comp_right_ids = _validate_component_membership(
                component,
                comp_idx,
                remaining_left_by_id,
                remaining_right_by_id,
                covered_left_ids,
                covered_right_ids,
            )

            if component.size > config.budgets.max_component_size:
                ambiguous_list.append(
                    _build_budget_exceeded_case(
                        component,
                        reason=(
                            f"Component size {component.size} exceeds "
                            f"max_component_size ({config.budgets.max_component_size})"
                        ),
                    )
                )
                component_scopes.append(
                    ComponentInvariantScope(
                        left_ids=comp_left_ids,
                        right_ids=comp_right_ids,
                        candidates=(),
                        search_interrupted=True,
                    )
                )
                continue

            if self._clock_ns is None:
                budget = SearchBudgetTracker(
                    max_nodes=config.budgets.max_search_nodes,
                    timeout_ms=config.budgets.component_timeout_ms,
                )
            else:
                budget = SearchBudgetTracker(
                    max_nodes=config.budgets.max_search_nodes,
                    timeout_ms=config.budgets.component_timeout_ms,
                    clock_ns=self._clock_ns,
                )

            if budget.is_interrupted():
                ambiguous_list.append(
                    _build_budget_exceeded_case(
                        component,
                        reason=_interruption_reason_text(budget, "candidate generation"),
                    )
                )
                component_scopes.append(
                    ComponentInvariantScope(
                        left_ids=comp_left_ids,
                        right_ids=comp_right_ids,
                        candidates=(),
                        search_interrupted=True,
                    )
                )
                continue

            try:
                raw_candidates = self._candidate_generator.generate(component, config, budget)
            except ResourceLimitError:
                ambiguous_list.append(
                    _build_budget_exceeded_case(
                        component,
                        reason="Component candidate generation exceeded configured search budget",
                    )
                )
                component_scopes.append(
                    ComponentInvariantScope(
                        left_ids=comp_left_ids,
                        right_ids=comp_right_ids,
                        candidates=(),
                        search_interrupted=True,
                    )
                )
                continue

            if budget.is_interrupted():
                ambiguous_list.append(
                    _build_budget_exceeded_case(
                        component,
                        reason=_interruption_reason_text(budget, "candidate generation"),
                    )
                )
                component_scopes.append(
                    ComponentInvariantScope(
                        left_ids=comp_left_ids,
                        right_ids=comp_right_ids,
                        candidates=(),
                        search_interrupted=True,
                    )
                )
                continue

            sorted_candidates = tuple(sorted(raw_candidates, key=_hypothesis_sort_key))
            _validate_candidates_in_component(
                sorted_candidates,
                comp_idx,
                comp_left_ids,
                comp_right_ids,
                remaining_left_by_id,
                remaining_right_by_id,
            )

            if budget.is_interrupted():
                ambiguous_list.append(
                    _build_budget_exceeded_case(
                        component,
                        reason=_interruption_reason_text(budget, "resolution"),
                    )
                )
                component_scopes.append(
                    ComponentInvariantScope(
                        left_ids=comp_left_ids,
                        right_ids=comp_right_ids,
                        candidates=(),
                        search_interrupted=True,
                    )
                )
                continue

            try:
                resolution = self._resolver.resolve(component, sorted_candidates, config, budget)
            except ResourceLimitError:
                ambiguous_list.append(
                    _build_budget_exceeded_case(
                        component,
                        reason="Component resolution exceeded configured search budget",
                    )
                )
                component_scopes.append(
                    ComponentInvariantScope(
                        left_ids=comp_left_ids,
                        right_ids=comp_right_ids,
                        candidates=(),
                        search_interrupted=True,
                    )
                )
                continue

            if budget.is_interrupted():
                ambiguous_list.append(
                    _build_budget_exceeded_case(
                        component,
                        reason=_interruption_reason_text(budget, "resolution"),
                    )
                )
                component_scopes.append(
                    ComponentInvariantScope(
                        left_ids=comp_left_ids,
                        right_ids=comp_right_ids,
                        candidates=(),
                        search_interrupted=True,
                    )
                )
                continue

            _validate_resolution_in_component(
                resolution,
                comp_idx,
                comp_left_ids,
                comp_right_ids,
                remaining_left_by_id,
                remaining_right_by_id,
            )

            component_scopes.append(
                ComponentInvariantScope(
                    left_ids=comp_left_ids,
                    right_ids=comp_right_ids,
                    candidates=sorted_candidates,
                    search_interrupted=False,
                )
            )
            confirmed_list.extend(resolution.confirmed)
            ambiguous_list.extend(resolution.ambiguous)
            residual_left_records.extend(
                remaining_left_by_id[lid] for lid in resolution.unmatched_left_ids
            )
            residual_right_records.extend(
                remaining_right_by_id[rid] for rid in resolution.unmatched_right_ids
            )

        isolated_left = [rec for rec in remaining_left if rec.record_id not in covered_left_ids]
        isolated_right = [rec for rec in remaining_right if rec.record_id not in covered_right_ids]

        unmatched_left_input = tuple(
            sorted([*isolated_left, *residual_left_records], key=lambda r: r.record_id)
        )
        unmatched_right_input = tuple(
            sorted([*isolated_right, *residual_right_records], key=lambda r: r.record_id)
        )

        confirmed_sorted = tuple(
            sorted(confirmed_list, key=lambda d: (d.left_ids, d.right_ids, d.decision_id))
        )
        ambiguous_sorted = tuple(
            sorted(ambiguous_list, key=lambda c: (c.left_ids, c.right_ids, c.case_id))
        )

        diagnostics = self._diagnostics
        if (unmatched_left_input or unmatched_right_input) and isinstance(
            diagnostics, _UsesCandidates
        ):
            diagnostics = diagnostics.with_candidates(
                h for scope in component_scopes for h in scope.candidates
            )
        raw_unmatched = diagnostics.diagnose(
            unmatched_left_input,
            unmatched_right_input,
            sorted_left,
            sorted_right,
            confirmed_sorted,
            config,
        )
        unmatched_sorted = tuple(
            sorted([*manual_unmatched, *raw_unmatched], key=lambda u: (u.side.value, u.record_id))
        )
        quarantined_sorted = tuple(
            sorted(
                quarantined,
                key=lambda q: (
                    q.side.value,
                    q.source_name,
                    q.row_number,
                    q.error_code,
                    q.record_id or "",
                    q.raw_fingerprint_sha256,
                ),
            )
        )

        audit = build_audit_metadata(
            engine_version=self._engine_version,
            schema_version=self._schema_version,
            config=config,
            left=sorted_left,
            right=sorted_right,
            left_source_sha256=left_source_sha256,
            right_source_sha256=right_source_sha256,
            manual_decisions=manual_decisions,
        )
        metrics = _compute_metrics(
            left_total=len(sorted_left),
            right_total=len(sorted_right),
            confirmed=confirmed_sorted,
            ambiguous=ambiguous_sorted,
            unmatched=unmatched_sorted,
            quarantined=quarantined_sorted,
        )
        result = ReconciliationResult(
            audit=audit,
            confirmed=confirmed_sorted,
            ambiguous=ambiguous_sorted,
            unmatched=unmatched_sorted,
            quarantined=quarantined_sorted,
            metrics=metrics,
        )

        if config.strict_invariants:
            verify_reconciliation_invariants(
                sorted_left,
                sorted_right,
                result,
                config,
                component_scopes=tuple(component_scopes),
                manual_decisions=manual_decisions,
            )

        return result


__all__ = ["ReconciliationPipeline"]
