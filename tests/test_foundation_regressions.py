"""Adversarial ports for the strict pipeline. Run separately on the pre-fix foundation."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date
from functools import partial

import pytest

from lastro.domain.config import ReconciliationConfig, ResourceBudgets
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    AmountExplanation,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    ReconciliationResult,
    UnmatchedRecord,
)
from lastro.domain.errors import InvariantViolationError
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine import pipeline
from lastro.ports.matching import BlockingComponent, ComponentResolution
from lastro.security.limits import SearchBudgetTracker

BRL = CurrencyCode("BRL")
USD = CurrencyCode("USD")
EXACT = AmountExplanation(BRL, 100, 100)
STRICT = ReconciliationConfig(strict_invariants=True)


def _record(record_id: str, side: Side, amount: int = 100) -> CanonicalRecord:
    return CanonicalRecord(record_id, side, Money(amount, BRL), date(2026, 1, 5))


def _pair(left: str = "a", right: str = "b") -> BlockingComponent:
    return BlockingComponent(left, (_record(left, Side.LEFT),), (_record(right, Side.RIGHT),))


def _candidate(
    left: str = "a", right: str = "b", explanation: AmountExplanation = EXACT
) -> CandidateHypothesis:
    return CandidateHypothesis(
        (left,), (right,), MatchCardinality.ONE_TO_ONE, "synthetic", 0, explanation
    )


def _confirm(hypothesis: CandidateHypothesis) -> ComponentResolution:
    return ComponentResolution(
        confirmed=(
            MatchDecision(
                decision_id=f"match-{hypothesis.left_ids[0]}",
                left_ids=hypothesis.left_ids,
                right_ids=hypothesis.right_ids,
                cardinality=hypothesis.cardinality,
                rule_name=hypothesis.rule_name,
                cost_units=hypothesis.cost_units,
                explanation=hypothesis.explanation,
            ),
        )
    )


@dataclass
class _Ports:
    """Script the generator and resolver separately so either can violate its contract."""

    components: tuple[BlockingComponent, ...]
    generated: dict[str, tuple[CandidateHypothesis, ...]]
    resolutions: dict[str, ComponentResolution]
    during_generation: Callable[[SearchBudgetTracker], None] | None = None
    during_resolution: Callable[[SearchBudgetTracker], None] | None = None

    def build_components(
        self,
        left: Sequence[CanonicalRecord],
        right: Sequence[CanonicalRecord],
        config: ReconciliationConfig,
    ) -> Sequence[BlockingComponent]:
        return self.components

    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> Sequence[CandidateHypothesis]:
        if self.during_generation:
            self.during_generation(budget)
        return self.generated[component.component_id]

    def resolve(
        self,
        component: BlockingComponent,
        candidates: Sequence[CandidateHypothesis],
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> ComponentResolution:
        if self.during_resolution:
            self.during_resolution(budget)
        return self.resolutions[component.component_id]

    def diagnose(
        self,
        unmatched_left: Sequence[CanonicalRecord],
        unmatched_right: Sequence[CanonicalRecord],
        all_left: Sequence[CanonicalRecord],
        all_right: Sequence[CanonicalRecord],
        confirmed: Sequence[MatchDecision],
        config: ReconciliationConfig,
    ) -> Sequence[UnmatchedRecord]:
        assert not unmatched_left and not unmatched_right
        return ()

    def run(self, config: ReconciliationConfig = STRICT) -> ReconciliationResult:
        engine = pipeline.ReconciliationPipeline(
            blocker=self, candidate_generator=self, resolver=self, diagnostics=self
        )
        return engine.run(
            tuple(r for c in self.components for r in c.left_records),
            tuple(r for c in self.components for r in c.right_records),
            config,
        )


def test_resolver_cannot_confirm_without_generated_hypothesis() -> None:
    ports = _Ports((_pair(),), {"a": ()}, {"a": _confirm(_candidate())})
    with pytest.raises(InvariantViolationError):
        ports.run()


def test_resolver_cannot_swap_equal_amounts_across_components() -> None:
    ports = _Ports(
        (_pair("a", "b"), _pair("c", "d")),
        {"a": (_candidate("a", "b"),), "c": (_candidate("c", "d"),)},
        {"a": _confirm(_candidate("a", "d")), "c": _confirm(_candidate("c", "b"))},
    )
    with pytest.raises(InvariantViolationError):
        ports.run()


@pytest.mark.parametrize("stage", ["generation", "resolution"])
@pytest.mark.parametrize("limit", ["nodes", "oversized-step", "deadline"])
def test_partial_search_requires_review(
    monkeypatch: pytest.MonkeyPatch, stage: str, limit: str
) -> None:
    now_ns = 0
    monkeypatch.setattr(
        pipeline, "SearchBudgetTracker", partial(SearchBudgetTracker, clock_ns=lambda: now_ns)
    )
    config = ReconciliationConfig(
        strict_invariants=True,
        budgets=ResourceBudgets(
            max_search_nodes=1 if limit == "nodes" else 2, component_timeout_ms=1
        ),
    )

    def interrupt(budget: SearchBudgetTracker) -> None:
        nonlocal now_ns
        assert budget.consume_node() is True
        if limit == "nodes":
            assert budget.consume_node() is False
        elif limit == "oversized-step":
            # A rejected step can leave the visited count strictly below the cap.
            assert budget.consume_node(2) is False
        else:
            now_ns = 1_000_001
            assert budget.is_time_exceeded()

    candidate = _candidate()
    ports = _Ports((_pair(),), {"a": (candidate,)}, {"a": _confirm(candidate)})
    if stage == "generation":
        ports.during_generation = interrupt
    else:
        ports.during_resolution = interrupt

    result = ports.run(config)
    assert result.confirmed == ()
    assert result.unmatched == ()
    (case,) = result.ambiguous
    assert case.kind is AmbiguityKind.SEARCH_BUDGET_EXCEEDED
    assert (case.left_ids, case.right_ids) == (("a",), ("b",))
    assert result.metrics.budget_exceeded_cases == 1


@pytest.mark.parametrize(
    ("right_amount", "explanation"),
    [
        (100, AmountExplanation(USD, 999, 999)),
        (100, AmountExplanation(USD, 100, 100)),
        (100, AmountExplanation(BRL, 999, 999)),
        (99, AmountExplanation(BRL, 100, 99, fee_minor=1)),
    ],
    ids=["currency-and-totals", "currency", "totals", "unconfigured-fee"],
)
def test_ambiguous_alternative_must_explain_actual_records(
    right_amount: int, explanation: AmountExplanation
) -> None:
    component = BlockingComponent(
        "a",
        (_record("a", Side.LEFT),),
        (_record("b", Side.RIGHT), _record("d", Side.RIGHT, right_amount)),
    )
    alternatives = (_candidate(), _candidate("a", "d", explanation))
    case = AmbiguousCase(
        "tie", AmbiguityKind.TIE_WITHIN_EPSILON, ("a",), ("b", "d"), alternatives, "Equal cost"
    )
    ports = _Ports((component,), {"a": alternatives}, {"a": ComponentResolution(ambiguous=(case,))})
    with pytest.raises(InvariantViolationError):
        ports.run()


def test_balanced_fee_requires_a_configured_rule() -> None:
    component = BlockingComponent("a", (_record("a", Side.LEFT),), (_record("b", Side.RIGHT, 99),))
    candidate = _candidate(explanation=AmountExplanation(BRL, 100, 99, fee_minor=1))
    ports = _Ports((component,), {"a": (candidate,)}, {"a": _confirm(candidate)})
    with pytest.raises(InvariantViolationError):
        ports.run(ReconciliationConfig(strict_invariants=True, fee_rules=()))


def test_duplicate_id_does_not_leak_into_error() -> None:
    identifier = "synthetic@example.invalid"
    duplicate = _record(identifier, Side.LEFT)
    ports = _Ports((BlockingComponent("duplicate", (duplicate, duplicate), ()),), {}, {})
    with pytest.raises(InvariantViolationError) as caught:
        ports.run()
    error = caught.value
    assert error.code == "DUPLICATE_INPUT_RECORD_ID"
    assert identifier not in repr(error.safe_context)
    assert identifier not in str(error)
    assert identifier not in repr(error)
