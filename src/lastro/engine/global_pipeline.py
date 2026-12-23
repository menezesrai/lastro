"""Compose a 1:1 candidate port with bounded batches and global arbitration."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import (
    CandidateHypothesis,
    MatchDecision,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.records import CanonicalRecord
from lastro.engine.batches import BatchCandidateGenerator
from lastro.engine.exact import _Blocker, _by_key, _duplicated
from lastro.engine.global_resolution import GlobalResolver
from lastro.engine.pairwise import (
    DEFAULT_COST_POLICY,
    PairwiseCandidateGenerator,
    PairwiseCostPolicy,
)
from lastro.engine.pipeline import _DEFAULT_ENGINE_VERSION, ReconciliationPipeline
from lastro.ports.matching import BlockingComponent, CandidateGenerator
from lastro.security.limits import SearchBudgetTracker


@dataclass(frozen=True)
class _JointGenerator:
    pairwise: CandidateGenerator | None
    policy: PairwiseCostPolicy
    trusted: bool

    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> Sequence[CandidateHypothesis]:
        generator = self.pairwise
        if generator is None:
            keys: set[str] = set()
            if self.trusted and config.enable_strong_key_fast_path:
                if not budget.consume_node(component.size):
                    return ()
                # _Blocker joins ALL occurrences of every duplicated key on
                # the full inputs, including distant dates and other currencies.
                # Thus a bilateral singleton here is globally unique this run.
                records = (*component.left_records, *component.right_records)
                keys = {
                    key
                    for key, peers in _by_key(records).items()
                    if len(peers) == 2 and not _duplicated(peers)
                }
            generator = PairwiseCandidateGenerator(
                self.policy,
                strong_keys_authoritative=self.trusted,
                strong_keys_exclude_batches=self.trusted,
                globally_unique_strong_keys=keys,
            )
        pairs = generator.generate(component, config, budget)
        if budget.is_interrupted():
            return ()
        if self.pairwise is None and self.trusted and config.enable_strong_key_fast_path:
            # Exact keyed pairs were already isolated by the blocker. A fee
            # or residual may also validate a key, but only after generation.
            keyed = [h for h in pairs if h.rule_name == "pairwise_authoritative_key"]
            if keyed:
                left = {h.left_ids[0] for h in keyed}
                right = {h.right_ids[0] for h in keyed}
                pairs = (
                    *keyed,
                    *(
                        h
                        for h in pairs
                        if h.left_ids[0] not in left and h.right_ids[0] not in right
                    ),
                )
                component = BlockingComponent(
                    component.component_id,
                    tuple(r for r in component.left_records if r.record_id not in left),
                    tuple(r for r in component.right_records if r.record_id not in right),
                )
        batches = BatchCandidateGenerator(self.policy).generate(component, config, budget)
        if budget.is_interrupted():
            return ()
        return (*pairs, *batches)


class _Diagnostics:
    def diagnose(
        self,
        unmatched_left: Sequence[CanonicalRecord],
        unmatched_right: Sequence[CanonicalRecord],
        all_left: Sequence[CanonicalRecord],
        all_right: Sequence[CanonicalRecord],
        confirmed: Sequence[MatchDecision],
        config: ReconciliationConfig,
    ) -> Sequence[UnmatchedRecord]:
        # This port does not see discarded candidates. In particular, an
        # admissible but expensive match must not be called out of tolerance.
        return tuple(
            UnmatchedRecord(
                r.record_id,
                r.side,
                UnmatchedReasonCode.UNSPECIFIED
                if peers
                else UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
                "No supported assignment after global arbitration.",
            )
            for rows, peers in ((unmatched_left, all_right), (unmatched_right, all_left))
            for r in rows
        )


def global_pipeline(
    pairwise: CandidateGenerator | None = None,
    *,
    policy: PairwiseCostPolicy | None = None,
    strong_keys_authoritative: bool = False,
    strong_keys_exclude_batches: bool = False,
    clock_ns: Callable[[], int] | None = None,
) -> ReconciliationPipeline:
    """Build a reusable pipeline for pairs and batches with one integer cost policy.

    The reference blocker joins overlapping date windows by currency and sign
    without constructing a Cartesian product. It checks key multiplicity across
    both full inputs before reserving any exact bilateral pair. Reservation
    additionally requires both source guarantees and the runtime config flag.
    Supply source guarantees here. A concrete pair generator contributes its
    policy only, never a cached key set. Custom ports are for synthetic tests.
    """
    if not all(
        isinstance(flag, bool) for flag in (strong_keys_authoritative, strong_keys_exclude_batches)
    ):
        raise TypeError("Source guarantees must be booleans")
    if isinstance(pairwise, PairwiseCandidateGenerator):
        if policy is not None and policy != pairwise.policy:
            raise ValueError("Conflicting pair and batch cost policies")
        policy = pairwise.policy
        pairwise = None
    if policy is None:
        policy = DEFAULT_COST_POLICY
    if not isinstance(policy, PairwiseCostPolicy):
        raise TypeError("policy must be a PairwiseCostPolicy")
    trusted = strong_keys_authoritative and strong_keys_exclude_batches
    source = "key" if trusted else "authoritative" if strong_keys_authoritative else "default"
    return ReconciliationPipeline(
        blocker=_Blocker(trusted),
        candidate_generator=_JointGenerator(pairwise, policy, trusted),
        resolver=GlobalResolver(strong_keys_authoritative=strong_keys_authoritative, policy=policy),
        diagnostics=_Diagnostics(),
        clock_ns=clock_ns,
        engine_version=f"{_DEFAULT_ENGINE_VERSION}+global.{source}.{policy.fingerprint()}",
    )
