"""Deterministic 1:1 pairwise candidate generation with integer cost and fee rules."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import Counter
from collections.abc import Collection
from dataclasses import dataclass

from lastro.domain._validation import require_non_empty_str, require_strict_int
from lastro.domain.config import DateWindowPolicy, ReconciliationConfig
from lastro.domain.decisions import (
    AmountExplanation,
    CandidateHypothesis,
    MatchCardinality,
)
from lastro.domain.money import FeeRule, RoundingMode
from lastro.domain.records import CanonicalRecord
from lastro.ports.matching import BlockingComponent
from lastro.security.limits import SearchBudgetTracker

_DESCRIPTION_MISMATCH_SCALE = 1_000
_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)

_HypothesisDedupKey = tuple[
    tuple[str, ...],
    tuple[str, ...],
    MatchCardinality,
    AmountExplanation,
]


@dataclass(frozen=True, slots=True)
class PairwiseCostPolicy:
    """Immutable integer-only cost weights and eligibility cap for 1:1 candidate pairs."""

    unmatched_record_cost: int = 10_000
    residual_weight: int = 100
    date_day_weight: int = 10
    fee_rule_penalty: int = 5
    description_mismatch_weight: int = 0
    strong_key_authoritative_cost: int = 0
    max_pair_cost: int | None = None

    def __post_init__(self) -> None:
        require_strict_int(
            self.unmatched_record_cost,
            "unmatched_record_cost",
            minimum=0,
            use_config_error=True,
        )
        require_strict_int(
            self.residual_weight,
            "residual_weight",
            minimum=0,
            use_config_error=True,
        )
        require_strict_int(
            self.date_day_weight,
            "date_day_weight",
            minimum=0,
            use_config_error=True,
        )
        require_strict_int(
            self.fee_rule_penalty,
            "fee_rule_penalty",
            minimum=0,
            use_config_error=True,
        )
        require_strict_int(
            self.description_mismatch_weight,
            "description_mismatch_weight",
            minimum=0,
            use_config_error=True,
        )
        require_strict_int(
            self.strong_key_authoritative_cost,
            "strong_key_authoritative_cost",
            minimum=0,
            use_config_error=True,
        )
        if self.max_pair_cost is not None:
            require_strict_int(
                self.max_pair_cost,
                "max_pair_cost",
                minimum=0,
                use_config_error=True,
            )

    def effective_max_pair_cost(self, config: ReconciliationConfig) -> int:
        """Return the inclusive integer cost ceiling for emitting a 1:1 hypothesis."""
        if not isinstance(config, ReconciliationConfig):
            raise TypeError(f"config must be ReconciliationConfig, got {type(config).__name__}")
        if self.max_pair_cost is not None:
            return self.max_pair_cost
        return (2 * self.unmatched_record_cost) + config.tolerance.tie_epsilon

    def to_canonical_dict(self) -> dict[str, int | None]:
        """Return a deterministic JSON-serializable representation of this policy."""
        return {
            "date_day_weight": self.date_day_weight,
            "description_mismatch_weight": self.description_mismatch_weight,
            "fee_rule_penalty": self.fee_rule_penalty,
            "max_pair_cost": self.max_pair_cost,
            "residual_weight": self.residual_weight,
            "strong_key_authoritative_cost": self.strong_key_authoritative_cost,
            "unmatched_record_cost": self.unmatched_record_cost,
        }

    def fingerprint(self) -> str:
        """Return the SHA-256 hex digest of the canonical JSON policy parameters."""
        encoded = json.dumps(
            self.to_canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


DEFAULT_COST_POLICY = PairwiseCostPolicy()


def _day(rec: CanonicalRecord, window: DateWindowPolicy) -> int:
    """Map booking_date to a monotonic integer day index honoring calendar mode and holidays."""
    return window.day_ordinal(rec.booking_date)


def _day_delta(left: CanonicalRecord, right: CanonicalRecord, window: DateWindowPolicy) -> int:
    return window.day_distance(left.booking_date, right.booking_date)


def _sign(amount_minor: int) -> int:
    return (amount_minor > 0) - (amount_minor < 0)


def _signed_rule_fee(rule: FeeRule, amount_minor: int, rounding: RoundingMode) -> int:
    if amount_minor >= 0:
        return rule.compute_fee_minor(amount_minor, rounding)
    return -rule.compute_fee_minor(-amount_minor, rounding)


def _description_tokens(text: str) -> frozenset[str]:
    if not text:
        return frozenset()
    decomposed = unicodedata.normalize("NFD", unicodedata.normalize("NFKC", text))
    folded = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return frozenset(_TOKEN_RE.findall(folded.casefold()))


def _record_tokens(record: CanonicalRecord) -> frozenset[str]:
    """Extract normalized alphanumeric tokens from description and optional counterparty."""
    tokens = _description_tokens(record.description_normalized)
    if record.counterparty:
        tokens = tokens | _description_tokens(record.counterparty)
    return tokens


def description_mismatch_score(
    left_tokens: frozenset[str],
    right_tokens: frozenset[str],
) -> int:
    """Return integer token dissimilarity in 0..1000 using exact integer Jaccard distance."""
    if not left_tokens and not right_tokens:
        return 0
    if not left_tokens or not right_tokens:
        return _DESCRIPTION_MISMATCH_SCALE
    union_size = len(left_tokens | right_tokens)
    inter_size = len(left_tokens & right_tokens)
    return _DESCRIPTION_MISMATCH_SCALE - (_DESCRIPTION_MISMATCH_SCALE * inter_size) // union_size


def _description_mismatch_cost(
    left: CanonicalRecord,
    right: CanonicalRecord,
    weight: int,
) -> int:
    if weight == 0:
        return 0
    score = description_mismatch_score(_record_tokens(left), _record_tokens(right))
    return (score * weight) // _DESCRIPTION_MISMATCH_SCALE


def _freeze_unique_strong_keys(
    globally_unique_strong_keys: Collection[str] | None,
) -> frozenset[str] | None:
    if globally_unique_strong_keys is None:
        return None
    if isinstance(globally_unique_strong_keys, (str, bytes, bytearray)) or not isinstance(
        globally_unique_strong_keys, Collection
    ):
        raise TypeError("globally_unique_strong_keys must be a Collection[str] or None")
    frozen: set[str] = set()
    for key in globally_unique_strong_keys:
        require_non_empty_str(key, "globally_unique_strong_keys element")
        frozen.add(key)
    return frozenset(frozen)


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


def compute_pair_cost(
    left: CanonicalRecord,
    right: CanonicalRecord,
    *,
    residual_minor: int,
    window: DateWindowPolicy,
    policy: PairwiseCostPolicy = DEFAULT_COST_POLICY,
    fee_rule_name: str | None = None,
    authoritative: bool = False,
) -> int:
    """Compute the deterministic integer cost for a 1:1 pair under `policy`."""
    if not isinstance(left, CanonicalRecord):
        raise TypeError(f"left must be CanonicalRecord, got {type(left).__name__}")
    if not isinstance(right, CanonicalRecord):
        raise TypeError(f"right must be CanonicalRecord, got {type(right).__name__}")
    require_strict_int(residual_minor, "residual_minor")
    if not isinstance(window, DateWindowPolicy):
        raise TypeError(f"window must be DateWindowPolicy, got {type(window).__name__}")
    if not isinstance(policy, PairwiseCostPolicy):
        raise TypeError(f"policy must be PairwiseCostPolicy, got {type(policy).__name__}")
    if fee_rule_name is not None:
        require_non_empty_str(fee_rule_name, "fee_rule_name")
    if not isinstance(authoritative, bool):
        raise TypeError(f"authoritative must be bool, got {type(authoritative).__name__}")

    if authoritative:
        return policy.strong_key_authoritative_cost

    day_distance = abs(_day_delta(left, right, window))
    residual_cost = abs(residual_minor) * policy.residual_weight
    date_cost = day_distance * policy.date_day_weight
    fee_cost = policy.fee_rule_penalty if fee_rule_name is not None else 0
    desc_cost = _description_mismatch_cost(
        left,
        right,
        policy.description_mismatch_weight,
    )
    return residual_cost + date_cost + fee_cost + desc_cost


def _generate_with_frozen_keys(
    component: BlockingComponent,
    config: ReconciliationConfig,
    budget: SearchBudgetTracker,
    policy: PairwiseCostPolicy,
    *,
    strong_keys_authoritative: bool,
    strong_keys_exclude_batches: bool,
    unique_global_keys: frozenset[str] | None,
) -> tuple[CandidateHypothesis, ...]:
    if not isinstance(component, BlockingComponent):
        raise TypeError(f"component must be BlockingComponent, got {type(component).__name__}")
    if not isinstance(config, ReconciliationConfig):
        raise TypeError(f"config must be ReconciliationConfig, got {type(config).__name__}")
    if not isinstance(budget, SearchBudgetTracker):
        raise TypeError(f"budget must be SearchBudgetTracker, got {type(budget).__name__}")

    budget.check_or_raise()

    sorted_left = tuple(sorted(component.left_records, key=lambda rec: rec.record_id))
    sorted_right = tuple(sorted(component.right_records, key=lambda rec: rec.record_id))
    if not sorted_left or not sorted_right:
        return ()

    window = config.window
    max_residual = config.tolerance.max_residual_minor
    max_cost = policy.effective_max_pair_cost(config)
    rounding = config.rounding_mode
    fee_rules = config.fee_rules

    authoritative_allowed = (
        config.enable_strong_key_fast_path
        and strong_keys_authoritative
        and strong_keys_exclude_batches
        and unique_global_keys is not None
    )

    left_key_counts: Counter[str] = Counter(
        rec.strong_key for rec in sorted_left if rec.strong_key is not None
    )
    right_key_counts: Counter[str] = Counter(
        rec.strong_key for rec in sorted_right if rec.strong_key is not None
    )

    best_by_signature: dict[_HypothesisDedupKey, CandidateHypothesis] = {}

    def _record_hypothesis(candidate: CandidateHypothesis) -> None:
        signature: _HypothesisDedupKey = (
            candidate.left_ids,
            candidate.right_ids,
            candidate.cardinality,
            candidate.explanation,
        )
        existing = best_by_signature.get(signature)
        if existing is None or _hypothesis_sort_key(candidate) < _hypothesis_sort_key(existing):
            best_by_signature[signature] = candidate

    for left in sorted_left:
        left_currency = left.money.currency
        left_amt = left.money.amount_minor
        left_sign = _sign(left_amt)
        left_day = _day(left, window)
        left_key = left.strong_key
        left_key_unique_globally_and_locally = (
            authoritative_allowed
            and left_key is not None
            and unique_global_keys is not None
            and left_key in unique_global_keys
            and left_key_counts[left_key] == 1
            and right_key_counts[left_key] == 1
        )

        for right in sorted_right:
            if not budget.consume_node():
                budget.check_or_raise()

            if right.money.currency != left_currency:
                continue

            right_amt = right.money.amount_minor
            if _sign(right_amt) != left_sign:
                continue

            day_delta = _day(right, window) - left_day
            if day_delta < -window.days_before or day_delta > window.days_after:
                continue

            is_authoritative = (
                left_key_unique_globally_and_locally and right.strong_key == left_key
            )
            date_cost = abs(day_delta) * policy.date_day_weight
            desc_cost = (
                0
                if is_authoritative
                else _description_mismatch_cost(
                    left,
                    right,
                    policy.description_mismatch_weight,
                )
            )
            auth_suffix = (
                ("unique_bilateral_global_key", "authoritative", "batches_excluded")
                if is_authoritative
                else ()
            )

            # 1. Option without fee rule
            no_fee_residual = left_amt - right_amt
            if abs(no_fee_residual) <= max_residual:
                no_fee_cost = (
                    policy.strong_key_authoritative_cost
                    if is_authoritative
                    else (abs(no_fee_residual) * policy.residual_weight) + date_cost + desc_cost
                )
                if no_fee_cost <= max_cost:
                    amount_tag = (
                        "exact_amount" if no_fee_residual == 0 else "residual_within_tolerance"
                    )
                    _record_hypothesis(
                        CandidateHypothesis(
                            left_ids=(left.record_id,),
                            right_ids=(right.record_id,),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name=(
                                "pairwise_authoritative_key"
                                if is_authoritative
                                else "pairwise_amount_window"
                            ),
                            cost_units=no_fee_cost,
                            explanation=AmountExplanation(
                                currency=left_currency,
                                left_total_minor=left_amt,
                                right_total_minor=right_amt,
                                fee_minor=0,
                                adjustment_minor=0,
                                residual_minor=no_fee_residual,
                                fee_rule_name=None,
                            ),
                            evidence=(
                                "same_currency",
                                "same_sign",
                                "booking_date_in_window",
                                amount_tag,
                                *auth_suffix,
                            ),
                        )
                    )

            # 2. Options for each configured FeeRule in both gross/net directions
            for rule in fee_rules:
                if not budget.consume_node():
                    budget.check_or_raise()
                left_gross_fee = _signed_rule_fee(rule, left_amt, rounding)
                right_gross_fee = -_signed_rule_fee(rule, right_amt, rounding)

                fee_variants: tuple[tuple[int, str], ...]
                if left_gross_fee == right_gross_fee:
                    direction_tag = (
                        "fee_direction=symmetric_zero"
                        if left_gross_fee == 0
                        else "fee_direction=symmetric"
                    )
                    fee_variants = ((left_gross_fee, direction_tag),)
                else:
                    fee_variants = (
                        (left_gross_fee, "fee_direction=left_gross"),
                        (right_gross_fee, "fee_direction=right_gross"),
                    )

                for fee_minor, direction_tag in fee_variants:
                    residual_minor = left_amt - right_amt - fee_minor
                    if abs(residual_minor) > max_residual:
                        continue

                    cost_units = (
                        policy.strong_key_authoritative_cost
                        if is_authoritative
                        else (
                            (abs(residual_minor) * policy.residual_weight)
                            + date_cost
                            + policy.fee_rule_penalty
                            + desc_cost
                        )
                    )
                    if cost_units > max_cost:
                        continue

                    amount_tag = (
                        "exact_amount_after_fee"
                        if residual_minor == 0
                        else "residual_within_tolerance"
                    )
                    _record_hypothesis(
                        CandidateHypothesis(
                            left_ids=(left.record_id,),
                            right_ids=(right.record_id,),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name=(
                                "pairwise_authoritative_key"
                                if is_authoritative
                                else "pairwise_fee_window"
                            ),
                            cost_units=cost_units,
                            explanation=AmountExplanation(
                                currency=left_currency,
                                left_total_minor=left_amt,
                                right_total_minor=right_amt,
                                fee_minor=fee_minor,
                                adjustment_minor=0,
                                residual_minor=residual_minor,
                                fee_rule_name=rule.name,
                            ),
                            evidence=(
                                "same_currency",
                                "same_sign",
                                "booking_date_in_window",
                                amount_tag,
                                direction_tag,
                                *auth_suffix,
                            ),
                        )
                    )

    return tuple(sorted(best_by_signature.values(), key=_hypothesis_sort_key))


def generate_pairwise_candidates(
    component: BlockingComponent,
    config: ReconciliationConfig,
    budget: SearchBudgetTracker,
    policy: PairwiseCostPolicy = DEFAULT_COST_POLICY,
    *,
    strong_keys_authoritative: bool = False,
    strong_keys_exclude_batches: bool = False,
    globally_unique_strong_keys: Collection[str] | None = None,
) -> tuple[CandidateHypothesis, ...]:
    """Generate deterministic 1:1 candidate hypotheses for a single blocking component."""
    if not isinstance(policy, PairwiseCostPolicy):
        raise TypeError(f"policy must be PairwiseCostPolicy, got {type(policy).__name__}")
    if not isinstance(strong_keys_authoritative, bool):
        raise TypeError("strong_keys_authoritative must be bool")
    if not isinstance(strong_keys_exclude_batches, bool):
        raise TypeError("strong_keys_exclude_batches must be bool")
    unique_global_keys = _freeze_unique_strong_keys(globally_unique_strong_keys)

    return _generate_with_frozen_keys(
        component,
        config,
        budget,
        policy,
        strong_keys_authoritative=strong_keys_authoritative,
        strong_keys_exclude_batches=strong_keys_exclude_batches,
        unique_global_keys=unique_global_keys,
    )


class PairwiseCandidateGenerator:
    """`CandidateGenerator` emitting all eligible 1:1 hypotheses without local confirmation."""

    __slots__ = (
        "_globally_unique_strong_keys",
        "_policy",
        "_strong_keys_authoritative",
        "_strong_keys_exclude_batches",
    )

    def __init__(
        self,
        policy: PairwiseCostPolicy = DEFAULT_COST_POLICY,
        *,
        strong_keys_authoritative: bool = False,
        strong_keys_exclude_batches: bool = False,
        globally_unique_strong_keys: Collection[str] | None = None,
    ) -> None:
        if not isinstance(policy, PairwiseCostPolicy):
            raise TypeError(f"policy must be PairwiseCostPolicy, got {type(policy).__name__}")
        if not isinstance(strong_keys_authoritative, bool):
            raise TypeError("strong_keys_authoritative must be bool")
        if not isinstance(strong_keys_exclude_batches, bool):
            raise TypeError("strong_keys_exclude_batches must be bool")

        self._policy = policy
        self._strong_keys_authoritative = strong_keys_authoritative
        self._strong_keys_exclude_batches = strong_keys_exclude_batches
        self._globally_unique_strong_keys = _freeze_unique_strong_keys(
            globally_unique_strong_keys
        )

    @property
    def policy(self) -> PairwiseCostPolicy:
        return self._policy

    @property
    def strong_keys_authoritative(self) -> bool:
        return self._strong_keys_authoritative

    @property
    def strong_keys_exclude_batches(self) -> bool:
        return self._strong_keys_exclude_batches

    @property
    def globally_unique_strong_keys(self) -> frozenset[str] | None:
        return self._globally_unique_strong_keys

    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> tuple[CandidateHypothesis, ...]:
        """Emit sorted 1:1 `CandidateHypothesis` instances for `component`."""
        return _generate_with_frozen_keys(
            component,
            config,
            budget,
            self._policy,
            strong_keys_authoritative=self._strong_keys_authoritative,
            strong_keys_exclude_batches=self._strong_keys_exclude_batches,
            unique_global_keys=self._globally_unique_strong_keys,
        )


__all__ = [
    "PairwiseCandidateGenerator",
    "PairwiseCostPolicy",
    "compute_pair_cost",
    "description_mismatch_score",
    "generate_pairwise_candidates",
]
