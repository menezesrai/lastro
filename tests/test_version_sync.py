"""Tests ensuring single-source version synchronization and public API exports."""

from __future__ import annotations

import tomllib
from collections.abc import Sequence
from pathlib import Path

import lastro
import lastro.bench as lastro_bench
import lastro.domain as lastro_domain
import lastro.domain.errors as lastro_errors
import lastro.engine as lastro_engine
from lastro import ReconciliationPipeline, exact_pipeline, global_pipeline
from lastro._version import __version__ as canonical_version
from lastro.bench import (
    BenchmarkDataset,
    Evaluation,
    ExpectedLink,
    GroundTruth,
    OracleResult,
    Ratio,
    Scores,
    evaluate,
    exhaustive_oracle,
    generate_dataset,
)
from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import CandidateHypothesis, MatchDecision, UnmatchedRecord
from lastro.domain.records import CanonicalRecord
from lastro.engine import BatchCandidateGenerator, GlobalDiagnostics, GlobalResolver
from lastro.engine.pipeline import _DEFAULT_ENGINE_VERSION
from lastro.ports.matching import BlockingComponent, ComponentResolution
from lastro.security.limits import SearchBudgetTracker


class _NoopBlocker:
    def build_components(
        self,
        left: Sequence[CanonicalRecord],
        right: Sequence[CanonicalRecord],
        config: ReconciliationConfig,
    ) -> Sequence[BlockingComponent]:
        return ()


class _NoopGenerator:
    def generate(
        self,
        component: BlockingComponent,
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> Sequence[CandidateHypothesis]:
        return ()


class _NoopResolver:
    def resolve(
        self,
        component: BlockingComponent,
        candidates: Sequence[CandidateHypothesis],
        config: ReconciliationConfig,
        budget: SearchBudgetTracker,
    ) -> ComponentResolution:
        return ComponentResolution((), (), (), ())


class _NoopDiagnostics:
    def diagnose(
        self,
        unmatched_left: Sequence[CanonicalRecord],
        unmatched_right: Sequence[CanonicalRecord],
        all_left: Sequence[CanonicalRecord],
        all_right: Sequence[CanonicalRecord],
        confirmed: Sequence[MatchDecision],
        config: ReconciliationConfig,
    ) -> Sequence[UnmatchedRecord]:
        return ()


def test_version_is_synchronized_across_pyproject_package_and_pipeline() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    pyproject_data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    pyproject_version = pyproject_data["project"]["version"]

    pipeline = ReconciliationPipeline(
        blocker=_NoopBlocker(),
        candidate_generator=_NoopGenerator(),
        resolver=_NoopResolver(),
        diagnostics=_NoopDiagnostics(),
    )

    assert pyproject_version == canonical_version
    assert lastro.__version__ == pyproject_version
    assert pyproject_version == _DEFAULT_ENGINE_VERSION
    assert pipeline.engine_version == pyproject_version
    assert global_pipeline().engine_version.startswith(f"{pyproject_version}+")
    assert exact_pipeline().engine_version.startswith(f"{pyproject_version}+")


def test_public_api_exports_and_dead_error_removal() -> None:
    assert callable(global_pipeline)
    assert callable(exact_pipeline)
    assert callable(generate_dataset)
    assert callable(evaluate)
    assert callable(exhaustive_oracle)

    for symbol in (
        BatchCandidateGenerator,
        GlobalResolver,
        GlobalDiagnostics,
        BenchmarkDataset,
        GroundTruth,
        ExpectedLink,
        Evaluation,
        Scores,
        Ratio,
        OracleResult,
    ):
        assert symbol is not None

    assert "global_pipeline" in lastro.__all__
    assert "exact_pipeline" in lastro.__all__
    assert "BatchCandidateGenerator" in lastro_engine.__all__
    assert "GlobalResolver" in lastro_engine.__all__
    assert "GlobalDiagnostics" in lastro_engine.__all__
    for name in ("generate_dataset", "evaluate", "exhaustive_oracle"):
        assert name in lastro_bench.__all__

    assert not hasattr(lastro, "AdapterNotImplementedError")
    assert not hasattr(lastro_domain, "AdapterNotImplementedError")
    assert not hasattr(lastro_errors, "AdapterNotImplementedError")
