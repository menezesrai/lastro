"""Fast unit and AST tests for the reproducible scale benchmark module."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from lastro.bench.scale import (
    format_scale_table,
    generate_dense_window_dataset,
    generate_sparse_scale_dataset,
    run_scale_benchmark,
)
from lastro.domain.config import ReconciliationConfig, ResourceBudgets


class TestScaleBenchGeneratorsAndRunner:
    def test_sparse_scale_50_groups_deterministic_zero_fp_full_recall(self) -> None:
        ds_a = generate_sparse_scale_dataset(50, seed=7, include_fees=True, include_batches=True)
        ds_b = generate_sparse_scale_dataset(50, seed=7, include_fees=True, include_batches=True)
        assert ds_a == ds_b

        report = run_scale_benchmark(
            ds_a,
            profile="sparse",
            pair_count=50,
            include_fees=True,
            include_batches=True,
            engine="global",
        )
        assert report.false_positives == 0
        assert report.budget_exceeded_cases == 0
        assert report.confirmed == report.expected_confirmed
        assert report.precision_groups.numerator == report.precision_groups.denominator
        assert report.recall_groups.numerator == report.recall_groups.denominator
        assert report.elapsed_ms >= 0.0
        assert report.peak_memory_kib >= 0.0

        table = format_scale_table([report])
        assert "sparse" in table
        assert "50" in table

    def test_dense_window_10_pairs_with_and_without_fee_zero_fp(self) -> None:
        for include_fee in (True, False):
            ds = generate_dense_window_dataset(10, seed=0, include_fee=include_fee)
            assert len(ds.left) == 10
            assert len(ds.right) == 10
            assert len({r.booking_date for r in (*ds.left, *ds.right)}) == 1

            report = run_scale_benchmark(
                ds,
                profile="dense",
                pair_count=10,
                include_fees=include_fee,
                include_batches=False,
                engine="global",
            )
            assert report.false_positives == 0
            assert report.budget_exceeded_cases == 0
            assert report.confirmed == 10
            assert report.expected_confirmed == 10
            assert report.ambiguous == 0
            assert report.unmatched == 0

    def test_dense_window_exceeding_component_cap_degrades_safely_zero_fp(self) -> None:
        ds = generate_dense_window_dataset(10, seed=0, include_fee=True)
        tight_cfg = ReconciliationConfig(
            seed=0,
            budgets=ResourceBudgets(max_component_size=12, max_group_size=6),
        )
        report = run_scale_benchmark(
            ds,
            profile="dense",
            pair_count=10,
            include_fees=True,
            include_batches=False,
            engine="global",
            config=tight_cfg,
        )
        assert report.false_positives == 0
        assert report.confirmed == 0
        assert report.budget_exceeded_cases == 1
        assert report.ambiguous == 1

    def test_generator_argument_validation(self) -> None:
        with pytest.raises(ValueError):
            generate_sparse_scale_dataset(0)
        with pytest.raises(TypeError):
            generate_sparse_scale_dataset(True)
        with pytest.raises(ValueError):
            generate_dense_window_dataset(0)
        with pytest.raises(TypeError):
            generate_dense_window_dataset(10, seed=False)


def test_ofx_loader_and_scale_bench_use_only_python_stdlib() -> None:
    """Enforce zero third-party runtime imports in `ofx_loader.py` and `scale.py`."""
    repo_root = Path(__file__).resolve().parents[1]
    targets = (
        repo_root / "src" / "lastro" / "io" / "ofx_loader.py",
        repo_root / "src" / "lastro" / "bench" / "scale.py",
    )
    allowed_roots = set(sys.stdlib_module_names) | {"lastro"}

    violations: list[str] = []
    for py_file in targets:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    if root not in allowed_roots:
                        violations.append(f"{py_file.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                root = node.module.split(".", 1)[0]
                if root not in allowed_roots:
                    violations.append(f"{py_file.name}: from {node.module}")

    assert violations == []
