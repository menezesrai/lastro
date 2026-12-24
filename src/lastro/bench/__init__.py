"""Synthetic reconciliation inputs, scale benchmarks, and independent ground truth."""

from lastro.bench.evaluation import Evaluation, Ratio, Scores, evaluate
from lastro.bench.generator import BenchmarkDataset, ExpectedLink, GroundTruth, generate_dataset
from lastro.bench.oracle import OracleResult, exhaustive_oracle
from lastro.bench.scale import (
    ScaleBenchmarkReport,
    format_scale_table,
    generate_dense_window_dataset,
    generate_sparse_scale_dataset,
    run_scale_benchmark,
)

__all__ = [
    "BenchmarkDataset",
    "Evaluation",
    "ExpectedLink",
    "GroundTruth",
    "OracleResult",
    "Ratio",
    "ScaleBenchmarkReport",
    "Scores",
    "evaluate",
    "exhaustive_oracle",
    "format_scale_table",
    "generate_dataset",
    "generate_dense_window_dataset",
    "generate_sparse_scale_dataset",
    "run_scale_benchmark",
]
