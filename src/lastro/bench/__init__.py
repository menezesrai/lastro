"""Synthetic reconciliation inputs, scale benchmarks, and independent ground truth."""

from lastro.bench.scale import (
    ScaleBenchmarkReport,
    format_scale_table,
    generate_dense_window_dataset,
    generate_sparse_scale_dataset,
    run_scale_benchmark,
)

__all__ = [
    "ScaleBenchmarkReport",
    "format_scale_table",
    "generate_dense_window_dataset",
    "generate_sparse_scale_dataset",
    "run_scale_benchmark",
]
