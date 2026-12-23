"""Export port contracts for persisting reconciliation results safely."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from lastro.domain.decisions import ReconciliationResult


class ResultExporter(Protocol):
    """Port for serializing a `ReconciliationResult` to a destination artifact."""

    def export(
        self,
        result: ReconciliationResult,
        destination: Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        """Persist `result` to `destination` and return the resolved output path."""
        ...


__all__ = ["ResultExporter"]
