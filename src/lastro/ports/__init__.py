"""Hexagonal architecture port contracts (Protocols and boundary DTOs)."""

from lastro.ports.export import ResultExporter
from lastro.ports.ingestion import LoadOutput, RecordLoader, RecordNormalizer
from lastro.ports.matching import (
    BlockingComponent,
    CandidateGenerator,
    ComponentBlocker,
    ComponentResolution,
    DiagnosticAnalyzer,
    MatchResolver,
)

__all__ = [
    "BlockingComponent",
    "CandidateGenerator",
    "ComponentBlocker",
    "ComponentResolution",
    "DiagnosticAnalyzer",
    "LoadOutput",
    "MatchResolver",
    "RecordLoader",
    "RecordNormalizer",
    "ResultExporter",
]
