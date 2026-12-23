"""Local command-line interface for deterministic Lastro reconciliation and benchmarks."""

from lastro.cli.main import (
    EXIT_CONFIG_ERROR,
    EXIT_INPUT_OR_SECURITY_ERROR,
    EXIT_INVARIANT_ERROR,
    EXIT_OK,
    build_parser,
    main,
)

__all__ = [
    "EXIT_CONFIG_ERROR",
    "EXIT_INPUT_OR_SECURITY_ERROR",
    "EXIT_INVARIANT_ERROR",
    "EXIT_OK",
    "build_parser",
    "main",
]
