"""Dedicated frozen desktop entrypoint for packaging `Lastro.exe` with PyInstaller."""

from __future__ import annotations

import io
import multiprocessing
import sys

from lastro.cli.main import main as cli_main

_UI_SHORTHAND_FLAGS = frozenset({"--no-browser", "--browser", "--host", "--port"})


class _NullTextStream(io.TextIOBase):
    """Discard output safely when launched without a console (`--noconsole`)."""

    def write(self, s: str) -> int:
        return len(s)

    def flush(self) -> None:
        return None


def _normalize_argv(argv: list[str]) -> list[str]:
    if not argv:
        return ["ui"]
    if argv[0] in _UI_SHORTHAND_FLAGS:
        return ["ui", *argv]
    return argv


def run() -> int:
    multiprocessing.freeze_support()
    if sys.stdout is None:
        sys.stdout = _NullTextStream()
    if sys.stderr is None:
        sys.stderr = _NullTextStream()
    return cli_main(_normalize_argv(sys.argv[1:]))


if __name__ == "__main__":
    raise SystemExit(run())
