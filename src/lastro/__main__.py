"""Module entrypoint enabling `python -m lastro`."""

from __future__ import annotations

from lastro.cli.main import main

if __name__ == "__main__":
    raise SystemExit(main())
