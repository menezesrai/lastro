"""Reproducible PyInstaller build script for `Lastro.exe`."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Empacota o executável standalone Lastro.exe via PyInstaller.",
    )
    parser.add_argument(
        "--dist-dir",
        type=Path,
        required=True,
        help="Diretório de destino para o executável gerado (use caminho fora do repositório).",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Diretório temporário opcional para artefatos intermediários do PyInstaller.",
    )
    parser.add_argument(
        "--name",
        default="Lastro",
        help="Nome do executável gerado (padrão: Lastro).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    repo_root = Path(__file__).resolve().parents[1]
    static_dir = repo_root / "src" / "lastro" / "ui" / "static"
    icon_path = static_dir / "lastro.ico"
    entry_script = repo_root / "scripts" / "desktop_entry.py"

    if not icon_path.is_file():
        raise FileNotFoundError(f"Icon file not found: {icon_path}")
    if not entry_script.is_file():
        raise FileNotFoundError(f"Desktop entrypoint not found: {entry_script}")

    dist_dir = args.dist_dir.resolve()
    dist_dir.mkdir(parents=True, exist_ok=True)
    add_data = f"{static_dir}{os.pathsep}lastro/ui/static"

    with tempfile.TemporaryDirectory(prefix="lastro-pyinstaller-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        work_dir = args.work_dir.resolve() if args.work_dir is not None else tmp_path / "build"
        spec_dir = tmp_path / "spec"
        work_dir.mkdir(parents=True, exist_ok=True)
        spec_dir.mkdir(parents=True, exist_ok=True)

        cmd = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--onefile",
            "--noconsole",
            "--clean",
            "--noconfirm",
            "--name",
            args.name,
            "--icon",
            str(icon_path),
            "--add-data",
            add_data,
            "--collect-all",
            "webview",
            "--collect-all",
            "clr_loader",
            "--collect-all",
            "pythonnet",
            "--distpath",
            str(dist_dir),
            "--workpath",
            str(work_dir),
            "--specpath",
            str(spec_dir),
            str(entry_script),
        ]
        completed = subprocess.run(cmd, check=False)  # noqa: S603
        return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
