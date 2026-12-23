"""Safe path validation and atomic file writes."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from lastro.domain.errors import InputSecurityError


def _reject_null_bytes(path: Path, field_name: str) -> None:
    if "\x00" in str(path):
        raise InputSecurityError(
            "Path contains forbidden null byte",
            code="NULL_BYTE_IN_PATH",
            safe_context={"field": field_name},
        )


def _check_no_symlinks_under_base(candidate: Path, base_dir: Path, resolved_base: Path) -> None:
    if candidate.is_symlink():
        raise InputSecurityError(
            "Symbolic links are not permitted for this path",
            code="SYMLINK_NOT_ALLOWED",
            safe_context={"reason": "target_is_symlink"},
        )

    # Walk lexical parents up to base_dir / resolved_base so system symlinks
    # above base_dir (e.g. /var -> /private/var on macOS) do not false-positive.
    stop_dirs = {base_dir, resolved_base}
    for parent in candidate.parents:
        if parent in stop_dirs:
            break
        if parent.is_symlink():
            raise InputSecurityError(
                "Symbolic link detected in path ancestors",
                code="SYMLINK_NOT_ALLOWED",
                safe_context={"reason": "ancestor_is_symlink"},
            )


def _check_no_symlinks_standalone(candidate: Path) -> None:
    if candidate.is_symlink():
        raise InputSecurityError(
            "Symbolic links are not permitted for this path",
            code="SYMLINK_NOT_ALLOWED",
            safe_context={"reason": "target_is_symlink"},
        )
    for parent in candidate.parents:
        if parent.is_symlink():
            raise InputSecurityError(
                "Symbolic link detected in path ancestors",
                code="SYMLINK_NOT_ALLOWED",
                safe_context={"reason": "ancestor_is_symlink"},
            )


def resolve_safe_path(
    path: Path,
    *,
    base_dir: Path | None = None,
    allow_symlinks: bool = False,
) -> Path:
    """Validate and resolve a filesystem path against null bytes, traversal, and symlinks."""
    if not isinstance(path, Path):
        raise TypeError(f"path must be a pathlib.Path, got {type(path).__name__}")
    _reject_null_bytes(path, "path")

    if base_dir is not None:
        if not isinstance(base_dir, Path):
            raise TypeError(f"base_dir must be a pathlib.Path, got {type(base_dir).__name__}")
        _reject_null_bytes(base_dir, "base_dir")

        resolved_base = base_dir.resolve(strict=False)
        candidate = path if path.is_absolute() else (base_dir / path)

        if not allow_symlinks and candidate.is_symlink():
            raise InputSecurityError(
                "Symbolic links are not permitted for this path",
                code="SYMLINK_NOT_ALLOWED",
                safe_context={"reason": "target_is_symlink"},
            )

        resolved = candidate.resolve(strict=False)

        if not resolved.is_relative_to(resolved_base):
            raise InputSecurityError(
                "Path escapes allowed base directory",
                code="PATH_TRAVERSAL",
                safe_context={"escaped_base_dir": True},
            )

        if not allow_symlinks:
            # Also check incremental lexical components for relative paths with '..'
            if not path.is_absolute():
                cursor = base_dir
                for part in path.parts:
                    cursor = cursor / part
                    if part != ".." and cursor.is_symlink():
                        raise InputSecurityError(
                            "Symbolic link detected while traversing path",
                            code="SYMLINK_NOT_ALLOWED",
                            safe_context={"reason": "component_is_symlink"},
                        )
            _check_no_symlinks_under_base(candidate, base_dir, resolved_base)

        return resolved

    if not allow_symlinks:
        _check_no_symlinks_standalone(path)

    return path.resolve(strict=False)


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    base_dir: Path | None = None,
    overwrite: bool = False,
) -> Path:
    """Write bytes atomically using a same-directory temp file, fsync, and os.replace.

    Refuses symlinks, directories, path traversal outside `base_dir`, and
    accidental overwrites when `overwrite=False`. Cleans up the temporary file
    on any failure.
    """
    if not isinstance(data, bytes):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    if not isinstance(overwrite, bool):
        raise TypeError(f"overwrite must be bool, got {type(overwrite).__name__}")

    target = resolve_safe_path(path, base_dir=base_dir, allow_symlinks=False)

    if target.is_symlink():
        raise InputSecurityError(
            "Refusing to write to a symbolic link",
            code="SYMLINK_NOT_ALLOWED",
            safe_context={"reason": "target_is_symlink"},
        )
    if target.is_dir():
        raise InputSecurityError(
            "Refusing to write bytes to a directory path",
            code="TARGET_IS_DIRECTORY",
            safe_context={"reason": "target_is_directory"},
        )
    if not overwrite and target.exists():
        raise InputSecurityError(
            "Destination file already exists and overwrite is disabled",
            code="OVERWRITE_NOT_ALLOWED",
            safe_context={"overwrite": False},
        )

    target.parent.mkdir(parents=True, exist_ok=True)
    if target.parent.is_symlink():
        raise InputSecurityError(
            "Refusing to write inside a symbolic link directory",
            code="SYMLINK_NOT_ALLOWED",
            safe_context={"reason": "parent_is_symlink"},
        )

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".lastro-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

        if target.is_symlink():
            raise InputSecurityError(
                "Destination became a symbolic link before replace",
                code="SYMLINK_NOT_ALLOWED",
                safe_context={"reason": "target_is_symlink"},
            )
        if not overwrite and target.exists():
            raise InputSecurityError(
                "Destination file appeared before replace and overwrite is disabled",
                code="OVERWRITE_NOT_ALLOWED",
                safe_context={"overwrite": False},
            )

        os.replace(tmp_path, target)
        tmp_path = None
        return target
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


__all__ = [
    "atomic_write_bytes",
    "resolve_safe_path",
]
