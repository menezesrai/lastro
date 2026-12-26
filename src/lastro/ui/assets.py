"""Packaged static asset loader for the local Lastro web UI."""

from __future__ import annotations

import sys
from contextlib import AbstractContextManager, nullcontext
from functools import lru_cache
from importlib import resources
from pathlib import Path

from lastro.security.sanitization import escape_html_text
from lastro.ui import static as _static_pkg

_SESSION_META_MARKER = "<!--LASTRO_SESSION_META-->"
_VERSION_PLACEHOLDER = "__LASTRO_VERSION__"


def _meipass_static_path(filename: str) -> Path | None:
    """Resolve a bundled static asset inside a PyInstaller frozen executable."""
    meipass = getattr(sys, "_MEIPASS", None)
    if not isinstance(meipass, str) or not meipass:
        return None
    candidate = Path(meipass) / "lastro" / "ui" / "static" / filename
    if candidate.is_file():
        return candidate
    return None


@lru_cache(maxsize=8)
def _read_static_bytes(filename: str) -> bytes:
    meipass_path = _meipass_static_path(filename)
    if meipass_path is not None:
        return meipass_path.read_bytes()
    return resources.files(_static_pkg).joinpath(filename).read_bytes()


@lru_cache(maxsize=4)
def _read_static_text(filename: str) -> str:
    return _read_static_bytes(filename).decode("utf-8")


def open_static_asset_path(filename: str) -> AbstractContextManager[Path]:
    """Yield a filesystem path for a packaged static asset (wheel or PyInstaller bundle)."""
    meipass_path = _meipass_static_path(filename)
    if meipass_path is not None:
        return nullcontext(meipass_path)
    return resources.as_file(resources.files(_static_pkg).joinpath(filename))


def render_index_html(
    *,
    session_token: str,
    version: str,
    window_controls: bool = False,
    allow_shutdown: bool = False,
) -> bytes:
    """Return `index.html` with the per-session CSRF token meta tag safely injected."""
    template = _read_static_text("index.html")
    safe_token = escape_html_text(session_token)
    safe_version = escape_html_text(version)
    meta_tags = [f'<meta name="lastro-token" content="{safe_token}">']
    if window_controls:
        meta_tags.append('<meta name="lastro-window-controls" content="1">')
    if allow_shutdown:
        meta_tags.append('<meta name="lastro-allow-shutdown" content="1">')
    meta_block = "\n  ".join(meta_tags)
    rendered = template.replace(_SESSION_META_MARKER, meta_block, 1).replace(
        _VERSION_PLACEHOLDER, safe_version
    )
    return rendered.encode("utf-8")


def load_app_css() -> bytes:
    """Return the packaged `app.css` stylesheet bytes."""
    return _read_static_bytes("app.css")


def load_app_js() -> bytes:
    """Return the packaged `app.js` frontend script bytes."""
    return _read_static_bytes("app.js")


def load_app_svg() -> bytes:
    """Return the packaged `lastro.svg` icon bytes."""
    return _read_static_bytes("lastro.svg")


def load_app_ico() -> bytes:
    """Return the packaged multi-resolution `lastro.ico` bytes."""
    return _read_static_bytes("lastro.ico")


__all__ = [
    "load_app_css",
    "load_app_ico",
    "load_app_js",
    "load_app_svg",
    "open_static_asset_path",
    "render_index_html",
]
