"""Packaged static asset loader for the local Lastro web UI."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

from lastro.security.sanitization import escape_html_text

_SESSION_META_MARKER = "<!--LASTRO_SESSION_META-->"
_VERSION_PLACEHOLDER = "__LASTRO_VERSION__"


@lru_cache(maxsize=4)
def _read_static_text(filename: str) -> str:
    return resources.files("lastro.ui.static").joinpath(filename).read_text(encoding="utf-8")


def render_index_html(*, session_token: str, version: str) -> bytes:
    """Return `index.html` with the per-session CSRF token meta tag safely injected."""
    template = _read_static_text("index.html")
    safe_token = escape_html_text(session_token)
    safe_version = escape_html_text(version)
    meta_tag = f'<meta name="lastro-token" content="{safe_token}">'
    rendered = template.replace(_SESSION_META_MARKER, meta_tag, 1).replace(
        _VERSION_PLACEHOLDER, safe_version
    )
    return rendered.encode("utf-8")


def load_app_css() -> bytes:
    """Return the packaged `app.css` stylesheet bytes."""
    return _read_static_text("app.css").encode("utf-8")


def load_app_js() -> bytes:
    """Return the packaged `app.js` frontend script bytes."""
    return _read_static_text("app.js").encode("utf-8")


__all__ = [
    "load_app_css",
    "load_app_js",
    "render_index_html",
]
