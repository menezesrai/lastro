"""Output sanitization helpers for spreadsheets (CSV/Excel), HTML, and JSON-in-HTML."""

from __future__ import annotations

import html
import json

_FORMULA_TRIGGER_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def neutralize_spreadsheet_formula(value: str) -> str:
    """Neutralize CSV/Excel formula (DDE) injection by prefixing a single quote `'`.

    Any cell whose raw first character or first non-whitespace character is in
    `('=', '+', '-', '@', '\\t', '\\r', '\\n')` is prefixed with `'`. Calling this
    function on an already-neutralized string is idempotent because `'` is not a
    formula trigger.
    """
    if not isinstance(value, str):
        raise TypeError(f"value must be str, got {type(value).__name__}")
    if not value:
        return value

    first_char = value[0]
    stripped = value.lstrip(" \t\r\n")
    first_non_ws = stripped[0] if stripped else ""

    if first_char in _FORMULA_TRIGGER_PREFIXES or first_non_ws in _FORMULA_TRIGGER_PREFIXES:
        return f"'{value}"
    return value


def escape_html_text(value: str) -> str:
    """Escape text for safe interpolation into HTML text nodes or quoted attributes."""
    if not isinstance(value, str):
        raise TypeError(f"value must be str, got {type(value).__name__}")
    return html.escape(value, quote=True)


def safe_json_for_html_script(payload: object) -> str:
    """Serialize JSON safely for embedding inside an HTML `<script>` element.

    Escapes `<`, `>`, `&`, U+2028, and U+2029 using standard JSON Unicode escapes
    so sequences such as `</script>`, `<!--`, and JavaScript line terminators
    cannot break out of the script context while remaining valid JSON.
    """
    serialized = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return (
        serialized.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


__all__ = [
    "escape_html_text",
    "neutralize_spreadsheet_formula",
    "safe_json_for_html_script",
]
