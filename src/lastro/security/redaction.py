"""PII and sensitive financial data redaction for logs and error contexts."""

from __future__ import annotations

import re
from collections.abc import Mapping

from lastro.domain.errors import SafeContextValue

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:(?=_)|\b)")
_CNPJ_RE = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)")
_CPF_RE = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")
_LONG_DIGIT_SEQ_RE = re.compile(r"(?<!\d)\d(?:[\s./-]?\d){7,}(?!\d)")
_ISO_DATE_RE = re.compile(r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$")

_MAX_KEY_LEN = 64
_DEFAULT_MAX_LEN = 120


def _replace_long_digits(match: re.Match[str]) -> str:
    text = match.group(0)
    if _ISO_DATE_RE.match(text) is not None:
        return text
    return "[NUMBER]"


def redact_text(value: str, *, max_len: int = _DEFAULT_MAX_LEN) -> str:
    """Sanitize free text for safe logging by redacting PII and control characters.

    Masks emails, formatted CPF/CNPJ identifiers, and continuous or formatted
    digit sequences of 8 or more digits (such as account/card numbers or
    unformatted tax IDs), while stripping control characters to prevent log
    forging.
    """
    if not isinstance(value, str):
        raise TypeError(f"value must be str, got {type(value).__name__}")
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 1:
        raise ValueError("max_len must be a positive integer")

    cleaned = _CONTROL_CHARS_RE.sub(" ", value).strip()
    cleaned = _EMAIL_RE.sub("[EMAIL]", cleaned)
    cleaned = _CNPJ_RE.sub("[CNPJ]", cleaned)
    cleaned = _CPF_RE.sub("[CPF]", cleaned)
    cleaned = _LONG_DIGIT_SEQ_RE.sub(_replace_long_digits, cleaned)

    if len(cleaned) > max_len:
        if max_len >= 4:
            return f"{cleaned[: max_len - 3]}..."
        return cleaned[:max_len]
    return cleaned


def sanitize_error_context(
    context: Mapping[str, object],
    *,
    max_str_len: int = _DEFAULT_MAX_LEN,
) -> dict[str, SafeContextValue]:
    """Filter error metadata to short whitelisted primitives and redact strings.

    Non-primitive values (such as dicts, lists, bytes, floats, or domain
    objects) are dropped without ever calling `str()` or `repr()` on them.
    """
    sanitized: dict[str, SafeContextValue] = {}
    for raw_key, raw_value in context.items():
        key = _CONTROL_CHARS_RE.sub(" ", raw_key).strip()[:_MAX_KEY_LEN]
        if not key:
            continue

        if isinstance(raw_value, int):
            sanitized[key] = raw_value
        elif isinstance(raw_value, str):
            sanitized[key] = redact_text(raw_value, max_len=max_str_len)
        # Other types are intentionally excluded to prevent leaking raw payloads.

    return sanitized


__all__ = [
    "redact_text",
    "sanitize_error_context",
]
