"""Domain exception hierarchy with strict safe-context enforcement."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import ClassVar, TypeAlias

SafeContextValue: TypeAlias = str | int | bool

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CNPJ_RE = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)")
_CPF_RE = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")
_LONG_DIGIT_SEQ_RE = re.compile(r"(?<!\d)\d(?:[\s./-]?\d){7,}(?!\d)")
_ISO_DATE_RE = re.compile(r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$")
_HEX_DIGEST_RE = re.compile(r"^[0-9a-f]{8,64}$")
_MAX_CONTEXT_KEY_LEN = 64
_MAX_CONTEXT_VALUE_LEN = 120


def fingerprint_identifier(value: str) -> str:
    """Return a non-reversible deterministic 16-hex-char SHA-256 prefix for safe diagnostics."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _replace_long_digits(match: re.Match[str]) -> str:
    text = match.group(0)
    if _ISO_DATE_RE.match(text) is not None:
        return text
    return "[NUMBER]"


def _clean_single_line(
    text: str,
    *,
    max_len: int | None = None,
    redact_pii: bool = False,
    preserve_hex_digest: bool = False,
) -> str:
    cleaned = _CONTROL_CHARS_RE.sub(" ", text).strip()
    if redact_pii and not (preserve_hex_digest and _HEX_DIGEST_RE.match(cleaned) is not None):
        cleaned = _EMAIL_RE.sub("[EMAIL]", cleaned)
        cleaned = _CNPJ_RE.sub("[CNPJ]", cleaned)
        cleaned = _CPF_RE.sub("[CPF]", cleaned)
        cleaned = _LONG_DIGIT_SEQ_RE.sub(_replace_long_digits, cleaned)
    if max_len is not None and len(cleaned) > max_len:
        if max_len >= 4:
            return f"{cleaned[: max_len - 3]}..."
        return cleaned[:max_len]
    return cleaned


class LastroError(Exception):
    """Base exception for all Lastro domain, security, and engine failures.

    `safe_context` accepts only short primitive values (`str`, `int`, `bool`) and
    is stored as an immutable mapping to prevent leaking raw financial or PII data.
    """

    default_code: ClassVar[str] = "LASTRO_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        safe_context: Mapping[str, SafeContextValue] | None = None,
    ) -> None:
        if not isinstance(message, str) or not message.strip():
            raise TypeError("message must be a non-empty string")

        resolved_code = self.default_code if code is None else code
        if not isinstance(resolved_code, str) or not resolved_code.strip():
            raise TypeError("code must be a non-empty string")

        cleaned_context: dict[str, SafeContextValue] = {}
        if safe_context is not None:
            for raw_key, raw_value in safe_context.items():
                if not isinstance(raw_key, str):
                    raise TypeError("safe_context keys must be strings")
                key = _clean_single_line(raw_key, max_len=_MAX_CONTEXT_KEY_LEN, redact_pii=True)
                if not key:
                    raise ValueError("safe_context keys must be non-empty")

                if isinstance(raw_value, int):
                    cleaned_context[key] = raw_value
                elif isinstance(raw_value, str):
                    is_digest_key = key.endswith("_fingerprint") or key.endswith("_sha256")
                    cleaned_context[key] = _clean_single_line(
                        raw_value,
                        max_len=_MAX_CONTEXT_VALUE_LEN,
                        redact_pii=True,
                        preserve_hex_digest=is_digest_key,
                    )
                else:
                    raise TypeError(
                        "safe_context values must be str, int, or bool; "
                        f"got {type(raw_value).__name__} for key {key!r}"
                    )

        self.code: str = _clean_single_line(resolved_code, max_len=_MAX_CONTEXT_KEY_LEN)
        self.message: str = _clean_single_line(message, redact_pii=True)
        self.safe_context: Mapping[str, SafeContextValue] = MappingProxyType(cleaned_context)
        super().__init__(self._format_message())

    def _format_message(self) -> str:
        if not self.safe_context:
            return f"[{self.code}] {self.message}"
        pairs = ", ".join(f"{k}={v!r}" for k, v in sorted(self.safe_context.items()))
        return f"[{self.code}] {self.message} ({pairs})"


class ConfigurationError(LastroError):
    """Raised when a configuration policy or domain parameter is invalid."""

    default_code: ClassVar[str] = "CONFIGURATION_ERROR"


class CurrencyMismatchError(LastroError):
    """Raised when an arithmetic or matching operation mixes distinct currencies."""

    default_code: ClassVar[str] = "CURRENCY_MISMATCH"


class InputSecurityError(LastroError):
    """Raised when input paths, files, or payloads violate security controls."""

    default_code: ClassVar[str] = "INPUT_SECURITY_ERROR"


class ResourceLimitError(LastroError):
    """Raised when file size, row count, ZIP expansion, or search budgets are exceeded."""

    default_code: ClassVar[str] = "RESOURCE_LIMIT_EXCEEDED"


class InvariantViolationError(LastroError):
    """Raised when a reconciliation invariant or conservation law is violated."""

    default_code: ClassVar[str] = "INVARIANT_VIOLATION"


class AdapterNotImplementedError(LastroError):
    """Raised when a reserved adapter or future phase boundary is invoked prematurely."""

    default_code: ClassVar[str] = "ADAPTER_NOT_IMPLEMENTED"


__all__ = [
    "AdapterNotImplementedError",
    "ConfigurationError",
    "CurrencyMismatchError",
    "InputSecurityError",
    "InvariantViolationError",
    "LastroError",
    "ResourceLimitError",
    "SafeContextValue",
    "fingerprint_identifier",
]
