"""Internal stdlib validation helpers for the domain layer."""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import TypeGuard

from lastro.domain.errors import ConfigurationError

_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def is_strict_int(value: object) -> TypeGuard[int]:
    """Return True if value is an int and explicitly not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def require_strict_int(
    value: object,
    field_name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
    use_config_error: bool = False,
) -> int:
    """Validate that value is an int (never bool/float) and within optional bounds."""
    if not is_strict_int(value):
        msg = f"{field_name} must be an int (not bool or float), got {type(value).__name__}"
        if use_config_error:
            raise ConfigurationError(
                msg,
                code="INVALID_INTEGER_CONFIG",
                safe_context={"field": field_name, "actual_type": type(value).__name__},
            )
        raise TypeError(msg)

    if minimum is not None and value < minimum:
        msg = f"{field_name} must be >= {minimum}"
        if use_config_error:
            raise ConfigurationError(
                msg,
                code="CONFIG_BELOW_MINIMUM",
                safe_context={"field": field_name, "minimum": minimum},
            )
        raise ValueError(msg)

    if maximum is not None and value > maximum:
        msg = f"{field_name} must be <= {maximum}"
        if use_config_error:
            raise ConfigurationError(
                msg,
                code="CONFIG_ABOVE_MAXIMUM",
                safe_context={"field": field_name, "maximum": maximum},
            )
        raise ValueError(msg)

    return value


def require_non_empty_str(
    value: object,
    field_name: str,
    *,
    forbid_edge_whitespace: bool = True,
    forbid_control_chars: bool = True,
    use_config_error: bool = False,
) -> str:
    """Validate a non-empty string with optional whitespace and control-char checks."""
    if not isinstance(value, str):
        msg = f"{field_name} must be a str, got {type(value).__name__}"
        if use_config_error:
            raise ConfigurationError(
                msg,
                code="INVALID_STRING_CONFIG",
                safe_context={"field": field_name, "actual_type": type(value).__name__},
            )
        raise TypeError(msg)

    if not value or not value.strip():
        msg = f"{field_name} must be a non-empty string"
        if use_config_error:
            raise ConfigurationError(
                msg,
                code="EMPTY_STRING_CONFIG",
                safe_context={"field": field_name},
            )
        raise ValueError(msg)

    if forbid_edge_whitespace and value != value.strip():
        msg = f"{field_name} must not have leading or trailing whitespace"
        if use_config_error:
            raise ConfigurationError(
                msg,
                code="WHITESPACE_EDGE_CONFIG",
                safe_context={"field": field_name},
            )
        raise ValueError(msg)

    if forbid_control_chars and _CONTROL_CHAR_RE.search(value) is not None:
        msg = f"{field_name} must not contain control characters"
        if use_config_error:
            raise ConfigurationError(
                msg,
                code="CONTROL_CHAR_CONFIG",
                safe_context={"field": field_name},
            )
        raise ValueError(msg)

    return value


def require_sha256_hex(value: object, field_name: str, *, allow_empty: bool = False) -> str:
    """Validate a 64-character lowercase hexadecimal SHA-256 digest."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a str, got {type(value).__name__}")
    if allow_empty and value == "":
        return value
    if _HEX_SHA256_RE.match(value) is None:
        raise ValueError(f"{field_name} must be a 64-character lowercase hex SHA-256 digest")
    return value


def require_plain_date(value: object, field_name: str) -> date:
    """Validate a plain datetime.date instance (explicitly rejecting datetime)."""
    if isinstance(value, datetime) or not isinstance(value, date):
        raise TypeError(f"{field_name} must be a datetime.date (not datetime)")
    return value
