"""Pure, deterministic normalization and parsing for financial ingestion."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo
from decimal import Decimal, InvalidOperation, localcontext
from enum import StrEnum
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from lastro.domain._validation import (
    require_non_empty_str,
    require_plain_date,
    require_strict_int,
)
from lastro.domain.config import ReconciliationConfig
from lastro.domain.errors import ConfigurationError, CurrencyMismatchError, InputSecurityError
from lastro.domain.money import CurrencyCode, Money
from lastro.domain.records import CanonicalRecord, Side

MAX_MONEY_INPUT_CHARS = 128
MAX_MONEY_DIGITS = 30

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WHITESPACE_RUN_RE = re.compile(r"\s+")
_SPECIAL_NON_FINITE_RE = re.compile(r"^[+-]?(?:nan|inf|infinity)$", re.IGNORECASE)
_SCIENTIFIC_RE = re.compile(r"[eE]")
_DIGITS_ONLY_RE = re.compile(r"^\d+$")
_BR_GROUPED_INT_RE = re.compile(r"^\d{1,3}(?:\.\d{3})+$")
_US_GROUPED_INT_RE = re.compile(r"^\d{1,3}(?:,\d{3})+$")

_ISO_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_ISO_TIMESTAMP_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?"
    r"(Z|[+-]\d{2}:?\d{2})?$",
    re.IGNORECASE,
)
_SLASH_DATE_RE = re.compile(r"^(\d{2})/(\d{2})/(\d{4})$")
_FIXED_OFFSET_TZ_RE = re.compile(r"^(?:UTC)?([+-])(\d{2}):?(\d{2})$")
_ETC_GMT_TZ_RE = re.compile(r"^Etc/GMT([+-])(\d{1,2})$")
_LOCALE_DEPENDENT_DIRECTIVES = frozenset({"%a", "%A", "%b", "%B", "%c", "%p", "%x", "%X"})
_TIME_DIRECTIVES = frozenset({"%H", "%I", "%M", "%S", "%f"})

# Standard ISO 4217 minor-unit exponents for non-2-decimal currencies.
_CURRENCY_DECIMAL_PLACES: dict[str, int] = {
    "BHD": 3,
    "BIF": 0,
    "CLP": 0,
    "DJF": 0,
    "GNF": 0,
    "HUF": 0,
    "IQD": 3,
    "ISK": 0,
    "JOD": 3,
    "JPY": 0,
    "KMF": 0,
    "KRW": 0,
    "KWD": 3,
    "LYD": 3,
    "OMR": 3,
    "PYG": 0,
    "RWF": 0,
    "TND": 3,
    "UGX": 0,
    "VND": 0,
    "VUV": 0,
    "XAF": 0,
    "XOF": 0,
    "XPF": 0,
}

# Known ISO 4217 currency codes recognized when embedded in monetary strings.
_KNOWN_ISO_CURRENCIES: frozenset[str] = frozenset(
    {
        "AED",
        "ARS",
        "AUD",
        "BGN",
        "BHD",
        "BOB",
        "BRL",
        "CAD",
        "CHF",
        "CLP",
        "CNY",
        "COP",
        "CRC",
        "CZK",
        "DKK",
        "DOP",
        "EUR",
        "GBP",
        "GTQ",
        "HKD",
        "HUF",
        "IDR",
        "ILS",
        "INR",
        "IQD",
        "ISK",
        "JOD",
        "JPY",
        "KRW",
        "KWD",
        "LYD",
        "MAD",
        "MXN",
        "MYR",
        "NOK",
        "NZD",
        "OMR",
        "PAB",
        "PEN",
        "PHP",
        "PLN",
        "PYG",
        "QAR",
        "RON",
        "RUB",
        "SAR",
        "SEK",
        "SGD",
        "THB",
        "TND",
        "TRY",
        "TWD",
        "UAH",
        "USD",
        "UYU",
        "VES",
        "VND",
        "ZAR",
    }
)

# Multi-character symbols must be checked before single-character symbols.
_CURRENCY_SYMBOLS: tuple[tuple[str, frozenset[str]], ...] = (
    ("R$", frozenset({"BRL"})),
    ("US$", frozenset({"USD"})),
    ("CA$", frozenset({"CAD"})),
    ("AU$", frozenset({"AUD"})),
    ("NZ$", frozenset({"NZD"})),
    ("HK$", frozenset({"HKD"})),
    ("SG$", frozenset({"SGD"})),
    ("C$", frozenset({"CAD"})),
    ("A$", frozenset({"AUD"})),
    ("€", frozenset({"EUR"})),
    ("£", frozenset({"GBP"})),
    ("¥", frozenset({"JPY", "CNY"})),
    (
        "$",
        frozenset({"USD", "CAD", "AUD", "MXN", "ARS", "CLP", "COP", "UYU", "NZD", "SGD", "HKD"}),
    ),
)

_DEBIT_TOKENS: frozenset[str] = frozenset({"D", "DEB", "DEBIT", "DEBITO"})
_CREDIT_TOKENS: frozenset[str] = frozenset({"C", "CRED", "CREDIT", "CREDITO"})
_ALL_DC_TOKENS: frozenset[str] = _DEBIT_TOKENS | _CREDIT_TOKENS

# Trailing D/C marker must be preceded by whitespace, digit, or sign (never a letter such as USD).
_TRAILING_DC_RE = re.compile(
    r"^(?P<body>.*?(?:[\d\s+\-]))(?P<marker>DEBITO|CREDITO|DEBIT|CREDIT|DEB|CRED|D|C)$",
    re.IGNORECASE,
)

# Fixed-offset fallback table for non-DST IANA zones when running on Windows without tzdata.
_FIXED_OFFSET_IANA_FALLBACK: dict[str, timezone] = {
    "UTC": UTC,
    "Etc/UTC": UTC,
    "Etc/GMT": UTC,
    "America/Sao_Paulo": timezone(timedelta(hours=-3)),
    "America/Fortaleza": timezone(timedelta(hours=-3)),
    "America/Recife": timezone(timedelta(hours=-3)),
    "America/Bahia": timezone(timedelta(hours=-3)),
    "America/Belem": timezone(timedelta(hours=-3)),
    "America/Araguaina": timezone(timedelta(hours=-3)),
    "America/Maceio": timezone(timedelta(hours=-3)),
    "America/Santarem": timezone(timedelta(hours=-3)),
    "America/Manaus": timezone(timedelta(hours=-4)),
    "America/Cuiaba": timezone(timedelta(hours=-4)),
    "America/Porto_Velho": timezone(timedelta(hours=-4)),
    "America/Boa_Vista": timezone(timedelta(hours=-4)),
    "America/Campo_Grande": timezone(timedelta(hours=-4)),
    "America/Rio_Branco": timezone(timedelta(hours=-5)),
    "America/Eirunepe": timezone(timedelta(hours=-5)),
    "America/Noronha": timezone(timedelta(hours=-2)),
    "America/Argentina/Buenos_Aires": timezone(timedelta(hours=-3)),
    "America/Montevideo": timezone(timedelta(hours=-3)),
    "America/Bogota": timezone(timedelta(hours=-5)),
    "America/Lima": timezone(timedelta(hours=-5)),
    "Asia/Tokyo": timezone(timedelta(hours=9)),
    "Asia/Singapore": timezone(timedelta(hours=8)),
    "Asia/Shanghai": timezone(timedelta(hours=8)),
}


class DecimalConvention(StrEnum):
    """Explicit numeric formatting convention for parsing monetary amounts."""

    BR = "BR"
    US = "US"
    ISO = "ISO"
    AUTO = "AUTO"


class DateFormatMode(StrEnum):
    """Explicit date parsing convention."""

    ISO = "ISO"
    BR = "BR"
    US = "US"
    AUTO = "AUTO"


def default_decimal_places(currency: CurrencyCode) -> int:
    """Return the standard ISO 4217 minor-unit decimal places for `currency`."""
    if not isinstance(currency, CurrencyCode):
        raise TypeError(f"currency must be CurrencyCode, got {type(currency).__name__}")
    return _CURRENCY_DECIMAL_PLACES.get(currency.code, 2)


def _strip_accents_ascii(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def _parse_dc_marker(token: str) -> str:
    """Normalize and validate a debit/credit marker token; returns 'D' or 'C'."""
    if not isinstance(token, str):
        raise TypeError(f"dc_marker must be str, got {type(token).__name__}")
    if _CONTROL_CHAR_RE.search(token) is not None:
        raise InputSecurityError(
            "Debit/credit marker contains forbidden control characters",
            code="CONTROL_CHAR_IN_DC_MARKER",
        )
    normalized = _strip_accents_ascii(unicodedata.normalize("NFKC", token)).strip().upper()
    if normalized in _DEBIT_TOKENS:
        return "D"
    if normalized in _CREDIT_TOKENS:
        return "C"
    raise InputSecurityError(
        "Unrecognized debit/credit marker",
        code="INVALID_DC_MARKER",
    )


def _extract_leading_currency(
    text: str,
) -> tuple[str, tuple[str, frozenset[str]] | None]:
    for symbol, allowed in _CURRENCY_SYMBOLS:
        if text.startswith(symbol):
            rest = text[len(symbol) :]
            # Do not split an alphabetical token unless symbol ends in '$', '€', '£', '¥'.
            return rest.strip(), (symbol, allowed)

    match = re.match(r"^([A-Za-z]{3})(?=[\s(+\-\d])", text)
    if match is not None:
        code = match.group(1).upper()
        if code in _KNOWN_ISO_CURRENCIES:
            return text[3:].strip(), (code, frozenset({code}))

    return text, None


def _extract_trailing_currency(
    text: str,
) -> tuple[str, tuple[str, frozenset[str]] | None]:
    for symbol, allowed in _CURRENCY_SYMBOLS:
        if text.endswith(symbol):
            body = text[: -len(symbol)].strip()
            if body:
                return body, (symbol, allowed)

    match = re.match(r"^(.*?[\d\s+\-)])\s+([A-Za-z]{3})$", text)
    if match is not None:
        code = match.group(2).upper()
        if code in _KNOWN_ISO_CURRENCIES:
            return match.group(1).strip(), (code, frozenset({code}))

    return text, None


def _extract_trailing_dc(text: str) -> tuple[str, str | None]:
    ascii_folded = _strip_accents_ascii(text)
    match = _TRAILING_DC_RE.match(ascii_folded)
    if match is None:
        return text, None
    marker = match.group("marker").upper()
    if marker not in _ALL_DC_TOKENS:
        return text, None
    body = match.group("body").strip()
    if not body:
        return text, None
    return body, ("D" if marker in _DEBIT_TOKENS else "C")


def _split_unsigned_number(
    numeric: str,
    convention: DecimalConvention,
    decimal_places: int,
) -> tuple[str, str]:
    """Validate unsigned numeric string according to `convention` -> `(int_digits, frac_digits)`."""
    if not numeric:
        raise InputSecurityError("Amount contains no digits", code="INVALID_AMOUNT_FORMAT")

    if _SCIENTIFIC_RE.search(numeric) is not None:
        raise InputSecurityError(
            "Scientific notation is not allowed in monetary amounts",
            code="INVALID_AMOUNT_FORMAT",
            safe_context={"convention": convention.value},
        )

    if any(ch not in "0123456789.," for ch in numeric):
        raise InputSecurityError(
            "Monetary amount contains invalid characters",
            code="INVALID_AMOUNT_FORMAT",
            safe_context={"convention": convention.value},
        )

    if convention is DecimalConvention.ISO:
        if "," in numeric:
            raise InputSecurityError(
                "Comma is not permitted under ISO decimal convention",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )
        parts = numeric.split(".")
        if len(parts) == 1:
            int_part, frac_part = parts[0], ""
        elif len(parts) == 2:
            int_part, frac_part = parts[0], parts[1]
            if not int_part or not frac_part:
                raise InputSecurityError(
                    "Invalid decimal separator placement",
                    code="INVALID_AMOUNT_FORMAT",
                    safe_context={"convention": convention.value},
                )
        else:
            raise InputSecurityError(
                "Multiple decimal separators in ISO amount",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )
        return int_part, frac_part

    if convention is DecimalConvention.BR:
        comma_parts = numeric.split(",")
        if len(comma_parts) > 2:
            raise InputSecurityError(
                "Multiple decimal commas in BR amount",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )
        raw_int = comma_parts[0]
        frac_part = comma_parts[1] if len(comma_parts) == 2 else ""
        if len(comma_parts) == 2 and (not raw_int or not frac_part):
            raise InputSecurityError(
                "Invalid decimal comma placement in BR amount",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )
        if "." in frac_part:
            raise InputSecurityError(
                "Thousands separator cannot appear in fractional part",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )
        if "." in raw_int:
            if _BR_GROUPED_INT_RE.match(raw_int) is None:
                raise InputSecurityError(
                    "Invalid thousands grouping in BR amount",
                    code="INVALID_AMOUNT_FORMAT",
                    safe_context={"convention": convention.value},
                )
            int_part = raw_int.replace(".", "")
        else:
            if _DIGITS_ONLY_RE.match(raw_int) is None:
                raise InputSecurityError(
                    "Invalid integer part in BR amount",
                    code="INVALID_AMOUNT_FORMAT",
                    safe_context={"convention": convention.value},
                )
            int_part = raw_int
        return int_part, frac_part

    if convention is DecimalConvention.US:
        dot_parts = numeric.split(".")
        if len(dot_parts) > 2:
            raise InputSecurityError(
                "Multiple decimal dots in US amount",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )
        raw_int = dot_parts[0]
        frac_part = dot_parts[1] if len(dot_parts) == 2 else ""
        if len(dot_parts) == 2 and (not raw_int or not frac_part):
            raise InputSecurityError(
                "Invalid decimal dot placement in US amount",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )
        if "," in frac_part:
            raise InputSecurityError(
                "Thousands separator cannot appear in fractional part",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )
        if "," in raw_int:
            if _US_GROUPED_INT_RE.match(raw_int) is None:
                raise InputSecurityError(
                    "Invalid thousands grouping in US amount",
                    code="INVALID_AMOUNT_FORMAT",
                    safe_context={"convention": convention.value},
                )
            int_part = raw_int.replace(",", "")
        else:
            if _DIGITS_ONLY_RE.match(raw_int) is None:
                raise InputSecurityError(
                    "Invalid integer part in US amount",
                    code="INVALID_AMOUNT_FORMAT",
                    safe_context={"convention": convention.value},
                )
            int_part = raw_int
        return int_part, frac_part

    # DecimalConvention.AUTO: strict unambiguous parsing only.
    has_dot = "." in numeric
    has_comma = "," in numeric

    if not has_dot and not has_comma:
        if _DIGITS_ONLY_RE.match(numeric) is None:
            raise InputSecurityError(
                "Invalid integer amount",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )
        return numeric, ""

    if has_dot and has_comma:
        if numeric.rfind(",") > numeric.rfind("."):
            return _split_unsigned_number(numeric, DecimalConvention.BR, decimal_places)
        return _split_unsigned_number(numeric, DecimalConvention.US, decimal_places)

    sep = "." if has_dot else ","
    parts = numeric.split(sep)
    if len(parts) > 2:
        raise InputSecurityError(
            "Ambiguous repeated separator without explicit decimal convention",
            code="AMBIGUOUS_AMOUNT_FORMAT",
            safe_context={"convention": convention.value},
        )
    raw_int, raw_frac = parts[0], parts[1]
    if not raw_int or not raw_frac:
        raise InputSecurityError(
            "Invalid decimal separator placement",
            code="INVALID_AMOUNT_FORMAT",
            safe_context={"convention": convention.value},
        )
    if len(raw_frac) == 3:
        raise InputSecurityError(
            "Ambiguous 3-digit separator requires explicit BR or US decimal convention",
            code="AMBIGUOUS_AMOUNT_FORMAT",
            safe_context={"convention": convention.value},
        )
    return raw_int, raw_frac


def parse_money(
    raw: str,
    *,
    currency: CurrencyCode,
    convention: DecimalConvention = DecimalConvention.AUTO,
    decimal_places: int | None = None,
    allow_currency_symbol: bool = True,
    allow_dc_markers: bool = True,
    debit_is_negative: bool = True,
    external_dc_marker: str | None = None,
) -> Money:
    """Parse a raw monetary string into exact integer-minor `Money` without using float."""
    if not isinstance(raw, str):
        raise TypeError(f"raw amount must be str, got {type(raw).__name__}")
    if not isinstance(currency, CurrencyCode):
        raise TypeError(f"currency must be CurrencyCode, got {type(currency).__name__}")
    if not isinstance(convention, DecimalConvention):
        raise TypeError(
            f"convention must be DecimalConvention, got {type(convention).__name__}"
        )
    if not isinstance(allow_currency_symbol, bool):
        raise TypeError("allow_currency_symbol must be bool")
    if not isinstance(allow_dc_markers, bool):
        raise TypeError("allow_dc_markers must be bool")
    if not isinstance(debit_is_negative, bool):
        raise TypeError("debit_is_negative must be bool")

    expected_scale = (
        default_decimal_places(currency)
        if decimal_places is None
        else require_strict_int(decimal_places, "decimal_places", minimum=0, maximum=6)
    )

    if len(raw) > MAX_MONEY_INPUT_CHARS:
        raise InputSecurityError(
            "Monetary amount input exceeds maximum allowed length",
            code="AMOUNT_OUT_OF_RANGE",
            safe_context={"max_input_chars": MAX_MONEY_INPUT_CHARS},
        )

    if _CONTROL_CHAR_RE.search(raw) is not None:
        raise InputSecurityError(
            "Monetary amount contains forbidden control characters",
            code="CONTROL_CHAR_IN_AMOUNT",
        )

    text = unicodedata.normalize("NFKC", raw).replace("\u2212", "-").strip()
    if not text:
        raise InputSecurityError("Monetary amount is empty", code="EMPTY_AMOUNT")

    if _SPECIAL_NON_FINITE_RE.match(text) is not None:
        raise InputSecurityError(
            "Non-finite numeric literal is not allowed in monetary amounts",
            code="INVALID_AMOUNT_FORMAT",
            safe_context={"convention": convention.value},
        )

    sign_events: list[int] = []
    detected_currencies: list[tuple[str, frozenset[str]]] = []

    if external_dc_marker is not None:
        parsed_external_dc = _parse_dc_marker(external_dc_marker)
        dc_sign = (
            (-1 if parsed_external_dc == "D" else 1)
            if debit_is_negative
            else (1 if parsed_external_dc == "D" else -1)
        )
        sign_events.append(dc_sign)

    # 1. Outer accounting parentheses: (450,00) or (R$ 450,00)
    if text.startswith("(") and text.endswith(")"):
        sign_events.append(-1)
        text = text[1:-1].strip()

    # 2. Leading sign before currency symbol: -R$ 10,50
    if text.startswith(("-", "+")):
        sign_events.append(-1 if text[0] == "-" else 1)
        text = text[1:].strip()

    # 3. Leading currency symbol/code: R$ 10,50 or USD 10.50
    text, leading_curr = _extract_leading_currency(text)
    if leading_curr is not None:
        detected_currencies.append(leading_curr)

    # 4. Inner accounting parentheses after currency: R$ (450,00)
    if text.startswith("(") and text.endswith(")"):
        sign_events.append(-1)
        text = text[1:-1].strip()

    # 5. Leading sign after currency or inside parens: R$ -10,50 or (-450,00)
    while text.startswith(("-", "+")):
        sign_events.append(-1 if text[0] == "-" else 1)
        text = text[1:].strip()

    # 5b. Trailing +/- sign after trailing currency/marker: 100,00 BRL- or 450,00-
    while text.endswith(("-", "+")):
        sign_events.append(-1 if text[-1] == "-" else 1)
        text = text[:-1].strip()

    # 6. Trailing D/C marker and trailing currency symbol/code (in either order)
    text, trailing_dc = _extract_trailing_dc(text)
    if trailing_dc is not None:
        if not allow_dc_markers:
            raise InputSecurityError(
                "Debit/credit suffix markers are not permitted by configuration",
                code="DC_MARKER_NOT_ALLOWED",
            )
        dc_sign = (
            (-1 if trailing_dc == "D" else 1)
            if debit_is_negative
            else (1 if trailing_dc == "D" else -1)
        )
        sign_events.append(dc_sign)

    text, trailing_curr = _extract_trailing_currency(text)
    if trailing_curr is not None:
        detected_currencies.append(trailing_curr)

    if trailing_dc is None:
        text, trailing_dc_after_curr = _extract_trailing_dc(text)
        if trailing_dc_after_curr is not None:
            if not allow_dc_markers:
                raise InputSecurityError(
                    "Debit/credit suffix markers are not permitted by configuration",
                    code="DC_MARKER_NOT_ALLOWED",
                )
            dc_sign = (
                (-1 if trailing_dc_after_curr == "D" else 1)
                if debit_is_negative
                else (1 if trailing_dc_after_curr == "D" else -1)
            )
            sign_events.append(dc_sign)

    # 7. Trailing +/- sign: 450,00- or 450,00+
    while text.endswith(("-", "+")):
        sign_events.append(-1 if text[-1] == "-" else 1)
        text = text[:-1].strip()

    # 8. Catch parens wrapped inside trailing sign such as (450,00)-
    if text.startswith("(") and text.endswith(")"):
        sign_events.append(-1)
        text = text[1:-1].strip()

    if len(detected_currencies) > 1:
        raise InputSecurityError(
            "Multiple currency markers in a single monetary amount",
            code="INVALID_AMOUNT_FORMAT",
            safe_context={"marker_count": len(detected_currencies)},
        )

    if len(detected_currencies) == 1:
        if not allow_currency_symbol:
            raise InputSecurityError(
                "Currency symbol or code is not allowed in amount cell",
                code="CURRENCY_SYMBOL_NOT_ALLOWED",
            )
        marker_label, allowed_codes = detected_currencies[0]
        if currency.code not in allowed_codes:
            raise CurrencyMismatchError(
                "Currency symbol or code conflicts with expected currency",
                code="CURRENCY_SYMBOL_MISMATCH",
                safe_context={
                    "expected_currency": currency.code,
                    "detected_symbol": marker_label,
                },
            )

    if len(sign_events) > 1:
        raise InputSecurityError(
            "Conflicting or duplicate sign indicators in monetary amount",
            code="CONFLICTING_AMOUNT_SIGN",
            safe_context={"sign_indicator_count": len(sign_events)},
        )

    int_part, frac_part = _split_unsigned_number(text, convention, expected_scale)

    if len(int_part) > MAX_MONEY_DIGITS:
        raise InputSecurityError(
            "Monetary amount exceeds maximum allowed digit count",
            code="AMOUNT_OUT_OF_RANGE",
            safe_context={"max_digits": MAX_MONEY_DIGITS},
        )

    if len(frac_part) > expected_scale:
        raise InputSecurityError(
            "Monetary amount exceeds allowed decimal places",
            code="EXCESS_DECIMAL_PLACES",
            safe_context={
                "max_decimal_places": expected_scale,
                "actual_decimal_places": len(frac_part),
            },
        )

    canonical_decimal_str = f"{int_part}.{frac_part}" if frac_part else int_part
    scale_factor = Decimal(10) ** expected_scale
    precision = max(50, len(int_part) + expected_scale + 16)

    with localcontext() as ctx:
        ctx.prec = precision
        try:
            parsed = Decimal(canonical_decimal_str)
        except InvalidOperation as exc:
            raise InputSecurityError(
                "Failed to parse normalized decimal representation",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            ) from exc

        if not parsed.is_finite():
            raise InputSecurityError(
                "Non-finite decimal value in monetary amount",
                code="INVALID_AMOUNT_FORMAT",
                safe_context={"convention": convention.value},
            )

        scaled = parsed * scale_factor
        if scaled != scaled.to_integral_value():
            raise InputSecurityError(
                "Monetary amount cannot be represented exactly in minor units",
                code="EXCESS_DECIMAL_PLACES",
                safe_context={"max_decimal_places": expected_scale},
            )
        minor_units = int(scaled)

    sign = sign_events[0] if sign_events else 1
    if sign < 0:
        minor_units = -minor_units

    return Money(amount_minor=minor_units, currency=currency)


def resolve_timezone(
    timezone_name: str = "UTC",
    *,
    tz_offset: timezone | None = None,
) -> tzinfo:
    """Resolve an explicit timezone without relying on OS local timezone."""
    if tz_offset is not None:
        if not isinstance(tz_offset, timezone):
            raise TypeError(
                f"tz_offset must be datetime.timezone | None, got {type(tz_offset).__name__}"
            )
        return tz_offset

    require_non_empty_str(timezone_name, "timezone_name", use_config_error=True)
    if timezone_name in {"UTC", "Etc/UTC", "Z"}:
        return UTC

    fixed_match = _FIXED_OFFSET_TZ_RE.match(timezone_name)
    if fixed_match is not None:
        sign_str, hh_str, mm_str = fixed_match.groups()
        hours, minutes = int(hh_str), int(mm_str)
        if hours > 23 or minutes > 59:
            raise ConfigurationError(
                "Fixed timezone offset is out of valid range",
                code="INVALID_TIMEZONE",
                safe_context={"field": "timezone_name"},
            )
        delta = timedelta(hours=hours, minutes=minutes)
        return timezone(-delta if sign_str == "-" else delta)

    etc_match = _ETC_GMT_TZ_RE.match(timezone_name)
    if etc_match is not None:
        # POSIX Etc/GMT sign convention is inverted (Etc/GMT+3 == UTC-03:00).
        sign_str, hh_str = etc_match.groups()
        hours = int(hh_str)
        if hours > 14:
            raise ConfigurationError(
                "Etc/GMT offset is out of valid range",
                code="INVALID_TIMEZONE",
                safe_context={"field": "timezone_name"},
            )
        delta = timedelta(hours=hours)
        return timezone(-delta if sign_str == "+" else delta)

    try:
        return ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError as exc:
        if not available_timezones():
            fallback = _FIXED_OFFSET_IANA_FALLBACK.get(timezone_name)
            if fallback is not None:
                return fallback
            raise ConfigurationError(
                "IANA timezone database is unavailable and no safe fixed-offset fallback exists",
                code="TIMEZONE_DATA_UNAVAILABLE",
                safe_context={"field": "timezone_name"},
            ) from exc
        raise ConfigurationError(
            "Unknown IANA timezone identifier",
            code="UNKNOWN_TIMEZONE",
            safe_context={"field": "timezone_name"},
        ) from exc


def _parse_iso_timestamp(
    text: str,
    *,
    timezone_name: str,
    tz_offset: timezone | None,
    allow_naive_timestamp: bool,
) -> date:
    match = _ISO_TIMESTAMP_RE.match(text)
    if match is None:
        raise InputSecurityError(
            "Invalid ISO-8601 timestamp format",
            code="INVALID_DATE_FORMAT",
        )
    year_s, month_s, day_s, hour_s, minute_s, second_s, frac_s, offset_s = match.groups()
    if offset_s is None and not allow_naive_timestamp:
        raise InputSecurityError(
            "Timestamp without explicit timezone offset is not permitted",
            code="NAIVE_TIMESTAMP_NOT_ALLOWED",
        )

    # Normalize fractional seconds to microseconds (truncating sub-microsecond digits).
    microsecond = 0
    if frac_s is not None:
        padded = (frac_s + "000000")[:6]
        microsecond = int(padded)

    tz_parsed: tzinfo | None
    target_tz: tzinfo | None = None
    if offset_s is None:
        tz_parsed = None
    else:
        target_tz = resolve_timezone(timezone_name, tz_offset=tz_offset)
        if offset_s.upper() == "Z":
            tz_parsed = UTC
        else:
            sign = -1 if offset_s[0] == "-" else 1
            digits = offset_s[1:].replace(":", "")
            off_hours = int(digits[:2])
            off_minutes = int(digits[2:4])
            if off_hours > 23 or off_minutes > 59:
                raise InputSecurityError(
                    "Timestamp timezone offset is out of range",
                    code="INVALID_DATE_FORMAT",
                )
            tz_parsed = timezone(sign * timedelta(hours=off_hours, minutes=off_minutes))

    try:
        dt = datetime(
            int(year_s),
            int(month_s),
            int(day_s),
            int(hour_s),
            int(minute_s),
            int(second_s) if second_s is not None else 0,
            microsecond,
            tzinfo=tz_parsed,
        )
    except ValueError as exc:
        raise InputSecurityError(
            "Timestamp contains invalid calendar date or clock time",
            code="INVALID_DATE_VALUE",
        ) from exc

    if target_tz is not None:
        return dt.astimezone(target_tz).date()
    return dt.date()


def _validate_timezone_arg_syntax(
    timezone_name: str,
    tz_offset: timezone | None,
) -> None:
    if tz_offset is not None:
        if not isinstance(tz_offset, timezone):
            raise TypeError(
                f"tz_offset must be datetime.timezone | None, got {type(tz_offset).__name__}"
            )
        return
    require_non_empty_str(timezone_name, "timezone_name", use_config_error=True)
    if _CONTROL_CHAR_RE.search(timezone_name) is not None or ".." in timezone_name:
        raise ConfigurationError(
            "timezone_name contains forbidden characters",
            code="INVALID_TIMEZONE",
            safe_context={"field": "timezone_name"},
        )


def _validate_custom_date_format(fmt: str) -> None:
    require_non_empty_str(fmt, "custom_date_format", use_config_error=True)
    for directive in _LOCALE_DEPENDENT_DIRECTIVES:
        if directive in fmt:
            raise ConfigurationError(
                "Locale-dependent date format directives are forbidden",
                code="LOCALE_DEPENDENT_DATE_FORMAT",
                safe_context={"directive": directive},
            )


def parse_date(
    raw: str,
    *,
    mode: DateFormatMode = DateFormatMode.AUTO,
    timezone_name: str = "UTC",
    tz_offset: timezone | None = None,
    custom_format: str | None = None,
    allow_naive_timestamp: bool = False,
) -> date:
    """Parse a raw date or ISO timestamp string deterministically without OS locale/timezone."""
    if not isinstance(raw, str):
        raise TypeError(f"raw date must be str, got {type(raw).__name__}")
    if not isinstance(mode, DateFormatMode):
        raise TypeError(f"mode must be DateFormatMode, got {type(mode).__name__}")
    if not isinstance(allow_naive_timestamp, bool):
        raise TypeError("allow_naive_timestamp must be bool")

    if _CONTROL_CHAR_RE.search(raw) is not None:
        raise InputSecurityError(
            "Date value contains forbidden control characters",
            code="CONTROL_CHAR_IN_DATE",
        )

    text = unicodedata.normalize("NFKC", raw).strip()
    if not text:
        raise InputSecurityError("Date value is empty", code="EMPTY_DATE")

    _validate_timezone_arg_syntax(timezone_name, tz_offset)

    if custom_format is not None:
        _validate_custom_date_format(custom_format)
        has_time = any(d in custom_format for d in _TIME_DIRECTIVES)
        has_tz = "%z" in custom_format
        if has_time and not has_tz and not allow_naive_timestamp:
            raise InputSecurityError(
                "Custom timestamp format without %z requires explicit timezone offset",
                code="NAIVE_TIMESTAMP_NOT_ALLOWED",
            )
        try:
            parsed_dt = datetime.strptime(text, custom_format)
        except ValueError as exc:
            raise InputSecurityError(
                "Date value does not match configured custom format",
                code="INVALID_DATE_FORMAT",
            ) from exc
        if parsed_dt.tzinfo is not None:
            target_tz = resolve_timezone(timezone_name, tz_offset=tz_offset)
            return parsed_dt.astimezone(target_tz).date()
        return parsed_dt.date()

    if mode in (DateFormatMode.ISO, DateFormatMode.AUTO):
        iso_date = _ISO_DATE_RE.match(text)
        if iso_date is not None:
            year_s, month_s, day_s = iso_date.groups()
            try:
                return date(int(year_s), int(month_s), int(day_s))
            except ValueError as exc:
                raise InputSecurityError(
                    "Invalid calendar date",
                    code="INVALID_DATE_VALUE",
                ) from exc

        if _ISO_TIMESTAMP_RE.match(text) is not None:
            return _parse_iso_timestamp(
                text,
                timezone_name=timezone_name,
                tz_offset=tz_offset,
                allow_naive_timestamp=allow_naive_timestamp,
            )

        if mode is DateFormatMode.AUTO and _SLASH_DATE_RE.match(text) is not None:
            raise InputSecurityError(
                "Ambiguous slash date format requires explicit BR or US date mode",
                code="AMBIGUOUS_DATE_FORMAT",
                safe_context={"mode": mode.value},
            )

        raise InputSecurityError(
            "Date value does not match expected ISO-8601 format",
            code="INVALID_DATE_FORMAT",
            safe_context={"mode": mode.value},
        )

    slash_match = _SLASH_DATE_RE.match(text)
    if slash_match is None:
        raise InputSecurityError(
            "Date value does not match expected DD/MM/YYYY or MM/DD/YYYY format",
            code="INVALID_DATE_FORMAT",
            safe_context={"mode": mode.value},
        )

    first_s, second_s, year_s = slash_match.groups()
    first, second, year = int(first_s), int(second_s), int(year_s)
    day, month = (first, second) if mode is DateFormatMode.BR else (second, first)
    try:
        return date(year, month, day)
    except ValueError as exc:
        raise InputSecurityError(
            "Invalid calendar date for configured date mode",
            code="INVALID_DATE_VALUE",
            safe_context={"mode": mode.value},
        ) from exc


def normalize_description(raw: str) -> str:
    """Return a locale-independent, NFKC-normalized, single-spaced canonical uppercase string."""
    if not isinstance(raw, str):
        raise TypeError(f"description must be str, got {type(raw).__name__}")

    normalized = unicodedata.normalize("NFKC", raw)
    cleaned_chars: list[str] = []
    for ch in normalized:
        if ch in ("\t", "\r", "\n"):
            cleaned_chars.append(" ")
            continue
        category = unicodedata.category(ch)
        if category in ("Cc", "Cf"):
            continue
        cleaned_chars.append(ch)

    collapsed = _WHITESPACE_RUN_RE.sub(" ", "".join(cleaned_chars)).strip()
    if not collapsed:
        return ""
    return unicodedata.normalize("NFKC", collapsed.casefold().upper())


def normalize_optional_identifier(raw: str | None) -> str | None:
    """Normalize an optional identifier (such as strong_key) preserving case safely."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise TypeError(f"identifier must be str | None, got {type(raw).__name__}")

    normalized = unicodedata.normalize("NFKC", raw)
    cleaned_chars: list[str] = []
    for ch in normalized:
        if ch in ("\t", "\r", "\n"):
            cleaned_chars.append(" ")
            continue
        if unicodedata.category(ch) in ("Cc", "Cf"):
            continue
        cleaned_chars.append(ch)

    collapsed = _WHITESPACE_RUN_RE.sub(" ", "".join(cleaned_chars)).strip()
    return collapsed or None


def build_raw_fingerprint(raw_row: Sequence[str] | Mapping[str, str]) -> str:
    """Return a deterministic 64-char SHA-256 hex digest of a raw normalized UTF-8 row."""
    payload: object
    if isinstance(raw_row, Mapping):
        normalized_map: dict[str, str] = {}
        for key, value in sorted(raw_row.items()):
            if not isinstance(key, str) or not isinstance(value, str):
                raise TypeError("raw_row mapping keys and values must be str")
            normalized_map[unicodedata.normalize("NFC", key)] = unicodedata.normalize("NFC", value)
        payload = {"kind": "mapping", "fields": normalized_map}
    elif isinstance(raw_row, Sequence) and not isinstance(raw_row, (str, bytes, bytearray)):
        normalized_list: list[str] = []
        for item in raw_row:
            if not isinstance(item, str):
                raise TypeError("raw_row sequence elements must be str")
            normalized_list.append(unicodedata.normalize("NFC", item))
        payload = {"kind": "sequence", "fields": normalized_list}
    else:
        raise TypeError("raw_row must be a Sequence[str] or Mapping[str, str]")

    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_canonical_content_key(
    *,
    side: Side,
    money: Money,
    booking_date: date,
    batch_namespace: str = "",
    value_date: date | None = None,
    description_normalized: str = "",
    strong_key: str | None = None,
    counterparty: str | None = None,
    tags: Sequence[tuple[str, str]] = (),
) -> str:
    """Return an order-independent, PII-free SHA-256 hex key of canonical record business fields."""
    if not isinstance(side, Side):
        raise TypeError(f"side must be Side, got {type(side).__name__}")
    if not isinstance(money, Money):
        raise TypeError(f"money must be Money, got {type(money).__name__}")
    require_plain_date(booking_date, "booking_date")
    if value_date is not None:
        require_plain_date(value_date, "value_date")
    if not isinstance(batch_namespace, str):
        raise TypeError("batch_namespace must be str")
    if not isinstance(description_normalized, str):
        raise TypeError("description_normalized must be str")

    canonical_payload = {
        "amount_minor": money.amount_minor,
        "batch_namespace": batch_namespace,
        "booking_date": booking_date.isoformat(),
        "counterparty": counterparty,
        "currency": money.currency.code,
        "description_normalized": description_normalized,
        "side": side.value,
        "strong_key": strong_key,
        "tags": sorted([k, v] for k, v in tags),
        "value_date": value_date.isoformat() if value_date is not None else None,
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_record_id(
    *,
    side: Side,
    money: Money,
    booking_date: date,
    occurrence: int = 1,
    batch_namespace: str = "",
    value_date: date | None = None,
    description_normalized: str = "",
    strong_key: str | None = None,
    counterparty: str | None = None,
    tags: Sequence[tuple[str, str]] = (),
) -> str:
    """Build a deterministic, permutation-invariant, PII-free canonical record identifier.

    Two identical transactions in the same batch receive distinct identifiers via
    `occurrence` (`#1`, `#2`, ...) without depending on physical file row numbers.
    """
    occ = require_strict_int(occurrence, "occurrence", minimum=1)
    content_digest = build_canonical_content_key(
        side=side,
        money=money,
        booking_date=booking_date,
        batch_namespace=batch_namespace,
        value_date=value_date,
        description_normalized=description_normalized,
        strong_key=strong_key,
        counterparty=counterparty,
        tags=tags,
    )
    return f"{side.value.lower()}-{content_digest[:20]}#{occ}"


class DefaultRecordNormalizer:
    """Deterministic `RecordNormalizer` implementation normalizing text fields and tag order."""

    def normalize(
        self,
        record: CanonicalRecord,
        *,
        config: ReconciliationConfig,
    ) -> CanonicalRecord:
        """Return a canonically normalized copy of `record` without mutating amounts or IDs."""
        if not isinstance(record, CanonicalRecord):
            raise TypeError(f"record must be CanonicalRecord, got {type(record).__name__}")
        if not isinstance(config, ReconciliationConfig):
            raise TypeError(f"config must be ReconciliationConfig, got {type(config).__name__}")

        normalized_desc = normalize_description(record.description_normalized)
        normalized_cp = (
            normalize_description(record.counterparty) or None
            if record.counterparty is not None
            else None
        )
        normalized_key = normalize_optional_identifier(record.strong_key)
        normalized_tags = tuple(
            sorted(
                (
                    normalize_optional_identifier(k) or k.strip(),
                    normalize_description(v),
                )
                for k, v in record.tags
            )
        )
        return CanonicalRecord(
            record_id=record.record_id,
            side=record.side,
            money=record.money,
            booking_date=record.booking_date,
            value_date=record.value_date,
            description_normalized=normalized_desc,
            strong_key=normalized_key,
            counterparty=normalized_cp,
            provenance=record.provenance,
            tags=normalized_tags,
        )


__all__ = [
    "MAX_MONEY_DIGITS",
    "MAX_MONEY_INPUT_CHARS",
    "DateFormatMode",
    "DecimalConvention",
    "DefaultRecordNormalizer",
    "build_canonical_content_key",
    "build_raw_fingerprint",
    "build_record_id",
    "default_decimal_places",
    "normalize_description",
    "normalize_optional_identifier",
    "parse_date",
    "parse_money",
    "resolve_timezone",
]
