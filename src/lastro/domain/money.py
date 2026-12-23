"""Monetary value objects, currency codes, rounding modes, and deterministic fee rules."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import (
    ROUND_CEILING,
    ROUND_FLOOR,
    ROUND_HALF_EVEN,
    ROUND_HALF_UP,
    Decimal,
    localcontext,
)
from enum import StrEnum

from lastro.domain._validation import require_non_empty_str, require_strict_int
from lastro.domain.errors import CurrencyMismatchError

_DECIMAL_ROUNDING_MAP: dict[str, str] = {
    "HALF_EVEN": ROUND_HALF_EVEN,
    "HALF_UP": ROUND_HALF_UP,
    "FLOOR": ROUND_FLOOR,
    "CEILING": ROUND_CEILING,
}


class RoundingMode(StrEnum):
    """Explicit rounding policies for deterministic financial arithmetic."""

    HALF_EVEN = "HALF_EVEN"
    HALF_UP = "HALF_UP"
    FLOOR = "FLOOR"
    CEILING = "CEILING"

    def to_decimal_rounding(self) -> str:
        """Return the matching stdlib `decimal` rounding constant."""
        return _DECIMAL_ROUNDING_MAP[self.value]


class FeeCalculationOrder(StrEnum):
    """Defines whether fees are computed per item before summing or after summing."""

    BEFORE_SUM = "BEFORE_SUM"
    AFTER_SUM = "AFTER_SUM"


@dataclass(frozen=True, slots=True, order=True)
class CurrencyCode:
    """Validated ISO 4217 three-letter uppercase ASCII currency code."""

    code: str

    def __post_init__(self) -> None:
        if not isinstance(self.code, str):
            raise TypeError(f"currency code must be str, got {type(self.code).__name__}")
        if len(self.code) != 3 or not self.code.isascii() or not self.code.isalpha():
            raise ValueError("currency code must be exactly 3 ASCII letters (ISO 4217)")
        if not self.code.isupper():
            raise ValueError("currency code must be uppercase ASCII (e.g. 'BRL', 'USD')")

    def __str__(self) -> str:
        return self.code


@dataclass(frozen=True, slots=True)
class Money:
    """Immutable monetary amount represented strictly in integer minor units.

    Floating-point values and booleans are rejected at runtime. Operations between
    different currencies always raise `CurrencyMismatchError`.
    """

    amount_minor: int
    currency: CurrencyCode

    def __post_init__(self) -> None:
        require_strict_int(self.amount_minor, "amount_minor")
        if not isinstance(self.currency, CurrencyCode):
            raise TypeError(
                f"currency must be a CurrencyCode instance, got {type(self.currency).__name__}"
            )

    @classmethod
    def zero(cls, currency: CurrencyCode) -> Money:
        """Construct a zero-value Money instance for the given currency."""
        return cls(amount_minor=0, currency=currency)

    def _ensure_same_currency(self, other: Money) -> None:
        if not isinstance(other, Money):
            raise TypeError(f"expected Money operand, got {type(other).__name__}")
        if self.currency != other.currency:
            raise CurrencyMismatchError(
                "Cannot combine monetary amounts with different currencies",
                safe_context={
                    "left_currency": self.currency.code,
                    "right_currency": other.currency.code,
                },
            )

    def add(self, other: Money) -> Money:
        """Return the sum of two Money amounts in the same currency."""
        self._ensure_same_currency(other)
        return Money(amount_minor=self.amount_minor + other.amount_minor, currency=self.currency)

    def sub(self, other: Money) -> Money:
        """Return the difference of two Money amounts in the same currency."""
        self._ensure_same_currency(other)
        return Money(amount_minor=self.amount_minor - other.amount_minor, currency=self.currency)

    def neg(self) -> Money:
        """Return the negated monetary amount."""
        return Money(amount_minor=-self.amount_minor, currency=self.currency)

    def abs(self) -> Money:
        """Return the absolute monetary amount."""
        return Money(amount_minor=abs(self.amount_minor), currency=self.currency)

    def __add__(self, other: object) -> Money:
        if not isinstance(other, Money):
            return NotImplemented
        return self.add(other)

    def __sub__(self, other: object) -> Money:
        if not isinstance(other, Money):
            return NotImplemented
        return self.sub(other)

    def __neg__(self) -> Money:
        return self.neg()

    def __abs__(self) -> Money:
        return self.abs()

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._ensure_same_currency(other)
        return self.amount_minor < other.amount_minor

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._ensure_same_currency(other)
        return self.amount_minor <= other.amount_minor

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._ensure_same_currency(other)
        return self.amount_minor > other.amount_minor

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._ensure_same_currency(other)
        return self.amount_minor >= other.amount_minor


@dataclass(frozen=True, slots=True)
class FeeRule:
    """Deterministic integer-based fee rule using basis points and optional fixed/bounds.

    By default `bps_scale=10_000`, so `rate_bps=279` represents `2.79%`.
    """

    name: str
    rate_bps: int = 0
    fixed_minor: int = 0
    bps_scale: int = 10_000
    min_fee_minor: int | None = None
    max_fee_minor: int | None = None

    def __post_init__(self) -> None:
        require_non_empty_str(self.name, "name", use_config_error=True)
        require_strict_int(self.rate_bps, "rate_bps", minimum=0, use_config_error=True)
        require_strict_int(self.fixed_minor, "fixed_minor", minimum=0, use_config_error=True)
        require_strict_int(self.bps_scale, "bps_scale", minimum=1, use_config_error=True)
        if self.min_fee_minor is not None:
            require_strict_int(
                self.min_fee_minor, "min_fee_minor", minimum=0, use_config_error=True
            )
        if self.max_fee_minor is not None:
            require_strict_int(
                self.max_fee_minor, "max_fee_minor", minimum=0, use_config_error=True
            )
        if (
            self.min_fee_minor is not None
            and self.max_fee_minor is not None
            and self.min_fee_minor > self.max_fee_minor
        ):
            raise ValueError("min_fee_minor must be <= max_fee_minor")

    def compute_fee_minor(
        self,
        gross_minor: int,
        rounding: RoundingMode = RoundingMode.HALF_UP,
    ) -> int:
        """Compute deterministic integer minor-unit fee without using float."""
        require_strict_int(gross_minor, "gross_minor", minimum=0)
        if not isinstance(rounding, RoundingMode):
            raise TypeError(f"rounding must be RoundingMode, got {type(rounding).__name__}")

        precision = max(50, len(str(gross_minor)) + len(str(self.rate_bps)) + 16)
        with localcontext() as ctx:
            ctx.prec = precision
            variable_exact = (Decimal(gross_minor) * Decimal(self.rate_bps)) / Decimal(
                self.bps_scale
            )
            variable_minor = int(
                variable_exact.quantize(Decimal(1), rounding=rounding.to_decimal_rounding())
            )

        fee = variable_minor + self.fixed_minor
        if self.min_fee_minor is not None and fee < self.min_fee_minor:
            fee = self.min_fee_minor
        if self.max_fee_minor is not None and fee > self.max_fee_minor:
            fee = self.max_fee_minor
        return fee


__all__ = [
    "CurrencyCode",
    "FeeCalculationOrder",
    "FeeRule",
    "Money",
    "RoundingMode",
]
