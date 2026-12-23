"""Unit tests for configuration policies, budgets, fingerprinting, and LastroError safety."""

from __future__ import annotations

from typing import cast

import pytest

from lastro.domain.config import (
    CalendarMode,
    DateWindowPolicy,
    ReconciliationConfig,
    ResourceBudgets,
    TolerancePolicy,
)
from lastro.domain.errors import ConfigurationError, LastroError, SafeContextValue
from lastro.domain.money import FeeRule, RoundingMode


class TestResourceBudgets:
    def test_defaults_are_valid(self) -> None:
        budgets = ResourceBudgets()
        assert budgets.max_file_bytes == 100 * 1024 * 1024
        assert budgets.max_group_size == 6
        assert budgets.max_component_size == 128

    def test_rejects_bool_float_non_positive_and_incoherent_group_size(self) -> None:
        with pytest.raises(ConfigurationError):
            ResourceBudgets(max_file_bytes=cast(int, True))
        with pytest.raises(ConfigurationError):
            ResourceBudgets(max_rows_per_side=cast(int, 10.5))
        with pytest.raises(ConfigurationError):
            ResourceBudgets(max_group_size=1)
        with pytest.raises(ConfigurationError):
            ResourceBudgets(max_component_size=4, max_group_size=5)
        with pytest.raises(ConfigurationError):
            ResourceBudgets(max_zip_expansion_ratio=0)
        with pytest.raises(ConfigurationError):
            ResourceBudgets(max_xml_depth=0)


class TestDateWindowAndTolerance:
    def test_date_window_validation(self) -> None:
        policy = DateWindowPolicy(
            days_before=2,
            days_after=5,
            calendar_mode=CalendarMode.BUSINESS_DAYS,
            timezone_name="America/Sao_Paulo",
        )
        assert policy.timezone_name == "America/Sao_Paulo"

        with pytest.raises(ConfigurationError):
            DateWindowPolicy(days_before=-1)
        with pytest.raises(ConfigurationError):
            DateWindowPolicy(days_after=cast(int, False))
        with pytest.raises(ConfigurationError):
            DateWindowPolicy(timezone_name="")
        with pytest.raises(ConfigurationError):
            DateWindowPolicy(timezone_name="../etc/passwd")
        with pytest.raises(ConfigurationError):
            DateWindowPolicy(timezone_name="Bad Timezone!")
        with pytest.raises(ConfigurationError):
            DateWindowPolicy(timezone_name="NotAReal/Zone")

    def test_date_window_rejects_unknown_zone_even_without_tzdata(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from zoneinfo import ZoneInfoNotFoundError

        import lastro.domain.config as config_mod

        def fail_zoneinfo(name: str) -> object:
            raise ZoneInfoNotFoundError(name)

        monkeypatch.setattr(config_mod, "available_timezones", lambda: set())
        monkeypatch.setattr(config_mod, "ZoneInfo", fail_zoneinfo)

        # Supported fixed-offset fallbacks remain valid
        assert DateWindowPolicy(timezone_name="UTC").timezone_name == "UTC"
        assert (
            DateWindowPolicy(timezone_name="America/Sao_Paulo").timezone_name
            == "America/Sao_Paulo"
        )
        assert DateWindowPolicy(timezone_name="UTC-03:00").timezone_name == "UTC-03:00"

        # Fake or unsupported zones fail deterministically with ConfigurationError
        with pytest.raises(ConfigurationError) as exc_info:
            DateWindowPolicy(timezone_name="NotAReal/Zone")
        assert exc_info.value.code == "TIMEZONE_DATA_UNAVAILABLE"

    def test_tolerance_policy_forbids_cross_currency_in_v1(self) -> None:
        tol = TolerancePolicy(max_residual_minor=5, tie_epsilon=10)
        assert tol.allow_cross_currency is False

        with pytest.raises(ConfigurationError) as exc_info:
            TolerancePolicy(allow_cross_currency=True)
        assert exc_info.value.code == "UNSUPPORTED_CROSS_CURRENCY"

        with pytest.raises(ConfigurationError):
            TolerancePolicy(max_residual_minor=-1)
        with pytest.raises(ConfigurationError):
            TolerancePolicy(tie_epsilon=cast(int, 1.5))


class TestReconciliationConfig:
    def test_fingerprint_is_deterministic_and_sensitive_to_changes(self) -> None:
        cfg_a = ReconciliationConfig(
            window=DateWindowPolicy(days_before=1, days_after=3),
            tolerance=TolerancePolicy(max_residual_minor=2, tie_epsilon=5),
            fee_rules=(FeeRule(name="mdr", rate_bps=250),),
            seed=42,
        )
        cfg_b = ReconciliationConfig(
            window=DateWindowPolicy(days_before=1, days_after=3),
            tolerance=TolerancePolicy(max_residual_minor=2, tie_epsilon=5),
            fee_rules=(FeeRule(name="mdr", rate_bps=250),),
            seed=42,
        )
        cfg_c = ReconciliationConfig(
            window=DateWindowPolicy(days_before=1, days_after=3),
            tolerance=TolerancePolicy(max_residual_minor=2, tie_epsilon=5),
            fee_rules=(FeeRule(name="mdr", rate_bps=250),),
            rounding_mode=RoundingMode.HALF_EVEN,
            seed=42,
        )

        fp_a = cfg_a.fingerprint()
        assert len(fp_a) == 64
        assert fp_a == cfg_b.fingerprint()
        assert fp_a != cfg_c.fingerprint()

    def test_rejects_duplicate_fee_rule_names(self) -> None:
        with pytest.raises(ConfigurationError) as exc_info:
            ReconciliationConfig(
                fee_rules=(
                    FeeRule(name="mdr", rate_bps=200),
                    FeeRule(name="mdr", rate_bps=300),
                )
            )
        assert exc_info.value.code == "DUPLICATE_FEE_RULE"


class TestLastroErrorSafety:
    def test_safe_context_is_immutable_and_rejects_non_primitives(self) -> None:
        err = LastroError(
            "line1\r\nforged",
            code="TEST_ERR",
            safe_context={"count": 3, "flag": True, "label": "ok\nvalue"},
        )
        assert err.code == "TEST_ERR"
        assert "\n" not in err.message
        assert "\n" not in str(err.safe_context["label"])

        with pytest.raises(TypeError):
            err.safe_context["count"] = 99  # type: ignore[index]

        with pytest.raises(TypeError):
            LastroError(
                "bad context",
                safe_context={"raw": cast(SafeContextValue, {"secret": "cpf"})},
            )

        with pytest.raises(TypeError):
            LastroError(
                "bad float",
                safe_context={"amount": cast(SafeContextValue, 12.34)},
            )
