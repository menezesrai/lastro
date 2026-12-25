"""Tests for `lastro.io.config_loader` (`lastro.toml` parsing, validation, and security)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from lastro.domain.errors import ConfigurationError, InputSecurityError, ResourceLimitError
from lastro.domain.money import CurrencyCode, FeeRule
from lastro.io import MAX_CONFIG_BYTES, RunFileConfig, SideFileConfig, load_run_config


def _write_toml(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


class TestConfigLoaderValid:
    def test_loads_complete_lastro_toml_with_all_sections(self, tmp_path: Path) -> None:
        cfg_path = _write_toml(
            tmp_path / "lastro.toml",
            """
[run]
engine = "global"
currency = "brl"
timezone = "America/Sao_Paulo"
permissive = true
no_ofx_fitid_key = true
allow_naive_timestamps = true
seed = 42

[window]
days_before = 3
days_after = 5
calendar_mode = "business"

[tolerance]
max_residual_minor = 10
tie_epsilon = 2

[budgets]
max_component_size = 64
max_group_size = 4
max_search_nodes = 10000
component_timeout_ms = 1500

[fees]
rounding = "half_even"
order = "after_sum"

[[fees.rules]]
name = "mdr"
rate_bps = 279
fixed_minor = 50
min_fee_minor = 100
max_fee_minor = 50000

[[fees.rules]]
name = "pix"
rate_bps = 0
fixed_minor = 35

[left]
format = "csv"
encoding = "cp1252"
delimiter = ";"
skip_rows = 4
date_format = "br"
decimal_convention = "br"
date_col = "Data Lançamento"
value_date_col = "Data Valor"
credit_col = "Crédito"
debit_col = "Débito"
desc_col = "Descrição"
currency_col = "Moeda"
strong_key_col = "NSU"
counterparty_col = "Favorecido"
ignore_description_patterns = ["saldo anterior", "saldo do dia"]

[right]
format = "ofx"
encoding = "utf-8"
delimiter = ","
skip_rows = 0
date_format = "iso"
decimal_convention = "us"
date_col = "date"
amount_col = "amount"
desc_col = ""

[output]
overwrite = true
redact_html = false
redact_csv = false
redact_json = true
csv_delimiter = ","
""",
        )

        cfg = load_run_config(cfg_path, base_dir=tmp_path)
        assert isinstance(cfg, RunFileConfig)
        assert cfg.engine == "global"
        assert cfg.currency == CurrencyCode("BRL")
        assert cfg.timezone == "America/Sao_Paulo"
        assert cfg.permissive is True
        assert cfg.no_ofx_fitid_key is True
        assert cfg.allow_naive_timestamps is True
        assert cfg.seed == 42

        assert cfg.days_before == 3
        assert cfg.days_after == 5
        assert cfg.calendar_mode == "business"

        assert cfg.max_residual_minor == 10
        assert cfg.tie_epsilon == 2

        assert cfg.max_component_size == 64
        assert cfg.max_group_size == 4
        assert cfg.max_search_nodes == 10_000
        assert cfg.component_timeout_ms == 1_500

        assert cfg.rounding == "half_even"
        assert cfg.fee_order == "after_sum"
        assert cfg.fee_rules == (
            FeeRule(
                name="mdr",
                rate_bps=279,
                fixed_minor=50,
                min_fee_minor=100,
                max_fee_minor=50_000,
            ),
            FeeRule(name="pix", rate_bps=0, fixed_minor=35),
        )

        assert cfg.left == SideFileConfig(
            format="csv",
            encoding="cp1252",
            delimiter=";",
            skip_rows=4,
            date_format="br",
            decimal_convention="br",
            date_col="Data Lançamento",
            value_date_col="Data Valor",
            amount_col=None,
            credit_col="Crédito",
            debit_col="Débito",
            desc_col="Descrição",
            currency_col="Moeda",
            strong_key_col="NSU",
            counterparty_col="Favorecido",
            ignore_description_patterns=("saldo anterior", "saldo do dia"),
        )
        assert cfg.right == SideFileConfig(
            format="ofx",
            encoding="utf-8",
            delimiter=",",
            skip_rows=0,
            date_format="iso",
            decimal_convention="us",
            date_col="date",
            amount_col="amount",
            desc_col="",
        )
        assert cfg.overwrite is True
        assert cfg.redact_html is False
        assert cfg.redact_csv is False
        assert cfg.redact_json is True
        assert cfg.csv_delimiter == ","

    def test_empty_toml_returns_unset_defaults(self, tmp_path: Path) -> None:
        cfg_path = _write_toml(tmp_path / "empty.toml", "# empty config\n")
        cfg = load_run_config(cfg_path, base_dir=tmp_path)
        assert cfg == RunFileConfig()

    def test_loads_xlsx_format_sheet_and_window_holidays(self, tmp_path: Path) -> None:
        cfg_path = _write_toml(
            tmp_path / "v12.toml",
            """
[window]
days_before = 0
days_after = 2
calendar_mode = "business"
holidays_preset = "br_national"
holidays = ["2026-07-09", "2026-01-25", "2026-07-09"]

[left]
format = "xlsx"
sheet = "Lançamentos"
date_col = "Data"
amount_col = "Valor"

[right]
format = "ofx"
""",
        )
        cfg = load_run_config(cfg_path, base_dir=tmp_path)
        assert cfg.holidays_preset == "br_national"
        assert cfg.holidays == (date(2026, 1, 25), date(2026, 7, 9))
        assert cfg.left.format == "xlsx"
        assert cfg.left.sheet == "Lançamentos"
        assert cfg.right.format == "ofx"
        assert cfg.right.sheet is None

    def test_loads_matching_description_weight_and_run_decisions_file(
        self, tmp_path: Path
    ) -> None:
        cfg_path = _write_toml(
            tmp_path / "r2.toml",
            """
[run]
decisions_file = "decisions.json"

[matching]
description_weight = 500
""",
        )
        cfg = load_run_config(cfg_path, base_dir=tmp_path)
        assert cfg.decisions_file == "decisions.json"
        assert cfg.description_weight == 500

    def test_loads_id_col_and_record_id_col_with_strict_validation(
        self, tmp_path: Path
    ) -> None:
        cfg_path = _write_toml(
            tmp_path / "id_cols.toml",
            """
[left]
id_col = "id_erp"

[right]
record_id_col = "id_banco"
""",
        )
        cfg = load_run_config(cfg_path, base_dir=tmp_path)
        assert cfg.left.id_col == "id_erp"
        assert cfg.right.id_col == "id_banco"

        both_path = _write_toml(
            tmp_path / "both_id_cols.toml",
            """
[left]
id_col = "id"
record_id_col = "codigo"
""",
        )
        with pytest.raises(ConfigurationError) as both_exc:
            load_run_config(both_path, base_dir=tmp_path)
        assert both_exc.value.code == "INVALID_COLUMN_MAPPING"

        for idx, bad_content in enumerate(
            (
                '[left]\nid_col = ""\n',
                '[left]\nid_col = "   "\n',
                "[left]\nid_col = 123\n",
                "[left]\nid_col = true\n",
                '[right]\nrecord_id_col = ""\n',
                '[right]\nrecord_id_col = "  "\n',
                "[right]\nrecord_id_col = 456\n",
                "[right]\nrecord_id_col = false\n",
            )
        ):
            bad_path = _write_toml(tmp_path / f"bad_id_{idx}.toml", bad_content)
            with pytest.raises(ConfigurationError) as bad_exc:
                load_run_config(bad_path, base_dir=tmp_path)
            assert bad_exc.value.code == "INVALID_CONFIG_VALUE"

    def test_rejects_invalid_holidays_preset_and_invalid_holiday_dates(
        self, tmp_path: Path
    ) -> None:
        bad_preset = _write_toml(
            tmp_path / "bad_preset.toml",
            '[window]\nholidays_preset = "us_federal"\n',
        )
        with pytest.raises(ConfigurationError) as exc_preset:
            load_run_config(bad_preset, base_dir=tmp_path)
        assert exc_preset.value.code == "INVALID_HOLIDAYS_PRESET"

        for idx, content in enumerate(
            (
                '[window]\nholidays = "2026-01-25"\n',
                '[window]\nholidays = ["25/01/2026"]\n',
                '[window]\nholidays = ["2026-02-30"]\n',
                "[window]\nholidays = [2026-01-25]\n",
            )
        ):
            bad_h = _write_toml(tmp_path / f"bad_h_{idx}.toml", content)
            with pytest.raises(ConfigurationError) as exc_h:
                load_run_config(bad_h, base_dir=tmp_path)
            assert exc_h.value.code == "INVALID_CONFIG_VALUE"


class TestConfigLoaderValidationAndSecurity:
    @pytest.mark.parametrize(
        "content",
        [
            '[unknown_section]\nfoo = "bar"\n',
            '[run]\nengin = "global"\n',
            "[window]\ndays_befor = 2\n",
            "[tolerance]\nmax_residual = 5\n",
            "[matching]\nweight = 500\n",
            "[budgets]\nmax_nodes = 100\n",
            '[fees]\nround = "half_up"\n',
            '[[fees.rules]]\nname = "mdr"\nrate_bps = 100\nextra = 1\n',
            '[left]\ndate_column = "Data"\n',
            '[right]\ncredit_column = "C"\n',
            "[output]\nunknown_output_key = true\n",
        ],
    )
    def test_rejects_unknown_sections_and_keys(self, tmp_path: Path, content: str) -> None:
        cfg_path = _write_toml(tmp_path / "unknown.toml", content)
        with pytest.raises(ConfigurationError) as exc_info:
            load_run_config(cfg_path, base_dir=tmp_path)
        assert exc_info.value.code == "UNKNOWN_CONFIG_KEY"

    @pytest.mark.parametrize(
        "content",
        [
            "[window]\ndays_before = 2.5\n",
            "[window]\ndays_before = true\n",
            "[window]\ndays_after = false\n",
            "[tolerance]\nmax_residual_minor = 1.0\n",
            "[tolerance]\ntie_epsilon = true\n",
            "[matching]\ndescription_weight = -1\n",
            "[matching]\ndescription_weight = true\n",
            "[matching]\ndescription_weight = 1.5\n",
            "[budgets]\nmax_component_size = 10.5\n",
            "[budgets]\nmax_group_size = true\n",
            "[budgets]\nmax_search_nodes = 100.0\n",
            "[budgets]\ncomponent_timeout_ms = false\n",
            "[run]\nseed = 1.5\n",
            "[run]\nseed = true\n",
            "[left]\nskip_rows = 2.0\n",
            "[left]\nskip_rows = true\n",
            '[[fees.rules]]\nname = "mdr"\nrate_bps = 2.79\n',
            '[[fees.rules]]\nname = "mdr"\nrate_bps = true\n',
            '[[fees.rules]]\nname = "mdr"\nrate_bps = 279\nfixed_minor = 1.5\n',
            '[[fees.rules]]\nname = "mdr"\nrate_bps = 279\nmin_fee_minor = false\n',
        ],
    )
    def test_rejects_float_and_bool_in_integer_fields(
        self, tmp_path: Path, content: str
    ) -> None:
        cfg_path = _write_toml(tmp_path / "bad_int.toml", content)
        with pytest.raises(ConfigurationError) as exc_info:
            load_run_config(cfg_path, base_dir=tmp_path)
        assert exc_info.value.code == "INVALID_CONFIG_VALUE"

    def test_rejects_invalid_toml_syntax_and_non_utf8_without_leaking_pii(
        self, tmp_path: Path
    ) -> None:
        pii_sample = "123.456.789-01 cliente@empresa.com"
        bad_syntax = _write_toml(tmp_path / "bad.toml", f"[run\nfoo = '{pii_sample}'\n")
        with pytest.raises(ConfigurationError) as syn_exc:
            load_run_config(bad_syntax, base_dir=tmp_path)
        assert syn_exc.value.code == "INVALID_TOML_CONFIG"
        assert "123.456.789-01" not in str(syn_exc.value)
        assert "cliente@empresa.com" not in str(syn_exc.value)

        bad_utf8 = tmp_path / "bad_utf8.toml"
        bad_utf8.write_bytes(b"\xff\xfe[run]\n")
        with pytest.raises(ConfigurationError) as enc_exc:
            load_run_config(bad_utf8, base_dir=tmp_path)
        assert enc_exc.value.code == "INVALID_TOML_CONFIG"

        null_toml = tmp_path / "null.toml"
        null_toml.write_bytes(b"[run]\nseed = 1\x00\n")
        with pytest.raises(ConfigurationError) as nul_exc:
            load_run_config(null_toml, base_dir=tmp_path)
        assert nul_exc.value.code == "INVALID_TOML_CONFIG"

    def test_rejects_conflicting_side_columns_and_incoherent_budgets(
        self, tmp_path: Path
    ) -> None:
        mixed = _write_toml(
            tmp_path / "mixed_cols.toml",
            '[left]\namount_col = "Valor"\ncredit_col = "C"\ndebit_col = "D"\n',
        )
        with pytest.raises(ConfigurationError) as mix_exc:
            load_run_config(mixed, base_dir=tmp_path)
        assert mix_exc.value.code == "INVALID_COLUMN_MAPPING"

        only_credit = _write_toml(tmp_path / "only_c.toml", '[left]\ncredit_col = "C"\n')
        with pytest.raises(ConfigurationError) as only_exc:
            load_run_config(only_credit, base_dir=tmp_path)
        assert only_exc.value.code == "INVALID_COLUMN_MAPPING"

        incoherent = _write_toml(
            tmp_path / "budgets.toml",
            "[budgets]\nmax_component_size = 4\nmax_group_size = 8\n",
        )
        with pytest.raises(ConfigurationError) as bud_exc:
            load_run_config(incoherent, base_dir=tmp_path)
        assert bud_exc.value.code == "INCOHERENT_BUDGETS"

    def test_enforces_path_traversal_symlink_directory_and_1mib_limit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        outside = _write_toml(tmp_path / "outside.toml", "[run]\nseed = 1\n")

        with pytest.raises(InputSecurityError) as trav_exc:
            load_run_config(Path("../outside.toml"), base_dir=sandbox)
        assert trav_exc.value.code == "PATH_TRAVERSAL"

        with pytest.raises(InputSecurityError) as abs_trav_exc:
            load_run_config(outside, base_dir=sandbox)
        assert abs_trav_exc.value.code == "PATH_TRAVERSAL"

        with pytest.raises(InputSecurityError) as dir_exc:
            load_run_config(sandbox, base_dir=tmp_path)
        assert dir_exc.value.code == "SOURCE_IS_DIRECTORY"

        with pytest.raises(InputSecurityError) as missing_exc:
            load_run_config(sandbox / "missing.toml", base_dir=sandbox)
        assert missing_exc.value.code == "SOURCE_NOT_FOUND"

        real_cfg = _write_toml(sandbox / "real.toml", "[run]\nseed = 1\n")
        link_cfg = sandbox / "link.toml"
        try:
            link_cfg.symlink_to(real_cfg)
        except OSError:
            original_is_symlink = Path.is_symlink

            def fake_is_symlink(self: Path) -> bool:
                if self == link_cfg:
                    return True
                return original_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

        with pytest.raises(InputSecurityError) as sym_exc:
            load_run_config(link_cfg, base_dir=sandbox)
        assert sym_exc.value.code == "SYMLINK_NOT_ALLOWED"

        oversized = sandbox / "huge.toml"
        oversized.write_bytes(b"# " + b"a" * MAX_CONFIG_BYTES)
        with pytest.raises(ResourceLimitError) as lim_exc:
            load_run_config(oversized, base_dir=sandbox)
        assert lim_exc.value.code == "FILE_SIZE_LIMIT_EXCEEDED"
