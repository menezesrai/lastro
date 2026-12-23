"""Security tests: formula injection, HTML/JSON XSS, PII redaction, limits, and safe paths."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from lastro.domain.errors import InputSecurityError, LastroError, ResourceLimitError
from lastro.security.limits import (
    SearchBudgetTracker,
    check_component_budget,
    check_file_size,
    check_row_count,
    check_zip_expansion,
)
from lastro.security.paths import atomic_write_bytes, resolve_safe_path
from lastro.security.redaction import redact_text, sanitize_error_context
from lastro.security.sanitization import (
    escape_html_text,
    neutralize_spreadsheet_formula,
    safe_json_for_html_script,
)


class TestSpreadsheetAndHtmlSanitization:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("=cmd|'/C calc'!A0", "'=cmd|'/C calc'!A0"),
            ("+SUM(A1:A2)", "'+SUM(A1:A2)"),
            ("-2+3+cmd|' /C calc'!A0", "'-2+3+cmd|' /C calc'!A0"),
            ("@SUM(1+1)*cmd|' /C calc'!A0", "'@SUM(1+1)*cmd|' /C calc'!A0"),
            ("\t=1+1", "'\t=1+1"),
            ("\r\n=1+1", "'\r\n=1+1"),
            ("   =HYPERLINK(\"http://evil\")", "'   =HYPERLINK(\"http://evil\")"),
            ("NORMAL TEXT", "NORMAL TEXT"),
            ("", ""),
        ],
    )
    def test_neutralize_spreadsheet_formula(self, raw: str, expected: str) -> None:
        neutralized = neutralize_spreadsheet_formula(raw)
        assert neutralized == expected
        # Calling again is idempotent.
        assert neutralize_spreadsheet_formula(neutralized) == neutralized

    def test_escape_html_text(self) -> None:
        raw = '<script>alert("xss" & \'1\')</script>'
        escaped = escape_html_text(raw)
        assert "<script>" not in escaped
        assert "&lt;script&gt;" in escaped
        assert "&quot;" in escaped
        assert "&#x27;" in escaped
        assert "&amp;" in escaped

    def test_safe_json_for_html_script_neutralizes_breakouts_and_roundtrips(self) -> None:
        payload = {
            "close": "</script><script>alert(1)</script>",
            "comment": "<!-- secret -->",
            "amp": "a&b",
            "lines": "before\u2028middle\u2029after",
        }
        encoded = safe_json_for_html_script(payload)
        assert "</script>" not in encoded
        assert "<!--" not in encoded
        assert "<" not in encoded
        assert ">" not in encoded
        assert "&" not in encoded
        assert "\u2028" not in encoded
        assert "\u2029" not in encoded
        assert json.loads(encoded) == payload

    def test_safe_json_rejects_nan(self) -> None:
        with pytest.raises(ValueError):
            safe_json_for_html_script({"bad": float("nan")})


class TestRedaction:
    def test_redact_text_masks_pii_and_control_chars(self) -> None:
        raw = (
            "PIX CPF 123.456.789-01 CNPJ 12.345.678/0001-99 "
            "email alice@example.com card 4111-1111-1111-1111 "
            "acct 98765432 date 2026-12-22\r\nforged"
        )
        redacted = redact_text(raw, max_len=200)
        assert "123.456.789-01" not in redacted
        assert "12.345.678/0001-99" not in redacted
        assert "alice@example.com" not in redacted
        assert "4111-1111-1111-1111" not in redacted
        assert "98765432" not in redacted
        assert "\r" not in redacted
        assert "\n" not in redacted
        assert "[CPF]" in redacted
        assert "[CNPJ]" in redacted
        assert "[EMAIL]" in redacted
        assert "[NUMBER]" in redacted
        assert "2026-12-22" in redacted

    def test_redact_text_truncates(self) -> None:
        assert redact_text("a" * 50, max_len=10) == "aaaaaaa..."

    def test_redact_text_masks_email_and_cpf_embedded_in_underscored_filename(self) -> None:
        raw = "extrato_joao.silva@empresa.example_123.456.789-01.csv"
        redacted = redact_text(raw, max_len=200)
        assert "joao.silva@empresa.example" not in redacted
        assert "123.456.789-01" not in redacted
        assert "[EMAIL]" in redacted
        assert "[CPF]" in redacted

    def test_sanitize_error_context_whitelists_primitives_without_stringifying_objects(
        self,
    ) -> None:
        class ExplodingSecret:
            def __str__(self) -> str:
                raise AssertionError("__str__ must never be called on non-whitelisted objects")

            def __repr__(self) -> str:
                raise AssertionError("__repr__ must never be called on non-whitelisted objects")

        sanitized = sanitize_error_context(
            {
                "rows": 42,
                "strict": True,
                "note": "user@corp.com CPF 123.456.789-01",
                "raw_bytes": b"secret-row",
                "raw_dict": {"cpf": "123.456.789-01"},
                "amount_float": 12.34,
                "obj": ExplodingSecret(),
            }
        )
        assert sanitized == {
            "rows": 42,
            "strict": True,
            "note": "[EMAIL] CPF [CPF]",
        }


class TestLimitsAndBudgetTracker:
    def test_resource_limit_checks(self) -> None:
        check_file_size(100, 100)
        with pytest.raises(ResourceLimitError) as exc_info:
            check_file_size(101, 100)
        assert exc_info.value.code == "FILE_SIZE_LIMIT_EXCEEDED"

        check_row_count(500, 500)
        with pytest.raises(ResourceLimitError) as exc_info:
            check_row_count(501, 500)
        assert exc_info.value.code == "ROW_COUNT_LIMIT_EXCEEDED"

        check_component_budget(10, 10)
        with pytest.raises(ResourceLimitError) as exc_info:
            check_component_budget(11, 10)
        assert exc_info.value.code == "COMPONENT_SIZE_LIMIT_EXCEEDED"

    def test_zip_bomb_protection(self) -> None:
        check_zip_expansion(1_000, 50_000, max_expansion_ratio=100, max_uncompressed_bytes=100_000)

        with pytest.raises(ResourceLimitError) as exc_info:
            check_zip_expansion(
                1_000, 100_001, max_expansion_ratio=200, max_uncompressed_bytes=100_000
            )
        assert exc_info.value.code == "ZIP_UNCOMPRESSED_LIMIT_EXCEEDED"

        with pytest.raises(ResourceLimitError) as exc_info:
            check_zip_expansion(
                100, 10_001, max_expansion_ratio=100, max_uncompressed_bytes=1_000_000
            )
        assert exc_info.value.code == "ZIP_EXPANSION_RATIO_EXCEEDED"

        with pytest.raises(ResourceLimitError) as exc_info:
            check_zip_expansion(0, 10, max_expansion_ratio=100, max_uncompressed_bytes=1_000)
        assert exc_info.value.code == "ZIP_EXPANSION_RATIO_EXCEEDED"

    def test_search_budget_tracker_nodes_and_monotonic_timeout(self) -> None:
        now_ns = 1_000_000_000

        def fake_clock() -> int:
            return now_ns

        tracker = SearchBudgetTracker(max_nodes=3, timeout_ms=50, clock_ns=fake_clock)
        assert tracker.is_exhausted() is False
        assert tracker.consume_node() is True
        assert tracker.consume_node(2) is True
        assert tracker.nodes_visited == 3
        assert tracker.is_exhausted() is True
        assert tracker.consume_node() is False

        with pytest.raises(ResourceLimitError) as exc_info:
            tracker.check_or_raise()
        assert exc_info.value.code == "SEARCH_NODE_LIMIT_EXCEEDED"

        # Now test timeout exhaustion
        now_ns = 2_000_000_000
        timed = SearchBudgetTracker(max_nodes=1_000, timeout_ms=10, clock_ns=fake_clock)
        assert timed.consume_node() is True
        now_ns += 10 * 1_000_000
        assert timed.is_exhausted() is True
        assert timed.consume_node() is False
        with pytest.raises(ResourceLimitError) as exc_info:
            timed.check_or_raise()
        assert exc_info.value.code == "SEARCH_TIMEOUT_EXCEEDED"

    def test_search_budget_tracker_records_interruption_below_ceiling_and_timeout_latch(
        self,
    ) -> None:
        now_ns = 5_000_000_000

        def fake_clock() -> int:
            return now_ns

        # Refusal below ceiling: max_nodes=5, consume(3) -> True, consume(3) -> False.
        tracker = SearchBudgetTracker(max_nodes=5, timeout_ms=50, clock_ns=fake_clock)
        assert tracker.consume_node(3) is True
        assert tracker.nodes_visited == 3
        assert tracker.is_interrupted() is False
        assert tracker.is_exhausted() is False
        assert tracker.consume_node(3) is False
        assert tracker.nodes_visited == 3
        assert tracker.is_node_budget_exceeded() is True
        assert tracker.is_exhausted() is True
        assert tracker.is_interrupted() is True
        assert tracker.interruption_reason() == "node_limit"

        # Exact fit within max_nodes=1 is not interrupted unless another consume is denied.
        exact = SearchBudgetTracker(max_nodes=1, timeout_ms=50, clock_ns=fake_clock)
        assert exact.consume_node(1) is True
        assert exact.is_interrupted() is False
        assert exact.consume_node(1) is False
        assert exact.is_interrupted() is True

        # Timeout (1ms exceeded after 62ms) latches interruption.
        timed = SearchBudgetTracker(max_nodes=100, timeout_ms=1, clock_ns=fake_clock)
        assert timed.is_interrupted() is False
        now_ns += 62 * 1_000_000
        assert timed.is_time_exceeded() is True
        assert timed.is_interrupted() is True
        assert timed.interruption_reason() == "timeout"
        assert timed.consume_node(1) is False

    def test_lastro_error_redacts_pii_in_message_and_safe_context_and_preserves_fingerprints(
        self,
    ) -> None:
        err = LastroError(
            "Failure on synthetic@example.invalid CPF 123.456.789-01 acct 987654321",
            code="PII_TEST",
            safe_context={
                "note": "user synthetic@example.invalid CNPJ 12.345.678/0001-99",
                "record_fingerprint": "0123456789abcdef",
            },
        )
        for text in (err.message, str(err), repr(err), str(err.safe_context)):
            assert "synthetic@example.invalid" not in text
            assert "123.456.789-01" not in text
            assert "12.345.678/0001-99" not in text
            assert "987654321" not in text
        assert err.safe_context["record_fingerprint"] == "0123456789abcdef"

    def test_input_security_error_matches_redact_text_for_underscored_email(self) -> None:
        raw = "fail user@example.com_extra"
        expected = redact_text(raw)
        assert expected == "fail [EMAIL]_extra"

        err = InputSecurityError(raw, safe_context={"detail": raw})
        assert err.message == expected
        assert err.safe_context["detail"] == expected
        for text in (err.message, str(err), repr(err), str(err.safe_context)):
            assert "user@example.com" not in text


class TestSafePathsAndAtomicWrites:
    def test_resolve_safe_path_blocks_null_bytes_and_traversal(self, tmp_path: Path) -> None:
        good = resolve_safe_path(Path("reports/out.html"), base_dir=tmp_path)
        assert good == (tmp_path / "reports" / "out.html").resolve()

        with pytest.raises(InputSecurityError) as exc_info:
            resolve_safe_path(Path("bad\x00name.csv"), base_dir=tmp_path)
        assert exc_info.value.code == "NULL_BYTE_IN_PATH"

        with pytest.raises(InputSecurityError) as exc_info:
            resolve_safe_path(Path("../escape.txt"), base_dir=tmp_path)
        assert exc_info.value.code == "PATH_TRAVERSAL"

        outside = tmp_path.parent / "outside_file.txt"
        with pytest.raises(InputSecurityError) as exc_info:
            resolve_safe_path(outside, base_dir=tmp_path)
        assert exc_info.value.code == "PATH_TRAVERSAL"

    def test_resolve_safe_path_rejects_symlinks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "real.txt"
        target.write_bytes(b"hello")
        link = tmp_path / "link.txt"

        try:
            link.symlink_to(target)
        except OSError:
            # Windows without Developer Mode may disallow creating real symlinks.
            original_is_symlink = Path.is_symlink

            def fake_is_symlink(self: Path) -> bool:
                if self == link:
                    return True
                return original_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

        with pytest.raises(InputSecurityError) as exc_info:
            resolve_safe_path(link, base_dir=tmp_path, allow_symlinks=False)
        assert exc_info.value.code == "SYMLINK_NOT_ALLOWED"

        with pytest.raises(InputSecurityError) as exc_info:
            atomic_write_bytes(link, b"payload", base_dir=tmp_path, overwrite=True)
        assert exc_info.value.code == "SYMLINK_NOT_ALLOWED"

    def test_atomic_write_bytes_overwrite_and_cleanup_on_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        out_path = tmp_path / "nested" / "result.json"
        written = atomic_write_bytes(out_path, b'{"ok":true}', base_dir=tmp_path)
        assert written == out_path.resolve()
        assert out_path.read_bytes() == b'{"ok":true}'

        # Default overwrite=False refuses to overwrite existing file
        with pytest.raises(InputSecurityError) as exc_info:
            atomic_write_bytes(out_path, b"new", base_dir=tmp_path, overwrite=False)
        assert exc_info.value.code == "OVERWRITE_NOT_ALLOWED"
        assert out_path.read_bytes() == b'{"ok":true}'

        # Explicit overwrite=True replaces atomically
        atomic_write_bytes(out_path, b'{"ok":2}', base_dir=tmp_path, overwrite=True)
        assert out_path.read_bytes() == b'{"ok":2}'

        # Refuses directory target
        dir_target = tmp_path / "subdir"
        dir_target.mkdir()
        with pytest.raises(InputSecurityError) as exc_info:
            atomic_write_bytes(dir_target, b"x", base_dir=tmp_path, overwrite=True)
        assert exc_info.value.code == "TARGET_IS_DIRECTORY"

        # Failure during os.replace cleans up temp file
        fail_target = tmp_path / "nested" / "fail.json"

        def boom(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
            raise OSError("simulated disk error")

        monkeypatch.setattr(os, "replace", boom)
        with pytest.raises(OSError, match="simulated disk error"):
            atomic_write_bytes(fail_target, b"temp-data", base_dir=tmp_path)

        leftover_tmps = list((tmp_path / "nested").glob(".lastro-*.tmp"))
        assert leftover_tmps == []
        assert not fail_target.exists()
