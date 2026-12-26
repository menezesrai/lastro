"""Tests for `lastro.io.html_exporter` (rendering, determinism, and security)."""

from __future__ import annotations

import json
import os
import re
from datetime import date
from pathlib import Path

import pytest

from lastro.bench.generator import generate_dataset
from lastro.domain.config import ReconciliationConfig
from lastro.domain.decisions import (
    AmbiguityKind,
    AmbiguousCase,
    AmountExplanation,
    AuditMetadata,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    ReconciliationMetrics,
    ReconciliationResult,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.errors import ConfigurationError, InputSecurityError
from lastro.domain.money import CurrencyCode, FeeRule, Money
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side
from lastro.engine.exact import exact_pipeline
from lastro.engine.global_pipeline import global_pipeline
from lastro.io import (
    CsvColumnMapping,
    CsvLoadOptions,
    CsvRecordLoader,
    DateFormatMode,
    DecimalConvention,
    HtmlExportOptions,
    HtmlResultExporter,
    JsonResultExporter,
    format_amount_equation,
    format_minor_currency,
    load_manual_decisions,
)
from lastro.ports.export import ResultExporter

BRL = CurrencyCode("BRL")
JPY = CurrencyCode("JPY")
KWD = CurrencyCode("KWD")

_DATA_SCRIPT_RE = re.compile(
    r'<script id="lastro-report-data" type="application/json">(.*?)</script>',
    re.DOTALL,
)


def _sample_result(
    *,
    quarantined: tuple[QuarantineRecord, ...] = (),
    reverse_collections: bool = False,
) -> ReconciliationResult:
    h1 = CandidateHypothesis(
        left_ids=("left-2",),
        right_ids=("right-2",),
        cardinality=MatchCardinality.ONE_TO_ONE,
        rule_name="pairwise_exact_window",
        cost_units=10,
        explanation=AmountExplanation(BRL, 7_500, 7_500),
        evidence=("equal_amount",),
    )
    h2 = CandidateHypothesis(
        left_ids=("left-2",),
        right_ids=("right-3",),
        cardinality=MatchCardinality.ONE_TO_ONE,
        rule_name="pairwise_exact_window",
        cost_units=10,
        explanation=AmountExplanation(BRL, 7_500, 7_500),
        evidence=("equal_amount",),
    )
    confirmed: tuple[MatchDecision, ...] = (
        MatchDecision(
            decision_id="match-001",
            left_ids=("left-1",),
            right_ids=("right-1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="pairwise_fee_window",
            cost_units=25,
            explanation=AmountExplanation(
                BRL,
                left_total_minor=100_000,
                right_total_minor=97_210,
                fee_minor=2_790,
                fee_rule_name="mdr",
            ),
            evidence=("fee_rule_applied", "booking_date_in_window"),
        ),
        MatchDecision(
            decision_id="match-002",
            left_ids=("left-10", "left-11"),
            right_ids=("right-10",),
            cardinality=MatchCardinality.MANY_TO_ONE,
            rule_name="batch_subset_sum",
            cost_units=5,
            explanation=AmountExplanation(BRL, 3_500, 3_500),
            evidence=("sum_exact",),
        ),
    )
    ambiguous = (
        AmbiguousCase(
            case_id="amb-001",
            kind=AmbiguityKind.TIE_WITHIN_EPSILON,
            left_ids=("left-2",),
            right_ids=("right-2", "right-3"),
            hypotheses=(h2, h1) if reverse_collections else (h1, h2),
            reason="Two equal-cost candidates within tie_epsilon",
        ),
    )
    unmatched: tuple[UnmatchedRecord, ...] = (
        UnmatchedRecord(
            record_id="left-9",
            side=Side.LEFT,
            reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
            detail="No counterpart within configured date window",
            nearest_candidate_id="right-99",
        ),
        UnmatchedRecord(
            record_id="right-9",
            side=Side.RIGHT,
            reason_code=UnmatchedReasonCode.OUTSIDE_DATE_WINDOW,
            detail="Outside window",
        ),
    )
    if reverse_collections:
        confirmed = tuple(reversed(confirmed))
        unmatched = tuple(reversed(unmatched))

    return ReconciliationResult(
        audit=AuditMetadata(
            engine_version="0.1.0.dev0+global",
            schema_version="1.0",
            config_fingerprint="a" * 64,
            left_source_sha256="b" * 64,
            right_source_sha256="c" * 64,
            seed=42,
        ),
        confirmed=confirmed,
        ambiguous=ambiguous,
        unmatched=unmatched,
        quarantined=quarantined,
        metrics=ReconciliationMetrics(
            left_total=5,
            right_total=5,
            left_confirmed=3,
            right_confirmed=2,
            left_ambiguous=1,
            right_ambiguous=2,
            left_unmatched=1,
            right_unmatched=1,
            quarantined_total=len(quarantined),
            confirmed_groups=2,
            ambiguous_cases=1,
            budget_exceeded_cases=0,
        ),
    )


def _extract_embedded_json(html_doc: str) -> dict[str, object]:
    match = _DATA_SCRIPT_RE.search(html_doc)
    assert match is not None
    parsed = json.loads(match.group(1))
    assert isinstance(parsed, dict)
    return parsed


def _assert_no_floats(obj: object) -> None:
    assert not isinstance(obj, float)
    if isinstance(obj, dict):
        for val in obj.values():
            _assert_no_floats(val)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_floats(item)


class TestCurrencyFormatting:
    def test_integer_currency_and_equation_formatting(self) -> None:
        assert format_minor_currency(100_000, BRL) == "BRL 1.000,00"
        assert format_minor_currency(-97_210, BRL) == "BRL -972,10"
        assert format_minor_currency(0, BRL) == "BRL 0,00"
        assert format_minor_currency(12_500, JPY) == "JPY 12.500"
        assert format_minor_currency(1_234_567, KWD) == "KWD 1.234,567"

        exp = AmountExplanation(
            BRL,
            left_total_minor=100_000,
            right_total_minor=97_210,
            fee_minor=2_790,
            residual_minor=0,
            fee_rule_name="mdr",
        )
        assert (
            format_amount_equation(exp)
            == "BRL 1.000,00 - BRL 972,10 = taxa BRL 27,90 + residual BRL 0,00"
        )

        exp_adj = AmountExplanation(
            BRL,
            left_total_minor=10_000,
            right_total_minor=9_500,
            fee_minor=300,
            adjustment_minor=150,
            residual_minor=50,
        )
        assert (
            format_amount_equation(exp_adj)
            == "BRL 100,00 - BRL 95,00 = taxa BRL 3,00 + ajuste BRL 1,50 + residual BRL 0,50"
        )


class TestHtmlResultExporter:
    def test_complete_rendering_and_protocol_conformance(self, tmp_path: Path) -> None:
        quarantined = (
            QuarantineRecord(
                side=Side.LEFT,
                source_name="extrato.csv",
                row_number=9,
                error_code="INVALID_AMOUNT_FORMAT",
                field_name="amount",
                raw_fingerprint_sha256="d" * 64,
            ),
        )
        result = _sample_result(quarantined=quarantined)
        exporter: ResultExporter = HtmlResultExporter(HtmlExportOptions(base_dir=tmp_path))

        out_path = exporter.export(result, tmp_path / "relatorio.html")
        html_doc = out_path.read_text(encoding="utf-8")

        # Partial banner + audit + summary + equations + sections
        assert "Resultado Parcial" in html_doc
        assert "Resumo Financeiro" in html_doc
        assert "Privacidade ativa" in html_doc
        assert '<span class="brand-name">Lastro</span>' in html_doc
        assert "brand-mark" not in html_doc
        assert "brand-dot" not in html_doc
        assert "summary-meta" not in html_doc
        assert "match-001" in html_doc
        assert "match-002" in html_doc
        assert "1:1" in html_doc
        assert "N:1" in html_doc
        assert "BRL 1.000,00 - BRL 972,10 = taxa BRL 27,90 + residual BRL 0,00" in html_doc
        assert "amb-001" in html_doc
        assert "TIE_WITHIN_EPSILON" in html_doc
        assert "2 opções" in html_doc
        assert "NO_CANDIDATE_IN_WINDOW" in html_doc
        assert "right-99" in html_doc
        assert "INVALID_AMOUNT_FORMAT" in html_doc
        assert "extrato.csv" in html_doc
        assert "a" * 64 in html_doc
        assert "b" * 64 in html_doc
        assert "c" * 64 in html_doc

        payload = _extract_embedded_json(html_doc)
        _assert_no_floats(payload)
        assert payload["partial_result"] is True
        assert payload["schema_version"] == "1.0"

    def test_security_xss_offline_csp_and_no_dangerous_dom_sinks(self) -> None:
        xss_img = "<img src=x onerror=alert(1)>"
        xss_svg = '"><svg onload=alert(1)>'
        xss_script = "</script><script>alert(1)</script>"
        line_seps = "linha1\u2028linha2\u2029fim"

        hostile_result = ReconciliationResult(
            audit=AuditMetadata(
                engine_version="0.1.0",
                schema_version="1.0",
                config_fingerprint="1" * 64,
                left_source_sha256="2" * 64,
                right_source_sha256="3" * 64,
                seed=7,
            ),
            confirmed=(
                MatchDecision(
                    decision_id=f"dec-{xss_img}",
                    left_ids=(f"L-{xss_svg}",),
                    right_ids=(f"R-{xss_script}",),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name=f"rule-{xss_img}",
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 1_000, 1_000),
                    evidence=(xss_img, xss_svg, xss_script, line_seps),
                ),
            ),
            ambiguous=(
                AmbiguousCase(
                    case_id=f"amb-{xss_script}",
                    kind=AmbiguityKind.COMPETING_HYPOTHESES,
                    left_ids=("L2",),
                    right_ids=("R2",),
                    hypotheses=(),
                    reason=f"{xss_img} {xss_svg} {xss_script} {line_seps}",
                ),
            ),
            unmatched=(
                UnmatchedRecord(
                    record_id=f"U-{xss_svg}",
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.UNSPECIFIED,
                    detail=f"{xss_script} {line_seps}",
                    nearest_candidate_id=f"N-{xss_img}",
                ),
            ),
            quarantined=(
                QuarantineRecord(
                    side=Side.RIGHT,
                    source_name=f"bad-{xss_script}.csv",
                    row_number=2,
                    error_code=f"ERR-{xss_img}",
                    field_name=f"col-{xss_svg}",
                ),
            ),
            metrics=ReconciliationMetrics(
                left_total=3,
                right_total=2,
                left_confirmed=1,
                right_confirmed=1,
                left_ambiguous=1,
                right_ambiguous=1,
                left_unmatched=1,
                right_unmatched=0,
                quarantined_total=1,
                confirmed_groups=1,
                ambiguous_cases=1,
                budget_exceeded_cases=0,
            ),
        )

        exporter = HtmlResultExporter(
            HtmlExportOptions(title=f"Relatório {xss_img} {xss_script}", redact_pii=False)
        )
        html_doc = exporter.render_html(hostile_result)

        # Strict CSP meta tag
        assert '<meta http-equiv="Content-Security-Policy"' in html_doc
        assert "default-src 'none'" in html_doc
        assert "base-uri 'none'" in html_doc
        assert "form-action 'none'" in html_doc

        # Raw XSS payloads and JS line separators must never appear unescaped
        assert xss_img not in html_doc
        assert xss_svg not in html_doc
        assert xss_script not in html_doc
        assert "\u2028" not in html_doc
        assert "\u2029" not in html_doc

        # 100% offline & zero unsafe JS sinks
        forbidden_tokens = (
            "http://",
            "https://",
            "file://",
            "<iframe",
            "<link ",
            "<script src",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
        )
        for token in forbidden_tokens:
            assert token not in html_doc, f"Forbidden token found in HTML: {token}"

        # Embedded JSON must remain strictly valid JSON carrying escaped data
        payload = _extract_embedded_json(html_doc)
        assert isinstance(payload["confirmed"], list)
        assert len(payload["confirmed"]) == 1

    def test_pii_redaction_default_on_and_opt_out(self) -> None:
        cpf = "123.456.789-01"
        cnpj = "12.345.678/0001-99"
        email = "cliente@empresa.com"
        account = "1234567890"

        pii_result = ReconciliationResult(
            audit=AuditMetadata(
                engine_version="0.1.0",
                schema_version="1.0",
                config_fingerprint="a" * 64,
                left_source_sha256="b" * 64,
                right_source_sha256="c" * 64,
                seed=0,
            ),
            confirmed=(
                MatchDecision(
                    decision_id=f"dec-{account}",
                    left_ids=(f"id-{cpf}",),
                    right_ids=(f"id-{email}",),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="exact",
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 5_000, 5_000),
                    evidence=(f"CPF {cpf}", f"CNPJ {cnpj}", f"email {email}", f"conta {account}"),
                ),
            ),
            ambiguous=(
                AmbiguousCase(
                    case_id="amb-pii",
                    kind=AmbiguityKind.STRONG_KEY_CONFLICT,
                    left_ids=("L-pii",),
                    right_ids=("R-pii",),
                    hypotheses=(),
                    reason=f"Conflito para {email} CPF {cpf} conta {account}",
                ),
            ),
            unmatched=(
                UnmatchedRecord(
                    record_id=f"unm-{account}",
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.UNSPECIFIED,
                    detail=f"Titular {email} CPF {cpf}",
                ),
            ),
            quarantined=(),
            metrics=ReconciliationMetrics(
                left_total=3,
                right_total=2,
                left_confirmed=1,
                right_confirmed=1,
                left_ambiguous=1,
                right_ambiguous=1,
                left_unmatched=1,
                right_unmatched=0,
                quarantined_total=0,
                confirmed_groups=1,
                ambiguous_cases=1,
                budget_exceeded_cases=0,
            ),
        )
        enrichment_records = (
            CanonicalRecord(
                record_id=f"id-{cpf}",
                side=Side.LEFT,
                money=Money(5_000, BRL),
                booking_date=date(2026, 1, 10),
                description_normalized=f"PIX {email} {cpf} {account}",
                counterparty=f"EMPRESA {cnpj}",
            ),
        )

        # Default options have redact_pii=True
        default_exporter = HtmlResultExporter(
            HtmlExportOptions(title=f"Conciliação {email} {cpf}")
        )
        redacted_html = default_exporter.render_html(pii_result, records=enrichment_records)
        for sentinel in (cpf, cnpj, email, account, "EMPRESA", "PIX"):
            assert sentinel not in redacted_html
        assert "[CPF]" in redacted_html
        assert "[CNPJ]" in redacted_html
        assert "[EMAIL]" in redacted_html
        assert "[NUMBER]" in redacted_html
        assert "Privacidade ativa" in redacted_html
        redacted_payload = _extract_embedded_json(redacted_html)
        assert redacted_payload["privacy_mode"] is True
        redacted_records = redacted_payload["records"]
        assert isinstance(redacted_records, dict)
        for rec_entry in redacted_records.values():
            assert isinstance(rec_entry, dict)
            assert rec_entry["description"] == ""
            assert rec_entry["counterparty"] is None

        # Opt-out redact_pii=False preserves strings
        raw_exporter = HtmlResultExporter(HtmlExportOptions(redact_pii=False))
        raw_html = raw_exporter.render_html(pii_result, records=enrichment_records)
        assert cpf in raw_html
        assert email in raw_html
        assert account in raw_html
        assert f"EMPRESA {cnpj}" in raw_html
        assert "Privacidade ativa" not in raw_html
        assert "Texto completo" in raw_html
        raw_payload = _extract_embedded_json(raw_html)
        assert raw_payload["privacy_mode"] is False

    def test_determinism_atomic_write_overwrite_and_path_traversal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sandbox = tmp_path / "reports"
        sandbox.mkdir()
        exporter = HtmlResultExporter(HtmlExportOptions(base_dir=sandbox))

        res_a = _sample_result(reverse_collections=False)
        res_b = _sample_result(reverse_collections=True)

        path_a = exporter.export(res_a, sandbox / "a.html")
        path_b = exporter.export(res_b, sandbox / "b.html")
        assert path_a.read_bytes() == path_b.read_bytes()
        assert path_a.read_bytes().endswith(b"\n")
        assert list(sandbox.glob(".lastro-*.tmp")) == []

        # Overwrite refused by default
        with pytest.raises(InputSecurityError) as ow_exc:
            exporter.export(res_a, path_a)
        assert ow_exc.value.code == "OVERWRITE_NOT_ALLOWED"

        # Overwrite allowed explicitly via argument or option
        exporter.export(res_a, path_a, overwrite=True)
        opt_overwrite = HtmlResultExporter(HtmlExportOptions(base_dir=sandbox, overwrite=True))
        opt_overwrite.export(res_a, path_a)

        # Path traversal refused
        with pytest.raises(InputSecurityError) as trav_exc:
            exporter.export(res_a, Path("../escape.html"))
        assert trav_exc.value.code == "PATH_TRAVERSAL"

        with pytest.raises(InputSecurityError) as abs_trav_exc:
            exporter.export(res_a, tmp_path / "escape_abs.html")
        assert abs_trav_exc.value.code == "PATH_TRAVERSAL"

        # Empty title refused
        with pytest.raises(ConfigurationError) as title_exc:
            HtmlExportOptions(title="   ")
        assert title_exc.value.code == "EMPTY_HTML_TITLE"

        # OSError wrapped without leaking host path or PII
        def fail_replace(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
            raise OSError("disk full at /private/cliente@empresa.com/out.html")

        monkeypatch.setattr(os, "replace", fail_replace)
        with pytest.raises(InputSecurityError) as io_exc:
            exporter.export(res_a, sandbox / "fail.html")
        assert io_exc.value.code == "EXPORT_IO_ERROR"
        assert "cliente@empresa.com" not in str(io_exc.value)
        assert "/private/" not in str(io_exc.value)

    def test_empty_result_all_ambiguity_kinds_1_to_n_and_symlink_rejection(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        empty = ReconciliationResult(
            audit=AuditMetadata(
                engine_version="0.1.0",
                schema_version="1.0",
                config_fingerprint="a" * 64,
                left_source_sha256="b" * 64,
                right_source_sha256="c" * 64,
                seed=0,
            ),
            confirmed=(),
            ambiguous=(),
            unmatched=(),
            quarantined=(),
            metrics=ReconciliationMetrics(
                left_total=0,
                right_total=0,
                left_confirmed=0,
                right_confirmed=0,
                left_ambiguous=0,
                right_ambiguous=0,
                left_unmatched=0,
                right_unmatched=0,
                quarantined_total=0,
                confirmed_groups=0,
                ambiguous_cases=0,
                budget_exceeded_cases=0,
            ),
        )
        exporter = HtmlResultExporter(HtmlExportOptions(base_dir=tmp_path))
        empty_html = exporter.render_html(empty)
        assert "Nenhum registro neste relatório." in empty_html
        assert "Resultado Parcial" not in empty_html

        rich = ReconciliationResult(
            audit=empty.audit,
            confirmed=(
                MatchDecision(
                    decision_id="match-1n",
                    left_ids=("L-1",),
                    right_ids=("R-1", "R-2"),
                    cardinality=MatchCardinality.ONE_TO_MANY,
                    rule_name="batch_1_to_n",
                    cost_units=4,
                    explanation=AmountExplanation(BRL, 8_000, 8_000),
                ),
            ),
            ambiguous=(
                AmbiguousCase(
                    case_id="amb-budget",
                    kind=AmbiguityKind.SEARCH_BUDGET_EXCEEDED,
                    left_ids=("L-b",),
                    right_ids=("R-b",),
                    hypotheses=(),
                    reason="Budget exceeded",
                ),
                AmbiguousCase(
                    case_id="amb-key",
                    kind=AmbiguityKind.STRONG_KEY_CONFLICT,
                    left_ids=("L-k",),
                    right_ids=("R-k",),
                    hypotheses=(),
                    reason="Key conflict",
                ),
                AmbiguousCase(
                    case_id="amb-comp",
                    kind=AmbiguityKind.COMPETING_HYPOTHESES,
                    left_ids=("L-c",),
                    right_ids=("R-c",),
                    hypotheses=(),
                    reason="Competing hypotheses",
                ),
            ),
            unmatched=(),
            quarantined=(),
            metrics=ReconciliationMetrics(
                left_total=4,
                right_total=5,
                left_confirmed=1,
                right_confirmed=2,
                left_ambiguous=3,
                right_ambiguous=3,
                left_unmatched=0,
                right_unmatched=0,
                quarantined_total=0,
                confirmed_groups=1,
                ambiguous_cases=3,
                budget_exceeded_cases=1,
            ),
        )
        rich_html = exporter.render_html(rich)
        assert "1:N" in rich_html
        assert "SEARCH_BUDGET_EXCEEDED" in rich_html
        assert "STRONG_KEY_CONFLICT" in rich_html
        assert "COMPETING_HYPOTHESES" in rich_html

        target = tmp_path / "real.html"
        target.write_text("<html></html>", encoding="utf-8")
        link = tmp_path / "link.html"
        try:
            link.symlink_to(target)
        except OSError:
            original_is_symlink = Path.is_symlink

            def fake_is_symlink(self: Path) -> bool:
                if self == link:
                    return True
                return original_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

        with pytest.raises(InputSecurityError) as sym_exc:
            exporter.export(rich, link, overwrite=True)
        assert sym_exc.value.code == "SYMLINK_NOT_ALLOWED"

    @pytest.mark.parametrize("seed", [0, 42, 2026, -1])
    @pytest.mark.parametrize("engine_name", ["exact", "global"])
    def test_html_redaction_preserves_technical_audit_and_internal_ids_exact_match_with_json(
        self, seed: int, engine_name: str
    ) -> None:
        dataset = generate_dataset(seed)
        if engine_name == "exact":
            config = ReconciliationConfig(seed=seed)
            result = exact_pipeline().run(dataset.left, dataset.right, config)
        else:
            config = ReconciliationConfig(
                seed=seed,
                fee_rules=(FeeRule(name="mdr", rate_bps=279),),
            )
            result = global_pipeline().run(dataset.left, dataset.right, config)

        canonical_json = JsonResultExporter().serialize_to_dict(result)
        html_doc = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(result)
        embedded = _extract_embedded_json(html_doc)

        # Audit technical metadata must match canonical JSON 100% without [NUMBER] corruption
        assert embedded["audit"] == canonical_json["audit"]
        assert embedded["schema_version"] == canonical_json["schema_version"]
        audit_dict = embedded["audit"]
        assert isinstance(audit_dict, dict)
        engine_version = audit_dict["engine_version"]
        assert isinstance(engine_version, str)
        assert "[NUMBER]" not in engine_version
        assert engine_version in html_doc

        # Confirmed decision_id and record IDs must match 100%
        html_confirmed = embedded["confirmed"]
        json_confirmed = canonical_json["confirmed"]
        assert isinstance(html_confirmed, list) and isinstance(json_confirmed, list)
        assert len(html_confirmed) == len(json_confirmed)
        for h_dec, j_dec in zip(html_confirmed, json_confirmed, strict=True):
            assert isinstance(h_dec, dict) and isinstance(j_dec, dict)
            assert h_dec["decision_id"] == j_dec["decision_id"]
            assert h_dec["left_ids"] == j_dec["left_ids"]
            assert h_dec["right_ids"] == j_dec["right_ids"]
            assert "[NUMBER]" not in str(h_dec["decision_id"])
            assert "[NUMBER]" not in str(h_dec["left_ids"])
            assert "[NUMBER]" not in str(h_dec["right_ids"])

        # Ambiguous case_id, record IDs, and hypothesis IDs must match 100%
        html_ambiguous = embedded["ambiguous"]
        json_ambiguous = canonical_json["ambiguous"]
        assert isinstance(html_ambiguous, list) and isinstance(json_ambiguous, list)
        assert len(html_ambiguous) == len(json_ambiguous)
        for h_case, j_case in zip(html_ambiguous, json_ambiguous, strict=True):
            assert isinstance(h_case, dict) and isinstance(j_case, dict)
            assert h_case["case_id"] == j_case["case_id"]
            assert h_case["left_ids"] == j_case["left_ids"]
            assert h_case["right_ids"] == j_case["right_ids"]
            assert "[NUMBER]" not in str(h_case["case_id"])
            h_hyps = h_case["hypotheses"]
            j_hyps = j_case["hypotheses"]
            assert isinstance(h_hyps, list) and isinstance(j_hyps, list)
            for h_hyp, j_hyp in zip(h_hyps, j_hyps, strict=True):
                assert isinstance(h_hyp, dict) and isinstance(j_hyp, dict)
                assert h_hyp["left_ids"] == j_hyp["left_ids"]
                assert h_hyp["right_ids"] == j_hyp["right_ids"]

        # Unmatched record_id and nearest_candidate_id must match 100%
        html_unmatched = embedded["unmatched"]
        json_unmatched = canonical_json["unmatched"]
        assert isinstance(html_unmatched, list) and isinstance(json_unmatched, list)
        assert len(html_unmatched) == len(json_unmatched)
        for h_unm, j_unm in zip(html_unmatched, json_unmatched, strict=True):
            assert isinstance(h_unm, dict) and isinstance(j_unm, dict)
            assert h_unm["record_id"] == j_unm["record_id"]
            assert h_unm["nearest_candidate_id"] == j_unm["nearest_candidate_id"]
            assert "[NUMBER]" not in str(h_unm["record_id"])

    def test_html_redaction_preserves_csv_loader_generated_ids_matching_json(
        self, tmp_path: Path
    ) -> None:
        left_csv = tmp_path / "left.csv"
        right_csv = tmp_path / "right.csv"
        left_csv.write_text(
            "booking_date,amount,description\n"
            "2026-01-10,100.00,PIX LOJA A\n"
            "2026-01-11,250.00,PIX LOJA B\n",
            encoding="utf-8",
        )
        right_csv.write_text(
            "booking_date,amount,description\n"
            "2026-01-10,100.00,PIX LOJA A\n",
            encoding="utf-8",
        )
        config = ReconciliationConfig(seed=0)
        opts = CsvLoadOptions(
            columns=CsvColumnMapping(description="description"),
            default_currency=BRL,
            decimal_convention=DecimalConvention.ISO,
            date_mode=DateFormatMode.ISO,
            base_dir=tmp_path,
        )
        loader = CsvRecordLoader(opts)
        left_out = loader.load(left_csv, side=Side.LEFT, config=config)
        right_out = loader.load(right_csv, side=Side.RIGHT, config=config)
        result = global_pipeline().run(
            left_out.records,
            right_out.records,
            config,
            left_source_sha256=left_out.source_sha256,
            right_source_sha256=right_out.source_sha256,
        )

        canonical_json = JsonResultExporter().serialize_to_dict(result)
        html_doc = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(result)
        embedded = _extract_embedded_json(html_doc)

        assert embedded["audit"] == canonical_json["audit"]
        html_conf = embedded["confirmed"]
        json_conf = canonical_json["confirmed"]
        assert isinstance(html_conf, list) and isinstance(json_conf, list)
        assert len(html_conf) == 1
        assert isinstance(html_conf[0], dict) and isinstance(json_conf[0], dict)
        assert html_conf[0]["decision_id"] == json_conf[0]["decision_id"]
        assert html_conf[0]["left_ids"] == json_conf[0]["left_ids"]
        assert html_conf[0]["right_ids"] == json_conf[0]["right_ids"]
        html_unm = embedded["unmatched"]
        json_unm = canonical_json["unmatched"]
        assert isinstance(html_unm, list) and isinstance(json_unm, list)
        assert len(html_unm) == 1
        assert isinstance(html_unm[0], dict) and isinstance(json_unm[0], dict)
        assert html_unm[0]["record_id"] == json_unm[0]["record_id"]
        assert "[NUMBER]" not in html_doc

    def test_html_redaction_blocks_hex_lookalike_and_quarantine_id_bypasses(self) -> None:
        hostile_quarantine_id = "cc1234567890"
        hostile_cpf_hex = "a12345678901"
        hostile_pan_17 = "f4111111111111111"
        hostile_prefixed = "rec-a12345678901"
        hostile_engine_pan = "exact-4111111111111111"
        hostile_left_digits = "left-00000000012345678901#1"

        result = ReconciliationResult(
            audit=AuditMetadata(
                engine_version="0.1.0+cliente@empresa.com.12345678901",
                schema_version="12345678901.0",
                config_fingerprint="a" * 64,
                left_source_sha256="b" * 64,
                right_source_sha256="c" * 64,
                seed=0,
            ),
            confirmed=(
                MatchDecision(
                    decision_id=hostile_engine_pan,
                    left_ids=(hostile_left_digits,),
                    right_ids=(hostile_quarantine_id,),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="exact",
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 1_000, 1_000),
                ),
            ),
            ambiguous=(
                AmbiguousCase(
                    case_id=hostile_prefixed,
                    kind=AmbiguityKind.TIE_WITHIN_EPSILON,
                    left_ids=(hostile_cpf_hex,),
                    right_ids=(hostile_pan_17,),
                    hypotheses=(),
                    reason="tie",
                ),
            ),
            unmatched=(
                UnmatchedRecord(
                    record_id=hostile_cpf_hex,
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.UNSPECIFIED,
                    nearest_candidate_id=hostile_pan_17,
                ),
            ),
            quarantined=(
                QuarantineRecord(
                    side=Side.LEFT,
                    source_name="extrato_cc1234567890.csv",
                    row_number=2,
                    error_code="INVALID_AMOUNT_FORMAT",
                    field_name="amount",
                    raw_fingerprint_sha256="d" * 64,
                    record_id=hostile_quarantine_id,
                ),
            ),
            metrics=ReconciliationMetrics(
                left_total=3,
                right_total=2,
                left_confirmed=1,
                right_confirmed=1,
                left_ambiguous=1,
                right_ambiguous=1,
                left_unmatched=1,
                right_unmatched=0,
                quarantined_total=1,
                confirmed_groups=1,
                ambiguous_cases=1,
                budget_exceeded_cases=0,
            ),
        )

        json_payload = JsonResultExporter().serialize_to_dict(result)
        html_doc = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(result)
        embedded = _extract_embedded_json(html_doc)

        # No raw CPF/PAN/account/email digits anywhere in HTML or embedded JSON script
        for secret in (
            "1234567890",
            "12345678901",
            "4111111111111111",
            "00000000012345678901",
            "cliente@empresa.com",
        ):
            assert secret not in html_doc

        # Quarantine redaction matches JsonResultExporter 100%
        assert embedded["quarantined"] == json_payload["quarantined"]
        q_list = embedded["quarantined"]
        assert isinstance(q_list, list) and len(q_list) == 1
        assert isinstance(q_list[0], dict)
        assert q_list[0]["record_id"] == "cc[NUMBER]"

        # Confirmed decision and external record_id are redacted
        c_list = embedded["confirmed"]
        assert isinstance(c_list, list) and len(c_list) == 1
        assert isinstance(c_list[0], dict)
        assert c_list[0]["decision_id"] == "exact-[NUMBER]"
        assert c_list[0]["left_ids"] == ["left-[NUMBER]#1"]
        assert c_list[0]["right_ids"] == ["cc[NUMBER]"]

        # Trusted record_ids opt-in preserves explicitly trusted non-quarantine IDs only
        trusted_html = HtmlResultExporter(
            HtmlExportOptions(
                redact_pii=True,
                trusted_record_ids=frozenset({hostile_quarantine_id}),
            )
        ).render_html(result)
        trusted_embedded = _extract_embedded_json(trusted_html)
        tc_list = trusted_embedded["confirmed"]
        tq_list = trusted_embedded["quarantined"]
        assert isinstance(tc_list, list) and isinstance(tc_list[0], dict)
        assert isinstance(tq_list, list) and isinstance(tq_list[0], dict)
        assert tc_list[0]["right_ids"] == [hostile_quarantine_id]
        # Quarantine record_id is NEVER exempted even when listed in trusted_record_ids
        assert tq_list[0]["record_id"] == "cc[NUMBER]"

    def test_html_redaction_preserves_internal_hex_ids_while_redacting_external_pii_ids(
        self,
    ) -> None:
        safe_engine_id = "global-1234567890abcdef"
        safe_left_id = "left-9876543210abcdef0123#1"
        safe_bench_id = "0123456789abcdef01234567"

        pii_email_id = "cliente@empresa.com"
        pii_cpf_id = "123.456.789-01"
        pii_account_id = "conta-7788990011"
        pii_card_id = "4532998877665544"

        result = ReconciliationResult(
            audit=AuditMetadata(
                engine_version="0.1.0.dev0+global.default.1234567890abcdef" + "a" * 48,
                schema_version="1.0",
                config_fingerprint="0123456789abcdef" * 4,
                left_source_sha256="b" * 64,
                right_source_sha256="c" * 64,
                seed=1,
            ),
            confirmed=(
                MatchDecision(
                    decision_id=safe_engine_id,
                    left_ids=(safe_left_id,),
                    right_ids=(safe_bench_id,),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="pairwise_exact",
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 1_000, 1_000),
                    evidence=(f"texto livre {pii_email_id} {pii_cpf_id}",),
                ),
            ),
            ambiguous=(),
            unmatched=(
                UnmatchedRecord(
                    record_id=pii_email_id,
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.UNSPECIFIED,
                    detail=f"conta {pii_account_id}",
                    nearest_candidate_id=pii_cpf_id,
                ),
                UnmatchedRecord(
                    record_id=pii_account_id,
                    side=Side.RIGHT,
                    reason_code=UnmatchedReasonCode.UNSPECIFIED,
                    detail="ok",
                    nearest_candidate_id=pii_card_id,
                ),
            ),
            quarantined=(),
            metrics=ReconciliationMetrics(
                left_total=2,
                right_total=2,
                left_confirmed=1,
                right_confirmed=1,
                left_ambiguous=0,
                right_ambiguous=0,
                left_unmatched=1,
                right_unmatched=1,
                quarantined_total=0,
                confirmed_groups=1,
                ambiguous_cases=0,
                budget_exceeded_cases=0,
            ),
        )

        html_doc = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(result)
        embedded = _extract_embedded_json(html_doc)

        assert safe_engine_id in html_doc
        assert safe_left_id in html_doc
        assert safe_bench_id in html_doc
        assert "1234567890abcdef" in str(embedded["audit"])

        for secret in (pii_email_id, pii_cpf_id, "7788990011", pii_card_id):
            assert secret not in html_doc

    def test_record_enrichment_disambiguates_redacted_id_collisions_and_sanitizes_pii_and_xss(
        self,
    ) -> None:
        id_1 = "cpf_11111111111"
        id_2 = "cpf_22222222222"
        right_id = "right_99999999999"
        xss_payload = "<img src=x onerror=alert(1)></script><script>alert(2)</script>"

        result = ReconciliationResult(
            audit=AuditMetadata(
                engine_version="0.1.0.dev0+global",
                schema_version="1.0",
                config_fingerprint="a" * 64,
                left_source_sha256="b" * 64,
                right_source_sha256="c" * 64,
                seed=0,
            ),
            confirmed=(
                MatchDecision(
                    decision_id="global-1234567890abcdef",
                    left_ids=(id_1, id_2),
                    right_ids=(right_id,),
                    cardinality=MatchCardinality.MANY_TO_ONE,
                    rule_name="batch_subset_sum",
                    cost_units=10,
                    explanation=AmountExplanation(BRL, 10_000, 10_000),
                ),
            ),
            ambiguous=(),
            unmatched=(),
            quarantined=(),
            metrics=ReconciliationMetrics(
                left_total=2,
                right_total=1,
                left_confirmed=2,
                right_confirmed=1,
                left_ambiguous=0,
                right_ambiguous=0,
                left_unmatched=0,
                right_unmatched=0,
                quarantined_total=0,
                confirmed_groups=1,
                ambiguous_cases=0,
                budget_exceeded_cases=0,
            ),
        )
        records = (
            CanonicalRecord(
                record_id=id_1,
                side=Side.LEFT,
                money=Money(6_000, BRL),
                booking_date=date(2026, 1, 10),
                description_normalized=f"PIX CPF 123.456.789-01 {xss_payload}",
                counterparty="LOJA alice@example.com 987654321",
            ),
            CanonicalRecord(
                record_id=id_2,
                side=Side.LEFT,
                money=Money(4_000, BRL),
                booking_date=date(2026, 1, 11),
                description_normalized="PAGAMENTO FORNECEDOR B",
                counterparty="FORNECEDOR B",
            ),
            CanonicalRecord(
                record_id=right_id,
                side=Side.RIGHT,
                money=Money(10_000, BRL),
                booking_date=date(2026, 1, 12),
                description_normalized="LIQUIDACAO LOTE",
            ),
        )

        exporter = HtmlResultExporter(HtmlExportOptions(redact_pii=True))
        html_a = exporter.render_html(result, records=records)
        html_b = exporter.render_html(result, records=tuple(reversed(records)))
        assert html_a == html_b

        embedded = _extract_embedded_json(html_a)
        _assert_no_floats(embedded)
        records_map = embedded["records"]
        assert isinstance(records_map, dict)
        # Colliding redacted IDs must NOT overwrite each other
        assert len(records_map) == 3
        assert "LEFT:cpf_[NUMBER] #1" in records_map
        assert "LEFT:cpf_[NUMBER] #2" in records_map
        assert "RIGHT:right_[NUMBER]" in records_map

        rec1 = records_map["LEFT:cpf_[NUMBER] #1"]
        rec2 = records_map["LEFT:cpf_[NUMBER] #2"]
        assert isinstance(rec1, dict) and isinstance(rec2, dict)
        assert rec1["amount_minor"] == 6_000
        assert rec1["amount_formatted"] == "BRL 60,00"
        assert rec1["booking_date"] == "2026-01-10"
        assert rec2["amount_minor"] == 4_000
        assert rec2["amount_formatted"] == "BRL 40,00"
        assert rec2["booking_date"] == "2026-01-11"

        confirmed_list = embedded["confirmed"]
        assert isinstance(confirmed_list, list) and isinstance(confirmed_list[0], dict)
        assert confirmed_list[0]["left_ids"] == ["cpf_[NUMBER] #1", "cpf_[NUMBER] #2"]
        assert confirmed_list[0]["right_ids"] == ["right_[NUMBER]"]

        # Static fallback HTML displays readable dates and formatted amounts,
        # while hiding free-text descriptions and counterparties by default
        assert "2026-01-10" in html_a
        assert "BRL 60,00" in html_a
        assert "2026-01-11" in html_a
        assert "BRL 40,00" in html_a
        assert "Privacidade ativa" in html_a
        assert rec1["description"] == ""
        assert rec1["counterparty"] is None
        assert rec2["description"] == ""
        assert rec2["counterparty"] is None

        # Zero PII, free-text descriptions, counterparties, or raw XSS anywhere in the document
        for sentinel in (
            "11111111111",
            "22222222222",
            "99999999999",
            "123.456.789-01",
            "alice@example.com",
            "987654321",
            "PAGAMENTO FORNECEDOR B",
            "FORNECEDOR B",
            "LIQUIDACAO LOTE",
            "<img src=x onerror=alert(1)>",
            "</script><script>",
        ):
            assert sentinel not in html_a

        # CanonicalRecord objects passed to the exporter remain completely unmodified
        assert records[1].description_normalized == "PAGAMENTO FORNECEDOR B"
        assert records[1].counterparty == "FORNECEDOR B"

        # With redact_pii=False, descriptions and counterparties appear while XSS stays escaped
        unredacted_html = HtmlResultExporter(HtmlExportOptions(redact_pii=False)).render_html(
            result, records=records
        )
        unredacted_embedded = _extract_embedded_json(unredacted_html)
        assert unredacted_embedded["privacy_mode"] is False
        assert "PAGAMENTO FORNECEDOR B" in unredacted_html
        assert "FORNECEDOR B" in unredacted_html
        assert "<img src=x onerror=alert(1)>" not in unredacted_html
        assert "</script><script>" not in unredacted_html

    def test_financial_summary_multi_currency_exact_integers_fees_and_no_double_counting(
        self,
    ) -> None:
        usd = CurrencyCode("USD")
        records = (
            # BRL confirmed with fee + residual: 1000.00 - 970.00 = 27.90 fee + 2.10 residual
            CanonicalRecord("L-brl-1", Side.LEFT, Money(100_000, BRL), date(2026, 5, 1)),
            CanonicalRecord("R-brl-1", Side.RIGHT, Money(97_000, BRL), date(2026, 5, 2)),
            # BRL ambiguous: 1 left record appearing in 2 competing hypotheses (no double count!)
            CanonicalRecord("L-brl-amb", Side.LEFT, Money(50_000, BRL), date(2026, 5, 3)),
            CanonicalRecord("R-brl-amb1", Side.RIGHT, Money(50_000, BRL), date(2026, 5, 3)),
            CanonicalRecord("R-brl-amb2", Side.RIGHT, Money(50_000, BRL), date(2026, 5, 4)),
            # BRL unmatched: 1 normal left + 1 manually acknowledged left + 1 normal right
            CanonicalRecord("L-brl-unm", Side.LEFT, Money(12_345, BRL), date(2026, 5, 5)),
            CanonicalRecord("L-brl-ack", Side.LEFT, Money(20_000, BRL), date(2026, 5, 6)),
            CanonicalRecord("R-brl-unm", Side.RIGHT, Money(8_000, BRL), date(2026, 5, 6)),
            # USD confirmed + unmatched
            CanonicalRecord("L-usd-1", Side.LEFT, Money(25_000, usd), date(2026, 5, 1)),
            CanonicalRecord("R-usd-1", Side.RIGHT, Money(24_250, usd), date(2026, 5, 2)),
            CanonicalRecord("R-usd-unm", Side.RIGHT, Money(4_500, usd), date(2026, 5, 4)),
        )

        result = ReconciliationResult(
            audit=AuditMetadata(
                engine_version="1.2.0+global",
                schema_version="1.0",
                config_fingerprint="a" * 64,
                left_source_sha256="b" * 64,
                right_source_sha256="c" * 64,
                seed=0,
            ),
            confirmed=(
                MatchDecision(
                    decision_id="global-1111111111abcdef",
                    left_ids=("L-usd-1",),
                    right_ids=("R-usd-1",),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="pairwise_fee_window",
                    cost_units=5,
                    explanation=AmountExplanation(
                        usd,
                        left_total_minor=25_000,
                        right_total_minor=24_250,
                        fee_minor=750,
                        fee_rule_name="stripe",
                    ),
                ),
                MatchDecision(
                    decision_id="global-2222222222abcdef",
                    left_ids=("L-brl-1",),
                    right_ids=("R-brl-1",),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="pairwise_fee_window",
                    cost_units=5,
                    explanation=AmountExplanation(
                        BRL,
                        left_total_minor=100_000,
                        right_total_minor=97_000,
                        fee_minor=2_790,
                        residual_minor=210,
                        fee_rule_name="mdr",
                    ),
                ),
            ),
            ambiguous=(
                AmbiguousCase(
                    case_id="review-1111111111abcdef",
                    kind=AmbiguityKind.TIE_WITHIN_EPSILON,
                    left_ids=("L-brl-amb",),
                    right_ids=("R-brl-amb1", "R-brl-amb2"),
                    hypotheses=(
                        CandidateHypothesis(
                            left_ids=("L-brl-amb",),
                            right_ids=("R-brl-amb1",),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name="pairwise_exact_window",
                            cost_units=10,
                            explanation=AmountExplanation(BRL, 50_000, 50_000),
                        ),
                        CandidateHypothesis(
                            left_ids=("L-brl-amb",),
                            right_ids=("R-brl-amb2",),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name="pairwise_exact_window",
                            cost_units=10,
                            explanation=AmountExplanation(BRL, 50_000, 50_000),
                        ),
                    ),
                    reason="Empate exato entre dois lançamentos",
                ),
            ),
            unmatched=(
                UnmatchedRecord(
                    record_id="L-brl-unm",
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
                ),
                UnmatchedRecord(
                    record_id="L-brl-ack",
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.MANUAL_ACKNOWLEDGED,
                    detail="Tarifa reconhecida",
                ),
                UnmatchedRecord(
                    record_id="R-brl-unm",
                    side=Side.RIGHT,
                    reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
                ),
                UnmatchedRecord(
                    record_id="R-usd-unm",
                    side=Side.RIGHT,
                    reason_code=UnmatchedReasonCode.OUTSIDE_DATE_WINDOW,
                ),
            ),
            quarantined=(),
            metrics=ReconciliationMetrics(
                left_total=5,
                right_total=6,
                left_confirmed=2,
                right_confirmed=2,
                left_ambiguous=1,
                right_ambiguous=2,
                left_unmatched=2,
                right_unmatched=2,
                quarantined_total=0,
                confirmed_groups=2,
                ambiguous_cases=1,
                budget_exceeded_cases=0,
            ),
        )

        html_doc = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(
            result, records=records
        )
        embedded = _extract_embedded_json(html_doc)
        _assert_no_floats(embedded)

        assert "Resumo Financeiro" in html_doc
        summary = embedded["financial_summary"]
        assert isinstance(summary, list)
        assert [row["currency"] for row in summary if isinstance(row, dict)] == ["BRL", "USD"]

        brl_row, usd_row = summary[0], summary[1]
        assert isinstance(brl_row, dict) and isinstance(usd_row, dict)
        assert brl_row["confirmed_groups"] == 1
        assert brl_row["confirmed_left_minor"] == 100_000
        assert brl_row["confirmed_right_minor"] == 97_000
        assert brl_row["confirmed_fee_minor"] == 2_790
        assert brl_row["confirmed_residual_minor"] == 210
        # Ambiguous left record L-brl-amb counted ONCE (500,00), NOT twice (1.000,00)
        assert brl_row["ambiguous_left_count"] == 1
        assert brl_row["ambiguous_left_minor"] == 50_000
        assert brl_row["ambiguous_right_count"] == 2
        assert brl_row["ambiguous_right_minor"] == 100_000
        # Unmatched includes normal + acknowledged, with acknowledged tracked separately
        assert brl_row["unmatched_left_minor"] == 32_345
        assert brl_row["unmatched_right_minor"] == 8_000
        assert brl_row["unmatched_acknowledged_count"] == 1
        assert brl_row["unmatched_acknowledged_left_minor"] == 20_000

        assert usd_row["confirmed_groups"] == 1
        assert usd_row["confirmed_left_minor"] == 25_000
        assert usd_row["confirmed_right_minor"] == 24_250
        assert usd_row["confirmed_fee_minor"] == 750
        assert usd_row["unmatched_right_minor"] == 4_500

        assert brl_row["unmatched_left_formatted"] == "BRL 323,45"
        assert brl_row["unmatched_acknowledged_left_formatted"] == "BRL 200,00"

        # Minimalist summary renders primary totals visibly and keeps details in tooltip/table
        for expected in (
            "BRL 1.000,00",
            "BRL 970,00",
            "BRL 27,90",
            "BRL 2,10",
            "BRL 500,00",
            "BRL 80,00",
            "BRL 200,00",
            "USD 250,00",
            "USD 242,50",
            "USD 7,50",
            "USD 45,00",
        ):
            assert expected in html_doc
        assert "summary-meta" not in html_doc
        assert "Reconhecidos manualmente:" not in html_doc
        assert 'title="Bruto BRL 1.000,00 · Taxas BRL 27,90 · Residual BRL 2,10"' in html_doc

    def test_interactive_review_controls_roundtrip_decisions_json_and_pii_guard(
        self, tmp_path: Path
    ) -> None:
        # 1. Real ambiguous + unmatched scenario with safe external IDs (E08, B07, B08, E09)
        left_records = (
            CanonicalRecord("E08", Side.LEFT, Money(50_000, BRL), date(2026, 5, 10)),
            CanonicalRecord("E09", Side.LEFT, Money(15_000, BRL), date(2026, 5, 25)),
        )
        right_records = (
            CanonicalRecord("B07", Side.RIGHT, Money(50_000, BRL), date(2026, 5, 10)),
            CanonicalRecord("B08", Side.RIGHT, Money(50_000, BRL), date(2026, 5, 10)),
        )
        config = ReconciliationConfig(seed=0)
        result = global_pipeline().run(left_records, right_records, config)
        assert len(result.ambiguous) == 1
        assert len(result.unmatched) == 1

        html_doc = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(
            result, records=(*left_records, *right_records)
        )
        for token in (
            "Escolher",
            "Selecionada",
            "Reconhecer",
            "Limpar",
            "Baixar decisions.json",
            'id="lastro-review-controls" class="review-controls" hidden',
            'id="lastro-audit-pop"',
            "id-trunc",
            "Empate de custo",
            'placeholder="Motivo"',
            'placeholder="Revisor"',
            "URL.createObjectURL",
            "new Blob",
            'aria-live="polite"',
            'aria-pressed="false"',
        ):
            assert token in html_doc
        # Quarantine tab is omitted when there are 0 quarantined rows
        assert 'data-tab="quarantined"' not in html_doc

        embedded = _extract_embedded_json(html_doc)
        assert embedded["has_redacted_ids"] is False
        amb_list = embedded["ambiguous"]
        unm_list = embedded["unmatched"]
        assert isinstance(amb_list, list) and isinstance(amb_list[0], dict)
        assert isinstance(unm_list, list) and isinstance(unm_list[0], dict)
        hyps = amb_list[0]["hypotheses"]
        assert isinstance(hyps, list) and len(hyps) == 2 and isinstance(hyps[0], dict)
        assert hyps[0]["has_redacted_ids"] is False
        assert unm_list[0]["has_redacted_ids"] is False

        # Construct decisions.json using the exact schema emitted by buildDecisionsPayload()
        decisions_payload: dict[str, object] = {
            "schema_version": "1.0",
            "confirm": [
                {
                    "left_ids": hyps[0]["left_ids"],
                    "right_ids": hyps[0]["right_ids"],
                    "reason": "Conferido no comprovante",
                    "reviewer": "Ana",
                }
            ],
            "acknowledge_unmatched": [
                {
                    "side": unm_list[0]["side"],
                    "record_id": unm_list[0]["record_id"],
                    "reason": "Lançamento futuro",
                    "reviewer": "Ana",
                }
            ],
        }
        decisions_path = tmp_path / "decisions.json"
        decisions_path.write_text(json.dumps(decisions_payload, indent=2) + "\n", encoding="utf-8")

        loaded = load_manual_decisions(decisions_path, base_dir=tmp_path)
        assert len(loaded.confirms) == 1
        assert len(loaded.acknowledgements) == 1

        rerun = global_pipeline().run(
            left_records,
            right_records,
            config,
            manual_decisions=loaded,
        )
        assert rerun.metrics.confirmed_groups == 1
        assert rerun.metrics.ambiguous_cases == 0
        assert any(
            u.record_id == "E09" and u.reason_code is UnmatchedReasonCode.MANUAL_ACKNOWLEDGED
            for u in rerun.unmatched
        )

        # Re-rendered HTML shows MANUAL_ACKNOWLEDGED without a second Reconhecer button for E09
        rerun_html = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(
            rerun, records=(*left_records, *right_records)
        )
        assert '<span class="badge badge-confirmed">Reconhecido</span>' in rerun_html

        # 2. External PII IDs with redact_pii=True: zero leak + has_redacted_ids=True guard
        pii_left = (
            CanonicalRecord("cpf-12345678901", Side.LEFT, Money(50_000, BRL), date(2026, 5, 10)),
            CanonicalRecord(
                "cliente@empresa.example", Side.LEFT, Money(15_000, BRL), date(2026, 5, 25)
            ),
        )
        pii_right = (
            CanonicalRecord(
                "cc4111111111111111", Side.RIGHT, Money(50_000, BRL), date(2026, 5, 10)
            ),
            CanonicalRecord(
                "cc5555555555555555", Side.RIGHT, Money(50_000, BRL), date(2026, 5, 10)
            ),
        )
        pii_res = global_pipeline().run(pii_left, pii_right, config)
        pii_html = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(
            pii_res, records=(*pii_left, *pii_right)
        )
        for secret in (
            "12345678901",
            "cliente@empresa.example",
            "4111111111111111",
            "5555555555555555",
        ):
            assert secret not in pii_html
        assert "--no-redact-html" in pii_html

        pii_embedded = _extract_embedded_json(pii_html)
        assert pii_embedded["has_redacted_ids"] is True
        pii_amb = pii_embedded["ambiguous"]
        pii_unm = pii_embedded["unmatched"]
        assert isinstance(pii_amb, list) and isinstance(pii_amb[0], dict)
        assert isinstance(pii_amb[0]["hypotheses"], list)
        assert isinstance(pii_amb[0]["hypotheses"][0], dict)
        assert pii_amb[0]["hypotheses"][0]["has_redacted_ids"] is True
        assert isinstance(pii_unm, list) and isinstance(pii_unm[0], dict)
        assert pii_unm[0]["has_redacted_ids"] is True

        # With redact_pii=False, has_redacted_ids is False
        local_html = HtmlResultExporter(HtmlExportOptions(redact_pii=False)).render_html(
            pii_res, records=(*pii_left, *pii_right)
        )
        local_embedded = _extract_embedded_json(local_html)
        assert local_embedded["has_redacted_ids"] is False

    def test_html_report_uses_pure_neutral_dark_gray_palette(self) -> None:
        left_records = (
            CanonicalRecord("L1", Side.LEFT, Money(10_000, BRL), date(2026, 5, 10)),
        )
        right_records = (
            CanonicalRecord("R1", Side.RIGHT, Money(10_000, BRL), date(2026, 5, 10)),
        )
        result = global_pipeline().run(left_records, right_records, ReconciliationConfig(seed=0))
        html_doc = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(
            result, records=(*left_records, *right_records)
        )

        for neutral_hex in (
            "#141414",
            "#1c1c1c",
            "#191919",
            "#212121",
            "#262626",
            "#2e2e2e",
            "#323232",
            "#525252",
            "#f0f0f0",
            "#999999",
            "#ededed",
        ):
            assert neutral_hex in html_doc

        html_lower = html_doc.lower()
        for legacy_blue_hex in (
            "#111214",
            "#16181c",
            "#15171b",
            "#17181c",
            "#1b1d22",
            "#22242a",
            "#23262d",
            "#26282e",
            "#2b2e36",
            "#8b909a",
            "#636872",
            "#252e3c",
            "#6b88ad",
            "#18202c",
            "#141519",
        ):
            assert legacy_blue_hex not in html_lower
