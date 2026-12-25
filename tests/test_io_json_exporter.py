"""Tests for `lastro.io.json_exporter`."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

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
from lastro.domain.errors import InputSecurityError
from lastro.domain.money import CurrencyCode
from lastro.domain.records import QuarantineRecord, Side
from lastro.io.json_exporter import JsonResultExporter
from lastro.ports.export import ResultExporter

BRL = CurrencyCode("BRL")


def _sample_result(
    *,
    quarantined: tuple[QuarantineRecord, ...] = (),
    reverse_collections: bool = False,
) -> ReconciliationResult:
    h1 = CandidateHypothesis(
        left_ids=("left-2",),
        right_ids=("right-2",),
        cardinality=MatchCardinality.ONE_TO_ONE,
        rule_name="exact_1_to_1",
        cost_units=10,
        explanation=AmountExplanation(BRL, 5_000, 5_000),
        evidence=("amount_exact", "cpf 123.456.789-01"),
    )
    h2 = CandidateHypothesis(
        left_ids=("left-2",),
        right_ids=("right-3",),
        cardinality=MatchCardinality.ONE_TO_ONE,
        rule_name="exact_1_to_1",
        cost_units=10,
        explanation=AmountExplanation(BRL, 5_000, 5_000),
        evidence=("amount_exact",),
    )
    confirmed: tuple[MatchDecision, ...] = (
        MatchDecision(
            decision_id="match-001",
            left_ids=("left-1",),
            right_ids=("right-1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="exact_with_fee",
            cost_units=0,
            explanation=AmountExplanation(
                BRL,
                left_total_minor=100_000,
                right_total_minor=97_210,
                fee_minor=2_790,
                fee_rule_name="mdr_279bps",
            ),
            evidence=("exact_net_amount", "client alice@example.com"),
            competing_candidates_count=0,
        ),
        MatchDecision(
            decision_id="match-002",
            left_ids=("left-10", "left-11"),
            right_ids=("right-10",),
            cardinality=MatchCardinality.MANY_TO_ONE,
            rule_name="subset_sum_2_to_1",
            cost_units=5,
            explanation=AmountExplanation(BRL, 3_500, 3_500),
            evidence=("sum_exact",),
            competing_candidates_count=1,
        ),
    )
    ambiguous = (
        AmbiguousCase(
            case_id="amb-001",
            kind=AmbiguityKind.TIE_WITHIN_EPSILON,
            left_ids=("left-2",),
            right_ids=("right-2", "right-3"),
            hypotheses=(h2, h1) if reverse_collections else (h1, h2),
            reason="Two equal-cost candidates for alice@example.com",
        ),
    )
    unmatched: tuple[UnmatchedRecord, ...] = (
        UnmatchedRecord(
            record_id="left-9",
            side=Side.LEFT,
            reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
            detail="No match found for CPF 123.456.789-01",
            nearest_candidate_id="right-99",
        ),
        UnmatchedRecord(
            record_id="right-9",
            side=Side.RIGHT,
            reason_code=UnmatchedReasonCode.OUTSIDE_DATE_WINDOW,
            detail="Outside configured date window",
        ),
    )
    if reverse_collections:
        confirmed = tuple(reversed(confirmed))
        unmatched = tuple(reversed(unmatched))

    return ReconciliationResult(
        audit=AuditMetadata(
            engine_version="0.1.0",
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


def _assert_no_floats(obj: object) -> None:
    assert not isinstance(obj, float)
    if isinstance(obj, dict):
        for val in obj.values():
            _assert_no_floats(val)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_floats(item)


class TestJsonResultExporter:
    def test_byte_for_byte_determinism_and_complete_structure(self, tmp_path: Path) -> None:
        exporter: ResultExporter = JsonResultExporter(base_dir=tmp_path)
        result_a = _sample_result(reverse_collections=False)
        result_b = _sample_result(reverse_collections=True)

        path_a = exporter.export(result_a, tmp_path / "run_a.json")
        path_b = exporter.export(result_b, tmp_path / "run_b.json")

        bytes_a = path_a.read_bytes()
        bytes_b = path_b.read_bytes()
        assert bytes_a == bytes_b
        assert bytes_a.endswith(b"\n")

        parsed = json.loads(bytes_a.decode("utf-8"))
        _assert_no_floats(parsed)

        assert list(parsed.keys()) == sorted(parsed.keys())
        assert parsed["schema_version"] == "1.0"
        assert parsed["partial_result"] is False
        assert parsed["audit"]["seed"] == 42
        assert parsed["audit"]["config_fingerprint"] == "a" * 64
        assert parsed["metrics"]["confirmed_groups"] == 2
        assert parsed["metrics"]["quarantined_total"] == 0
        assert len(parsed["confirmed"]) == 2
        assert parsed["confirmed"][0]["explanation"] == {
            "adjustment_minor": 0,
            "currency": "BRL",
            "fee_minor": 2_790,
            "fee_rule_name": "mdr_279bps",
            "left_total_minor": 100_000,
            "residual_minor": 0,
            "right_total_minor": 97_210,
        }
        assert len(parsed["ambiguous"]) == 1
        assert len(parsed["ambiguous"][0]["hypotheses"]) == 2
        assert len(parsed["unmatched"]) == 2
        assert parsed["quarantined"] == []

    def test_partial_result_true_when_quarantined_present(self, tmp_path: Path) -> None:
        quarantined = (
            QuarantineRecord(
                side=Side.LEFT,
                source_name="left.csv",
                row_number=7,
                error_code="INVALID_AMOUNT_FORMAT",
                field_name="amount",
                raw_fingerprint_sha256="d" * 64,
            ),
        )
        result = _sample_result(quarantined=quarantined)
        exporter = JsonResultExporter(base_dir=tmp_path)
        out_path = exporter.export(result, tmp_path / "partial.json")

        parsed = json.loads(out_path.read_text(encoding="utf-8"))
        assert parsed["partial_result"] is True
        assert parsed["metrics"]["quarantined_total"] == 1
        assert parsed["quarantined"] == [
            {
                "error_code": "INVALID_AMOUNT_FORMAT",
                "field_name": "amount",
                "raw_fingerprint_sha256": "d" * 64,
                "record_id": None,
                "row_number": 7,
                "side": "LEFT",
                "source_name": "left.csv",
            }
        ]

    def test_atomic_write_and_overwrite_protection(self, tmp_path: Path) -> None:
        exporter = JsonResultExporter(base_dir=tmp_path)
        destination = tmp_path / "nested" / "result.json"
        first = _sample_result()
        second = _sample_result(
            quarantined=(
                QuarantineRecord(
                    side=Side.RIGHT,
                    source_name="right.csv",
                    row_number=2,
                    error_code="EMPTY_DATE",
                ),
            )
        )

        written = exporter.export(first, destination)
        assert written == destination.resolve()
        original_bytes = destination.read_bytes()

        with pytest.raises(InputSecurityError) as exc_info:
            exporter.export(second, destination, overwrite=False)
        assert exc_info.value.code == "OVERWRITE_NOT_ALLOWED"
        assert destination.read_bytes() == original_bytes

        exporter.export(second, destination, overwrite=True)
        updated = json.loads(destination.read_text(encoding="utf-8"))
        assert updated["partial_result"] is True
        assert list((tmp_path / "nested").glob(".lastro-*.tmp")) == []

    def test_blocks_path_traversal_and_wraps_os_errors_safely(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sandbox = tmp_path / "out"
        sandbox.mkdir()
        exporter = JsonResultExporter(base_dir=sandbox)
        result = _sample_result()

        with pytest.raises(InputSecurityError) as trav_exc:
            exporter.export(result, Path("../escape.json"))
        assert trav_exc.value.code == "PATH_TRAVERSAL"

        with pytest.raises(InputSecurityError) as abs_trav:
            exporter.export(result, tmp_path / "escape_abs.json")
        assert abs_trav.value.code == "PATH_TRAVERSAL"

        def fail_replace(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
            raise OSError("disk full on /secret/host/path/alice@example.com")

        monkeypatch.setattr(os, "replace", fail_replace)
        with pytest.raises(InputSecurityError) as io_exc:
            exporter.export(result, sandbox / "fail.json")
        err = io_exc.value
        assert err.code == "EXPORT_IO_ERROR"
        assert "alice@example.com" not in str(err)
        assert "/secret/host/path" not in str(err)

    def test_optional_redaction_of_sensitive_descriptions(self, tmp_path: Path) -> None:
        exporter = JsonResultExporter(base_dir=tmp_path, redact_descriptions=True)
        rendered = exporter.serialize_to_json(_sample_result())
        assert "123.456.789-01" not in rendered
        assert "alice@example.com" not in rendered
        assert "[CPF]" in rendered
        assert "[EMAIL]" in rendered

    def test_quarantine_source_name_always_redacts_pii(self, tmp_path: Path) -> None:
        email = "joao.silva@empresa.example"
        cpf = "987.654.321-09"
        quarantined = (
            QuarantineRecord(
                side=Side.LEFT,
                source_name=f"extrato_{email}_{cpf}.csv",
                row_number=4,
                error_code="INVALID_AMOUNT_FORMAT",
                field_name=f"col_{email}",
                record_id=f"rec_{cpf}",
                raw_fingerprint_sha256="e" * 64,
            ),
        )
        result = _sample_result(quarantined=quarantined)
        # Default redact_descriptions=False must still redact PII in quarantine metadata
        exporter = JsonResultExporter(base_dir=tmp_path)
        out_path = exporter.export(result, tmp_path / "quarantine_redacted.json")
        rendered = out_path.read_text(encoding="utf-8")

        assert email not in rendered
        assert cpf not in rendered
        parsed = json.loads(rendered)
        q_item = parsed["quarantined"][0]
        assert "[EMAIL]" in q_item["source_name"]
        assert "[CPF]" in q_item["source_name"]
        assert "[EMAIL]" in q_item["field_name"]
        assert "[CPF]" in q_item["record_id"]

    def test_utf8_preservation_and_symlink_rejection(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exporter = JsonResultExporter(base_dir=tmp_path)
        result = _sample_result()
        utf8_result = ReconciliationResult(
            audit=result.audit,
            confirmed=result.confirmed,
            ambiguous=result.ambiguous,
            unmatched=(
                UnmatchedRecord(
                    record_id="left-utf8",
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.UNSPECIFIED,
                    detail="Conciliação João — Café",
                ),
            ),
            quarantined=(),
            metrics=result.metrics,
        )
        rendered = exporter.serialize_to_json(utf8_result)
        assert "Conciliação João — Café" in rendered

        target = tmp_path / "real.json"
        target.write_text("{}", encoding="utf-8")
        link = tmp_path / "link.json"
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
            exporter.export(utf8_result, link, overwrite=True)
        assert sym_exc.value.code == "SYMLINK_NOT_ALLOWED"

    def test_redact_pii_masks_external_ids_and_preserves_internal_ids(
        self, tmp_path: Path
    ) -> None:
        safe_decision = "global-a1b2c3d4e5f60718"
        safe_left = "left-9876543210abcdef0123#1"
        safe_right = "right-abcdef9876543210abcd#1"
        ext_cpf = "cpf-12345678901"
        ext_card = "cc4111111111111111"
        ext_email = "cliente@empresa.example"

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
                    decision_id=safe_decision,
                    left_ids=(safe_left,),
                    right_ids=(safe_right,),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="pairwise_exact",
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 1_000, 1_000),
                    evidence=(f"cliente {ext_email}",),
                ),
                MatchDecision(
                    decision_id=f"dec-{ext_cpf}",
                    left_ids=(ext_cpf,),
                    right_ids=(ext_card,),
                    cardinality=MatchCardinality.ONE_TO_ONE,
                    rule_name="pairwise_exact",
                    cost_units=0,
                    explanation=AmountExplanation(BRL, 2_000, 2_000),
                ),
            ),
            ambiguous=(
                AmbiguousCase(
                    case_id="review-abcdef0123456789",
                    kind=AmbiguityKind.TIE_WITHIN_EPSILON,
                    left_ids=(ext_cpf,),
                    right_ids=(ext_card,),
                    hypotheses=(
                        CandidateHypothesis(
                            left_ids=(ext_cpf,),
                            right_ids=(ext_card,),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name="pairwise_exact",
                            cost_units=1,
                            explanation=AmountExplanation(BRL, 2_000, 2_000),
                        ),
                    ),
                    reason=f"Empate envolvendo {ext_email}",
                ),
            ),
            unmatched=(
                UnmatchedRecord(
                    record_id=ext_cpf,
                    side=Side.LEFT,
                    reason_code=UnmatchedReasonCode.NO_CANDIDATE_IN_WINDOW,
                    detail=f"Sem par para {ext_email}",
                    nearest_candidate_id=ext_card,
                ),
            ),
            quarantined=(),
            metrics=ReconciliationMetrics(
                left_total=3,
                right_total=3,
                left_confirmed=2,
                right_confirmed=2,
                left_ambiguous=1,
                right_ambiguous=1,
                left_unmatched=1,
                right_unmatched=0,
                quarantined_total=0,
                confirmed_groups=2,
                ambiguous_cases=1,
                budget_exceeded_cases=0,
            ),
        )

        # Default redact_pii=False preserves raw IDs
        default_json = JsonResultExporter(base_dir=tmp_path).serialize_to_json(result)
        assert ext_cpf in default_json
        assert ext_card in default_json
        assert ext_email in default_json

        # redact_pii=True masks external PII IDs and preserves safe internal IDs
        redacted_exporter = JsonResultExporter(base_dir=tmp_path, redact_pii=True)
        assert redacted_exporter.redact_pii is True
        redacted_json = redacted_exporter.serialize_to_json(result)
        for secret in ("12345678901", "4111111111111111", ext_email):
            assert secret not in redacted_json
        assert safe_decision in redacted_json
        assert safe_left in redacted_json
        assert safe_right in redacted_json
        assert "review-abcdef0123456789" in redacted_json

        parsed = json.loads(redacted_json)
        assert parsed["unmatched"][0]["record_id"] == "cpf-[NUMBER]"
        assert parsed["unmatched"][0]["nearest_candidate_id"] == "cc[NUMBER]"
        assert parsed["ambiguous"][0]["left_ids"] == ["cpf-[NUMBER]"]
        assert parsed["ambiguous"][0]["right_ids"] == ["cc[NUMBER]"]
        assert parsed["ambiguous"][0]["hypotheses"][0]["left_ids"] == ["cpf-[NUMBER]"]
        assert parsed["ambiguous"][0]["hypotheses"][0]["right_ids"] == ["cc[NUMBER]"]
