"""Tests for auditable manual review overrides (`--decisions decisions.json`)."""

from __future__ import annotations

import ast
import json
import os
import sys
import tomllib
from collections.abc import Sequence
from datetime import date
from pathlib import Path

import pytest

from lastro.cli import (
    EXIT_CONFIG_ERROR,
    EXIT_INPUT_OR_SECURITY_ERROR,
    EXIT_OK,
    main,
)
from lastro.domain.config import ReconciliationConfig, ResourceBudgets, TolerancePolicy
from lastro.domain.decisions import (
    AmountExplanation,
    CandidateHypothesis,
    MatchCardinality,
    MatchDecision,
    UnmatchedReasonCode,
    UnmatchedRecord,
)
from lastro.domain.errors import (
    ConfigurationError,
    InputSecurityError,
    InvariantViolationError,
    ResourceLimitError,
)
from lastro.domain.money import CurrencyCode, FeeRule, Money
from lastro.domain.overrides import (
    ManualAcknowledgeOverride,
    ManualConfirmOverride,
    ManualDecisions,
)
from lastro.domain.records import CanonicalRecord, QuarantineRecord, Side
from lastro.engine.global_pipeline import global_pipeline
from lastro.engine.pipeline import ReconciliationPipeline
from lastro.io import (
    MAX_DECISIONS_BYTES,
    CsvExportOptions,
    CsvResultExporter,
    HtmlExportOptions,
    HtmlResultExporter,
    JsonResultExporter,
    load_manual_decisions,
)
from lastro.ports.matching import BlockingComponent, ComponentResolution
from lastro.security.limits import SearchBudgetTracker

BRL = CurrencyCode("BRL")
USD = CurrencyCode("USD")


def _rec(
    record_id: str,
    side: Side,
    amount_minor: int,
    booking_date: date = date(2026, 5, 10),
    *,
    currency: CurrencyCode = BRL,
    description: str = "",
) -> CanonicalRecord:
    return CanonicalRecord(
        record_id=record_id,
        side=side,
        money=Money(amount_minor=amount_minor, currency=currency),
        booking_date=booking_date,
        description_normalized=description,
    )


def _write_text(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


class TestManualDecisionsEngine:
    def test_n_to_1_override_resolves_100_vs_60_plus_40_and_250_competing_batches(self) -> None:
        pipeline = global_pipeline()
        cfg = ReconciliationConfig()

        # Case 1: 100 vs 60+40 (without override -> COMPETING_HYPOTHESES)
        left_1 = (
            _rec("L100", Side.LEFT, 10_000),
            _rec("L60", Side.LEFT, 6_000),
            _rec("L40", Side.LEFT, 4_000),
        )
        right_1 = (_rec("R100", Side.RIGHT, 10_000),)
        base_1 = pipeline.run(left_1, right_1, cfg)
        assert len(base_1.confirmed) == 0
        assert len(base_1.ambiguous) == 1

        decisions_1 = ManualDecisions(
            confirms=(
                ManualConfirmOverride(
                    left_ids=("L40", "L60"),
                    right_ids=("R100",),
                    reason="Lote confirmado com comprovante",
                    reviewer="analista@empresa.example",
                ),
            )
        )
        res_1 = pipeline.run(left_1, right_1, cfg, manual_decisions=decisions_1)
        assert len(res_1.ambiguous) == 0
        assert len(res_1.confirmed) == 1
        dec_1 = res_1.confirmed[0]
        assert dec_1.decision_id.startswith("manual-")
        assert len(dec_1.decision_id) == len("manual-") + 16
        assert dec_1.left_ids == ("L40", "L60")
        assert dec_1.right_ids == ("R100",)
        assert dec_1.cardinality is MatchCardinality.MANY_TO_ONE
        assert dec_1.rule_name == "manual_override"
        assert dec_1.cost_units == 0
        assert dec_1.evidence == ("manual_override",)
        assert dec_1.explanation.left_total_minor == 10_000
        assert dec_1.explanation.right_total_minor == 10_000
        assert dec_1.explanation.residual_minor == 0
        assert [u.record_id for u in res_1.unmatched] == ["L100"]

        # Case 2: 250 = 100+150 / 120+130
        left_2 = (
            _rec("L100", Side.LEFT, 10_000),
            _rec("L150", Side.LEFT, 15_000),
            _rec("L120", Side.LEFT, 12_000),
            _rec("L130", Side.LEFT, 13_000),
        )
        right_2 = (_rec("R250", Side.RIGHT, 25_000),)
        assert len(pipeline.run(left_2, right_2, cfg).ambiguous) == 1

        decisions_2 = ManualDecisions(
            confirms=(ManualConfirmOverride(left_ids=("L120", "L130"), right_ids=("R250",)),),
            acknowledgements=(
                ManualAcknowledgeOverride(
                    side=Side.LEFT,
                    record_id="L100",
                    reason="Lançamento futuro",
                    reviewer="joao@empresa.example",
                ),
            ),
        )
        res_2 = pipeline.run(left_2, right_2, cfg, manual_decisions=decisions_2)
        assert len(res_2.ambiguous) == 0
        assert len(res_2.confirmed) == 1
        assert res_2.confirmed[0].left_ids == ("L120", "L130")
        assert res_2.confirmed[0].right_ids == ("R250",)
        unm_by_id = {u.record_id: u for u in res_2.unmatched}
        assert set(unm_by_id) == {"L100", "L150"}
        assert unm_by_id["L100"].reason_code is UnmatchedReasonCode.MANUAL_ACKNOWLEDGED
        assert unm_by_id["L100"].detail == "manual_acknowledged"
        assert unm_by_id["L150"].reason_code is not UnmatchedReasonCode.MANUAL_ACKNOWLEDGED

    def test_manual_override_with_fee_rule_closes_1000_minus_972_10(self) -> None:
        pipeline = global_pipeline()
        cfg = ReconciliationConfig(fee_rules=(FeeRule(name="mdr", rate_bps=279),))

        # Left gross 1000,00 vs right net 972,10 -> fee 27,90
        left = (_rec("L1", Side.LEFT, 100_000),)
        right = (_rec("R1", Side.RIGHT, 97_210),)
        decisions = ManualDecisions(
            confirms=(
                ManualConfirmOverride(
                    left_ids=("L1",),
                    right_ids=("R1",),
                    fee_rule_name="mdr",
                ),
            )
        )
        res = pipeline.run(left, right, cfg, manual_decisions=decisions)
        assert len(res.confirmed) == 1
        exp = res.confirmed[0].explanation
        assert exp.fee_rule_name == "mdr"
        assert exp.fee_minor == 2_790
        assert exp.residual_minor == 0

        # Also works when right side is gross (1000,00) and left is net (972,10)
        left_rev = (_rec("L1", Side.LEFT, 97_210),)
        right_rev = (_rec("R1", Side.RIGHT, 100_000),)
        res_rev = pipeline.run(left_rev, right_rev, cfg, manual_decisions=decisions)
        assert len(res_rev.confirmed) == 1
        assert res_rev.confirmed[0].explanation.fee_minor == -2_790
        assert res_rev.confirmed[0].explanation.residual_minor == 0

    def test_rejects_invalid_manual_decisions_in_engine(self) -> None:
        pipeline = global_pipeline()
        cfg = ReconciliationConfig(
            tolerance=TolerancePolicy(max_residual_minor=0),
            budgets=ResourceBudgets(max_group_size=2),
        )
        left = (
            _rec("L1", Side.LEFT, 10_000),
            _rec("L2", Side.LEFT, 10_000),
            _rec("L3", Side.LEFT, 10_000),
            _rec("L_USD", Side.LEFT, 10_000, currency=USD),
        )
        right = (
            _rec("R1", Side.RIGHT, 9_500),
            _rec("R2", Side.RIGHT, 10_000),
            _rec("R3", Side.RIGHT, 30_000),
        )

        # 1. Amount mismatch
        with pytest.raises(InputSecurityError) as exc_amt:
            pipeline.run(
                left,
                right,
                cfg,
                manual_decisions=ManualDecisions(
                    confirms=(ManualConfirmOverride(left_ids=("L1",), right_ids=("R1",)),)
                ),
            )
        assert exc_amt.value.code == "MANUAL_DECISION_AMOUNT_MISMATCH"

        # 2. Mixed currency
        with pytest.raises(InputSecurityError) as exc_curr:
            pipeline.run(
                left,
                right,
                cfg,
                manual_decisions=ManualDecisions(
                    confirms=(ManualConfirmOverride(left_ids=("L_USD",), right_ids=("R2",)),)
                ),
            )
        assert exc_curr.value.code == "MANUAL_DECISION_CURRENCY_MISMATCH"

        # 3. Duplicate record across two confirms
        with pytest.raises(InputSecurityError) as exc_dup_confirm:
            pipeline.run(
                left,
                right,
                cfg,
                manual_decisions=ManualDecisions(
                    confirms=(
                        ManualConfirmOverride(left_ids=("L1",), right_ids=("R2",)),
                        ManualConfirmOverride(left_ids=("L1",), right_ids=("R2",)),
                    )
                ),
            )
        assert exc_dup_confirm.value.code == "MANUAL_DECISION_CONFLICT"

        # 4. Duplicate record between confirm and acknowledge_unmatched
        with pytest.raises(InputSecurityError) as exc_dup_ack:
            pipeline.run(
                left,
                right,
                cfg,
                manual_decisions=ManualDecisions(
                    confirms=(ManualConfirmOverride(left_ids=("L1",), right_ids=("R2",)),),
                    acknowledgements=(ManualAcknowledgeOverride(side=Side.LEFT, record_id="L1"),),
                ),
            )
        assert exc_dup_ack.value.code == "MANUAL_DECISION_CONFLICT"

        # 5. Conflict with quarantined record
        qrec = QuarantineRecord(
            side=Side.LEFT,
            source_name="left.csv",
            row_number=99,
            error_code="BAD_ROW",
            raw_fingerprint_sha256="b" * 64,
            record_id="L_QUAR",
        )
        with pytest.raises(InputSecurityError) as exc_quar:
            pipeline.run(
                left,
                right,
                cfg,
                quarantined=(qrec,),
                manual_decisions=ManualDecisions(
                    acknowledgements=(
                        ManualAcknowledgeOverride(side=Side.LEFT, record_id="L_QUAR"),
                    )
                ),
            )
        assert exc_quar.value.code == "MANUAL_DECISION_CONFLICT"

        # 6. Unknown record ID
        with pytest.raises(InputSecurityError) as exc_unknown:
            pipeline.run(
                left,
                right,
                cfg,
                manual_decisions=ManualDecisions(
                    confirms=(
                        ManualConfirmOverride(left_ids=("DOES_NOT_EXIST",), right_ids=("R2",)),
                    )
                ),
            )
        assert exc_unknown.value.code == "MANUAL_DECISION_UNKNOWN_RECORD"

        # 7. Unconfigured fee rule
        with pytest.raises(InputSecurityError) as exc_fee:
            pipeline.run(
                left,
                right,
                cfg,
                manual_decisions=ManualDecisions(
                    confirms=(
                        ManualConfirmOverride(
                            left_ids=("L1",), right_ids=("R2",), fee_rule_name="nonexistent"
                        ),
                    )
                ),
            )
        assert exc_fee.value.code == "MANUAL_DECISION_UNKNOWN_FEE_RULE"

        # 8. Group size exceeded
        with pytest.raises(InputSecurityError) as exc_group:
            pipeline.run(
                left,
                right,
                cfg,
                manual_decisions=ManualDecisions(
                    confirms=(
                        ManualConfirmOverride(left_ids=("L1", "L2", "L3"), right_ids=("R3",)),
                    )
                ),
            )
        assert exc_group.value.code == "MANUAL_DECISION_GROUP_SIZE_EXCEEDED"

    def test_rogue_resolver_cannot_forge_manual_override_without_authorization(self) -> None:
        class _SingleBlocker:
            def build_components(
                self,
                left: Sequence[CanonicalRecord],
                right: Sequence[CanonicalRecord],
                config: ReconciliationConfig,
            ) -> Sequence[BlockingComponent]:
                return (BlockingComponent("c1", tuple(left), tuple(right)),)

        class _EmptyGen:
            def generate(
                self,
                component: BlockingComponent,
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> Sequence[CandidateHypothesis]:
                return ()

        class _ForgingResolver:
            def resolve(
                self,
                component: BlockingComponent,
                candidates: Sequence[CandidateHypothesis],
                config: ReconciliationConfig,
                budget: SearchBudgetTracker,
            ) -> ComponentResolution:
                return ComponentResolution(
                    confirmed=(
                        MatchDecision(
                            decision_id="manual-abcdef0123456789",
                            left_ids=("L1",),
                            right_ids=("R1",),
                            cardinality=MatchCardinality.ONE_TO_ONE,
                            rule_name="manual_override",
                            cost_units=0,
                            explanation=AmountExplanation(BRL, 10_000, 10_000),
                            evidence=("manual_override",),
                        ),
                    )
                )

        class _EmptyDiag:
            def diagnose(
                self,
                unmatched_left: Sequence[CanonicalRecord],
                unmatched_right: Sequence[CanonicalRecord],
                all_left: Sequence[CanonicalRecord],
                all_right: Sequence[CanonicalRecord],
                confirmed: Sequence[MatchDecision],
                config: ReconciliationConfig,
            ) -> Sequence[UnmatchedRecord]:
                return ()

        rogue_pipeline = ReconciliationPipeline(
            blocker=_SingleBlocker(),
            candidate_generator=_EmptyGen(),
            resolver=_ForgingResolver(),
            diagnostics=_EmptyDiag(),
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            rogue_pipeline.run(
                (_rec("L1", Side.LEFT, 10_000),),
                (_rec("R1", Side.RIGHT, 10_000),),
                ReconciliationConfig(),
            )
        assert exc_info.value.code == "DECISION_WITHOUT_ELIGIBLE_CANDIDATE"


class TestDecisionsLoaderSecurityAndValidation:
    def test_loads_valid_decisions_file_and_computes_sha256(self, tmp_path: Path) -> None:
        dec_path = _write_text(
            tmp_path / "decisions.json",
            json.dumps(
                {
                    "schema_version": "1.0",
                    "confirm": [
                        {
                            "left_ids": ["L1", "L2"],
                            "right_ids": ["R1"],
                            "fee_rule_name": "mdr",
                            "reason": "Conferido",
                            "reviewer": "maria@empresa.example",
                        }
                    ],
                    "acknowledge_unmatched": [
                        {
                            "side": "left",
                            "record_id": "L3",
                            "reason": "Tarifa",
                            "reviewer": "maria@empresa.example",
                        }
                    ],
                }
            ),
        )
        loaded = load_manual_decisions(dec_path, base_dir=tmp_path)
        assert len(loaded.source_sha256) == 64
        assert len(loaded.confirms) == 1
        assert loaded.confirms[0].left_ids == ("L1", "L2")
        assert loaded.confirms[0].fee_rule_name == "mdr"
        assert len(loaded.acknowledgements) == 1
        assert loaded.acknowledgements[0].side is Side.LEFT
        assert loaded.acknowledgements[0].record_id == "L3"

    @pytest.mark.parametrize(
        "payload",
        [
            '{"schema_version": "2.0"}',
            '{"confirm": []}',
            '{"schema_version": "1.0", "extra_root": 1}',
            (
                '{"schema_version": "1.0", "confirm": '
                '[{"left_ids": ["L1"], "right_ids": ["R1"], "extra": 1}]}'
            ),
            '{"schema_version": "1.0", "confirm": [{"left_ids": [], "right_ids": ["R1"]}]}',
            (
                '{"schema_version": "1.0", "confirm": '
                '[{"left_ids": ["L1", "L2"], "right_ids": ["R1", "R2"]}]}'
            ),
            (
                '{"schema_version": "1.0", "confirm": '
                '[{"left_ids": ["L1", "L1"], "right_ids": ["R1"]}]}'
            ),
            (
                '{"schema_version": "1.0", "acknowledge_unmatched": '
                '[{"side": "BOTH", "record_id": "L1"}]}'
            ),
            (
                '{"schema_version": "1.0", "acknowledge_unmatched": '
                '[{"side": "LEFT", "record_id": "L1", "unknown": true}]}'
            ),
            '{"schema_version": "1.0", "confirm": NaN}',
            '{"schema_version": "1.0", "confirm": Infinity}',
            '{"schema_version": "1.0", "confirm": [], "confirm": []}',
            '["not", "an", "object"]',
        ],
    )
    def test_rejects_malformed_or_disallowed_json_payloads(
        self, tmp_path: Path, payload: str
    ) -> None:
        bad_path = _write_text(tmp_path / "bad.json", payload)
        with pytest.raises(ConfigurationError) as exc_info:
            load_manual_decisions(bad_path, base_dir=tmp_path)
        assert exc_info.value.code == "INVALID_DECISIONS_FILE"

    def test_rejects_path_traversal_symlink_directory_and_oversized_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        safe_dir = tmp_path / "safe"
        safe_dir.mkdir()
        _write_text(tmp_path / "outside.json", '{"schema_version": "1.0"}')

        # Path traversal outside base_dir
        with pytest.raises(InputSecurityError):
            load_manual_decisions(safe_dir / ".." / "outside.json", base_dir=safe_dir)

        # Directory rejected
        with pytest.raises(InputSecurityError) as exc_dir:
            load_manual_decisions(safe_dir, base_dir=tmp_path)
        assert exc_dir.value.code == "SOURCE_IS_DIRECTORY"

        # Oversized file (> 5 MiB)
        huge_path = safe_dir / "huge.json"
        huge_path.write_bytes(b" " * (MAX_DECISIONS_BYTES + 1))
        with pytest.raises(ResourceLimitError):
            load_manual_decisions(huge_path, base_dir=safe_dir)

        # Symlink rejected (deterministic fallback via monkeypatch when OS forbids symlinks)
        real_dec = _write_text(safe_dir / "real.json", '{"schema_version": "1.0"}')
        link_path = safe_dir / "link.json"
        try:
            os.symlink(real_dec, link_path)
        except OSError:
            original_is_symlink = Path.is_symlink

            def fake_is_symlink(self: Path) -> bool:
                if self == link_path:
                    return True
                return original_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

        with pytest.raises(InputSecurityError) as exc_sym:
            load_manual_decisions(link_path, base_dir=safe_dir, allow_symlinks=False)
        assert exc_sym.value.code == "SYMLINK_NOT_ALLOWED"


class TestManualDecisionsPrivacyExportersAndCli:
    def test_privacy_and_manual_id_whitelist_across_json_html_csv_and_cli(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(
            tmp_path / "left.csv",
            "date,amount,description\n"
            "2026-05-10,100.00,VENDA UNICA\n"
            "2026-05-10,60.00,PARCELA 1\n"
            "2026-05-10,40.00,PARCELA 2\n",
        )
        right_csv = _write_text(
            tmp_path / "right.csv",
            "date,amount,description\n"
            "2026-05-10,100.00,DEPOSITO BANCO\n",
        )

        # First run without decisions to get exact canonical record IDs
        probe_json = tmp_path / "probe.json"
        assert (
            main(
                [
                    "run",
                    "--left",
                    str(left_csv),
                    "--right",
                    str(right_csv),
                    "--json-out",
                    str(probe_json),
                ]
            )
            == EXIT_OK
        )
        capsys.readouterr()
        probe_data = json.loads(probe_json.read_text(encoding="utf-8"))
        assert probe_data["metrics"]["ambiguous_cases"] == 1
        hyps = probe_data["ambiguous"][0]["hypotheses"]
        batch_hyp = next(h for h in hyps if h["cardinality"] == "MANY_TO_ONE")
        pair_hyp = next(h for h in hyps if h["cardinality"] == "ONE_TO_ONE")
        batch_left_ids = batch_hyp["left_ids"]
        right_ids = batch_hyp["right_ids"]
        orphan_left_id = pair_hyp["left_ids"][0]

        pii_reviewer = "joao@empresa.example"
        pii_reason = "CPF 123.456.789-01 aprovado"
        decisions_path = _write_text(
            tmp_path / "decisions.json",
            json.dumps(
                {
                    "schema_version": "1.0",
                    "confirm": [
                        {
                            "left_ids": batch_left_ids,
                            "right_ids": right_ids,
                            "reason": pii_reason,
                            "reviewer": pii_reviewer,
                        }
                    ],
                    "acknowledge_unmatched": [
                        {
                            "side": "LEFT",
                            "record_id": orphan_left_id,
                            "reason": pii_reason,
                            "reviewer": pii_reviewer,
                        }
                    ],
                }
            ),
        )

        json_out = tmp_path / "out.json"
        html_out = tmp_path / "out.html"
        csv_out = tmp_path / "out.csv"

        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--decisions",
                str(decisions_path),
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
                "--csv-out",
                str(csv_out),
                "--base-dir",
                str(tmp_path),
            ]
        )
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert captured.err == ""
        assert "overrides manuais: 1 confirmados, 1 reconhecidos" in captured.out
        assert str(decisions_path) not in captured.out
        assert pii_reviewer not in captured.out
        assert pii_reason not in captured.out

        json_text = json_out.read_text(encoding="utf-8")
        html_text = html_out.read_text(encoding="utf-8")
        csv_text = csv_out.read_text(encoding="utf-8-sig")

        # PII in reviewer/reason must NEVER leak in JSON, HTML, or CSV
        for artifact_text in (json_text, html_text, csv_text):
            assert pii_reviewer not in artifact_text
            assert pii_reason not in artifact_text
            assert "123.456.789-01" not in artifact_text

        payload = json.loads(json_text)
        assert payload["metrics"]["confirmed_groups"] == 1
        assert payload["metrics"]["ambiguous_cases"] == 0
        assert payload["metrics"]["left_unmatched"] == 1
        manual_dec_id = payload["confirmed"][0]["decision_id"]
        assert manual_dec_id.startswith("manual-")
        assert payload["confirmed"][0]["rule_name"] == "manual_override"
        assert payload["unmatched"][0]["reason_code"] == "MANUAL_ACKNOWLEDGED"
        assert payload["unmatched"][0]["detail"] == "manual_acknowledged"

        # Safe manual-<16 hex> ID passes unredacted in HTML and CSV exporters
        assert manual_dec_id in html_text
        assert manual_dec_id in csv_text
        assert "MANUAL_ACKNOWLEDGED" in html_text
        assert "MANUAL_ACKNOWLEDGED" in csv_text

        # Also works via lastro.toml [run] decisions_file
        toml_cfg = _write_text(
            tmp_path / "lastro.toml",
            '[run]\ndecisions_file = "decisions.json"\n',
        )
        json_from_toml = tmp_path / "from_toml.json"
        code_toml = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--config",
                str(toml_cfg),
                "--json-out",
                str(json_from_toml),
                "--base-dir",
                str(tmp_path),
            ]
        )
        captured_toml = capsys.readouterr()
        assert code_toml == EXIT_OK
        assert "overrides manuais: 1 confirmados, 1 reconhecidos" in captured_toml.out
        assert json.loads(json_from_toml.read_text(encoding="utf-8"))["confirmed"][0][
            "decision_id"
        ] == manual_dec_id

        # Output collision with --decisions file is blocked
        code_collide = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--decisions",
                str(decisions_path),
                "--json-out",
                str(decisions_path),
                "--overwrite",
            ]
        )
        captured_collide = capsys.readouterr()
        assert code_collide == EXIT_INPUT_OR_SECURITY_ERROR
        assert "[OUTPUT_PATH_COLLISION]" in captured_collide.err

        # Invalid decisions file with PII never leaks PII to stderr
        bad_dec = _write_text(
            tmp_path / "bad_pii.json",
            json.dumps(
                {
                    "schema_version": "1.0",
                    "confirm": [
                        {
                            "left_ids": ["L1", "L2"],
                            "right_ids": ["R1", "R2"],
                            "reviewer": pii_reviewer,
                            "reason": pii_reason,
                        }
                    ],
                }
            ),
        )
        code_bad = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--decisions",
                str(bad_dec),
            ]
        )
        captured_bad = capsys.readouterr()
        assert code_bad == EXIT_CONFIG_ERROR
        assert "[INVALID_DECISIONS_FILE]" in captured_bad.err
        assert pii_reviewer not in captured_bad.err
        assert pii_reason not in captured_bad.err

    def test_hostile_pan_disguised_as_manual_id_is_redacted_by_exporters(self) -> None:
        left = (_rec("L1", Side.LEFT, 10_000),)
        right = (_rec("R1", Side.RIGHT, 10_000),)
        base = global_pipeline().run(
            left,
            right,
            ReconciliationConfig(),
            manual_decisions=ManualDecisions(
                confirms=(ManualConfirmOverride(left_ids=("L1",), right_ids=("R1",)),)
            ),
        )
        hostile_dec = MatchDecision(
            decision_id="manual-4111111111111111",
            left_ids=("L1",),
            right_ids=("R1",),
            cardinality=MatchCardinality.ONE_TO_ONE,
            rule_name="manual_override",
            cost_units=0,
            explanation=AmountExplanation(BRL, 10_000, 10_000),
            evidence=("manual_override",),
        )
        tampered = type(base)(
            audit=base.audit,
            confirmed=(hostile_dec,),
            ambiguous=(),
            unmatched=(),
            quarantined=(),
            metrics=base.metrics,
        )
        html_rendered = HtmlResultExporter(HtmlExportOptions(redact_pii=True)).render_html(tampered)
        csv_rendered = CsvResultExporter(CsvExportOptions(redact_pii=True)).render_csv(tampered)
        assert "4111111111111111" not in html_rendered
        assert "4111111111111111" not in csv_rendered
        assert "manual-[NUMBER]" in html_rendered
        assert "manual-[NUMBER]" in csv_rendered
        # JSON exporter preserves structure without leaking reviewer/reason
        assert JsonResultExporter().serialize_to_dict(base)["confirmed"]


def test_new_round2_modules_use_only_python_stdlib_and_empty_dependencies() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    pyproject_data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject_data["project"]["dependencies"] == []

    allowed_roots = set(sys.stdlib_module_names) | {"lastro"}
    targets = (
        repo_root / "src" / "lastro" / "domain" / "overrides.py",
        repo_root / "src" / "lastro" / "engine" / "manual_overrides.py",
        repo_root / "src" / "lastro" / "io" / "decisions_loader.py",
        repo_root / "src" / "lastro" / "engine" / "pairwise.py",
        repo_root / "src" / "lastro" / "engine" / "batches.py",
    )
    violations: list[str] = []
    for target in targets:
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    if root not in allowed_roots:
                        violations.append(f"{target.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                root = node.module.split(".", 1)[0]
                if root not in allowed_roots:
                    violations.append(f"{target.name}: from {node.module}")
    assert violations == []
