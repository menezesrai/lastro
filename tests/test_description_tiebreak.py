"""Tests for optional integer description/counterparty tie-breaking (pairs, batches, and CLI)."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from lastro.cli import EXIT_CONFIG_ERROR, EXIT_OK, main
from lastro.domain.config import DateWindowPolicy, ReconciliationConfig
from lastro.domain.decisions import AmbiguityKind, MatchCardinality
from lastro.domain.money import CurrencyCode, FeeCalculationOrder, FeeRule, Money, RoundingMode
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.global_pipeline import global_pipeline
from lastro.engine.pairwise import (
    PairwiseCostPolicy,
    compute_pair_cost,
    description_mismatch_score,
)

BRL = CurrencyCode("BRL")


def _rec(
    record_id: str,
    side: Side,
    amount_minor: int,
    booking_date: date,
    *,
    description: str = "",
    counterparty: str | None = None,
) -> CanonicalRecord:
    return CanonicalRecord(
        record_id=record_id,
        side=side,
        money=Money(amount_minor=amount_minor, currency=BRL),
        booking_date=booking_date,
        description_normalized=description,
        counterparty=counterparty,
    )


def _write_text(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


class TestDescriptionMismatchScoreAndCounterparty:
    def test_score_is_pure_integer_in_0_to_1000_scale(self) -> None:
        empty: frozenset[str] = frozenset()
        t_a = frozenset({"pix", "joao", "silva"})
        t_b = frozenset({"pix", "maria", "souza"})
        t_disjoint = frozenset({"ted", "fornecedor"})

        assert description_mismatch_score(empty, empty) == 0
        assert description_mismatch_score(t_a, t_a) == 0
        assert description_mismatch_score(t_a, empty) == 1_000
        assert description_mismatch_score(empty, t_b) == 1_000
        assert description_mismatch_score(t_a, t_disjoint) == 1_000

        # inter = 1 ("pix"), union = 5 -> 1000 - (1000 * 1) // 5 = 800
        partial = description_mismatch_score(t_a, t_b)
        assert type(partial) is int
        assert partial == 800

    def test_counterparty_tokens_participate_in_pair_cost(self) -> None:
        policy = PairwiseCostPolicy(description_mismatch_weight=500)
        window = DateWindowPolicy()
        left = _rec(
            "L1",
            Side.LEFT,
            19_990,
            date(2026, 2, 10),
            description="MENSALIDADE",
            counterparty="João Silva",
        )
        right_same = _rec(
            "R1",
            Side.RIGHT,
            19_990,
            date(2026, 2, 10),
            description="MENSALIDADE",
            counterparty="JOAO SILVA",
        )
        right_other = _rec(
            "R2",
            Side.RIGHT,
            19_990,
            date(2026, 2, 10),
            description="MENSALIDADE",
            counterparty="MARIA SOUZA",
        )

        assert (
            compute_pair_cost(left, right_same, residual_minor=0, window=window, policy=policy) == 0
        )
        other_cost = compute_pair_cost(
            left, right_other, residual_minor=0, window=window, policy=policy
        )
        assert type(other_cost) is int
        assert other_cost > 0


class TestPairwiseDescriptionTiebreak:
    def test_three_identical_subscriptions_against_two_deposits(self) -> None:
        d = date(2026, 3, 5)
        left = (
            _rec("L_JOAO", Side.LEFT, 19_990, d, description="PIX JOAO SILVA"),
            _rec("L_MARIA", Side.LEFT, 19_990, d, description="PIX MARIA SOUZA"),
            _rec("L_CARLOS", Side.LEFT, 19_990, d, description="PIX CARLOS LIMA"),
        )
        right = (
            _rec("R_JOAO", Side.RIGHT, 19_990, d, description="PIX JOAO SILVA"),
            _rec("R_MARIA", Side.RIGHT, 19_990, d, description="PIX MARIA SOUZA"),
        )
        cfg = ReconciliationConfig()

        # Default description_weight=0 -> tie within epsilon, zero confirmed
        res_zero = global_pipeline().run(left, right, cfg)
        assert len(res_zero.confirmed) == 0
        assert len(res_zero.ambiguous) == 1
        assert res_zero.ambiguous[0].kind is AmbiguityKind.TIE_WITHIN_EPSILON

        # description_weight=500 -> confirms Joao<->Joao and Maria<->Maria, Carlos unmatched
        res_weighted = global_pipeline(
            policy=PairwiseCostPolicy(description_mismatch_weight=500)
        ).run(left, right, cfg)
        assert len(res_weighted.ambiguous) == 0
        assert {(dec.left_ids, dec.right_ids) for dec in res_weighted.confirmed} == {
            (("L_JOAO",), ("R_JOAO",)),
            (("L_MARIA",), ("R_MARIA",)),
        }
        assert len(res_weighted.unmatched) == 1
        assert res_weighted.unmatched[0].side is Side.LEFT
        assert res_weighted.unmatched[0].record_id == "L_CARLOS"

    def test_counterparty_column_alone_breaks_tie_with_identical_descriptions(self) -> None:
        d = date(2026, 3, 5)
        left = (
            _rec("L1", Side.LEFT, 19_990, d, description="MENSALIDADE", counterparty="JOAO SILVA"),
            _rec(
                "L2", Side.LEFT, 19_990, d, description="MENSALIDADE", counterparty="MARIA SOUZA"
            ),
            _rec(
                "L3", Side.LEFT, 19_990, d, description="MENSALIDADE", counterparty="CARLOS LIMA"
            ),
        )
        right = (
            _rec("R1", Side.RIGHT, 19_990, d, description="MENSALIDADE", counterparty="JOAO SILVA"),
            _rec(
                "R2", Side.RIGHT, 19_990, d, description="MENSALIDADE", counterparty="MARIA SOUZA"
            ),
        )
        cfg = ReconciliationConfig()

        res_zero = global_pipeline().run(left, right, cfg)
        assert len(res_zero.confirmed) == 0
        assert res_zero.ambiguous[0].kind is AmbiguityKind.TIE_WITHIN_EPSILON

        res_weighted = global_pipeline(
            policy=PairwiseCostPolicy(description_mismatch_weight=500)
        ).run(left, right, cfg)
        assert {(dec.left_ids, dec.right_ids) for dec in res_weighted.confirmed} == {
            (("L1",), ("R1",)),
            (("L2",), ("R2",)),
        }
        assert [u.record_id for u in res_weighted.unmatched] == ["L3"]


class TestBatchDescriptionTiebreak:
    def _stone_config(self) -> ReconciliationConfig:
        # 3 x 3333 with 249 bps + 50 BEFORE_SUM:
        # per item fee = round_half_up(3333 * 249 / 10000) + 50 = 83 + 50 = 133
        # batch net = 9999 - 3 * 133 = 9600 (R$ 96,00)
        return ReconciliationConfig(
            fee_rules=(FeeRule(name="stone", rate_bps=249, fixed_minor=50),),
            fee_calculation_order=FeeCalculationOrder.BEFORE_SUM,
            rounding_mode=RoundingMode.HALF_UP,
        )

    def test_two_stone_batches_separated_by_description_and_ambiguous_when_identical(self) -> None:
        d = date(2026, 4, 10)
        cfg = self._stone_config()

        left_distinct = (
            _rec("A1", Side.LEFT, 3_333, d, description="STONE LOTE A"),
            _rec("A2", Side.LEFT, 3_333, d, description="STONE LOTE A"),
            _rec("A3", Side.LEFT, 3_333, d, description="STONE LOTE A"),
            _rec("B1", Side.LEFT, 3_333, d, description="STONE LOTE B"),
            _rec("B2", Side.LEFT, 3_333, d, description="STONE LOTE B"),
            _rec("B3", Side.LEFT, 3_333, d, description="STONE LOTE B"),
        )
        right_distinct = (
            _rec("RA", Side.RIGHT, 9_600, d, description="STONE LOTE A"),
            _rec("RB", Side.RIGHT, 9_600, d, description="STONE LOTE B"),
        )

        # description_weight=0 -> COMPETING_HYPOTHESES (0 confirmed)
        res_zero = global_pipeline().run(left_distinct, right_distinct, cfg)
        assert len(res_zero.confirmed) == 0
        assert len(res_zero.ambiguous) == 1
        assert res_zero.ambiguous[0].kind is AmbiguityKind.COMPETING_HYPOTHESES
        assert all(
            "description_scored" not in h.evidence for h in res_zero.ambiguous[0].hypotheses
        )

        # description_weight=500 -> confirms both pure 3:1 batches with 0 FP
        res_weighted = global_pipeline(
            policy=PairwiseCostPolicy(description_mismatch_weight=500)
        ).run(left_distinct, right_distinct, cfg)
        assert len(res_weighted.ambiguous) == 0
        assert len(res_weighted.unmatched) == 0
        assert len(res_weighted.confirmed) == 2
        assert {(dec.left_ids, dec.right_ids) for dec in res_weighted.confirmed} == {
            (("A1", "A2", "A3"), ("RA",)),
            (("B1", "B2", "B3"), ("RB",)),
        }
        assert all(
            dec.cardinality is MatchCardinality.MANY_TO_ONE
            and "description_scored" in dec.evidence
            for dec in res_weighted.confirmed
        )

        # Same description on both batches -> remains COMPETING_HYPOTHESES even with weight=500
        left_same = tuple(
            _rec(f"S{i}", Side.LEFT, 3_333, d, description="VENDA CARTAO") for i in range(1, 7)
        )
        right_same = (
            _rec("R1", Side.RIGHT, 9_600, d, description="VENDA CARTAO"),
            _rec("R2", Side.RIGHT, 9_600, d, description="VENDA CARTAO"),
        )
        res_same = global_pipeline(
            policy=PairwiseCostPolicy(description_mismatch_weight=500)
        ).run(left_same, right_same, cfg)
        assert len(res_same.confirmed) == 0
        assert len(res_same.ambiguous) == 1
        assert res_same.ambiguous[0].kind is AmbiguityKind.COMPETING_HYPOTHESES

    def test_coverage_rivals_respects_textual_separation_between_pair_and_batch(self) -> None:
        d = date(2026, 4, 10)
        cfg = ReconciliationConfig()
        weighted = global_pipeline(policy=PairwiseCostPolicy(description_mismatch_weight=500))

        # Case 1: 1:1 pair matches description, 2:1 batch mismatches -> must stay in review
        left_pair_match = (
            _rec("P", Side.LEFT, 10_000, d, description="FATURA ALFA"),
            _rec("B1", Side.LEFT, 6_000, d, description="LOJA BETA"),
            _rec("B2", Side.LEFT, 4_000, d, description="LOJA BETA"),
        )
        right_pair_match = (_rec("R", Side.RIGHT, 10_000, d, description="FATURA ALFA"),)
        res_pair_vs_batch = weighted.run(left_pair_match, right_pair_match, cfg)
        assert len(res_pair_vs_batch.confirmed) == 0
        assert len(res_pair_vs_batch.ambiguous) == 1
        assert res_pair_vs_batch.ambiguous[0].kind is AmbiguityKind.COMPETING_HYPOTHESES

        # Case 2: 2:1 batch matches description (cost 0) while 1:1 pair mismatches (cost 500)
        left_batch_match = (
            _rec("P", Side.LEFT, 10_000, d, description="FATURA OUTRA"),
            _rec("B1", Side.LEFT, 6_000, d, description="LOTE ALFA"),
            _rec("B2", Side.LEFT, 4_000, d, description="LOTE ALFA"),
        )
        right_batch_match = (_rec("R", Side.RIGHT, 10_000, d, description="LOTE ALFA"),)
        res_batch_wins = weighted.run(left_batch_match, right_batch_match, cfg)
        assert len(res_batch_wins.ambiguous) == 0
        assert len(res_batch_wins.confirmed) == 1
        assert res_batch_wins.confirmed[0].left_ids == ("B1", "B2")
        assert res_batch_wins.confirmed[0].right_ids == ("R",)
        assert [u.record_id for u in res_batch_wins.unmatched] == ["P"]


class TestCliAndTomlDescriptionWeight:
    def test_cli_flag_toml_matching_and_precedence(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        left_csv = _write_text(
            tmp_path / "left.csv",
            "date,amount,description\n"
            "2026-03-05,199.90,PIX JOAO SILVA\n"
            "2026-03-05,199.90,PIX MARIA SOUZA\n"
            "2026-03-05,199.90,PIX CARLOS LIMA\n",
        )
        right_csv = _write_text(
            tmp_path / "right.csv",
            "date,amount,description\n"
            "2026-03-05,199.90,PIX JOAO SILVA\n"
            "2026-03-05,199.90,PIX MARIA SOUZA\n",
        )
        toml_cfg = _write_text(
            tmp_path / "lastro.toml",
            "[matching]\ndescription_weight = 500\n",
        )

        # 1. CLI flag --description-weight 500
        json_cli = tmp_path / "cli_500.json"
        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--description-weight",
                "500",
                "--json-out",
                str(json_cli),
            ]
        )
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert captured.err == ""
        data_cli = json.loads(json_cli.read_text(encoding="utf-8"))
        assert data_cli["metrics"]["confirmed_groups"] == 2
        assert data_cli["metrics"]["ambiguous_cases"] == 0
        assert data_cli["metrics"]["left_unmatched"] == 1

        # 2. TOML [matching] description_weight = 500
        json_toml = tmp_path / "toml_500.json"
        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--config",
                str(toml_cfg),
                "--json-out",
                str(json_toml),
            ]
        )
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert captured.err == ""
        data_toml = json.loads(json_toml.read_text(encoding="utf-8"))
        assert data_toml["metrics"]["confirmed_groups"] == 2
        assert data_toml["metrics"]["ambiguous_cases"] == 0

        # 3. Precedence: CLI --description-weight 0 overrides TOML 500 -> returns to review
        json_override = tmp_path / "cli_override_0.json"
        code = main(
            [
                "run",
                "--left",
                str(left_csv),
                "--right",
                str(right_csv),
                "--config",
                str(toml_cfg),
                "--description-weight",
                "0",
                "--json-out",
                str(json_override),
            ]
        )
        captured = capsys.readouterr()
        assert code == EXIT_OK
        assert captured.err == ""
        data_override = json.loads(json_override.read_text(encoding="utf-8"))
        assert data_override["metrics"]["confirmed_groups"] == 0
        assert data_override["metrics"]["ambiguous_cases"] == 1

        # 4. Rejects negative weight and exact engine + description_weight > 0
        assert (
            main(
                [
                    "run",
                    "--left",
                    str(left_csv),
                    "--right",
                    str(right_csv),
                    "--description-weight",
                    "-1",
                ]
            )
            == EXIT_CONFIG_ERROR
        )
        assert capsys.readouterr().err != ""

        assert (
            main(
                [
                    "run",
                    "--left",
                    str(left_csv),
                    "--right",
                    str(right_csv),
                    "--engine",
                    "exact",
                    "--description-weight",
                    "500",
                ]
            )
            == EXIT_CONFIG_ERROR
        )
        assert "[UNSUPPORTED_ENGINE_OPTION]" in capsys.readouterr().err
