"""Compare the same synthetic BR/US files across both stages and fee settings."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from lastro import (
    AmbiguityKind,
    FeeRule,
    ReconciliationConfig,
    ReconciliationPipeline,
    ReconciliationResult,
    Side,
)
from lastro.bench.evaluation import Evaluation, Ratio, Scores, evaluate
from lastro.bench.generator import generate_dataset
from lastro.engine import exact_pipeline, global_pipeline
from lastro.io.json_exporter import JsonResultExporter
from lastro.ports.ingestion import LoadOutput
from test_vertical_slice_e2e import (
    _loader_for,
    _project_result_ids,
    _provenance_id_map,
    _write_records_csv,
)


def _export_twice(
    root: Path,
    name: str,
    pipeline: ReconciliationPipeline,
    left: LoadOutput,
    right: LoadOutput,
    cfg: ReconciliationConfig,
) -> ReconciliationResult:
    exporter = JsonResultExporter(base_dir=root)
    outputs = []
    for attempt in range(2):
        result = pipeline.run(
            left.records,
            right.records,
            cfg,
            left_source_sha256=left.source_sha256,
            right_source_sha256=right.source_sha256,
        )
        path = exporter.export(result, root / f"{name}-{attempt}.json")
        raw = path.read_bytes()
        outputs.append(raw)
        payload = json.loads(raw)
        assert not payload["partial_result"]
        assert payload["audit"]["config_fingerprint"] == cfg.fingerprint()
        assert payload["audit"]["left_source_sha256"] == left.source_sha256
        assert payload["audit"]["right_source_sha256"] == right.source_sha256
        assert payload["metrics"]["budget_exceeded_cases"] == 0
        if cfg.fee_rules:
            (fee,) = [d for d in payload["confirmed"] if d["explanation"]["fee_minor"]]
            assert fee["rule_name"] == "pairwise_fee_window"
            assert fee["cost_units"] == 25
            assert fee["explanation"] == {
                "currency": "BRL",
                "left_total_minor": 100000,
                "right_total_minor": 97210,
                "fee_rule_name": "mdr",
                "fee_minor": 2790,
                "adjustment_minor": 0,
                "residual_minor": 0,
            }
        else:
            assert all(d["explanation"]["fee_rule_name"] is None for d in payload["confirmed"])
    assert outputs[0] == outputs[1]
    return result


def _scores(seed: int, tmp_path: Path) -> dict[str, Evaluation]:
    data = generate_dataset(seed)
    cfg = ReconciliationConfig(seed=seed)
    with_fee = replace(cfg, fee_rules=(FeeRule("mdr", rate_bps=279),))
    global_engine = global_pipeline()
    scenarios = (
        ("exact", exact_pipeline(), cfg),
        ("no_fee", global_engine, cfg),
        ("global", global_engine, with_fee),
    )
    baseline: dict[str, ReconciliationResult] = {}
    scores: dict[str, Evaluation] = {}
    for order in ("original", "reversed"):
        lhs, rhs = (
            (data.left, data.right) if order == "original" else (data.left[::-1], data.right[::-1])
        )
        left_csv, right_csv = tmp_path / f"{order}-BR.csv", tmp_path / f"{order}-US.csv"
        left_rows = _write_records_csv(left_csv, lhs, dialect="BR")
        right_rows = _write_records_csv(right_csv, rhs, dialect="US")
        left = _loader_for("BR", base_dir=tmp_path).load(left_csv, side=Side.LEFT, config=cfg)
        right = _loader_for("US", base_dir=tmp_path).load(right_csv, side=Side.RIGHT, config=cfg)
        assert not left.quarantined and not right.quarantined
        assert left.source_sha256 == hashlib.sha256(left_csv.read_bytes()).hexdigest()
        assert right.source_sha256 == hashlib.sha256(right_csv.read_bytes()).hexdigest()
        for name, pipeline, config in scenarios:
            result = _export_twice(tmp_path, f"{name}-{order}", pipeline, left, right, config)
            if name == "global":
                assert sorted(len(case.hypotheses) for case in result.ambiguous) == [2, 2, 2]
                assert (
                    sum(c.kind is AmbiguityKind.COMPETING_HYPOTHESES for c in result.ambiguous) == 2
                )
            # Original synthetic IDs and truth enter only after export.
            projected = _project_result_ids(
                result,
                left_id_map=_provenance_id_map(left.records, left_rows),
                right_id_map=_provenance_id_map(right.records, right_rows),
            )
            score = evaluate(projected, data.truth)
            if order == "original":
                baseline[name] = result
                scores[name] = score
            else:
                original = baseline[name]
                assert score == scores[name]
                assert original.audit.left_source_sha256 != result.audit.left_source_sha256
                assert original.audit.right_source_sha256 != result.audit.right_source_sha256
                # Only the two file hashes should reflect the physical row order.
                audit = replace(
                    result.audit,
                    left_source_sha256=original.audit.left_source_sha256,
                    right_source_sha256=original.audit.right_source_sha256,
                )
                assert replace(result, audit=audit) == original
    return scores


@pytest.mark.parametrize("seed", [0, 42, 2026, -1])
def test_global_csv_json_evaluation_and_fee_ablation(seed: int, tmp_path: Path) -> None:
    scores = _scores(seed, tmp_path)
    assert scores["exact"] == Evaluation(
        seed,
        Scores(
            Ratio(2, 2),
            Ratio(2, 5),
            Ratio(0, 2),
            Ratio(5, 11),
            Ratio(3, 5),
            Ratio(3, 3),
            Ratio(4, 11),
            Ratio(2, 4),
            Ratio(2, 2),
        ),
        Scores(
            Ratio(4, 4),
            Ratio(4, 12),
            Ratio(0, 4),
            Ratio(18, 26),
            Ratio(12, 18),
            Ratio(12, 12),
            Ratio(4, 26),
            Ratio(2, 4),
            Ratio(2, 2),
        ),
    )
    assert scores["no_fee"] == Evaluation(
        seed,
        Scores(
            Ratio(4, 4),
            Ratio(4, 5),
            Ratio(0, 4),
            Ratio(3, 11),
            Ratio(3, 3),
            Ratio(3, 3),
            Ratio(4, 11),
            Ratio(2, 4),
            Ratio(2, 2),
        ),
        Scores(
            Ratio(10, 10),
            Ratio(10, 12),
            Ratio(0, 10),
            Ratio(12, 26),
            Ratio(12, 12),
            Ratio(12, 12),
            Ratio(4, 26),
            Ratio(2, 4),
            Ratio(2, 2),
        ),
    )
    assert scores["global"] == Evaluation(
        seed,
        Scores(
            Ratio(5, 5),
            Ratio(5, 5),
            Ratio(0, 5),
            Ratio(3, 10),
            Ratio(3, 3),
            Ratio(3, 3),
            Ratio(2, 10),
            Ratio(2, 2),
            Ratio(2, 2),
        ),
        Scores(
            Ratio(12, 12),
            Ratio(12, 12),
            Ratio(0, 12),
            Ratio(12, 26),
            Ratio(12, 12),
            Ratio(12, 12),
            Ratio(2, 26),
            Ratio(2, 2),
            Ratio(2, 2),
        ),
    )
