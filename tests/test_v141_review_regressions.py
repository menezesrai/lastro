"""Dedicated regression tests for all 10 code review findings (v1.4.1)."""

from __future__ import annotations

import ctypes
import http.client
import importlib
import io
import json
import re
import shutil
import subprocess
import time
import types
import zipfile
from collections.abc import Mapping
from datetime import date
from importlib import resources
from pathlib import Path
from typing import Literal
from urllib.parse import quote
from xml.sax.saxutils import escape

import pytest

from lastro.cli.main import EXIT_OK, main
from lastro.domain.config import ReconciliationConfig, TolerancePolicy
from lastro.domain.errors import ConfigurationError, InputSecurityError
from lastro.domain.money import CurrencyCode, FeeRule, Money
from lastro.domain.overrides import (
    ManualAcknowledgeOverride,
    ManualConfirmOverride,
    ManualDecisions,
)
from lastro.domain.records import CanonicalRecord, Side
from lastro.engine.global_pipeline import global_pipeline
from lastro.io.config_loader import load_run_config
from lastro.io.decisions_loader import load_manual_decisions
from lastro.io.html_exporter import HtmlExportOptions, HtmlResultExporter
from lastro.io.inspector import inspect_source
from lastro.io.json_exporter import JsonResultExporter
from lastro.ui import LastroUIServer, UIServerConfig, create_ui_server, run_ui_desktop

BRL = CurrencyCode("BRL")
_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"


def _rec(
    record_id: str,
    side: Side,
    amount_minor: int,
    booking_date: date = date(2026, 4, 10),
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


def _col_letter(col_idx: int) -> str:
    result = ""
    num = col_idx + 1
    while num > 0:
        num, rem = divmod(num - 1, 26)
        result = chr(ord("A") + rem) + result
    return result


def _sheet_xml_from_rows(rows: list[list[str]]) -> str:
    row_chunks: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells: list[str] = []
        for c_idx, val in enumerate(row):
            ref = f"{_col_letter(c_idx)}{r_idx}"
            cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{escape(val)}</t></is></c>')
        row_chunks.append(f'<row r="{r_idx}">{"".join(cells)}</row>')
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{_NS_MAIN}"><sheetData>{"".join(row_chunks)}</sheetData></worksheet>'
    )


def _build_xlsx_bytes(
    *,
    sheets: list[tuple[str, list[list[str]]]],
    shared_strings_xml: str | None = None,
    raw_sheet_xml: dict[int, str] | None = None,
) -> bytes:
    sheet_tags = "".join(
        f'<sheet name="{escape(name)}" sheetId="{idx}" r:id="rId{idx}"/>'
        for idx, (name, _) in enumerate(sheets, start=1)
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<workbook xmlns="{_NS_MAIN}" xmlns:r="{_NS_REL}">'
        f'<workbookPr date1904="0"/><sheets>{sheet_tags}</sheets></workbook>'
    )
    rel_tags = "".join(
        f'<Relationship Id="rId{idx}" '
        f'Type="{_NS_REL}/worksheet" Target="worksheets/sheet{idx}.xml"/>'
        for idx in range(1, len(sheets) + 1)
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<Relationships xmlns="{_NS_PKG_REL}">{rel_tags}</Relationships>'
    )
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<styleSheet xmlns="{_NS_MAIN}">'
        '<cellXfs count="1"><xf numFmtId="0"/></cellXfs></styleSheet>'
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/styles.xml", styles_xml)
        if shared_strings_xml is not None:
            zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        for idx, (_, rows) in enumerate(sheets, start=1):
            if raw_sheet_xml and idx in raw_sheet_xml:
                zf.writestr(f"xl/worksheets/sheet{idx}.xml", raw_sheet_xml[idx])
            else:
                zf.writestr(f"xl/worksheets/sheet{idx}.xml", _sheet_xml_from_rows(rows))
    return buf.getvalue()


def _http_request(
    server: LastroUIServer,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    include_token: bool = True,
    override_host: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    try:
        req_headers: dict[str, str] = {}
        if include_token and method != "GET":
            req_headers["X-Lastro-Token"] = server.session_token
        if headers:
            req_headers.update(headers)
        if override_host is not None:
            conn.putrequest(method, path, skip_host=True)
            conn.putheader("Host", override_host)
            for k, v in req_headers.items():
                conn.putheader(k, v)
            if body is not None and "Content-Length" not in req_headers:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
        else:
            conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


def _post_json(
    server: LastroUIServer,
    path: str,
    payload: Mapping[str, object],
    *,
    headers: dict[str, str] | None = None,
    include_token: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    merged = {"Content-Type": "application/json"}
    if headers:
        merged.update(headers)
    return _http_request(
        server,
        "POST",
        path,
        body=raw,
        headers=merged,
        include_token=include_token,
    )


def _upload(
    server: LastroUIServer,
    slot: str,
    filename: str,
    content: bytes,
) -> tuple[int, dict[str, str], bytes]:
    return _http_request(
        server,
        "POST",
        f"/api/upload?slot={slot}",
        body=content,
        headers={
            "Content-Type": "application/octet-stream",
            "X-Lastro-Filename": quote(filename),
        },
    )


def test_alta1_manual_decision_signed_fee_direction_and_ambiguity(tmp_path: Path) -> None:
    """ALTA #1: +fee vs -fee must preserve exact sign and refuse ambiguous omitted fee."""
    pipeline = global_pipeline()
    cfg = ReconciliationConfig(
        tolerance=TolerancePolicy(max_residual_minor=1, tie_epsilon=105),
        fee_rules=(FeeRule(name="tarifa_fixa", rate_bps=0, fixed_minor=1),),
    )
    left = (_rec("L1", Side.LEFT, 1_000),)
    right = (_rec("R1", Side.RIGHT, 1_000),)

    base_result = pipeline.run(left, right, cfg)
    assert len(base_result.confirmed) == 0
    assert len(base_result.ambiguous) == 1
    fee_values = {h.explanation.fee_minor for h in base_result.ambiguous[0].hypotheses}
    assert {1, -1}.issubset(fee_values)

    # HTML export shows explicit + and - fee signs and preserves fee_amount_minor in JS
    html_doc = HtmlResultExporter(HtmlExportOptions(redact_pii=False)).render_html(
        base_result, records=(*left, *right)
    )
    assert "BRL +0,01" in html_doc
    assert "BRL -0,01" in html_doc
    assert "fee_amount_minor" in html_doc

    # Choosing +1 and -1 produce distinct decisions that reapply exact sign and residual
    dec_plus_path = tmp_path / "dec_plus.json"
    dec_plus_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "confirm": [
                    {
                        "left_ids": ["L1"],
                        "right_ids": ["R1"],
                        "fee_rule_name": "tarifa_fixa",
                        "fee_amount_minor": 1,
                    }
                ],
                "acknowledge_unmatched": [],
            }
        ),
        encoding="utf-8",
    )
    dec_minus_path = tmp_path / "dec_minus.json"
    dec_minus_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "confirm": [
                    {
                        "left_ids": ["L1"],
                        "right_ids": ["R1"],
                        "fee_rule_name": "tarifa_fixa",
                        "fee_amount_minor": -1,
                    }
                ],
                "acknowledge_unmatched": [],
            }
        ),
        encoding="utf-8",
    )

    loaded_plus = load_manual_decisions(dec_plus_path, base_dir=tmp_path)
    loaded_minus = load_manual_decisions(dec_minus_path, base_dir=tmp_path)
    assert loaded_plus.confirms[0].fee_amount_minor == 1
    assert loaded_minus.confirms[0].fee_amount_minor == -1

    res_plus = pipeline.run(left, right, cfg, manual_decisions=loaded_plus)
    res_minus = pipeline.run(left, right, cfg, manual_decisions=loaded_minus)
    assert res_plus.confirmed[0].explanation.fee_minor == 1
    assert res_plus.confirmed[0].explanation.residual_minor == -1
    assert res_minus.confirmed[0].explanation.fee_minor == -1
    assert res_minus.confirmed[0].explanation.residual_minor == 1

    # Omitting fee_amount_minor in this ambiguous scenario must be refused explicitly
    dec_ambiguous = ManualDecisions(
        confirms=(
            ManualConfirmOverride(
                left_ids=("L1",),
                right_ids=("R1",),
                fee_rule_name="tarifa_fixa",
            ),
        )
    )
    with pytest.raises(InputSecurityError) as exc_amb:
        pipeline.run(left, right, cfg, manual_decisions=dec_ambiguous)
    assert exc_amb.value.code == "MANUAL_DECISION_AMBIGUOUS_FEE_DIRECTION"

    # Mismatched fee_amount_minor or non-zero fee without rule must be refused
    with pytest.raises(InputSecurityError) as exc_bad_fee:
        pipeline.run(
            left,
            right,
            cfg,
            manual_decisions=ManualDecisions(
                confirms=(
                    ManualConfirmOverride(
                        left_ids=("L1",),
                        right_ids=("R1",),
                        fee_rule_name="tarifa_fixa",
                        fee_amount_minor=5,
                    ),
                )
            ),
        )
    assert exc_bad_fee.value.code == "MANUAL_DECISION_FEE_MISMATCH"

    with pytest.raises(InputSecurityError) as exc_no_rule:
        pipeline.run(
            left,
            right,
            cfg,
            manual_decisions=ManualDecisions(
                confirms=(
                    ManualConfirmOverride(
                        left_ids=("L1",),
                        right_ids=("R1",),
                        fee_amount_minor=1,
                    ),
                )
            ),
        )
    assert exc_no_rule.value.code == "MANUAL_DECISION_FEE_MISMATCH"

    # Strict non-bool validation for fee_amount_minor
    bad_bool_path = tmp_path / "bad_bool.json"
    bad_bool_path.write_text(
        '{"schema_version":"1.0","confirm":[{"left_ids":["L1"],"right_ids":["R1"],'
        '"fee_rule_name":"tarifa_fixa","fee_amount_minor":true}]}',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError) as exc_bool:
        load_manual_decisions(bad_bool_path, base_dir=tmp_path)
    assert exc_bool.value.code == "INVALID_DECISIONS_FILE"

    with pytest.raises(TypeError):
        ManualConfirmOverride(left_ids=("L1",), right_ids=("R1",), fee_amount_minor=True)

    # Legacy compatibility: when only one direction closes within tolerance, None still works
    res_unambiguous = pipeline.run(
        (_rec("L1", Side.LEFT, 1_000),),
        (_rec("R1", Side.RIGHT, 999),),
        ReconciliationConfig(
            tolerance=TolerancePolicy(max_residual_minor=0),
            fee_rules=(FeeRule(name="tarifa_fixa", rate_bps=0, fixed_minor=1),),
        ),
        manual_decisions=dec_ambiguous,
    )
    assert res_unambiguous.confirmed[0].explanation.fee_minor == 1
    assert res_unambiguous.confirmed[0].explanation.residual_minor == 0

    # UI server round-trip preserves +1 vs -1 and exposes signed fee labels
    left_csv = b"date,amount,id\n2026-04-10,10.00,L1\n"
    right_csv = b"date,amount,id\n2026-04-10,10.00,R1\n"
    with create_ui_server(UIServerConfig(host="127.0.0.1", port=0)) as server:
        assert _upload(server, "left", "left.csv", left_csv)[0] == 200
        assert _upload(server, "right", "right.csv", right_csv)[0] == 200
        base_req: dict[str, object] = {
            "max_residual_minor": 1,
            "tie_epsilon": 105,
            "fee_rules": [{"name": "tarifa_fixa", "rate_bps": 0, "fixed_minor": 1}],
            "left": {"date_col": "date", "amount_col": "amount", "id_col": "id"},
            "right": {"date_col": "date", "amount_col": "amount", "id_col": "id"},
        }
        st0, _, b0 = _post_json(server, "/api/reconcile", base_req)
        assert st0 == 200
        rec0 = json.loads(b0.decode("utf-8"))
        signed_labels = {
            h["explanation"]["fee_signed_formatted"]
            for h in rec0["ambiguous"][0]["hypotheses"]
        }
        assert "BRL +0,01" in signed_labels
        assert "BRL -0,01" in signed_labels

        req_plus = dict(base_req)
        req_plus["decisions"] = {
            "confirm": [
                {
                    "left_ids": ["L1"],
                    "right_ids": ["R1"],
                    "fee_rule_name": "tarifa_fixa",
                    "fee_amount_minor": 1,
                }
            ],
            "acknowledge_unmatched": [],
        }
        st_p, _, b_p = _post_json(server, "/api/reconcile", req_plus)
        assert st_p == 200
        assert json.loads(b_p.decode("utf-8"))["confirmed"][0]["explanation"]["fee_minor"] == 1

        req_minus = dict(base_req)
        req_minus["decisions"] = {
            "confirm": [
                {
                    "left_ids": ["L1"],
                    "right_ids": ["R1"],
                    "fee_rule_name": "tarifa_fixa",
                    "fee_amount_minor": -1,
                }
            ],
            "acknowledge_unmatched": [],
        }
        st_m, _, b_m = _post_json(server, "/api/reconcile", req_minus)
        assert st_m == 200
        assert json.loads(b_m.decode("utf-8"))["confirmed"][0]["explanation"]["fee_minor"] == -1


def test_alta2_ui_import_toml_matches_cli_identically(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """ALTA #2: Importing full lastro.toml in UI must yield identical results to CLI."""
    # Case A: global engine with description_weight=500, sheet, currency_col, min/max fee, rounding
    left_xlsx = _build_xlsx_bytes(
        sheets=[
            ("Capa", [["Resumo"], ["Ignorar"]]),
            (
                "Lancamentos",
                [
                    ["Data", "Valor", "Moeda", "Descricao", "ID"],
                    ["2026-04-10", "100,00", "USD", "PAGAMENTO ALFA", "L-1"],
                    ["2026-04-10", "50,00", "USD", "ASSINATURA BETA", "L-2"],
                    ["2026-04-11", "50,00", "USD", "ASSINATURA GAMMA", "L-3"],
                ],
            ),
        ]
    )
    right_csv = (
        b"Data;Valor;Moeda;Descricao;ID\n"
        b"2026-04-10;97,50;USD;PAGAMENTO ALFA;R-1\n"
        b"2026-04-10;50,00;USD;ASSINATURA GAMMA;R-2\n"
        b"2026-04-11;50,00;USD;ASSINATURA BETA;R-3\n"
    )

    toml_global = (
        '[run]\n'
        'engine = "global"\n'
        'currency = "BRL"\n'
        'timezone = "UTC"\n'
        '\n'
        '[window]\n'
        'days_before = 2\n'
        'days_after = 2\n'
        'calendar_mode = "calendar"\n'
        '\n'
        '[tolerance]\n'
        'max_residual_minor = 0\n'
        'tie_epsilon = 0\n'
        '\n'
        '[matching]\n'
        'description_weight = 500\n'
        '\n'
        '[fees]\n'
        'rounding = "half_even"\n'
        'order = "before_sum"\n'
        '\n'
        '[[fees.rules]]\n'
        'name = "taxa_limitada"\n'
        'rate_bps = 100\n'
        'min_fee_minor = 250\n'
        'max_fee_minor = 500\n'
        '\n'
        '[left]\n'
        'format = "xlsx"\n'
        'sheet = "Lancamentos"\n'
        'date_col = "Data"\n'
        'amount_col = "Valor"\n'
        'currency_col = "Moeda"\n'
        'desc_col = "Descricao"\n'
        'id_col = "ID"\n'
        '\n'
        '[right]\n'
        'format = "csv"\n'
        'delimiter = ";"\n'
        'date_col = "Data"\n'
        'amount_col = "Valor"\n'
        'currency_col = "Moeda"\n'
        'desc_col = "Descricao"\n'
        'id_col = "ID"\n'
        '\n'
        '[output]\n'
        'redact_json = true\n'
    )

    left_path = tmp_path / "left.xlsx"
    right_path = tmp_path / "right.csv"
    toml_path = tmp_path / "lastro_global.toml"
    cli_json_path = tmp_path / "cli_global.json"
    left_path.write_bytes(left_xlsx)
    right_path.write_bytes(right_csv)
    toml_path.write_text(toml_global, encoding="utf-8")

    assert (
        main(
            [
                "run",
                "--left",
                str(left_path),
                "--right",
                str(right_path),
                "--config",
                str(toml_path),
                "--json-out",
                str(cli_json_path),
                "--base-dir",
                str(tmp_path),
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()
    cli_res = json.loads(cli_json_path.read_text(encoding="utf-8"))

    with create_ui_server(UIServerConfig(host="127.0.0.1", port=0)) as server:
        assert _upload(server, "left", "left.xlsx", left_xlsx)[0] == 200
        assert _upload(server, "right", "right.csv", right_csv)[0] == 200
        st_cfg, _, body_cfg = _upload(
            server, "config", "lastro.toml", toml_global.encode("utf-8")
        )
        assert st_cfg == 200
        serialized_cfg = json.loads(body_cfg.decode("utf-8"))["config"]
        assert serialized_cfg["description_weight"] == 500
        assert serialized_cfg["rounding"] == "half_even"
        assert serialized_cfg["redact_json"] is True
        assert serialized_cfg["fee_rules"][0]["min_fee_minor"] == 250
        assert serialized_cfg["fee_rules"][0]["max_fee_minor"] == 500
        assert serialized_cfg["left"]["sheet"] == "Lancamentos"
        assert serialized_cfg["left"]["currency_col"] == "Moeda"

        # 1) Reconcile using empty payload -> server uses imported RunFileConfig verbatim
        st_rec, _, body_rec = _post_json(server, "/api/reconcile", {})
        assert st_rec == 200
        ui_res = json.loads(body_rec.decode("utf-8"))

        # Must match CLI identically (including L-2->R-3 and L-3->R-2 via description_weight=500
        # and L-1->R-1 via min_fee_minor=250 in USD!)
        cli_pairs = sorted(
            (tuple(c["left_ids"]), tuple(c["right_ids"])) for c in cli_res["confirmed"]
        )
        ui_pairs = sorted(
            (tuple(c["left_ids"]), tuple(c["right_ids"])) for c in ui_res["confirmed"]
        )
        assert ui_pairs == cli_pairs
        assert (("L-1",), ("R-1",)) in ui_pairs
        assert (("L-2",), ("R-3",)) in ui_pairs
        assert (("L-3",), ("R-2",)) in ui_pairs
        assert ui_res["audit"]["config_fingerprint"] == cli_res["audit"]["config_fingerprint"]
        assert ui_res["audit"]["engine_version"] == cli_res["audit"]["engine_version"]

        # 1b) Reconcile forwarding full serialized config (simulating UI collectConfigPayload)
        st_rec_full, _, body_rec_full = _post_json(server, "/api/reconcile", serialized_cfg)
        assert st_rec_full == 200
        ui_res_full = json.loads(body_rec_full.decode("utf-8"))
        assert ui_res_full["audit"]["config_fingerprint"] == cli_res["audit"]["config_fingerprint"]
        assert ui_res_full["audit"]["engine_version"] == cli_res["audit"]["engine_version"]
        assert sorted(
            (tuple(c["left_ids"]), tuple(c["right_ids"])) for c in ui_res_full["confirmed"]
        ) == cli_pairs

        # 2) Also verify engine="exact" in TOML is preserved (not silently forced to "global")
        toml_exact = (
            '[run]\n'
            'engine = "exact"\n'
            'currency = "USD"\n'
            'timezone = "UTC"\n'
            '\n'
            '[window]\n'
            'days_before = 0\n'
            'days_after = 0\n'
            'calendar_mode = "calendar"\n'
            '\n'
            '[left]\n'
            'format = "xlsx"\n'
            'sheet = "Lancamentos"\n'
            'date_col = "Data"\n'
            'amount_col = "Valor"\n'
            'currency_col = "Moeda"\n'
            'desc_col = "Descricao"\n'
            'id_col = "ID"\n'
            '\n'
            '[right]\n'
            'format = "csv"\n'
            'delimiter = ";"\n'
            'date_col = "Data"\n'
            'amount_col = "Valor"\n'
            'currency_col = "Moeda"\n'
            'desc_col = "Descricao"\n'
            'id_col = "ID"\n'
        )
        exact_toml_path = tmp_path / "lastro_exact.toml"
        exact_cli_json = tmp_path / "cli_exact.json"
        exact_toml_path.write_text(toml_exact, encoding="utf-8")
        assert (
            main(
                [
                    "run",
                    "--left",
                    str(left_path),
                    "--right",
                    str(right_path),
                    "--config",
                    str(exact_toml_path),
                    "--json-out",
                    str(exact_cli_json),
                    "--base-dir",
                    str(tmp_path),
                ]
            )
            == EXIT_OK
        )
        capsys.readouterr()
        cli_exact = json.loads(exact_cli_json.read_text(encoding="utf-8"))

        st_ex_cfg, _, body_ex_cfg = _upload(
            server, "config", "exact.toml", toml_exact.encode("utf-8")
        )
        assert st_ex_cfg == 200
        assert json.loads(body_ex_cfg.decode("utf-8"))["config"]["engine"] == "exact"

        st_ex_rec, _, body_ex_rec = _post_json(server, "/api/reconcile", {})
        assert st_ex_rec == 200
        ui_exact = json.loads(body_ex_rec.decode("utf-8"))
        assert ui_exact["audit"]["engine_version"] == cli_exact["audit"]["engine_version"]
        assert ui_exact["audit"]["config_fingerprint"] == cli_exact["audit"]["config_fingerprint"]
        assert len(ui_exact["confirmed"]) == len(cli_exact["confirmed"])


def test_alta3_ui_export_toml_preserves_redact_json_roundtrip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """ALTA #3: Exported lastro.toml from UI must preserve redact_json for CLI round-trip."""
    with create_ui_server(UIServerConfig(host="127.0.0.1", port=0)) as server:
        st, _, raw_toml = _post_json(
            server,
            "/api/export/toml",
            {
                "currency": "BRL",
                "redact_html": True,
                "redact_csv": True,
                "redact_json": True,
                "left": {"date_col": "date", "amount_col": "amount", "id_col": "id"},
                "right": {"date_col": "date", "amount_col": "amount", "id_col": "id"},
            },
        )
        assert st == 200
        toml_text = raw_toml.decode("utf-8")
        assert "redact_json = true" in toml_text

        toml_path = tmp_path / "exported.toml"
        toml_path.write_bytes(raw_toml)
        loaded = load_run_config(toml_path, base_dir=tmp_path)
        assert loaded.redact_json is True

        # Round-trip through CLI with sensitive synthetic ID cpf-12345678901
        left_csv = tmp_path / "left.csv"
        right_csv = tmp_path / "right.csv"
        left_csv.write_text(
            "date,amount,id\n2026-04-10,100.00,cpf-12345678901\n",
            encoding="utf-8",
        )
        right_csv.write_text(
            "date,amount,id\n2026-04-10,100.00,r-ok-1\n",
            encoding="utf-8",
        )
        json_out = tmp_path / "result.json"
        assert (
            main(
                [
                    "run",
                    "--left",
                    str(left_csv),
                    "--right",
                    str(right_csv),
                    "--config",
                    str(toml_path),
                    "--json-out",
                    str(json_out),
                    "--base-dir",
                    str(tmp_path),
                ]
            )
            == EXIT_OK
        )
        capsys.readouterr()
        result_text = json_out.read_text(encoding="utf-8")
        assert "12345678901" not in result_text
        assert "cpf-[NUMBER]" in result_text

        # Also verify explicit redact_json=false is preserved
        st_off, _, raw_toml_off = _post_json(
            server,
            "/api/export/toml",
            {"redact_html": False, "redact_csv": False, "redact_json": False},
        )
        assert st_off == 200
        assert "redact_json = false" in raw_toml_off.decode("utf-8")


def test_alta4_ui_file_swap_invalidates_stale_result_and_decisions() -> None:
    """ALTA #4: Uploading new files must invalidate stale results/decisions and return 409."""
    pair_a_left = b"date,amount,description,id\n2026-04-10,100.00,PAR A LEFT,ID-1\n"
    pair_a_right = b"date,amount,description,id\n2026-04-10,100.00,PAR A RIGHT,ID-R1\n"
    pair_b_left = b"date,amount,description,id\n2026-04-10,200.00,PAR B LEFT,ID-1\n"
    pair_b_right = b"date,amount,description,id\n2026-04-10,200.00,PAR B RIGHT,ID-R1\n"

    dec_a = json.dumps(
        {
            "schema_version": "1.0",
            "confirm": [],
            "acknowledge_unmatched": [{"side": "LEFT", "record_id": "ID-1"}],
        }
    ).encode("utf-8")

    with create_ui_server(UIServerConfig(host="127.0.0.1", port=0)) as server:
        # Pair A reconcile + uploaded decision
        assert _upload(server, "left", "a_left.csv", pair_a_left)[0] == 200
        assert _upload(server, "right", "a_right.csv", pair_a_right)[0] == 200
        assert _upload(server, "decisions", "decisions.json", dec_a)[0] == 200

        req: dict[str, object] = {
            "left": {
                "date_col": "date",
                "amount_col": "amount",
                "desc_col": "description",
                "id_col": "id",
            },
            "right": {
                "date_col": "date",
                "amount_col": "amount",
                "desc_col": "description",
                "id_col": "id",
            },
        }
        st_rec_a, _, body_rec_a = _post_json(server, "/api/reconcile", req)
        assert st_rec_a == 200
        rec_a = json.loads(body_rec_a.decode("utf-8"))
        v_a = rec_a["state_version"]
        assert rec_a["result_version"] == v_a
        assert rec_a["applied_decisions_count"]["acknowledge_unmatched"] == 1

        # Exports succeed while state matches v_a
        assert _post_json(server, "/api/export/html", {"redact_pii": True})[0] == 200
        assert _post_json(server, "/api/export/csv", {"redact_pii": True})[0] == 200

        # Swap left file to Pair B -> must invalidate _last_result and old uploaded decisions
        st_up_b, _, body_up_b = _upload(server, "left", "b_left.csv", pair_b_left)
        assert st_up_b == 200
        v_b = json.loads(body_up_b.decode("utf-8"))["state_version"]
        assert v_b > v_a

        # Exporting stale Pair A must return 409 Conflict!
        st_h_stale, _, _ = _post_json(server, "/api/export/html", {"redact_pii": True})
        st_c_stale, _, _ = _post_json(server, "/api/export/csv", {"redact_pii": True})
        st_d_stale, _, _ = _post_json(
            server, "/api/export/decisions", {"confirm": [], "acknowledge_unmatched": []}
        )
        assert st_h_stale == 409
        assert st_c_stale == 409
        assert st_d_stale == 409

        # Finish uploading Pair B right and reconcile: Pair A's decision MUST NOT leak!
        assert _upload(server, "right", "b_right.csv", pair_b_right)[0] == 200
        st_rec_b, _, body_rec_b = _post_json(server, "/api/reconcile", req)
        assert st_rec_b == 200
        rec_b = json.loads(body_rec_b.decode("utf-8"))
        assert rec_b["applied_decisions_count"]["acknowledge_unmatched"] == 0
        assert rec_b["summary"]["metrics"]["confirmed_groups"] == 1
        assert rec_b["confirmed"][0]["explanation"]["left_total_minor"] == 20_000

        # Passing outdated state_version v_a on export after Pair B reconciled -> 409 Conflict
        st_ver_mismatch, _, _ = _post_json(
            server, "/api/export/html", {"redact_pii": True, "state_version": v_a}
        )
        assert st_ver_mismatch == 409


def test_alta5_inspect_no_pii_leak_headerless_csv_and_sensitive_xlsx_sheets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """ALTA #5: Headerless CSV row 1 PII and sensitive XLSX sheet names must not leak."""
    headerless = tmp_path / "sem_cabecalho.csv"
    headerless.write_text(
        "2026-04-01;1250,00;maria@empresa.com;123.456.789-00\n"
        "2026-04-02;890,50;joao@empresa.com;987.654.321-11\n",
        encoding="utf-8",
    )

    info_csv = inspect_source(headerless, base_dir=tmp_path)
    assert info_csv.headers == ()
    assert "no_confident_header_detected" in info_csv.warnings

    assert main(["inspect", str(headerless), "--base-dir", str(tmp_path)]) == EXIT_OK
    out_text = capsys.readouterr().out
    assert main(["inspect", str(headerless), "--json", "--base-dir", str(tmp_path)]) == EXIT_OK
    out_json = capsys.readouterr().out
    parsed_csv = json.loads(out_json)
    assert parsed_csv["headers"] == []
    assert "no_confident_header_detected" in parsed_csv["warnings"]

    for surface in (out_text, out_json):
        for secret in (
            "maria@empresa.com",
            "123.456.789-00",
            "2026-04-01",
            "1250,00",
            "joao@empresa.com",
            "987.654.321-11",
        ):
            assert secret not in surface

    # XLSX with sensitive sheet name + clean technical sheet
    xlsx_path = tmp_path / "planilha_sensivel.xlsx"
    xlsx_path.write_bytes(
        _build_xlsx_bytes(
            sheets=[
                ("cliente@exemplo.com 123.456.789-00", [["Resumo"]]),
                (
                    "Extrato_Abril",
                    [
                        ["Data", "Valor", "Descricao"],
                        ["2026-04-01", "100,00", "PIX RECEBIDO"],
                    ],
                ),
            ]
        )
    )

    assert main(["inspect", str(xlsx_path), "--base-dir", str(tmp_path)]) == EXIT_OK
    xlsx_text = capsys.readouterr().out
    assert main(["inspect", str(xlsx_path), "--json", "--base-dir", str(tmp_path)]) == EXIT_OK
    xlsx_json = capsys.readouterr().out
    parsed_xlsx = json.loads(xlsx_json)

    for surface in (xlsx_text, xlsx_json):
        assert "cliente@exemplo.com" not in surface
        assert "123.456.789-00" not in surface
        assert "Extrato_Abril" in surface
        assert "Data" in surface
        assert "Valor" in surface
        assert "Descricao" in surface
    assert parsed_xlsx["selected_sheet"] == "Extrato_Abril"
    assert "[EMAIL]" in parsed_xlsx["sheet_names"][0]
    assert "[CPF]" in parsed_xlsx["sheet_names"][0]


def test_media6_description_weight_ui_semantics_and_controls() -> None:
    """MÉDIA #6: UI exposes honest 'Priorizar descrição' label and numeric weight (default 500)."""
    static_pkg = resources.files("lastro.ui.static")
    index_text = static_pkg.joinpath("index.html").read_text(encoding="utf-8")
    js_text = static_pkg.joinpath("app.js").read_text(encoding="utf-8")

    assert "Desempate por texto" not in index_text
    assert "Priorizar descrição" in index_text
    assert 'id="rule-desc-weight"' in index_text
    assert 'value="500"' in index_text
    assert "prevalecer sobre diferença de dias" in index_text
    assert "DEFAULT_DESC_WEIGHT = 500" in js_text
    assert 'byId("rule-desc-tiebreak").checked ? 20 : 0' not in js_text


def test_media7_audit_distinguishes_manual_overrides_without_pii() -> None:
    """MÉDIA #7: Audit metadata differs before/after manual overrides with zero PII."""
    pipeline = global_pipeline()
    cfg = ReconciliationConfig()
    left = (
        _rec("L100", Side.LEFT, 10_000),
        _rec("L60", Side.LEFT, 6_000),
        _rec("L40", Side.LEFT, 4_000),
    )
    right = (_rec("R100", Side.RIGHT, 10_000),)

    res_before = pipeline.run(left, right, cfg)
    assert res_before.audit.manual_decisions_hash is None
    assert res_before.audit.manual_overrides_count == 0

    decisions_pii_a = ManualDecisions(
        confirms=(
            ManualConfirmOverride(
                left_ids=("L40", "L60"),
                right_ids=("R100",),
                reason="CPF 123.456.789-00 aprovado",
                reviewer="maria@empresa.com",
            ),
        ),
        acknowledgements=(
            ManualAcknowledgeOverride(
                side=Side.LEFT,
                record_id="L100",
                reason="E-mail cliente@exemplo.com",
                reviewer="maria@empresa.com",
            ),
        ),
    )
    decisions_pii_b = ManualDecisions(
        confirms=(
            ManualConfirmOverride(
                left_ids=("L60", "L40"),
                right_ids=("R100",),
                reason="CNPJ 12.345.678/0001-99 conferido",
                reviewer="joao@outro.example",
            ),
        ),
        acknowledgements=(
            ManualAcknowledgeOverride(
                side=Side.LEFT,
                record_id="L100",
                reason="Outro motivo diferente",
                reviewer="joao@outro.example",
            ),
        ),
    )

    res_after_a = pipeline.run(left, right, cfg, manual_decisions=decisions_pii_a)
    res_after_b = pipeline.run(left, right, cfg, manual_decisions=decisions_pii_b)

    assert res_before.audit != res_after_a.audit
    assert res_after_a.audit.manual_decisions_hash is not None
    assert len(res_after_a.audit.manual_decisions_hash) == 64
    assert res_after_a.audit.manual_overrides_count == 2
    # Changing only reviewer/reason must produce identical audit hash
    assert res_after_a.audit == res_after_b.audit

    json_before = JsonResultExporter().serialize_to_dict(res_before)
    json_after = JsonResultExporter().serialize_to_dict(res_after_a)
    audit_before = json_before["audit"]
    audit_after = json_after["audit"]
    assert isinstance(audit_before, dict) and isinstance(audit_after, dict)
    assert audit_before != audit_after
    assert "manual_decisions_hash" not in audit_before
    assert audit_after["manual_decisions_hash"] == res_after_a.audit.manual_decisions_hash
    assert audit_after["manual_overrides_count"] == 2

    html_exporter = HtmlResultExporter(HtmlExportOptions(redact_pii=True))
    html_after = html_exporter.render_html(res_after_a, records=(*left, *right))
    assert res_after_a.audit.manual_decisions_hash in html_after
    html_payload = html_exporter.build_payload(res_after_a, records=(*left, *right))
    assert html_payload["audit"] == json_after["audit"]

    for surface in (json.dumps(json_after), html_after):
        for pii in (
            "123.456.789-00",
            "maria@empresa.com",
            "cliente@exemplo.com",
            "12.345.678/0001-99",
            "joao@outro.example",
        ):
            assert pii not in surface


def test_media8_inspector_xlsx_shared_strings_respects_sample_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MÉDIA #8: Sampling xl/sharedStrings.xml must stop strictly at max_sample_bytes."""
    filler_entries = "".join(
        f"<si><t>STRING_LONGA_FILLER_{i:05d}_" + ("X" * 80) + "</t></si>"
        for i in range(2_000)
    )
    shared_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="{_NS_MAIN}">'
        "<si><t>Data</t></si>"
        "<si><t>Valor</t></si>"
        "<si><t>Descricao</t></si>"
        "<si><t>PIX RECEBIDO</t></si>"
        f"{filler_entries}"
        "</sst>"
    )
    assert len(shared_xml.encode("utf-8")) > 150_000

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{_NS_MAIN}"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="s"><v>0</v></c>'
        '<c r="B1" t="s"><v>1</v></c>'
        '<c r="C1" t="s"><v>2</v></c>'
        "</row>"
        '<row r="2">'
        '<c r="A2" t="inlineStr"><is><t>2026-04-10</t></is></c>'
        '<c r="B2"><v>150.00</v></c>'
        '<c r="C2" t="s"><v>3</v></c>'
        "</row>"
        "</sheetData></worksheet>"
    )
    xlsx_path = tmp_path / "large_shared_strings.xlsx"
    xlsx_path.write_bytes(
        _build_xlsx_bytes(
            sheets=[("Lancamentos", [])],
            shared_strings_xml=shared_xml,
            raw_sheet_xml={1: sheet_xml},
        )
    )

    bytes_read_by_member: dict[str, int] = {}
    original_open = zipfile.ZipFile.open

    class _CountingReader:
        def __init__(self, inner: io.BufferedIOBase, member_name: str) -> None:
            self._inner = inner
            self._member_name = member_name

        def read(self, n: int = -1) -> bytes:
            data = self._inner.read(n)
            bytes_read_by_member[self._member_name] = (
                bytes_read_by_member.get(self._member_name, 0) + len(data)
            )
            return data

        def __enter__(self) -> _CountingReader:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            self._inner.close()

    def _spying_open(
        self: zipfile.ZipFile,
        name: str | zipfile.ZipInfo,
        mode: Literal["r", "w"] = "r",
        pwd: bytes | None = None,
        *,
        force_zip64: bool = False,
    ) -> object:
        raw_stream = original_open(self, name, mode=mode, pwd=pwd, force_zip64=force_zip64)
        member = name.filename if isinstance(name, zipfile.ZipInfo) else name
        return _CountingReader(raw_stream, member)  # type: ignore[arg-type]

    monkeypatch.setattr(zipfile.ZipFile, "open", _spying_open)

    sample_cap = 8_192
    info = inspect_source(xlsx_path, base_dir=tmp_path, max_sample_bytes=sample_cap)
    assert bytes_read_by_member.get("xl/sharedStrings.xml", 0) > 0
    assert bytes_read_by_member["xl/sharedStrings.xml"] <= sample_cap
    assert info.headers == ("Data", "Valor", "Descricao")
    assert info.suggested_columns.date_col == "Data"
    assert info.suggested_columns.amount_col == "Valor"
    assert any("sharedStrings" in w for w in info.warnings)


def test_media9_desktop_startup_failure_fallback_and_clean_shutdown_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MÉDIA #9: Native window init failure falls back safely + /api/shutdown stops cleanly."""
    from lastro.ui import desktop as desktop_mod

    # Part A: webview.start raises -> clean resource teardown + browser fallback with allow_shutdown
    fallback_msgs: list[str] = []
    fallback_cfgs: list[UIServerConfig] = []

    class _FailingWebview:
        def create_window(self, title: str, url: str | None = None, **kwargs: object) -> object:
            return types.SimpleNamespace(
                events=types.SimpleNamespace(),
                minimize=lambda: None,
                maximize=lambda: None,
                restore=lambda: None,
                destroy=lambda: None,
            )

        def start(self, **kwargs: object) -> None:
            raise RuntimeError("WebView2 runtime initialization failed")

    def _fake_run_ui_server(
        config: UIServerConfig | None = None,
        *,
        open_browser: bool = True,
        on_ready: object = None,
    ) -> None:
        assert config is not None
        assert open_browser is True
        fallback_cfgs.append(config)

    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name: _FailingWebview() if name == "webview" else None,
    )
    monkeypatch.setattr(desktop_mod, "run_ui_server", _fake_run_ui_server)

    ran_desktop = run_ui_desktop(
        UIServerConfig(host="127.0.0.1", port=0),
        on_fallback=fallback_msgs.append,
        fallback_to_browser=True,
    )
    assert ran_desktop is False
    assert len(fallback_msgs) == 1
    assert len(fallback_cfgs) == 1
    assert fallback_cfgs[0].window_controls is False
    assert fallback_cfgs[0].allow_shutdown is True

    # Part B: POST /api/shutdown security and clean shutdown + temp dir removal
    with create_ui_server(UIServerConfig(host="127.0.0.1", port=0, allow_shutdown=False)) as srv_no:
        st_dis, _, body_dis = _post_json(srv_no, "/api/shutdown", {})
        assert st_dis == 404
        assert json.loads(body_dis.decode("utf-8"))["error"]["code"] == "SHUTDOWN_DISABLED"

    srv = create_ui_server(UIServerConfig(host="127.0.0.1", port=0, allow_shutdown=True))
    temp_dir = srv.temp_dir
    srv.start_background()
    try:
        st_idx, _, body_idx = _http_request(srv, "GET", "/")
        assert st_idx == 200
        assert '<meta name="lastro-allow-shutdown" content="1">' in body_idx.decode("utf-8")

        # Missing token -> 403
        st_no_tok, _, _ = _post_json(srv, "/api/shutdown", {}, include_token=False)
        assert st_no_tok == 403
        # Bad Origin -> 403
        st_bad_orig, _, _ = _post_json(
            srv, "/api/shutdown", {}, headers={"Origin": "https://evil.example"}
        )
        assert st_bad_orig == 403
        # Bad Host -> 403
        st_bad_host, _, _ = _http_request(
            srv,
            "POST",
            "/api/shutdown",
            body=b"{}",
            headers={"Content-Type": "application/json"},
            override_host="evil.local",
        )
        assert st_bad_host == 403

        # Valid token -> 200 and clean shutdown + temp_dir removed
        st_ok, _, body_ok = _post_json(srv, "/api/shutdown", {})
        assert st_ok == 200
        assert json.loads(body_ok.decode("utf-8")) == {"ok": True}

        deadline = time.monotonic() + 5.0
        while temp_dir.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not temp_dir.exists()
    finally:
        srv.close()


def test_baixa10_win32_icon_handles_destroyed_when_send_message_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BAIXA #10: Win32 icon handles must be registered immediately so DestroyIcon always runs."""
    from lastro.ui import desktop as desktop_mod

    fake_ico = tmp_path / "lastro.ico"
    fake_ico.write_bytes(b"\x00\x00\x01\x00")

    loaded_handles = [0x1001, 0x1002]
    destroyed_handles: list[int] = []

    class _FakeFunc:
        def __init__(self, impl: object) -> None:
            self._impl = impl
            self.argtypes: object = None
            self.restype: object = None

        def __call__(self, *args: object) -> object:
            assert callable(self._impl)
            return self._impl(*args)

    def _fake_load_image(*_args: object) -> int:
        return loaded_handles.pop(0)

    def _fake_send_message(*_args: object) -> int:
        raise OSError("Simulated SendMessageW failure")

    def _fake_destroy_icon(handle_ptr: ctypes.c_void_p) -> int:
        assert handle_ptr.value is not None
        destroyed_handles.append(int(handle_ptr.value))
        return 1

    fake_user32 = types.SimpleNamespace(
        LoadImageW=_FakeFunc(_fake_load_image),
        SendMessageW=_FakeFunc(_fake_send_message),
        DestroyIcon=_FakeFunc(_fake_destroy_icon),
    )
    fake_windll = types.SimpleNamespace(user32=fake_user32)

    monkeypatch.setattr(desktop_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(desktop_mod, "_extract_native_hwnd", lambda _w, _t: 0x9999)
    monkeypatch.setattr(ctypes, "windll", fake_windll, raising=False)

    helper = desktop_mod._Win32IconHelper(fake_ico)
    assert helper.apply(object()) is False
    helper.cleanup()
    assert destroyed_handles == [0x1001, 0x1002]


def test_exported_html_inline_js_passes_node_syntax_check(tmp_path: Path) -> None:
    """Verify inline JS inside exported offline HTML passes `node --check`."""
    pipeline = global_pipeline()
    cfg = ReconciliationConfig(
        tolerance=TolerancePolicy(max_residual_minor=1, tie_epsilon=105),
        fee_rules=(FeeRule(name="tarifa_fixa", rate_bps=0, fixed_minor=1),),
    )
    left = (_rec("L1", Side.LEFT, 1_000),)
    right = (_rec("R1", Side.RIGHT, 1_000),)
    res = pipeline.run(left, right, cfg)
    html_text = HtmlResultExporter(HtmlExportOptions(redact_pii=False)).render_html(
        res, records=(*left, *right)
    )
    scripts = re.findall(r"<script>\n(.*?)\n</script>", html_text, flags=re.DOTALL)
    assert len(scripts) == 1
    js_file = tmp_path / "inline_report.js"
    js_file.write_text(scripts[0], encoding="utf-8")
    node_exe = shutil.which("node")
    if node_exe is not None:
        proc = subprocess.run(  # noqa: S603
            [node_exe, "--check", str(js_file)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
