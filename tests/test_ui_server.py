"""Comprehensive security, functional, export, and packaging tests for `lastro.ui`."""

from __future__ import annotations

import ast
import http.client
import importlib
import json
import re
import sys
import zipfile
from importlib import resources
from pathlib import Path
from urllib.parse import quote
from xml.sax.saxutils import escape

import pytest

from lastro import __version__
from lastro.domain.errors import ConfigurationError
from lastro.io.config_loader import load_run_config
from lastro.io.decisions_loader import load_manual_decisions
from lastro.ui import (
    LastroUIServer,
    UIServerConfig,
    WindowControlCallbacks,
    create_ui_server,
    run_ui_desktop,
)

_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"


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
    extra_entries: dict[str, bytes] | None = None,
    raw_sheet_xml: dict[int, bytes] | None = None,
) -> bytes:
    import io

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
        for idx, (_, rows) in enumerate(sheets, start=1):
            if raw_sheet_xml and idx in raw_sheet_xml:
                zf.writestr(f"xl/worksheets/sheet{idx}.xml", raw_sheet_xml[idx])
            else:
                zf.writestr(f"xl/worksheets/sheet{idx}.xml", _sheet_xml_from_rows(rows))
        if extra_entries:
            for member_name, payload in extra_entries.items():
                zf.writestr(member_name, payload)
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
    payload: dict[str, object],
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
    *,
    headers: dict[str, str] | None = None,
    include_token: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    merged = {
        "Content-Type": "application/octet-stream",
        "X-Lastro-Filename": quote(filename),
    }
    if headers:
        merged.update(headers)
    return _http_request(
        server,
        "POST",
        f"/api/upload?slot={slot}",
        body=content,
        headers=merged,
        include_token=include_token,
    )


def _assert_security_headers(headers: dict[str, str]) -> None:
    csp = headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert headers.get("x-content-type-options") == "nosniff"
    assert headers.get("x-frame-options") == "DENY"
    assert headers.get("referrer-policy") == "no-referrer"
    assert headers.get("cache-control") == "no-store"


class TestUIServerSecurity:
    @pytest.mark.parametrize(
        "bad_host",
        ["0.0.0.0", "192.168.1.50", "example.com", ""],  # noqa: S104
    )
    def test_rejects_non_loopback_host(self, bad_host: str) -> None:
        with pytest.raises(ConfigurationError) as exc_info:
            UIServerConfig(host=bad_host)
        assert exc_info.value.code == "UI_NON_LOOPBACK_HOST"

    def test_index_assets_and_health_have_strict_headers_and_token_meta(self) -> None:
        with create_ui_server(UIServerConfig(host="127.0.0.1", port=0)) as server:
            status, headers, body = _http_request(server, "GET", "/")
            assert status == 200
            _assert_security_headers(headers)
            html = body.decode("utf-8")
            match = re.search(r'<meta name="lastro-token" content="([^"]+)">', html)
            assert match is not None
            assert match.group(1) == server.session_token
            assert __version__ in html

            for asset_path, expected_ct in (
                ("/static/app.css", "text/css"),
                ("/static/app.js", "application/javascript"),
                ("/static/lastro.svg", "image/svg+xml"),
                ("/static/lastro.ico", "image/x-icon"),
            ):
                st, hdrs, raw = _http_request(server, "GET", asset_path)
                assert st == 200
                assert expected_ct in hdrs["content-type"]
                _assert_security_headers(hdrs)
                assert len(raw) > 100

            st_h, hdrs_h, body_h = _http_request(server, "GET", "/api/health")
            assert st_h == 200
            _assert_security_headers(hdrs_h)
            health = json.loads(body_h.decode("utf-8"))
            assert health["ok"] is True
            assert health["version"] == __version__
            assert health["window_controls"] is False
            assert "bradesco" in health["presets"]
            assert "stone" in health["presets"]
            assert "lastro-window-controls" not in html

    def test_blocks_missing_token_wrong_token_bad_origin_fetch_site_and_host(self) -> None:
        with create_ui_server(UIServerConfig(host="127.0.0.1", port=0)) as server:
            # Missing X-Lastro-Token
            st, hdrs, _ = _post_json(server, "/api/reconcile", {}, include_token=False)
            assert st == 403
            _assert_security_headers(hdrs)

            # Wrong X-Lastro-Token
            st, _, _ = _post_json(
                server,
                "/api/reconcile",
                {},
                headers={"X-Lastro-Token": "wrong-token"},
                include_token=False,
            )
            assert st == 403

            # Cross-origin Origin header
            st, _, _ = _post_json(
                server,
                "/api/reconcile",
                {},
                headers={"Origin": "https://evil.example"},
            )
            assert st == 403

            # Cross-site Sec-Fetch-Site header
            st, _, _ = _post_json(
                server,
                "/api/reconcile",
                {},
                headers={"Sec-Fetch-Site": "cross-site"},
            )
            assert st == 403

            # DNS rebinding via Host header on GET and POST
            st_get, hdrs_get, _ = _http_request(server, "GET", "/", override_host="evil.local")
            assert st_get == 403
            _assert_security_headers(hdrs_get)

            st_post, _, _ = _http_request(
                server,
                "POST",
                "/api/reconcile",
                body=b"{}",
                headers={"Content-Type": "application/json"},
                override_host="evil.local",
            )
            assert st_post == 403

    def test_upload_limits_extensions_and_path_traversal_isolation(self) -> None:
        with create_ui_server(
            UIServerConfig(host="127.0.0.1", port=0, max_upload_bytes=128)
        ) as server:
            # Oversized upload -> 413
            st_big, hdrs_big, _ = _upload(server, "left", "grande.csv", b"a" * 512)
            assert st_big == 413
            _assert_security_headers(hdrs_big)

            # Missing Content-Length -> 411
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
            try:
                conn.putrequest("POST", "/api/upload?slot=left")
                conn.putheader("X-Lastro-Token", server.session_token)
                conn.putheader("X-Lastro-Filename", "a.csv")
                conn.endheaders()
                resp_411 = conn.getresponse()
                resp_411.read()
                assert resp_411.status == 411
            finally:
                conn.close()

            # Forbidden extensions -> 400
            for bad_name in ("malware.exe", "script.py", "archive.zip"):
                st_ext, _, body_ext = _upload(
                    server, "left", bad_name, b"date,amount\n2026-01-01,1\n"
                )
                assert st_ext == 400
                err = json.loads(body_ext.decode("utf-8"))["error"]
                assert err["code"] == "UNSUPPORTED_FILE_EXTENSION"

            # Path traversal filename cannot escape temp dir and uses randomized filename
            csv_bytes = b"Data;Valor;Descricao\n10/01/2026;100,00;VENDA\n"
            st_ok, _, body_ok = _upload(server, "left", "../../escape.csv", csv_bytes)
            assert st_ok == 200
            data = json.loads(body_ok.decode("utf-8"))
            assert data["display_name"] == "escape.csv"
            files_in_temp = list(server.temp_dir.iterdir())
            assert len(files_in_temp) == 1
            assert files_in_temp[0].name.startswith("upload_")
            assert files_in_temp[0].suffix == ".csv"
            assert not (server.temp_dir.parent / "escape.csv").exists()

            # Uploading again to same slot removes previous temp file
            first_file = files_in_temp[0]
            st_ok2, _, _ = _upload(server, "left", "novo.csv", csv_bytes)
            assert st_ok2 == 200
            assert not first_file.exists()
            assert len(list(server.temp_dir.iterdir())) == 1

    def test_rejects_hostile_xlsx_zip_slip_and_xxe_without_leaking_files(self) -> None:
        with create_ui_server(UIServerConfig(host="127.0.0.1", port=0)) as server:
            # Zip Slip archive
            zip_slip_bytes = _build_xlsx_bytes(
                sheets=[("Lancamentos", [["Data", "Valor"], ["2026-01-10", "10.00"]])],
                extra_entries={"../../evil.txt": b"pwn"},
            )
            st_slip, _, body_slip = _upload(server, "left", "hostil.xlsx", zip_slip_bytes)
            assert st_slip in (400, 422)
            err_slip = json.loads(body_slip.decode("utf-8"))["error"]
            assert "Traceback" not in err_slip["message"]
            assert str(server.temp_dir) not in err_slip["message"]
            assert list(server.temp_dir.iterdir()) == []
            assert not (server.temp_dir.parent / "evil.txt").exists()

            # XXE XML payload inside worksheet
            xxe_sheet = (
                b'<?xml version="1.0" encoding="UTF-8"?>'
                b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
                b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                b"<sheetData/></worksheet>"
            )
            xxe_bytes = _build_xlsx_bytes(
                sheets=[("Lancamentos", [])],
                raw_sheet_xml={1: xxe_sheet},
            )
            st_xxe, _, body_xxe = _upload(server, "left", "xxe.xlsx", xxe_bytes)
            assert st_xxe in (400, 422)
            err_xxe = json.loads(body_xxe.decode("utf-8"))["error"]
            assert "Traceback" not in err_xxe["message"]
            assert list(server.temp_dir.iterdir()) == []

    def test_temp_dir_cleaned_up_on_close(self) -> None:
        server = create_ui_server(UIServerConfig(host="127.0.0.1", port=0))
        temp_path = server.temp_dir
        assert temp_path.exists()
        server.start_background()
        st, _, _ = _upload(server, "left", "a.csv", b"date,amount\n2026-01-10,10.00\n")
        assert st == 200
        server.close()
        assert not temp_path.exists()

    def test_window_control_routes_security_callbacks_and_disabled_mode(self) -> None:
        # 1. Disabled by default (`window_controls=False`): GET / omits meta and routes return 404
        with create_ui_server(UIServerConfig(host="127.0.0.1", port=0)) as browser_server:
            st_get, _, body_get = _http_request(browser_server, "GET", "/")
            assert st_get == 200
            assert "lastro-window-controls" not in body_get.decode("utf-8")

            for route in (
                "/api/window/minimize",
                "/api/window/toggle-maximize",
                "/api/window/close",
            ):
                # Security checks still run before disabled check
                st_no_tok, _, _ = _post_json(browser_server, route, {}, include_token=False)
                assert st_no_tok == 403

                st_dis, hdrs_dis, body_dis = _post_json(browser_server, route, {})
                assert st_dis == 404
                _assert_security_headers(hdrs_dis)
                err = json.loads(body_dis.decode("utf-8"))["error"]
                assert err["code"] == "WINDOW_CONTROLS_DISABLED"

        # 2. Enabled with mocked callbacks in UIServerConfig
        events: list[str] = []
        maximized_state = [False]

        def _on_minimize() -> None:
            events.append("minimize")

        def _on_toggle_maximize() -> bool:
            maximized_state[0] = not maximized_state[0]
            events.append(f"toggle:{maximized_state[0]}")
            return maximized_state[0]

        def _on_close() -> None:
            events.append("close")

        callbacks = WindowControlCallbacks(
            on_minimize=_on_minimize,
            on_toggle_maximize=_on_toggle_maximize,
            on_close=_on_close,
        )
        cfg = UIServerConfig(
            host="127.0.0.1",
            port=0,
            window_controls=True,
            window_callbacks=callbacks,
        )
        with create_ui_server(cfg) as desktop_server:
            st_idx, _, body_idx = _http_request(desktop_server, "GET", "/")
            assert st_idx == 200
            html = body_idx.decode("utf-8")
            assert '<meta name="lastro-window-controls" content="1">' in html

            st_h, _, body_h = _http_request(desktop_server, "GET", "/api/health")
            assert st_h == 200
            assert json.loads(body_h.decode("utf-8"))["window_controls"] is True

            # Reject missing token, bad Origin, and bad Host
            st_nt, _, _ = _post_json(
                desktop_server, "/api/window/minimize", {}, include_token=False
            )
            assert st_nt == 403
            st_orig, _, _ = _post_json(
                desktop_server,
                "/api/window/toggle-maximize",
                {},
                headers={"Origin": "https://evil.example"},
            )
            assert st_orig == 403
            st_host, _, _ = _http_request(
                desktop_server,
                "POST",
                "/api/window/close",
                body=b"{}",
                headers={"Content-Type": "application/json"},
                override_host="evil.local",
            )
            assert st_host == 403
            assert events == []

            # Authenticated calls invoke callbacks cleanly
            st_min, hdrs_min, body_min = _post_json(
                desktop_server, "/api/window/minimize", {}
            )
            assert st_min == 200
            _assert_security_headers(hdrs_min)
            assert json.loads(body_min.decode("utf-8")) == {"ok": True}

            st_max1, _, body_max1 = _post_json(
                desktop_server, "/api/window/toggle-maximize", {}
            )
            assert st_max1 == 200
            assert json.loads(body_max1.decode("utf-8")) == {"ok": True, "maximized": True}

            st_max2, _, body_max2 = _post_json(
                desktop_server, "/api/window/toggle-maximize", {}
            )
            assert st_max2 == 200
            assert json.loads(body_max2.decode("utf-8")) == {"ok": True, "maximized": False}

            st_cls, _, body_cls = _post_json(desktop_server, "/api/window/close", {})
            assert st_cls == 200
            assert json.loads(body_cls.decode("utf-8")) == {"ok": True}

            assert events == ["minimize", "toggle:True", "toggle:False", "close"]

    def test_run_ui_desktop_wires_frameless_window_and_falls_back_on_import_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from lastro.ui import desktop as desktop_mod

        # 1. Fallback when pywebview cannot be imported
        fallback_messages: list[str] = []
        browser_calls: list[tuple[bool, bool]] = []

        def _fail_import(name: str) -> object:
            if name == "webview":
                raise ImportError("No module named 'webview'")
            raise AssertionError(f"Unexpected import: {name}")

        def _fake_run_ui_server(
            config: UIServerConfig | None = None,
            *,
            open_browser: bool = True,
            on_ready: object = None,
        ) -> None:
            assert config is not None
            browser_calls.append((open_browser, config.window_controls))

        monkeypatch.setattr(importlib, "import_module", _fail_import)
        monkeypatch.setattr(desktop_mod, "run_ui_server", _fake_run_ui_server)

        launched = run_ui_desktop(
            UIServerConfig(host="127.0.0.1", port=0),
            on_fallback=fallback_messages.append,
            fallback_to_browser=True,
        )
        assert launched is False
        assert len(fallback_messages) == 1
        assert "pywebview" in fallback_messages[0]
        assert browser_calls == [(True, False)]

        # 2. Frameless desktop window lifecycle with mocked webview module
        created_kwargs: dict[str, object] = {}
        window_actions: list[str] = []

        class _FakeEvent:
            def __init__(self) -> None:
                self.handlers: list[object] = []

            def __iadd__(self, handler: object) -> _FakeEvent:
                self.handlers.append(handler)
                return self

        class _FakeEvents:
            def __init__(self) -> None:
                self.maximized = _FakeEvent()
                self.restored = _FakeEvent()

        class _FakeWindow:
            def __init__(self) -> None:
                self.events = _FakeEvents()

            def minimize(self) -> None:
                window_actions.append("minimize")

            def maximize(self) -> None:
                window_actions.append("maximize")

            def restore(self) -> None:
                window_actions.append("restore")

            def destroy(self) -> None:
                window_actions.append("destroy")

        class _FakeWebviewModule:
            def create_window(self, title: str, url: str | None = None, **kwargs: object) -> object:
                created_kwargs["title"] = title
                created_kwargs["url"] = url
                created_kwargs.update(kwargs)
                return _FakeWindow()

            def start(self, **kwargs: object) -> None:
                created_kwargs["start_kwargs"] = kwargs

        ready_urls: list[str] = []
        monkeypatch.setattr(
            importlib,
            "import_module",
            lambda name: _FakeWebviewModule() if name == "webview" else None,
        )
        launched_ok = run_ui_desktop(
            UIServerConfig(host="127.0.0.1", port=0),
            on_ready=ready_urls.append,
        )
        assert launched_ok is True
        assert len(ready_urls) == 1
        assert ready_urls[0].startswith("http://127.0.0.1:")
        assert created_kwargs["title"] == "Lastro"
        assert created_kwargs["url"] == ready_urls[0]
        assert created_kwargs["frameless"] is True
        assert created_kwargs["easy_drag"] is False
        assert created_kwargs["resizable"] is True
        assert created_kwargs["background_color"] == "#141414"
        assert created_kwargs["width"] == 1160
        assert created_kwargs["height"] == 740
        assert created_kwargs["min_size"] == (860, 560)


class TestUIServerFunctionalFlow:
    def test_multi_sheet_xlsx_upload_inspect_reconcile_live_review_and_exports(
        self, tmp_path: Path
    ) -> None:
        # Multi-sheet XLSX for left (ERP/Vendas):
        # Sheet 1 "Capa" (cover), Sheet 2 "Vendas" with:
        # - 1 venda with MDR fee settled after Tiradentes holiday (2026-04-20 -> 2026-04-22)
        # - 2 ambiguous vendas of same amount on same day (with CPF/email PII)
        xlsx_bytes = _build_xlsx_bytes(
            sheets=[
                ("Capa", [["Relatorio Gerencial"], ["Gerado em 2026"]]),
                (
                    "Vendas",
                    [
                        ["Exportacao ERP", "", "", ""],
                        ["Data", "Valor", "Descricao", "ID"],
                        ["2026-04-20", "1000,00", "VENDA CARTAO LOJA A", "V-1"],
                        ["2026-04-22", "250,00", "MENSALIDADE JOAO CPF 123.456.789-01", "V-2"],
                        ["2026-04-22", "250,00", "MENSALIDADE MARIA maria@cliente.example", "V-3"],
                    ],
                ),
            ]
        )

        # Bank CSV (right):
        # - R-1: 972,10 on 2026-04-22 (2026-04-21 is Tiradentes, so 1 business day after 04-20)
        # - R-2, R-3: two identical 250,00 entries -> ambiguous with V-2, V-3
        # - R-4: 19,90 orphan bank fee
        bank_csv = (
            b"Data;Valor;Historico;ID\n"
            b"2026-04-22;972,10;LIQUIDACAO STONE;B-1\n"
            b"2026-04-22;250,00;PIX RECEBIDO 1;B-2\n"
            b"2026-04-22;250,00;PIX RECEBIDO 2;B-3\n"
            b"2026-04-23;19,90;TARIFA MANUTENCAO CONTA;B-4\n"
        )

        with create_ui_server(UIServerConfig(host="127.0.0.1", port=0)) as server:
            # 1. Upload XLSX & CSV
            st_l, _, body_l = _upload(server, "left", "vendas.xlsx", xlsx_bytes)
            assert st_l == 200
            up_l = json.loads(body_l.decode("utf-8"))
            assert up_l["inspection"]["detected_format"] == "xlsx"
            assert up_l["inspection"]["sheet_names"] == ["Capa", "Vendas"]

            # Explicit sheet switch via /api/inspect
            st_insp, _, body_insp = _post_json(
                server, "/api/inspect", {"slot": "left", "sheet_name": "Vendas"}
            )
            assert st_insp == 200
            insp_v = json.loads(body_insp.decode("utf-8"))["inspection"]
            assert insp_v["selected_sheet"] == "Vendas"
            assert insp_v["skip_rows"] == 1
            assert insp_v["suggested_columns"]["date_col"] == "Data"

            st_r, _, body_r = _upload(server, "right", "extrato.csv", bank_csv)
            assert st_r == 200
            up_r = json.loads(body_r.decode("utf-8"))
            assert up_r["inspection"]["detected_format"] == "csv"
            assert up_r["inspection"]["delimiter"] == ";"

            # 2. Reconcile with 1 business day window + BR holidays + 2.79% MDR fee
            base_payload: dict[str, object] = {
                "currency": "BRL",
                "timezone": "America/Sao_Paulo",
                "days_before": 0,
                "days_after": 1,
                "calendar_mode": "business",
                "holidays_preset": "br_national",
                "fee_order": "before_sum",
                "fee_rules": [{"name": "mdr_credito", "rate_bps": 279, "fixed_minor": 0}],
                "left": {
                    "format": "xlsx",
                    "sheet": "Vendas",
                    "skip_rows": 1,
                    "date_col": "Data",
                    "amount_col": "Valor",
                    "desc_col": "Descricao",
                    "id_col": "ID",
                },
                "right": {
                    "format": "csv",
                    "delimiter": ";",
                    "date_col": "Data",
                    "amount_col": "Valor",
                    "desc_col": "Historico",
                    "id_col": "ID",
                },
            }
            st_rec, _, body_rec = _post_json(server, "/api/reconcile", base_payload)
            assert st_rec == 200
            rec1 = json.loads(body_rec.decode("utf-8"))

            metrics1 = rec1["summary"]["metrics"]
            assert metrics1["confirmed_groups"] == 1
            assert metrics1["ambiguous_cases"] == 1
            assert metrics1["right_unmatched"] == 1

            fin1 = rec1["summary"]["financial_by_currency"][0]
            assert fin1["currency"] == "BRL"
            assert fin1["confirmed_left_minor"] == 100_000
            assert fin1["confirmed_right_minor"] == 97_210
            assert fin1["confirmed_fee_minor"] == 2_790
            assert fin1["ambiguous_left_minor"] == 50_000
            assert fin1["unmatched_right_minor"] == 1_990

            # Local screen response exposes descriptions for convenient review
            amb_descs = [r["description"] for r in rec1["ambiguous"][0]["left_records"]]
            assert any("123.456.789-01" in d for d in amb_descs)

            # 3. Invalid manual override breaking arithmetic invariant -> HTTP 422, no stack trace
            bad_override_payload = dict(base_payload)
            bad_override_payload["decisions"] = {
                "confirm": [
                    {"left_ids": ["V-2"], "right_ids": ["B-4"], "reason": "valor errado"}
                ],
                "acknowledge_unmatched": [],
            }
            st_bad, _, body_bad = _post_json(server, "/api/reconcile", bad_override_payload)
            assert st_bad == 422
            err_bad = json.loads(body_bad.decode("utf-8"))["error"]
            assert err_bad["code"] == "MANUAL_DECISION_AMOUNT_MISMATCH"
            assert "Traceback" not in err_bad["message"]

            # 4. Valid live manual review -> confirms V-2/B-2, V-3/B-3 and acknowledges B-4
            valid_decisions: dict[str, object] = {
                "confirm": [
                    {
                        "left_ids": ["V-2"],
                        "right_ids": ["B-2"],
                        "reason": "Confirmado pelo comprovante Pix",
                        "reviewer": "Ana",
                    },
                    {
                        "left_ids": ["V-3"],
                        "right_ids": ["B-3"],
                        "reason": "Confirmado pelo comprovante Pix",
                        "reviewer": "Ana",
                    },
                ],
                "acknowledge_unmatched": [
                    {
                        "side": "RIGHT",
                        "record_id": "B-4",
                        "reason": "Tarifa bancaria mensal",
                        "reviewer": "Ana",
                    }
                ],
            }
            reviewed_payload = dict(base_payload)
            reviewed_payload["decisions"] = valid_decisions
            st_rev, _, body_rev = _post_json(server, "/api/reconcile", reviewed_payload)
            assert st_rev == 200
            rec2 = json.loads(body_rev.decode("utf-8"))

            assert rec2["summary"]["metrics"]["confirmed_groups"] == 3
            assert rec2["summary"]["metrics"]["ambiguous_cases"] == 0
            assert rec2["applied_decisions_count"] == {
                "confirm_matches": 2,
                "acknowledge_unmatched": 1,
            }
            rule_names = [c["rule_name"] for c in rec2["confirmed"]]
            assert rule_names.count("manual_override") == 2
            assert rec2["unmatched"][0]["reason_code"] == "MANUAL_ACKNOWLEDGED"

            # 5. Export HTML with redact_pii=True (zero PII!) and redact_pii=False
            st_h1, hdrs_h1, raw_h1 = _post_json(server, "/api/export/html", {"redact_pii": True})
            assert st_h1 == 200
            assert 'filename="relatorio-lastro.html"' in hdrs_h1["content-disposition"]
            html_redacted = raw_h1.decode("utf-8")
            assert "123.456.789-01" not in html_redacted
            assert "MARIA@CLIENTE.EXAMPLE" not in html_redacted.upper()

            st_h2, _, raw_h2 = _post_json(server, "/api/export/html", {"redact_pii": False})
            assert st_h2 == 200
            html_open = raw_h2.decode("utf-8")
            assert "123.456.789-01" in html_open
            assert "MARIA@CLIENTE.EXAMPLE" in html_open.upper()

            # 6. Export CSV with redact_pii=True and redact_pii=False
            st_c1, hdrs_c1, raw_c1 = _post_json(server, "/api/export/csv", {"redact_pii": True})
            assert st_c1 == 200
            assert 'filename="conciliacao-lastro.csv"' in hdrs_c1["content-disposition"]
            csv_redacted = raw_c1.decode("utf-8-sig")
            assert "123.456.789-01" not in csv_redacted
            assert "MARIA@CLIENTE.EXAMPLE" not in csv_redacted.upper()

            st_c2, _, raw_c2 = _post_json(server, "/api/export/csv", {"redact_pii": False})
            assert st_c2 == 200
            assert "123.456.789-01" in raw_c2.decode("utf-8-sig")

            # 7. Export decisions.json and validate with load_manual_decisions
            st_d, hdrs_d, raw_d = _post_json(server, "/api/export/decisions", valid_decisions)
            assert st_d == 200
            assert 'filename="decisions.json"' in hdrs_d["content-disposition"]
            dec_file = tmp_path / "exported_decisions.json"
            dec_file.write_bytes(raw_d)
            loaded_dec = load_manual_decisions(dec_file)
            assert len(loaded_dec.confirms) == 2
            assert len(loaded_dec.acknowledgements) == 1

            # Re-upload exported decisions.json via slot=decisions
            st_du, _, body_du = _upload(server, "decisions", "decisions.json", raw_d)
            assert st_du == 200
            up_du = json.loads(body_du.decode("utf-8"))
            assert up_du["confirm_matches_count"] == 2
            assert up_du["acknowledge_unmatched_count"] == 1

            # 8. Export lastro.toml and validate with load_run_config
            st_t, hdrs_t, raw_t = _post_json(server, "/api/export/toml", base_payload)
            assert st_t == 200
            assert 'filename="lastro.toml"' in hdrs_t["content-disposition"]
            toml_file = tmp_path / "exported_lastro.toml"
            toml_file.write_bytes(raw_t)
            loaded_cfg = load_run_config(toml_file)
            assert loaded_cfg.calendar_mode == "business"
            assert loaded_cfg.holidays_preset == "br_national"
            assert loaded_cfg.fee_rules is not None
            assert len(loaded_cfg.fee_rules) == 1
            assert loaded_cfg.fee_rules[0].rate_bps == 279

            # Re-upload exported lastro.toml via slot=config
            st_tu, _, body_tu = _upload(server, "config", "lastro.toml", raw_t)
            assert st_tu == 200
            up_tu = json.loads(body_tu.decode("utf-8"))
            assert up_tu["config"]["holidays_preset"] == "br_national"
            assert up_tu["config"]["fee_rules"][0]["rate_bps"] == 279


class TestUIPackagingAndStdlib:
    def test_static_assets_readable_via_importlib_resources_and_dom_safe(self) -> None:
        static_pkg = resources.files("lastro.ui.static")
        index_text = static_pkg.joinpath("index.html").read_text(encoding="utf-8")
        css_text = static_pkg.joinpath("app.css").read_text(encoding="utf-8")
        js_text = static_pkg.joinpath("app.js").read_text(encoding="utf-8")

        assert "<!--LASTRO_SESSION_META-->" in index_text
        assert "<title>Lastro</title>" in index_text
        assert '<link rel="icon" type="image/svg+xml" href="/static/lastro.svg">' in index_text
        assert "brand-name" not in index_text
        assert "brand-mark" not in index_text
        assert "brand-dot" not in index_text
        assert 'class="brand"' not in index_text
        assert "topbar-sep" not in index_text
        assert "topbar-actions" not in index_text
        assert "top-context" not in index_text
        assert "window-controls-sep" not in index_text
        assert "Nova conciliação" not in index_text
        assert "#2563eb" not in index_text
        assert 'id="btn-toggle-files"' in index_text
        assert 'aria-label="Arquivos"' in index_text
        assert 'title="Arquivos"' in index_text
        assert ">Arquivos<" not in index_text
        assert 'id="btn-toggle-settings"' in index_text
        assert 'aria-label="Configurações"' in index_text
        assert 'title="Configurações"' in index_text
        assert "<span>Configurações</span>" not in index_text
        assert 'id="window-controls" class="window-controls" hidden' in index_text
        assert 'id="btn-win-minimize"' in index_text
        assert 'id="btn-win-maximize"' in index_text
        assert 'id="btn-win-close"' in index_text
        assert "pywebview-drag-region" in index_text
        # Icons live on the left, drag spacer in the center, window controls on the right
        pos_left = index_text.index('class="topbar-left"')
        pos_files = index_text.index('id="btn-toggle-files"')
        pos_settings = index_text.index('id="btn-toggle-settings"')
        pos_drag = index_text.index('class="topbar-drag-spacer pywebview-drag-region"')
        pos_win = index_text.index('id="window-controls"')
        assert pos_left < pos_files < pos_settings < pos_drag < pos_win
        assert 'class="summary-strip"' not in index_text
        assert 'id="financial-summary" class="summary-values"' in index_text
        assert "step-number" not in index_text
        assert "Seus arquivos não saem deste computador" not in index_text
        assert "Conciliação financeira 100% local e offline" not in index_text
        assert (
            'id="settings-drawer" class="settings-drawer" aria-label="Configurações" hidden'
            in index_text
        )
        assert 'id="export-menu" class="menu-pop menu-up" hidden' in index_text
        assert 'data-tab="quarantined" hidden' in index_text
        for neutral_hex in (
            "#141414",
            "#1c1c1c",
            "#191919",
            "#212121",
            "#242424",
            "#262626",
            "#2a2a2a",
            "#2e2e2e",
            "#323232",
            "#3e3e3e",
            "#525252",
            "#6b6b6b",
            "#737373",
            "#999999",
            "#ededed",
            "#f0f0f0",
            "#f5f5f5",
        ):
            assert neutral_hex in css_text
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
            assert legacy_blue_hex not in css_text.lower()
        assert ".window-controls-sep" not in css_text
        assert ".brand-name" not in css_text
        assert ".btn-win-close:hover" in css_text
        assert ".topbar-sep" not in css_text
        assert ".topbar-context" not in css_text
        assert static_pkg.joinpath("lastro.svg").read_text(encoding="utf-8").startswith("<svg")
        ico_bytes = static_pkg.joinpath("lastro.ico").read_bytes()
        assert ico_bytes[:4] == b"\x00\x00\x01\x00"
        assert "tabular-nums" in css_text
        assert "table-layout: fixed" in css_text
        assert "[hidden]" in css_text
        assert "display: none !important" in css_text
        assert "summary-meta" not in js_text
        assert "appendMetaSegment" not in js_text
        assert "updateTopContext" not in js_text
        assert "/api/window/" in js_text
        assert "dblclick" in js_text
        assert "formatDescriptionCounterparty" in js_text
        assert "INTERNAL_HASH_ID_RE" in js_text
        assert "TIE_WITHIN_EPSILON" in js_text
        assert "NO_COUNTERPART_IN_CURRENCY" in js_text
        assert "MANUAL_ACKNOWLEDGED" in js_text
        assert "innerHTML" not in js_text
        assert "outerHTML" not in js_text
        assert "insertAdjacentHTML" not in js_text

    def test_ui_package_uses_only_python_stdlib(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        ui_dir = repo_root / "src" / "lastro" / "ui"
        allowed_roots = set(sys.stdlib_module_names) | {"lastro"}

        violations: list[str] = []
        for py_file in sorted(ui_dir.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".", 1)[0]
                        if root not in allowed_roots:
                            violations.append(f"{py_file.name}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    root = node.module.split(".", 1)[0]
                    if root not in allowed_roots:
                        violations.append(f"{py_file.name}: from {node.module}")

        assert violations == []
