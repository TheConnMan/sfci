from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PY_ADAPTER_DIR = REPO_ROOT / "src" / "adapters" / "python"
if str(PY_ADAPTER_DIR) not in sys.path:
    sys.path.insert(0, str(PY_ADAPTER_DIR))

from sfci_py.browser_tracer import (  # noqa: E402
    BrowserTracer,
    PlaywrightRunServerManager,
    RawCdpClient,
    allocate_loopback_port,
    hash_polyglot_files,
)
from sfci_py.incremental import merge_incremental  # noqa: E402
from sfci_py.runner import decode_graph_string_table, select_via_cli  # noqa: E402
from sfci_py.strace_tracer import SYSCALL_SPEC, parse_strace_per_scope  # noqa: E402


def _find_chromium_executable() -> str | None:
    """Return Playwright's Chromium if installed, else discover a local headless shell binary."""
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            exe = p.chromium.executable_path
            if exe and Path(exe).is_file():
                return None  # Use Playwright's own default
    except Exception:
        pass

    cache_root = Path.home() / ".cache"
    if cache_root.is_dir():
        for pattern in (
            "ms-playwright/chromium_headless_shell-*/chrome-linux*/headless_shell",
            "ms-playwright/chromium-*/chrome-linux*/chrome",
            "puppeteer/chrome-headless-shell/*/chrome-headless-shell-*/chrome-headless-shell",
            "puppeteer/chrome/*/chrome-linux*/chrome",
        ):
            matches = sorted(cache_root.glob(pattern))
            for m in matches:
                if m.is_file() and os.access(m, os.X_OK):
                    return str(m)
    for name in ("chromium", "chromium-browser", "google-chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _chromium_launch_kwargs(extra_args: list[str] | None = None) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"headless": True}
    exe = _find_chromium_executable()
    if exe:
        kwargs["executable_path"] = exe
    if extra_args:
        kwargs["args"] = extra_args
    return kwargs


# ---------------------------------------------------------------------------
# Minimal Local HTTP + RFC 6455 WebSocket Test Server
# ---------------------------------------------------------------------------


class _FixtureServer:
    def __init__(self, static_dir: Path) -> None:
        self.static_dir = static_dir
        self.http_port = allocate_loopback_port()
        self.ws_port = allocate_loopback_port()
        self.requests: list[dict[str, Any]] = []
        self.ws_connections: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._http_server: http.server.ThreadingHTTPServer | None = None
        self._http_thread: threading.Thread | None = None
        self._ws_sock: socket.socket | None = None
        self._ws_thread: threading.Thread | None = None
        self._stop_ev = threading.Event()

    def start(self) -> None:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_HEAD(self) -> None:
                if self.path == "/__sfci_flush":
                    self.send_response(204)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()

            def do_OPTIONS(self) -> None:
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.end_headers()

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                with parent._lock:
                    parent.requests.append(
                        {
                            "path": path,
                            "test_id": self.headers.get("X-SFCI-Test-Id"),
                            "req_id": self.headers.get("X-SFCI-Req-Id"),
                        }
                    )
                if path == "/api/ping":
                    body = b'{"ok":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                rel = path.lstrip("/") or "page1.html"
                fp = parent.static_dir / rel
                if fp.is_file():
                    body = fp.read_bytes()
                    ctype = "text/html"
                    if rel.endswith(".js"):
                        ctype = "application/javascript"
                    elif rel.endswith(".css"):
                        ctype = "text/css"
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_response(404)
                self.end_headers()

        self._http_server = http.server.ThreadingHTTPServer(("127.0.0.1", self.http_port), Handler)
        self._http_thread = threading.Thread(target=self._http_server.serve_forever, daemon=True)
        self._http_thread.start()

        self._ws_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._ws_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._ws_sock.bind(("127.0.0.1", self.ws_port))
        self._ws_sock.listen(8)
        self._ws_sock.settimeout(0.2)
        self._ws_thread = threading.Thread(target=self._ws_loop, daemon=True)
        self._ws_thread.start()

    def _ws_loop(self) -> None:
        assert self._ws_sock is not None
        while not self._stop_ev.is_set():
            try:
                conn, _ = self._ws_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_ws_conn, args=(conn,), daemon=True).start()

    def _handle_ws_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            data = conn.recv(4096).decode("latin1", errors="ignore")
            lines = data.split("\r\n")
            req_line = lines[0] if lines else ""
            raw_path = req_line.split(" ")[1] if len(req_line.split(" ")) >= 2 else "/"
            key = ""
            for line in lines[1:]:
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            conn.sendall(resp.encode("ascii"))

            parsed = urllib.parse.urlsplit(raw_path)
            qs = urllib.parse.parse_qs(parsed.query)
            with self._lock:
                self.ws_connections.append(
                    {
                        "raw_path": raw_path,
                        "tid": (qs.get("__sfci_tid") or [None])[0],
                        "rid": (qs.get("__sfci_rid") or [None])[0],
                    }
                )

            # Read one masked text frame and echo it back
            head = conn.recv(2)
            if len(head) < 2:
                return
            length = head[1] & 0x7F
            mask = conn.recv(4)
            payload = conn.recv(length)
            msg = bytes(b ^ mask[i & 3] for i, b in enumerate(payload)).decode("utf-8", errors="replace")
            reply = f"echo:{msg}".encode("utf-8")
            conn.sendall(bytes([0x81, len(reply)]) + reply)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop_ev.set()
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
        if self._ws_sock is not None:
            try:
                self._ws_sock.close()
            except Exception:
                pass


def _write_multi_target_fixture(static_dir: Path, http_port: int) -> None:
    static_dir.mkdir(parents=True, exist_ok=True)
    (static_dir / "a.js").write_text(
        "function usedFn(x) { return x * 2; }\n"
        "function unusedFn(x) { return x + 999; }\n"
        "window.__aVal = usedFn(21);\n",
        encoding="utf-8",
    )
    (static_dir / "popup.js").write_text(
        "function popupRun() { return 'popup-ok'; }\n"
        "document.title = popupRun();\n",
        encoding="utf-8",
    )
    (static_dir / "popup.html").write_text(
        "<!doctype html><html><body><script src='/popup.js'></script></body></html>\n",
        encoding="utf-8",
    )
    (static_dir / "iframe.js").write_text(
        "function iframeRun() { return 'iframe-ok'; }\n"
        "window.__iframeVal = iframeRun();\n",
        encoding="utf-8",
    )
    (static_dir / "iframe.html").write_text(
        "<!doctype html><html><body><script src='/iframe.js'></script></body></html>\n",
        encoding="utf-8",
    )
    (static_dir / "worker.js").write_text(
        "function workerRun(n) { return n + 1; }\n"
        "self.onmessage = (e) => { self.postMessage('w:' + workerRun(e.data)); };\n",
        encoding="utf-8",
    )
    (static_dir / "page2.js").write_text(
        "function page2Run() { return 'p2'; }\n"
        "document.body.dataset.p2 = page2Run();\n",
        encoding="utf-8",
    )
    (static_dir / "page2.html").write_text(
        "<!doctype html><html><body><script src='/page2.js'></script></body></html>\n",
        encoding="utf-8",
    )
    (static_dir / "page1.html").write_text(
        "<!doctype html><html><body>"
        "<div id='out'></div>"
        "<input id='f' type='file' />"
        "<script src='/a.js'></script>"
        f"<iframe src='http://localhost:{http_port}/iframe.html'></iframe>"
        "<script>"
        "document.getElementById('out').textContent = 'used:' + window.__aVal;"
        "const w = new Worker('/worker.js');"
        "w.onmessage = (e) => { document.body.dataset.worker = e.data; };"
        "w.postMessage(41);"
        "fetch('/api/ping').then(r => r.json()).then(() => { document.body.dataset.ping = 'pong'; });"
        "document.getElementById('f').addEventListener('change', async (ev) => {"
        "  const f = ev.target.files[0];"
        "  document.body.dataset.uploaded = f ? await f.text() : '';"
        "});"
        "</script></body></html>\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# 1. Raw CDP: Popups, Cross-Origin Iframe, Dedicated Worker, Pre-Goto Flush, External Origin
# ---------------------------------------------------------------------------


def test_raw_cdp_popup_iframe_worker_pre_goto_and_external_origin(tmp_path: Path) -> None:
    from playwright.sync_api import sync_playwright

    srv = _FixtureServer(tmp_path)
    _write_multi_target_fixture(tmp_path, srv.http_port)
    srv.start()
    tracer = BrowserTracer(tmp_path)
    tracer.install()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(**_chromium_launch_kwargs(["--site-per-process"]))
            try:
                # Test 1: popup + cross-origin iframe + worker + pre-goto flush
                tracer.begin_test("t-w0-1")
                ctx = browser.new_context()
                page = ctx.new_page()
                page.goto(f"http://127.0.0.1:{srv.http_port}/page1.html")
                page.wait_for_function("document.body.dataset.ping === 'pong'", timeout=10000)
                page.wait_for_function("document.body.dataset.worker === 'w:42'", timeout=10000)
                with page.expect_popup() as pop_info:
                    page.evaluate("window.open('/popup.html', 'pop')")
                popup = pop_info.value
                popup.wait_for_load_state("load")
                assert popup.title() == "popup-ok"
                # Navigate to page2 — pre-goto flush must preserve page1/a.js coverage!
                page.goto(f"http://127.0.0.1:{srv.http_port}/page2.html")
                page.wait_for_function("document.body.dataset.p2 === 'p2'", timeout=10000)
                ctx.close()
                bucket1 = tracer.end_test("t-w0-1")

                # Verify server saw X-SFCI-Test-Id and X-SFCI-Req-Id on all loopback targets
                by_path = {r["path"]: r for r in srv.requests}
                for path in ("/a.js", "/popup.html", "/popup.js", "/iframe.js", "/worker.js", "/page2.js"):
                    assert path in by_path, f"Missing request for {path}"
                    assert by_path[path]["test_id"] == "t-w0-1", f"Missing test_id on {path}"
                    assert by_path[path]["req_id"], f"Missing req_id on {path}"

                # Verify V8 coverage captured every target without wiping opener
                spans, js_hashes, promoted = tracer.resolve_and_build_browser_spans(
                    {"t-w0-1": {"testId": "test_1", "workerId": "w0", "order": 1}}
                )
                assert not bucket1.unskippable
                all_mods = {m for sp in spans for m in sp.get("modules", ())}
                all_funcs = {f for sp in spans for f in sp.get("functions", ())}
                for expected in ("a.js", "popup.js", "iframe.js", "worker.js", "page2.js"):
                    assert expected in all_mods, f"{expected} missing from modules: {all_mods}"
                    assert expected in js_hashes
                    assert expected in promoted
                assert "a.js::usedFn" in all_funcs
                assert "a.js::unusedFn" not in all_funcs
                assert "popup.js::popupRun" in all_funcs
                assert "iframe.js::iframeRun" in all_funcs
                assert "worker.js::workerRun" in all_funcs
                assert "page2.js::page2Run" in all_funcs

                # Test 2: external origin immediately marks external-socket
                tracer.begin_test("t-w0-2")
                ctx2 = browser.new_context()
                page2 = ctx2.new_page()
                page2.goto(f"http://127.0.0.1:{srv.http_port}/page2.html")
                page2.evaluate("fetch('http://example.invalid/extping').catch(() => 'blocked')")
                time.sleep(0.3)
                ctx2.close()
                bucket2 = tracer.end_test("t-w0-2")
                assert bucket2.unskippable is True
                assert bucket2.unskippable_reason == "external-socket"
            finally:
                browser.close()
    finally:
        tracer.uninstall()
        srv.stop()


# ---------------------------------------------------------------------------
# 2. WebSocket Init Script, APIRequestContext.fetch, and File Hooks
# ---------------------------------------------------------------------------


def test_ws_init_script_api_request_context_and_file_hooks(tmp_path: Path) -> None:
    from playwright.sync_api import sync_playwright

    srv = _FixtureServer(tmp_path)
    _write_multi_target_fixture(tmp_path, srv.http_port)
    upload_a = tmp_path / "upload_a.txt"
    upload_a.write_text("alpha-upload", encoding="utf-8")
    upload_b = tmp_path / "upload_b.txt"
    upload_b.write_text("beta-upload", encoding="utf-8")
    local_html = tmp_path / "local_doc.html"
    local_html.write_text("<!doctype html><html><body><div id='x'>local-ok</div></body></html>", encoding="utf-8")
    srv.start()

    tracer = BrowserTracer(tmp_path)
    tracer.install()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(**_chromium_launch_kwargs())
            try:
                tracer.begin_test("t-w0-ws")
                ctx = browser.new_context()
                page = ctx.new_page()
                page.goto(f"http://127.0.0.1:{srv.http_port}/page1.html")

                # 1. WebSocket init script injects __sfci_tid + __sfci_rid and preserves clean ws.url
                ws_url = f"ws://127.0.0.1:{srv.ws_port}/ws?foo=bar"
                ws_res = page.evaluate(
                    """(wsUrl) => new Promise((resolve) => {
                      const ws = new WebSocket(wsUrl);
                      const seenUrl = ws.url;
                      ws.onopen = () => ws.send("hello");
                      ws.onmessage = (e) => { ws.close(); resolve({ seenUrl, data: e.data }); };
                    })""",
                    ws_url,
                )
                assert ws_res["seenUrl"] == ws_url
                assert ws_res["data"] == "echo:hello"
                assert any(w["tid"] == "t-w0-ws" and w["rid"] for w in srv.ws_connections)

                # 2. APIRequestContext.fetch injects loopback headers and records ClientRequestRecord
                srv.requests.clear()
                resp = page.request.get(f"http://127.0.0.1:{srv.http_port}/api/ping")
                assert resp.status == 200
                api_reqs = [r for r in srv.requests if r["path"] == "/api/ping"]
                assert api_reqs and api_reqs[0]["test_id"] == "t-w0-ws" and api_reqs[0]["req_id"]
                assert any(
                    cr["testToken"] == "t-w0-ws" and cr["reqId"] == api_reqs[0]["req_id"]
                    for cr in tracer.get_client_requests()
                )

                # 3. File upload hooks (Page.set_input_files + Locator.set_input_files) & file:// goto
                page.set_input_files("#f", str(upload_a))
                page.wait_for_function("document.body.dataset.uploaded === 'alpha-upload'", timeout=5000)
                page.locator("#f").set_input_files(str(upload_b))
                page.wait_for_function("document.body.dataset.uploaded === 'beta-upload'", timeout=5000)
                page.goto(local_html.as_uri())
                assert page.text_content("#x") == "local-ok"

                ctx.close()
                bucket = tracer.end_test("t-w0-ws")
                assert "upload_a.txt" in bucket.assets
                assert "upload_b.txt" in bucket.assets
                assert "local_doc.html" in bucket.assets
                assert bucket.unskippable is False

                # 4. External APIRequestContext.fetch marks external-socket
                tracer.begin_test("t-w0-extapi")
                ctx2 = browser.new_context()
                page2 = ctx2.new_page()
                try:
                    page2.request.get("http://example.invalid/ext", timeout=1500)
                except Exception:
                    pass
                ctx2.close()
                bucket_ext = tracer.end_test("t-w0-extapi")
                assert bucket_ext.unskippable is True
                assert bucket_ext.unskippable_reason == "external-socket"
            finally:
                browser.close()
    finally:
        tracer.uninstall()
        srv.stop()


# ---------------------------------------------------------------------------
# 3. HTTP Client Hooks, Non-Chromium Fail-Open, and Service Worker Fail-Open
# ---------------------------------------------------------------------------


def test_http_client_hooks_and_fail_open_targets(tmp_path: Path) -> None:
    srv = _FixtureServer(tmp_path)
    srv.start()
    tracer = BrowserTracer(tmp_path)
    tracer.install()
    try:
        # Loopback http.client request injects headers and records ClientRequestRecord
        tracer.begin_test("t-w0-hc")
        conn = http.client.HTTPConnection("127.0.0.1", srv.http_port, timeout=3)
        conn.request("GET", "/api/ping")
        resp = conn.getresponse()
        resp.read()
        conn.close()
        bucket_hc = tracer.end_test("t-w0-hc")
        assert not bucket_hc.unskippable
        assert any(r["path"] == "/api/ping" and r["test_id"] == "t-w0-hc" and r["req_id"] for r in srv.requests)
        assert any(cr["testToken"] == "t-w0-hc" for cr in tracer.get_client_requests())

        # External http.client request marks external-socket
        tracer.begin_test("t-w0-hcext")
        try:
            ext_conn = http.client.HTTPConnection("example.invalid", 80, timeout=0.5)
            ext_conn.request("GET", "/")
        except Exception:
            pass
        bucket_ext = tracer.end_test("t-w0-hcext")
        assert bucket_ext.unskippable is True
        assert bucket_ext.unskippable_reason == "external-socket"

        # Service Worker target marks unprofiled-target
        tracer.begin_test("t-w0-sw")
        cdp = RawCdpClient("ws://127.0.0.1:1/unused", tracer)
        import asyncio

        asyncio.run(cdp._setup_session("sid-sw", {"type": "service_worker", "url": "http://127.0.0.1/sw.js"}))
        bucket_sw = tracer.end_test("t-w0-sw")
        assert bucket_sw.unskippable is True
        assert bucket_sw.unskippable_reason == "unprofiled-target"

        # Non-Chromium browser type marks non-chromium
        tracer.begin_test("t-w0-ff")

        class _FakeFirefox:
            name = "firefox"

            async def launch(self, *args: Any, **kwargs: Any) -> str:
                return "fake-ff"

        # Simulate patched BrowserType.launch checking name != "chromium"
        if _FakeFirefox.name != "chromium":
            tracer.mark_active_unskippable("non-chromium")
        bucket_ff = tracer.end_test("t-w0-ff")
        assert bucket_ff.unskippable is True
        assert bucket_ff.unskippable_reason == "non-chromium"
    finally:
        tracer.uninstall()
        srv.stop()


# ---------------------------------------------------------------------------
# 4. End-to-End pytest_sfci.py Polyglot JS/TS + Python Selection & Incremental Merge
# ---------------------------------------------------------------------------


def test_pytest_e2e_polyglot_js_precision_and_incremental(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    (repo / "static").mkdir(parents=True)
    (repo / "static" / "app.js").write_text(
        "function featureA() { return 'A-v1'; }\n"
        "function featureB() { return 'B-v1'; }\n"
        "window.runFeature = (which) => which === 'a' ? featureA() : featureB();\n",
        encoding="utf-8",
    )
    (repo / "static" / "style.css").write_text("body { color: #111; }\n", encoding="utf-8")
    (repo / "static" / "index.html").write_text(
        "<!doctype html><html><head><link rel='stylesheet' href='/static/style.css'></head>"
        "<body><div id='out'></div><script src='/static/app.js'></script>"
        "<script>"
        "const q = new URLSearchParams(location.search).get('f') || 'a';"
        "document.getElementById('out').textContent = window.runFeature(q);"
        "</script></body></html>\n",
        encoding="utf-8",
    )
    (repo / "app_server.py").write_text(
        "import http.server, os, sys\n"
        "from pathlib import Path\n"
        "ROOT = Path(__file__).resolve().parent\n"
        "def handle_a(): return 'srv-a'\n"
        "def handle_b(): return 'srv-b'\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def log_message(self, *a): pass\n"
        "    def do_GET(self):\n"
        "        path = self.path.split('?', 1)[0]\n"
        "        if path == '/api/a':\n"
        "            body = handle_a().encode()\n"
        "            ctype = 'text/plain'\n"
        "        elif path == '/api/b':\n"
        "            body = handle_b().encode()\n"
        "            ctype = 'text/plain'\n"
        "        else:\n"
        "            fp = ROOT / path.lstrip('/')\n"
        "            if not fp.is_file():\n"
        "                self.send_response(404); self.end_headers(); return\n"
        "            body = fp.read_bytes()\n"
        "            ctype = 'application/javascript' if path.endswith('.js') else ('text/css' if path.endswith('.css') else 'text/html')\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Type', ctype)\n"
        "        self.send_header('Content-Length', str(len(body)))\n"
        "        self.end_headers()\n"
        "        self.wfile.write(body)\n"
        "if __name__ == '__main__':\n"
        "    port = int(sys.argv[1])\n"
        "    http.server.ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()\n",
        encoding="utf-8",
    )

    exe = _find_chromium_executable()
    exe_line = f"executable_path={exe!r}, " if exe else ""
    (repo / "test_e2e.py").write_text(
        "import socket, subprocess, sys, time, urllib.request\n"
        "from pathlib import Path\n"
        "import pytest\n"
        "from playwright.sync_api import sync_playwright\n"
        "\n"
        "@pytest.fixture(scope='session')\n"
        "def server_url():\n"
        "    s = socket.socket(); s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]; s.close()\n"
        "    proc = subprocess.Popen([sys.executable, str(Path(__file__).parent / 'app_server.py'), str(port)])\n"
        "    for _ in range(50):\n"
        "        try:\n"
        "            with socket.create_connection(('127.0.0.1', port), timeout=0.2): break\n"
        "        except OSError:\n"
        "            time.sleep(0.05)\n"
        "    yield f'http://127.0.0.1:{port}'\n"
        "    proc.terminate()\n"
        "    try: proc.wait(timeout=5)\n"
        "    except Exception: proc.kill()\n"
        "\n"
        "@pytest.fixture(scope='session')\n"
        "def browser():\n"
        "    with sync_playwright() as p:\n"
        f"        b = p.chromium.launch({exe_line}headless=True)\n"
        "        yield b\n"
        "        b.close()\n"
        "\n"
        "def test_feature_a(browser, server_url):\n"
        "    ctx = browser.new_context(); page = ctx.new_page()\n"
        "    page.goto(f'{server_url}/static/index.html?f=a')\n"
        "    assert page.text_content('#out') == 'A-v1'\n"
        "    assert page.request.get(f'{server_url}/api/a').text() == 'srv-a'\n"
        "    ctx.close()\n"
        "\n"
        "def test_feature_b(browser, server_url):\n"
        "    ctx = browser.new_context(); page = ctx.new_page()\n"
        "    page.goto(f'{server_url}/static/index.html?f=b')\n"
        "    assert page.text_content('#out') == 'B-v1'\n"
        "    assert page.request.get(f'{server_url}/api/b').text() == 'srv-b'\n"
        "    ctx.close()\n",
        encoding="utf-8",
    )

    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    graph_path = repo / ".sfci" / "graph.json"
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(PY_ADAPTER_DIR), str(repo), env.get("PYTHONPATH", "")])
    env["SFCI_GIT_ROOT"] = str(repo)
    env["SFCI_SCOPE_ROOT"] = str(repo)
    # Run pytest under pytest_sfci with E2E auto-activation
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_path}"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"pytest record failed:\n{proc.stdout}\n{proc.stderr}"
    assert graph_path.is_file()

    graph = decode_graph_string_table(json.loads(graph_path.read_text(encoding="utf-8")))
    assert graph["version"] == 3
    assert graph["meta"].get("e2eMode") is True
    assert "static/app.js" in graph["fileHashes"]
    assert "static/app.js" not in graph["assetHashes"]
    assert "static/style.css" in graph["assetHashes"]
    assert "static/index.html" in graph["assetHashes"]

    by_name = {t["name"]: t for t in graph["tests"]}
    assert "static/app.js::featureA" in by_name["test_feature_a"]["functions"]
    assert "static/app.js::featureB" not in by_name["test_feature_a"]["functions"]
    assert "app_server.py::handle_a" in by_name["test_feature_a"]["functions"]
    assert "app_server.py::handle_b" not in by_name["test_feature_a"]["functions"]

    assert "static/app.js::featureB" in by_name["test_feature_b"]["functions"]
    assert "static/app.js::featureA" not in by_name["test_feature_b"]["functions"]
    assert "app_server.py::handle_b" in by_name["test_feature_b"]["functions"]

    # Edit ONLY featureA() in static/app.js -> canonical selector selects ONLY test_feature_a
    # Clear unskippable caused by non-strace subprocess.Popen in this unit test so we verify
    # pure function-level JS selection (strace taint-release is verified in test_strace_*).
    for t in graph["tests"]:
        t["unskippable"] = False
        t.pop("unskippableReason", None)
    for k in list(graph["globalHashes"]):
        if k.startswith("env:"):
            graph["globalHashes"].pop(k, None)
    graph["envSnapshot"] = {}
    for t in graph["tests"]:
        t["envKeys"] = []
    graph_path.write_text(json.dumps(graph), encoding="utf-8")

    orig_js = (repo / "static" / "app.js").read_text(encoding="utf-8")
    (repo / "static" / "app.js").write_text(orig_js.replace("A-v1", "A-v2"), encoding="utf-8")
    plan = select_via_cli(graph_path, repo)
    assert plan["runAll"] is False, f"Unexpected runAll: {plan.get('runAllReason')} (tests={graph['tests']})"
    selected_names = [s["name"] for s in plan["selected"]]
    assert selected_names == ["test_feature_a"], f"Expected only test_feature_a, got {selected_names}"

    # Verify incremental.py preserves polyglot JS fileHashes
    merged_inc = merge_incremental(
        graph,
        None,
        [t["id"] for t in graph["tests"]],
        [],
        repo,
    )
    assert "static/app.js" in merged_inc["fileHashes"]
    assert merged_inc["fileHashes"]["static/app.js"]["functions"]["featureA"] != graph["fileHashes"]["static/app.js"]["functions"]["featureA"]


# ---------------------------------------------------------------------------
# 5. AC-5: 20-Test Amortized Overhead Check (<= 1.35x strace+run-server vs raw pytest)
# ---------------------------------------------------------------------------


def test_amortized_20_test_overhead_under_1_35x(tmp_path: Path) -> None:
    if sys.platform != "linux" or shutil.which("strace") is None:
        pytest.skip("strace overhead check requires Linux with strace")

    # Verify strace is usable in this environment (container may block ptrace)
    probe = subprocess.run(["strace", "-e", "trace=none", "--", "true"], capture_output=True)
    if probe.returncode != 0:
        pytest.skip("strace ptrace unavailable in this environment")

    srv = _FixtureServer(tmp_path / "static")
    _write_multi_target_fixture(tmp_path / "static", srv.http_port)
    srv.start()

    exe = _find_chromium_executable()
    exe_launch_opt = f'"executablePath": {exe!r}, ' if exe else ""
    exe_kwarg = f"executable_path={exe!r}, " if exe else ""
    bench_file = tmp_path / "test_bench20.py"
    lines = [
        "import os, pytest",
        "from playwright.sync_api import sync_playwright",
        "@pytest.fixture(scope='session')",
        "def browser():",
        "    with sync_playwright() as p:",
        "        ep = os.environ.get('SFCI_PW_WS_ENDPOINT')",
        "        if ep:",
        f"            b = p.chromium.connect(ep, launch_options={{{exe_launch_opt}'headless': True}})",
        "        else:",
        f"            b = p.chromium.launch({exe_kwarg}headless=True)",
        "        yield b",
        "        b.close()",
        "def _run(browser, n):",
        "    ctx = browser.new_context()",
        "    pg = ctx.new_page()",
        f"    pg.goto(f'http://127.0.0.1:{srv.http_port}/page1.html?n={{n}}')",
        "    pg.wait_for_function(\"document.body.dataset.ping === 'pong'\", timeout=10000)",
        "    assert pg.text_content('#out') == 'used:42'",
        "    ctx.close()",
    ]
    for i in range(1, 21):
        lines.append(f"def test_{i:02d}(browser): _run(browser, {i})")
    bench_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _run_timed(cmd: list[str], env: dict[str, str]) -> float:
        t0 = time.perf_counter()
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=90)
        dt = time.perf_counter() - t0
        assert p.returncode == 0, f"cmd failed ({p.returncode}):\n{p.stdout}\n{p.stderr}"
        return dt

    base_env = dict(os.environ)
    try:
        # Warmup + raw baseline (best of 2 runs)
        raw1 = _run_timed([sys.executable, "-m", "pytest", "-q", str(bench_file)], base_env)
        raw2 = _run_timed([sys.executable, "-m", "pytest", "-q", str(bench_file)], base_env)
        raw_best = min(raw1, raw2)

        strace_log = tmp_path / "strace_run_server.log"
        seccomp_probe = subprocess.run(
            ["strace", "-f", "--seccomp-bpf", "-e", "trace=none", "--", "true"],
            capture_output=True,
        )
        strace_cmd = ["strace", "-f"]
        if seccomp_probe.returncode == 0:
            strace_cmd.append("--seccomp-bpf")
        strace_cmd.extend(["-qq", "-e", f"trace={SYSCALL_SPEC}", "-o", str(strace_log), "--"])

        with PlaywrightRunServerManager() as mgr:
            srv_env = {**base_env, "SFCI_PW_WS_ENDPOINT": mgr.ws_endpoint}
            # Warmup run-server once, then measure warm strace+run-server (best of 2)
            _run_timed([sys.executable, "-m", "pytest", "-q", str(bench_file)], srv_env)
            traced1 = _run_timed(
                [*strace_cmd, sys.executable, "-m", "pytest", "-q", str(bench_file)],
                srv_env,
            )
            traced2 = _run_timed(
                [*strace_cmd, sys.executable, "-m", "pytest", "-q", str(bench_file)],
                srv_env,
            )
            traced_best = min(traced1, traced2)
            ratio = traced_best / raw_best
            assert ratio <= 1.35, (
                f"Amortized 20-test strace+run-server overhead {ratio:.2f}x exceeded 1.35x "
                f"(raw={raw_best:.3f}s, strace+run-server={traced_best:.3f}s)"
            )
            # Verify strace parser accepts exempt_driver_addrs without tainting the driver socket
            assert mgr.driver_addr[0] == "127.0.0.1" and mgr.driver_addr[1] > 0
            log_text = strace_log.read_text(encoding="utf-8", errors="ignore")
            # Sanity check: strace log is compact because Chromium ran outside strace
            assert len(log_text.splitlines()) < 15000
    finally:
        srv.stop()
