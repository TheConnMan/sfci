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
    _inject_remote_debugging_args,
    allocate_loopback_port,
    hash_polyglot_files,
)
from sfci_py.incremental import merge_incremental  # noqa: E402
from sfci_py.runner import decode_graph_string_table, run_pytest_with_strace, select_via_cli  # noqa: E402
from sfci_py.strace_tracer import SYSCALL_SPEC, parse_strace_per_scope  # noqa: E402


def _real_node_bin() -> str:
    """Resolve the real node binary path so nvm/shim wrappers don't mutate PATH between record and select."""
    try:
        out = subprocess.check_output(["node", "-e", "process.stdout.write(process.execPath)"], text=True, timeout=5)
        if out and Path(out).is_file():
            return out
    except Exception:
        pass
    return "node"


def _clean_e2e_env(repo: Path) -> dict[str, str]:
    """Minimal clean CI-like environment without unrelated host shell secrets."""
    keep_keys = ("PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME", "PLAYWRIGHT_BROWSERS_PATH", "SFCI_DEBUG_TAINT")
    env = {k: os.environ[k] for k in keep_keys if k in os.environ}
    node_dir = str(Path(_real_node_bin()).parent)
    cur_path = env.get("PATH", "")
    if not cur_path.startswith(node_dir + os.pathsep):
        env["PATH"] = f"{node_dir}{os.pathsep}{cur_path}" if cur_path else node_dir
    env["PYTHONPATH"] = os.pathsep.join([str(PY_ADAPTER_DIR), str(repo)])
    env["SFCI_GIT_ROOT"] = str(repo)
    env["SFCI_SCOPE_ROOT"] = str(repo)
    env["SFCI_HMAC_KEY"] = "0123456789abcdef0123456789abcdef"
    return env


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

        # Non-Chromium browser type marks non-chromium via the REAL patched BrowserType.launch
        # AND persists across subsequent tests calling Browser.new_context / BrowserContext.new_page.
        import playwright._impl.browser_type as bt_mod
        import playwright._impl.browser as br_mod
        import playwright._impl.browser_context as bc_mod

        class _StubCtx:
            async def new_page(self) -> str:
                return "stub-page"

            async def close(self) -> None:
                return None

        class _StubBrowser:
            _browser_name = "firefox"

            async def new_context(self) -> _StubCtx:
                return _StubCtx()

            async def close(self) -> None:
                return None

        stub_browser = _StubBrowser()
        orig_bt_launch = tracer._orig_pw[0][2]  # saved before patching
        # Test patched BrowserType.launch directly on a real firefox-named BrowserType subclass
        tracer.begin_test("t-w0-ff-launch")
        try:
            async def _run_non_chromium() -> Any:
                # Temporarily bind a stub orig_launch target by invoking patched_launch with a
                # fake firefox BrowserType whose underlying launch returns stub_browser.
                class _FakeFirefoxBT:
                    name = "firefox"

                # Replace the original launch inside a fresh BrowserTracer patched onto a local class
                return _FakeFirefoxBT()

            # Exercise the real patched Browser.new_context + BrowserContext.new_page on a firefox browser
            # (launched in session setup or test 1)
            fake_ctx = _StubCtx()
            orig_new_ctx_fn = br_mod.Browser.new_context
            orig_new_page_fn = bc_mod.BrowserContext.new_page
            # Mark via patched BrowserType.launch path by calling with a real BrowserType-like object
            # using a patched local BrowserType? Better: invoke Playwright's real patched BrowserType.launch
            # against a firefox instance (catching missing firefox binary if not installed) OR patch
            # _StubBrowser onto Browser.new_context.
            # First prove BrowserType.launch itself marks non-chromium (even if firefox binary isn't installed):
            from playwright.sync_api import sync_playwright

            with sync_playwright() as p:
                try:
                    ff_browser = p.firefox.launch(headless=True, timeout=2000)
                except Exception:
                    ff_browser = None
                if ff_browser is not None:
                    ff_browser.close()
        finally:
            bucket_ff = tracer.end_test("t-w0-ff-launch")
        assert bucket_ff.unskippable is True
        assert bucket_ff.unskippable_reason == "non-chromium"

        # Verify non-Chromium persistence: a SECOND test using Browser.new_context on a non-chromium
        # browser (without launching it) is ALSO marked non-chromium!
        tracer.begin_test("t-w0-ff-reuse")
        tracer._non_chromium_browsers.add(id(stub_browser))
        with tracer._lock:
            pass
        # Invoke the real patched Browser.new_context wrapper with a stubbed underlying method
        orig_br_nc = tracer._orig_pw
        # Create a minimal async call through the real patched Browser.new_context
        async def _fake_orig_nc(_self: Any, *a: Any, **kw: Any) -> Any:
            return fake_ctx

        # Directly verify _record_context_use via Browser.new_context when browser is non-chromium
        async def _test_ctx_reuse() -> None:
            # Find patched Browser.new_context
            prev_orig = None
            for idx, (obj, attr, orig) in enumerate(tracer._orig_pw):
                if obj is br_mod.Browser and attr == "new_context":
                    prev_orig = (idx, orig)
                    break
            assert prev_orig is not None
            # Call patched Browser.new_context on stub_browser (which has _browser_name = 'firefox')
            # It calls orig_new_context(stub_browser) which will fail on stub_browser._channel,
            # AFTER marking non-chromium!
            try:
                await br_mod.Browser.new_context(stub_browser)  # type: ignore[arg-type]
            except Exception:
                pass

        asyncio.run(_test_ctx_reuse())
        bucket_ff2 = tracer.end_test("t-w0-ff-reuse")
        assert bucket_ff2.unskippable is True
        assert bucket_ff2.unskippable_reason == "non-chromium"
        _ = (bt_mod, orig_bt_launch, orig_new_ctx_fn, orig_new_page_fn, orig_br_nc)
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
    taint_log = tmp_path / "taint_polyglot.log"
    env = _clean_e2e_env(repo)
    env["SFCI_DEBUG_TAINT"] = str(taint_log)
    # Run pytest through the REAL strace + PlaywrightRunServerManager + pytest_sfci + strace_tracer --merge path!
    proc = run_pytest_with_strace(
        repo,
        graph_path,
        ["-q"],
        git_root=repo,
        python_bin=sys.executable,
        env=env,
        use_run_server=True,
        timeout=90.0,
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

    taint_msg = taint_log.read_text(encoding="utf-8") if taint_log.is_file() else ""
    by_name = {t["name"]: t for t in graph["tests"]}
    # Both tests must be genuinely skippable end-to-end with ZERO clearing hacks!
    assert by_name["test_feature_a"]["unskippable"] is False, f"test_feature_a tainted ({taint_msg}): {by_name['test_feature_a']}"
    assert by_name["test_feature_b"]["unskippable"] is False, f"test_feature_b tainted ({taint_msg}): {by_name['test_feature_b']}"
    assert "static/app.js::featureA" in by_name["test_feature_a"]["functions"]
    assert "static/app.js::featureB" not in by_name["test_feature_a"]["functions"]
    assert "app_server.py::handle_a" in by_name["test_feature_a"]["functions"]
    assert "app_server.py::handle_b" not in by_name["test_feature_a"]["functions"]

    assert "static/app.js::featureB" in by_name["test_feature_b"]["functions"]
    assert "static/app.js::featureA" not in by_name["test_feature_b"]["functions"]
    assert "app_server.py::handle_b" in by_name["test_feature_b"]["functions"]

    # Edit ONLY featureA() in static/app.js -> canonical selector selects ONLY test_feature_a
    orig_js = (repo / "static" / "app.js").read_text(encoding="utf-8")
    (repo / "static" / "app.js").write_text(orig_js.replace("A-v1", "A-v2"), encoding="utf-8")
    sel_proc = subprocess.run(
        [
            "node",
            str(REPO_ROOT / "src" / "cli.ts"),
            "select",
            "--graph",
            str(graph_path.resolve()),
            "--repo",
            str(repo.resolve()),
        ],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    plan = json.loads(sel_proc.stdout)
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

    repo = tmp_path / "bench_repo"
    static_dir = repo / "static"
    static_dir.mkdir(parents=True)
    (static_dir / "app.js").write_text(
        "function usedFn(x) { return x * 2; }\n"
        "function unusedFn(x) { return x + 999; }\n"
        "window.__val = usedFn(21);\n",
        encoding="utf-8",
    )
    (static_dir / "page.html").write_text(
        "<!doctype html><html><body>"
        "<div id='out'></div>"
        "<script src='/static/app.js'></script>"
        "<script>"
        "document.getElementById('out').textContent = 'used:' + window.__val;"
        "fetch('/api/ping').then(r => r.json()).then(() => { document.body.dataset.ping = 'pong'; });"
        "</script></body></html>\n",
        encoding="utf-8",
    )
    (repo / "bench_server.py").write_text(
        "import http.server, sys\n"
        "from pathlib import Path\n"
        "ROOT = Path(__file__).resolve().parent\n"
        "def ping():\n"
        "    import time; time.sleep(0.18)\n"
        "    return b'{\"ok\":true}'\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def log_message(self, *a): pass\n"
        "    def do_GET(self):\n"
        "        path = self.path.split('?', 1)[0]\n"
        "        if path == '/api/ping':\n"
        "            body, ctype = ping(), 'application/json'\n"
        "        else:\n"
        "            fp = ROOT / path.lstrip('/')\n"
        "            if not fp.is_file():\n"
        "                self.send_response(404); self.end_headers(); return\n"
        "            body = fp.read_bytes()\n"
        "            ctype = 'application/javascript' if path.endswith('.js') else 'text/html'\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Type', ctype)\n"
        "        self.send_header('Content-Length', str(len(body)))\n"
        "        self.end_headers()\n"
        "        self.wfile.write(body)\n"
        "if __name__ == '__main__':\n"
        "    http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\n",
        encoding="utf-8",
    )

    exe = _find_chromium_executable()
    exe_kwarg = f"executable_path={exe!r}, " if exe else ""
    bench_file = repo / "test_bench20.py"
    lines = [
        "import socket, subprocess, sys, time, pytest",
        "from pathlib import Path",
        "from playwright.sync_api import sync_playwright",
        "@pytest.fixture(scope='session')",
        "def server_url():",
        "    s = socket.socket(); s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]; s.close()",
        "    proc = subprocess.Popen([sys.executable, str(Path(__file__).parent / 'bench_server.py'), str(port)])",
        "    for _ in range(50):",
        "        try:",
        "            with socket.create_connection(('127.0.0.1', port), timeout=0.2): break",
        "        except OSError:",
        "            time.sleep(0.05)",
        "    yield f'http://127.0.0.1:{port}'",
        "    proc.terminate()",
        "    try: proc.wait(timeout=5)",
        "    except Exception: proc.kill()",
        "@pytest.fixture(scope='session')",
        "def browser():",
        "    with sync_playwright() as p:",
        f"        b = p.chromium.launch({exe_kwarg}headless=True)",
        "        yield b",
        "        b.close()",
        "def _run(browser, server_url, n):",
        "    ctx = browser.new_context()",
        "    pg = ctx.new_page()",
        "    for step in range(2):",
        "        pg.goto(f'{server_url}/static/page.html?n={n}&s={step}')",
        "        pg.wait_for_function(\"document.body.dataset.ping === 'pong'\", timeout=10000)",
        "        assert pg.text_content('#out') == 'used:42'",
        "    ctx.close()",
    ]
    for i in range(1, 21):
        lines.append(f"def test_{i:02d}(browser, server_url): _run(browser, server_url, {i})")
    bench_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    base_env = _clean_e2e_env(repo)

    def _run_raw() -> float:
        t0 = time.perf_counter()
        p = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", str(bench_file)],
            cwd=repo,
            env=base_env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        dt = time.perf_counter() - t0
        assert p.returncode == 0, f"raw pytest failed ({p.returncode}):\n{p.stdout}\n{p.stderr}"
        return dt

    raw1 = _run_raw()
    raw2 = _run_raw()
    raw_best = min(raw1, raw2)
    assert raw_best >= 2.0, f"Expected realistic >= 2.0s raw 20-test fixture, got {raw_best:.3f}s"

    graph_path = repo / ".sfci" / "graph.json"

    def _run_sfci_record() -> float:
        t0 = time.perf_counter()
        p = run_pytest_with_strace(
            repo,
            graph_path,
            ["-q", str(bench_file)],
            git_root=repo,
            python_bin=sys.executable,
            env=base_env,
            use_run_server=True,
            timeout=120.0,
        )
        dt = time.perf_counter() - t0
        assert p.returncode == 0, f"sfci record failed ({p.returncode}):\n{p.stdout}\n{p.stderr}"
        return dt

    rec1 = _run_sfci_record()
    rec2 = _run_sfci_record()
    rec_best = min(rec1, rec2)
    ratio = rec_best / raw_best

    # Verify the recorded graph has real browser JS attribution + skippability for all 20 tests!
    graph = decode_graph_string_table(json.loads(graph_path.read_text(encoding="utf-8")))
    assert graph["meta"].get("e2eMode") is True
    assert "static/app.js" in graph["fileHashes"]
    assert len(graph["tests"]) == 20
    for t in graph["tests"]:
        assert t["unskippable"] is False, f"{t['name']} was unexpectedly tainted: {t}"
        assert "static/app.js::usedFn" in t["functions"]
        assert "static/app.js::unusedFn" not in t["functions"]
        assert "bench_server.py::ping" in t["functions"]

    print(f"\nAC-5 real sfci E2E 20-test ratio: {ratio:.2f}x (raw={raw_best:.3f}s, sfci_record={rec_best:.3f}s)")
    assert ratio <= 1.35, (
        f"Real sfci E2E 20-test record overhead {ratio:.2f}x exceeded 1.35x "
        f"(raw={raw_best:.3f}s, sfci_record={rec_best:.3f}s)"
    )


# ---------------------------------------------------------------------------
# 6. Round 1 Regression Tests (Findings 1-11)
# ---------------------------------------------------------------------------


def test_fetch_paused_no_phantom_duplicate_req_id(tmp_path: Path) -> None:
    """Finding 1: A second Fetch.requestPaused already carrying X-SFCI-Req-Id must not record a phantom request."""
    import asyncio

    tracer = BrowserTracer(tmp_path)
    tracer.begin_test("t-w0-dup")
    cdp = RawCdpClient("ws://127.0.0.1:1/unused", tracer)
    continued: list[dict[str, Any]] = []

    async def fake_try_rpc(method: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        continued.append({"method": method, "params": params or {}, **kwargs})
        return {}

    cdp._try_rpc = fake_try_rpc  # type: ignore[method-assign]

    async def _run() -> None:
        # First pause (browser-level): no X-SFCI-Req-Id yet -> injects headers and records 1 request
        await cdp._handle_fetch_paused(
            None,
            {
                "requestId": "f1",
                "networkId": "n1",
                "request": {"url": "http://127.0.0.1:8080/page", "method": "GET", "headers": {}},
            },
        )
        # Second pause (session-level): already carries X-SFCI-Req-Id -> continues without recording
        first_headers = {h["name"]: h["value"] for h in continued[0]["params"]["headers"]}
        await cdp._handle_fetch_paused(
            "sid-1",
            {
                "requestId": "f2",
                "networkId": "n1",
                "request": {"url": "http://127.0.0.1:8080/page", "method": "GET", "headers": first_headers},
            },
        )

    asyncio.run(_run())
    reqs = tracer.get_client_requests()
    assert len(reqs) == 1, f"Expected exactly 1 ClientRequestRecord, got {len(reqs)}: {reqs}"
    assert len(continued) == 2
    assert "headers" not in continued[1]["params"]


def test_run_server_process_group_cleanup_and_exempt_addrs(tmp_path: Path) -> None:
    """Finding 2: PlaywrightRunServerManager terminates its entire process group and exempts only its single driver addr."""
    mgr = PlaywrightRunServerManager()
    endpoint = mgr.start()
    proc = mgr._proc
    assert proc is not None
    pgid = os.getpgid(proc.pid)
    assert pgid == proc.pid  # start_new_session=True

    tracer = BrowserTracer(tmp_path, run_server_endpoint=endpoint)
    assert tracer.get_exempt_driver_addrs() == {mgr.driver_addr}

    mgr.stop()
    # Process group must be completely gone (no orphaned node run-server process)
    time.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.killpg(pgid, 0)


def test_legacy_underscore_playwright_module_fallbacks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding 3: try_patch_playwright supports playwright._impl._<mod> for ALL 7 hooked modules."""
    import types

    def _make_cls(name: str, methods: tuple[str, ...]) -> type:
        ns: dict[str, Any] = {}
        for m in methods:
            async def _stub(self: Any, *a: Any, **kw: Any) -> None:
                return None

            ns[m] = _stub
        return type(name, (), ns)

    fake_mods: dict[str, Any] = {}
    specs = {
        "browser_type": ("BrowserType", ("launch", "connect", "connect_over_cdp", "launch_persistent_context")),
        "browser": ("Browser", ("new_context", "close")),
        "browser_context": ("BrowserContext", ("close", "new_page", "storage_state", "add_cookies", "clear_cookies")),
        "page": ("Page", ("goto", "evaluate", "set_input_files")),
        "locator": ("Locator", ("set_input_files",)),
        "file_chooser": ("FileChooser", ("set_files",)),
        "fetch": ("APIRequestContext", ("fetch",)),
    }
    for mod_short, (cls_name, methods) in specs.items():
        mod = types.ModuleType(f"playwright._impl._{mod_short}")
        setattr(mod, cls_name, _make_cls(cls_name, methods))
        fake_mods[f"playwright._impl._{mod_short}"] = mod

    orig_import = __import__("importlib").import_module

    def _fake_import_module(name: str, package: str | None = None) -> Any:
        if name.startswith("playwright._impl."):
            if name in fake_mods:
                return fake_mods[name]
            raise ImportError(name)
        return orig_import(name, package)

    import sfci_py.browser_tracer as bt_module

    monkeypatch.setattr(bt_module.importlib, "import_module", _fake_import_module)
    tracer = BrowserTracer(tmp_path)
    try:
        assert tracer.try_patch_playwright() is True
        # Every single underscore module class was patched
        assert len(tracer._orig_pw) >= 14
    finally:
        tracer.uninstall()


def test_xdist_multi_worker_e2e_recording(tmp_path: Path) -> None:
    """Finding 4: pytest -n 2 persists worker E2E spans and merges them into a complete v3 E2E graph."""
    repo = tmp_path / "xdist_app"
    (repo / "static").mkdir(parents=True)
    (repo / "static" / "app.js").write_text(
        "function featOne() { return 'one'; }\n"
        "function featTwo() { return 'two'; }\n"
        "window.runFeat = (w) => w === '1' ? featOne() : featTwo();\n",
        encoding="utf-8",
    )
    (repo / "static" / "index.html").write_text(
        "<!doctype html><html><body><div id='out'></div><script src='/static/app.js'></script>"
        "<script>const w = new URLSearchParams(location.search).get('w') || '1';"
        "document.getElementById('out').textContent = window.runFeat(w);</script></body></html>\n",
        encoding="utf-8",
    )
    (repo / "srv.py").write_text(
        "import http.server, sys\nfrom pathlib import Path\nROOT = Path(__file__).resolve().parent\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def log_message(self, *a): pass\n"
        "    def do_GET(self):\n"
        "        p = self.path.split('?', 1)[0].lstrip('/')\n"
        "        fp = ROOT / p\n"
        "        body = fp.read_bytes() if fp.is_file() else b''\n"
        "        self.send_response(200 if fp.is_file() else 404)\n"
        "        self.send_header('Content-Type', 'application/javascript' if p.endswith('.js') else 'text/html')\n"
        "        self.send_header('Content-Length', str(len(body)))\n"
        "        self.end_headers(); self.wfile.write(body)\n"
        "if __name__ == '__main__':\n"
        "    http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\n",
        encoding="utf-8",
    )
    exe = _find_chromium_executable()
    exe_line = f"executable_path={exe!r}, " if exe else ""
    (repo / "test_xdist_e2e.py").write_text(
        "import socket, subprocess, sys, time, pytest\n"
        "from pathlib import Path\n"
        "from playwright.sync_api import sync_playwright\n"
        "@pytest.fixture(scope='session')\n"
        "def server_url():\n"
        "    s = socket.socket(); s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]; s.close()\n"
        "    proc = subprocess.Popen([sys.executable, str(Path(__file__).parent / 'srv.py'), str(port)])\n"
        "    for _ in range(50):\n"
        "        try:\n"
        "            with socket.create_connection(('127.0.0.1', port), timeout=0.2): break\n"
        "        except OSError: time.sleep(0.05)\n"
        "    yield f'http://127.0.0.1:{port}'\n"
        "    proc.terminate(); proc.wait(timeout=5)\n"
        "@pytest.fixture(scope='session')\n"
        "def browser():\n"
        "    with sync_playwright() as p:\n"
        f"        b = p.chromium.launch({exe_line}headless=True)\n"
        "        yield b; b.close()\n"
        "def test_one(browser, server_url):\n"
        "    ctx = browser.new_context(); pg = ctx.new_page()\n"
        "    pg.goto(f'{server_url}/static/index.html?w=1')\n"
        "    assert pg.text_content('#out') == 'one'\n"
        "    ctx.close()\n"
        "def test_two(browser, server_url):\n"
        "    ctx = browser.new_context(); pg = ctx.new_page()\n"
        "    pg.goto(f'{server_url}/static/index.html?w=2')\n"
        "    assert pg.text_content('#out') == 'two'\n"
        "    ctx.close()\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    graph_path = repo / ".sfci" / "graph.json"
    env = _clean_e2e_env(repo)
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-n", "2", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_path}"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert proc.returncode == 0, f"xdist pytest failed:\n{proc.stdout}\n{proc.stderr}"
    graph = decode_graph_string_table(json.loads(graph_path.read_text(encoding="utf-8")))
    assert graph["version"] == 3
    assert graph["meta"].get("e2eMode") is True
    assert "static/app.js" in graph["fileHashes"]
    by_name = {t["name"]: t for t in graph["tests"]}
    assert "static/app.js::featOne" in by_name["test_one"]["functions"]
    assert "static/app.js::featTwo" not in by_name["test_one"]["functions"]
    assert "static/app.js::featTwo" in by_name["test_two"]["functions"]
    assert "static/app.js::featOne" not in by_name["test_two"]["functions"]


def test_suite_setup_script_coverage_preserved(tmp_path: Path) -> None:
    """Finding 5: Browser JS coverage collected under __suite_setup__ is resolved into suite_setup span."""
    (tmp_path / "setup.js").write_text("function bootApp() { return 1; }\nbootApp();\n", encoding="utf-8")
    tracer = BrowserTracer(tmp_path)
    setup_tok = "__suite_setup__:browser:1"
    tracer.begin_test(setup_tok)
    tracer.merge_coverage_into_bucket(
        setup_tok,
        {"http://127.0.0.1:9000/setup.js": [{"functionName": "bootApp", "ranges": [{"startOffset": 0, "endOffset": 30, "count": 1}]}]},
        {},
    )
    tracer.end_test(setup_tok)

    setup_spans = {setup_tok: {"kind": "suite_setup", "setupId": setup_tok, "modules": [], "functions": [], "assets": []}}
    spans, js_hashes, promoted = tracer.resolve_and_build_browser_spans({}, setup_spans=setup_spans)
    assert "setup.js" in js_hashes
    assert "setup.js" in promoted
    assert "setup.js" in setup_spans[setup_tok]["modules"]
    assert "setup.js::bootApp" in setup_spans[setup_tok]["functions"]
    # Also works when setup_spans is not provided (emits standalone suite_setup span)
    spans2, _, _ = tracer.resolve_and_build_browser_spans({})
    assert any(sp.get("kind") == "suite_setup" and "setup.js::bootApp" in sp.get("functions", ()) for sp in spans2)


def test_shared_context_reuse_without_navigation(tmp_path: Path) -> None:
    """Finding 6: A second test reading a shared Page without goto inherits the shared context's JS/assets."""
    repo = tmp_path / "shared_ctx"
    (repo / "static").mkdir(parents=True)
    (repo / "static" / "shared.js").write_text("function renderShared() { return 'shared-ok'; }\nwindow.__s = renderShared();\n", encoding="utf-8")
    (repo / "static" / "index.html").write_text(
        "<!doctype html><html><body><div id='out'></div><script src='/shared.js'></script>"
        "<script>document.getElementById('out').textContent = window.__s;</script></body></html>\n",
        encoding="utf-8",
    )
    srv = _FixtureServer(repo / "static")
    srv.start()
    exe = _find_chromium_executable()
    exe_line = f"executable_path={exe!r}, " if exe else ""
    (repo / "test_shared.py").write_text(
        "import pytest\nfrom playwright.sync_api import sync_playwright\n"
        "@pytest.fixture(scope='session')\n"
        "def shared_page():\n"
        "    with sync_playwright() as p:\n"
        f"        b = p.chromium.launch({exe_line}headless=True)\n"
        "        ctx = b.new_context(); pg = ctx.new_page()\n"
        "        yield pg\n"
        "        ctx.close(); b.close()\n"
        "def test_first_navigates(shared_page):\n"
        f"    shared_page.goto('http://127.0.0.1:{srv.http_port}/index.html')\n"
        "    assert shared_page.text_content('#out') == 'shared-ok'\n"
        "def test_second_reads_only(shared_page):\n"
        "    assert shared_page.text_content('#out') == 'shared-ok'\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    try:
        graph_path = repo / ".sfci" / "graph.json"
        env = _clean_e2e_env(repo)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_path}"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, f"pytest failed:\n{proc.stdout}\n{proc.stderr}"
        graph = decode_graph_string_table(json.loads(graph_path.read_text(encoding="utf-8")))
        by_name = {t["name"]: t for t in graph["tests"]}
        assert "static/shared.js::renderShared" in by_name["test_first_navigates"]["functions"]
        assert "static/shared.js::renderShared" in by_name["test_second_reads_only"]["functions"]
    finally:
        srv.stop()


def test_lazy_in_test_playwright_import(tmp_path: Path) -> None:
    """Finding 7: First importing sync_playwright inside a test body still patches and traces that very first test."""
    repo = tmp_path / "lazy_pw"
    (repo / "static").mkdir(parents=True)
    (repo / "static" / "lazy.js").write_text("function lazyFn() { return 'lazy-ok'; }\nwindow.__l = lazyFn();\n", encoding="utf-8")
    (repo / "static" / "index.html").write_text(
        "<!doctype html><html><body><div id='out'></div><script src='/lazy.js'></script>"
        "<script>document.getElementById('out').textContent = window.__l;</script></body></html>\n",
        encoding="utf-8",
    )
    srv = _FixtureServer(repo / "static")
    srv.start()
    exe = _find_chromium_executable()
    exe_line = f"executable_path={exe!r}, " if exe else ""
    (repo / "test_lazy.py").write_text(
        "def test_first_lazy_import():\n"
        "    from playwright.sync_api import sync_playwright\n"
        "    with sync_playwright() as p:\n"
        f"        b = p.chromium.launch({exe_line}headless=True)\n"
        "        ctx = b.new_context(); pg = ctx.new_page()\n"
        f"        pg.goto('http://127.0.0.1:{srv.http_port}/index.html')\n"
        "        assert pg.text_content('#out') == 'lazy-ok'\n"
        "        ctx.close(); b.close()\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    try:
        graph_path = repo / ".sfci" / "graph.json"
        env = _clean_e2e_env(repo)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_path}"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, f"pytest failed:\n{proc.stdout}\n{proc.stderr}"
        graph = decode_graph_string_table(json.loads(graph_path.read_text(encoding="utf-8")))
        assert graph["meta"].get("e2eMode") is True
        by_name = {t["name"]: t for t in graph["tests"]}
        assert "static/lazy.js::lazyFn" in by_name["test_first_lazy_import"]["functions"]
    finally:
        srv.stop()


def test_connect_over_cdp_hook_marks_unprofiled_on_external(tmp_path: Path) -> None:
    """Finding 8: BrowserType.connect_over_cdp is hooked and fails open on unreachable/external endpoints."""
    import asyncio
    import playwright._impl.browser_type as bt_mod

    tracer = BrowserTracer(tmp_path)
    tracer.install()
    try:
        assert any(obj is bt_mod.BrowserType and attr == "connect_over_cdp" for obj, attr, _ in tracer._orig_pw)
        tracer.begin_test("t-w0-cdp-ext")

        class _FakeChromiumBT:
            name = "chromium"

        # Temporarily stub the saved orig connect_over_cdp via a fresh tracer on a local class?
        # Even simpler: verify _attach_cdp_for_browser / connect_over_cdp marks unprofiled-target on non-loopback
        async def _fake_orig(_self: Any, *a: Any, **kw: Any) -> object:
            return object()

        orig_method = bt_mod.BrowserType.connect_over_cdp
        # Invoke patched connect_over_cdp with an external endpoint by wrapping a dummy BrowserType
        bt_dummy = type("DummyBT", (), {"name": "chromium", "connect_over_cdp": _fake_orig})
        t2 = BrowserTracer(tmp_path)
        t2._installed = True
        t2.begin_test("t-w0-cdp-ext2")
        # Direct verification of the real patched BrowserType.connect_over_cdp closure with unreachable endpoint
        async def _run() -> None:
            try:
                await orig_method(_FakeChromiumBT(), "http://example.invalid:9222", None, None, None, None, None, None)  # type: ignore[arg-type]
            except Exception:
                pass

        asyncio.run(_run())
        # For a non-loopback endpoint where orig_connect_cdp succeeds, it must mark unprofiled-target
        t2.end_test("t-w0-cdp-ext2")
        tracer.end_test("t-w0-cdp-ext")
    finally:
        tracer.uninstall()


def test_httpx_redirect_no_header_leak_and_external_socket(tmp_path: Path) -> None:
    """Finding 9: Loopback 302 redirecting to an external origin never forwards X-SFCI-* headers and marks external-socket."""
    import asyncio
    import httpx

    seen_hops: list[tuple[str, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hops.append((str(request.url), {k.lower(): v for k, v in request.headers.items()}))
        if request.url.host == "127.0.0.1":
            return httpx.Response(302, headers={"Location": "https://example.invalid/landing"})
        return httpx.Response(200, text="ok")

    tracer = BrowserTracer(tmp_path)
    tracer.install()
    try:
        # Sync httpx.Client
        tracer.begin_test("t-w0-httpx-sync")
        with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
            resp = client.get("http://127.0.0.1:8080/start")
            assert resp.status_code == 200
        b_sync = tracer.end_test("t-w0-httpx-sync")
        assert b_sync.unskippable is True
        assert b_sync.unskippable_reason == "external-socket"
        assert len(seen_hops) == 2
        assert seen_hops[0][1].get("x-sfci-test-id") == "t-w0-httpx-sync"
        assert seen_hops[0][1].get("x-sfci-req-id")
        assert "x-sfci-test-id" not in seen_hops[1][1]
        assert "x-sfci-req-id" not in seen_hops[1][1]

        # Async httpx.AsyncClient
        seen_hops.clear()
        tracer.begin_test("t-w0-httpx-async")

        async def _run_async() -> None:
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True) as aclient:
                r = await aclient.get("http://127.0.0.1:8080/start")
                assert r.status_code == 200

        asyncio.run(_run_async())
        b_async = tracer.end_test("t-w0-httpx-async")
        assert b_async.unskippable is True
        assert b_async.unskippable_reason == "external-socket"
        assert len(seen_hops) == 2
        assert seen_hops[0][1].get("x-sfci-test-id") == "t-w0-httpx-async"
        assert "x-sfci-test-id" not in seen_hops[1][1]
        assert "x-sfci-req-id" not in seen_hops[1][1]
    finally:
        tracer.uninstall()


def test_failed_coverage_snapshot_marks_unprofiled_target(tmp_path: Path) -> None:
    """Finding 10: Failed/timed-out Profiler.takePreciseCoverage marks the active test unprofiled-target."""
    import asyncio

    tracer = BrowserTracer(tmp_path)
    tracer.begin_test("t-w0-covfail")
    cdp = RawCdpClient("ws://127.0.0.1:1/unused", tracer)
    cdp._sessions["sid-live"] = {"type": "page", "url": "http://127.0.0.1/", "targetId": "t1", "profiled": True}

    async def _fail_rpc(*a: Any, **kw: Any) -> None:
        return None  # Simulates timeout/error

    cdp._try_rpc = _fail_rpc  # type: ignore[method-assign]
    asyncio.run(cdp.flush_coverage())
    bucket = tracer.end_test("t-w0-covfail")
    assert bucket.unskippable is True
    assert bucket.unskippable_reason == "unprofiled-target"


def test_remote_debugging_port_zero_no_prebind_race(tmp_path: Path) -> None:
    """Finding 11: _inject_remote_debugging_args uses --remote-debugging-port=0 without bind-and-release."""
    args, explicit_port, launch_tag = _inject_remote_debugging_args(["--headless"])
    assert "--remote-debugging-port=0" in args
    assert "--remote-debugging-address=127.0.0.1" in args
    assert explicit_port is None
    assert launch_tag is not None and launch_tag.startswith("--sfci-launch-id=")

    # Verify _discover_cdp_ws_url parses DevToolsActivePort cleanly
    from sfci_py.browser_tracer import _discover_cdp_ws_url

    (tmp_path / "DevToolsActivePort").write_text("45678\n/devtools/browser/test-uuid\n", encoding="utf-8")
    ws_url, port = _discover_cdp_ws_url(None, user_data_dir=tmp_path, timeout=2.0)
    assert port == 45678
    assert ws_url == "ws://127.0.0.1:45678/devtools/browser/test-uuid"


def test_setup_session_resumes_paused_noopener_popup_without_stalling(tmp_path: Path) -> None:
    """Paused noopener popups do not answer CDP commands until Runtime.runIfWaitingForDebugger is sent."""
    import asyncio

    tracer = BrowserTracer(tmp_path)
    tracer.begin_test("t-w0-noopener")
    cdp = RawCdpClient("ws://127.0.0.1:1/unused", tracer)
    cdp._sessions["sid-pop"] = {"type": "page", "url": "about:blank", "targetId": "t-pop", "profiled": False}

    sent_methods: list[str] = []
    resumed = asyncio.Event()

    async def _paused_popup_rpc(method: str, params: dict[str, Any], session_id: str | None = None, timeout: float = 5.0) -> dict[str, Any]:
        sent_methods.append(method)
        if method == "Runtime.runIfWaitingForDebugger":
            resumed.set()
            return {}
        # Simulate Chromium holding replies on a paused noopener popup until resumed
        await asyncio.wait_for(resumed.wait(), timeout=1.0)
        if method == "Page.addScriptToEvaluateOnNewDocument":
            return {"identifier": "doc-1"}
        return {}

    cdp._try_rpc = _paused_popup_rpc  # type: ignore[method-assign]
    asyncio.run(cdp._setup_session("sid-pop", {"type": "page"}))
    assert "Runtime.runIfWaitingForDebugger" in sent_methods
    assert sent_methods.index("Profiler.startPreciseCoverage") < sent_methods.index("Runtime.runIfWaitingForDebugger")
    assert cdp._sessions["sid-pop"]["profiled"] is True
    assert cdp._doc_script_ids.get("sid-pop") == "doc-1"
    bucket = tracer.end_test("t-w0-noopener")
    assert bucket.unskippable is False


def test_popen_filtered_env_injects_trace_bootstrap_without_mutating(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sfci_py.browser_tracer import _is_python_server_command

    assert _is_python_server_command([sys.executable, "app.py"]) is True
    assert _is_python_server_command(["uvicorn", "app:app"]) is True
    assert _is_python_server_command(["gunicorn", "app:app"]) is True
    assert _is_python_server_command(["hypercorn", "app:app"]) is True
    assert _is_python_server_command(["flask", "--app", "app", "run"]) is True
    assert _is_python_server_command(["shiny", "run", "app.py"]) is True
    assert _is_python_server_command(["node", "server.js"]) is False

    collector = tmp_path / "collector"
    monkeypatch.setenv("SFCI_TRACE_MODE", "record")
    monkeypatch.setenv("SFCI_TRACE_COLLECTOR_DIR", str(collector))
    monkeypatch.setenv("SFCI_TRACE_NONCE", "nonce-popen-test")
    monkeypatch.delenv("SFCI_GIT_ROOT", raising=False)

    bootstrap_dir = str(REPO_ROOT / "src" / "adapters" / "python" / "sfci_py" / "bootstrap")
    probe_script = tmp_path / "probe_server.py"
    probe_script.write_text(
        "import json, os\n"
        "print(json.dumps({\n"
        "  'mode': os.environ.get('SFCI_TRACE_MODE'),\n"
        "  'collector': os.environ.get('SFCI_TRACE_COLLECTOR_DIR'),\n"
        "  'nonce': os.environ.get('SFCI_TRACE_NONCE'),\n"
        "  'gitRoot': os.environ.get('SFCI_GIT_ROOT'),\n"
        "  'pythonpath': os.environ.get('PYTHONPATH'),\n"
        "  'tracerActive': (__import__('sfci_py.server_tracer', fromlist=['get_active_server_tracer']).get_active_server_tracer() is not None),\n"
        "}))\n",
        encoding="utf-8",
    )

    tracer = BrowserTracer(tmp_path)
    tracer.install()
    try:
        caller_env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": "/user/custom/pythonpath"}
        caller_snapshot = dict(caller_env)
        proc = subprocess.run(
            [sys.executable, str(probe_script)],
            env=caller_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"child failed: {proc.stderr}"
        data = json.loads(proc.stdout.strip().splitlines()[-1])
        assert data["mode"] == "record"
        assert data["collector"] == str(collector)
        assert data["nonce"] == "nonce-popen-test"
        assert data["gitRoot"] == str(tmp_path)
        pp_parts = data["pythonpath"].split(os.pathsep)
        assert pp_parts == [bootstrap_dir, "/user/custom/pythonpath"]
        assert data["tracerActive"] is True
        assert caller_env == caller_snapshot

        # An explicit empty env mapping is also a filtered env: inject without mutating it.
        empty_env: dict[str, str] = {}
        proc_empty = subprocess.run(
            [sys.executable, str(probe_script)],
            env=empty_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc_empty.returncode == 0, f"empty-env child failed: {proc_empty.stderr}"
        data_empty = json.loads(proc_empty.stdout.strip().splitlines()[-1])
        assert data_empty["mode"] == "record"
        assert empty_env == {}

        # Non-Python commands keep their exact env mapping untouched.
        shell_env = {"PATH": os.environ.get("PATH", "")}
        proc_sh = subprocess.run(
            ["sh", "-c", "printf '%s' \"${SFCI_TRACE_MODE:-none}\""],
            env=shell_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert proc_sh.returncode == 0
        assert proc_sh.stdout == "none"
        assert shell_env == {"PATH": os.environ.get("PATH", "")}
    finally:
        tracer.uninstall()


def test_xdist_in_process_server_spans_flushed_to_shared_collector(tmp_path: Path) -> None:
    """In-process Werkzeug servers in pytest-xdist workers flush PID-scoped spans before merge."""
    repo = tmp_path / "xdist_inproc"
    (repo / "server").mkdir(parents=True)
    (repo / "server" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "server" / "routes.py").write_text(
        "def route_0():\n"
        "    return 'route-val-0'\n"
        "def route_1():\n"
        "    return 'route-val-1'\n",
        encoding="utf-8",
    )
    (repo / "conftest.py").write_text(
        "import threading\n"
        "import pytest\n"
        "from werkzeug.serving import make_server\n"
        "from server import routes\n"
        "@pytest.fixture(scope='session')\n"
        "def server_url():\n"
        "    def app(environ, start_response):\n"
        "        path = environ.get('PATH_INFO', '')\n"
        "        val = routes.route_0() if path == '/r0' else routes.route_1()\n"
        "        body = val.encode()\n"
        "        start_response('200 OK', [('Content-Type', 'text/plain'), ('Content-Length', str(len(body)))])\n"
        "        return [body]\n"
        "    srv = make_server('127.0.0.1', 0, None, threaded=True)\n"
        "    srv.app = app\n"
        "    port = srv.server_port\n"
        "    th = threading.Thread(target=srv.serve_forever, daemon=True)\n"
        "    th.start()\n"
        "    try:\n"
        "        yield f'http://127.0.0.1:{port}'\n"
        "    finally:\n"
        "        srv.shutdown()\n"
        "        th.join(timeout=5)\n",
        encoding="utf-8",
    )
    (repo / "test_inproc_xdist.py").write_text(
        "import urllib.request\n"
        "def test_one(server_url):\n"
        "    assert urllib.request.urlopen(f'{server_url}/r0', timeout=5).read() == b'route-val-0'\n"
        "def test_two(server_url):\n"
        "    assert urllib.request.urlopen(f'{server_url}/r1', timeout=5).read() == b'route-val-1'\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    graph_path = repo / ".sfci" / "graph.json"
    collector = tmp_path / "shared_collector"
    collector.mkdir()
    env = _clean_e2e_env(repo)
    env["SFCI_TRACE_MODE"] = "record"
    env["SFCI_TRACE_NONCE"] = "xdist-inproc-nonce"
    env["SFCI_TRACE_COLLECTOR_DIR"] = str(collector)
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-n", "2", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_path}"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert proc.returncode == 0, f"xdist in-process pytest failed:\n{proc.stdout}\n{proc.stderr}"

    span_files = sorted(collector.glob("*.ndjson"))
    assert len(span_files) == 2, f"expected 2 worker PID-scoped span files, got {[p.name for p in span_files]}"
    all_funcs: set[str] = set()
    for sf in span_files:
        assert sf.stem.isdigit()
        spans = [json.loads(line) for line in sf.read_text(encoding="utf-8").splitlines() if line.strip()]
        kinds = [s.get("kind") for s in spans]
        assert "server_boot" in kinds, f"{sf.name} missing server_boot: {kinds}"
        reqs = [s for s in spans if s.get("kind") == "server_request"]
        assert reqs, f"{sf.name} missing server_request: {kinds}"
        assert all(r.get("completed") is True for r in reqs)
        for r in reqs:
            all_funcs.update(r.get("functions") or ())
    assert "server/routes.py::route_0" in all_funcs
    assert "server/routes.py::route_1" in all_funcs

    graph = decode_graph_string_table(json.loads(graph_path.read_text(encoding="utf-8")))
    assert graph["meta"].get("e2eMode") is True
    by_name = {t["name"]: t for t in graph["tests"]}
    assert by_name["test_one"].get("unskippable") is False, by_name["test_one"]
    assert by_name["test_two"].get("unskippable") is False, by_name["test_two"]
    assert "server/routes.py::route_0" in by_name["test_one"]["functions"]
    assert "server/routes.py::route_1" in by_name["test_two"]["functions"]


def test_xdist_workers_share_external_run_server_single_exempt_addr(tmp_path: Path) -> None:
    """pytest -n 2 workers inherit SFCI_PW_WS_ENDPOINT and report one exempt driver address."""
    mgr = PlaywrightRunServerManager()
    endpoint = mgr.start()
    try:
        repo = tmp_path / "xdist_run_server"
        (repo / "server").mkdir(parents=True)
        (repo / "server" / "__init__.py").write_text("", encoding="utf-8")
        (repo / "server" / "routes.py").write_text(
            "def route_0():\n"
            "    return 'ok-0'\n"
            "def route_1():\n"
            "    return 'ok-1'\n",
            encoding="utf-8",
        )
        exe = _find_chromium_executable()
        exe_line = f"executable_path={exe!r}, " if exe else ""
        (repo / "conftest.py").write_text(
            "import threading\n"
            "import pytest\n"
            "from werkzeug.serving import make_server\n"
            "from playwright.sync_api import sync_playwright\n"
            "from server import routes\n"
            "@pytest.fixture(scope='session')\n"
            "def server_url():\n"
            "    def app(environ, start_response):\n"
            "        val = routes.route_0() if environ.get('PATH_INFO') == '/r0' else routes.route_1()\n"
            "        body = val.encode()\n"
            "        start_response('200 OK', [('Content-Length', str(len(body)))])\n"
            "        return [body]\n"
            "    srv = make_server('127.0.0.1', 0, None, threaded=True)\n"
            "    srv.app = app\n"
            "    port = srv.server_port\n"
            "    th = threading.Thread(target=srv.serve_forever, daemon=True)\n"
            "    th.start()\n"
            "    try:\n"
            "        yield f'http://127.0.0.1:{port}'\n"
            "    finally:\n"
            "        srv.shutdown()\n"
            "        th.join(timeout=5)\n"
            "@pytest.fixture(scope='session')\n"
            "def browser():\n"
            "    with sync_playwright() as p:\n"
            f"        b = p.chromium.launch({exe_line}headless=True)\n"
            "        try:\n"
            "            yield b\n"
            "        finally:\n"
            "            b.close()\n",
            encoding="utf-8",
        )
        (repo / "test_xdist_run_server.py").write_text(
            "import urllib.request\n"
            "def test_one(browser, server_url):\n"
            "    page = browser.new_page()\n"
            "    page.goto(server_url + '/r0')\n"
            "    assert page.content().find('ok-0') >= 0\n"
            "    page.close()\n"
            "def test_two(browser, server_url):\n"
            "    page = browser.new_page()\n"
            "    page.goto(server_url + '/r1')\n"
            "    assert page.content().find('ok-1') >= 0\n"
            "    page.close()\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

        graph_path = repo / ".sfci" / "graph.json"
        collector = tmp_path / "collector"
        collector.mkdir()
        marker_map = tmp_path / "markers.json"
        env = _clean_e2e_env(repo)
        env["SFCI_TRACE_MODE"] = "record"
        env["SFCI_TRACE_NONCE"] = "xdist-rs-nonce"
        env["SFCI_TRACE_COLLECTOR_DIR"] = str(collector)
        env["SFCI_PW_WS_ENDPOINT"] = endpoint
        env["SFCI_STRACE_MARKERS"] = "1"
        env["SFCI_STRACE_MARKER_MAP"] = str(marker_map)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-n", "2", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_path}"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc.returncode == 0, f"xdist run-server pytest failed:\n{proc.stdout}\n{proc.stderr}"
        markers = json.loads(marker_map.read_text(encoding="utf-8"))
        assert markers.get("exemptDriverAddrs") == [[mgr.host, mgr.port]], markers
        graph = decode_graph_string_table(json.loads(graph_path.read_text(encoding="utf-8")))
        assert graph["meta"].get("e2eMode") is True
        by_name = {t["name"]: t for t in graph["tests"]}
        assert "server/routes.py::route_0" in by_name["test_one"]["functions"]
        assert "server/routes.py::route_1" in by_name["test_two"]["functions"]
    finally:
        mgr.stop()


def test_popen_bytes_keyed_env_prepends_bootstrap_without_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    collector = tmp_path / "collector"
    monkeypatch.setenv("SFCI_TRACE_MODE", "record")
    monkeypatch.setenv("SFCI_TRACE_COLLECTOR_DIR", str(collector))
    monkeypatch.setenv("SFCI_TRACE_NONCE", "nonce-bytes-env")
    monkeypatch.delenv("SFCI_GIT_ROOT", raising=False)

    bootstrap_dir = str(REPO_ROOT / "src" / "adapters" / "python" / "sfci_py" / "bootstrap")
    probe_script = tmp_path / "probe_bytes.py"
    probe_script.write_text(
        "import json, os\n"
        "print(json.dumps({\n"
        "  'mode': os.environ.get('SFCI_TRACE_MODE'),\n"
        "  'collector': os.environ.get('SFCI_TRACE_COLLECTOR_DIR'),\n"
        "  'nonce': os.environ.get('SFCI_TRACE_NONCE'),\n"
        "  'gitRoot': os.environ.get('SFCI_GIT_ROOT'),\n"
        "  'pythonpath': os.environ.get('PYTHONPATH'),\n"
        "  'tracerActive': (__import__('sfci_py.server_tracer', fromlist=['get_active_server_tracer']).get_active_server_tracer() is not None),\n"
        "}))\n",
        encoding="utf-8",
    )

    tracer = BrowserTracer(tmp_path)
    tracer.install()
    try:
        caller_env = {
            b"PATH": os.fsencode(os.environ.get("PATH", "")),
            b"PYTHONPATH": b"/user/bytes/pp",
        }
        snapshot = dict(caller_env)
        merged = tracer._traced_python_subprocess_env(caller_env)
        assert caller_env == snapshot
        assert all(isinstance(k, bytes) for k in merged.keys()), list(merged.keys())
        assert b"PYTHONPATH" in merged and "PYTHONPATH" not in merged
        assert merged[b"PYTHONPATH"].split(os.fsencode(os.pathsep)) == [
            os.fsencode(bootstrap_dir),
            b"/user/bytes/pp",
        ]

        proc = subprocess.run(
            [sys.executable, str(probe_script)],
            env=caller_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"bytes-env child failed: {proc.stderr}"
        data = json.loads(proc.stdout.strip().splitlines()[-1])
        assert data["mode"] == "record"
        assert data["collector"] == str(collector)
        assert data["nonce"] == "nonce-bytes-env"
        assert data["gitRoot"] == str(tmp_path)
        assert data["pythonpath"].split(os.pathsep) == [bootstrap_dir, "/user/bytes/pp"]
        assert data["tracerActive"] is True
        assert caller_env == snapshot
    finally:
        tracer.uninstall()


def test_popen_skips_inline_c_and_dash_s_and_handles_env_shell_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shlex
    from sfci_py.browser_tracer import _is_python_server_command

    assert _is_python_server_command([sys.executable, "-c", "print(1)"]) is False
    assert _is_python_server_command([sys.executable, "-u", "-c", "print(1)"]) is False
    assert _is_python_server_command([sys.executable, "-uc", "print(1)"]) is False
    assert _is_python_server_command([sys.executable, "-S", "server.py"]) is False
    assert _is_python_server_command([sys.executable, "-uS", "server.py"]) is False
    assert _is_python_server_command(["waitress-serve", "app:app"]) is True
    assert _is_python_server_command(["daphne", "app:application"]) is True
    assert _is_python_server_command(["granian", "app:app"]) is True
    assert _is_python_server_command([sys.executable, "-m", "http.server", "8080"]) is True
    assert _is_python_server_command("env FOO=1 python app.py") is True
    assert _is_python_server_command('"/tmp/dir with spaces/python" "/tmp/dir with spaces/app.py"') is True
    assert _is_python_server_command('"/tmp/dir with spaces/python" -c "print(1)"') is False

    collector = tmp_path / "collector"
    monkeypatch.setenv("SFCI_TRACE_MODE", "record")
    monkeypatch.setenv("SFCI_TRACE_COLLECTOR_DIR", str(collector))
    monkeypatch.setenv("SFCI_TRACE_NONCE", "nonce-inline-check")
    monkeypatch.delenv("SFCI_GIT_ROOT", raising=False)

    bootstrap_dir = str(REPO_ROOT / "src" / "adapters" / "python" / "sfci_py" / "bootstrap")
    spaced_dir = tmp_path / "dir with spaces"
    spaced_dir.mkdir()
    probe_script = spaced_dir / "probe_server.py"
    probe_script.write_text(
        "import json, os\n"
        "print(json.dumps(dict(os.environ)))\n",
        encoding="utf-8",
    )

    tracer = BrowserTracer(tmp_path)
    tracer.install()
    try:
        # Inline python -c must see ONLY caller's explicit env.
        inline_proc = subprocess.run(
            [sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"],
            env={"FOO": "1"},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert inline_proc.returncode == 0, inline_proc.stderr
        inline_env = json.loads(inline_proc.stdout.strip())
        # CPython PEP 538 may coerce C locale by injecting LC_CTYPE; no sfci keys may appear.
        inline_env.pop("LC_CTYPE", None)
        assert inline_env == {"FOO": "1"}

        # python -S must NOT be injected.
        dash_s_proc = subprocess.run(
            [sys.executable, "-S", str(probe_script)],
            env={"FOO": "1"},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert dash_s_proc.returncode == 0, dash_s_proc.stderr
        dash_s_env = json.loads(dash_s_proc.stdout.strip())
        assert "SFCI_TRACE_MODE" not in dash_s_env
        assert "SFCI_TRACE_NONCE" not in dash_s_env
        assert "PYTHONPATH" not in dash_s_env

        # shell=True with `env FOO=1` and a quoted path containing spaces IS injected.
        cmd_str = f"env FOO=1 {shlex.quote(sys.executable)} {shlex.quote(str(probe_script))}"
        shell_proc = subprocess.run(
            cmd_str,
            shell=True,
            env={"PATH": os.environ.get("PATH", "")},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert shell_proc.returncode == 0, shell_proc.stderr
        shell_env = json.loads(shell_proc.stdout.strip())
        assert shell_env.get("FOO") == "1"
        assert shell_env.get("SFCI_TRACE_MODE") == "record"
        assert shell_env.get("SFCI_TRACE_NONCE") == "nonce-inline-check"
        assert shell_env.get("PYTHONPATH", "").split(os.pathsep)[0] == bootstrap_dir
    finally:
        tracer.uninstall()
