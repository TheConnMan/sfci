"""Tests for server_tracer.py and bootstrap/sitecustomize.py."""
from __future__ import annotations

import asyncio
import concurrent.futures
import http.client
import http.server
import importlib.util
import json
import os
import signal
import subprocess
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src" / "adapters" / "python"))

from sfci_py.server_tracer import ServerTracer, strip_sfci_path_query, strip_sfci_query_string


def _load_module_from_path(name: str, path: Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSitecustomizeBootstrap:
    def test_chaining_user_sitecustomize_and_auto_install(self, tmp_path: Path) -> None:
        user_dir = tmp_path / "user_site"
        user_dir.mkdir()
        (user_dir / "sitecustomize.py").write_text(
            "import os\nos.environ['USER_SC_RAN'] = 'yes'\nUSER_MARKER = 42\n",
            encoding="utf-8",
        )
        collector_dir = tmp_path / "traces"
        collector_dir.mkdir()

        bootstrap_dir = REPO_ROOT / "src" / "adapters" / "python" / "sfci_py" / "bootstrap"
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([str(bootstrap_dir), str(user_dir)])
        env["SFCI_TRACE_MODE"] = "record"
        env["SFCI_TRACE_COLLECTOR_DIR"] = str(collector_dir)
        env["SFCI_TRACE_NONCE"] = "nonce-test-123"
        env["SFCI_GIT_ROOT"] = str(tmp_path)

        # 1. Plain script (never listens/serves) must NOT emit server_boot
        proc_plain = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import os, json, sitecustomize; "
                    "from sfci_py.server_tracer import get_active_server_tracer; "
                    "t = get_active_server_tracer(); "
                    "print(json.dumps({'user': os.environ.get('USER_SC_RAN'), "
                    "'marker': getattr(sitecustomize, 'USER_MARKER', None), "
                    "'installed': t is not None, 'pid': os.getpid()}))"
                ),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc_plain.stdout.strip())
        assert payload["user"] == "yes"
        assert payload["marker"] == 42
        assert payload["installed"] is True
        assert not (collector_dir / f"{payload['pid']}.ndjson").exists()

        # 2. Process that actually listens on a socket DOES emit verified server_boot
        proc_srv = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import os, json, socket; "
                    "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(1); s.close(); "
                    "print(json.dumps({'pid': os.getpid()}))"
                ),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        srv_pid = json.loads(proc_srv.stdout.strip())["pid"]
        ndjson = collector_dir / f"{srv_pid}.ndjson"
        assert ndjson.is_file()
        spans = [json.loads(line) for line in ndjson.read_text(encoding="utf-8").splitlines() if line.strip()]
        boots = [s for s in spans if s.get("kind") == "server_boot"]
        assert len(boots) == 1
        assert boots[0]["pid"] == srv_pid
        assert boots[0]["nonce"] == "nonce-test-123"


class TestServerTracerCore:
    def test_concurrent_asgi_isolation_cors_stripping_flush_and_executor_propagation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Create a small synthetic repo module inside tmp_path
        app_py = tmp_path / "app_mod.py"
        app_py.write_text(
            "def boot_helper():\n"
            "    return 'booted'\n\n"
            "def route_a():\n"
            "    return 'A'\n\n"
            "def route_b():\n"
            "    return 'B'\n\n"
            "def worker_fn():\n"
            "    return 'from_thread'\n",
            encoding="utf-8",
        )
        mod = _load_module_from_path("test_app_mod_concurrent", app_py)

        collector_dir = tmp_path / "collector"
        tracer = ServerTracer(repo_root=tmp_path, collector_dir=collector_dir, nonce="n-asgi")

        # Spy on sys.monitoring.restart_events to prove it is NEVER called per request
        restart_calls = 0
        orig_restart = sys.monitoring.restart_events

        def counting_restart() -> None:
            nonlocal restart_calls
            restart_calls += 1
            orig_restart()

        monkeypatch.setattr(sys.monitoring, "restart_events", counting_restart)

        tracer.install()
        try:
            # Boot-time activity before request #1
            assert mod.boot_helper() == "booted"

            seen_by_app: list[dict[str, Any]] = []
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)

            async def raw_asgi(scope: dict[str, Any], receive: Any, send: Any) -> None:
                seen_by_app.append(
                    {
                        "path": scope["path"],
                        "headers": dict(scope["headers"]),
                        "qs": scope["query_string"].decode("latin1"),
                    }
                )
                if scope["path"] == "/a":
                    mod.route_a()
                    await asyncio.sleep(0.01)
                    # Propagate across ThreadPoolExecutor.submit AND loop.run_in_executor
                    fut = pool.submit(mod.worker_fn)
                    assert fut.result() == "from_thread"
                elif scope["path"] == "/b":
                    mod.route_b()
                    await asyncio.sleep(0.01)
                    loop = asyncio.get_running_loop()
                    res = await loop.run_in_executor(pool, mod.worker_fn)
                    assert res == "from_thread"
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok"})

            wrapped = tracer.wrap_asgi_app(raw_asgi)

            async def _drive() -> None:
                async def _send_req(
                    method: str,
                    path: str,
                    headers: list[tuple[bytes, bytes]],
                    qs: bytes = b"",
                    scope_type: str = "http",
                ) -> tuple[int, dict[str, str]]:
                    sent: list[dict[str, Any]] = []

                    async def _recv() -> dict[str, Any]:
                        return {"type": "http.request", "body": b""}

                    async def _send(msg: dict[str, Any]) -> None:
                        sent.append(msg)

                    scope: dict[str, Any] = {
                        "type": scope_type,
                        "method": method,
                        "path": path,
                        "query_string": qs,
                        "headers": headers,
                        "server": ("127.0.0.1", 8000),
                    }
                    await wrapped(scope, _recv, _send)
                    start = next(m for m in sent if m["type"] == "http.response.start")
                    hdrs = {k.decode("latin1").lower(): v.decode("latin1") for k, v in start.get("headers", [])}
                    return start["status"], hdrs

                # 1. Run 20 concurrent overlapping /a and /b requests
                tasks = []
                for i in range(10):
                    tasks.append(
                        _send_req(
                            "GET",
                            "/a",
                            [(b"x-sfci-test-id", f"tok-a-{i}".encode()), (b"x-sfci-req-id", f"req-a-{i}".encode())],
                            qs=b"foo=1&__sfci_tid=ignored&__sfci_rid=ignored2",
                        )
                    )
                    tasks.append(
                        _send_req(
                            "GET",
                            "/b",
                            [(b"x-sfci-test-id", f"tok-b-{i}".encode()), (b"x-sfci-req-id", f"req-b-{i}".encode())],
                        )
                    )
                results = await asyncio.gather(*tasks)
                assert all(status == 200 for status, _ in results)

                # 2. CORS OPTIONS preflight: app approves localhost:3000 -> merges x-sfci-test-id;
                # app refuses evil.example (no Access-Control-Allow-Origin) -> NEVER grants origin!
                async def cors_asgi(scope: dict[str, Any], receive: Any, send: Any) -> None:
                    hdrs = dict(scope["headers"])
                    origin = hdrs.get(b"origin", b"")
                    if origin == b"http://localhost:3000":
                        await send({
                            "type": "http.response.start",
                            "status": 204,
                            "headers": [(b"access-control-allow-origin", origin)],
                        })
                    else:
                        await send({"type": "http.response.start", "status": 403, "headers": []})
                    await send({"type": "http.response.body", "body": b""})

                wrapped_cors = tracer.wrap_asgi_app(cors_asgi)

                async def _send_cors(origin_b: bytes) -> tuple[int, dict[str, str]]:
                    sent_c: list[dict[str, Any]] = []

                    async def _s(m: dict[str, Any]) -> None:
                        sent_c.append(m)

                    await wrapped_cors(
                        {
                            "type": "http",
                            "method": "OPTIONS",
                            "path": "/a",
                            "query_string": b"",
                            "headers": [
                                (b"origin", origin_b),
                                (b"access-control-request-method", b"POST"),
                                (b"access-control-request-headers", b"x-sfci-test-id, x-sfci-req-id"),
                            ],
                            "server": ("127.0.0.1", 8000),
                        },
                        lambda: None,
                        _s,
                    )
                    st = next(m for m in sent_c if m["type"] == "http.response.start")
                    return st["status"], {k.decode("latin1").lower(): v.decode("latin1") for k, v in st.get("headers", [])}

                st_cors, hdrs_cors = await _send_cors(b"http://localhost:3000")
                assert st_cors == 204
                assert "x-sfci-test-id" in hdrs_cors["access-control-allow-headers"].lower()
                assert hdrs_cors["access-control-allow-origin"] == "http://localhost:3000"

                st_evil, hdrs_evil = await _send_cors(b"http://evil.example")
                assert st_evil == 403
                assert "access-control-allow-origin" not in hdrs_evil

                # 3. HEAD /__sfci_flush -> synchronous 204
                st_flush, _ = await _send_req("HEAD", "/__sfci_flush", [])
                assert st_flush == 204

            asyncio.run(_drive())
            pool.shutdown(wait=True)

            # Assert restart_events was NEVER called
            assert restart_calls == 0

            # App code never saw X-SFCI-Test-Id, X-SFCI-Req-Id, __sfci_tid, or __sfci_rid
            assert len(seen_by_app) == 20
            for entry in seen_by_app:
                assert b"x-sfci-test-id" not in entry["headers"]
                assert b"x-sfci-req-id" not in entry["headers"]
                assert "__sfci_tid" not in entry["qs"]
                assert "__sfci_rid" not in entry["qs"]

            # Verify emitted spans: 1 boot + 20 isolated requests
            boots = [s for s in tracer.emitted_spans if s["kind"] == "server_boot"]
            assert len(boots) == 1
            assert "app_mod.py::boot_helper" in boots[0]["functions"]

            reqs = [s for s in tracer.emitted_spans if s["kind"] == "server_request" and s.get("testToken")]
            assert len(reqs) == 20
            for s in reqs:
                funcs = set(s.get("functions", ()))
                assert "app_mod.py::worker_fn" in funcs
                if s["testToken"].startswith("tok-a-"):
                    assert "app_mod.py::route_a" in funcs
                    assert "app_mod.py::route_b" not in funcs
                else:
                    assert "app_mod.py::route_b" in funcs
                    assert "app_mod.py::route_a" not in funcs

            # Verify NDJSON file is valid and parseable by TS TraceCollectorPort via cli.ts merge-e2e
            ndjson_file = collector_dir / f"{os.getpid()}.ndjson"
            assert ndjson_file.is_file()
            text = ndjson_file.read_text(encoding="utf-8")
            assert text.endswith("\n")
        finally:
            tracer.uninstall()
            sys.modules.pop("test_app_mod_concurrent", None)

    def test_stdlib_http_server_mutators_lru_cache_background_and_ram_templates(self, tmp_path: Path) -> None:
        # Create repo module with lru_cache, state mutator, and background mutator
        svc_py = tmp_path / "svc.py"
        svc_py.write_text(
            "import functools\n\n"
            "SHARED_STATE = []\n\n"
            "def leaf_compute(x):\n"
            "    return x * 2\n\n"
            "@functools.lru_cache(maxsize=32)\n"
            "def cached_val(x):\n"
            "    return leaf_compute(x)\n\n"
            "def mutate_shared(v):\n"
            "    SHARED_STATE.append(v)\n\n"
            "def read_shared():\n"
            "    return list(SHARED_STATE)\n\n"
            "def bg_mutate():\n"
            "    SHARED_STATE.append('bg')\n",
            encoding="utf-8",
        )
        tpl_dir = tmp_path / "templates"
        tpl_dir.mkdir()
        tpl_file = tpl_dir / "page.html"
        tpl_file.write_text("<h1>Hello</h1>", encoding="utf-8")

        collector_dir = tmp_path / "collector"
        tracer = ServerTracer(repo_root=tmp_path, collector_dir=collector_dir, nonce="n-http")
        tracer.install()
        try:
            # Import AFTER tracer.install() so functools.lru_cache is wrapped!
            svc = _load_module_from_path("test_svc_http", svc_py)

            # Fake Jinja2 Environment in sys.modules to test RAM cache hit provenance
            fake_jinja = types.ModuleType("jinja2")

            class FakeTpl:
                def __init__(self, filename: str) -> None:
                    self.filename = filename

            class FakeEnv:
                def __init__(self) -> None:
                    self._cache: dict[str, FakeTpl] = {}

                def get_template(self, name: str) -> FakeTpl:
                    if name not in self._cache:
                        self._cache[name] = FakeTpl(str(tpl_file))
                    return self._cache[name]

            fake_jinja.Environment = FakeEnv  # type: ignore[attr-defined]
            old_jinja = sys.modules.get("jinja2")
            sys.modules["jinja2"] = fake_jinja
            tracer._try_hook_framework("jinja2")
            env_obj = fake_jinja.Environment()

            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    pass

                def do_GET(self) -> None:
                    assert "X-SFCI-Test-Id" not in self.headers
                    assert "__sfci_tid" not in self.path
                    if self.path == "/cache":
                        svc.cached_val(7)
                        env_obj.get_template("page.html")
                    elif self.path == "/mutate":
                        svc.mutate_shared("item1")
                    elif self.path == "/read":
                        svc.read_shared()
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def _req(method: str, path: str, tid: str, rid: str) -> int:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(method, path, headers={"X-SFCI-Test-Id": tid, "X-SFCI-Req-Id": rid})
                    resp = conn.getresponse()
                    resp.read()
                    conn.close()
                    return resp.status

                # Req 1: populates lru_cache + Jinja RAM cache
                assert _req("GET", "/cache?__sfci_tid=dropme", "t1", "r1") == 200
                # Req 2: hits lru_cache + Jinja RAM cache (zero open() syscalls, leaf_compute not re-executed)
                assert _req("GET", "/cache", "t2", "r2") == 200
                # Req 3: mutates module state
                assert _req("GET", "/mutate", "t3", "r3") == 200
                # Req 4: reads same module -> inherits mutator edges
                assert _req("GET", "/read", "t4", "r4") == 200

                # Post-boot background repo mutator (no active request context)
                svc.bg_mutate()

                # Flush via HEAD /__sfci_flush
                assert _req("HEAD", "/__sfci_flush", "", "") == 204
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                if old_jinja is None:
                    sys.modules.pop("jinja2", None)
                else:
                    sys.modules["jinja2"] = old_jinja

            reqs_by_id = {s["reqId"]: s for s in tracer.emitted_spans if s["kind"] == "server_request"}
            # Req 2 (cache hit) MUST still carry leaf_compute AND templates/page.html!
            assert "svc.py::leaf_compute" in reqs_by_id["r2"]["functions"]
            assert "templates/page.html" in reqs_by_id["r2"]["assets"]

            # Req 3 recorded mutates; Req 4 inherited mutate_shared
            assert "py-mod:svc.py" in reqs_by_id["r3"].get("mutates", [])
            assert reqs_by_id["r3"].get("mutatesState") is True
            assert "svc.py::mutate_shared" in reqs_by_id["r4"]["functions"]

            # Background mutator emitted background_frame with hasRepoCode=True, mutatesState=True
            bgs = [s for s in tracer.emitted_spans if s["kind"] == "background_frame"]
            assert len(bgs) >= 1
            assert any(b["hasRepoCode"] is True and b["mutatesState"] is True for b in bgs)
        finally:
            tracer.uninstall()
            sys.modules.pop("test_svc_http", None)

    def test_strip_query_helpers(self) -> None:
        qs, tid, rid = strip_sfci_query_string("a=1&__sfci_tid=t-1&__sfci_rid=r-9&b=2")
        assert qs == "a=1&b=2"
        assert tid == "t-1"
        assert rid == "r-9"

        p, tid2, rid2 = strip_sfci_path_query("/ws?__sfci_tid=t-2&__sfci_rid=r-2")
        assert p == "/ws"
        assert tid2 == "t-2"
        assert rid2 == "r-2"

    def test_wsgi_cors_stripping_flush_and_merge_e2e_cli_bridge(self, tmp_path: Path) -> None:
        app_py = tmp_path / "wsgi_mod.py"
        app_py.write_text(
            "def wsgi_handler(path):\n"
            "    return f'handled:{path}'\n",
            encoding="utf-8",
        )
        mod = _load_module_from_path("test_wsgi_mod", app_py)
        static_dir = tmp_path / "static"
        static_dir.mkdir()
        (static_dir / "app.css").write_text("body { color: red; }\n", encoding="utf-8")

        collector_dir = tmp_path / "collector"
        tracer = ServerTracer(repo_root=tmp_path, collector_dir=collector_dir, nonce="n-wsgi")
        tracer.install()
        try:
            seen_env: dict[str, Any] = {}

            def raw_wsgi(environ: dict[str, Any], start_response: Any) -> list[bytes]:
                seen_env.clear()
                seen_env.update(environ)
                mod.wsgi_handler(environ["PATH_INFO"])
                if environ["PATH_INFO"] == "/static/app.css":
                    tracer.record_static_asset(static_dir / "app.css")
                start_response("200 OK", [("Content-Type", "text/plain")])
                return [b"ok"]

            wrapped = tracer.wrap_wsgi_app(raw_wsgi)
            statuses: list[str] = []
            resp_headers: list[list[tuple[str, str]]] = []

            def start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> None:
                statuses.append(status)
                resp_headers.append(headers)

            # 1. Request with SFCI headers + query params
            body = wrapped(
                {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/static/app.css",
                    "QUERY_STRING": "v=1&__sfci_tid=drop&__sfci_rid=drop2",
                    "SERVER_NAME": "127.0.0.1",
                    "SERVER_PORT": "5000",
                    "HTTP_X_SFCI_TEST_ID": "tok-wsgi-1",
                    "HTTP_X_SFCI_REQ_ID": "req-wsgi-1",
                },
                start_response,
            )
            assert body == [b"ok"]
            assert "HTTP_X_SFCI_TEST_ID" not in seen_env
            assert "HTTP_X_SFCI_REQ_ID" not in seen_env
            assert "__sfci_tid" not in seen_env["QUERY_STRING"]
            assert tracer.static_provenance.get("/static/app.css") == "static/app.css"

            # 2. CORS preflight: app refuses origin (no ACAO) -> must NOT fabricate ACAO!
            def cors_refusing_wsgi(environ: dict[str, Any], sr: Any) -> list[bytes]:
                sr("403 Forbidden", [])
                return [b""]

            w_refuse = tracer.wrap_wsgi_app(cors_refusing_wsgi)
            w_refuse(
                {
                    "REQUEST_METHOD": "OPTIONS",
                    "PATH_INFO": "/api",
                    "QUERY_STRING": "",
                    "SERVER_NAME": "127.0.0.1",
                    "SERVER_PORT": "5000",
                    "HTTP_ORIGIN": "http://evil.example",
                    "HTTP_ACCESS_CONTROL_REQUEST_METHOD": "GET",
                    "HTTP_ACCESS_CONTROL_REQUEST_HEADERS": "x-sfci-test-id",
                },
                start_response,
            )
            assert statuses[-1].startswith("403")
            assert not any(k.lower() == "access-control-allow-origin" for k, _ in resp_headers[-1])

            # 3. HEAD /__sfci_flush -> 204
            wrapped(
                {
                    "REQUEST_METHOD": "HEAD",
                    "PATH_INFO": "/__sfci_flush",
                    "QUERY_STRING": "",
                    "SERVER_NAME": "127.0.0.1",
                    "SERVER_PORT": "5000",
                },
                start_response,
            )
            assert statuses[-1].startswith("204")

            # 4. Feed the emitted NDJSON directly into TypeScript `cli.ts merge-e2e`
            tests_json = tmp_path / "tests.json"
            tests_json.write_text(
                json.dumps(
                    [
                        {
                            "id": "tests/test_e2e.py::test_home",
                            "file": "tests/test_e2e.py",
                            "name": "test_home",
                            "durationMs": 50,
                            "modules": [],
                            "functions": [],
                            "assets": [],
                            "envKeys": [],
                            "dirReads": [],
                            "unskippable": False,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            client_reqs_json = tmp_path / "client_reqs.json"
            client_reqs_json.write_text(
                json.dumps(
                    [
                        {
                            "testToken": "tok-wsgi-1",
                            "reqId": "req-wsgi-1",
                            "host": "127.0.0.1",
                            "port": 5000,
                            "finished": True,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            token_map_json = tmp_path / "token_map.json"
            token_map_json.write_text(
                json.dumps({"tok-wsgi-1": "tests/test_e2e.py::test_home"}),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    "node",
                    str(REPO_ROOT / "src" / "cli.ts"),
                    "merge-e2e",
                    "--spans-dir",
                    str(collector_dir),
                    "--tests",
                    str(tests_json),
                    "--client-requests",
                    str(client_reqs_json),
                    "--token-map",
                    str(token_map_json),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            merged = json.loads(proc.stdout)
            assert len(merged["tests"]) == 1
            t = merged["tests"][0]
            assert t["unskippable"] is False
            assert "wsgi_mod.py::wsgi_handler" in t["functions"]
            assert "static/app.css" in t["assets"]
        finally:
            tracer.uninstall()
            sys.modules.pop("test_wsgi_mod", None)

    def test_aiohttp_anyio_and_werkzeug_static_hooks(self, tmp_path: Path) -> None:
        svc_py = tmp_path / "aio_mod.py"
        svc_py.write_text(
            "def aio_handler():\n"
            "    return 'aio-ok'\n\n"
            "def anyio_worker():\n"
            "    return 'anyio-ok'\n",
            encoding="utf-8",
        )
        mod = _load_module_from_path("test_aio_mod", svc_py)
        static_dir = tmp_path / "public"
        static_dir.mkdir()
        (static_dir / "bundle.js").write_text("console.log(1);\n", encoding="utf-8")

        # Fake anyio.to_thread, werkzeug.utils, and aiohttp.web modules
        fake_anyio = types.ModuleType("anyio")
        fake_anyio_to_thread = types.ModuleType("anyio.to_thread")

        async def _orig_run_sync(func: Any, *args: Any) -> Any:
            # Simulate a worker thread without implicit contextvars copy
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
                fut = ex.submit(func, *args)
                return fut.result()

        fake_anyio_to_thread.run_sync = _orig_run_sync  # type: ignore[attr-defined]

        fake_werkzeug = types.ModuleType("werkzeug")
        fake_werkzeug_utils = types.ModuleType("werkzeug.utils")
        fake_werkzeug_utils.send_from_directory = lambda d, p, *a, **kw: f"sent:{d}/{p}"  # type: ignore[attr-defined]

        fake_aiohttp = types.ModuleType("aiohttp")
        fake_aiohttp_web = types.ModuleType("aiohttp.web")

        class FakeAioResp:
            def __init__(self, status: int = 200, headers: dict[str, str] | None = None) -> None:
                self.status = status
                self.headers = dict(headers or {})

        class FakeAioReq:
            def __init__(self, method: str, path: str, headers: dict[str, str], qs: str = "") -> None:
                self.method = method
                self.path = path
                self.headers = headers
                self.query_string = qs
                self.host = "127.0.0.1:8080"

        class FakeAioApp:
            async def _handle(self, request: FakeAioReq) -> FakeAioResp:
                mod.aio_handler()
                await fake_anyio_to_thread.run_sync(mod.anyio_worker)
                fake_werkzeug_utils.send_from_directory(str(static_dir), "bundle.js")
                return FakeAioResp(200)

        fake_aiohttp_web.Response = FakeAioResp  # type: ignore[attr-defined]
        fake_aiohttp_web.Application = FakeAioApp  # type: ignore[attr-defined]

        saved = {
            k: sys.modules.get(k)
            for k in ("anyio", "anyio.to_thread", "werkzeug", "werkzeug.utils", "aiohttp", "aiohttp.web")
        }
        sys.modules["anyio"] = fake_anyio
        sys.modules["anyio.to_thread"] = fake_anyio_to_thread
        sys.modules["werkzeug"] = fake_werkzeug
        sys.modules["werkzeug.utils"] = fake_werkzeug_utils
        sys.modules["aiohttp"] = fake_aiohttp
        sys.modules["aiohttp.web"] = fake_aiohttp_web

        collector_dir = tmp_path / "collector"
        tracer = ServerTracer(repo_root=tmp_path, collector_dir=collector_dir, nonce="n-aio")
        tracer.install()
        try:
            app = fake_aiohttp_web.Application()

            async def _run() -> None:
                r_ok = await app._handle(
                    FakeAioReq("GET", "/assets/bundle.js", {"X-SFCI-Test-Id": "t-aio", "X-SFCI-Req-Id": "r-aio"})
                )
                assert r_ok.status == 200
                r_cors = await app._handle(
                    FakeAioReq(
                        "OPTIONS",
                        "/assets/bundle.js",
                        {"Origin": "http://localhost:3000", "Access-Control-Request-Headers": "x-sfci-test-id"},
                    )
                )
                assert r_cors.status == 200
                assert "Access-Control-Allow-Origin" not in r_cors.headers
                r_flush = await app._handle(FakeAioReq("HEAD", "/__sfci_flush", {}))
                assert r_flush.status == 204

            asyncio.run(_run())
            reqs = [s for s in tracer.emitted_spans if s["kind"] == "server_request" and s.get("testToken") == "t-aio"]
            assert len(reqs) == 1
            assert "aio_mod.py::aio_handler" in reqs[0]["functions"]
            assert "aio_mod.py::anyio_worker" in reqs[0]["functions"]
            assert "public/bundle.js" in reqs[0]["assets"]
            assert tracer.static_provenance.get("/assets/bundle.js") == "public/bundle.js"
        finally:
            tracer.uninstall()
            sys.modules.pop("test_aio_mod", None)
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v

    def test_review_round1_server_regressions(self, tmp_path: Path) -> None:
        """Covers Findings #3, #4, #14, #17, #18, #19, #20, #21."""
        mod_py = tmp_path / "r1_mod.py"
        mod_py.write_text(
            "import functools, time\n\n"
            "def inner_handler():\n"
            "    return 'inner'\n\n"
            "def late_bg_work():\n"
            "    return 'bg'\n\n"
            "def dep_for_a():\n"
            "    return 'a'\n\n"
            "def dep_for_b():\n"
            "    return 'b'\n\n"
            "@functools.lru_cache(maxsize=16)\n"
            "def slow_cached(key, delay=0.0):\n"
            "    if delay:\n"
            "        time.sleep(delay)\n"
            "    return dep_for_a() if key == 'A' else dep_for_b()\n",
            encoding="utf-8",
        )
        static_dir = tmp_path / "static"
        static_dir.mkdir()
        (static_dir / "style.css").write_text("body{}\n", encoding="utf-8")

        collector_dir = tmp_path / "collector"
        tracer = ServerTracer(repo_root=tmp_path, collector_dir=collector_dir, nonce="n-r1")
        tracer.install()
        try:
            r1 = _load_module_from_path("test_r1_mod", mod_py)

            # #3 & #18: Nested WSGI wrappers emit ONE tagged span holding all edges
            def inner_wsgi(env: dict[str, Any], sr: Any) -> list[bytes]:
                r1.inner_handler()
                sr("200 OK", [])
                return [b"ok"]

            nested_wsgi = tracer.wrap_wsgi_app(tracer.wrap_wsgi_app(inner_wsgi))
            nested_wsgi(
                {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/nested",
                    "QUERY_STRING": "",
                    "HTTP_X_SFCI_TEST_ID": "T1",
                    "HTTP_X_SFCI_REQ_ID": "r-nested",
                },
                lambda s, h, e=None: None,
            )
            nested_spans = [s for s in tracer.emitted_spans if s["kind"] == "server_request"]
            assert len(nested_spans) == 1
            assert nested_spans[0]["testToken"] == "T1"
            assert "r1_mod.py::inner_handler" in nested_spans[0]["functions"]

            # #14: WSGI streaming generator delivers first chunk immediately without buffering
            def sse_wsgi(env: dict[str, Any], sr: Any) -> Any:
                sr("200 OK", [("Content-Type", "text/event-stream")])

                def _gen() -> Any:
                    yield b"data: first\n\n"
                    while True:
                        yield b"data: tick\n\n"

                return _gen()

            wrapped_sse = tracer.wrap_wsgi_app(sse_wsgi)
            stream = wrapped_sse(
                {"REQUEST_METHOD": "GET", "PATH_INFO": "/sse", "QUERY_STRING": "", "HTTP_X_SFCI_TEST_ID": "T-sse", "HTTP_X_SFCI_REQ_ID": "r-sse"},
                lambda s, h, e=None: None,
            )
            it = iter(stream)
            assert next(it) == b"data: first\n\n"
            stream.close()
            assert any(s.get("reqId") == "r-sse" for s in tracer.emitted_spans if s["kind"] == "server_request")

            # #20: Static provenance consumed on RAM cache hits
            def static_wsgi(env: dict[str, Any], sr: Any) -> list[bytes]:
                if env["QUERY_STRING"] == "first":
                    tracer.record_static_asset(static_dir / "style.css")
                sr("200 OK", [])
                return [b"body{}"]

            w_static = tracer.wrap_wsgi_app(static_wsgi)
            w_static({"REQUEST_METHOD": "GET", "PATH_INFO": "/style.css", "QUERY_STRING": "first", "HTTP_X_SFCI_TEST_ID": "Ts1", "HTTP_X_SFCI_REQ_ID": "rs1"}, lambda s, h, e=None: None)
            w_static({"REQUEST_METHOD": "GET", "PATH_INFO": "/style.css", "QUERY_STRING": "ram", "HTTP_X_SFCI_TEST_ID": "Ts2", "HTTP_X_SFCI_REQ_ID": "rs2"}, lambda s, h, e=None: None)
            rs2 = next(s for s in tracer.emitted_spans if s.get("reqId") == "rs2")
            assert "static/style.css" in rs2.get("assets", [])

            # #4 & #17: Post-response task -> background_frame, AND mixed CORS OPTIONS no RecursionError
            async def asgi_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                if scope["method"] == "OPTIONS":
                    await send({
                        "type": "http.response.start",
                        "status": 200,
                        "headers": [
                            (b"access-control-allow-origin", b"http://localhost:3000"),
                            (b"access-control-allow-headers", b"content-type"),
                        ],
                    })
                    await send({"type": "http.response.body", "body": b""})
                    return

                async def _late() -> None:
                    await asyncio.sleep(0.03)
                    r1.late_bg_work()

                asyncio.create_task(_late())
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok"})

            wrapped_asgi = tracer.wrap_asgi_app(asgi_app)

            async def _run_asgi() -> None:
                sent_cors: list[dict[str, Any]] = []

                async def _send_c(m: dict[str, Any]) -> None:
                    sent_cors.append(m)

                await wrapped_asgi(
                    {
                        "type": "http",
                        "method": "OPTIONS",
                        "path": "/api",
                        "query_string": b"",
                        "headers": [(b"access-control-request-headers", b"content-type, x-sfci-test-id")],
                    },
                    lambda: None,
                    _send_c,
                )
                start_hdrs = dict(sent_cors[0]["headers"])
                assert b"x-sfci-test-id" in start_hdrs[b"access-control-allow-headers"].lower()

                async def _noop(m: dict[str, Any]) -> None:
                    pass

                await wrapped_asgi(
                    {
                        "type": "http",
                        "method": "GET",
                        "path": "/bg",
                        "query_string": b"",
                        "headers": [(b"x-sfci-test-id", b"T-bg"), (b"x-sfci-req-id", b"r-bg")],
                    },
                    lambda: None,
                    _noop,
                )
                await asyncio.sleep(0.06)
                tracer.flush()

            asyncio.run(_run_asgi())
            bgs = [s for s in tracer.emitted_spans if s["kind"] == "background_frame"]
            assert any("r1_mod.py::late_bg_work" in b.get("functions", []) for b in bgs)

            # #21: Concurrent lru_cache hit for B during slow miss for A must NOT discard A's frame
            r1.slow_cached("B")  # warm B
            t_a = threading.Thread(target=lambda: r1.slow_cached("A", 0.05))
            t_a.start()
            threading.Event().wait(0.01)
            r1.slow_cached("B")  # hit B while A is still computing!
            t_a.join()
            st_hit, tok_hit = tracer.begin_request("T-lru", "r-lru-hit")
            try:
                r1.slow_cached("A", 0.05)  # cache hit for A
            finally:
                tracer.end_request(st_hit, tok_hit, completed=True)
            lru_span = next(s for s in tracer.emitted_spans if s.get("reqId") == "r-lru-hit")
            assert "r1_mod.py::dep_for_a" in lru_span.get("functions", [])

            # #19: Outbound loopback httpx client request propagates headers and records client_request
            fake_httpx = types.ModuleType("httpx")
            seen_outbound_hdrs: dict[str, str] = {}

            class FakeHttpxClient:
                def send(self, request: Any, *a: Any, **kw: Any) -> str:
                    seen_outbound_hdrs.update(request.headers)
                    return "200"

            fake_httpx.Client = FakeHttpxClient  # type: ignore[attr-defined]
            old_httpx = sys.modules.get("httpx")
            sys.modules["httpx"] = fake_httpx
            saved_httpx_hook = tracer._orig_hooks.pop("httpx.Client.send", None)
            try:
                tracer._hooked_frameworks.discard("httpx")
                tracer._try_hook_framework("httpx")
                st_out, tok_out = tracer.begin_request("T-out", "r-out")
                try:
                    req_obj = types.SimpleNamespace(
                        url=types.SimpleNamespace(host="127.0.0.1", port=9001, scheme="http"),
                        headers={},
                    )
                    fake_httpx.Client().send(req_obj)
                finally:
                    tracer.end_request(st_out, tok_out, completed=True)
                assert seen_outbound_hdrs.get("X-SFCI-Test-Id") == "T-out"
                assert seen_outbound_hdrs.get("X-SFCI-Req-Id")
                assert any(c["testToken"] == "T-out" and c["port"] == 9001 for c in tracer.client_requests)
            finally:
                if saved_httpx_hook is not None:
                    tracer._orig_hooks["httpx.Client.send"] = saved_httpx_hook
                if old_httpx is None:
                    sys.modules.pop("httpx", None)
                else:
                    sys.modules["httpx"] = old_httpx

            # Acceptance fix: hypercorn.utils.load_application wraps CLI-loaded ASGI apps
            fake_hc = types.ModuleType("hypercorn")
            fake_hc_utils = types.ModuleType("hypercorn.utils")

            async def _raw_hc_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                await send({"type": "http.response.start", "status": 404, "headers": []})
                await send({"type": "http.response.body", "body": b"not found"})

            fake_hc_utils.load_application = lambda target: _raw_hc_app  # type: ignore[attr-defined]
            old_hc = sys.modules.get("hypercorn")
            old_hcu = sys.modules.get("hypercorn.utils")
            sys.modules["hypercorn"] = fake_hc
            sys.modules["hypercorn.utils"] = fake_hc_utils
            try:
                tracer._try_hook_framework("hypercorn.utils")
                loaded = fake_hc_utils.load_application("app:app")
                sent_hc: list[dict[str, Any]] = []

                async def _hc_flush() -> None:
                    async def _s(m: dict[str, Any]) -> None:
                        sent_hc.append(m)

                    await loaded(
                        {"type": "http", "method": "HEAD", "path": "/__sfci_flush", "query_string": b"", "headers": []},
                        lambda: None,
                        _s,
                    )

                asyncio.run(_hc_flush())
                assert sent_hc[0]["status"] == 204
            finally:
                if old_hc is None:
                    sys.modules.pop("hypercorn", None)
                else:
                    sys.modules["hypercorn"] = old_hc
                if old_hcu is None:
                    sys.modules.pop("hypercorn.utils", None)
                else:
                    sys.modules["hypercorn.utils"] = old_hcu
        finally:
            tracer.uninstall()
            sys.modules.pop("test_r1_mod", None)

    def test_hypercorn_5arg_asgi_wrapper_and_worker_serve(self, tmp_path: Path) -> None:
        """Hypercorn 0.18.0 wraps apps in 5-arg ASGIWrapper; tracer must preserve the 5-arg call contract."""
        cdir = tmp_path / "traces"
        cdir.mkdir()
        tracer = ServerTracer(repo_root=tmp_path, collector_dir=cdir, nonce="hc5-nonce")
        tracer.install()
        old_hc = sys.modules.get("hypercorn")
        old_hcu = sys.modules.get("hypercorn.utils")
        old_hcr = sys.modules.get("hypercorn.asyncio.run")
        try:
            class ASGIWrapper:
                def __init__(self, app: Any) -> None:
                    self.app = app

                async def __call__(
                    self,
                    scope: dict[str, Any],
                    receive: Any,
                    send: Any,
                    sync_spawn: Any,
                    call_soon: Any,
                ) -> Any:
                    assert callable(sync_spawn) and callable(call_soon)
                    return await self.app(scope, receive, send)

            async def _raw_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok"})

            fake_hc = types.ModuleType("hypercorn")
            fake_hcu = types.ModuleType("hypercorn.utils")
            fake_hcu.load_application = lambda target: ASGIWrapper(_raw_app)  # type: ignore[attr-defined]
            fake_hcr = types.ModuleType("hypercorn.asyncio.run")

            async def _fake_worker_serve(app: Any, config: Any) -> list[dict[str, Any]]:
                sent: list[dict[str, Any]] = []

                async def _send(m: dict[str, Any]) -> None:
                    sent.append(m)

                await app(
                    {
                        "type": "http",
                        "method": "GET",
                        "path": "/hello",
                        "query_string": b"",
                        "headers": [(b"x-sfci-test-id", b"t-hc-1"), (b"x-sfci-req-id", b"r-hc-1")],
                    },
                    lambda: None,
                    _send,
                    lambda fn: fn,
                    lambda fn: fn,
                )
                return sent

            fake_hcr.worker_serve = _fake_worker_serve  # type: ignore[attr-defined]
            sys.modules["hypercorn"] = fake_hc
            sys.modules["hypercorn.utils"] = fake_hcu
            sys.modules["hypercorn.asyncio.run"] = fake_hcr

            tracer._try_hook_framework("hypercorn.utils")
            tracer._try_hook_framework("hypercorn.asyncio.run")
            loaded = fake_hcu.load_application("serve:asgi_app")
            assert isinstance(loaded, ASGIWrapper)
            sent = asyncio.run(fake_hcr.worker_serve(loaded, object()))
            assert sent[0]["status"] == 200
            assert sent[1]["body"] == b"ok"

            tracer.flush(force_boot=True)
            spans = [json.loads(line) for line in (cdir / f"{os.getpid()}.ndjson").read_text().splitlines()]
            reqs = [s for s in spans if s["kind"] == "server_request" and s.get("testToken") == "t-hc-1"]
            assert len(reqs) == 1 and reqs[0]["completed"] is True and reqs[0]["reqId"] == "r-hc-1"
        finally:
            if old_hc is None:
                sys.modules.pop("hypercorn", None)
            else:
                sys.modules["hypercorn"] = old_hc
            if old_hcu is None:
                sys.modules.pop("hypercorn.utils", None)
            else:
                sys.modules["hypercorn.utils"] = old_hcu
            if old_hcr is None:
                sys.modules.pop("hypercorn.asyncio.run", None)
            else:
                sys.modules["hypercorn.asyncio.run"] = old_hcr
            tracer.uninstall()

    def test_full_env_enumeration_marks_unskippable(self, tmp_path: Path) -> None:
        """All 6 full-env read forms in repo request code must mark unskippableReason='full-env'."""
        req_file = tmp_path / "req.py"
        req_file.write_text("import os\n", encoding="utf-8")
        cdir = tmp_path / "traces"
        cdir.mkdir()
        tracer = ServerTracer(repo_root=tmp_path, collector_dir=cdir, nonce="fe-nonce")
        tracer.install()
        try:
            ns = {"os": os}
            forms = [
                ("keys", "os.environ.keys()"),
                ("items", "os.environ.items()"),
                ("values", "os.environ.values()"),
                ("list", "list(os.environ)"),
                ("dict", "dict(os.environ)"),
                ("copy", "os.environ.copy()"),
            ]
            for label, expr in forms:
                code = compile(expr, str(req_file), "eval")
                st, tok = tracer.begin_request(f"tok-{label}", f"req-{label}")
                eval(code, ns)
                tracer.end_request(st, tok, completed=True)

            # A stdlib/non-repo caller doing dict(os.environ) must NOT trigger full-env taint.
            st_ok, tok_ok = tracer.begin_request("tok-stdlib", "req-stdlib")
            _ = dict(os.environ)
            tracer.end_request(st_ok, tok_ok, completed=True)
        finally:
            tracer.uninstall()

        spans = [json.loads(line) for line in (cdir / f"{os.getpid()}.ndjson").read_text().splitlines()]
        by_tok = {s["testToken"]: s for s in spans if s["kind"] == "server_request"}
        for label in ("keys", "items", "values", "list", "dict", "copy"):
            sp = by_tok[f"tok-{label}"]
            assert sp.get("unskippable") is True, f"{label} was not marked unskippable"
            assert sp.get("unskippableReason") == "full-env", f"{label} got reason {sp.get('unskippableReason')}"
        assert not by_tok["tok-stdlib"].get("unskippable")


class TestSigtermFlush:
    def _dirty_background(self, tracer: ServerTracer) -> None:
        tracer._bg_state.add_asset("templates/card.html")
        tracer._bg_has_repo_code = True
        tracer._bg_dirty = True

    def test_sigterm_flush_chains_after_flushing(self, tmp_path: Path) -> None:
        if not hasattr(signal, "SIGTERM"):
            pytest.skip("SIGTERM unavailable")
        tracer = ServerTracer(
            repo_root=tmp_path, collector_dir=tmp_path / "col", nonce="sigterm-chain"
        )
        original = signal.getsignal(signal.SIGTERM)
        calls: list[tuple[int, bool]] = []

        def prev_handler(signum: int, frame: Any) -> None:
            flushed = any(s["kind"] == "background_frame" for s in tracer.emitted_spans)
            calls.append((signum, flushed))

        signal.signal(signal.SIGTERM, prev_handler)
        try:
            tracer._install_sigterm_flush()
            assert signal.getsignal(signal.SIGTERM) is tracer._sigterm_handler
            self._dirty_background(tracer)
            os.kill(os.getpid(), signal.SIGTERM)
            deadline = time.time() + 5
            while time.time() < deadline and not calls:
                time.sleep(0.02)
            assert calls == [(signal.SIGTERM, True)]
            tracer._restore_sigterm_flush()
            assert signal.getsignal(signal.SIGTERM) is prev_handler
        finally:
            signal.signal(signal.SIGTERM, original)

    def test_sigterm_handler_not_installed_off_main_thread(self, tmp_path: Path) -> None:
        if not hasattr(signal, "SIGTERM"):
            pytest.skip("SIGTERM unavailable")
        tracer = ServerTracer(
            repo_root=tmp_path, collector_dir=tmp_path / "col", nonce="sigterm-thread"
        )
        before = signal.getsignal(signal.SIGTERM)
        thread = threading.Thread(target=tracer._install_sigterm_flush)
        thread.start()
        thread.join(timeout=5)
        assert tracer._sigterm_handler is None
        assert signal.getsignal(signal.SIGTERM) == before

    def test_sigterm_flush_subprocess_default_termination(self, tmp_path: Path) -> None:
        if not hasattr(signal, "SIGTERM"):
            pytest.skip("SIGTERM unavailable")
        collector = tmp_path / "col"
        collector.mkdir()
        ready = tmp_path / "ready.txt"
        script = tmp_path / "srv.py"
        python_root = str(REPO_ROOT / "src" / "adapters" / "python")
        script.write_text(
            "import sys, time\n"
            f"sys.path.insert(0, {python_root!r})\n"
            "from pathlib import Path\n"
            "from sfci_py.server_tracer import ServerTracer\n"
            "tracer = ServerTracer(repo_root=Path(sys.argv[1]), collector_dir=Path(sys.argv[2]), nonce='sub-nonce')\n"
            "tracer.install()\n"
            "tracer._bg_state.add_asset('templates/card.html')\n"
            "tracer._bg_has_repo_code = True\n"
            "tracer._bg_dirty = True\n"
            "tracer._is_server = True\n"
            "Path(sys.argv[3]).write_text('ready')\n"
            "while True:\n"
            "    time.sleep(0.05)\n",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, str(script), str(tmp_path), str(collector), str(ready)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.time() + 15
            while time.time() < deadline and not ready.exists():
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
            assert ready.exists(), f"server never became ready, rc={proc.poll()}"
            proc.terminate()
            returncode = proc.wait(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        assert returncode == -signal.SIGTERM
        kinds: list[str] = []
        bg_assets: list[str] = []
        for ndjson in collector.glob("*.ndjson"):
            for line in ndjson.read_text(encoding="utf-8").splitlines():
                span = json.loads(line)
                kinds.append(str(span.get("kind")))
                if span.get("kind") == "background_frame":
                    bg_assets.extend(span.get("assets") or ())
        assert "background_frame" in kinds
        assert "templates/card.html" in bg_assets

    @pytest.mark.parametrize("lock_attr", ["_state_lock", "_write_lock"])
    def test_sigterm_while_holding_lock_flushes_without_deadlock(
        self, tmp_path: Path, lock_attr: str
    ) -> None:
        if not hasattr(signal, "SIGTERM"):
            pytest.skip("SIGTERM unavailable")
        collector = tmp_path / "col"
        collector.mkdir()
        ready = tmp_path / "ready.txt"
        script = tmp_path / "srv_locked.py"
        python_root = str(REPO_ROOT / "src" / "adapters" / "python")
        script.write_text(
            "import sys, time\n"
            f"sys.path.insert(0, {python_root!r})\n"
            "from pathlib import Path\n"
            "from sfci_py.server_tracer import ServerTracer\n"
            "tracer = ServerTracer(repo_root=Path(sys.argv[1]), collector_dir=Path(sys.argv[2]), nonce='lock-nonce')\n"
            "tracer.install()\n"
            "tracer._bg_state.add_asset('templates/locked.html')\n"
            "tracer._bg_has_repo_code = True\n"
            "tracer._bg_dirty = True\n"
            "tracer._is_server = True\n"
            f"with getattr(tracer, {lock_attr!r}):\n"
            "    Path(sys.argv[3]).write_text('ready')\n"
            "    while True:\n"
            "        time.sleep(0.05)\n",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, str(script), str(tmp_path), str(collector), str(ready)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.time() + 15
            while time.time() < deadline and not ready.exists():
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
            assert ready.exists(), f"server never became ready, rc={proc.poll()}"
            proc.terminate()
            returncode = proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        assert returncode == -signal.SIGTERM
        bg_assets: list[str] = []
        for ndjson in collector.glob("*.ndjson"):
            for line in ndjson.read_text(encoding="utf-8").splitlines():
                span = json.loads(line)
                if span.get("kind") == "background_frame":
                    bg_assets.extend(span.get("assets") or ())
        assert "templates/locked.html" in bg_assets

    def test_sigterm_skips_flush_in_forked_child_pid(self, tmp_path: Path) -> None:
        if not hasattr(signal, "SIGTERM"):
            pytest.skip("SIGTERM unavailable")
        tracer = ServerTracer(
            repo_root=tmp_path, collector_dir=tmp_path / "col", nonce="sigterm-fork"
        )
        original = signal.getsignal(signal.SIGTERM)
        calls: list[int] = []
        signal.signal(signal.SIGTERM, lambda signum, _frame: calls.append(signum))
        try:
            tracer._install_sigterm_flush()
            self._dirty_background(tracer)
            tracer.pid = os.getpid() + 100000
            os.kill(os.getpid(), signal.SIGTERM)
            deadline = time.time() + 5
            while time.time() < deadline and not calls:
                time.sleep(0.02)
            assert calls == [signal.SIGTERM]
            assert tracer.emitted_spans == []
            tracer._restore_sigterm_flush()
        finally:
            signal.signal(signal.SIGTERM, original)

    def test_restore_sigterm_off_main_thread_preserves_prev_handler(self, tmp_path: Path) -> None:
        if not hasattr(signal, "SIGTERM"):
            pytest.skip("SIGTERM unavailable")
        tracer = ServerTracer(
            repo_root=tmp_path, collector_dir=tmp_path / "col", nonce="sigterm-restore"
        )
        original = signal.getsignal(signal.SIGTERM)
        sentinel = lambda signum, _frame: None
        signal.signal(signal.SIGTERM, sentinel)
        try:
            tracer._install_sigterm_flush()
            assert signal.getsignal(signal.SIGTERM) is tracer._sigterm_handler
            thread = threading.Thread(target=tracer._restore_sigterm_flush)
            thread.start()
            thread.join(timeout=5)
            # Off-main-thread restore must NOT drop handler state before main thread restores it.
            assert tracer._sigterm_handler is not None
            assert tracer._prev_sigterm_handler is sentinel
            assert signal.getsignal(signal.SIGTERM) is tracer._sigterm_handler
            tracer._restore_sigterm_flush()
            assert tracer._sigterm_handler is None
            assert signal.getsignal(signal.SIGTERM) is sentinel
        finally:
            signal.signal(signal.SIGTERM, original)


class TestInProcessServerTracer:
    def test_in_process_coexists_with_python_tracer_and_ignores_main_thread_outside_request(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        svc_py = tmp_path / "inproc_svc.py"
        svc_py.write_text(
            "import os\n"
            "VALUE = 0\n"
            "def route_value():\n"
            "    return 'route-v1'\n"
            "def read_flag():\n"
            "    return os.environ.get('SFCI_UNIT_FLAG')\n"
            "def mutate_main():\n"
            "    global VALUE\n"
            "    VALUE += 1\n",
            encoding="utf-8",
        )
        mod = _load_module_from_path("test_inproc_svc", svc_py)
        monkeypatch.setenv("SFCI_UNIT_FLAG", "flag-v1")

        from sfci_py.runner import PythonTracer

        collector_dir = tmp_path / "collector"
        py_tracer = PythonTracer(tmp_path, git_root=tmp_path)
        py_tracer.install()
        py_tracer.start_capture()
        server_tracer = ServerTracer(
            repo_root=tmp_path,
            collector_dir=collector_dir,
            nonce="n-inproc",
            in_process=True,
        )
        try:
            server_tracer.install()

            # Deferred activation: no sys.monitoring tool_id until an in-process app is wrapped.
            assert py_tracer._tool_id is not None
            assert server_tracer._tool_id is None
            assert server_tracer._in_process_deferred is True

            # Main-thread repo work before any request reaches PythonTracer, never ServerTracer.
            assert mod.read_flag() == "flag-v1"
            snap = py_tracer.snapshot_current()
            assert ("inproc_svc.py", "read_flag") in snap["funcs"]
            assert "SFCI_UNIT_FLAG" in snap["env"]
            server_tracer.flush()
            assert server_tracer.emitted_spans == []

            # Manually driven WSGI request on a daemon server thread records the request span.
            seen_env: dict[str, Any] = {}

            def wsgi_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
                seen_env.clear()
                seen_env.update(environ)
                val = mod.route_value()
                flag = mod.read_flag()
                start_response("200 OK", [("Content-Type", "text/plain")])
                return [f"{val}:{flag}".encode()]

            wrapped = server_tracer.wrap_wsgi_app(wsgi_app)
            # Distinct sys.monitoring tool_ids let both tracers run side by side once wrapped.
            assert server_tracer._tool_id is not None
            assert server_tracer._in_process_deferred is False
            assert py_tracer._tool_id != server_tracer._tool_id
            captured: list[bytes] = []

            def run_request() -> None:
                captured.extend(
                    wrapped(
                        {
                            "REQUEST_METHOD": "GET",
                            "PATH_INFO": "/inproc",
                            "QUERY_STRING": "x=1&__sfci_tid=drop&__sfci_rid=drop2",
                            "SERVER_NAME": "127.0.0.1",
                            "SERVER_PORT": "5000",
                            "HTTP_X_SFCI_TEST_ID": "tok-inproc",
                            "HTTP_X_SFCI_REQ_ID": "req-inproc",
                        },
                        lambda status, headers, exc_info=None: None,
                    )
                )

            thread = threading.Thread(target=run_request, name="sfci-test-server")
            thread.start()
            thread.join(timeout=5)
            assert captured == [b"route-v1:flag-v1"]
            assert "HTTP_X_SFCI_TEST_ID" not in seen_env
            assert "HTTP_X_SFCI_REQ_ID" not in seen_env
            assert "__sfci_tid" not in seen_env["QUERY_STRING"]

            kinds = [s.get("kind") for s in server_tracer.emitted_spans]
            assert kinds == ["server_boot", "server_request"]
            boot = server_tracer.emitted_spans[0]
            req = server_tracer.emitted_spans[1]
            assert boot["pid"] == os.getpid()
            assert boot["port"] == 5000
            assert req["completed"] is True
            assert req["testToken"] == "tok-inproc"
            assert req["reqId"] == "req-inproc"
            assert "inproc_svc.py::route_value" in req["functions"]
            assert "inproc_svc.py::read_flag" in req["functions"]
            assert "SFCI_UNIT_FLAG" in req["envKeys"]

            # Main-thread execution outside a request after boot must not create a background
            # frame / background-worker taint or smear into server spans.
            mod.mutate_main()
            server_tracer.flush()
            assert [s.get("kind") for s in server_tracer.emitted_spans] == ["server_boot", "server_request"]
            assert not any(s.get("kind") == "background_frame" for s in server_tracer.emitted_spans)
        finally:
            server_tracer.uninstall()
            py_tracer.uninstall()
            sys.modules.pop("test_inproc_svc", None)

    def test_in_process_late_bound_werkzeug_make_server_none_custom_wsgi(self, tmp_path: Path) -> None:
        from werkzeug.serving import make_server

        svc_py = tmp_path / "late_wsgi_svc.py"
        svc_py.write_text(
            "def custom_route():\n"
            "    return 'custom-v1'\n",
            encoding="utf-8",
        )
        mod = _load_module_from_path("test_late_wsgi_svc", svc_py)
        collector_dir = tmp_path / "collector"
        tracer = ServerTracer(
            repo_root=tmp_path,
            collector_dir=collector_dir,
            nonce="n-late-werkzeug",
            in_process=True,
        )
        tracer.install()
        srv = None
        thread = None
        try:
            class Middleware:
                def __init__(self, inner: Any) -> None:
                    self.inner = inner

                def __call__(self, environ: dict[str, Any], start_response: Any) -> Any:
                    return self.inner(environ, start_response)

            seen_headers: dict[str, Any] = {}

            def inner_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
                seen_headers.clear()
                seen_headers.update(environ)
                body = mod.custom_route().encode()
                start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))])
                return [body]

            srv = make_server("127.0.0.1", 0, None, threaded=True)
            srv.app = Middleware(inner_app)
            get_app = getattr(srv, "get_app", None)
            assert callable(get_app)
            wrapped_app = get_app()
            assert getattr(wrapped_app, "_sfci_wsgi_wrapped", False) is True
            port = int(srv.server_port)

            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(
                    "GET",
                    "/late",
                    headers={"X-SFCI-Test-Id": "tok-late", "X-SFCI-Req-Id": "req-late"},
                )
                resp = conn.getresponse()
                body = resp.read()
                assert resp.status == 200
                assert body == b"custom-v1"
            finally:
                conn.close()
            assert "HTTP_X_SFCI_TEST_ID" not in seen_headers
            assert "HTTP_X_SFCI_REQ_ID" not in seen_headers

            # BaseHTTPRequestHandler finishes the request span after the response is written.
            srv.shutdown()
            thread.join(timeout=5)
            srv = None
            thread = None

            tracer.flush()
            kinds = [s.get("kind") for s in tracer.emitted_spans]
            assert kinds == ["server_boot", "server_request"]
            req = tracer.emitted_spans[1]
            assert req["completed"] is True
            assert req["testToken"] == "tok-late"
            assert req["reqId"] == "req-late"
            assert "late_wsgi_svc.py::custom_route" in req["functions"]
            assert req.get("unskippable") is not True
        finally:
            if srv is not None:
                srv.shutdown()
            if thread is not None:
                thread.join(timeout=5)
            tracer.uninstall()
            sys.modules.pop("test_late_wsgi_svc", None)

    def test_in_process_background_thread_external_socket_taints_boot_and_background(
        self, tmp_path: Path
    ) -> None:
        import socket

        collector_dir = tmp_path / "collector"
        internal_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        internal_listener.bind(("127.0.0.1", 0))
        internal_listener.listen(1)
        internal_port = internal_listener.getsockname()[1]

        ext_loopback = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ext_loopback.bind(("127.0.0.1", 0))
        ext_loopback.listen(4)
        ext_loopback_port = ext_loopback.getsockname()[1]

        tracer = ServerTracer(
            repo_root=tmp_path,
            collector_dir=collector_dir,
            nonce="n-bg-sock",
            in_process=True,
            is_internal_port=lambda p: p == internal_port,
        )
        tracer.install()
        try:
            def bg_boot_connect() -> None:
                # Internal Playwright/CDP loopback port must be ignored.
                dummy_int = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sys.audit("socket.connect", dummy_int, ("127.0.0.1", internal_port))
                finally:
                    dummy_int.close()

                # Unhooked loopback socket must emit socket_event.
                with socket.create_connection(("127.0.0.1", ext_loopback_port), timeout=2):
                    pass

                # External (non-loopback) socket must taint server_boot and emit socket_event.
                dummy_ext = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sys.audit("socket.connect", dummy_ext, ("203.0.113.10", 8080))
                finally:
                    dummy_ext.close()

            t1 = threading.Thread(target=bg_boot_connect, name="server-boot-bg")
            t1.start()
            t1.join(timeout=5)

            # Wrapping and serving a request emits server_boot containing the boot taint.
            def wsgi_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
                start_response("200 OK", [("Content-Type", "text/plain")])
                return [b"ok"]

            wrapped = tracer.wrap_wsgi_app(wsgi_app)
            wrapped(
                {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/one",
                    "QUERY_STRING": "",
                    "SERVER_NAME": "127.0.0.1",
                    "SERVER_PORT": "5001",
                    "HTTP_X_SFCI_TEST_ID": "tok-1",
                    "HTTP_X_SFCI_REQ_ID": "req-1",
                },
                lambda status, headers, exc_info=None: None,
            )

            boot_spans = [s for s in tracer.emitted_spans if s.get("kind") == "server_boot"]
            assert len(boot_spans) == 1
            assert boot_spans[0].get("unskippable") is True
            assert boot_spans[0].get("unskippableReason") == "external-socket"

            sock_addrs = {
                (s.get("host"), s.get("port"))
                for s in tracer.emitted_spans
                if s.get("kind") == "socket_event"
            }
            assert ("127.0.0.1", internal_port) not in sock_addrs
            assert ("127.0.0.1", ext_loopback_port) in sock_addrs
            assert ("203.0.113.10", 8080) in sock_addrs

            # Between requests (post-boot background mode), an external socket on a
            # non-main thread must flush a tainted background_frame span.
            def bg_between_connect() -> None:
                dummy_bg = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sys.audit("socket.connect", dummy_bg, ("203.0.113.20", 9090))
                finally:
                    dummy_bg.close()

            t2 = threading.Thread(target=bg_between_connect, name="server-between-bg")
            t2.start()
            t2.join(timeout=5)
            tracer.flush()

            bg_spans = [s for s in tracer.emitted_spans if s.get("kind") == "background_frame"]
            assert len(bg_spans) == 1
            assert bg_spans[0].get("unskippable") is True
            assert bg_spans[0].get("unskippableReason") == "external-socket"
            sock_addrs_after = {
                (s.get("host"), s.get("port"))
                for s in tracer.emitted_spans
                if s.get("kind") == "socket_event"
            }
            assert ("203.0.113.20", 9090) in sock_addrs_after
        finally:
            tracer.uninstall()
            internal_listener.close()
            ext_loopback.close()

    def test_in_process_main_thread_full_env_read_does_not_taint_server_boot(
        self, tmp_path: Path
    ) -> None:
        env_py = tmp_path / "env_reader_svc.py"
        env_py.write_text(
            "import os\n"
            "def dump_env():\n"
            "    return dict(os.environ)\n",
            encoding="utf-8",
        )
        mod = _load_module_from_path("test_env_reader_svc", env_py)
        tracer = ServerTracer(
            repo_root=tmp_path,
            collector_dir=tmp_path / "collector",
            nonce="n-full-env",
            in_process=True,
        )
        tracer.install()
        try:
            _ = mod.dump_env()
            def wsgi_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
                start_response("200 OK", [("Content-Type", "text/plain")])
                return [b"ok"]

            wrapped = tracer.wrap_wsgi_app(wsgi_app)
            wrapped(
                {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/ok",
                    "QUERY_STRING": "",
                    "SERVER_NAME": "127.0.0.1",
                    "SERVER_PORT": "5002",
                    "HTTP_X_SFCI_TEST_ID": "tok-env",
                    "HTTP_X_SFCI_REQ_ID": "req-env",
                },
                lambda status, headers, exc_info=None: None,
            )
            boot_spans = [s for s in tracer.emitted_spans if s.get("kind") == "server_boot"]
            assert len(boot_spans) == 1
            assert boot_spans[0].get("unskippable") is not True
        finally:
            tracer.uninstall()
            sys.modules.pop("test_env_reader_svc", None)

    def test_in_process_pre_wrap_background_thread_captures_env_and_funcs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bg_py = tmp_path / "bg_prewrap_svc.py"
        bg_py.write_text(
            "import os\n"
            "def read_boot_banner():\n"
            "    return os.environ.get('PREWRAP_BANNER_CFG', 'default')\n"
            "def read_boot_secret():\n"
            "    return os.environ.get('PREWRAP_API_SECRET', '')\n",
            encoding="utf-8",
        )
        mod = _load_module_from_path("test_bg_prewrap_svc", bg_py)
        monkeypatch.setenv("PREWRAP_BANNER_CFG", "hello-v1")
        monkeypatch.setenv("PREWRAP_API_SECRET", "super-secret-value-123456")
        tracer = ServerTracer(
            repo_root=tmp_path,
            collector_dir=tmp_path / "collector",
            nonce="n-prewrap-bg",
            in_process=True,
        )
        tracer.install()
        try:
            # Before any wrap_wsgi_app / begin_request, a non-main server thread
            # reads env keys from repo code. Both env keys and repo functions must
            # be recorded into boot_state instead of being dropped.
            done = threading.Event()
            def bg_init() -> None:
                try:
                    mod.read_boot_banner()
                    mod.read_boot_secret()
                finally:
                    done.set()

            th = threading.Thread(target=bg_init, name="prewrap-bg")
            th.start()
            assert done.wait(timeout=5)
            th.join(timeout=5)

            assert "PREWRAP_BANNER_CFG" in tracer._boot_state.env_keys
            assert tracer._boot_state.unskippable is True
            assert tracer._boot_state.unskippable_reason == "secret-env"
            boot_funcs = tracer._boot_state.to_edges_dict().get("functions", [])
            assert "bg_prewrap_svc.py::read_boot_banner" in boot_funcs
            assert "bg_prewrap_svc.py::read_boot_secret" in boot_funcs
        finally:
            tracer.uninstall()
            sys.modules.pop("test_bg_prewrap_svc", None)
