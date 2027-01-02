#!/usr/bin/env python3
"""
24-case adversarial Python + Playwright E2E battle-test gauntlet.

Every case drives the REAL shipping path:
  `node src/action-entry.ts` -> `pytest -p sfci_py.pytest_sfci` -> `server_tracer` / `browser_tracer` -> `src/cli.ts`

Every bug case:
  1. Asserts ground truth ACTUALLY fails in a fresh pytest process (no vacuous passes)
  2. Runs selection AND execution through the real `src/action-entry.ts` pipeline
  3. Verifies non-zero exit code and zero missed ground-truth failures (and exit 0 on skip cases)
  4. Enforces >= 60% skip floors on modular backend route and browser ES module edits
     (>= 50% for in-process and filtered-env subprocess E2E regressions)
  5. Fails loudly (exit 1) when Playwright or Chromium is unavailable (never skips)
"""
from __future__ import annotations

import hashlib
import json
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

GAUNTLET_DIR = Path(__file__).resolve().parent
if str(GAUNTLET_DIR) not in sys.path:
    sys.path.insert(0, str(GAUNTLET_DIR))

from gauntlet_common import (  # noqa: E402
    ACTION_ENTRY,
    NODE_BIN as _NODE_BIN,
    PY_ADAPTER_DIR,
    SFCI_ROOT,
    clean_base_env as _base_clean_env,
    clear_pycache as _clear_pycache,
    decode_graph_tests as _decode_graph_tests,
    edit_file as _shared_edit,
    init_git as _init_git,
    make_resetter as _shared_make_resetter,
)

EXPECTED_PY_E2E_CASES = 24
GAUNTLET_HMAC_KEY = "sfci-gauntlet-e2e-hmac-key-never-leak-32b"

if str(PY_ADAPTER_DIR) not in sys.path:
    sys.path.insert(0, str(PY_ADAPTER_DIR))

from sfci_py.runner import is_secret_env_key  # noqa: E402, F401


def _clean_base_env() -> dict[str, str]:
    return _base_clean_env(extra_env={"PYTHONDONTWRITEBYTECODE": "1"})


def _ensure_playwright_and_chromium(py_bin: str) -> tuple[bool, str]:
    """Verify Playwright and headless Chromium are usable in py_bin; never skip."""
    probe = (
        "from playwright.sync_api import sync_playwright\n"
        "with sync_playwright() as p:\n"
        "    b = p.chromium.launch(headless=True)\n"
        "    page = b.new_page()\n"
        "    page.set_content('<p>ok</p>')\n"
        "    assert page.locator('p').text_content() == 'ok'\n"
        "    b.close()\n"
        "print('PW_OK')\n"
    )
    try:
        proc = subprocess.run(
            [py_bin, "-c", probe],
            env=_clean_base_env(),
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception as exc:
        return False, f"Failed to probe Playwright/Chromium with {py_bin}: {exc}"
    if proc.returncode != 0 or "PW_OK" not in proc.stdout:
        detail = (proc.stderr or proc.stdout or "").strip()
        return False, (
            f"Playwright/Chromium unavailable in {py_bin} (exit={proc.returncode}). "
            f"Install playwright and chromium-headless-shell; missing browser is a hard failure. "
            f"{detail[:400]}"
        )
    return True, "ok"


def _parse_failed(output: str) -> list[str]:
    failed = []
    for line in output.splitlines():
        m = re.match(r"^(?:FAILED|ERROR)\s+([^\s]+)", line.strip())
        if m:
            failed.append(m.group(1))
    return sorted(set(failed))


def _run_pytest_gt(
    root: Path,
    py_bin: str,
    env_overrides: dict[str, str] | None = None,
    pytest_args: list[str] | None = None,
) -> tuple[int, list[str], str]:
    env = _clean_base_env()
    if env_overrides:
        env.update(env_overrides)
    cmd = [py_bin, "-m", "pytest", *(pytest_args or ["-q", "--tb=short"])]
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return proc.returncode, _parse_failed(out), out


def _run_action_entry(
    root: Path,
    mode: str,
    py_bin: str,
    env_overrides: dict[str, str] | None = None,
    hmac_key: str | None = GAUNTLET_HMAC_KEY,
    disable_strace: bool = False,
    pytest_args: str = "-q --tb=short",
) -> tuple[int, dict[str, str], str]:
    with tempfile.NamedTemporaryFile(prefix="sfci-e2e-ghout-", suffix=".txt", delete=False) as tf:
        gh_out = Path(tf.name)
    try:
        env = _clean_base_env()
        env["SFCI_INPUT_MODE"] = mode
        env["SFCI_INPUT_LANGUAGE"] = "python"
        env["SFCI_INPUT_SCOPE"] = str(root)
        env["SFCI_INPUT_PYTHON_BIN"] = py_bin
        env["SFCI_INPUT_PYTEST_ARGS"] = pytest_args
        env["GITHUB_OUTPUT"] = str(gh_out)
        if disable_strace:
            env["SFCI_DISABLE_STRACE"] = "1"
        if hmac_key is not None:
            env["SFCI_HMAC_KEY"] = hmac_key
        if env_overrides:
            env.update(env_overrides)
        proc = subprocess.run(
            [_NODE_BIN, str(ACTION_ENTRY)],
            cwd=str(SFCI_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        outputs: dict[str, str] = {}
        if gh_out.exists():
            for line in gh_out.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    outputs[k.strip()] = v.strip()
        return proc.returncode, outputs, (proc.stdout or "") + "\n" + (proc.stderr or "")
    finally:
        gh_out.unlink(missing_ok=True)


def _edit(root: Path, rel: str, old: str, new: str) -> None:
    _shared_edit(root, rel, old, new, clear_py=True)


def _make_resetter(root: Path, graph_path: Path, raw_graph_text: str) -> Callable[[], None]:
    return _shared_make_resetter(
        root,
        graph_path,
        raw_graph_text,
        ignore_parts=(".git", ".sfci", ".pytest_cache", "__pycache__"),
        clear_py=True,
    )


def _conftest_server_snippet(server_script: str, extra_args: str = "") -> str:
    return (
        "import socket, subprocess, sys, time\n"
        "from pathlib import Path\n"
        "import pytest\n"
        "from playwright.sync_api import sync_playwright\n"
        "\n"
        "ROOT = Path(__file__).resolve().parent\n"
        "\n"
        "def _free_port():\n"
        "    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:\n"
        "        s.bind(('127.0.0.1', 0))\n"
        "        return int(s.getsockname()[1])\n"
        "\n"
        "def _wait_port(port, timeout=10.0):\n"
        "    deadline = time.time() + timeout\n"
        "    while time.time() < deadline:\n"
        "        try:\n"
        "            with socket.create_connection(('127.0.0.1', port), timeout=0.2):\n"
        "                return\n"
        "        except OSError:\n"
        "            time.sleep(0.05)\n"
        f"    raise RuntimeError(f'Server did not bind port {{port}}')\n"
        "\n"
        "@pytest.fixture(scope='session')\n"
        "def server_url():\n"
        "    port = _free_port()\n"
        f"    proc = subprocess.Popen([sys.executable, str(ROOT / {server_script!r}), str(port){extra_args}], "
        "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "    try:\n"
        "        _wait_port(port)\n"
        "        yield f'http://127.0.0.1:{port}'\n"
        "    finally:\n"
        "        proc.terminate()\n"
        "        try:\n"
        "            proc.wait(timeout=5)\n"
        "        except subprocess.TimeoutExpired:\n"
        "            proc.kill()\n"
        "            proc.wait(timeout=5)\n"
        "\n"
        "@pytest.fixture(scope='session')\n"
        "def browser():\n"
        "    with sync_playwright() as p:\n"
        "        b = p.chromium.launch(headless=True)\n"
        "        try:\n"
        "            yield b\n"
        "        finally:\n"
        "            b.close()\n"
    )


def run_py_e2e_cases(py_bin: str) -> int:
    """Run all 24 adversarial Python+Playwright E2E cases and return count of failures."""
    failures = 0
    seen = 0

    def report(ok: bool, label: str, detail: str = "") -> None:
        nonlocal failures, seen
        seen += 1
        if not ok:
            failures += 1
        status = "PASS" if ok else "FAIL"
        print(f"{status:10s} | py-e2e           | {label}")
        if not ok and detail:
            print(detail[:700])

    def verify_select_case(
        *,
        label: str,
        root: Path,
        reset: Callable[[], None],
        mutate: Callable[[], None],
        expect_fail: bool,
        min_skip_pct: float | None = None,
        expect_run_all: bool = False,
        env_overrides: dict[str, str] | None = None,
        hmac_key: str | None = GAUNTLET_HMAC_KEY,
        must_catch: set[str] | None = None,
        must_skip: set[str] | None = None,
        extra_check: Callable[[dict[str, str], str, set[str]], tuple[bool, str]] | None = None,
    ) -> None:
        reset()
        mutate()
        gt_rc, gt_failed_list, gt_out = _run_pytest_gt(root, py_bin, env_overrides=env_overrides)
        gt_failed = set(gt_failed_list)
        if expect_fail and (gt_rc == 0 or not gt_failed):
            report(False, label, f"VACUOUS: expected ground-truth failure but got rc={gt_rc}\n{gt_out}")
            return
        if not expect_fail and gt_rc != 0:
            report(False, label, f"UNEXPECTED GT FAILURE: rc={gt_rc} failed={gt_failed_list}\n{gt_out}")
            return

        sel_rc, outputs, sel_out = _run_action_entry(
            root, "select", py_bin, env_overrides=env_overrides, hmac_key=hmac_key
        )
        sel_failed = set(_parse_failed(sel_out))
        skip_pct = float(outputs.get("skip-pct") or 0.0)
        run_all_out = outputs.get("run-all") == "true"

        missed = sorted(gt_failed - sel_failed) if expect_fail else []
        repro_ok = (sel_rc != 0 and not missed) if expect_fail else (sel_rc == 0)
        run_all_ok = run_all_out == expect_run_all
        prec_ok = min_skip_pct is None or skip_pct >= min_skip_pct
        catch_ok = (must_catch is None) or (must_catch <= sel_failed)
        skip_ok = True
        if must_skip is not None:
            # Ensure skipped tests were NOT reported as run/failed and count matches if 0 expected
            for tid in must_skip:
                if tid in sel_failed:
                    skip_ok = False
        extra_ok, extra_detail = (True, "") if extra_check is None else extra_check(outputs, sel_out, gt_failed)
        ok = repro_ok and run_all_ok and prec_ok and catch_ok and skip_ok and extra_ok
        detail = (
            f"gt_rc={gt_rc} gt_failed={sorted(gt_failed)} sel_rc={sel_rc} sel_failed={sorted(sel_failed)} "
            f"missed={missed} out={outputs} extra={extra_detail}\n{sel_out}"
        )
        report(ok, f"{label} (skip {skip_pct:.1f}%)", "" if ok else detail)

    pw_ok, pw_msg = _ensure_playwright_and_chromium(py_bin)
    if not pw_ok:
        print(f"FAIL       | py-e2e           | Playwright/Chromium check failed: {pw_msg}")
        return EXPECTED_PY_E2E_CASES

    # ------------------------------------------------------------------
    # Group A: Cases 01-08, 15, 19 (modular Python routes, browser ES modules,
    #          comment-only, boot middleware, RAM-cached template & static,
    #          CSS layout/visibility, migrations dirReads, meta.e2eMode)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-a-") as td:
        r = Path(td)
        (r / "server").mkdir()
        (r / "static").mkdir()
        (r / "templates").mkdir()
        (r / "migrations").mkdir()
        (r / "migrations" / "001_init.sql").write_text("CREATE TABLE items (id INT);\n", encoding="utf-8")
        (r / "templates" / "card.html").write_text("<div class='card'>card-v1</div>", encoding="utf-8")
        (r / "static" / "banner.txt").write_text("banner-v1", encoding="utf-8")
        (r / "static" / "styles.css").write_text("#box { display: block; width: 120px; height: 40px; }\n", encoding="utf-8")
        (r / "server" / "__init__.py").write_text("", encoding="utf-8")
        (r / "server" / "unreferenced_seed.py").write_text("SEED_VERSION = 1\n", encoding="utf-8")
        (r / "server" / "middleware.py").write_text(
            "BOOT_TAG = 'mw-v1'\n"
            "\n"
            "def apply_header_value():\n"
            "    return BOOT_TAG\n",
            encoding="utf-8",
        )
        routes_lines = [
            "import functools, os",
            "from pathlib import Path",
            "ROOT = Path(__file__).resolve().parents[1]",
            "",
            "def unused_py_helper():",
            "    return 'unused-v1'",
            "",
        ]
        for i in range(5):
            routes_lines.extend([
                f"def handle_r{i}():",
                f"    return 'route-val-{i}'",
                "",
            ])
        routes_lines.extend([
            "@functools.lru_cache(maxsize=8)",
            "def load_template_cached(name):",
            "    return (ROOT / 'templates' / name).read_text(encoding='utf-8')",
            "",
            "@functools.lru_cache(maxsize=8)",
            "def load_static_cached(name):",
            "    return (ROOT / 'static' / name).read_text(encoding='utf-8')",
            "",
            "def count_migrations():",
            "    return len([f for f in os.listdir(ROOT / 'migrations') if f.endswith('.sql')])",
            "",
        ])
        (r / "server" / "routes.py").write_text("\n".join(routes_lines), encoding="utf-8")

        (r / "server" / "app.py").write_text(
            "import http.server, json, sys\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "sys.path.insert(0, str(ROOT))\n"
            "from server import middleware, routes\n"
            "\n"
            "BOOT_MW = middleware.apply_header_value()\n"
            "\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def _send(self, body, ctype='text/plain', status=200):\n"
            "        data = body.encode('utf-8') if isinstance(body, str) else body\n"
            "        self.send_response(status)\n"
            "        self.send_header('Content-Type', ctype)\n"
            "        self.send_header('X-Boot-MW', BOOT_MW)\n"
            "        self.send_header('Content-Length', str(len(data)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(data)\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p.startswith('/api/r') and len(p) == 7 and p[6].isdigit():\n"
            "            fn = getattr(routes, f'handle_r{p[6]}')\n"
            "            return self._send(json.dumps({'val': fn(), 'mw': BOOT_MW}), 'application/json')\n"
            "        if p == '/api/tpl':\n"
            "            return self._send(routes.load_template_cached('card.html'), 'text/html')\n"
            "        if p == '/api/banner':\n"
            "            return self._send(routes.load_static_cached('banner.txt'), 'text/plain')\n"
            "        if p == '/api/migrations':\n"
            "            return self._send(json.dumps({'count': routes.count_migrations()}), 'application/json')\n"
            "        if p == '/static/features.js':\n"
            "            return self._send((ROOT / 'static' / 'features.js').read_bytes(), 'application/javascript')\n"
            "        if p == '/static/styles.css':\n"
            "            return self._send((ROOT / 'static' / 'styles.css').read_bytes(), 'text/css')\n"
            "        if p.startswith('/page_'):\n"
            "            return self._send((ROOT / 'static' / p.lstrip('/')).read_bytes(), 'text/html')\n"
            "        return self._send('not found', 'text/plain', 404)\n"
            "\n"
            "if __name__ == '__main__':\n"
            "    port = int(sys.argv[1])\n"
            "    srv = http.server.ThreadingHTTPServer(('127.0.0.1', port), Handler)\n"
            "    srv.serve_forever()\n",
            encoding="utf-8",
        )

        js_lines = [
            "export function unusedBrowserHelper() {",
            "  return 'unused-js-v1';",
            "}",
        ]
        for i in range(5):
            js_lines.extend([
                f"export function feature_{i}() {{",
                f"  return 'js-val-{i}';",
                "}",
            ])
        (r / "static" / "features.js").write_text("\n".join(js_lines) + "\n", encoding="utf-8")

        for i in range(5):
            (r / "static" / f"page_r{i}.html").write_text(
                f"<!doctype html><html><body><div id='out'></div>"
                f"<script>fetch('/api/r{i}').then(r=>r.json()).then(d=>{{document.getElementById('out').textContent=d.val+'|'+d.mw;}})</script>"
                f"</body></html>",
                encoding="utf-8",
            )
            (r / "static" / f"page_js{i}.html").write_text(
                f"<!doctype html><html><body><div id='out'></div>"
                f"<script type='module'>import {{ feature_{i} }} from '/static/features.js';"
                f"document.getElementById('out').textContent = feature_{i}();</script>"
                f"</body></html>",
                encoding="utf-8",
            )

        (r / "static" / "page_css.html").write_text(
            "<!doctype html><html><head><link rel='stylesheet' href='/static/styles.css'></head>"
            "<body><div id='box'>visible</div></body></html>",
            encoding="utf-8",
        )
        (r / "static" / "page_cache.html").write_text(
            "<!doctype html><html><body><div id='tpl'></div><div id='ban'></div>"
            "<script>"
            "Promise.all([fetch('/api/tpl').then(r=>r.text()), fetch('/api/banner').then(r=>r.text())])"
            ".then(([t, b]) => { document.getElementById('tpl').innerHTML = t; document.getElementById('ban').textContent = b; });"
            "</script></body></html>",
            encoding="utf-8",
        )
        (r / "static" / "page_mig.html").write_text(
            "<!doctype html><html><body><div id='out'></div>"
            "<script>fetch('/api/migrations').then(r=>r.json()).then(d=>{{document.getElementById('out').textContent=String(d.count);}})</script>"
            "</body></html>",
            encoding="utf-8",
        )
        (r / "conftest.py").write_text(_conftest_server_snippet("server/app.py"), encoding="utf-8")

        test_lines = [
            "def _visit_text(browser, url, sel='#out', expected=''):",
            "    ctx = browser.new_context()",
            "    page = ctx.new_page()",
            "    page.goto(url)",
            "    page.wait_for_function(f\"document.querySelector({sel!r}) && document.querySelector({sel!r}).textContent.length > 0\")",
            "    txt = page.locator(sel).text_content()",
            "    ctx.close()",
            "    assert txt == expected, f'got {txt!r}, expected {expected!r}'",
            "",
        ]
        for i in range(5):
            test_lines.append(
                f"def test_route_{i}(browser, server_url): _visit_text(browser, f'{{server_url}}/page_r{i}.html', '#out', 'route-val-{i}|mw-v1')"
            )
            test_lines.append(
                f"def test_js_{i}(browser, server_url): _visit_text(browser, f'{{server_url}}/page_js{i}.html', '#out', 'js-val-{i}')"
            )
        test_lines.extend([
            "def test_css_visibility(browser, server_url):",
            "    ctx = browser.new_context()",
            "    page = ctx.new_page()",
            "    page.goto(f'{server_url}/page_css.html')",
            "    vis = page.locator('#box').is_visible()",
            "    ctx.close()",
            "    assert vis is True",
            "",
            "def _check_ram_cache(browser, server_url):",
            "    ctx = browser.new_context()",
            "    page = ctx.new_page()",
            "    page.goto(f'{server_url}/page_cache.html')",
            "    page.wait_for_function(\"document.querySelector('#ban').textContent.length > 0\")",
            "    tpl = page.locator('#tpl').text_content()",
            "    ban = page.locator('#ban').text_content()",
            "    ctx.close()",
            "    assert tpl == 'card-v1' and ban == 'banner-v1', f'got tpl={tpl!r} ban={ban!r}'",
            "",
            "def test_ram_cache_1_warm(browser, server_url): _check_ram_cache(browser, server_url)",
            "def test_ram_cache_2_hit(browser, server_url): _check_ram_cache(browser, server_url)",
            "def test_migrations_count(browser, server_url): _visit_text(browser, f'{server_url}/page_mig.html', '#out', '1')",
        ])
        (r / "test_app.py").write_text("\n".join(test_lines) + "\n", encoding="utf-8")
        _init_git(r)

        gt_rc, gt_base, gt_out = _run_pytest_gt(r, py_bin)
        if gt_rc != 0 or gt_base:
            report(False, "Group A baseline failed", gt_out)
            return EXPECTED_PY_E2E_CASES
        rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "Group A record failed", rec_out)
            return EXPECTED_PY_E2E_CASES
        raw_g = gpath.read_text(encoding="utf-8")
        graph_a = json.loads(raw_g)
        decoded_a = _decode_graph_tests(graph_a)
        reset_a = _make_resetter(r, gpath, raw_g)

        # Case 01: Isolated backend Python route regression + >= 60% skip floor
        verify_select_case(
            label="E2E-01. Isolated backend Python route regression (>=60% skip)",
            root=r,
            reset=reset_a,
            mutate=lambda: _edit(r, "server/routes.py", "return 'route-val-2'", "return 'route-val-2-BROKEN'"),
            expect_fail=True,
            min_skip_pct=60.0,
            must_catch={"test_app.py::test_route_2"},
        )
        # Case 02: Unused sibling Python function skip
        verify_select_case(
            label="E2E-02. Unused sibling Python function skip",
            root=r,
            reset=reset_a,
            mutate=lambda: _edit(r, "server/routes.py", "return 'unused-v1'", "return 'unused-v2'"),
            expect_fail=False,
            min_skip_pct=99.0,
            extra_check=lambda out, _s, _g: (
                out.get("selected-tests") == "0" and out.get("run-all") == "false",
                f"expected 0 selected, got {out}",
            ),
        )
        # Case 03: Comment-only .py/.js skip
        verify_select_case(
            label="E2E-03. Comment-only .py and .js edits skip cleanly",
            root=r,
            reset=reset_a,
            mutate=lambda: (
                _edit(r, "server/routes.py", "return 'route-val-1'", "# py comment\n    return 'route-val-1'  # trailing"),
                _edit(r, "static/features.js", "return 'js-val-1';", "// js comment\n  return 'js-val-1'; /* ok */"),
            ),
            expect_fail=False,
            min_skip_pct=99.0,
            extra_check=lambda out, _s, _g: (
                out.get("selected-tests") == "0" and out.get("run-all") == "false",
                f"expected 0 selected, got {out}",
            ),
        )
        # Case 04: Server boot middleware edit
        verify_select_case(
            label="E2E-04. Server boot middleware edit catches all dependent tests",
            root=r,
            reset=reset_a,
            mutate=lambda: _edit(r, "server/middleware.py", "BOOT_TAG = 'mw-v1'", "BOOT_TAG = 'mw-BROKEN'"),
            expect_fail=True,
            must_catch={f"test_app.py::test_route_{i}" for i in range(5)},
        )
        # Case 05: Browser ES module function regression + >= 60% skip floor
        verify_select_case(
            label="E2E-05. Browser ES module function regression (>=60% skip)",
            root=r,
            reset=reset_a,
            mutate=lambda: _edit(r, "static/features.js", "return 'js-val-3';", "return 'js-val-3-BROKEN';"),
            expect_fail=True,
            min_skip_pct=60.0,
            must_catch={"test_app.py::test_js_3"},
        )
        # Case 06: Unused browser JS function skip
        verify_select_case(
            label="E2E-06. Unused browser JS function skip",
            root=r,
            reset=reset_a,
            mutate=lambda: _edit(r, "static/features.js", "return 'unused-js-v1';", "return 'unused-js-v2';"),
            expect_fail=False,
            min_skip_pct=99.0,
            extra_check=lambda out, _s, _g: (
                out.get("selected-tests") == "0" and out.get("run-all") == "false",
                f"expected 0 selected, got {out}",
            ),
        )
        # Case 07: RAM-cached template and static file regression on Test 2 cache hit
        t2_assets = decoded_a.get("test_app.py::test_ram_cache_2_hit", {}).get("assets", set())
        verify_select_case(
            label="E2E-07. RAM-cached template & static asset regression on Test 2 hit",
            root=r,
            reset=reset_a,
            mutate=lambda: (
                _edit(r, "templates/card.html", "card-v1", "card-BROKEN"),
                _edit(r, "static/banner.txt", "banner-v1", "banner-BROKEN"),
            ),
            expect_fail=True,
            must_catch={"test_app.py::test_ram_cache_1_warm", "test_app.py::test_ram_cache_2_hit"},
            extra_check=lambda _out, _s, _g: (
                "templates/card.html" in t2_assets and "static/banner.txt" in t2_assets,
                f"test_ram_cache_2_hit missing cached assets: {sorted(t2_assets)}",
            ),
        )
        # Case 08: CSS visibility/layout regression
        verify_select_case(
            label="E2E-08. CSS visibility/layout regression caught",
            root=r,
            reset=reset_a,
            mutate=lambda: _edit(r, "static/styles.css", "display: block;", "display: none;"),
            expect_fail=True,
            min_skip_pct=60.0,
            must_catch={"test_app.py::test_css_visibility"},
        )
        # Case 15: New SQL migration in migrations/ (dirReads)
        verify_select_case(
            label="E2E-15. New SQL migration in migrations/ caught via dirReads",
            root=r,
            reset=reset_a,
            mutate=lambda: (r / "migrations" / "002_extra.sql").write_text("CREATE TABLE extra (id INT);\n", encoding="utf-8"),
            expect_fail=True,
            min_skip_pct=60.0,
            must_catch={"test_app.py::test_migrations_count"},
        )
        # Case 19: E2E unreferenced seed/constant file change fails open under meta.e2eMode
        obs_a = set(graph_a.get("observedRepoPaths") or [])
        verify_select_case(
            label="E2E-19. Unreferenced seed/constant file fails open under meta.e2eMode",
            root=r,
            reset=reset_a,
            mutate=lambda: _edit(r, "server/unreferenced_seed.py", "SEED_VERSION = 1", "SEED_VERSION = 2"),
            expect_fail=False,
            expect_run_all=True,
            extra_check=lambda out, _s, _g: (
                graph_a.get("meta", {}).get("e2eMode") is True
                and bool(obs_a)
                and "server/unreferenced_seed.py" not in obs_a
                and out.get("run-all") == "true",
                f"e2eMode={graph_a.get('meta', {}).get('e2eMode')} obs_len={len(obs_a)} in_obs={'server/unreferenced_seed.py' in obs_a} out={out}",
            ),
        )

    # ------------------------------------------------------------------
    # Group B: Cases 09 (multi-page pre-goto flush),
    #          10 (popup + OOPIF + Web Worker raw CDP),
    #          11 (WebSocket + SSE handler regression + clean ws.url / server URL)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-b-") as td:
        r = Path(td)
        (r / "server").mkdir()
        (r / "static").mkdir()
        (r / "server" / "__init__.py").write_text("", encoding="utf-8")
        (r / "server" / "ws_handler.py").write_text(
            "def ws_greeting():\n    return 'ws-ok-v1'\n",
            encoding="utf-8",
        )
        (r / "server" / "sse_handler.py").write_text(
            "def sse_payload():\n    return 'sse-ok-v1'\n",
            encoding="utf-8",
        )
        (r / "static" / "page_a.js").write_text(
            "export function runA() { localStorage.setItem('fromA', 'a-ok-v1'); }\n",
            encoding="utf-8",
        )
        (r / "static" / "popup.js").write_text(
            "export function popupVal() { return 'pop-ok-v1'; }\n",
            encoding="utf-8",
        )
        (r / "static" / "iframe.js").write_text(
            "export function iframeVal() { return 'ifr-ok-v1'; }\n",
            encoding="utf-8",
        )
        (r / "static" / "worker.js").write_text(
            "function workerReply() { return 'wrk-ok-v1'; }\n"
            "self.onmessage = () => { postMessage(workerReply()); };\n",
            encoding="utf-8",
        )
        (r / "static" / "page_a.html").write_text(
            "<!doctype html><html><body><script type='module'>import { runA } from '/static/page_a.js'; runA(); window.__aDone = true;</script></body></html>",
            encoding="utf-8",
        )
        (r / "static" / "page_b.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script>document.getElementById('out').textContent = localStorage.getItem('fromA') || 'missing';</script></body></html>",
            encoding="utf-8",
        )
        (r / "static" / "popup.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script type='module'>import { popupVal } from '/static/popup.js'; document.getElementById('out').textContent = popupVal();</script></body></html>",
            encoding="utf-8",
        )
        (r / "static" / "opener.html").write_text(
            "<!doctype html><html><body><button id='open' onclick=\"window.open('/popup.html', '_blank')\">open</button></body></html>",
            encoding="utf-8",
        )
        (r / "static" / "iframe.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script type='module'>import { iframeVal } from '/static/iframe.js'; document.getElementById('out').textContent = iframeVal();</script></body></html>",
            encoding="utf-8",
        )
        (r / "static" / "worker_host.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script>const w = new Worker('/static/worker.js'); w.onmessage = e => { document.getElementById('out').textContent = e.data; }; w.postMessage('go');</script></body></html>",
            encoding="utf-8",
        )
        (r / "static" / "ws.html").write_text(
            "<!doctype html><html><body><div id='out'></div><div id='url'></div><script>"
            "const ws = new WebSocket(`ws://${location.host}/ws`);"
            "document.getElementById('url').textContent = ws.url;"
            "ws.onmessage = e => { document.getElementById('out').textContent = e.data; ws.close(); };"
            "</script></body></html>",
            encoding="utf-8",
        )
        (r / "static" / "sse.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script>"
            "const es = new EventSource('/events');"
            "es.onmessage = e => { document.getElementById('out').textContent = e.data; es.close(); };"
            "</script></body></html>",
            encoding="utf-8",
        )
        (r / "server" / "app.py").write_text(
            "import base64, hashlib, http.server, struct, sys\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "sys.path.insert(0, str(ROOT))\n"
            "from server import ws_handler, sse_handler\n"
            "\n"
            "WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'\n"
            "\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def do_GET(self):\n"
            "        assert '__sfci_tid' not in self.path and '__sfci_rid' not in self.path, f'leaked query param: {self.path}'\n"
            "        assert 'X-SFCI-Test-Id' not in self.headers and 'X-SFCI-Req-Id' not in self.headers\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p == '/ws':\n"
            "            key = self.headers['Sec-WebSocket-Key']\n"
            "            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()\n"
            "            self.send_response(101, 'Switching Protocols')\n"
            "            self.send_header('Upgrade', 'websocket')\n"
            "            self.send_header('Connection', 'Upgrade')\n"
            "            self.send_header('Sec-WebSocket-Accept', accept)\n"
            "            self.end_headers()\n"
            "            payload = ws_handler.ws_greeting().encode('utf-8')\n"
            "            frame = bytes([0x81, len(payload)]) + payload\n"
            "            self.connection.sendall(frame)\n"
            "            try:\n"
            "                self.connection.recv(1024)\n"
            "            except OSError:\n"
            "                pass\n"
            "            return\n"
            "        if p == '/events':\n"
            "            body = f'data: {sse_handler.sse_payload()}\\n\\n'.encode('utf-8')\n"
            "            self.send_response(200)\n"
            "            self.send_header('Content-Type', 'text/event-stream')\n"
            "            self.send_header('Cache-Control', 'no-cache')\n"
            "            self.send_header('Content-Length', str(len(body)))\n"
            "            self.end_headers()\n"
            "            self.wfile.write(body)\n"
            "            return\n"
            "        if p.startswith('/static/'):\n"
            "            fp = ROOT / p.lstrip('/')\n"
            "            ctype = 'application/javascript' if p.endswith('.js') else 'text/html'\n"
            "        else:\n"
            "            fp = ROOT / 'static' / p.lstrip('/')\n"
            "            ctype = 'text/html'\n"
            "        if fp.is_file():\n"
            "            data = fp.read_bytes()\n"
            "            self.send_response(200)\n"
            "            self.send_header('Content-Type', ctype)\n"
            "            self.send_header('Access-Control-Allow-Origin', '*')\n"
            "            self.send_header('Content-Length', str(len(data)))\n"
            "            self.end_headers()\n"
            "            self.wfile.write(data)\n"
            "            return\n"
            "        self.send_response(404)\n"
            "        self.end_headers()\n"
            "\n"
            "if __name__ == '__main__':\n"
            "    port = int(sys.argv[1])\n"
            "    http.server.ThreadingHTTPServer(('127.0.0.1', port), Handler).serve_forever()\n",
            encoding="utf-8",
        )
        (r / "conftest.py").write_text(
            _conftest_server_snippet("server/app.py")
            + "\n@pytest.fixture(scope='session')\n"
            "def alt_origin_url():\n"
            "    port = _free_port()\n"
            "    proc = subprocess.Popen([sys.executable, str(ROOT / 'server/app.py'), str(port)], "
            "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            "    try:\n"
            "        _wait_port(port)\n"
            "        yield f'http://localhost:{port}'\n"
            "    finally:\n"
            "        proc.terminate()\n"
            "        try:\n"
            "            proc.wait(timeout=5)\n"
            "        except subprocess.TimeoutExpired:\n"
            "            proc.kill()\n"
            "            proc.wait(timeout=5)\n",
            encoding="utf-8",
        )
        (r / "test_targets.py").write_text(
            "def test_multi_page_pre_goto(browser, server_url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    page.goto(f'{server_url}/page_a.html')\n"
            "    page.wait_for_function('window.__aDone === true')\n"
            "    page.goto(f'{server_url}/page_b.html')\n"
            "    assert page.locator('#out').text_content() == 'a-ok-v1'\n"
            "    ctx.close()\n"
            "\n"
            "def test_popup_oopif_worker(browser, server_url, alt_origin_url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    page.goto(f'{server_url}/opener.html')\n"
            "    with page.expect_popup() as pi:\n"
            "        page.locator('#open').click()\n"
            "    pop = pi.value\n"
            "    pop.wait_for_function(\"document.querySelector('#out').textContent.length > 0\")\n"
            "    assert pop.locator('#out').text_content() == 'pop-ok-v1'\n"
            "    pop.close()\n"
            "    page.set_content(f\"<iframe id='fr' src='{alt_origin_url}/iframe.html'></iframe>\")\n"
            "    fr = page.frame_locator('#fr')\n"
            "    fr.locator('#out').wait_for()\n"
            "    assert fr.locator('#out').text_content() == 'ifr-ok-v1'\n"
            "    page.goto(f'{server_url}/worker_host.html')\n"
            "    page.wait_for_function(\"document.querySelector('#out').textContent.length > 0\")\n"
            "    assert page.locator('#out').text_content() == 'wrk-ok-v1'\n"
            "    ctx.close()\n"
            "\n"
            "def test_ws(browser, server_url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    page.goto(f'{server_url}/ws.html')\n"
            "    page.wait_for_function(\"document.querySelector('#out').textContent.length > 0\")\n"
            "    ws_url = page.locator('#url').text_content()\n"
            "    msg = page.locator('#out').text_content()\n"
            "    ctx.close()\n"
            "    assert '__sfci_tid' not in ws_url and '__sfci_rid' not in ws_url\n"
            "    assert msg == 'ws-ok-v1'\n"
            "\n"
            "def test_sse(browser, server_url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    page.goto(f'{server_url}/sse.html')\n"
            "    page.wait_for_function(\"document.querySelector('#out').textContent.length > 0\")\n"
            "    msg = page.locator('#out').text_content()\n"
            "    ctx.close()\n"
            "    assert msg == 'sse-ok-v1'\n"
            "\n"
            "def test_plain(browser, server_url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    page.goto(f'{server_url}/page_b.html')\n"
            "    assert page.locator('#out').text_content() == 'missing'\n"
            "    ctx.close()\n",
            encoding="utf-8",
        )
        _init_git(r)
        gt_rc, gt_base, gt_out = _run_pytest_gt(r, py_bin)
        if gt_rc != 0 or gt_base:
            report(False, "Group B baseline failed", gt_out)
        else:
            rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
            gpath = r / ".sfci" / "graph.json"
            if rec_rc != 0 or not gpath.exists():
                report(False, "Group B record failed", rec_out)
            else:
                raw_g = gpath.read_text(encoding="utf-8")
                dec_b = _decode_graph_tests(json.loads(raw_g))
                t_pre = dec_b.get("test_targets.py::test_multi_page_pre_goto", {})
                t_pop = dec_b.get("test_targets.py::test_popup_oopif_worker", {})
                reset_b = _make_resetter(r, gpath, raw_g)

                # Case 09: Multi-page pre-goto CDP coverage flush
                verify_select_case(
                    label="E2E-09. Multi-page pre-goto CDP coverage flush catches page_a.js",
                    root=r,
                    reset=reset_b,
                    mutate=lambda: _edit(r, "static/page_a.js", "a-ok-v1", "a-BROKEN"),
                    expect_fail=True,
                    min_skip_pct=50.0,
                    must_catch={"test_targets.py::test_multi_page_pre_goto"},
                    extra_check=lambda out, _s, _g: (
                        out.get("run-all") == "false"
                        and out.get("selected-tests") == "1"
                        and "static/page_a.js" in t_pre.get("modules", set())
                        and "static/page_a.js::runA" in t_pre.get("functions", set())
                        and "static/page_a.js" not in t_pre.get("assets", set()),
                        f"out={out} t_pre_mods={sorted(t_pre.get('modules', set()))} "
                        f"t_pre_fns={sorted(t_pre.get('functions', set()))} t_pre_assets={sorted(t_pre.get('assets', set()))}",
                    ),
                )

                # Case 10: Popup + OOPIF + Web Worker raw CDP (all 3 sub-mutations must catch with browser edges & skip unrelated!)
                c10_edges_ok = (
                    "static/popup.js" in t_pop.get("modules", set())
                    and "static/popup.js::popupVal" in t_pop.get("functions", set())
                    and "static/popup.js" not in t_pop.get("assets", set())
                    and "static/iframe.js" in t_pop.get("modules", set())
                    and "static/iframe.js::iframeVal" in t_pop.get("functions", set())
                    and "static/iframe.js" not in t_pop.get("assets", set())
                    and "static/worker.js" in t_pop.get("modules", set())
                    and "static/worker.js::workerReply" in t_pop.get("functions", set())
                    and "static/worker.js" not in t_pop.get("assets", set())
                )
                c10_ok = c10_edges_ok
                c10_details: list[str] = []
                if not c10_edges_ok:
                    c10_details.append(
                        f"missing browser CDP edges on test_popup_oopif_worker: "
                        f"mods={sorted(t_pop.get('modules', set()))} "
                        f"fns={sorted(t_pop.get('functions', set()))} "
                        f"assets={sorted(t_pop.get('assets', set()))}"
                    )
                for rel, old, new in (
                    ("static/popup.js", "pop-ok-v1", "pop-BROKEN"),
                    ("static/iframe.js", "ifr-ok-v1", "ifr-BROKEN"),
                    ("static/worker.js", "wrk-ok-v1", "wrk-BROKEN"),
                ):
                    reset_b()
                    _edit(r, rel, old, new)
                    g_rc, g_fl, g_out = _run_pytest_gt(r, py_bin)
                    s_rc, s_out_d, s_out = _run_action_entry(r, "select", py_bin)
                    s_fl = set(_parse_failed(s_out))
                    s_skip = float(s_out_d.get("skip-pct") or 0.0)
                    sub_ok = (
                        g_rc != 0
                        and "test_targets.py::test_popup_oopif_worker" in g_fl
                        and s_rc != 0
                        and "test_targets.py::test_popup_oopif_worker" in s_fl
                        and s_out_d.get("run-all") == "false"
                        and s_out_d.get("selected-tests") == "1"
                        and s_skip >= 50.0
                    )
                    if not sub_ok:
                        c10_ok = False
                        c10_details.append(f"{rel}: g={g_fl} s={sorted(s_fl)} out={s_out_d}\n{g_out[:200]}{s_out[:200]}")
                report(c10_ok, "E2E-10. Popup + OOPIF + Web Worker raw CDP regressions all caught", "; ".join(c10_details))

                # Case 11: WebSocket + SSE handler regression (with clean ws.url and server URL)
                c11_ok = True
                c11_details: list[str] = []
                for rel, old, new, target in (
                    ("server/ws_handler.py", "ws-ok-v1", "ws-BROKEN", "test_targets.py::test_ws"),
                    ("server/sse_handler.py", "sse-ok-v1", "sse-BROKEN", "test_targets.py::test_sse"),
                ):
                    reset_b()
                    _edit(r, rel, old, new)
                    g_rc, g_fl, _ = _run_pytest_gt(r, py_bin)
                    s_rc, s_out_d, s_out = _run_action_entry(r, "select", py_bin)
                    s_fl = set(_parse_failed(s_out))
                    sub_ok = (
                        g_rc != 0
                        and target in g_fl
                        and s_rc != 0
                        and set(g_fl) <= s_fl
                        and s_out_d.get("run-all") == "false"
                        and float(s_out_d.get("skip-pct") or 0.0) >= 50.0
                    )
                    if not sub_ok:
                        c11_ok = False
                        c11_details.append(f"{rel}: g={g_fl} s={sorted(s_fl)} out={s_out_d}\n{s_out[:300]}")
                report(c11_ok, "E2E-11. WebSocket + SSE handler regression with clean ws.url/server URL", "; ".join(c11_details))

    # ------------------------------------------------------------------
    # Group C: Case 12 (page.request loopback attribution + external origin fail-open)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-c-") as td:
        r = Path(td)
        (r / "server").mkdir()
        (r / "server" / "__init__.py").write_text("", encoding="utf-8")
        (r / "server" / "api_handler.py").write_text(
            "def req_answer():\n    return 'req-ok-v1'\n"
            "def other_answer():\n    return 'other-ok-v1'\n",
            encoding="utf-8",
        )
        (r / "server" / "app.py").write_text(
            "import http.server, json, sys\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "sys.path.insert(0, str(ROOT))\n"
            "from server import api_handler\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        val = api_handler.req_answer() if p == '/api/req' else api_handler.other_answer()\n"
            "        body = json.dumps({'val': val}).encode('utf-8')\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'application/json')\n"
            "        self.send_header('Content-Length', str(len(body)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(body)\n"
            "if __name__ == '__main__':\n"
            "    http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()\n",
            encoding="utf-8",
        )
        (r / "conftest.py").write_text(_conftest_server_snippet("server/app.py"), encoding="utf-8")
        (r / "test_api_req.py").write_text(
            "def test_loopback_request(browser, server_url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    resp = page.request.get(f'{server_url}/api/req')\n"
            "    data = resp.json()\n"
            "    ctx.close()\n"
            "    assert data['val'] == 'req-ok-v1'\n"
            "\n"
            "def test_other_request(browser, server_url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    resp = page.request.get(f'{server_url}/api/other')\n"
            "    data = resp.json()\n"
            "    ctx.close()\n"
            "    assert data['val'] == 'other-ok-v1'\n"
            "\n"
            "def test_external_origin(browser):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    try:\n"
            "        page.request.get('http://example.invalid/ext', timeout=1000)\n"
            "    except Exception:\n"
            "        pass\n"
            "    ctx.close()\n",
            encoding="utf-8",
        )
        _init_git(r)
        rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "E2E-12. page.request loopback + external origin fail-open", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec_c = _decode_graph_tests(json.loads(raw_g))
            ext_rec = dec_c.get("test_api_req.py::test_external_origin", {})
            other_rec = dec_c.get("test_api_req.py::test_other_request", {})
            reset_c = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="E2E-12. page.request loopback attribution + external origin fail-open",
                root=r,
                reset=reset_c,
                mutate=lambda: _edit(r, "server/api_handler.py", "req-ok-v1", "req-BROKEN"),
                expect_fail=True,
                must_catch={"test_api_req.py::test_loopback_request"},
                extra_check=lambda out, _s, _g: (
                    out.get("run-all") == "false"
                    and out.get("selected-tests") == "2"
                    and ext_rec.get("unskippable") is True
                    and ext_rec.get("unskippableReason") == "external-socket"
                    and other_rec.get("unskippable") is False,
                    f"out={out} ext={ext_rec} other={other_rec}",
                ),
            )

    # ------------------------------------------------------------------
    # Group D: Case 13 (shared SQLite cross-test dbWrites -> dbReads incl.
    #          trigger/view + FK ON DELETE CASCADE + isolated per-test DB precision)
    #          Case 14 (positive control without reset + schema reset barrier
    #          DROP SCHEMA CASCADE / TRUNCATE + unhooked DB socket fail-open)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-d13-") as td:
        r = Path(td)
        (r / "server").mkdir()
        (r / "data").mkdir()
        (r / "server" / "__init__.py").write_text("", encoding="utf-8")
        (r / "server" / "db_ops.py").write_text(
            "import sqlite3\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "SHARED_DB = ROOT / 'data' / 'shared.db'\n"
            "\n"
            "def _shared_con():\n"
            "    con = sqlite3.connect(SHARED_DB)\n"
            "    con.execute('PRAGMA foreign_keys = ON')\n"
            "    return con\n"
            "\n"
            "def init_shared():\n"
            "    con = _shared_con()\n"
            "    con.execute('CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, val TEXT)')\n"
            "    con.execute('CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT)')\n"
            "    con.execute('CREATE VIEW IF NOT EXISTS v_items AS SELECT id, val FROM items')\n"
            "    con.execute(\"CREATE TRIGGER IF NOT EXISTS tr_items AFTER INSERT ON items BEGIN INSERT INTO audit_log(msg) VALUES (NEW.val); END\")\n"
            "    con.execute('CREATE TABLE IF NOT EXISTS parents (id INTEGER PRIMARY KEY, label TEXT)')\n"
            "    con.execute('CREATE TABLE IF NOT EXISTS children (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parents(id) ON DELETE CASCADE, note TEXT)')\n"
            "    con.execute('DELETE FROM items')\n"
            "    con.execute('DELETE FROM audit_log')\n"
            "    con.execute('DELETE FROM children')\n"
            "    con.execute('DELETE FROM parents')\n"
            "    con.execute(\"INSERT INTO parents(id, label) VALUES (1, 'p1'), (2, 'p2')\")\n"
            "    con.execute(\"INSERT INTO children(id, parent_id, note) VALUES (1, 1, 'c1'), (2, 2, 'c2')\")\n"
            "    con.commit()\n"
            "    con.close()\n"
            "\n"
            "def write_shared():\n"
            "    con = _shared_con()\n"
            "    con.execute('INSERT INTO items(val) VALUES (?)', ('seed-v1',))\n"
            "    con.commit()\n"
            "    con.close()\n"
            "\n"
            "def read_shared_view_and_audit():\n"
            "    con = _shared_con()\n"
            "    vals = [row[0] for row in con.execute('SELECT val FROM v_items').fetchall()]\n"
            "    audits = [row[0] for row in con.execute('SELECT msg FROM audit_log').fetchall()]\n"
            "    con.close()\n"
            "    return vals, audits\n"
            "\n"
            "def delete_parent():\n"
            "    con = _shared_con()\n"
            "    con.execute('DELETE FROM parents WHERE id = 1')\n"
            "    con.commit()\n"
            "    con.close()\n"
            "\n"
            "def read_children():\n"
            "    con = _shared_con()\n"
            "    notes = [row[0] for row in con.execute('SELECT note FROM children ORDER BY id').fetchall()]\n"
            "    con.close()\n"
            "    return notes\n"
            "\n"
            "def iso_write_read(db_name, val):\n"
            "    con = sqlite3.connect(ROOT / 'data' / db_name)\n"
            "    con.execute('CREATE TABLE IF NOT EXISTS notes (txt TEXT)')\n"
            "    con.execute('DELETE FROM notes')\n"
            "    con.execute('INSERT INTO notes VALUES (?)', (val,))\n"
            "    con.commit()\n"
            "    got = con.execute('SELECT txt FROM notes').fetchone()[0]\n"
            "    con.close()\n"
            "    return got\n",
            encoding="utf-8",
        )
        (r / "server" / "app.py").write_text(
            "import http.server, json, sys\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "sys.path.insert(0, str(ROOT))\n"
            "from server import db_ops\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p == '/write':\n"
            "            db_ops.write_shared()\n"
            "            body = json.dumps({'ok': True})\n"
            "        elif p == '/read':\n"
            "            vals, audits = db_ops.read_shared_view_and_audit()\n"
            "            body = json.dumps({'vals': vals, 'audits': audits})\n"
            "        elif p == '/fk_delete':\n"
            "            db_ops.delete_parent()\n"
            "            body = json.dumps({'ok': True})\n"
            "        elif p == '/fk_read':\n"
            "            body = json.dumps({'notes': db_ops.read_children()})\n"
            "        elif p == '/iso_a':\n"
            "            body = json.dumps({'v': db_ops.iso_write_read('iso_a.db', 'a-v1')})\n"
            "        elif p == '/iso_b':\n"
            "            body = json.dumps({'v': db_ops.iso_write_read('iso_b.db', 'b-v1')})\n"
            "        else:\n"
            "            self.send_response(404); self.end_headers(); return\n"
            "        raw = body.encode('utf-8')\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'application/json')\n"
            "        self.send_header('Content-Length', str(len(raw)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(raw)\n"
            "if __name__ == '__main__':\n"
            "    http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()\n",
            encoding="utf-8",
        )
        (r / "conftest.py").write_text(
            _conftest_server_snippet("server/app.py").replace(
                "    port = _free_port()\n",
                "    from server import db_ops\n    db_ops.init_shared()\n    port = _free_port()\n",
            ),
            encoding="utf-8",
        )
        (r / "test_sqlite_e2e.py").write_text(
            "def _req(browser, url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    data = page.request.get(url).json()\n"
            "    ctx.close()\n"
            "    return data\n"
            "\n"
            "def test_1_writer(browser, server_url):\n"
            "    assert _req(browser, f'{server_url}/write')['ok'] is True\n"
            "\n"
            "def test_2_reader(browser, server_url):\n"
            "    d = _req(browser, f'{server_url}/read')\n"
            "    assert d['vals'] == ['seed-v1'] and d['audits'] == ['seed-v1']\n"
            "\n"
            "def test_3_fk_deleter(browser, server_url):\n"
            "    assert _req(browser, f'{server_url}/fk_delete')['ok'] is True\n"
            "\n"
            "def test_4_fk_child_reader(browser, server_url):\n"
            "    assert _req(browser, f'{server_url}/fk_read')['notes'] == ['c2']\n"
            "\n"
            "def test_5_iso_a(browser, server_url):\n"
            "    assert _req(browser, f'{server_url}/iso_a')['v'] == 'a-v1'\n"
            "\n"
            "def test_6_iso_b(browser, server_url):\n"
            "    assert _req(browser, f'{server_url}/iso_b')['v'] == 'b-v1'\n",
            encoding="utf-8",
        )
        _init_git(r)
        rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "E2E-13. Shared SQLite trigger/view + FK cascade + isolated DB precision", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec_d = _decode_graph_tests(json.loads(raw_g))
            t1 = dec_d.get("test_sqlite_e2e.py::test_1_writer", {})
            t2 = dec_d.get("test_sqlite_e2e.py::test_2_reader", {})
            t3 = dec_d.get("test_sqlite_e2e.py::test_3_fk_deleter", {})
            t4 = dec_d.get("test_sqlite_e2e.py::test_4_fk_child_reader", {})
            t5 = dec_d.get("test_sqlite_e2e.py::test_5_iso_a", {})
            t6 = dec_d.get("test_sqlite_e2e.py::test_6_iso_b", {})
            has_trigger_view_link = (
                any(x.endswith("::items") for x in t1.get("dbWrites", set()))
                and any(x.endswith("::audit_log") for x in t1.get("dbWrites", set()))
                and any(x.endswith("::items") for x in t2.get("dbReads", set()))
                and any(x.endswith("::audit_log") for x in t2.get("dbReads", set()))
                and "server/db_ops.py::write_shared" in t2.get("functions", set())
            )
            has_fk_cascade_link = (
                any(x.endswith("::parents") for x in t3.get("dbWrites", set()))
                and any(x.endswith("::children") for x in t3.get("dbWrites", set()))
                and any(x.endswith("::children") for x in t4.get("dbReads", set()))
                and "server/db_ops.py::delete_parent" in t4.get("functions", set())
            )
            shared_db_id = next(iter(x.split("::", 1)[0] for x in t1.get("dbWrites", set()) if x.endswith("::items")), "")
            t5_iso_w = {x for x in t5.get("dbWrites", set()) if not x.startswith(f"{shared_db_id}::")}
            t6_iso_r = {x for x in t6.get("dbReads", set()) if not x.startswith(f"{shared_db_id}::")}
            iso_separated = (
                any(x.endswith("::notes") for x in t5_iso_w)
                and any(x.endswith("::notes") for x in t6_iso_r)
                and not (t5_iso_w & t6_iso_r)
                and "server/db_ops.py::write_shared" not in t5.get("functions", set())
                and "server/db_ops.py::write_shared" not in t6.get("functions", set())
            )
            reset_d = _make_resetter(r, gpath, raw_g)
            c13_ok = has_trigger_view_link and has_fk_cascade_link and iso_separated
            c13_details: list[str] = []
            if not c13_ok:
                c13_details.append(
                    f"tv={has_trigger_view_link} fk={has_fk_cascade_link} iso={iso_separated} "
                    f"t1w={t1.get('dbWrites')} t2r={t2.get('dbReads')} t3w={t3.get('dbWrites')} t4r={t4.get('dbReads')}"
                )
            # 1. Edit write_shared (NOT Handler.do_GET!) -> selects test_1_writer + test_2_reader via DB causal closure, skipping isolated DB & FK tests!
            # 2. Edit delete_parent -> selects test_3_fk_deleter + test_4_fk_child_reader via FK ON DELETE CASCADE closure, skipping others!
            for old, new, target in (
                ("'seed-v1'", "'seed-BROKEN'", "test_sqlite_e2e.py::test_2_reader"),
                ("WHERE id = 1", "WHERE id = 999", "test_sqlite_e2e.py::test_4_fk_child_reader"),
            ):
                reset_d()
                _edit(r, "server/db_ops.py", old, new)
                g_rc, g_fl, g_out = _run_pytest_gt(r, py_bin)
                # Restore transient SQLite files dirtied by the ground-truth run so select
                # sees only the code edit in server/db_ops.py (not a mutated data/shared.db asset).
                reset_d()
                _edit(r, "server/db_ops.py", old, new)
                s_rc, s_out_d, s_out = _run_action_entry(r, "select", py_bin)
                s_fl = set(_parse_failed(s_out))
                s_skip = float(s_out_d.get("skip-pct") or 0.0)
                sub_ok = (
                    g_rc != 0
                    and g_fl == [target]
                    and s_rc != 0
                    and target in s_fl
                    and s_out_d.get("run-all") == "false"
                    and s_out_d.get("selected-tests") == "2"
                    and s_skip >= 60.0
                )
                if not sub_ok:
                    c13_ok = False
                    c13_details.append(f"mut {old}: g={g_fl} s={sorted(s_fl)} out={s_out_d}\n{g_out[:200]}{s_out[:200]}")
            report(
                c13_ok,
                "E2E-13. Shared SQLite trigger/view + FK cascade causal closure + isolated DB precision",
                "; ".join(c13_details),
            )

    # Case 14: Positive control (no reset) + schema reset barrier (DROP SCHEMA CASCADE / TRUNCATE) + unhooked DB socket fail-open
    c14_ok = True
    c14_details: list[str] = []

    def _build_pg_app_repo(r: Path, *, with_reset: bool) -> None:
        (r / "server").mkdir()
        (r / "server" / "__init__.py").write_text("", encoding="utf-8")
        (r / "server" / "pg_ops.py").write_text(
            "def writer_tag():\n    return 'pg-write-v1'\n"
            "def reader_after_reset():\n    return 'pg-read-v1'\n",
            encoding="utf-8",
        )
        (r / "server" / "raw_db.py").write_text(
            "import socket, sys\n"
            "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "srv.bind(('127.0.0.1', int(sys.argv[1])))\n"
            "srv.listen(8)\n"
            "while True:\n"
            "    try:\n"
            "        c, _ = srv.accept()\n"
            "        c.sendall(b'raw-db-v1')\n"
            "        c.close()\n"
            "    except OSError:\n"
            "        break\n",
            encoding="utf-8",
        )
        (r / "server" / "app.py").write_text(
            "import http.server, json, socket, sys, types\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "sys.path.insert(0, str(ROOT))\n"
            "from server import pg_ops\n"
            "\n"
            "# Minimal fake psycopg2 driver compiled as non-repo code so its internal DB state\n"
            "# acts like an external DB driver rather than an in-repo Python global mutator.\n"
            "fake_pg = types.ModuleType('psycopg2')\n"
            "exec(compile(\n"
            "    'ORDERS = []\\n'\n"
            "    'class _FakeCursor:\\n'\n"
            "    '    def __init__(self): self._rows = []\\n'\n"
            "    '    def execute(self, sql, params=None):\\n'\n"
            "    '        s = str(sql).strip().upper()\\n'\n"
            "    '        if s.startswith(\"INSERT INTO ORDERS\"): ORDERS.append(params[0] if params else \"1\")\\n'\n"
            "    '        elif s.startswith(\"DROP SCHEMA\") or s.startswith(\"TRUNCATE\"): ORDERS.clear()\\n'\n"
            "    '        elif s.startswith(\"SELECT\"): self._rows = list(ORDERS)\\n'\n"
            "    '    def fetchall(self): return list(self._rows)\\n'\n"
            "    '    def close(self): pass\\n'\n"
            "    'class _FakeInfo:\\n'\n"
            "    '    host = \"127.0.0.1\"\\n'\n"
            "    '    port = 5432\\n'\n"
            "    '    dbname = \"appdb\"\\n'\n"
            "    'class _FakeConn:\\n'\n"
            "    '    autocommit = True\\n'\n"
            "    '    info = _FakeInfo()\\n'\n"
            "    '    def cursor(self): return _FakeCursor()\\n'\n"
            "    '    def commit(self): pass\\n'\n"
            "    '    def rollback(self): pass\\n'\n"
            "    '    def close(self): pass\\n'\n"
            "    'connect = lambda *a, **k: _FakeConn()\\n',\n"
            "    '<fake_psycopg2>',\n"
            "    'exec',\n"
            "), fake_pg.__dict__)\n"
            "sys.modules['psycopg2'] = fake_pg\n"
            "import psycopg2\n"
            "\n"
            "UNHOOKED_PORT = int(sys.argv[2])\n"
            "\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p == '/pg_write':\n"
            "            conn = psycopg2.connect('postgresql://127.0.0.1:5432/appdb')\n"
            "            conn.cursor().execute('INSERT INTO orders VALUES (%s)', (pg_ops.writer_tag(),))\n"
            "            body = json.dumps({'ok': True})\n"
            "        elif p == '/pg_reset':\n"
            "            conn = psycopg2.connect('postgresql://127.0.0.1:5432/appdb')\n"
            "            conn.cursor().execute('DROP SCHEMA public CASCADE')\n"
            "            conn.cursor().execute('TRUNCATE TABLE orders')\n"
            "            body = json.dumps({'reset': True})\n"
            "        elif p == '/pg_read':\n"
            "            conn = psycopg2.connect('postgresql://127.0.0.1:5432/appdb')\n"
            "            cur = conn.cursor()\n"
            "            cur.execute('SELECT * FROM orders')\n"
            "            body = json.dumps({'rows': cur.fetchall(), 'val': pg_ops.reader_after_reset()})\n"
            "        elif p == '/plain':\n"
            "            body = json.dumps({'ok': True})\n"
            "        elif p == '/unhooked':\n"
            "            with socket.create_connection(('127.0.0.1', UNHOOKED_PORT), timeout=2) as s:\n"
            "                data = s.recv(64).decode('utf-8')\n"
            "            body = json.dumps({'val': data})\n"
            "        else:\n"
            "            self.send_response(404); self.end_headers(); return\n"
            "        raw = body.encode('utf-8')\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'application/json')\n"
            "        self.send_header('Content-Length', str(len(raw)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(raw)\n"
            "if __name__ == '__main__':\n"
            "    http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()\n",
            encoding="utf-8",
        )
        (r / "conftest.py").write_text(
            "import socket, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "import pytest\n"
            "from playwright.sync_api import sync_playwright\n"
            "ROOT = Path(__file__).resolve().parent\n"
            "def _free_port():\n"
            "    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:\n"
            "        s.bind(('127.0.0.1', 0)); return int(s.getsockname()[1])\n"
            "def _wait_port(port, timeout=10.0):\n"
            "    deadline = time.time() + timeout\n"
            "    while time.time() < deadline:\n"
            "        try:\n"
            "            with socket.create_connection(('127.0.0.1', port), timeout=0.2): return\n"
            "        except OSError: time.sleep(0.05)\n"
            "    raise RuntimeError(f'port {port} did not bind')\n"
            "@pytest.fixture(scope='session')\n"
            "def server_url():\n"
            "    db_port = _free_port()\n"
            "    app_port = _free_port()\n"
            "    db_proc = subprocess.Popen([sys.executable, str(ROOT / 'server/raw_db.py'), str(db_port)], env={}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            "    app_proc = subprocess.Popen([sys.executable, str(ROOT / 'server/app.py'), str(app_port), str(db_port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            "    try:\n"
            "        _wait_port(db_port); _wait_port(app_port)\n"
            "        yield f'http://127.0.0.1:{app_port}'\n"
            "    finally:\n"
            "        for p in (app_proc, db_proc):\n"
            "            p.terminate()\n"
            "            try: p.wait(timeout=5)\n"
            "            except subprocess.TimeoutExpired: p.kill(); p.wait(timeout=5)\n"
            "@pytest.fixture(scope='session')\n"
            "def browser():\n"
            "    with sync_playwright() as p:\n"
            "        b = p.chromium.launch(headless=True)\n"
            "        try: yield b\n"
            "        finally: b.close()\n",
            encoding="utf-8",
        )
        if with_reset:
            (r / "test_pg_reset.py").write_text(
                "def _req(browser, url):\n"
                "    ctx = browser.new_context()\n"
                "    page = ctx.new_page()\n"
                "    d = page.request.get(url).json()\n"
                "    ctx.close()\n"
                "    return d\n"
                "\n"
                "def test_1_pg_write(browser, server_url): assert _req(browser, f'{server_url}/pg_write')['ok'] is True\n"
                "def test_2_pg_reset(browser, server_url): assert _req(browser, f'{server_url}/pg_reset')['reset'] is True\n"
                "def test_3_pg_read(browser, server_url):\n"
                "    d = _req(browser, f'{server_url}/pg_read')\n"
                "    assert d['rows'] == [] and d['val'] == 'pg-read-v1'\n"
                "def test_4_unhooked_db(browser, server_url): assert _req(browser, f'{server_url}/unhooked')['val'] == 'raw-db-v1'\n",
                encoding="utf-8",
            )
        else:
            (r / "test_pg_reset.py").write_text(
                "def _req(browser, url):\n"
                "    ctx = browser.new_context()\n"
                "    page = ctx.new_page()\n"
                "    d = page.request.get(url).json()\n"
                "    ctx.close()\n"
                "    return d\n"
                "\n"
                "def test_1_pg_write(browser, server_url): assert _req(browser, f'{server_url}/pg_write')['ok'] is True\n"
                "def test_2_pg_read(browser, server_url):\n"
                "    d = _req(browser, f'{server_url}/pg_read')\n"
                "    assert d['rows'] == ['pg-write-v1'] and d['val'] == 'pg-read-v1'\n"
                "def test_3_plain(browser, server_url): assert _req(browser, f'{server_url}/plain')['ok'] is True\n",
                encoding="utf-8",
            )
        _init_git(r)

    # Positive control: WITHOUT reset, writer->reader DB causal edge IS created and catches mutated writer_tag!
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-d14-ctrl-") as td:
        r_ctrl = Path(td)
        _build_pg_app_repo(r_ctrl, with_reset=False)
        rec_rc, _, rec_out = _run_action_entry(r_ctrl, "record", py_bin)
        gpath = r_ctrl / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            c14_ok = False
            c14_details.append(f"positive control record failed: {rec_out[:300]}")
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec_ctrl = _decode_graph_tests(json.loads(raw_g))
            t_w = dec_ctrl.get("test_pg_reset.py::test_1_pg_write", {})
            t_r = dec_ctrl.get("test_pg_reset.py::test_2_pg_read", {})
            has_causal_edge = (
                any(x.endswith("::orders") for x in t_w.get("dbWrites", set()))
                and any(x.endswith("::orders") for x in t_r.get("dbReads", set()))
                and "server/pg_ops.py::writer_tag" in t_r.get("functions", set())
            )
            if not has_causal_edge:
                c14_ok = False
                c14_details.append(f"positive control missing causal edge: w={t_w.get('dbWrites')} r={t_r.get('dbReads')} rfns={sorted(t_r.get('functions', set()))}")
            _edit(r_ctrl, "server/pg_ops.py", "pg-write-v1", "pg-write-BROKEN")
            g_rc, g_fl, _ = _run_pytest_gt(r_ctrl, py_bin)
            s_rc, s_out_d, s_out = _run_action_entry(r_ctrl, "select", py_bin)
            s_fl = set(_parse_failed(s_out))
            if not (
                g_rc != 0
                and g_fl == ["test_pg_reset.py::test_2_pg_read"]
                and s_rc != 0
                and "test_pg_reset.py::test_2_pg_read" in s_fl
                and s_out_d.get("run-all") == "false"
                and s_out_d.get("selected-tests") == "2"
            ):
                c14_ok = False
                c14_details.append(f"positive control select failed: g={g_fl} s={sorted(s_fl)} out={s_out_d}\n{s_out[:250]}")

    # Reset barrier + unhooked raw DB socket fail-open
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-d14-") as td:
        r = Path(td)
        _build_pg_app_repo(r, with_reset=True)
        rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            c14_ok = False
            c14_details.append(f"reset record failed: {rec_out[:300]}")
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec_14 = _decode_graph_tests(json.loads(raw_g))
            t_read = dec_14.get("test_pg_reset.py::test_3_pg_read", {})
            t_unhooked = dec_14.get("test_pg_reset.py::test_4_unhooked_db", {})
            reset_severed = (
                any(x.endswith("::orders") for x in t_read.get("dbReads", set()))
                and "server/pg_ops.py::writer_tag" not in t_read.get("functions", set())
            )
            unhooked_tainted = t_unhooked.get("unskippable") is True
            if not (reset_severed and unhooked_tainted):
                c14_ok = False
                c14_details.append(
                    f"reset_severed={reset_severed} t_read_fns={sorted(t_read.get('functions', set()))} unhooked={t_unhooked}"
                )
            reset_14 = _make_resetter(r, gpath, raw_g)
            # 1. With reset barrier, editing writer_tag must SKIP test_3_pg_read (run-all=false, only 2/4 selected)!
            reset_14()
            _edit(r, "server/pg_ops.py", "pg-write-v1", "pg-write-v2")
            s1_rc, s1_out_d, s1_out = _run_action_entry(r, "select", py_bin)
            if not (s1_rc == 0 and s1_out_d.get("run-all") == "false" and s1_out_d.get("selected-tests") == "2"):
                c14_ok = False
                c14_details.append(f"reset barrier did not skip reader: rc={s1_rc} out={s1_out_d}\n{s1_out[:250]}")
            # 2. Unhooked raw DB socket still fails open and catches server/raw_db.py regression!
            reset_14()
            _edit(r, "server/raw_db.py", "b'raw-db-v1'", "b'raw-db-BROKEN'")
            g2_rc, g2_fl, _ = _run_pytest_gt(r, py_bin)
            s2_rc, s2_out_d, s2_out = _run_action_entry(r, "select", py_bin)
            s2_fl = set(_parse_failed(s2_out))
            if not (
                g2_rc != 0
                and "test_pg_reset.py::test_4_unhooked_db" in g2_fl
                and s2_rc != 0
                and "test_pg_reset.py::test_4_unhooked_db" in s2_fl
                and s2_out_d.get("run-all") == "false"
            ):
                c14_ok = False
                c14_details.append(f"unhooked DB select failed: g={g2_fl} s={sorted(s2_fl)} out={s2_out_d}\n{s2_out[:250]}")

    report(
        c14_ok,
        "E2E-14. Positive DB causal control + schema reset barrier (DROP SCHEMA/TRUNCATE) + unhooked DB fail-open",
        "; ".join(c14_details),
    )

    # ------------------------------------------------------------------
    # Group E: Case 16 (server lru_cache / module mutator + ThreadPoolExecutor contextvars handoff)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-e-") as td:
        r = Path(td)
        (r / "server").mkdir()
        (r / "server" / "__init__.py").write_text("", encoding="utf-8")
        (r / "server" / "state_ops.py").write_text(
            "import functools\n"
            "SHARED = {}\n"
            "def leaf_factor(n):\n    return n * 10\n"
            "@functools.lru_cache(maxsize=16)\n"
            "def cached_calc(n):\n    return leaf_factor(n) + 1\n"
            "def mutate_shared(v):\n    SHARED['k'] = v\n"
            "def read_shared():\n    return SHARED.get('k', 'empty')\n",
            encoding="utf-8",
        )
        (r / "server" / "worker_fn.py").write_text(
            "def compute_in_thread(x):\n    return x * 7\n",
            encoding="utf-8",
        )
        (r / "server" / "app.py").write_text(
            "import concurrent.futures, http.server, json, sys\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "sys.path.insert(0, str(ROOT))\n"
            "from server import state_ops, worker_fn\n"
            "POOL = concurrent.futures.ThreadPoolExecutor(max_workers=2)\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p == '/lru':\n"
            "            body = json.dumps({'val': state_ops.cached_calc(4)})\n"
            "        elif p == '/mut':\n"
            "            state_ops.mutate_shared('mut-v1')\n"
            "            body = json.dumps({'ok': True})\n"
            "        elif p == '/read_mut':\n"
            "            body = json.dumps({'val': state_ops.read_shared()})\n"
            "        elif p == '/thread':\n"
            "            val = POOL.submit(worker_fn.compute_in_thread, 6).result()\n"
            "            body = json.dumps({'val': val})\n"
            "        elif p == '/plain':\n"
            "            body = json.dumps({'ok': True})\n"
            "        else:\n"
            "            self.send_response(404); self.end_headers(); return\n"
            "        raw = body.encode('utf-8')\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'application/json')\n"
            "        self.send_header('Content-Length', str(len(raw)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(raw)\n"
            "if __name__ == '__main__':\n"
            "    http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()\n",
            encoding="utf-8",
        )
        (r / "conftest.py").write_text(_conftest_server_snippet("server/app.py"), encoding="utf-8")
        (r / "test_state.py").write_text(
            "def _req(browser, url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    d = page.request.get(url).json()\n"
            "    ctx.close()\n"
            "    return d\n"
            "\n"
            "def test_lru_1_warm(browser, server_url): assert _req(browser, f'{server_url}/lru')['val'] == 41\n"
            "def test_lru_2_hit(browser, server_url): assert _req(browser, f'{server_url}/lru')['val'] == 41\n"
            "def test_mut_1_write(browser, server_url): assert _req(browser, f'{server_url}/mut')['ok'] is True\n"
            "def test_mut_2_read(browser, server_url): assert _req(browser, f'{server_url}/read_mut')['val'] == 'mut-v1'\n"
            "def test_thread_pool(browser, server_url): assert _req(browser, f'{server_url}/thread')['val'] == 42\n"
            "def test_plain(browser, server_url): assert _req(browser, f'{server_url}/plain')['ok'] is True\n",
            encoding="utf-8",
        )
        _init_git(r)
        rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "E2E-16. lru_cache/mutator + ThreadPoolExecutor contextvars", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            reset_e = _make_resetter(r, gpath, raw_g)
            c16_ok = True
            c16_details: list[str] = []
            for rel, old, new, targets in (
                ("server/state_ops.py", "return n * 10", "return n * 99", {"test_state.py::test_lru_1_warm", "test_state.py::test_lru_2_hit"}),
                ("server/state_ops.py", "SHARED['k'] = v", "SHARED['k'] = 'BROKEN'", {"test_state.py::test_mut_2_read"}),
                ("server/worker_fn.py", "return x * 7", "return x * 8", {"test_state.py::test_thread_pool"}),
            ):
                reset_e()
                _edit(r, rel, old, new)
                g_rc, g_fl, _ = _run_pytest_gt(r, py_bin)
                s_rc, s_out_d, s_out = _run_action_entry(r, "select", py_bin)
                s_fl = set(_parse_failed(s_out))
                sub_ok = g_rc != 0 and (targets <= set(g_fl)) and s_rc != 0 and (set(g_fl) <= s_fl)
                if not sub_ok:
                    c16_ok = False
                    c16_details.append(f"{rel} ({old}): g={g_fl} s={sorted(s_fl)} out={s_out_d}\n{s_out[:250]}")
            report(c16_ok, "E2E-16. server lru_cache + module mutator + ThreadPoolExecutor contextvars", "; ".join(c16_details))

    # ------------------------------------------------------------------
    # Group F: Case 17 (background server timer repo mutator taint vs harmless framework tick)
    # ------------------------------------------------------------------
    c17_ok = True
    c17_details: list[str] = []
    for has_bg_mutator in (True, False):
        with tempfile.TemporaryDirectory(prefix=f"sfci-py-e2e-f-{int(has_bg_mutator)}-") as td:
            r = Path(td)
            (r / "server").mkdir()
            (r / "server" / "__init__.py").write_text("", encoding="utf-8")
            (r / "server" / "bg.py").write_text(
                "VAL = 'init'\n"
                "def bg_mutate():\n"
                "    global VAL\n"
                "    VAL = 'bg-updated-v1'\n",
                encoding="utf-8",
            )
            (r / "server" / "app.py").write_text(
                "import http.server, json, sys, threading, time\n"
                "from pathlib import Path\n"
                "ROOT = Path(__file__).resolve().parents[1]\n"
                "sys.path.insert(0, str(ROOT))\n"
                "from server import bg\n"
                "class Handler(http.server.BaseHTTPRequestHandler):\n"
                "    def log_message(self, *args): pass\n"
                "    def do_GET(self):\n"
                "        if self.path.split('?', 1)[0] == '/arm':\n"
                f"            target = bg.bg_mutate if {has_bg_mutator!r} else time.monotonic\n"
                "            t = threading.Timer(0.05, target)\n"
                "            t.daemon = True\n"
                "            t.start()\n"
                "        raw = json.dumps({'ok': True, 'val': bg.VAL}).encode('utf-8')\n"
                "        self.send_response(200)\n"
                "        self.send_header('Content-Type', 'application/json')\n"
                "        self.send_header('Content-Length', str(len(raw)))\n"
                "        self.end_headers()\n"
                "        self.wfile.write(raw)\n"
                "if __name__ == '__main__':\n"
                "    srv = http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler)\n"
                "    srv.serve_forever()\n",
                encoding="utf-8",
            )
            (r / "conftest.py").write_text(_conftest_server_snippet("server/app.py"), encoding="utf-8")
            (r / "test_bg.py").write_text(
                "import time\n"
                "def test_bg_check(browser, server_url):\n"
                "    ctx = browser.new_context()\n"
                "    page = ctx.new_page()\n"
                "    page.request.get(f'{server_url}/arm')\n"
                "    time.sleep(0.2)\n"
                "    d = page.request.get(f'{server_url}/ping').json()\n"
                "    ctx.close()\n"
                f"    assert d['val'] == {'bg-updated-v1' if has_bg_mutator else 'init'!r}\n",
                encoding="utf-8",
            )
            _init_git(r)
            rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
            gpath = r / ".sfci" / "graph.json"
            if rec_rc != 0 or not gpath.exists():
                c17_ok = False
                c17_details.append(f"bg={has_bg_mutator} record failed: {rec_out[:300]}")
                continue
            dec_17 = _decode_graph_tests(json.loads(gpath.read_text(encoding="utf-8")))
            rec = dec_17.get("test_bg.py::test_bg_check", {})
            if has_bg_mutator:
                if not (rec.get("unskippable") is True and rec.get("unskippableReason") == "background-worker"):
                    c17_ok = False
                    c17_details.append(f"expected background-worker taint, got {rec}")
                # Mutate the background repo mutator -> assert uninstrumented GT fails AND real action-entry catches it!
                _edit(r, "server/bg.py", "'bg-updated-v1'", "'bg-BROKEN'")
                g_rc, g_fl, g_out = _run_pytest_gt(r, py_bin)
                s_rc, s_out_d, s_out = _run_action_entry(r, "select", py_bin)
                s_fl = set(_parse_failed(s_out))
                if not (
                    g_rc != 0
                    and "test_bg.py::test_bg_check" in g_fl
                    and s_rc != 0
                    and "test_bg.py::test_bg_check" in s_fl
                    and s_out_d.get("run-all") == "false"
                ):
                    c17_ok = False
                    c17_details.append(f"bg mutator select failed: g={g_fl} s={sorted(s_fl)} out={s_out_d}\n{g_out[:200]}{s_out[:200]}")
            else:
                if rec.get("unskippable") is not False:
                    c17_ok = False
                    c17_details.append(f"harmless framework tick falsely tainted test: {rec}")
                s_rc, s_out_d, s_out = _run_action_entry(r, "select", py_bin)
                if not (s_rc == 0 and s_out_d.get("run-all") == "false" and s_out_d.get("selected-tests") == "0"):
                    c17_ok = False
                    c17_details.append(f"harmless framework tick did not skip: rc={s_rc} out={s_out_d}\n{s_out[:200]}")
    report(c17_ok, "E2E-17. Background server timer repo mutator taint vs harmless framework tick", "; ".join(c17_details))

    # ------------------------------------------------------------------
    # Group G: Case 18 (uninstrumented server env={} per-request completeness fail-open)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-g-") as td:
        r = Path(td)
        (r / "server").mkdir()
        (r / "server" / "app.py").write_text(
            "import http.server, json, sys\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def do_GET(self):\n"
            "        raw = json.dumps({'val': 'bare-v1'}).encode('utf-8')\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'application/json')\n"
            "        self.send_header('Content-Length', str(len(raw)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(raw)\n"
            "if __name__ == '__main__':\n"
            "    http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()\n",
            encoding="utf-8",
        )
        # Explicitly spawn server with env={} and -S so sitecustomize.py / server_tracer never loads
        (r / "conftest.py").write_text(
            _conftest_server_snippet("server/app.py")
            .replace(
                "[sys.executable, str(ROOT /",
                "[sys.executable, '-S', str(ROOT /",
            )
            .replace(
                "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL",
                "env={}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL",
            ),
            encoding="utf-8",
        )
        (r / "test_bare.py").write_text(
            "def test_hits_uninstrumented(browser, server_url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    d = page.request.get(f'{server_url}/api').json()\n"
            "    ctx.close()\n"
            "    assert d['val'] == 'bare-v1'\n",
            encoding="utf-8",
        )
        _init_git(r)
        rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "E2E-18. Uninstrumented server (env={}) fail-open", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec_18 = _decode_graph_tests(json.loads(raw_g))
            t18 = dec_18.get("test_bare.py::test_hits_uninstrumented", {})
            t18_tainted = (
                t18.get("unskippable") is True
                and t18.get("unskippableReason") in ("uninstrumented-server", "incomplete-server-trace")
            )
            reset_g = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="E2E-18. Uninstrumented server (env={}) completeness fail-open",
                root=r,
                reset=reset_g,
                mutate=lambda: _edit(r, "server/app.py", "bare-v1", "bare-BROKEN"),
                expect_fail=True,
                must_catch={"test_bare.py::test_hits_uninstrumented"},
                extra_check=lambda _out, _s, _g: (t18_tainted, f"t18={t18}"),
            )

    # ------------------------------------------------------------------
    # Group H: Case 20 (parameterized secret hygiene + strict ambient secret-env
    #          fail-open + opt-in hmac-tracked-env-keys)
    # ------------------------------------------------------------------
    c20_ok = True
    c20_details: list[str] = []
    secret_val = "sk_live_e2e_secret_value_77889900"
    secret_sha = hashlib.sha256(secret_val.encode("utf-8")).hexdigest()[:16]
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-h-") as td:
        r = Path(td)
        (r / "test_secrets_e2e.py").write_text(
            "import hashlib, os, pytest\n"
            "from playwright.sync_api import sync_playwright\n"
            "\n"
            "@pytest.mark.parametrize('tok', [os.environ.get('API_SECRET_TOKEN', '')])\n"
            "def test_param_secret(tok):\n"
            "    with sync_playwright() as p:\n"
            "        b = p.chromium.launch(headless=True)\n"
            "        page = b.new_page()\n"
            "        digest = hashlib.sha256(tok.encode('utf-8')).hexdigest()[:16]\n"
            "        page.set_content(f'<p>{digest}</p>')\n"
            f"        assert page.locator('p').text_content() == {secret_sha!r}\n"
            "        b.close()\n"
            "\n"
            "def test_ambient_secret_read():\n"
            "    val = os.environ.get('API_SECRET_TOKEN', '')\n"
            f"    assert hashlib.sha256(val.encode('utf-8')).hexdigest()[:16] == {secret_sha!r}\n",
            encoding="utf-8",
        )
        (r / "test_synth_safe.py").write_text(
            "import os\n"
            "def test_synthesized_safe():\n"
            "    os.environ['SYNTH_API_TOKEN'] = 'synthetic_local_only_12345'\n"
            "    assert os.environ['SYNTH_API_TOKEN'] == 'synthetic_local_only_12345'\n",
            encoding="utf-8",
        )
        _init_git(r)

        # Sub-check 1 & 2: default strict secret-env hygiene + fail-open
        rec_rc, _, rec_out = _run_action_entry(
            r, "record", py_bin, env_overrides={"API_SECRET_TOKEN": secret_val}
        )
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            c20_ok = False
            c20_details.append(f"default record failed: {rec_out[:300]}")
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            if secret_val in raw_g or GAUNTLET_HMAC_KEY in raw_g:
                c20_ok = False
                c20_details.append("plaintext secret or HMAC key leaked into graph.json")
            dec_20 = _decode_graph_tests(json.loads(raw_g))
            param_recs = [v for k, v in dec_20.items() if k.startswith("test_secrets_e2e.py::test_param_secret[")]
            amb = dec_20.get("test_secrets_e2e.py::test_ambient_secret_read", {})
            synth = dec_20.get("test_synth_safe.py::test_synthesized_safe", {})
            if len(param_recs) != 1 or "<redacted:" not in param_recs[0]["id"] or param_recs[0].get("unskippable") is not True:
                c20_ok = False
                c20_details.append(f"param secret test not properly redacted/tainted: {param_recs}")
            if amb.get("unskippable") is not True:
                c20_ok = False
                c20_details.append(f"ambient secret test not marked unskippable: {amb}")
            if synth.get("unskippable") is not False:
                c20_ok = False
                c20_details.append(f"synthesized non-ambient token falsely tainted: {synth}")
            # Prove uninstrumented ground truth fails BOTH parameterized secret test and ambient secret test!
            changed_env = {"API_SECRET_TOKEN": "sk_live_CHANGED_999"}
            gt_rc, gt_fl, gt_out = _run_pytest_gt(r, py_bin, env_overrides=changed_env)
            gt_has_param = any(f.startswith("test_secrets_e2e.py::test_param_secret[") for f in gt_fl)
            if gt_rc == 0 or "test_secrets_e2e.py::test_ambient_secret_read" not in gt_fl or not gt_has_param:
                c20_ok = False
                c20_details.append(f"default changed secret GT vacuous: rc={gt_rc} fl={gt_fl}\n{gt_out[:250]}")
            # Real action-entry select catches BOTH failures!
            s_rc, s_out_d, s_out = _run_action_entry(r, "select", py_bin, env_overrides=changed_env)
            s_fl = _parse_failed(s_out)
            s_has_param = any(f.startswith("test_secrets_e2e.py::test_param_secret[") for f in s_fl)
            if (
                s_rc == 0
                or s_out_d.get("run-all") != "false"
                or "test_secrets_e2e.py::test_ambient_secret_read" not in s_fl
                or not s_has_param
            ):
                c20_ok = False
                c20_details.append(f"mutated ambient secret did not catch both failures: rc={s_rc} fl={s_fl} out={s_out_d}\n{s_out[:250]}")

        # Sub-check 3: opt-in hmac-tracked-env-keys (no plaintext, skippable when unchanged, catches change)
        gpath.unlink(missing_ok=True)
        opt_env = {
            "API_SECRET_TOKEN": secret_val,
            "SFCI_INPUT_HMAC_TRACKED_ENV_KEYS": "API_SECRET_TOKEN",
        }
        rec2_rc, _, rec2_out = _run_action_entry(r, "record", py_bin, env_overrides=opt_env)
        if rec2_rc != 0 or not gpath.exists():
            c20_ok = False
            c20_details.append(f"hmac-tracked record failed: {rec2_out[:300]}")
        else:
            raw_g2 = gpath.read_text(encoding="utf-8")
            g2 = json.loads(raw_g2)
            if secret_val in raw_g2 or GAUNTLET_HMAC_KEY in raw_g2:
                c20_ok = False
                c20_details.append("hmac-tracked mode leaked plaintext secret or HMAC key")
            env_snap = g2.get("envSnapshot", {})
            if "API_SECRET_TOKEN" not in env_snap or env_snap["API_SECRET_TOKEN"] in (None, secret_val):
                c20_ok = False
                c20_details.append(f"envSnapshot missing HMAC digest for API_SECRET_TOKEN: keys={list(env_snap)}")
            dec_20b = _decode_graph_tests(g2)
            amb2 = dec_20b.get("test_secrets_e2e.py::test_ambient_secret_read", {})
            param2_recs = [v for k, v in dec_20b.items() if k.startswith("test_secrets_e2e.py::test_param_secret[")]
            if amb2.get("unskippable") is not False:
                c20_ok = False
                c20_details.append(f"hmac-tracked test should be skippable, got {amb2}")
            if (
                len(param2_recs) != 1
                or param2_recs[0].get("unskippable") is not False
                or "API_SECRET_TOKEN" not in param2_recs[0].get("envKeys", set())
            ):
                c20_ok = False
                c20_details.append(f"hmac-tracked param test should be skippable with API_SECRET_TOKEN envKey: {param2_recs}")
            # Unchanged secret -> 0 selected, exit 0
            u_rc, u_out, _ = _run_action_entry(r, "select", py_bin, env_overrides=opt_env)
            if u_rc != 0 or u_out.get("run-all") != "false" or u_out.get("selected-tests") != "0":
                c20_ok = False
                c20_details.append(f"hmac-tracked unchanged did not skip: rc={u_rc} out={u_out}")
            # Changed secret -> uninstrumented GT fails BOTH tests AND real action-entry catches BOTH while skipping synth!
            c_env = {**opt_env, "API_SECRET_TOKEN": "sk_live_ROTATED_123"}
            cg_rc, cg_fl, _ = _run_pytest_gt(r, py_bin, env_overrides=c_env)
            cg_has_param = any(f.startswith("test_secrets_e2e.py::test_param_secret[") for f in cg_fl)
            if cg_rc == 0 or "test_secrets_e2e.py::test_ambient_secret_read" not in cg_fl or not cg_has_param:
                c20_ok = False
                c20_details.append(f"hmac-tracked changed GT vacuous: rc={cg_rc} fl={cg_fl}")
            c_rc, c_out_d, c_out = _run_action_entry(r, "select", py_bin, env_overrides=c_env)
            c_fl = _parse_failed(c_out)
            c_has_param = any(f.startswith("test_secrets_e2e.py::test_param_secret[") for f in c_fl)
            if (
                c_rc == 0
                or c_out_d.get("run-all") != "false"
                or c_out_d.get("selected-tests") != "2"
                or "test_secrets_e2e.py::test_ambient_secret_read" not in c_fl
                or not c_has_param
            ):
                c20_ok = False
                c20_details.append(f"hmac-tracked changed did not catch both failures cleanly: rc={c_rc} fl={c_fl} out={c_out_d}\n{c_out[:250]}")

    report(
        c20_ok,
        "E2E-20. Parameterized secret hygiene + strict ambient secret-env + hmac-tracked-env-keys",
        "; ".join(c20_details),
    )

    # ------------------------------------------------------------------
    # Group I: Case 21 (Promoted JS direct non-browser file read regression)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-i-") as td:
        r = Path(td)
        (r / "server").mkdir()
        (r / "static").mkdir()
        (r / "server" / "__init__.py").write_text("", encoding="utf-8")
        (r / "static" / "app.js").write_text(
            "// contract: api-v1\n"
            "export function greet() {\n"
            "  return 'hi-v1';\n"
            "}\n"
            "export function unusedContractHelper() {\n"
            "  return 'api-v1';\n"
            "}\n",
            encoding="utf-8",
        )
        (r / "static" / "index.html").write_text(
            "<!doctype html><html><body><div id='out'></div>"
            "<script type='module'>import { greet } from '/static/app.js';"
            "document.getElementById('out').textContent = greet();</script>"
            "</body></html>",
            encoding="utf-8",
        )
        (r / "server" / "app.py").write_text(
            "import http.server, sys\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p == '/static/app.js':\n"
            "            data = (ROOT / 'static' / 'app.js').read_bytes()\n"
            "            ctype = 'application/javascript'\n"
            "        elif p == '/index.html':\n"
            "            data = (ROOT / 'static' / 'index.html').read_bytes()\n"
            "            ctype = 'text/html'\n"
            "        else:\n"
            "            self.send_response(404); self.end_headers(); return\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', ctype)\n"
            "        self.send_header('Content-Length', str(len(data)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(data)\n"
            "if __name__ == '__main__':\n"
            "    http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()\n",
            encoding="utf-8",
        )
        (r / "conftest.py").write_text(_conftest_server_snippet("server/app.py"), encoding="utf-8")
        (r / "test_contract_js.py").write_text(
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parent\n"
            "\n"
            "def test_browser_executes_app_js(browser, server_url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    page.goto(f'{server_url}/index.html')\n"
            "    page.wait_for_function(\"document.querySelector('#out').textContent.length > 0\")\n"
            "    txt = page.locator('#out').text_content()\n"
            "    ctx.close()\n"
            "    assert txt == 'hi-v1'\n"
            "\n"
            "def test_contract_reads_app_js():\n"
            "    src = (ROOT / 'static' / 'app.js').read_text(encoding='utf-8')\n"
            "    assert 'api-v1' in src\n"
            "\n"
            "def test_unrelated_a():\n"
            "    assert 1 + 1 == 2\n"
            "\n"
            "def test_unrelated_b():\n"
            "    assert 2 + 2 == 4\n",
            encoding="utf-8",
        )
        _init_git(r)
        rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "E2E-21. Promoted JS direct non-browser file read caught without smearing", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec_i = _decode_graph_tests(json.loads(raw_g))
            t_br = dec_i.get("test_contract_js.py::test_browser_executes_app_js", {})
            t_ct = dec_i.get("test_contract_js.py::test_contract_reads_app_js", {})
            edges_ok = (
                "static/app.js" in t_br.get("modules", set())
                and "static/app.js" not in t_br.get("assets", set())
                and "static/app.js" in t_ct.get("assets", set())
                and "static/app.js" not in t_ct.get("modules", set())
            )
            reset_i = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="E2E-21. Promoted JS direct non-browser file read caught while skipping unrelated tests",
                root=r,
                reset=reset_i,
                mutate=lambda: (
                    _edit(r, "static/app.js", "// contract: api-v1", "// contract: api-v2"),
                    _edit(r, "static/app.js", "return 'api-v1';", "return 'api-v2';"),
                ),
                expect_fail=True,
                min_skip_pct=75.0,
                must_catch={"test_contract_js.py::test_contract_reads_app_js"},
                extra_check=lambda out, _s, _g: (
                    edges_ok and out.get("selected-tests") == "1",
                    f"edges_ok={edges_ok} out={out} t_br={t_br} t_ct={t_ct}",
                ),
            )

    # ------------------------------------------------------------------
    # Group J: Case 22 (Repo test reading GITHUB_BASE_REF caught when env changes)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-j-") as td:
        r = Path(td)
        (r / "test_ci_env.py").write_text(
            "import os\n"
            "\n"
            "def test_reads_github_base_ref():\n"
            "    assert os.environ['GITHUB_BASE_REF'] == 'main'\n"
            "\n"
            "def test_unrelated_env_a():\n"
            "    assert 10 * 2 == 20\n"
            "\n"
            "def test_unrelated_env_b():\n"
            "    assert 30 * 2 == 60\n",
            encoding="utf-8",
        )
        _init_git(r)
        rec_rc, _, rec_out = _run_action_entry(
            r, "record", py_bin, env_overrides={"GITHUB_BASE_REF": "main"}
        )
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "E2E-22. Repo read of GITHUB_BASE_REF caught when env changes", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec_j = _decode_graph_tests(json.loads(raw_g))
            t_ref = dec_j.get("test_ci_env.py::test_reads_github_base_ref", {})
            reset_j = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="E2E-22. Repo read of GITHUB_BASE_REF caught when env changes",
                root=r,
                reset=reset_j,
                mutate=lambda: None,
                expect_fail=True,
                min_skip_pct=60.0,
                env_overrides={"GITHUB_BASE_REF": "release"},
                must_catch={"test_ci_env.py::test_reads_github_base_ref"},
                extra_check=lambda out, _s, _g: (
                    "GITHUB_BASE_REF" in t_ref.get("envKeys", set())
                    and out.get("selected-tests") == "1",
                    f"out={out} t_ref={t_ref}",
                ),
            )

    # ------------------------------------------------------------------
    # Group K: Case 23 (In-process Werkzeug make_server(..., None) + late srv.app = app)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-k-") as td:
        r = Path(td)
        (r / "server").mkdir()
        (r / "static").mkdir()
        (r / "server" / "__init__.py").write_text("", encoding="utf-8")
        routes_lines = []
        for i in range(5):
            routes_lines.extend([
                f"def route_{i}():",
                f"    return 'route-val-{i}'",
                "",
            ])
        (r / "server" / "routes.py").write_text("\n".join(routes_lines), encoding="utf-8")
        for i in range(5):
            (r / "static" / f"feature_{i}.js").write_text(
                f"export function feature_{i}() {{ return 'js-val-{i}'; }}\n",
                encoding="utf-8",
            )
        (r / "server" / "app.py").write_text(
            "import json\n"
            "from pathlib import Path\n"
            "from server import routes\n"
            "\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "ROUTE_HANDLERS = {\n"
            + "".join(f"    '{i}': routes.route_{i},\n" for i in range(5))
            + "}\n"
            "\n"
            "def create_app():\n"
            "    def app(environ, start_response):\n"
            "        path = environ.get('PATH_INFO', '/')\n"
            "        if path.startswith('/api/r'):\n"
            "            idx = path.removeprefix('/api/r')\n"
            "            body = json.dumps({'val': ROUTE_HANDLERS[idx]()}).encode('utf-8')\n"
            "            start_response('200 OK', [('Content-Type', 'application/json'), ('Content-Length', str(len(body)))])\n"
            "            return [body]\n"
            "        if path.startswith('/static/'):\n"
            "            name = path.removeprefix('/static/')\n"
            "            fp = ROOT / 'static' / name\n"
            "            body = fp.read_bytes()\n"
            "            start_response('200 OK', [('Content-Type', 'application/javascript'), ('Content-Length', str(len(body)))])\n"
            "            return [body]\n"
            "        if path.startswith('/page/'):\n"
            "            i = int(path.removeprefix('/page/'))\n"
            "            html = (\n"
            "                \"<!doctype html><html><body><div id='out'></div>\"\n"
            "                \"<script type='module'>import { feature_%d } from '/static/feature_%d.js';\" % (i, i)\n"
            "                + \"fetch('/api/r%d')\" % i\n"
            "                + \".then(r=>r.json()).then(d=>{document.getElementById('out').textContent=d.val+'|'+feature_%d();});\" % i\n"
            "                + \"</script></body></html>\"\n"
            "            ).encode('utf-8')\n"
            "            start_response('200 OK', [('Content-Type', 'text/html; charset=utf-8'), ('Content-Length', str(len(html)))])\n"
            "            return [html]\n"
            "        start_response('404 Not Found', [('Content-Length', '0')])\n"
            "        return [b'']\n"
            "    return app\n",
            encoding="utf-8",
        )
        (r / "conftest.py").write_text(
            "import threading\n"
            "from pathlib import Path\n"
            "import pytest\n"
            "from werkzeug.serving import make_server\n"
            "from playwright.sync_api import sync_playwright\n"
            "from server.app import create_app\n"
            "\n"
            "@pytest.fixture(scope='session')\n"
            "def server_url():\n"
            "    app = create_app()\n"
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
            "\n"
            "@pytest.fixture(scope='session')\n"
            "def browser():\n"
            "    with sync_playwright() as p:\n"
            "        b = p.chromium.launch(headless=True)\n"
            "        try:\n"
            "            yield b\n"
            "        finally:\n"
            "            b.close()\n",
            encoding="utf-8",
        )
        test_lines = []
        for i in range(5):
            test_lines.extend([
                f"def test_route_{i}(browser, server_url):",
                "    ctx = browser.new_context()",
                "    page = ctx.new_page()",
                f"    page.goto(f'{{server_url}}/page/{i}')",
                "    page.wait_for_function(\"document.querySelector('#out').textContent.length > 0\")",
                "    txt = page.locator('#out').text_content()",
                "    ctx.close()",
                f"    assert txt == 'route-val-{i}|js-val-{i}', txt",
                "",
            ])
        (r / "test_app.py").write_text("\n".join(test_lines), encoding="utf-8")
        _init_git(r)

        gt_rc, gt_base, gt_out = _run_pytest_gt(r, py_bin)
        if gt_rc != 0 or gt_base:
            report(False, "E2E-23 baseline failed", gt_out)
        else:
            rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
            gpath = r / ".sfci" / "graph.json"
            if rec_rc != 0 or not gpath.exists():
                report(False, "E2E-23. In-process Werkzeug late-bound WSGI app failed to record", rec_out)
            else:
                raw_g = gpath.read_text(encoding="utf-8")
                graph_23 = json.loads(raw_g)
                decoded_23 = _decode_graph_tests(graph_23)
                in_proc_ok = True
                in_proc_details: list[str] = []
                for i in range(5):
                    tid = f"test_app.py::test_route_{i}"
                    rec = decoded_23.get(tid, {})
                    fns = rec.get("functions", set())
                    mods = rec.get("modules", set())
                    assets = rec.get("assets", set())
                    if rec.get("unskippable") is not False:
                        in_proc_ok = False
                        in_proc_details.append(f"{tid} tainted: {rec.get('unskippable')} {rec.get('unskippableReason')}")
                    if f"server/routes.py::route_{i}" not in fns:
                        in_proc_ok = False
                        in_proc_details.append(f"{tid} missing route fn, got {sorted(fns)}")
                    if f"static/feature_{i}.js" not in (mods | assets):
                        in_proc_ok = False
                        in_proc_details.append(f"{tid} missing static JS, mods={sorted(mods)} assets={sorted(assets)}")
                reset_23 = _make_resetter(r, gpath, raw_g)

                def _check_23(out: dict[str, str], _sel_out: str, _gt_failed: set[str]) -> tuple[bool, str]:
                    ok = in_proc_ok and out.get("selected-tests") == "1"
                    return ok, f"in_proc_ok={in_proc_ok} {in_proc_details} out={out}"

                verify_select_case(
                    label=(
                        "E2E-23. In-process Werkzeug make_server(..., None) + late srv.app = WSGI "
                        "app with static JS (>=50% skip)"
                    ),
                    root=r,
                    reset=reset_23,
                    mutate=lambda: _edit(
                        r, "server/routes.py", "return 'route-val-2'", "return 'route-val-2-BROKEN'"
                    ),
                    expect_fail=True,
                    min_skip_pct=50.0,
                    must_catch={"test_app.py::test_route_2"},
                    extra_check=_check_23,
                )

    # ------------------------------------------------------------------
    # Group L: Case 24 (Subprocess Python server with filtered env={"PATH": ...})
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-l-") as td:
        r = Path(td)
        (r / "server").mkdir()
        (r / "static").mkdir()
        (r / "server" / "__init__.py").write_text("", encoding="utf-8")
        routes_lines = []
        for i in range(5):
            routes_lines.extend([
                f"def route_{i}():",
                f"    return 'route-val-{i}'",
                "",
            ])
        (r / "server" / "routes.py").write_text("\n".join(routes_lines), encoding="utf-8")
        for i in range(5):
            (r / "static" / f"feature_{i}.js").write_text(
                f"export function feature_{i}() {{ return 'js-val-{i}'; }}\n",
                encoding="utf-8",
            )
            (r / "static" / f"page_{i}.html").write_text(
                "<!doctype html><html><body><div id='out'></div>"
                f"<script type='module'>import {{ feature_{i} }} from '/static/feature_{i}.js';"
                f"fetch('/api/r{i}').then(r=>r.json()).then(d=>{{"
                f"document.getElementById('out').textContent=d.val+'|'+feature_{i}();}});"
                "</script></body></html>",
                encoding="utf-8",
            )
        (r / "server" / "app.py").write_text(
            "import http.server, json, sys\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "sys.path.insert(0, str(ROOT))\n"
            "from server import routes\n"
            "\n"
            "ROUTE_HANDLERS = {\n"
            + "".join(f"    '{i}': routes.route_{i},\n" for i in range(5))
            + "}\n"
            "\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def _send(self, data, ctype, status=200):\n"
            "        self.send_response(status)\n"
            "        self.send_header('Content-Type', ctype)\n"
            "        self.send_header('Content-Length', str(len(data)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(data)\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p.startswith('/api/r') and p[6:].isdigit():\n"
            "            body = json.dumps({'val': ROUTE_HANDLERS[p[6:]]()}).encode('utf-8')\n"
            "            return self._send(body, 'application/json')\n"
            "        if p.startswith('/static/') or (p.startswith('/page_') and p.endswith('.html')):\n"
            "            rel = ('static/' + p.rsplit('/', 1)[-1]) if p.startswith('/page_') else p.lstrip('/')\n"
            "            fp = ROOT / rel\n"
            "            if fp.is_file():\n"
            "                ctype = 'application/javascript' if p.endswith('.js') else 'text/html'\n"
            "                return self._send(fp.read_bytes(), ctype)\n"
            "        self.send_response(404); self.end_headers()\n"
            "\n"
            "if __name__ == '__main__':\n"
            "    http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()\n",
            encoding="utf-8",
        )
        (r / "conftest.py").write_text(
            "import os, socket, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "import pytest\n"
            "from playwright.sync_api import sync_playwright\n"
            "\n"
            "ROOT = Path(__file__).resolve().parent\n"
            "\n"
            "def _free_port():\n"
            "    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:\n"
            "        s.bind(('127.0.0.1', 0))\n"
            "        return int(s.getsockname()[1])\n"
            "\n"
            "def _wait_port(port, timeout=10.0):\n"
            "    deadline = time.time() + timeout\n"
            "    while time.time() < deadline:\n"
            "        try:\n"
            "            with socket.create_connection(('127.0.0.1', port), timeout=0.2):\n"
            "                return\n"
            "        except OSError:\n"
            "            time.sleep(0.05)\n"
            "    raise RuntimeError(f'Server did not bind port {port}')\n"
            "\n"
            "@pytest.fixture(scope='session')\n"
            "def server_url():\n"
            "    port = _free_port()\n"
            "    proc = subprocess.Popen(\n"
            "        [sys.executable, str(ROOT / 'server/app.py'), str(port)],\n"
            "        env={'PATH': os.environ['PATH']},\n"
            "        stdout=subprocess.DEVNULL,\n"
            "        stderr=subprocess.DEVNULL,\n"
            "    )\n"
            "    try:\n"
            "        _wait_port(port)\n"
            "        yield f'http://127.0.0.1:{port}'\n"
            "    finally:\n"
            "        proc.terminate()\n"
            "        try:\n"
            "            proc.wait(timeout=5)\n"
            "        except subprocess.TimeoutExpired:\n"
            "            proc.kill()\n"
            "            proc.wait(timeout=5)\n"
            "\n"
            "@pytest.fixture(scope='session')\n"
            "def browser():\n"
            "    with sync_playwright() as p:\n"
            "        b = p.chromium.launch(headless=True)\n"
            "        try:\n"
            "            yield b\n"
            "        finally:\n"
            "            b.close()\n",
            encoding="utf-8",
        )
        test_lines = []
        for i in range(5):
            test_lines.extend([
                f"def test_route_{i}(browser, server_url):",
                "    ctx = browser.new_context()",
                "    page = ctx.new_page()",
                f"    page.goto(f'{{server_url}}/page_{i}.html')",
                "    page.wait_for_function(\"document.querySelector('#out').textContent.length > 0\")",
                "    txt = page.locator('#out').text_content()",
                "    ctx.close()",
                f"    assert txt == 'route-val-{i}|js-val-{i}', txt",
                "",
            ])
        (r / "test_app.py").write_text("\n".join(test_lines), encoding="utf-8")
        _init_git(r)

        gt_rc, gt_base, gt_out = _run_pytest_gt(r, py_bin)
        if gt_rc != 0 or gt_base:
            report(False, "E2E-24 baseline failed", gt_out)
        else:
            rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
            gpath = r / ".sfci" / "graph.json"
            if rec_rc != 0 or not gpath.exists():
                report(False, "E2E-24. Subprocess filtered env server failed to record", rec_out)
            else:
                raw_g = gpath.read_text(encoding="utf-8")
                graph_24 = json.loads(raw_g)
                decoded_24 = _decode_graph_tests(graph_24)
                subproc_ok = True
                subproc_details: list[str] = []
                for i in range(5):
                    tid = f"test_app.py::test_route_{i}"
                    rec = decoded_24.get(tid, {})
                    fns = rec.get("functions", set())
                    mods = rec.get("modules", set())
                    assets = rec.get("assets", set())
                    if rec.get("unskippable") is not False:
                        subproc_ok = False
                        subproc_details.append(
                            f"{tid} tainted: {rec.get('unskippable')} {rec.get('unskippableReason')}"
                        )
                    if f"server/routes.py::route_{i}" not in fns:
                        subproc_ok = False
                        subproc_details.append(f"{tid} missing route fn, got {sorted(fns)}")
                    if f"static/feature_{i}.js" not in (mods | assets):
                        subproc_ok = False
                        subproc_details.append(f"{tid} missing static JS, mods={sorted(mods)} assets={sorted(assets)}")
                reset_24 = _make_resetter(r, gpath, raw_g)

                def _check_24(out: dict[str, str], _sel_out: str, _gt_failed: set[str]) -> tuple[bool, str]:
                    ok = subproc_ok and out.get("selected-tests") == "1"
                    return ok, f"subproc_ok={subproc_ok} {subproc_details} out={out}"

                verify_select_case(
                    label=(
                        "E2E-24. Subprocess Python server with filtered env={'PATH': ...} "
                        "auto-attaches and catches route edit (>=50% skip)"
                    ),
                    root=r,
                    reset=reset_24,
                    mutate=lambda: _edit(
                        r, "server/routes.py", "return 'route-val-2'", "return 'route-val-2-BROKEN'"
                    ),
                    expect_fail=True,
                    min_skip_pct=50.0,
                    must_catch={"test_app.py::test_route_2"},
                    extra_check=_check_24,
                )

    if seen != EXPECTED_PY_E2E_CASES:
        print(f"FAIL       | py-e2e           | Expected {EXPECTED_PY_E2E_CASES} cases, ran {seen}")
        failures += abs(EXPECTED_PY_E2E_CASES - seen)
    return failures


def main() -> int:
    py_bin = sys.executable
    fails = run_py_e2e_cases(py_bin)
    passed = max(0, EXPECTED_PY_E2E_CASES - fails)
    print(f"\nPY E2E SUMMARY: {passed}/{EXPECTED_PY_E2E_CASES} cases passed (failed_cases={fails}).")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
