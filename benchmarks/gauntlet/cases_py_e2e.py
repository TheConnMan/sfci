#!/usr/bin/env python3
"""
20-case adversarial Python + Playwright E2E battle-test gauntlet.

Every case drives the REAL shipping path:
  `node src/action-entry.ts` -> `pytest -p sfci_py.pytest_sfci` -> `server_tracer` / `browser_tracer` -> `src/cli.ts`

Every bug case:
  1. Asserts ground truth ACTUALLY fails in a fresh pytest process (no vacuous passes)
  2. Runs selection AND execution through the real `src/action-entry.ts` pipeline
  3. Verifies non-zero exit code and zero missed ground-truth failures (and exit 0 on skip cases)
  4. Enforces >= 60% skip floors on modular backend route and browser ES module edits
  5. Fails loudly (exit 1) when Playwright or Chromium is unavailable (never skips)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

SFCI_ROOT = Path(__file__).resolve().parents[2]
ACTION_ENTRY = SFCI_ROOT / "src" / "action-entry.ts"
PY_ADAPTER_DIR = SFCI_ROOT / "src" / "adapters" / "python"

EXPECTED_PY_E2E_CASES = 20
GAUNTLET_HMAC_KEY = "sfci-gauntlet-e2e-hmac-key-never-leak-32b"

if str(PY_ADAPTER_DIR) not in sys.path:
    sys.path.insert(0, str(PY_ADAPTER_DIR))

from sfci_py.runner import is_secret_env_key  # noqa: E402


def _real_node_bin() -> str:
    """Resolve the real node binary path so shim wrappers do not shift PATH between record and select."""
    try:
        out = subprocess.check_output(
            ["node", "-e", "process.stdout.write(process.execPath)"],
            text=True,
            timeout=5,
        )
        if out and Path(out).is_file():
            return out
    except Exception:
        pass
    return "node"


_NODE_BIN = _real_node_bin()


def _clean_base_env() -> dict[str, str]:
    """Build a deterministic CI-like environment without unrelated host secrets."""
    keep_keys = (
        "PATH",
        "HOME",
        "USER",
        "LANG",
        "LC_ALL",
        "TMPDIR",
        "TEMP",
        "TMP",
        "XDG_CACHE_HOME",
        "PLAYWRIGHT_BROWSERS_PATH",
        "LD_LIBRARY_PATH",
        "SFCI_DEBUG_TAINT",
    )
    env = {k: os.environ[k] for k in keep_keys if k in os.environ}
    node_dir = str(Path(_NODE_BIN).parent)
    cur_path = env.get("PATH", "")
    if not cur_path.startswith(node_dir + os.pathsep):
        env["PATH"] = f"{node_dir}{os.pathsep}{cur_path}" if cur_path else node_dir
    for k in list(env):
        if is_secret_env_key(k):
            env.pop(k, None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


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


def _init_git(root: Path) -> None:
    subprocess.check_call(["git", "init", "-q"], cwd=str(root))
    subprocess.check_call(["git", "config", "user.email", "sfci@example.com"], cwd=str(root))
    subprocess.check_call(["git", "config", "user.name", "sfci"], cwd=str(root))
    subprocess.check_call(["git", "add", "."], cwd=str(root))
    subprocess.check_call(["git", "commit", "-q", "-m", "baseline"], cwd=str(root))


def _clear_pycache(root: Path) -> None:
    for pc in list(root.rglob("__pycache__")):
        if ".git" in pc.parts:
            continue
        shutil.rmtree(pc, ignore_errors=True)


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


def _decode_graph_tests(graph: dict[str, Any]) -> dict[str, dict[str, Any]]:
    st = graph.get("stringTable", [])

    def dec(vals: Any) -> set[str]:
        if not vals:
            return set()
        out: set[str] = set()
        for item in vals:
            if isinstance(item, int) and 0 <= item < len(st):
                out.add(str(st[item]))
            elif isinstance(item, str):
                out.add(item)
        return out

    result: dict[str, dict[str, Any]] = {}
    for t in graph.get("tests", []):
        result[t["id"]] = {
            "id": t["id"],
            "file": t.get("file", ""),
            "name": t.get("name", ""),
            "modules": dec(t.get("modules")),
            "functions": dec(t.get("functions")),
            "assets": dec(t.get("assets")),
            "envKeys": dec(t.get("envKeys")),
            "dirReads": dec(t.get("dirReads")),
            "dbReads": dec(t.get("dbReads")),
            "dbWrites": dec(t.get("dbWrites")),
            "mutates": dec(t.get("mutates")),
            "unskippable": bool(t.get("unskippable", False)),
            "unskippableReason": t.get("unskippableReason"),
        }
    return result


def _edit(root: Path, rel: str, old: str, new: str) -> None:
    p = root / rel
    txt = p.read_text(encoding="utf-8")
    assert old in txt, f"Pattern {old!r} not found in {rel}"
    p.write_text(txt.replace(old, new, 1), encoding="utf-8")
    _clear_pycache(root)


def _make_resetter(root: Path, graph_path: Path, raw_graph_text: str) -> Callable[[], None]:
    orig_files: dict[Path, bytes] = {}
    for p in root.rglob("*"):
        if any(part in (".git", ".sfci", ".pytest_cache", "__pycache__") for part in p.parts):
            continue
        if p.is_file():
            orig_files[p.relative_to(root)] = p.read_bytes()

    def reset() -> None:
        for p in list(root.rglob("*")):
            if ".git" in p.parts or ".sfci" in p.parts:
                continue
            if p.is_file() and p.relative_to(root) not in orig_files:
                p.unlink()
        for rel, data in orig_files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        _clear_pycache(root)
        graph_path.write_text(raw_graph_text, encoding="utf-8")

    return reset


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
    """Run all 20 adversarial Python+Playwright E2E cases and return count of failures."""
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
        run_all_ok = (not expect_run_all) or run_all_out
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
            must_catch={"test_app.py::test_css_visibility"},
        )
        # Case 15: New SQL migration in migrations/ (dirReads)
        verify_select_case(
            label="E2E-15. New SQL migration in migrations/ caught via dirReads",
            root=r,
            reset=reset_a,
            mutate=lambda: (r / "migrations" / "002_extra.sql").write_text("CREATE TABLE extra (id INT);\n", encoding="utf-8"),
            expect_fail=True,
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
                and "server/unreferenced_seed.py" not in obs_a
                and out.get("run-all") == "true",
                f"e2eMode={graph_a.get('meta', {}).get('e2eMode')} in_obs={'server/unreferenced_seed.py' in obs_a} out={out}",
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
            "self.onmessage = () => { postMessage('wrk-ok-v1'); };\n",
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
                reset_b = _make_resetter(r, gpath, raw_g)

                # Case 09: Multi-page pre-goto CDP coverage flush
                verify_select_case(
                    label="E2E-09. Multi-page pre-goto CDP coverage flush catches page_a.js",
                    root=r,
                    reset=reset_b,
                    mutate=lambda: _edit(r, "static/page_a.js", "a-ok-v1", "a-BROKEN"),
                    expect_fail=True,
                    must_catch={"test_targets.py::test_multi_page_pre_goto"},
                )

                # Case 10: Popup + OOPIF + Web Worker raw CDP (all 3 sub-mutations must catch!)
                c10_ok = True
                c10_details: list[str] = []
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
                    sub_ok = (
                        g_rc != 0
                        and "test_targets.py::test_popup_oopif_worker" in g_fl
                        and s_rc != 0
                        and "test_targets.py::test_popup_oopif_worker" in s_fl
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
                    sub_ok = g_rc != 0 and target in g_fl and s_rc != 0 and set(g_fl) <= s_fl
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
                extra_check=lambda _out, _s, _g: (
                    ext_rec.get("unskippable") is True
                    and ext_rec.get("unskippableReason") == "external-socket"
                    and other_rec.get("unskippable") is False,
                    f"ext={ext_rec} other={other_rec}",
                ),
            )

    # ------------------------------------------------------------------
    # Group D: Case 13 (shared SQLite cross-test dbWrites -> dbReads incl.
    #          trigger/view + isolated per-test DB precision)
    #          Case 14 (schema reset barrier DROP SCHEMA CASCADE / TRUNCATE
    #          + unhooked DB socket fail-open)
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
            "def init_shared():\n"
            "    con = sqlite3.connect(SHARED_DB)\n"
            "    con.execute('CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, val TEXT)')\n"
            "    con.execute('CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT)')\n"
            "    con.execute('CREATE VIEW IF NOT EXISTS v_items AS SELECT id, val FROM items')\n"
            "    con.execute(\"CREATE TRIGGER IF NOT EXISTS tr_items AFTER INSERT ON items BEGIN INSERT INTO audit_log(msg) VALUES (NEW.val); END\")\n"
            "    con.execute('DELETE FROM items')\n"
            "    con.execute('DELETE FROM audit_log')\n"
            "    con.commit()\n"
            "    con.close()\n"
            "\n"
            "def write_shared(val):\n"
            "    con = sqlite3.connect(SHARED_DB)\n"
            "    con.execute('INSERT INTO items(val) VALUES (?)', (val,))\n"
            "    con.commit()\n"
            "    con.close()\n"
            "\n"
            "def read_shared_view_and_audit():\n"
            "    con = sqlite3.connect(SHARED_DB)\n"
            "    vals = [row[0] for row in con.execute('SELECT val FROM v_items').fetchall()]\n"
            "    audits = [row[0] for row in con.execute('SELECT msg FROM audit_log').fetchall()]\n"
            "    con.close()\n"
            "    return vals, audits\n"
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
            "db_ops.init_shared()\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *args): pass\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p == '/write':\n"
            "            db_ops.write_shared('seed-v1')\n"
            "            body = json.dumps({'ok': True})\n"
            "        elif p == '/read':\n"
            "            vals, audits = db_ops.read_shared_view_and_audit()\n"
            "            body = json.dumps({'vals': vals, 'audits': audits})\n"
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
        (r / "conftest.py").write_text(_conftest_server_snippet("server/app.py"), encoding="utf-8")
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
            "def test_3_iso_a(browser, server_url):\n"
            "    assert _req(browser, f'{server_url}/iso_a')['v'] == 'a-v1'\n"
            "\n"
            "def test_4_iso_b(browser, server_url):\n"
            "    assert _req(browser, f'{server_url}/iso_b')['v'] == 'b-v1'\n",
            encoding="utf-8",
        )
        _init_git(r)
        rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "E2E-13. Shared SQLite trigger/view + isolated DB precision", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec_d = _decode_graph_tests(json.loads(raw_g))
            t1 = dec_d.get("test_sqlite_e2e.py::test_1_writer", {})
            t2 = dec_d.get("test_sqlite_e2e.py::test_2_reader", {})
            t3 = dec_d.get("test_sqlite_e2e.py::test_3_iso_a", {})
            t4 = dec_d.get("test_sqlite_e2e.py::test_4_iso_b", {})
            has_trigger_view_link = (
                any(x.endswith("::items") for x in t1.get("dbWrites", set()))
                and any(x.endswith("::audit_log") for x in t1.get("dbWrites", set()))
                and any(x.endswith("::items") for x in t2.get("dbReads", set()))
                and any(x.endswith("::audit_log") for x in t2.get("dbReads", set()))
                and "server/db_ops.py::write_shared" in t2.get("functions", set())
            )
            shared_db_id = next(iter(x.split("::", 1)[0] for x in t1.get("dbWrites", set()) if x.endswith("::items")), "")
            t3_iso_w = {x for x in t3.get("dbWrites", set()) if not x.startswith(f"{shared_db_id}::")}
            t4_iso_r = {x for x in t4.get("dbReads", set()) if not x.startswith(f"{shared_db_id}::")}
            iso_separated = (
                any(x.endswith("::notes") for x in t3_iso_w)
                and any(x.endswith("::notes") for x in t4_iso_r)
                and not (t3_iso_w & t4_iso_r)
            )
            reset_d = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="E2E-13. Shared SQLite trigger/view cross-test + isolated DB precision",
                root=r,
                reset=reset_d,
                mutate=lambda: _edit(r, "server/app.py", "db_ops.write_shared('seed-v1')", "db_ops.write_shared('seed-BROKEN')"),
                expect_fail=True,
                must_catch={"test_sqlite_e2e.py::test_2_reader"},
                extra_check=lambda _out, _s, _g: (
                    has_trigger_view_link and iso_separated,
                    f"link={has_trigger_view_link} iso={iso_separated} t1w={t1.get('dbWrites')} t2r={t2.get('dbReads')} t3w={t3.get('dbWrites')} t4r={t4.get('dbReads')}",
                ),
            )

    # Case 14: Postgres/SQLite schema reset barrier (DROP SCHEMA CASCADE / TRUNCATE) + unhooked DB socket fail-open
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-d14-") as td:
        r = Path(td)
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
            "# Minimal fake psycopg2 module exercised through the real ServerTracer psycopg2 hook\n"
            "fake_pg = types.ModuleType('psycopg2')\n"
            "class _FakeCursor:\n"
            "    def execute(self, sql, params=None): pass\n"
            "    def fetchall(self): return []\n"
            "    def close(self): pass\n"
            "class _FakeInfo:\n"
            "    host = '127.0.0.1'\n"
            "    port = 5432\n"
            "    dbname = 'appdb'\n"
            "class _FakeConn:\n"
            "    autocommit = True\n"
            "    info = _FakeInfo()\n"
            "    def cursor(self): return _FakeCursor()\n"
            "    def commit(self): pass\n"
            "    def rollback(self): pass\n"
            "    def close(self): pass\n"
            "fake_pg.connect = lambda *a, **k: _FakeConn()\n"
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
            "            conn.cursor().execute('INSERT INTO orders VALUES (1)')\n"
            "            body = json.dumps({'val': pg_ops.writer_tag()})\n"
            "        elif p == '/pg_reset':\n"
            "            conn = psycopg2.connect('postgresql://127.0.0.1:5432/appdb')\n"
            "            conn.cursor().execute('DROP SCHEMA public CASCADE')\n"
            "            conn.cursor().execute('TRUNCATE TABLE orders')\n"
            "            body = json.dumps({'reset': True})\n"
            "        elif p == '/pg_read':\n"
            "            conn = psycopg2.connect('postgresql://127.0.0.1:5432/appdb')\n"
            "            conn.cursor().execute('SELECT * FROM orders')\n"
            "            body = json.dumps({'val': pg_ops.reader_after_reset()})\n"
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
        (r / "test_pg_reset.py").write_text(
            "def _req(browser, url):\n"
            "    ctx = browser.new_context()\n"
            "    page = ctx.new_page()\n"
            "    d = page.request.get(url).json()\n"
            "    ctx.close()\n"
            "    return d\n"
            "\n"
            "def test_1_pg_write(browser, server_url): assert _req(browser, f'{server_url}/pg_write')['val'] == 'pg-write-v1'\n"
            "def test_2_pg_reset(browser, server_url): assert _req(browser, f'{server_url}/pg_reset')['reset'] is True\n"
            "def test_3_pg_read(browser, server_url): assert _req(browser, f'{server_url}/pg_read')['val'] == 'pg-read-v1'\n"
            "def test_4_unhooked_db(browser, server_url): assert _req(browser, f'{server_url}/unhooked')['val'] == 'raw-db-v1'\n",
            encoding="utf-8",
        )
        _init_git(r)
        rec_rc, _, rec_out = _run_action_entry(r, "record", py_bin)
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "E2E-14. Schema reset barrier + unhooked DB socket fail-open", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec_14 = _decode_graph_tests(json.loads(raw_g))
            t_read = dec_14.get("test_pg_reset.py::test_3_pg_read", {})
            t_unhooked = dec_14.get("test_pg_reset.py::test_4_unhooked_db", {})
            reset_severed = "server/pg_ops.py::writer_tag" not in t_read.get("functions", set())
            unhooked_tainted = t_unhooked.get("unskippable") is True
            # Verify unhooked DB test still runs and fails when server response breaks
            reset_14 = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="E2E-14. Schema reset barrier (DROP SCHEMA/TRUNCATE) + unhooked DB socket fail-open",
                root=r,
                reset=reset_14,
                mutate=lambda: _edit(r, "server/raw_db.py", "b'raw-db-v1'", "b'raw-db-BROKEN'"),
                expect_fail=True,
                must_catch={"test_pg_reset.py::test_4_unhooked_db"},
                extra_check=lambda _out, _s, _g: (
                    reset_severed and unhooked_tainted,
                    f"reset_severed={reset_severed} t_read_fns={sorted(t_read.get('functions', set()))} unhooked={t_unhooked}",
                ),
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
                "import http.server, json, sys, threading\n"
                "from pathlib import Path\n"
                "ROOT = Path(__file__).resolve().parents[1]\n"
                "sys.path.insert(0, str(ROOT))\n"
                "from server import bg\n"
                "class Handler(http.server.BaseHTTPRequestHandler):\n"
                "    def log_message(self, *args): pass\n"
                "    def do_GET(self):\n"
                f"        if {has_bg_mutator!r} and self.path.split('?', 1)[0] == '/arm':\n"
                "            t = threading.Timer(0.05, bg.bg_mutate)\n"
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
            else:
                if rec.get("unskippable") is not False:
                    c17_ok = False
                    c17_details.append(f"harmless framework tick falsely tainted test: {rec}")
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
        # Explicitly spawn server with env={} so sitecustomize.py / server_tracer never loads
        (r / "conftest.py").write_text(
            _conftest_server_snippet("server/app.py").replace(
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
    with tempfile.TemporaryDirectory(prefix="sfci-py-e2e-h-") as td:
        r = Path(td)
        (r / "test_secrets_e2e.py").write_text(
            "import os, pytest\n"
            "from playwright.sync_api import sync_playwright\n"
            "\n"
            "@pytest.mark.parametrize('tok', [os.environ.get('API_SECRET_TOKEN', '')])\n"
            "def test_param_secret(tok):\n"
            "    with sync_playwright() as p:\n"
            "        b = p.chromium.launch(headless=True)\n"
            "        page = b.new_page()\n"
            "        page.set_content(f'<p>{len(tok)}</p>')\n"
            "        assert int(page.locator('p').text_content()) > 0\n"
            "        b.close()\n"
            "\n"
            "def test_ambient_secret_read():\n"
            "    val = os.environ.get('API_SECRET_TOKEN', '')\n"
            "    assert val == 'sk_live_e2e_secret_value_77889900'\n",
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
            amb = dec_20.get("test_secrets_e2e.py::test_ambient_secret_read", {})
            synth = dec_20.get("test_synth_safe.py::test_synthesized_safe", {})
            if amb.get("unskippable") is not True:
                c20_ok = False
                c20_details.append(f"ambient secret test not marked unskippable: {amb}")
            if synth.get("unskippable") is not False:
                c20_ok = False
                c20_details.append(f"synthesized non-ambient token falsely tainted: {synth}")
            # Mutate ambient secret -> must run and catch failure
            s_rc, _, s_out = _run_action_entry(
                r, "select", py_bin, env_overrides={"API_SECRET_TOKEN": "sk_live_CHANGED_999"}
            )
            if s_rc == 0 or "test_secrets_e2e.py::test_ambient_secret_read" not in _parse_failed(s_out):
                c20_ok = False
                c20_details.append(f"mutated ambient secret did not catch failure: rc={s_rc}\n{s_out[:250]}")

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
            if amb2.get("unskippable") is not False:
                c20_ok = False
                c20_details.append(f"hmac-tracked test should be skippable, got {amb2}")
            # Unchanged secret -> 0 selected, exit 0
            u_rc, u_out, _ = _run_action_entry(r, "select", py_bin, env_overrides=opt_env)
            if u_rc != 0 or u_out.get("selected-tests") != "0":
                c20_ok = False
                c20_details.append(f"hmac-tracked unchanged did not skip: rc={u_rc} out={u_out}")
            # Changed secret -> catches failure
            c_env = {**opt_env, "API_SECRET_TOKEN": "sk_live_ROTATED_123"}
            c_rc, _, c_out = _run_action_entry(r, "select", py_bin, env_overrides=c_env)
            if c_rc == 0 or "test_secrets_e2e.py::test_ambient_secret_read" not in _parse_failed(c_out):
                c20_ok = False
                c20_details.append(f"hmac-tracked changed did not catch failure: rc={c_rc}\n{c_out[:250]}")

    report(
        c20_ok,
        "E2E-20. Parameterized secret hygiene + strict ambient secret-env + hmac-tracked-env-keys",
        "; ".join(c20_details),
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
