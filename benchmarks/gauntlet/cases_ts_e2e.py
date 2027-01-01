#!/usr/bin/env python3
"""
25-case adversarial TypeScript/Node @playwright/test E2E battle-test gauntlet.

Every case drives the REAL shipping path:
  `node src/action-entry.ts` -> `playwright-runner.ts` -> `playwright-preload.ts` /
  `node-server-preload.ts` -> `mergeDistributedTraces` -> `src/cli.ts`

Every bug case:
  1. Asserts ground truth ACTUALLY fails in a fresh @playwright/test run (no vacuous passes)
  2. Runs selection AND execution through the real `src/action-entry.ts` pipeline
  3. Verifies non-zero exit code and zero missed ground-truth failures (and exit 0 on skip cases)
  4. Uses MASKED decoy specs on cases 02, 03, and 13 so run-all cannot mask missing edges
  5. Fails loudly (exit 1) when @playwright/test, esbuild, vite, Chromium, or Firefox is missing
"""
from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Callable

GAUNTLET_DIR = Path(__file__).resolve().parent
if str(GAUNTLET_DIR) not in sys.path:
    sys.path.insert(0, str(GAUNTLET_DIR))

from gauntlet_common import (  # noqa: E402
    ACTION_ENTRY,
    CLI_ENTRY,
    NODE_BIN as _NODE_BIN,
    SFCI_ROOT,
    check_config_fail_open_reason,
    clean_base_env as _base_clean_env,
    decode_graph_tests as _decode_graph_tests,
    edit_file as _edit,
    evaluate_select_case,
    find_test as _find_test,
    init_git as _shared_init_git,
    make_resetter as _shared_make_resetter,
)

PW_BIN = SFCI_ROOT / "node_modules" / ".bin" / "playwright"
ESBUILD_BIN = SFCI_ROOT / "node_modules" / ".bin" / "esbuild"
VITE_BIN = SFCI_ROOT / "node_modules" / ".bin" / "vite"

EXPECTED_TS_E2E_CASES = 27
GAUNTLET_HMAC_KEY = "sfci-ts-e2e-gauntlet-hmac-key-never-leak-32b"


def _clean_base_env() -> dict[str, str]:
    return _base_clean_env(extra_bins=(str(SFCI_ROOT / "node_modules" / ".bin"),))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _ensure_ts_e2e_toolchain() -> tuple[bool, str]:
    missing = [str(p) for p in (PW_BIN, ESBUILD_BIN, VITE_BIN) if not p.exists()]
    if missing:
        return False, f"Missing required TS E2E tools: {', '.join(missing)}"
    probe = (
        "import('@playwright/test').then(async ({ chromium, firefox }) => {\n"
        "  const c = await chromium.launch({ headless: true });\n"
        "  await c.close();\n"
        "  const f = await firefox.launch({ headless: true });\n"
        "  await f.close();\n"
        "  console.log('TS_PW_OK');\n"
        "}).catch(e => { console.error(String(e)); process.exit(1); });"
    )
    try:
        proc = subprocess.run(
            [_NODE_BIN, "-e", probe],
            cwd=str(SFCI_ROOT),
            env=_clean_base_env(),
            capture_output=True,
            text=True,
            timeout=45,
        )
    except Exception as exc:
        return False, f"Failed probing @playwright/test browsers: {exc}"
    if proc.returncode != 0 or "TS_PW_OK" not in proc.stdout:
        detail = (proc.stderr or proc.stdout or "").strip()
        return False, (
            f"@playwright/test Chromium/Firefox unavailable (exit={proc.returncode}). "
            f"Run `npm install --no-save @playwright/test esbuild vite && "
            f"npx --no-install playwright install --with-deps chromium-headless-shell firefox`. "
            f"{detail[:400]}"
        )
    return True, "ok"


def _link_playwright_node_modules(root: Path, full_link: bool = True) -> None:
    nm = root / "node_modules"
    if full_link:
        if not nm.exists():
            nm.symlink_to(SFCI_ROOT / "node_modules")
        return
    nm.mkdir(parents=True, exist_ok=True)
    for name in ("@playwright", "playwright", "playwright-core", "esbuild", "vite", ".bin"):
        src = SFCI_ROOT / "node_modules" / name
        dst = nm / name
        if src.exists() and not dst.exists():
            dst.symlink_to(src)


def _init_git(root: Path) -> None:
    _shared_init_git(root, gitignore="node_modules/\ndist/\n.sfci/\ntest-results/\n", branch="main")


def _canonical_pw_id(rel_file: str, project_name: str | None, titles: list[str]) -> str:
    norm_file = rel_file.replace("\\", "/")
    full_title = " > ".join([t for t in titles if t]) or "<test>"
    proj = (project_name or "").strip()
    if proj:
        return f"{norm_file}::[{proj}]::{full_title}"
    return f"{norm_file}::{full_title}"


def _parse_pw_report(json_path: Path, root: Path) -> tuple[set[str], set[str], int]:
    """Return (failed_ids, executed_ids, total_count) from Playwright JSON reporter output."""
    if not json_path.exists():
        return set(), set(), 0
    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except Exception:
        return set(), set(), 0
    cfg = data.get("config") or {}
    root_dir = Path(cfg.get("rootDir") or str(root)).resolve()
    abs_git = root.resolve()
    failed: set[str] = set()
    executed: set[str] = set()
    seen: set[str] = set()

    def to_rel(raw: str) -> str:
        p = Path(raw)
        abs_p = p if p.is_absolute() else (root_dir / p)
        try:
            return abs_p.resolve().relative_to(abs_git).as_posix()
        except Exception:
            return raw.replace("\\", "/")

    def visit(suite: dict[str, Any], titles: list[str], inherited_file: str) -> None:
        suite_file = suite.get("file") or inherited_file
        suite_title = suite.get("title") or ""
        is_file_suite = (
            suite_title == suite_file
            or (suite_title and suite_file and Path(suite_file.replace("\\", "/")).name == suite_title)
        )
        next_titles = titles if (not suite_title or is_file_suite) else [*titles, suite_title]
        for spec in suite.get("specs") or []:
            spec_title = spec.get("title") or "<test>"
            spec_file = spec.get("file") or suite_file
            rel = to_rel(spec_file)
            for t in spec.get("tests") or []:
                proj = t.get("projectName")
                tid = _canonical_pw_id(rel, proj, [*next_titles, spec_title])
                seen.add(tid)
                results = t.get("results") or []
                status = t.get("status") or ""
                any_exec = any((r.get("status") or "") not in ("", "skipped") for r in results)
                last_status = results[-1].get("status") if results else ""
                is_failed = status == "unexpected" or last_status in ("failed", "timedOut", "interrupted")
                if any_exec:
                    executed.add(tid)
                    if is_failed:
                        failed.add(tid)
        for child in suite.get("suites") or []:
            visit(child, next_titles, suite_file)

    for root_suite in data.get("suites") or []:
        visit(root_suite, [], "")
    return failed, executed, len(seen)


def _run_pw_gt(
    root: Path,
    extra_args: list[str] | None = None,
    env_overrides: dict[str, str] | None = None,
) -> tuple[int, set[str], set[str], str]:
    with tempfile.NamedTemporaryFile(prefix="sfci-ts-e2e-gt-", suffix=".json", delete=False) as tf:
        json_out = Path(tf.name)
    try:
        env = _clean_base_env()
        env["PLAYWRIGHT_JSON_OUTPUT_NAME"] = str(json_out)
        if env_overrides:
            env.update(env_overrides)
        cmd = [str(PW_BIN), "test", "--reporter=json", *(extra_args or [])]
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        failed, executed, _ = _parse_pw_report(json_out, root)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        return proc.returncode, failed, executed, out
    finally:
        json_out.unlink(missing_ok=True)


def _run_action_entry(
    root: Path,
    mode: str,
    env_overrides: dict[str, str] | None = None,
    hmac_key: str | None = GAUNTLET_HMAC_KEY,
    pw_args: str | None = None,
    record_workers: str | None = None,
    capture_pw_json: bool = False,
) -> tuple[int, dict[str, str], str, str, set[str]]:
    with (
        tempfile.NamedTemporaryFile(prefix="sfci-ts-e2e-out-", suffix=".txt", delete=False) as tf_out,
        tempfile.NamedTemporaryFile(prefix="sfci-ts-e2e-sum-", suffix=".md", delete=False) as tf_sum,
        tempfile.NamedTemporaryFile(prefix="sfci-ts-e2e-pw-", suffix=".json", delete=False) as tf_pw,
    ):
        gh_out = Path(tf_out.name)
        gh_sum = Path(tf_sum.name)
        pw_json = Path(tf_pw.name)
    pw_json.unlink(missing_ok=True)
    try:
        env = _clean_base_env()
        env["SFCI_INPUT_MODE"] = mode
        env["SFCI_INPUT_LANGUAGE"] = "playwright"
        env["SFCI_INPUT_SCOPE"] = str(root)
        env["SFCI_NO_GIT_FETCH"] = "1"
        env["GITHUB_OUTPUT"] = str(gh_out)
        env["GITHUB_STEP_SUMMARY"] = str(gh_sum)
        if hmac_key is not None:
            env["SFCI_HMAC_KEY"] = hmac_key
        if pw_args:
            env["SFCI_INPUT_PLAYWRIGHT_ARGS"] = pw_args
        if record_workers:
            env["SFCI_INPUT_PLAYWRIGHT_RECORD_WORKERS"] = record_workers
        if capture_pw_json:
            env["SFCI_PLAYWRIGHT_JSON_OUT"] = str(pw_json)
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
        summary = gh_sum.read_text(encoding="utf-8") if gh_sum.exists() else ""
        pw_failed, pw_exec, _ = _parse_pw_report(pw_json, root) if capture_pw_json else (set(), set(), 0)
        return proc.returncode, outputs, summary, (proc.stdout or "") + "\n" + (proc.stderr or ""), pw_failed | set(), pw_exec
    finally:
        gh_out.unlink(missing_ok=True)
        gh_sum.unlink(missing_ok=True)
        pw_json.unlink(missing_ok=True)


def _make_resetter(root: Path, graph_path: Path, raw_graph_text: str) -> Callable[[], None]:
    return _shared_make_resetter(
        root,
        graph_path,
        raw_graph_text,
        ignore_parts=(".git", ".sfci", "node_modules", "test-results"),
        clear_py=False,
    )


def _pw_config_ts(port: int, server_cmd: str, extra: str = "") -> str:
    return (
        'import { defineConfig } from "@playwright/test";\n'
        "export default defineConfig({\n"
        '  testDir: "./tests",\n'
        "  retries: 0,\n"
        f"{extra}"
        "  webServer: {\n"
        f"    command: {server_cmd!r},\n"
        f"    url: 'http://127.0.0.1:{port}/health',\n"
        "    reuseExistingServer: false,\n"
        "    timeout: 15000,\n"
        "  },\n"
        "  use: {\n"
        f"    baseURL: 'http://127.0.0.1:{port}',\n"
        "  },\n"
        "});\n"
    )


def _static_http_server_mjs() -> str:
    return (
        'import http from "node:http";\n'
        'import fs from "node:fs";\n'
        'import path from "node:path";\n'
        "const PORT = Number(process.env.PORT);\n"
        'const DIST = path.resolve("dist");\n'
        'const PUBLIC = path.resolve("public");\n'
        "const HAS_PUBLIC = fs.existsSync(PUBLIC);\n"
        "const MIME = {\n"
        '  ".html": "text/html; charset=utf-8",\n'
        '  ".js": "application/javascript; charset=utf-8",\n'
        '  ".mjs": "application/javascript; charset=utf-8",\n'
        '  ".css": "text/css; charset=utf-8",\n'
        '  ".map": "application/json; charset=utf-8",\n'
        '  ".json": "application/json; charset=utf-8",\n'
        "};\n"
        "http.createServer((req, res) => {\n"
        '  const reqPath = (req.url || "/").split("?")[0];\n'
        '  if (reqPath === "/health") { res.writeHead(200); return res.end("ok"); }\n'
        '  if (reqPath === "/favicon.ico") { res.writeHead(204); return res.end(); }\n'
        '  const rel = reqPath === "/" ? "index.html" : reqPath.replace(/^\\/+/, "");\n'
        '  if (HAS_PUBLIC && rel.endsWith(".html")) {\n'
        "    const pubFull = path.join(PUBLIC, rel);\n"
        "    if (pubFull.startsWith(PUBLIC + path.sep) && fs.existsSync(pubFull) && fs.statSync(pubFull).isFile()) {\n"
        '      res.writeHead(200, { "Content-Type": MIME[".html"] });\n'
        "      return fs.createReadStream(pubFull).pipe(res);\n"
        "    }\n"
        "  }\n"
        "  const full = path.join(DIST, rel);\n"
        "  if (!full.startsWith(DIST + path.sep) || !fs.existsSync(full) || !fs.statSync(full).isFile()) {\n"
        '    res.writeHead(404); return res.end("not found");\n'
        "  }\n"
        "  const ext = path.extname(full);\n"
        '  res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });\n'
        "  fs.createReadStream(full).pipe(res);\n"
        '}).listen(PORT, "127.0.0.1");\n'
    )


def _run_esbuild(root: Path, args: list[str]) -> None:
    subprocess.check_call([str(ESBUILD_BIN), *args], cwd=str(root), env=_clean_base_env())


def _start_tcp_mock_server(state: dict[str, bytes]) -> tuple[int, Callable[[], None]]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    srv.settimeout(0.2)
    port = int(srv.getsockname()[1])
    stop_ev = threading.Event()

    def serve() -> None:
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                _ = conn.recv(1024)
                conn.sendall(state["reply"])
            except OSError:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()

    def shutdown() -> None:
        stop_ev.set()
        try:
            srv.close()
        except OSError:
            pass
        t.join(timeout=2.0)

    return port, shutdown


def run_ts_e2e_cases() -> int:
    """Run all 20 adversarial TS/Node @playwright/test E2E cases and return failure count."""
    failures = 0

    def report(ok: bool, label: str, detail: str = "") -> None:
        nonlocal failures
        if not ok:
            failures += 1
        status = "PASS" if ok else "FAIL"
        print(f"{status:10s} | ts-e2e           | {label}")
        if not ok and detail:
            print(detail[:900])

    def sub_check_select(
        *,
        root: Path,
        reset: Callable[[], None],
        mutate: Callable[[], None],
        expect_fail: bool,
        min_skip_pct: float | None = None,
        expect_run_all: bool = False,
        must_catch_substr: set[str] | None = None,
        must_not_catch_substr: set[str] | None = None,
        must_execute_substr: set[str] | None = None,
        must_skip_substr: set[str] | None = None,
        env_overrides: dict[str, str] | None = None,
        extra_check: Callable[[dict[str, str], str, str, set[str]], tuple[bool, str]] | None = None,
    ) -> tuple[bool, float, str]:
        reset()
        mutate()
        gt_rc, gt_failed, _gt_exec, gt_out = _run_pw_gt(root, env_overrides=env_overrides)
        if expect_fail and (gt_rc == 0 or not gt_failed):
            ok, skip_pct, detail = evaluate_select_case(
                expect_fail=True,
                gt_rc=gt_rc,
                gt_failed=gt_failed,
                sel_rc=0,
                sel_failed=set(),
                outputs={},
            )
            return ok, skip_pct, f"{detail}\n{gt_out}"
        if not expect_fail and gt_rc != 0:
            ok, skip_pct, detail = evaluate_select_case(
                expect_fail=False,
                gt_rc=gt_rc,
                gt_failed=gt_failed,
                sel_rc=0,
                sel_failed=set(),
                outputs={},
            )
            return ok, skip_pct, f"{detail}\n{gt_out}"

        sel_rc, outputs, summary, sel_out, sel_failed, sel_exec = _run_action_entry(
            root, "select", env_overrides=env_overrides, capture_pw_json=True
        )
        extra_ok, extra_detail = (
            (True, "") if extra_check is None else extra_check(outputs, summary, sel_out, gt_failed)
        )
        exec_missing = [sub for sub in (must_execute_substr or ()) if not any(sub in tid for tid in sel_exec)]
        skip_leaked = [sub for sub in (must_skip_substr or ()) if any(sub in tid for tid in sel_exec)]
        if exec_missing or skip_leaked:
            extra_ok = False
            extra_detail = f"{extra_detail} exec_missing={exec_missing} skip_leaked={skip_leaked} sel_exec={sorted(sel_exec)}".strip()

        ok, skip_pct, detail = evaluate_select_case(
            expect_fail=expect_fail,
            gt_rc=gt_rc,
            gt_failed=gt_failed,
            sel_rc=sel_rc,
            sel_failed=sel_failed,
            outputs=outputs,
            expect_run_all=expect_run_all,
            min_skip_pct=min_skip_pct,
            must_catch_substr=must_catch_substr,
            must_not_catch_substr=must_not_catch_substr,
            extra_result=(extra_ok, extra_detail),
        )
        return ok, skip_pct, "" if ok else f"{detail}\n{sel_out}"

    def verify_select_case(
        *,
        label: str,
        root: Path,
        reset: Callable[[], None],
        mutate: Callable[[], None],
        expect_fail: bool,
        min_skip_pct: float | None = None,
        expect_run_all: bool = False,
        must_catch_substr: set[str] | None = None,
        must_not_catch_substr: set[str] | None = None,
        must_execute_substr: set[str] | None = None,
        must_skip_substr: set[str] | None = None,
        env_overrides: dict[str, str] | None = None,
        extra_check: Callable[[dict[str, str], str, str, set[str]], tuple[bool, str]] | None = None,
    ) -> bool:
        ok, skip_pct, detail = sub_check_select(
            root=root,
            reset=reset,
            mutate=mutate,
            expect_fail=expect_fail,
            min_skip_pct=min_skip_pct,
            expect_run_all=expect_run_all,
            must_catch_substr=must_catch_substr,
            must_not_catch_substr=must_not_catch_substr,
            must_execute_substr=must_execute_substr,
            must_skip_substr=must_skip_substr,
            env_overrides=env_overrides,
            extra_check=extra_check,
        )
        report(ok, f"{label} (skip {skip_pct:.1f}%)", detail)
        return ok

    ok_tc, msg_tc = _ensure_ts_e2e_toolchain()
    if not ok_tc:
        print(f"FAIL       | ts-e2e           | Toolchain check failed: {msg_tc}")
        return EXPECTED_TS_E2E_CASES

    # ------------------------------------------------------------------
    # TS-E2E-01: Bundled TS/TSX components via VLQ source maps >= 60% skip
    #            + plain node:http static server verification
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-01-") as td:
        r = Path(td)
        port = _free_port()
        (r / "src").mkdir()
        (r / "public").mkdir()
        (r / "dist").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-01","type":"module"}\n', encoding="utf-8")
        (r / "server.mjs").write_text(_static_http_server_mjs(), encoding="utf-8")
        for i in range(5):
            (r / "src" / f"comp{i}.tsx").write_text(
                f"export function renderComp{i}(): string {{ return 'comp-val-{i}'; }}\n",
                encoding="utf-8",
            )
            (r / "src" / f"entry{i}.ts").write_text(
                f"import {{ renderComp{i} }} from './comp{i}.tsx';\n"
                f"document.getElementById('out')!.textContent = renderComp{i}();\n",
                encoding="utf-8",
            )
            (r / "public" / f"page{i}.html").write_text(
                f"<!doctype html><html><body><div id='out'></div>"
                f"<script src='/entry{i}.js'></script></body></html>",
                encoding="utf-8",
            )
            (r / "tests" / f"comp{i}.spec.ts").write_text(
                'import { test, expect } from "@playwright/test";\n'
                f"test('comp {i} renders', async ({{ page }}) => {{\n"
                f"  await page.goto('/page{i}.html');\n"
                f"  await expect(page.locator('#out')).toHaveText('comp-val-{i}');\n"
                "});\n",
                encoding="utf-8",
            )

        def build_01() -> None:
            _run_esbuild(
                r,
                [
                    *[f"src/entry{i}.ts" for i in range(5)],
                    "--bundle",
                    "--sourcemap",
                    "--outdir=dist",
                    "--format=iife",
                ],
            )

        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server.mjs"), encoding="utf-8"
        )
        _link_playwright_node_modules(r)
        _init_git(r)
        build_01()

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-01 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t2 = _find_test(dec, "comp2.spec.ts")
            unskippable_count = sum(1 for v in dec.values() if v["unskippable"])
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-01. Bundled TSX VLQ sourcemap + plain node:http (>=60% skip)",
                root=r,
                reset=reset,
                mutate=lambda: (_edit(r, "src/comp2.tsx", "comp-val-2", "comp-val-2-BROKEN"), build_01()),
                expect_fail=True,
                min_skip_pct=60.0,
                must_catch_substr={"comp2.spec.ts"},
                extra_check=lambda _o, _s, _out, _g: (
                    unskippable_count == 0 and t2 is not None and "src/comp2.tsx" in t2["modules"],
                    f"unskippable_count={unskippable_count} t2_mods={t2['modules'] if t2 else None}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-02: MASKED inlined constant in minified esbuild sourcemap
    #            (sources[] transitive closure + decoy spec)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-02-") as td:
        r = Path(td)
        port = _free_port()
        (r / "src").mkdir()
        (r / "public").mkdir()
        (r / "dist").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-02","type":"module"}\n', encoding="utf-8")
        (r / "server.mjs").write_text(_static_http_server_mjs(), encoding="utf-8")
        (r / "src" / "inlined_const.ts").write_text("export const LIMIT_VAL = 42;\n", encoding="utf-8")
        (r / "src" / "target.ts").write_text(
            "import { LIMIT_VAL } from './inlined_const.ts';\n"
            "document.getElementById('out')!.textContent = String(LIMIT_VAL);\n",
            encoding="utf-8",
        )
        (r / "src" / "other.ts").write_text(
            "document.getElementById('out')!.textContent = 'other-ok';\n",
            encoding="utf-8",
        )
        (r / "public" / "target.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script src='/target.js'></script></body></html>",
            encoding="utf-8",
        )
        (r / "public" / "other.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script src='/other.js'></script></body></html>",
            encoding="utf-8",
        )
        (r / "tests" / "target.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('target constant', async ({ page }) => {\n"
            "  await page.goto('/target.html');\n"
            "  await expect(page.locator('#out')).toHaveText('42');\n"
            "});\n",
            encoding="utf-8",
        )
        # MASKED decoy spec imports inlined_const.ts so graph.fileHashes knows it and run-all cannot mask
        (r / "tests" / "decoy.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            'import { LIMIT_VAL } from "../src/inlined_const.ts";\n'
            "test('decoy tracks constant file', async () => {\n"
            "  expect(typeof LIMIT_VAL).toBe('number');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "other.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('other page', async ({ page }) => {\n"
            "  await page.goto('/other.html');\n"
            "  await expect(page.locator('#out')).toHaveText('other-ok');\n"
            "});\n",
            encoding="utf-8",
        )

        def build_02() -> None:
            _run_esbuild(
                r,
                [
                    "src/target.ts",
                    "src/other.ts",
                    "--bundle",
                    "--minify",
                    "--sourcemap",
                    "--outdir=dist",
                    "--format=iife",
                ],
            )

        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server.mjs"), encoding="utf-8"
        )
        _link_playwright_node_modules(r)
        _init_git(r)
        build_02()

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-02 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            graph = json.loads(raw_g)
            dec = _decode_graph_tests(graph)
            tgt = _find_test(dec, "target.spec.ts")
            map_sources = json.loads((r / "dist" / "target.js.map").read_text(encoding="utf-8")).get("sources", [])
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-02. MASKED inlined const in minified esbuild sourcemap",
                root=r,
                reset=reset,
                mutate=lambda: (_edit(r, "src/inlined_const.ts", "42", "99"), build_02()),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=30.0,
                must_catch_substr={"target.spec.ts"},
                extra_check=lambda _o, _s, _out, _g: (
                    "src/inlined_const.ts" in graph.get("fileHashes", {})
                    and tgt is not None
                    and not tgt["unskippable"]
                    and "src/inlined_const.ts" in tgt["modules"],
                    f"map_sources={map_sources} tgt_mods={tgt['modules'] if tgt else None} tgt_unskippable={tgt['unskippable'] if tgt else None}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-03: MASKED esbuild metafile byte-bound fallback (sourcemap: false)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-03-") as td:
        r = Path(td)
        port = _free_port()
        (r / "src").mkdir()
        (r / "public").mkdir()
        (r / "dist").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-03","type":"module"}\n', encoding="utf-8")
        (r / "server.mjs").write_text(_static_http_server_mjs(), encoding="utf-8")
        (r / "src" / "meta_const.ts").write_text("export const META_LIMIT = 77;\n", encoding="utf-8")
        (r / "src" / "target.ts").write_text(
            "import { META_LIMIT } from './meta_const.ts';\n"
            "document.getElementById('out')!.textContent = String(META_LIMIT);\n",
            encoding="utf-8",
        )
        (r / "src" / "other.ts").write_text(
            "document.getElementById('out')!.textContent = 'meta-other-ok';\n",
            encoding="utf-8",
        )
        (r / "public" / "target.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script src='/target.js'></script></body></html>",
            encoding="utf-8",
        )
        (r / "public" / "other.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script src='/other.js'></script></body></html>",
            encoding="utf-8",
        )
        (r / "tests" / "target.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('target metafile constant', async ({ page }) => {\n"
            "  await page.goto('/target.html');\n"
            "  await expect(page.locator('#out')).toHaveText('77');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "decoy.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            'import { META_LIMIT } from "../src/meta_const.ts";\n'
            "test('decoy tracks meta constant', async () => {\n"
            "  expect(typeof META_LIMIT).toBe('number');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "other.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('other meta page', async ({ page }) => {\n"
            "  await page.goto('/other.html');\n"
            "  await expect(page.locator('#out')).toHaveText('meta-other-ok');\n"
            "});\n",
            encoding="utf-8",
        )

        def build_03() -> None:
            _run_esbuild(
                r,
                [
                    "src/target.ts",
                    "src/other.ts",
                    "--bundle",
                    "--minify",
                    "--outdir=dist",
                    "--format=iife",
                    "--metafile=dist/metafile.json",
                ],
            )

        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server.mjs"), encoding="utf-8"
        )
        _link_playwright_node_modules(r)
        _init_git(r)
        build_03()

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-03 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            graph = json.loads(raw_g)
            dec = _decode_graph_tests(graph)
            tgt = _find_test(dec, "target.spec.ts")
            has_no_maps = not (r / "dist" / "target.js.map").exists()
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-03. MASKED esbuild metafile byte-bound fallback (no sourcemap)",
                root=r,
                reset=reset,
                mutate=lambda: (_edit(r, "src/meta_const.ts", "77", "123"), build_03()),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=30.0,
                must_catch_substr={"target.spec.ts"},
                extra_check=lambda _o, _s, _out, _g: (
                    has_no_maps
                    and "src/meta_const.ts" in graph.get("fileHashes", {})
                    and tgt is not None
                    and not tgt["unskippable"]
                    and "src/meta_const.ts" in tgt["modules"],
                    f"no_maps={has_no_maps} tgt={tgt}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-04: Missing sourcemap + no metafile fail-open (missing-sourcemap)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-04-") as td:
        r = Path(td)
        port = _free_port()
        (r / "src").mkdir()
        (r / "public").mkdir()
        (r / "dist").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-04","type":"module"}\n', encoding="utf-8")
        (r / "server.mjs").write_text(_static_http_server_mjs(), encoding="utf-8")
        (r / "src" / "app.ts").write_text(
            "document.getElementById('out')!.textContent = 'nomap-v1';\n", encoding="utf-8"
        )
        (r / "public" / "index.html").write_text(
            "<!doctype html><html><body><div id='out'></div><script src='/app.js'></script></body></html>",
            encoding="utf-8",
        )
        (r / "tests" / "app.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('app without map', async ({ page }) => {\n"
            "  await page.goto('/index.html');\n"
            "  await expect(page.locator('#out')).toHaveText('nomap-v1');\n"
            "});\n",
            encoding="utf-8",
        )

        def build_04() -> None:
            _run_esbuild(r, ["src/app.ts", "--bundle", "--minify", "--outdir=dist", "--format=iife"])

        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server.mjs"), encoding="utf-8"
        )
        _link_playwright_node_modules(r)
        _init_git(r)
        build_04()

        rec_rc, _, rec_sum, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-04 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t0 = _find_test(dec, "app.spec.ts")
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-04. Missing sourcemap + no metafile fails open",
                root=r,
                reset=reset,
                mutate=lambda: (_edit(r, "src/app.ts", "nomap-v1", "nomap-BROKEN"), build_04()),
                expect_fail=True,
                expect_run_all=True,
                must_catch_substr={"app.spec.ts"},
                extra_check=lambda _o, summary, _out, _g: (
                    t0 is not None
                    and t0["unskippable"] is True
                    and t0["unskippableReason"] == "missing-sourcemap"
                    and "missing-sourcemap" in rec_sum
                    and "missing-sourcemap" in summary,
                    f"t0={t0} rec_sum_has={'missing-sourcemap' in rec_sum}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-05, 06, 11, 20: Node backend routes (>=60% skip), fs.readFile
    #   JSON/template IO, boot middleware edit, merge_group audit escape
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-b-") as td:
        r = Path(td)
        port = _free_port()
        (r / "server" / "routes").mkdir(parents=True)
        (r / "config").mkdir()
        (r / "templates").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-b","type":"module"}\n', encoding="utf-8")
        (r / "config" / "card.json").write_text('{"title":"card-v1"}\n', encoding="utf-8")
        (r / "templates" / "banner.html").write_text("<span>banner-v1</span>", encoding="utf-8")
        (r / "server" / "middleware.mjs").write_text(
            "export const BOOT_TAG = 'mw-v1';\n"
            "export function getBootHeader() { return BOOT_TAG; }\n",
            encoding="utf-8",
        )
        for i in range(5):
            (r / "server" / "routes" / f"r{i}.mjs").write_text(
                f"export function handleR{i}() {{ return 'route-val-{i}'; }}\n",
                encoding="utf-8",
            )
            (r / "tests" / f"route{i}.spec.ts").write_text(
                'import { test, expect } from "@playwright/test";\n'
                f"test('route {i}', async ({{ page }}) => {{\n"
                f"  await page.goto('/page/r{i}');\n"
                f"  await expect(page.locator('#out')).toHaveText('route-val-{i}|mw-v1');\n"
                "});\n",
                encoding="utf-8",
            )
        (r / "server" / "io_route.mjs").write_text(
            'import fs from "node:fs";\n'
            'import path from "node:path";\n'
            "export function readCardAndBanner() {\n"
            "  return new Promise((resolve, reject) => {\n"
            '    fs.readFile(path.resolve("config/card.json"), "utf-8", (err, cardRaw) => {\n'
            "      if (err) return reject(err);\n"
            '      fs.promises.readFile(path.resolve("templates/banner.html"), "utf-8").then((tpl) => {\n'
            "        resolve({ title: JSON.parse(cardRaw).title, tpl });\n"
            "      }, reject);\n"
            "    });\n"
            "  });\n"
            "}\n",
            encoding="utf-8",
        )
        (r / "server" / "app.mjs").write_text(
            'import http from "node:http";\n'
            'import { getBootHeader } from "./middleware.mjs";\n'
            'import { handleR0 } from "./routes/r0.mjs";\n'
            'import { handleR1 } from "./routes/r1.mjs";\n'
            'import { handleR2 } from "./routes/r2.mjs";\n'
            'import { handleR3 } from "./routes/r3.mjs";\n'
            'import { handleR4 } from "./routes/r4.mjs";\n'
            'import { readCardAndBanner } from "./io_route.mjs";\n'
            "const ROUTES = [handleR0, handleR1, handleR2, handleR3, handleR4];\n"
            "const BOOT_VAL = getBootHeader();\n"
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer(async (req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            "  const rm = /^\\/api\\/r([0-4])$/.exec(p);\n"
            "  if (rm) {\n"
            "    const val = ROUTES[Number(rm[1])]();\n"
            '    res.writeHead(200, { "Content-Type": "application/json" });\n'
            "    return res.end(JSON.stringify({ val, mw: BOOT_VAL }));\n"
            "  }\n"
            "  const pm = /^\\/page\\/r([0-4])$/.exec(p);\n"
            "  if (pm) {\n"
            '    res.writeHead(200, { "Content-Type": "text/html" });\n'
            "    return res.end(`<!doctype html><body><div id='out'></div><script>fetch('/api/r${pm[1]}').then(r=>r.json()).then(d=>{document.getElementById('out').textContent=d.val+'|'+d.mw;})</script></body>`);\n"
            "  }\n"
            '  if (p === "/api/io") {\n'
            "    const data = await readCardAndBanner();\n"
            '    res.writeHead(200, { "Content-Type": "application/json" });\n'
            "    return res.end(JSON.stringify(data));\n"
            "  }\n"
            '  if (p === "/page/io") {\n'
            '    res.writeHead(200, { "Content-Type": "text/html" });\n'
            "    return res.end(`<!doctype html><body><div id='title'></div><div id='tpl'></div><script>fetch('/api/io').then(r=>r.json()).then(d=>{document.getElementById('title').textContent=d.title;document.getElementById('tpl').innerHTML=d.tpl;})</script></body>`);\n"
            "  }\n"
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "tests" / "io.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('fs.readFile json and template', async ({ page }) => {\n"
            "  await page.goto('/page/io');\n"
            "  await expect(page.locator('#title')).toHaveText('card-v1');\n"
            "  await expect(page.locator('#tpl')).toHaveText('banner-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server/app.mjs"), encoding="utf-8"
        )
        _link_playwright_node_modules(r)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "Group B record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t_io = _find_test(dec, "io.spec.ts")
            reset = _make_resetter(r, gpath, raw_g)

            # Case 05: Node backend API route regression >= 60% skip
            verify_select_case(
                label="TS-E2E-05. Node backend API route regression (>=60% skip)",
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "server/routes/r2.mjs", "route-val-2", "route-val-2-BROKEN"),
                expect_fail=True,
                min_skip_pct=60.0,
                must_catch_substr={"route2.spec.ts"},
            )
            # Case 06: Node server fs.readFile JSON/template IO regression
            verify_select_case(
                label="TS-E2E-06. Node server fs.readFile JSON/template IO regression",
                root=r,
                reset=reset,
                mutate=lambda: (
                    _edit(r, "config/card.json", "card-v1", "card-BROKEN"),
                    _edit(r, "templates/banner.html", "banner-v1", "banner-BROKEN"),
                ),
                expect_fail=True,
                min_skip_pct=60.0,
                must_catch_substr={"io.spec.ts"},
                extra_check=lambda _o, _s, _out, _g: (
                    t_io is not None
                    and "config/card.json" in t_io["assets"]
                    and "templates/banner.html" in t_io["assets"],
                    f"t_io_assets={t_io['assets'] if t_io else None}",
                ),
            )
            # Case 11: Node server boot middleware edit
            verify_select_case(
                label="TS-E2E-11. Node server boot middleware edit catches all routes",
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "server/middleware.mjs", "mw-v1", "mw-BROKEN"),
                expect_fail=True,
                must_catch_substr={f"route{i}.spec.ts" for i in range(5)},
            )
            # Case 20: merge_group mode audit escape detection
            reset()
            _edit(r, "server/routes/r1.mjs", "route-val-1", "route-val-1-ESCAPE")
            gt20_rc, gt20_failed, _, gt20_out = _run_pw_gt(r)
            if gt20_rc == 0 or not gt20_failed:
                report(False, "TS-E2E-20. merge_group audit escape detection", f"VACUOUS GT: rc={gt20_rc} failed={sorted(gt20_failed)}\n{gt20_out}")
            else:
                hashed_raw = subprocess.check_output(
                    [_NODE_BIN, str(CLI_ENTRY), "hash", "--repo", str(r), "server/routes/r1.mjs"],
                    cwd=str(SFCI_ROOT),
                    env=_clean_base_env(),
                    text=True,
                )
                hashed_obj = json.loads(hashed_raw)
                stale_g = json.loads(gpath.read_text(encoding="utf-8"))
                stale_g["fileHashes"]["server/routes/r1.mjs"] = hashed_obj["server/routes/r1.mjs"]
                gpath.write_text(json.dumps(stale_g), encoding="utf-8")
                aud_rc, aud_out, _aud_sum, aud_log, _, _ = _run_action_entry(
                    r,
                    "auto",
                    env_overrides={"GITHUB_EVENT_NAME": "merge_group"},
                )
                ok20 = (
                    aud_rc != 0
                    and aud_out.get("audit-escapes") == "1"
                    and aud_out.get("audit-passed") == "false"
                )
                report(
                    ok20,
                    "TS-E2E-20. merge_group audit escape detection (escapes=1, passed=false)",
                    "" if ok20 else f"gt_failed={sorted(gt20_failed)} rc={aud_rc} out={aud_out}\n{aud_log}",
                )

    # ------------------------------------------------------------------
    # TS-E2E-07: Redis/external TCP socket fail-open (external-socket)
    # ------------------------------------------------------------------
    tcp_state = {"reply": b"+PONG-V1\r\n"}
    redis_port, stop_redis = _start_tcp_mock_server(tcp_state)
    try:
        with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-07-") as td:
            r = Path(td)
            port = _free_port()
            (r / "server").mkdir()
            (r / "tests").mkdir()
            (r / "package.json").write_text('{"name":"ts-e2e-07","type":"module"}\n', encoding="utf-8")
            (r / "server" / "app.mjs").write_text(
                'import http from "node:http";\n'
                'import net from "node:net";\n'
                f"const REDIS_PORT = {redis_port};\n"
                "const PORT = Number(process.env.PORT);\n"
                "function pingRedis() {\n"
                "  return new Promise((resolve, reject) => {\n"
                '    const sock = net.createConnection({ host: "127.0.0.1", port: REDIS_PORT });\n'
                '    sock.on("connect", () => sock.write("PING\\r\\n"));\n'
                '    sock.on("data", (d) => { sock.end(); resolve(d.toString().trim()); });\n'
                '    sock.on("error", reject);\n'
                "  });\n"
                "}\n"
                "http.createServer(async (req, res) => {\n"
                '  const p = (req.url || "/").split("?")[0];\n'
                '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
                '  if (p === "/api/redis") {\n'
                "    const pong = await pingRedis();\n"
                '    res.writeHead(200, { "Content-Type": "text/plain" });\n'
                "    return res.end(pong);\n"
                "  }\n"
                '  if (p === "/api/plain") {\n'
                '    res.writeHead(200, { "Content-Type": "text/plain" });\n'
                '    return res.end("plain-ok");\n'
                "  }\n"
                '  res.writeHead(404); res.end("not found");\n'
                '}).listen(PORT, "127.0.0.1");\n',
                encoding="utf-8",
            )
            (r / "tests" / "redis.spec.ts").write_text(
                'import { test, expect } from "@playwright/test";\n'
                "test('redis tcp ping', async ({ page }) => {\n"
                "  const res = await page.request.get('/api/redis');\n"
                "  expect(await res.text()).toBe('+PONG-V1');\n"
                "});\n",
                encoding="utf-8",
            )
            (r / "tests" / "plain.spec.ts").write_text(
                'import { test, expect } from "@playwright/test";\n'
                "test('plain route stays skippable', async ({ page }) => {\n"
                "  const res = await page.request.get('/api/plain');\n"
                "  expect(await res.text()).toBe('plain-ok');\n"
                "});\n",
                encoding="utf-8",
            )
            (r / "playwright.config.ts").write_text(
                _pw_config_ts(port, f"PORT={port} node server/app.mjs"), encoding="utf-8"
            )
            _link_playwright_node_modules(r)
            _init_git(r)

            rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
            gpath = r / ".sfci" / "graph.json"
            if rec_rc != 0 or not gpath.exists():
                report(False, "TS-E2E-07 record failed", rec_out)
            else:
                raw_g = gpath.read_text(encoding="utf-8")
                dec = _decode_graph_tests(json.loads(raw_g))
                t_redis = _find_test(dec, "redis.spec.ts")
                t_plain = _find_test(dec, "plain.spec.ts")
                reset = _make_resetter(r, gpath, raw_g)
                verify_select_case(
                    label="TS-E2E-07. Redis/external TCP socket fails open (external-socket)",
                    root=r,
                    reset=reset,
                    mutate=lambda: tcp_state.__setitem__("reply", b"+PONG-BROKEN\r\n"),
                    expect_fail=True,
                    expect_run_all=False,
                    min_skip_pct=40.0,
                    must_catch_substr={"redis.spec.ts"},
                    extra_check=lambda _o, _s, _out, _g: (
                        t_redis is not None
                        and t_redis["unskippable"] is True
                        and t_redis["unskippableReason"] == "external-socket"
                        and t_plain is not None
                        and t_plain["unskippable"] is False,
                        f"t_redis={t_redis} t_plain={t_plain}",
                    ),
                )
    finally:
        stop_redis()

    # ------------------------------------------------------------------
    # TS-E2E-08: Cross-origin CORS preflight transparency + header stripping
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-08-") as td:
        r = Path(td)
        web_port = _free_port()
        api_port = _free_port()
        (r / "server").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-08","type":"module"}\n', encoding="utf-8")
        (r / "server" / "api_logic.mjs").write_text(
            "export function corsPayload() { return 'cors-ok-v1'; }\n", encoding="utf-8"
        )
        (r / "server" / "api.mjs").write_text(
            'import http from "node:http";\n'
            'import { corsPayload } from "./api_logic.mjs";\n'
            "const PORT = Number(process.env.API_PORT);\n"
            "function hasSfciLeak(req) {\n"
            '  const acrh = String(req.headers["access-control-request-headers"] || "").toLowerCase();\n'
            '  if (acrh.includes("x-sfci-")) return true;\n'
            "  for (const k of Object.keys(req.headers)) {\n"
            '    if (k.toLowerCase().startsWith("x-sfci-")) return true;\n'
            "  }\n"
            "  for (let i = 0; i < req.rawHeaders.length; i += 2) {\n"
            '    if (String(req.rawHeaders[i]).toLowerCase().startsWith("x-sfci-")) return true;\n'
            "  }\n"
            "  return false;\n"
            "}\n"
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (req.method === "OPTIONS") {\n'
            '    if (hasSfciLeak(req)) { res.writeHead(400); return res.end("sfci-header-leak-options"); }\n'
            '    const acrh = String(req.headers["access-control-request-headers"] || "");\n'
            "    res.writeHead(204, {\n"
            '      "Access-Control-Allow-Origin": "*",\n'
            '      "Access-Control-Allow-Methods": "GET, OPTIONS",\n'
            '      "Access-Control-Allow-Headers": acrh || "X-Custom-Client",\n'
            "    });\n"
            "    return res.end();\n"
            "  }\n"
            '  if (p === "/api/data") {\n'
            '    if (hasSfciLeak(req)) { res.writeHead(400); return res.end("sfci-header-leak-get"); }\n'
            '    res.writeHead(200, { "Content-Type": "text/plain", "Access-Control-Allow-Origin": "*" });\n'
            "    return res.end(corsPayload());\n"
            "  }\n"
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "server" / "web.mjs").write_text(
            'import http from "node:http";\n'
            "const PORT = Number(process.env.WEB_PORT);\n"
            "const API_PORT = Number(process.env.API_PORT);\n"
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/page/cors") {\n'
            '    res.writeHead(200, { "Content-Type": "text/html" });\n'
            "    return res.end(`<!doctype html><body><div id='out'></div><script>fetch('http://127.0.0.1:${API_PORT}/api/data',{headers:{'X-Custom-Client':'1'}}).then(async r=>{document.getElementById('out').textContent=r.status+':'+(await r.text());})</script></body>`);\n"
            "  }\n"
            '  res.writeHead(200, { "Content-Type": "text/html" });\n'
            '  res.end("<!doctype html><body><div id=\'out\'>other-ok</div></body>");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "tests" / "cors.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('cross-origin CORS preflight stripped cleanly', async ({ page }) => {\n"
            "  await page.goto('/page/cors');\n"
            "  await expect(page.locator('#out')).toHaveText('200:cors-ok-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "other.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('other skips', async ({ page }) => {\n"
            "  await page.goto('/other');\n"
            "  await expect(page.locator('#out')).toHaveText('other-ok');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            'import { defineConfig } from "@playwright/test";\n'
            "export default defineConfig({\n"
            '  testDir: "./tests",\n'
            "  retries: 0,\n"
            "  webServer: [\n"
            f"    {{ command: 'API_PORT={api_port} node server/api.mjs', url: 'http://127.0.0.1:{api_port}/health', reuseExistingServer: false }},\n"
            f"    {{ command: 'WEB_PORT={web_port} API_PORT={api_port} node server/web.mjs', url: 'http://127.0.0.1:{web_port}/health', reuseExistingServer: false }},\n"
            "  ],\n"
            f"  use: {{ baseURL: 'http://127.0.0.1:{web_port}' }},\n"
            "});\n",
            encoding="utf-8",
        )
        _link_playwright_node_modules(r)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-08 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t_cors = _find_test(dec, "cors.spec.ts")
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-08. Cross-origin CORS preflight transparency + header strip",
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "server/api_logic.mjs", "cors-ok-v1", "cors-BROKEN"),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=40.0,
                must_catch_substr={"cors.spec.ts"},
                extra_check=lambda _o, _s, _out, _g: (
                    t_cors is not None and "server/api_logic.mjs" in t_cors["modules"],
                    f"t_cors={t_cors}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-09: WS upgrade + post-upgrade socket.emit frame ALS attribution
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-09-") as td:
        r = Path(td)
        port = _free_port()
        (r / "server").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-09","type":"module"}\n', encoding="utf-8")
        (r / "server" / "ws_handler.mjs").write_text(
            "export function handleWsMessage(msg) { return `echo:${msg}:v1`; }\n", encoding="utf-8"
        )
        (r / "server" / "app.mjs").write_text(
            'import http from "node:http";\n'
            'import crypto from "node:crypto";\n'
            'import { handleWsMessage } from "./ws_handler.mjs";\n'
            "const PORT = Number(process.env.PORT);\n"
            "let sawTidInReqUrl = false;\n"
            "function recordTidLeak(url) {\n"
            '  if (String(url || "").includes("__sfci_tid")) sawTidInReqUrl = true;\n'
            "}\n"
            "function readLeakFlag() {\n"
            "  return String(sawTidInReqUrl);\n"
            "}\n"
            "function encodeTextFrame(str) {\n"
            '  const payload = Buffer.from(str, "utf-8");\n'
            "  const header = Buffer.from([0x81, payload.length]);\n"
            "  return Buffer.concat([header, payload]);\n"
            "}\n"
            "const server = http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/page/ws") {\n'
            '    res.writeHead(200, { "Content-Type": "text/html" });\n'
            "    return res.end(`<!doctype html><body><div id='out'></div><div id='url'></div><script>const ws=new WebSocket('ws://'+location.host+'/ws');document.getElementById('url').textContent=ws.url;ws.onopen=()=>ws.send('hi');ws.onmessage=e=>{document.getElementById('out').textContent=e.data;ws.close();};</script></body>`);\n"
            "  }\n"
            '  if (p === "/page/other") {\n'
            '    res.writeHead(200, { "Content-Type": "text/html" });\n'
            '    return res.end("<!doctype html><body><div id=\'out\'>other-ok</div></body>");\n'
            "  }\n"
            '  if (p === "/check-leak") {\n'
            '    res.writeHead(200, { "Content-Type": "text/plain" });\n'
            "    return res.end(readLeakFlag());\n"
            "  }\n"
            '  res.writeHead(404); res.end("not found");\n'
            "});\n"
            'server.on("upgrade", (req, socket) => {\n'
            "  recordTidLeak(req.url);\n"
            '  const key = req.headers["sec-websocket-key"];\n'
            '  const accept = crypto.createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");\n'
            '  socket.write("HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: " + accept + "\\r\\n\\r\\n");\n'
            '  socket.on("data", (buf) => {\n'
            "    if (buf.length < 2) return;\n"
            "    const opcode = buf[0] & 0x0f;\n"
            "    if (opcode === 0x8) { socket.end(); return; }\n"
            "    const masked = (buf[1] & 0x80) !== 0;\n"
            "    const len = buf[1] & 0x7f;\n"
            "    const offset = masked ? 6 : 2;\n"
            "    if (buf.length < offset + len) return;\n"
            "    const data = Buffer.alloc(len);\n"
            "    for (let i = 0; i < len; i++) data[i] = masked ? (buf[offset + i] ^ buf[2 + (i & 3)]) : buf[offset + i];\n"
            '    const reply = handleWsMessage(data.toString("utf-8"));\n'
            "    socket.write(encodeTextFrame(reply));\n"
            "  });\n"
            "});\n"
            'server.listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "tests" / "ws.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('ws frame attribution and clean url', async ({ page }) => {\n"
            "  await page.goto('/page/ws');\n"
            "  await expect(page.locator('#out')).toHaveText('echo:hi:v1');\n"
            "  const url = await page.locator('#url').textContent();\n"
            "  expect(url).not.toContain('__sfci_tid');\n"
            "  expect(url).not.toContain('__sfci_rid');\n"
            "  const leak = await page.request.get('/check-leak');\n"
            "  expect(await leak.text()).toBe('false');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "other.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('other skips ws edit', async ({ page }) => {\n"
            "  await page.goto('/page/other');\n"
            "  await expect(page.locator('#out')).toHaveText('other-ok');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server/app.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-09 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t_ws = _find_test(dec, "ws.spec.ts")
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-09. WS upgrade + post-upgrade socket.emit frame ALS attribution",
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "server/ws_handler.mjs", ":v1", ":BROKEN"),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=40.0,
                must_catch_substr={"ws.spec.ts"},
                extra_check=lambda _o, _s, _out, _g: (
                    t_ws is not None and "server/ws_handler.mjs" in t_ws["modules"],
                    f"t_ws={t_ws}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-10: 4-worker concurrent @playwright/test on one shared Node webServer
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-10-") as td:
        r = Path(td)
        port = _free_port()
        (r / "server" / "routes").mkdir(parents=True)
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-10","type":"module"}\n', encoding="utf-8")
        for i in range(8):
            (r / "server" / "routes" / f"w{i}.mjs").write_text(
                f"export function work{i}() {{ return 'w-val-{i}'; }}\n", encoding="utf-8"
            )
            (r / "tests" / f"w{i}.spec.ts").write_text(
                'import { test, expect } from "@playwright/test";\n'
                f"test('concurrent worker route {i}', async ({{ page }}) => {{\n"
                f"  await page.goto('/page/w{i}');\n"
                f"  await expect(page.locator('#out')).toHaveText('w-val-{i}');\n"
                "});\n",
                encoding="utf-8",
            )
        (r / "server" / "app.mjs").write_text(
            'import http from "node:http";\n'
            + "".join(f'import {{ work{i} }} from "./routes/w{i}.mjs";\n' for i in range(8))
            + "const FNS = ["
            + ", ".join(f"work{i}" for i in range(8))
            + "];\n"
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            "  const am = /^\\/api\\/w([0-7])$/.exec(p);\n"
            "  if (am) {\n"
            "    const idx = Number(am[1]);\n"
            "    setTimeout(() => {\n"
            '      res.writeHead(200, { "Content-Type": "text/plain" });\n'
            "      res.end(FNS[idx]());\n"
            "    }, 20 + (idx % 3) * 15);\n"
            "    return;\n"
            "  }\n"
            "  const pm = /^\\/page\\/w([0-7])$/.exec(p);\n"
            "  if (pm) {\n"
            '    res.writeHead(200, { "Content-Type": "text/html" });\n'
            "    return res.end(`<!doctype html><body><div id='out'></div><script>fetch('/api/w${pm[1]}').then(r=>r.text()).then(t=>{document.getElementById('out').textContent=t;})</script></body>`);\n"
            "  }\n"
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server/app.mjs", "  workers: 4,\n  fullyParallel: true,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record", record_workers="4")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-10 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-10. 4-worker concurrent @playwright/test on shared webServer",
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "server/routes/w5.mjs", "w-val-5", "w-val-5-BROKEN"),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=50.0,
                must_catch_substr={"w5.spec.ts"},
            )

    # ------------------------------------------------------------------
    # TS-E2E-12: Playwright / Vite / Tailwind config fail-open
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-12-") as td:
        r = Path(td)
        port = _free_port()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-12","type":"module"}\n', encoding="utf-8")
        (r / "vite.config.ts").write_text("export default { base: '/' };\n", encoding="utf-8")
        (r / "tailwind.config.js").write_text("export default { content: ['./tests/**/*.ts'] };\n", encoding="utf-8")
        (r / "server.mjs").write_text(
            'import http from "node:http";\n'
            "const PORT = Number(process.env.PORT);\n"
            'const TAG = process.env.CFG_TAG || "missing";\n'
            "http.createServer((req, res) => { res.writeHead(200); res.end(TAG); }).listen(PORT, '127.0.0.1');\n",
            encoding="utf-8",
        )
        (r / "tests" / "a.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('cfg check', async ({ page }) => { await page.goto('/'); expect(await page.textContent('body')).toBe('cfg-v1'); });\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} CFG_TAG=cfg-v1 node server.mjs"), encoding="utf-8"
        )
        _link_playwright_node_modules(r)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-12 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            reset = _make_resetter(r, gpath, raw_g)
            results_12: list[str] = []
            for cfg_file, old, new, expect_fail, expected_reason in (
                ("playwright.config.ts", "CFG_TAG=cfg-v1", "CFG_TAG=cfg-BROKEN", True, "global input changed: playwright.config.ts"),
                ("vite.config.ts", "base: '/'", "base: './'", False, "global input changed: vite.config.ts"),
                ("tailwind.config.js", "['./tests/**/*.ts']", "['./tests/**/*.ts', './src/**/*.ts']", False, "config or env file changed: tailwind.config.js"),
            ):
                ok_sub, _skip_sub, detail_sub = sub_check_select(
                    root=r,
                    reset=reset,
                    mutate=lambda cf=cfg_file, o=old, n=new: _edit(r, cf, o, n),
                    expect_fail=expect_fail,
                    expect_run_all=True,
                    must_catch_substr={"a.spec.ts"} if expect_fail else None,
                    extra_check=lambda _o, s, _l, _gt, er=expected_reason: check_config_fail_open_reason(s, er),
                )
                if not ok_sub:
                    results_12.append(f"{cfg_file}: {detail_sub}")
            report(
                len(results_12) == 0,
                "TS-E2E-12. Playwright/Vite/Tailwind config edits fail open (exact config reason)",
                "; ".join(results_12),
            )

    # ------------------------------------------------------------------
    # TS-E2E-13: MASKED Vite-built CSS and HTML regression (with decoy spec)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-13-") as td:
        r = Path(td)
        port = _free_port()
        (r / "src").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-13","type":"module"}\n', encoding="utf-8")
        (r / "server.mjs").write_text(_static_http_server_mjs(), encoding="utf-8")
        (r / "src" / "alpha.css").write_text("#box { display: block; width: 100px; height: 40px; }\n", encoding="utf-8")
        (r / "src" / "beta.css").write_text("#box { display: block; width: 80px; height: 40px; }\n", encoding="utf-8")
        (r / "src" / "alpha.ts").write_text(
            "export function alphaLabel() { return 'alpha-v1'; }\n"
            "document.getElementById('out')!.textContent = alphaLabel();\n",
            encoding="utf-8",
        )
        (r / "src" / "beta.ts").write_text(
            "export function betaLabel() { return 'beta-v1'; }\n"
            "document.getElementById('out')!.textContent = betaLabel();\n",
            encoding="utf-8",
        )
        (r / "alpha.html").write_text(
            "<!doctype html><html><head><link rel='stylesheet' href='./src/alpha.css'></head>"
            "<body><div id='box'>alpha-box</div><div id='out'></div>"
            "<script type='module' src='./src/alpha.ts'></script></body></html>\n",
            encoding="utf-8",
        )
        (r / "beta.html").write_text(
            "<!doctype html><html><head><link rel='stylesheet' href='./src/beta.css'></head>"
            "<body><div id='box'>beta-box</div><div id='out'></div>"
            "<script type='module' src='./src/beta.ts'></script></body></html>\n",
            encoding="utf-8",
        )
        (r / "vite.config.ts").write_text(
            'import { defineConfig } from "vite";\n'
            "export default defineConfig({\n"
            "  build: {\n"
            "    outDir: 'dist',\n"
            "    emptyOutDir: true,\n"
            "    sourcemap: true,\n"
            "    manifest: true,\n"
            "    assetsInlineLimit: 0,\n"
            "    rollupOptions: { input: { alpha: 'alpha.html', beta: 'beta.html' } },\n"
            "  },\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "alpha.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('alpha css and html', async ({ page }) => {\n"
            "  await page.goto('/alpha.html');\n"
            "  await expect(page.locator('#box')).toBeVisible();\n"
            "  await expect(page.locator('#box')).toHaveText('alpha-box');\n"
            "});\n",
            encoding="utf-8",
        )
        # MASKED decoy spec reads alpha.css and alpha.html directly so assetHashes contains both
        (r / "tests" / "decoy.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            'import fs from "node:fs";\n'
            "test('decoy reads alpha css and html', async () => {\n"
            '  expect(fs.readFileSync("src/alpha.css", "utf-8").length).toBeGreaterThan(0);\n'
            '  expect(fs.readFileSync("alpha.html", "utf-8").length).toBeGreaterThan(0);\n'
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "beta.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('beta unaffected', async ({ page }) => {\n"
            "  await page.goto('/beta.html');\n"
            "  await expect(page.locator('#box')).toBeVisible();\n"
            "});\n",
            encoding="utf-8",
        )

        def build_13() -> None:
            subprocess.check_call([str(VITE_BIN), "build"], cwd=str(r), env=_clean_base_env(), stdout=subprocess.DEVNULL)

        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server.mjs"), encoding="utf-8"
        )
        _link_playwright_node_modules(r)
        _init_git(r)
        build_13()

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-13 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            graph = json.loads(raw_g)
            dec = _decode_graph_tests(graph)
            t_alpha = _find_test(dec, "alpha.spec.ts")
            reset = _make_resetter(r, gpath, raw_g)

            # Check CSS mutation through shared sub_check_select (non-vacuous GT guard)
            def mutate_css_13() -> None:
                _edit(r, "src/alpha.css", "display: block;", "display: none;")
                build_13()

            ok_css, _skip_css, detail_css = sub_check_select(
                root=r,
                reset=reset,
                mutate=mutate_css_13,
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=30.0,
                must_catch_substr={"alpha.spec.ts"},
                must_skip_substr={"beta.spec.ts"},
            )

            # Check HTML mutation through shared sub_check_select (non-vacuous GT guard)
            def mutate_html_13() -> None:
                _edit(r, "alpha.html", "alpha-box", "alpha-BROKEN")
                build_13()

            ok_html, _skip_html, detail_html = sub_check_select(
                root=r,
                reset=reset,
                mutate=mutate_html_13,
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=30.0,
                must_catch_substr={"alpha.spec.ts"},
                must_skip_substr={"beta.spec.ts"},
            )

            assets_ok_13 = (
                "src/alpha.css" in graph.get("assetHashes", {})
                and "alpha.html" in graph.get("assetHashes", {})
                and t_alpha is not None
                and "src/alpha.css" in t_alpha["assets"]
                and "alpha.html" in t_alpha["assets"]
            )
            ok13 = assets_ok_13 and ok_css and ok_html
            report(
                ok13,
                "TS-E2E-13. MASKED Vite-built CSS & HTML regression (with decoy spec)",
                ""
                if ok13
                else (
                    f"assets_ok={assets_ok_13} t_alpha_assets={t_alpha['assets'] if t_alpha else None} "
                    f"css=({ok_css}) {detail_css[:300]} html=({ok_html}) {detail_html[:300]}"
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-14: Shared-DB (pure node:sqlite R/W causal closure + pg
    #            TRUNCATE and DROP SCHEMA reset barriers)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-14a-") as td_a, tempfile.TemporaryDirectory(
        prefix="sfci-ts-e2e-14b-"
    ) as td_b:
        # Part A: pure node:sqlite with NO pg driver so node:sqlite edge cannot be masked
        ra = Path(td_a)
        port_a = _free_port()
        (ra / "server").mkdir()
        (ra / "tests").mkdir()
        (ra / "package.json").write_text('{"name":"ts-e2e-14a","type":"module"}\n', encoding="utf-8")
        (ra / "server" / "db_writer.mjs").write_text(
            "export function itemValue() { return 'seed-v1'; }\n", encoding="utf-8"
        )
        (ra / "server" / "app.mjs").write_text(
            'import http from "node:http";\n'
            'import { DatabaseSync } from "node:sqlite";\n'
            'import { itemValue } from "./db_writer.mjs";\n'
            'const db = new DatabaseSync(":memory:");\n'
            'db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)");\n'
            'db.exec("CREATE TABLE other_tbl (id INTEGER PRIMARY KEY, val TEXT)");\n'
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/api/write") {\n'
            "    const v = itemValue();\n"
            '    db.prepare("INSERT OR REPLACE INTO items (id, val) VALUES (1, ?)").run(v);\n'
            '    res.writeHead(200); return res.end(v);\n'
            "  }\n"
            '  if (p === "/api/read") {\n'
            '    const row = db.prepare("SELECT val FROM items WHERE id = 1").get();\n'
            '    res.writeHead(200); return res.end(row ? row.val : "empty");\n'
            "  }\n"
            '  if (p === "/api/read-other") {\n'
            '    const row = db.prepare("SELECT val FROM other_tbl WHERE id = 1").get();\n'
            '    res.writeHead(200); return res.end(row ? row.val : "other-empty");\n'
            "  }\n"
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (ra / "tests" / "01_write.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('sqlite write', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/write')).text()).toBe('seed-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (ra / "tests" / "02_read.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('sqlite read items', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/read')).text()).toBe('seed-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (ra / "tests" / "03_other.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('sqlite read unrelated', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/read-other')).text()).toBe('other-empty');\n"
            "});\n",
            encoding="utf-8",
        )
        (ra / "playwright.config.ts").write_text(
            _pw_config_ts(port_a, f"PORT={port_a} node server/app.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(ra, full_link=False)
        _init_git(ra)

        rec_a_rc, _, _, rec_a_out, _, _ = _run_action_entry(ra, "record")
        gpath_a = ra / ".sfci" / "graph.json"

        # Part B: mock pg driver proving both TRUNCATE and DROP SCHEMA CASCADE barriers
        rb = Path(td_b)
        port_b = _free_port()
        (rb / "server").mkdir()
        (rb / "tests").mkdir()
        (rb / "package.json").write_text('{"name":"ts-e2e-14b","type":"module"}\n', encoding="utf-8")
        pg_dir = rb / "node_modules" / "pg"
        pg_dir.mkdir(parents=True)
        (pg_dir / "package.json").write_text('{"name":"pg","main":"index.js"}\n', encoding="utf-8")
        (pg_dir / "index.js").write_text(
            "class Client {\n"
            "  constructor(opts) { this.opts = opts || {}; }\n"
            "  async connect() {}\n"
            "  async query(sql) {\n"
            '    if (String(sql).includes("pg_views") || String(sql).includes("pg_trigger") || String(sql).includes("information_schema")) return { rows: [] };\n'
            "    return { rows: [] };\n"
            "  }\n"
            "  async end() {}\n"
            "}\n"
            "class Pool extends Client {}\n"
            "module.exports = { Client, Pool };\n",
            encoding="utf-8",
        )
        (rb / "server" / "pg_writer.mjs").write_text(
            "export function pgWriteVal() { return 'pg-v1'; }\n", encoding="utf-8"
        )
        (rb / "server" / "app.mjs").write_text(
            'import http from "node:http";\n'
            'import { createRequire } from "node:module";\n'
            'import { pgWriteVal } from "./pg_writer.mjs";\n'
            "const require = createRequire(import.meta.url);\n"
            'const { Client } = require("pg");\n'
            'const pg = new Client({ host: "127.0.0.1", port: 5432, database: "testdb" });\n'
            "await pg.connect();\n"
            'const RESET_KIND = process.env.RESET_KIND || "none";\n'
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer(async (req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/api/write") { await pg.query("INSERT INTO pg_items (id, val) VALUES (1, $1)", [pgWriteVal()]); res.writeHead(200); return res.end("pg-v1"); }\n'
            '  if (p === "/api/reset") {\n'
            '    if (RESET_KIND === "truncate") await pg.query("TRUNCATE TABLE pg_items");\n'
            '    if (RESET_KIND === "drop_schema") await pg.query("DROP SCHEMA public CASCADE");\n'
            '    res.writeHead(200); return res.end("reset");\n'
            "  }\n"
            '  if (p === "/api/pg-read") { await pg.query("SELECT val FROM pg_items WHERE id = 1"); res.writeHead(200); return res.end("pg-ok"); }\n'
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (rb / "tests" / "01_write.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('pg write', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/write')).text()).toBe('pg-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (rb / "tests" / "02_reset.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('pg reset barrier', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/reset')).text()).toBe('reset');\n"
            "});\n",
            encoding="utf-8",
        )
        (rb / "tests" / "03_read_pg.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('pg read items', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/pg-read')).text()).toBe('pg-ok');\n"
            "});\n",
            encoding="utf-8",
        )
        (rb / "playwright.config.ts").write_text(
            _pw_config_ts(port_b, f"PORT={port_b} node server/app.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(rb, full_link=False)
        _init_git(rb)

        if rec_a_rc != 0 or not gpath_a.exists():
            report(False, "TS-E2E-14 node:sqlite record failed", rec_a_out)
        else:
            raw_a = gpath_a.read_text(encoding="utf-8")
            dec_a = _decode_graph_tests(json.loads(raw_a))
            t_read_a = _find_test(dec_a, "02_read.spec.ts")
            t_other_a = _find_test(dec_a, "03_other.spec.ts")
            sqlite_edge_ok = (
                t_read_a is not None
                and "server/db_writer.mjs::itemValue" in t_read_a["functions"]
                and t_other_a is not None
                and "server/db_writer.mjs::itemValue" not in t_other_a["functions"]
            )
            reset_a = _make_resetter(ra, gpath_a, raw_a)
            sel_a_ok, _skip_a, sel_a_detail = sub_check_select(
                root=ra,
                reset=reset_a,
                mutate=lambda: _edit(ra, "server/db_writer.mjs", "seed-v1", "seed-BROKEN"),
                expect_fail=True,
                expect_run_all=False,
                must_catch_substr={"01_write.spec.ts", "02_read.spec.ts"},
                must_execute_substr={"01_write.spec.ts", "02_read.spec.ts"},
                must_skip_substr={"03_other.spec.ts"},
            )

            gpath_b = rb / ".sfci" / "graph.json"
            rn_rc, _, _, rn_out, _, _ = _run_action_entry(rb, "record", env_overrides={"RESET_KIND": "none"})
            dec_none = _decode_graph_tests(json.loads(gpath_b.read_text(encoding="utf-8"))) if gpath_b.exists() else {}
            rt_rc, _, _, rt_out, _, _ = _run_action_entry(rb, "record", env_overrides={"RESET_KIND": "truncate"})
            dec_trunc = _decode_graph_tests(json.loads(gpath_b.read_text(encoding="utf-8"))) if gpath_b.exists() else {}
            rd_rc, _, _, rd_out, _, _ = _run_action_entry(rb, "record", env_overrides={"RESET_KIND": "drop_schema"})
            dec_drop = _decode_graph_tests(json.loads(gpath_b.read_text(encoding="utf-8"))) if gpath_b.exists() else {}

            tw_none = _find_test(dec_none, "01_write.spec.ts")
            tr_none = _find_test(dec_none, "03_read_pg.spec.ts")
            tr_trunc = _find_test(dec_trunc, "03_read_pg.spec.ts")
            tr_drop = _find_test(dec_drop, "03_read_pg.spec.ts")
            pg_edges_ok = (
                rn_rc == 0
                and rt_rc == 0
                and rd_rc == 0
                and tw_none is not None
                and any("pg_items" in w for w in tw_none["dbWrites"])
                and tr_none is not None
                and any("pg_items" in x for x in tr_none["dbReads"])
                and "server/pg_writer.mjs::pgWriteVal" in tr_none["functions"]
            )
            trunc_barrier_ok = tr_trunc is not None and "server/pg_writer.mjs::pgWriteVal" not in tr_trunc["functions"]
            drop_barrier_ok = tr_drop is not None and "server/pg_writer.mjs::pgWriteVal" not in tr_drop["functions"]

            ok14 = sqlite_edge_ok and sel_a_ok and pg_edges_ok and trunc_barrier_ok and drop_barrier_ok
            report(
                ok14,
                "TS-E2E-14. Pure node:sqlite R/W closure + TRUNCATE & DROP SCHEMA barriers",
                ""
                if ok14
                else (
                    f"sqlite_edge={sqlite_edge_ok} sel_a=({sel_a_ok}) {sel_a_detail[:250]} "
                    f"pg_edges={pg_edges_ok} trunc_barrier={trunc_barrier_ok} drop_barrier={drop_barrier_ok} "
                    f"tr_none={tr_none} tr_trunc={tr_trunc} tr_drop={tr_drop} rn_rc={rn_rc} rt_rc={rt_rc} rd_rc={rd_rc} "
                    f"{rn_out[:120]} {rt_out[:120]} {rd_out[:120]}"
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-15: Dynamic SQL (CALL) wildcard '*' taint + unhooked DB driver
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-15-") as td:
        r = Path(td)
        port = _free_port()
        (r / "server").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-15","type":"module"}\n', encoding="utf-8")
        mongo_dir = r / "node_modules" / "mongodb"
        mongo_dir.mkdir(parents=True)
        (mongo_dir / "package.json").write_text('{"name":"mongodb","main":"index.js"}\n', encoding="utf-8")
        (mongo_dir / "index.js").write_text(
            "module.exports = { MongoClient: class { async connect() {} } };\n", encoding="utf-8"
        )
        (r / "server" / "call_writer.mjs").write_text(
            "export function callTag() { return 'call-v1'; }\n", encoding="utf-8"
        )
        (r / "server" / "app.mjs").write_text(
            'import http from "node:http";\n'
            'import { DatabaseSync } from "node:sqlite";\n'
            'import { createRequire } from "node:module";\n'
            'import { callTag } from "./call_writer.mjs";\n'
            "const require = createRequire(import.meta.url);\n"
            'const db = new DatabaseSync(":memory:");\n'
            'db.exec("CREATE TABLE audit_logs (id INTEGER PRIMARY KEY, msg TEXT)");\n'
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/api/call") {\n'
            "    const tag = callTag();\n"
            '    try { db.exec("CALL dynamic_proc()"); } catch (_e) {}\n'
            '    res.writeHead(200); return res.end(tag);\n'
            "  }\n"
            '  if (p === "/api/audit-read") {\n'
            '    const row = db.prepare("SELECT msg FROM audit_logs WHERE id = 1").get();\n'
            '    res.writeHead(200); return res.end(row ? row.msg : "empty");\n'
            "  }\n"
            '  if (p === "/api/mongo") {\n'
            '    require("mongodb");\n'
            '    res.writeHead(200); return res.end("mongo-ok");\n'
            "  }\n"
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "tests" / "01_call.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('dynamic CALL wildcard write', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/call')).text()).toBe('call-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "02_reader.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('unrelated table tainted by CALL wildcard', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/audit-read')).text()).toBe('empty');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "03_mongo.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('unhooked db driver fails open', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/mongo')).text()).toBe('mongo-ok');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server/app.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r, full_link=False)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-15 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t_call = _find_test(dec, "01_call.spec.ts")
            t_read = _find_test(dec, "02_reader.spec.ts")
            t_mongo = _find_test(dec, "03_mongo.spec.ts")
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-15. Dynamic SQL (CALL) wildcard '*' taint + unhooked DB fail-open",
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "server/call_writer.mjs", "call-v1", "call-BROKEN"),
                expect_fail=True,
                expect_run_all=False,
                must_catch_substr={"01_call.spec.ts"},
                must_execute_substr={"02_reader.spec.ts", "03_mongo.spec.ts"},
                extra_check=lambda _o, _s, _l, _gt: (
                    t_call is not None
                    and any(w.endswith("::*") for w in t_call["dbWrites"])
                    and t_read is not None
                    and "server/call_writer.mjs::callTag" in t_read["functions"]
                    and t_mongo is not None
                    and t_mongo["unskippable"] is True
                    and t_mongo["unskippableReason"] == "unhooked-db",
                    f"t_call={t_call} t_read={t_read} t_mongo={t_mongo}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-16: page.request loopback + external origin + tokenless request
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-16-") as td:
        r = Path(td)
        port = _free_port()
        (r / "server").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-16","type":"module"}\n', encoding="utf-8")
        (r / "server" / "loop_mod.mjs").write_text(
            "export function loopVal() { return 'loop-v1'; }\n", encoding="utf-8"
        )
        (r / "server" / "tok_mod.mjs").write_text(
            "let count = 0;\n"
            "export function bumpTokenless() { count += 1; return count; }\n",
            encoding="utf-8",
        )
        (r / "server" / "app.mjs").write_text(
            'import http from "node:http";\n'
            'import { loopVal } from "./loop_mod.mjs";\n'
            'import { bumpTokenless } from "./tok_mod.mjs";\n'
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/api/loop") { res.writeHead(200); return res.end(loopVal()); }\n'
            '  if (p === "/api/tokenless-mut") { res.writeHead(200); return res.end(String(bumpTokenless())); }\n'
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "tests" / "01_loop.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('page.request loopback attributed', async ({ page }) => {\n"
            "  const res = await page.request.get('/api/loop');\n"
            "  expect(await res.text()).toBe('loop-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "02_ext.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('page.request external origin fails open', async ({ page }) => {\n"
            "  await page.request.get('http://external.invalid/ping', { timeout: 1000 }).catch(() => {});\n"
            "  expect(true).toBe(true);\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "03_tokenless.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            'import net from "node:net";\n'
            f"const PORT = {port};\n"
            "test('tokenless mutating server request fails open', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/loop')).text()).toBe('loop-v1');\n"
            "  await new Promise<void>((resolve, reject) => {\n"
            "    const s = net.connect({ host: '127.0.0.1', port: PORT }, () => {\n"
            "      s.write(`POST /api/tokenless-mut HTTP/1.1\\r\\nHost: 127.0.0.1:${PORT}\\r\\nConnection: close\\r\\nContent-Length: 0\\r\\n\\r\\n`);\n"
            "    });\n"
            "    s.resume();\n"
            "    s.on('end', () => resolve());\n"
            "    s.on('error', reject);\n"
            "  });\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server/app.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-16 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t_loop = _find_test(dec, "01_loop.spec.ts")
            t_ext = _find_test(dec, "02_ext.spec.ts")
            t_tok = _find_test(dec, "03_tokenless.spec.ts")
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-16. page.request loopback + external origin + tokenless request",
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "server/loop_mod.mjs", "loop-v1", "loop-BROKEN"),
                expect_fail=True,
                expect_run_all=False,
                must_catch_substr={"01_loop.spec.ts"},
                extra_check=lambda _o, _s, _out, _g: (
                    t_loop is not None
                    and "server/loop_mod.mjs" in t_loop["modules"]
                    and t_ext is not None
                    and t_ext["unskippable"] is True
                    and t_ext["unskippableReason"] == "external-socket"
                    and t_tok is not None
                    and t_tok["unskippable"] is True
                    and t_tok["unskippableReason"] == "unattributed-request"
                    and "server/tok_mod.mjs" in t_tok["modules"],
                    f"t_loop={t_loop} t_ext={t_ext} t_tok={t_tok}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-17: Service Worker registration fail-open + non-Chromium fail-open
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-17-") as td:
        r = Path(td)
        port = _free_port()
        (r / "server").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-17","type":"module"}\n', encoding="utf-8")
        (r / "server" / "sw_page.mjs").write_text(
            "export function swLabel() { return 'sw-ready'; }\n", encoding="utf-8"
        )
        (r / "server.mjs").write_text(
            'import http from "node:http";\n'
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer(async (req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/sw.js") {\n'
            '    res.writeHead(200, { "Content-Type": "application/javascript" });\n'
            '    return res.end("self.addEventListener(\'install\', () => self.skipWaiting());");\n'
            "  }\n"
            '  if (p === "/sw-page") {\n'
            '    const { swLabel } = await import("./server/sw_page.mjs");\n'
            '    res.writeHead(200, { "Content-Type": "text/html" });\n'
            "    return res.end(`<!doctype html><body><div id='out'></div><script>navigator.serviceWorker.register('/sw.js').then(()=>navigator.serviceWorker.ready).then(()=>{document.getElementById('out').textContent='${swLabel()}';});</script></body>`);\n"
            "  }\n"
            '  res.writeHead(200, { "Content-Type": "text/html" });\n'
            "  res.end(\"<!doctype html><body><div id='out'>clean-ok</div></body>\");\n"
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "tests" / "sw.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('service worker registers', async ({ page }) => {\n"
            "  await page.goto('/sw-page');\n"
            "  await expect(page.locator('#out')).toHaveText('sw-ready');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "clean.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('clean page', async ({ page }) => {\n"
            "  await page.goto('/clean');\n"
            "  await expect(page.locator('#out')).toHaveText('clean-ok');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "ff_clean.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('firefox clean page', async ({ page }) => {\n"
            "  await page.goto('/clean');\n"
            "  await expect(page.locator('#out')).toHaveText('clean-ok');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            'import { defineConfig, devices } from "@playwright/test";\n'
            "export default defineConfig({\n"
            '  testDir: "./tests",\n'
            "  retries: 0,\n"
            "  projects: [\n"
            "    { name: 'chromium', testIgnore: /ff_clean\\.spec\\.ts/, use: { ...devices['Desktop Chrome'] } },\n"
            "    { name: 'firefox', testMatch: /ff_clean\\.spec\\.ts/, use: { ...devices['Desktop Firefox'] } },\n"
            "  ],\n"
            "  webServer: {\n"
            f"    command: 'PORT={port} node server.mjs',\n"
            f"    url: 'http://127.0.0.1:{port}/health',\n"
            "    reuseExistingServer: false,\n"
            "  },\n"
            f"  use: {{ baseURL: 'http://127.0.0.1:{port}' }},\n"
            "});\n",
            encoding="utf-8",
        )
        _link_playwright_node_modules(r)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-17 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t_sw = _find_test(dec, "sw.spec.ts::[chromium]")
            t_ff = _find_test(dec, "ff_clean.spec.ts::[firefox]")
            t_clean = _find_test(dec, "clean.spec.ts::[chromium]")
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-17. Service Worker (unprofiled-target) + Firefox (non-chromium) fail-open",
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "server/sw_page.mjs", "sw-ready", "sw-BROKEN"),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=30.0,
                must_catch_substr={"sw.spec.ts::[chromium]"},
                must_execute_substr={"sw.spec.ts::[chromium]", "ff_clean.spec.ts::[firefox]"},
                must_skip_substr={"clean.spec.ts::[chromium]"},
                extra_check=lambda _o, _s, _l, _gt: (
                    t_sw is not None
                    and t_sw["unskippable"] is True
                    and t_sw["unskippableReason"] == "unprofiled-target"
                    and t_ff is not None
                    and t_ff["unskippable"] is True
                    and t_ff["unskippableReason"] == "non-chromium"
                    and t_clean is not None
                    and t_clean["unskippable"] is False,
                    f"t_sw={t_sw} t_ff={t_ff} t_clean={t_clean}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-18: globalSetup/storageState + Node Oxc module-mutator singleton
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-18-") as td:
        r = Path(td)
        port = _free_port()
        (r / "server").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-18","type":"module"}\n', encoding="utf-8")
        (r / "setup_helper.ts").write_text(
            "export function sessionToken() { return 'tok-v1'; }\n", encoding="utf-8"
        )
        (r / "global-setup.ts").write_text(
            'import fs from "node:fs";\n'
            'import { sessionToken } from "./setup_helper.ts";\n'
            "export default async function globalSetup() {\n"
            "  const state = {\n"
            "    cookies: [],\n"
            f"    origins: [{{ origin: 'http://127.0.0.1:{port}', localStorage: [{{ name: 'tok', value: sessionToken() }}] }}],\n"
            "  };\n"
            '  fs.writeFileSync("storageState.json", JSON.stringify(state));\n'
            "}\n",
            encoding="utf-8",
        )
        (r / "server" / "seed_val.mjs").write_text(
            "export function warmVal() { return 'warm-v1'; }\n", encoding="utf-8"
        )
        (r / "server" / "state.mjs").write_text(
            "let mode = 'init';\n"
            "export function setMode(v) { mode = v; }\n"
            "export function getMode() { return mode; }\n",
            encoding="utf-8",
        )
        (r / "server" / "app.mjs").write_text(
            'import http from "node:http";\n'
            'import { warmVal } from "./seed_val.mjs";\n'
            'import { setMode, getMode } from "./state.mjs";\n'
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/api/warm") { setMode(warmVal()); res.writeHead(200); return res.end("warmed"); }\n'
            '  if (p === "/api/read") { res.writeHead(200); return res.end(getMode()); }\n'
            '  if (p === "/page") {\n'
            '    res.writeHead(200, { "Content-Type": "text/html" });\n'
            "    return res.end(\"<!doctype html><body><div id='tok'></div><script>document.getElementById('tok').textContent=localStorage.getItem('tok')||'';</script></body>\");\n"
            "  }\n"
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "tests" / "01_warm.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('warms singleton', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/warm')).text()).toBe('warmed');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "02_reader.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('reads singleton and storageState', async ({ page }) => {\n"
            "  await page.goto('/page');\n"
            "  await expect(page.locator('#tok')).toHaveText('tok-v1');\n"
            "  expect(await (await page.request.get('/api/read')).text()).toBe('warm-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            'import { defineConfig } from "@playwright/test";\n'
            "export default defineConfig({\n"
            '  testDir: "./tests",\n'
            "  retries: 0,\n"
            "  workers: 1,\n"
            "  fullyParallel: false,\n"
            "  globalSetup: './global-setup.ts',\n"
            "  webServer: {\n"
            f"    command: 'PORT={port} node server/app.mjs',\n"
            f"    url: 'http://127.0.0.1:{port}/health',\n"
            "    reuseExistingServer: false,\n"
            "  },\n"
            f"  use: {{ baseURL: 'http://127.0.0.1:{port}', storageState: 'storageState.json' }},\n"
            "});\n",
            encoding="utf-8",
        )
        _link_playwright_node_modules(r)
        _init_git(r)
        with (r / ".gitignore").open("a", encoding="utf-8") as gi:
            gi.write("storageState.json\n")
        subprocess.check_call(["git", "add", ".gitignore"], cwd=str(r))
        subprocess.check_call(["git", "commit", "-q", "-m", "ignore storageState"], cwd=str(r))

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-18 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t_read = _find_test(dec, "02_reader.spec.ts")
            reset = _make_resetter(r, gpath, raw_g)

            # Sub-check A: Node Oxc module-mutator singleton propagation via shared sub_check_select
            ok_a, _skip_a, detail_a = sub_check_select(
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "server/seed_val.mjs", "warm-v1", "warm-BROKEN"),
                expect_fail=True,
                expect_run_all=False,
                must_catch_substr={"02_reader.spec.ts"},
                extra_check=lambda _o, _s, _l, _gt: (
                    t_read is not None and "server/seed_val.mjs::warmVal" in t_read["functions"],
                    f"t_read_functions={sorted(t_read['functions']) if t_read else None}",
                ),
            )

            # Sub-check B: globalSetup helper edit via shared sub_check_select
            ok_b, _skip_b, detail_b = sub_check_select(
                root=r,
                reset=reset,
                mutate=lambda: _edit(r, "setup_helper.ts", "tok-v1", "tok-BROKEN"),
                expect_fail=True,
                expect_run_all=True,
                must_catch_substr={"02_reader.spec.ts"},
                extra_check=lambda _o, s, _l, _gt: check_config_fail_open_reason(
                    s, "global input changed: setup_helper.ts"
                ),
            )

            ok18 = ok_a and ok_b
            report(
                ok18,
                "TS-E2E-18. globalSetup/storageState + Oxc module-mutator singleton propagation",
                "" if ok18 else f"a=({ok_a}) {detail_a[:300]} b=({ok_b}) {detail_b[:300]}",
            )

    # ------------------------------------------------------------------
    # TS-E2E-19: Newly added Playwright spec via --list (with project ID)
    #            + executed-count invariant
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-19-") as td:
        r = Path(td)
        port = _free_port()
        (r / "server").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-19","type":"module"}\n', encoding="utf-8")
        (r / "server" / "val.mjs").write_text("export function v() { return 'ok-19'; }\n", encoding="utf-8")
        (r / "server" / "app.mjs").write_text(
            'import http from "node:http";\n'
            'import { v } from "./val.mjs";\n'
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer((req, res) => {\n"
            '  if ((req.url || "").startsWith("/health")) { res.writeHead(200); return res.end("ok"); }\n'
            '  res.writeHead(200); res.end(v());\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "tests" / "existing.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('existing passes', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/')).text()).toBe('ok-19');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "second.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('second passes', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/')).text()).toBe('ok-19');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            'import { defineConfig, devices } from "@playwright/test";\n'
            "export default defineConfig({\n"
            '  testDir: "./tests",\n'
            "  retries: 0,\n"
            "  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],\n"
            "  webServer: {\n"
            f"    command: 'PORT={port} node server/app.mjs',\n"
            f"    url: 'http://127.0.0.1:{port}/health',\n"
            "    reuseExistingServer: false,\n"
            "  },\n"
            f"  use: {{ baseURL: 'http://127.0.0.1:{port}' }},\n"
            "});\n",
            encoding="utf-8",
        )
        _link_playwright_node_modules(r)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-19 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            reset = _make_resetter(r, gpath, raw_g)

            # Sub-check A: brand-new failing spec discovered via --list with [chromium] project ID
            def add_new_spec_19() -> None:
                (r / "tests" / "brand_new.spec.ts").write_text(
                    'import { test, expect } from "@playwright/test";\n'
                    "test('brand new failing', async () => { expect(1).toBe(2); });\n",
                    encoding="utf-8",
                )

            ok_a19, _skip_a19, detail_a19 = sub_check_select(
                root=r,
                reset=reset,
                mutate=add_new_spec_19,
                expect_fail=True,
                expect_run_all=False,
                must_catch_substr={"brand_new.spec.ts", "[chromium]"},
                extra_check=lambda _o, _s, _l, gt_f: (
                    any("[chromium]" in tid and "brand_new.spec.ts" in tid for tid in gt_f),
                    f"gt_failed={sorted(gt_f)}",
                ),
            )

            # Sub-check B: executed-count invariant (selected spec silently skips -> full suite fallback)
            def skip_existing_19() -> None:
                (r / "tests" / "existing.spec.ts").write_text(
                    'import { test, expect } from "@playwright/test";\n'
                    "test.skip('existing passes', async () => { expect(true).toBe(true); });\n",
                    encoding="utf-8",
                )

            ok_b19, _skip_b19, detail_b19 = sub_check_select(
                root=r,
                reset=reset,
                mutate=skip_existing_19,
                expect_fail=False,
                expect_run_all=True,
                extra_check=lambda _o, _s, sel_log, _gt: (
                    "executed-count invariant violated" in sel_log,
                    f"missing executed-count invariant in log: {sel_log[:250]}",
                ),
            )

            ok19 = ok_a19 and ok_b19
            report(
                ok19,
                "TS-E2E-19. Newly added spec via --list (project ID) + executed-count invariant",
                "" if ok19 else f"a=({ok_a19}) {detail_a19[:300]} b=({ok_b19}) {detail_b19[:300]}",
            )

    # ------------------------------------------------------------------
    # TS-E2E-21: MASKED recordStat on .mjs file (direct stat/existsSync/accessSync)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-21-") as td:
        r = Path(td)
        port = _free_port()
        (r / "server").mkdir()
        (r / "plugins").mkdir()
        (r / "tests").mkdir()
        (r / "package.json").write_text('{"name":"ts-e2e-21","type":"module"}\n', encoding="utf-8")
        sz_src = "export const pluginTag = 'v1';\n"
        sz_bytes = len(sz_src.encode("utf-8"))
        (r / "plugins" / "sz.mjs").write_text(sz_src, encoding="utf-8")
        (r / "server" / "app.mjs").write_text(
            'import fs from "node:fs";\n'
            'import http from "node:http";\n'
            'import path from "node:path";\n'
            'import { pluginTag } from "../plugins/sz.mjs";\n'
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/api/stat-size") {\n'
            '    const st = fs.statSync(path.resolve("plugins/sz.mjs"));\n'
            '    res.writeHead(200); return res.end(String(st.size));\n'
            "  }\n"
            '  if (p === "/api/plugin-tag") { res.writeHead(200); return res.end(pluginTag); }\n'
            '  if (p === "/api/unrelated") { res.writeHead(200); return res.end("unrelated-ok"); }\n'
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (r / "tests" / "01_stat_size.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('asserts plugin byte size via statSync', async ({ page }) => {\n"
            f"  expect(await (await page.request.get('/api/stat-size')).text()).toBe('{sz_bytes}');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "02_importer.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('imports plugin module', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/plugin-tag')).text()).toBe('v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "03_unrelated.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('unrelated endpoint stays skipped', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/unrelated')).text()).toBe('unrelated-ok');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server/app.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-21 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            t_stat = _find_test(dec, "01_stat_size.spec.ts")
            t_imp = _find_test(dec, "02_importer.spec.ts")
            t_unrel = _find_test(dec, "03_unrelated.spec.ts")
            reset = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-21. MASKED recordStat on .mjs file (statSync size regression)",
                root=r,
                reset=reset,
                mutate=lambda: (r / "plugins" / "sz.mjs").write_text(
                    sz_src + "// size changed\n", encoding="utf-8"
                ),
                expect_fail=True,
                expect_run_all=False,
                must_catch_substr={"01_stat_size.spec.ts"},
                must_not_catch_substr={"03_unrelated.spec.ts"},
                extra_check=lambda _o, _s, _l, _gt: (
                    t_stat is not None
                    and "plugins/sz.mjs" in t_stat["assets"]
                    and t_imp is not None
                    and "plugins/sz.mjs" in t_imp["modules"]
                    and "plugins/sz.mjs" not in t_imp["assets"]
                    and t_unrel is not None
                    and "plugins/sz.mjs" not in t_unrel["assets"],
                    f"t_stat={t_stat} t_imp={t_imp} t_unrel={t_unrel}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-22: MASKED monorepo subdirectory scope + workspace package
    #            symlink exports + rolldown-runtime + dist/client SPA ENOENT fallback
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-22-") as td:
        r = Path(td)
        port = _free_port()
        app_dir = r / "apps" / "web"
        pkg_dir = r / "packages" / "shared"
        (app_dir / "src").mkdir(parents=True)
        (app_dir / "dist" / "client" / "assets").mkdir(parents=True)
        (app_dir / "tests").mkdir(parents=True)
        (pkg_dir / "esm").mkdir(parents=True)
        (r / "package.json").write_text('{"name":"mono-root","private":true,"type":"module"}\n', encoding="utf-8")
        (app_dir / "package.json").write_text('{"name":"mono-web","private":true,"type":"module"}\n', encoding="utf-8")
        (pkg_dir / "package.json").write_text(
            json.dumps(
                {
                    "name": "@mono/shared",
                    "type": "module",
                    "exports": {
                        ".": {"import": {"types": "./esm/index.d.ts", "default": "./esm/index.js"}},
                        "./format": {"default": "./esm/format.js"},
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (pkg_dir / "esm" / "format.js").write_text(
            "export function formatLabel(name) { return 'mono-v1:' + name; }\n",
            encoding="utf-8",
        )
        (pkg_dir / "esm" / "index.js").write_text(
            "export { formatLabel } from './format.js';\n",
            encoding="utf-8",
        )
        (app_dir / "src" / "app.ts").write_text(
            "import { formatLabel } from '@mono/shared/format';\n"
            "const el = document.getElementById('out');\n"
            "if (el) el.textContent = formatLabel('alpha');\n",
            encoding="utf-8",
        )
        (app_dir / "src" / "decoy.ts").write_text(
            "const el = document.getElementById('out');\n"
            "if (el) el.textContent = 'decoy-ok';\n",
            encoding="utf-8",
        )
        (app_dir / "index.html").write_text(
            "<!doctype html><html><body><div id='out'></div>"
            "<script type='module' src='/src/app.ts'></script></body></html>\n",
            encoding="utf-8",
        )
        (app_dir / "decoy.html").write_text(
            "<!doctype html><html><body><div id='out'></div>"
            "<script type='module' src='/src/decoy.ts'></script></body></html>\n",
            encoding="utf-8",
        )
        (app_dir / "server.mjs").write_text(
            'import fs from "node:fs";\n'
            'import http from "node:http";\n'
            'import path from "node:path";\n'
            "const PORT = Number(process.env.PORT);\n"
            'const CLIENT_DIR = path.resolve("dist/client");\n'
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  const rel = p.replace(/^\\/+/, "") || "index.html";\n'
            "  const exact = path.join(CLIENT_DIR, rel);\n"
            "  if (fs.existsSync(exact) && fs.statSync(exact).isFile()) {\n"
            '    const ct = rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".map") ? "application/json" : "text/html";\n'
            '    res.writeHead(200, { "content-type": ct });\n'
            "    return res.end(fs.readFileSync(exact));\n"
            "  }\n"
            "  // Mimic Vite preview / sirv SPA fallback: probe dist/client/<route>.html (ENOENT) before index.html\n"
            '  const probeHtml = path.join(CLIENT_DIR, rel + ".html");\n'
            "  if (fs.existsSync(probeHtml)) {\n"
            '    res.writeHead(200, { "content-type": "text/html" });\n'
            "    return res.end(fs.readFileSync(probeHtml));\n"
            "  }\n"
            '  res.writeHead(200, { "content-type": "text/html" });\n'
            '  res.end(fs.readFileSync(path.join(CLIENT_DIR, "index.html")));\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (app_dir / "tests" / "01_app.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('renders workspace label on SPA route', async ({ page }) => {\n"
            "  await page.goto('/spa-route');\n"
            "  await expect(page.locator('#out')).toHaveText('mono-v1:alpha');\n"
            "});\n",
            encoding="utf-8",
        )
        (app_dir / "tests" / "02_decoy.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('renders unrelated decoy page', async ({ page }) => {\n"
            "  await page.goto('/decoy.html');\n"
            "  await expect(page.locator('#out')).toHaveText('decoy-ok');\n"
            "});\n",
            encoding="utf-8",
        )
        (app_dir / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r, full_link=False)
        (r / "node_modules" / "@mono").mkdir(parents=True, exist_ok=True)
        (r / "node_modules" / "@mono" / "shared").symlink_to(pkg_dir)

        def build_22() -> None:
            _run_esbuild(
                app_dir,
                [
                    "src/app.ts",
                    "src/decoy.ts",
                    "--bundle",
                    "--minify",
                    "--sourcemap",
                    "--outdir=dist/client/assets",
                    "--format=esm",
                ],
            )
            (app_dir / "dist" / "client" / "assets" / "rolldown-runtime-test1.js").write_text(
                "var t=Object.defineProperty;export var r=(e)=>t(e,Symbol.toStringTag,{value:'Module'}),x='__esModule';\n",
                encoding="utf-8",
            )
            (app_dir / "dist" / "client" / "index.html").write_text(
                "<!doctype html><html><body><div id='out'></div>"
                "<script type='module' src='/assets/rolldown-runtime-test1.js'></script>"
                "<script type='module' src='/assets/app.js'></script></body></html>\n",
                encoding="utf-8",
            )
            (app_dir / "dist" / "client" / "decoy.html").write_text(
                "<!doctype html><html><body><div id='out'></div>"
                "<script type='module' src='/assets/decoy.js'></script></body></html>\n",
                encoding="utf-8",
            )
            (app_dir / "dist" / "client" / ".vite").mkdir(parents=True, exist_ok=True)
            (app_dir / "dist" / "client" / ".vite" / "manifest.json").write_text(
                json.dumps(
                    {
                        "index.html": {
                            "file": "assets/app.js",
                            "src": "index.html",
                            "isEntry": True,
                        },
                        "decoy.html": {
                            "file": "assets/decoy.js",
                            "src": "decoy.html",
                            "isEntry": True,
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )

        _init_git(r)
        build_22()

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(app_dir, "record")
        gpath = app_dir / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-22 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            unskip_22 = sum(1 for v in dec.values() if v["unskippable"])
            reset = _make_resetter(app_dir, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-22. MASKED monorepo subdir + workspace symlink exports + SPA ENOENT fallback",
                root=app_dir,
                reset=reset,
                mutate=lambda: (
                    _edit(r, "packages/shared/esm/format.js", "mono-v1:", "mono-BROKEN:"),
                    build_22(),
                ),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=50.0,
                must_catch_substr={"01_app.spec.ts"},
                must_not_catch_substr={"02_decoy.spec.ts"},
                extra_check=lambda _o, _s, _l, _gt: (
                    unskip_22 == 0,
                    f"expected 0 unskippable tests in monorepo subdir record, got {unskip_22}: {dec}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-23: MASKED webServer writes gitignored dist/ and test-results/
    #            inside scopeRoot -> clean PR skips without dir-hash churn,
    #            while adding a tracked file in scopeRoot DOES trigger selection
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-23-") as td:
        r = Path(td)
        port = _free_port()
        app_dir = r / "apps" / "site"
        (app_dir / "src").mkdir(parents=True)
        (app_dir / "tests").mkdir(parents=True)
        (r / ".gitignore").write_text(
            "node_modules/\n.sfci/\ndist/\ntest-results/\nplaywright-report/\n",
            encoding="utf-8",
        )
        (r / "package.json").write_text('{"name":"dir-root","private":true,"type":"module"}\n', encoding="utf-8")
        (r / "docs.md").write_text("# Docs\n", encoding="utf-8")
        (app_dir / "package.json").write_text('{"name":"site","private":true,"type":"module"}\n', encoding="utf-8")
        (app_dir / "src" / "a.js").write_text("export const A = 'a-v1';\n", encoding="utf-8")
        (app_dir / "src" / "b.js").write_text("export const B = 'b-v1';\n", encoding="utf-8")
        # Server creates gitignored dist/ on startup (like `vite build && vite preview`) and reads
        # both scopeRoot (to list tracked manifest files) and dist/ (to serve built output).
        (app_dir / "server.mjs").write_text(
            'import fs from "node:fs";\n'
            'import http from "node:http";\n'
            'import path from "node:path";\n'
            "const PORT = Number(process.env.PORT);\n"
            'const DIST = path.resolve("dist");\n'
            "fs.mkdirSync(DIST, { recursive: true });\n"
            'fs.writeFileSync(path.join(DIST, "ready.txt"), "built");\n'
            "http.createServer((req, res) => {\n"
            '  const p = (req.url || "/").split("?")[0];\n'
            '  if (p === "/health") { res.writeHead(200); return res.end("ok"); }\n'
            '  if (p === "/api/dir-check") {\n'
            "    fs.readdirSync(DIST);\n"
            '    const entries = fs.readdirSync(process.cwd()).filter((n) => n.endsWith(".txt"));\n'
            '    res.writeHead(200, { "content-type": "application/json" });\n'
            "    return res.end(JSON.stringify({ flags: entries.sort() }));\n"
            "  }\n"
            '  if (p === "/api/b") {\n'
            '    const txt = fs.readFileSync(path.resolve("src/b.js"), "utf-8");\n'
            '    res.writeHead(200); return res.end(txt.trim());\n'
            "  }\n"
            '  res.writeHead(404); res.end("not found");\n'
            '}).listen(PORT, "127.0.0.1");\n',
            encoding="utf-8",
        )
        (app_dir / "tests" / "01_dir.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('reads scopeRoot directory listing', async ({ page }) => {\n"
            "  const data = await (await page.request.get('/api/dir-check')).json();\n"
            "  expect(data.flags).toEqual([]);\n"
            "});\n",
            encoding="utf-8",
        )
        (app_dir / "tests" / "02_other.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('reads unrelated file', async ({ page }) => {\n"
            "  expect(await (await page.request.get('/api/b')).text()).toContain('b-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (app_dir / "playwright.config.ts").write_text(
            _pw_config_ts(
                port,
                f"PORT={port} node server.mjs",
                '  outputDir: "./test-results",\n  workers: 1,\n  fullyParallel: false,\n',
            ),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r, full_link=False)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(app_dir, "record")
        gpath = app_dir / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-23 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            # Confirm webServer + Playwright actually created dist/ and test-results/ during record,
            # then wipe them to simulate a fresh PR checkout before select runs!
            created_dist = (app_dir / "dist").is_dir()
            (app_dir / "test-results").mkdir(exist_ok=True)
            (app_dir / "test-results" / "artifact.txt").write_text("trace", encoding="utf-8")
            # Re-record once with test-results already present on disk to mimic multi-run/artifact dir
            rec2_rc, _, _, rec2_out, _, _ = _run_action_entry(app_dir, "record")
            if rec2_rc != 0 or not gpath.exists():
                report(False, "TS-E2E-23 second record failed", rec2_out)
            else:
                raw_g2 = gpath.read_text(encoding="utf-8")
                reset = _make_resetter(app_dir, gpath, raw_g2)

                # Sub-check A: Clean PR (fresh checkout without dist/ or test-results/, unrelated doc edit)
                # MUST achieve 100% skip with run-all=false!
                reset()
                shutil.rmtree(app_dir / "dist", ignore_errors=True)
                shutil.rmtree(app_dir / "test-results", ignore_errors=True)
                (r / "docs.md").write_text("# Docs updated\n", encoding="utf-8")
                clean_rc, clean_out_d, clean_sum, clean_out, _, _ = _run_action_entry(app_dir, "select")
                clean_skip_ok = (
                    created_dist
                    and clean_rc == 0
                    and clean_out_d.get("run-all") == "false"
                    and clean_out_d.get("selected-tests") == "0"
                    and float(clean_out_d.get("skip-pct", "0") or "0") == 100.0
                )

                # Sub-check B: Positive soundness check: adding a real non-ignored tracked file
                # inside scopeRoot (absent dist/ and test-results/) MUST fail GT and trigger selection!
                def mutate_add_flag() -> None:
                    shutil.rmtree(app_dir / "dist", ignore_errors=True)
                    shutil.rmtree(app_dir / "test-results", ignore_errors=True)
                    (app_dir / "break.txt").write_text("boom\n", encoding="utf-8")

                verify_select_case(
                    label="TS-E2E-23. MASKED gitignored dist/ + test-results/ clean-PR skip & tracked file invalidation",
                    root=app_dir,
                    reset=reset,
                    mutate=mutate_add_flag,
                    expect_fail=True,
                    expect_run_all=False,
                    min_skip_pct=50.0,
                    must_catch_substr={"01_dir.spec.ts"},
                    must_not_catch_substr={"02_other.spec.ts"},
                    extra_check=lambda _o, _s, _l, _gt: (
                        clean_skip_ok,
                        f"clean PR skip failed: created_dist={created_dist} rc={clean_rc} out={clean_out_d} sum={clean_sum}\n{clean_out}",
                    ),
                )

    # ------------------------------------------------------------------
    # TS-E2E-24: MASKED bundler-inlined functions (Vite 8 / Rolldown shape:
    #            0 VLQ segments into callee file, partial workspace barrel
    #            inlining, and same-file helper inlining)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-24-") as td:
        r = Path(td)
        port = _free_port()
        app_dir = r / "apps" / "web"
        pkg_dir = r / "packages" / "shared"
        (app_dir / "src").mkdir(parents=True)
        (app_dir / "dist" / "assets").mkdir(parents=True)
        (app_dir / "tests").mkdir(parents=True)
        (pkg_dir / "esm").mkdir(parents=True)
        (r / ".gitignore").write_text(
            "node_modules/\n.sfci/\ndist/\ntest-results/\nplaywright-report/\n",
            encoding="utf-8",
        )
        (r / "package.json").write_text('{"name":"inline-root","private":true,"type":"module"}\n', encoding="utf-8")
        (app_dir / "package.json").write_text('{"name":"inline-web","private":true,"type":"module"}\n', encoding="utf-8")
        (pkg_dir / "package.json").write_text(
            json.dumps(
                {
                    "name": "@mono/shared",
                    "type": "module",
                    "exports": {".": {"default": "./esm/index.js"}},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (pkg_dir / "esm" / "other.js").write_text(
            'export function wsInlined() { return "ws-o1"; }\n'
            'export function wsKept() { return "kept-v1"; }\n'
            'export function wsUnused() { return "unused-v1"; }\n',
            encoding="utf-8",
        )
        (pkg_dir / "esm" / "index.js").write_text(
            'export { wsInlined, wsKept, wsUnused } from "./other.js";\n',
            encoding="utf-8",
        )
        (app_dir / "src" / "other.ts").write_text(
            'export function other() { return "o1"; }\n',
            encoding="utf-8",
        )
        (app_dir / "src" / "lazy.ts").write_text(
            'import { other } from "./other.ts";\n'
            'function localHelper() { return "lh1"; }\n'
            'export function lazyText() { return "lazy-" + other() + "-" + localHelper(); }\n',
            encoding="utf-8",
        )
        (app_dir / "src" / "ws.ts").write_text(
            'import { wsInlined, wsKept } from "@mono/shared";\n'
            'export function wsText() { return wsKept() + ":" + wsInlined(); }\n',
            encoding="utf-8",
        )
        (app_dir / "src" / "home.ts").write_text(
            'export function homeText() { return "home-v1"; }\n',
            encoding="utf-8",
        )
        (app_dir / "lazy.html").write_text(
            "<!doctype html><html><body><div id='out'></div>"
            "<script type='module' src='/src/lazy.ts'></script></body></html>\n",
            encoding="utf-8",
        )
        (app_dir / "ws.html").write_text(
            "<!doctype html><html><body><div id='out'></div>"
            "<script type='module' src='/src/ws.ts'></script></body></html>\n",
            encoding="utf-8",
        )
        (app_dir / "home.html").write_text(
            "<!doctype html><html><body><div id='out'></div>"
            "<script type='module' src='/src/home.ts'></script></body></html>\n",
            encoding="utf-8",
        )
        (app_dir / "server.mjs").write_text(_static_http_server_mjs(), encoding="utf-8")
        (app_dir / "tests" / "01_lazy.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('lazy inlined route', async ({ page }) => {\n"
            "  await page.goto('/lazy.html');\n"
            "  await expect(page.locator('#out')).toHaveText('lazy-o1-lh1');\n"
            "});\n",
            encoding="utf-8",
        )
        (app_dir / "tests" / "02_ws.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('workspace partial-inlined route', async ({ page }) => {\n"
            "  await page.goto('/ws.html');\n"
            "  await expect(page.locator('#out')).toHaveText('kept-v1:ws-o1');\n"
            "});\n",
            encoding="utf-8",
        )
        (app_dir / "tests" / "03_home.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('unrelated home route', async ({ page }) => {\n"
            "  await page.goto('/home.html');\n"
            "  await expect(page.locator('#out')).toHaveText('home-v1');\n"
            "});\n",
            encoding="utf-8",
        )
        (app_dir / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r, full_link=False)
        (r / "node_modules" / "@mono").mkdir(parents=True, exist_ok=True)
        (r / "node_modules" / "@mono" / "shared").symlink_to(pkg_dir)

        def _enc_vlq(val: int) -> str:
            b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            v = (-val << 1) | 1 if val < 0 else (val << 1)
            s = ""
            while True:
                d = v & 31
                v >>= 5
                if v > 0:
                    d |= 32
                s += b64[d]
                if v == 0:
                    break
            return s

        def _extract_ret(src_text: str, fn_name: str) -> str:
            import re as _re

            m = _re.search(rf'function {fn_name}\(\)\s*\{{\s*return\s*"([^"]+)"', src_text)
            assert m is not None, f"missing return string for {fn_name}"
            return m.group(1)

        def build_24() -> None:
            o_val = _extract_ret((app_dir / "src" / "other.ts").read_text(encoding="utf-8"), "other")
            lh_val = _extract_ret((app_dir / "src" / "lazy.ts").read_text(encoding="utf-8"), "localHelper")
            ws_in = _extract_ret((pkg_dir / "esm" / "other.js").read_text(encoding="utf-8"), "wsInlined")
            ws_kept = _extract_ret((pkg_dir / "esm" / "other.js").read_text(encoding="utf-8"), "wsKept")

            # Lazy chunk mimics Vite 8 / Rolldown: other() and localHelper() inlined into lazyText(),
            # sources[] lists other.ts and lazy.ts, with ZERO VLQ segments pointing into other.ts or localHelper().
            lazy_js = (
                f'function lazyText(){{return`lazy-{o_val}-{lh_val}`;}}'
                'document.getElementById("out").textContent=lazyText();\n'
                "//# sourceMappingURL=lazy.js.map\n"
            )
            lazy_col = lazy_js.index("return`")
            lazy_map = {
                "version": 3,
                "sources": ["../../src/other.ts", "../../src/lazy.ts"],
                "names": [],
                # Map lazy_col -> src 1 (lazy.ts), origLine 2 (lazyText), origCol 29
                "mappings": _enc_vlq(lazy_col) + _enc_vlq(1) + _enc_vlq(2) + _enc_vlq(29),
            }
            (app_dir / "dist" / "assets" / "lazy.js").write_text(lazy_js, encoding="utf-8")
            (app_dir / "dist" / "assets" / "lazy.js.map").write_text(json.dumps(lazy_map), encoding="utf-8")

            # Workspace chunk mimics partial inlining: wsKept() HAS a segment into packages/shared/esm/other.js,
            # while wsInlined() is folded directly into wsText() with ZERO segments into wsInlined().
            ws_js = (
                f'function wsKept(){{return"{ws_kept}";}}'
                f'function wsText(){{return wsKept()+":{ws_in}";}}'
                'document.getElementById("out").textContent=wsText();\n'
                "//# sourceMappingURL=ws.js.map\n"
            )
            c1 = ws_js.index('return"')
            c2 = ws_js.index("return wsKept")
            seg1 = _enc_vlq(c1) + _enc_vlq(0) + _enc_vlq(1) + _enc_vlq(26)
            seg2 = _enc_vlq(c2 - c1) + _enc_vlq(1) + _enc_vlq(0) + _enc_vlq(27 - 26)
            ws_map = {
                "version": 3,
                "sources": ["../../../../packages/shared/esm/other.js", "../../src/ws.ts"],
                "names": [],
                "mappings": f"{seg1},{seg2}",
            }
            (app_dir / "dist" / "assets" / "ws.js").write_text(ws_js, encoding="utf-8")
            (app_dir / "dist" / "assets" / "ws.js.map").write_text(json.dumps(ws_map), encoding="utf-8")

            home_js = (
                'function homeText(){return"home-v1";}'
                'document.getElementById("out").textContent=homeText();\n'
                "//# sourceMappingURL=home.js.map\n"
            )
            hcol = home_js.index('return"')
            home_map = {
                "version": 3,
                "sources": ["../../src/home.ts"],
                "names": [],
                "mappings": _enc_vlq(hcol) + _enc_vlq(0) + _enc_vlq(0) + _enc_vlq(28),
            }
            (app_dir / "dist" / "assets" / "home.js").write_text(home_js, encoding="utf-8")
            (app_dir / "dist" / "assets" / "home.js.map").write_text(json.dumps(home_map), encoding="utf-8")

            for name in ("lazy", "ws", "home"):
                (app_dir / "dist" / f"{name}.html").write_text(
                    f"<!doctype html><html><body><div id='out'></div>"
                    f"<script type='module' src='/assets/{name}.js'></script></body></html>\n",
                    encoding="utf-8",
                )
            (app_dir / "dist" / ".vite").mkdir(parents=True, exist_ok=True)
            (app_dir / "dist" / ".vite" / "manifest.json").write_text(
                json.dumps(
                    {
                        f"{name}.html": {"file": f"assets/{name}.js", "src": f"{name}.html", "isEntry": True}
                        for name in ("lazy", "ws", "home")
                    }
                )
                + "\n",
                encoding="utf-8",
            )

        _init_git(r)
        build_24()

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(app_dir, "record")
        gpath = app_dir / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-24 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            unskip_24 = sum(1 for v in dec.values() if v["unskippable"])
            base_reset = _make_resetter(r, gpath, raw_g)

            def reset() -> None:
                base_reset()
                build_24()

            ok_rel, _s1, d1 = sub_check_select(
                root=app_dir,
                reset=reset,
                mutate=lambda: (_edit(r, "apps/web/src/other.ts", '"o1"', '"oX"'), build_24()),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=50.0,
                must_catch_substr={"01_lazy.spec.ts"},
                must_not_catch_substr={"02_ws.spec.ts", "03_home.spec.ts"},
            )
            ok_ws, _s2, d2 = sub_check_select(
                root=app_dir,
                reset=reset,
                mutate=lambda: (_edit(r, "packages/shared/esm/other.js", '"ws-o1"', '"ws-oX"'), build_24()),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=50.0,
                must_catch_substr={"02_ws.spec.ts"},
                must_not_catch_substr={"01_lazy.spec.ts", "03_home.spec.ts"},
            )
            ok_same, _s3, d3 = sub_check_select(
                root=app_dir,
                reset=reset,
                mutate=lambda: (_edit(r, "apps/web/src/lazy.ts", '"lh1"', '"lhX"'), build_24()),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=50.0,
                must_catch_substr={"01_lazy.spec.ts"},
                must_not_catch_substr={"02_ws.spec.ts", "03_home.spec.ts"},
            )
            ok24 = unskip_24 == 0 and ok_rel and ok_ws and ok_same
            report(
                ok24,
                "TS-E2E-24. MASKED bundler-inlined functions (0-segment callee, partial workspace barrel, same-file)",
                ""
                if ok24
                else f"unskip={unskip_24} rel=({ok_rel}) {d1[:250]} ws=({ok_ws}) {d2[:250]} same=({ok_same}) {d3[:250]}",
            )

    # ------------------------------------------------------------------
    # TS-E2E-25: MASKED real minified esbuild partial inlining where fmt() is
    #            inlined at a direct call site in a.ts AND kept as a value ref
    #            (["1","2"].map(fmt)) in b.ts (segments exist elsewhere in chunk)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-25-") as td:
        r = Path(td)
        port = _free_port()
        (r / "src").mkdir(parents=True)
        (r / "tests").mkdir(parents=True)
        (r / "package.json").write_text('{"name":"esbuild-inline-mixed","type":"module"}\n', encoding="utf-8")
        (r / "src" / "fmt.ts").write_text(
            "export function fmt(x: string): string { return x; }\n",
            encoding="utf-8",
        )
        (r / "src" / "a.ts").write_text(
            'import { fmt } from "./fmt.ts";\n'
            'export function runA(): string { return fmt("val"); }\n',
            encoding="utf-8",
        )
        (r / "src" / "b.ts").write_text(
            'import { fmt } from "./fmt.ts";\n'
            'export function runB(): string { return ["1", "2"].map(fmt).join(","); }\n',
            encoding="utf-8",
        )
        (r / "src" / "c.ts").write_text(
            'export function runC(): string { return "decoy"; }\n',
            encoding="utf-8",
        )
        (r / "src" / "entry.ts").write_text(
            'import { runA } from "./a.ts";\n'
            'import { runB } from "./b.ts";\n'
            'import { runC } from "./c.ts";\n'
            'const ROUTES: Record<string, () => string> = { "/a": runA, "/b": runB, "/c": runC };\n'
            'const el = document.getElementById("out");\n'
            "const handler = ROUTES[window.location.pathname] ?? runC;\n"
            "if (el) el.textContent = handler();\n",
            encoding="utf-8",
        )
        (r / "index.html").write_text(
            "<!doctype html><html><body><div id='out'></div>"
            "<script type='module' src='/src/entry.ts'></script></body></html>\n",
            encoding="utf-8",
        )
        (r / "server.mjs").write_text(
            "import fs from 'node:fs';\n"
            "import http from 'node:http';\n"
            "import path from 'node:path';\n"
            "const DIST = path.resolve('dist');\n"
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer((req, res) => {\n"
            "  const p = (req.url || '/').split('?')[0];\n"
            "  if (p === '/health') { res.writeHead(200); return res.end('ok'); }\n"
            "  let rel = p.replace(/^\\/+/, '');\n"
            "  let fp = path.join(DIST, rel || 'index.html');\n"
            "  if (!fs.existsSync(fp) || !fs.statSync(fp).isFile()) fp = path.join(DIST, 'index.html');\n"
            "  const ct = fp.endsWith('.js') ? 'application/javascript' : fp.endsWith('.map') ? 'application/json' : 'text/html';\n"
            "  res.writeHead(200, { 'content-type': ct });\n"
            "  res.end(fs.readFileSync(fp));\n"
            "}).listen(PORT, '127.0.0.1');\n",
            encoding="utf-8",
        )
        (r / "tests" / "a.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('direct inlined call to fmt', async ({ page }) => {\n"
            "  await page.goto('/a');\n"
            "  await expect(page.locator('#out')).toHaveText('val');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "b.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('value-ref call to fmt', async ({ page }) => {\n"
            "  await page.goto('/b');\n"
            "  await expect(page.locator('#out')).toHaveText('1,2');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "c.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('unrelated decoy route', async ({ page }) => {\n"
            "  await page.goto('/c');\n"
            "  await expect(page.locator('#out')).toHaveText('decoy');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r, full_link=False)

        def build_25() -> None:
            (r / "dist" / "assets").mkdir(parents=True, exist_ok=True)
            (r / "dist" / ".vite").mkdir(parents=True, exist_ok=True)
            res = subprocess.run(
                [
                    str(ESBUILD_BIN),
                    "src/entry.ts",
                    "--bundle",
                    "--minify",
                    "--sourcemap",
                    "--format=esm",
                    "--outfile=dist/assets/app.js",
                ],
                cwd=str(r),
                env=_clean_base_env(),
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert res.returncode == 0, f"esbuild build_25 failed: {res.stderr}"
            (r / "dist" / "index.html").write_text(
                "<!doctype html><html><body><div id='out'></div>"
                "<script type='module' src='/assets/app.js'></script></body></html>\n",
                encoding="utf-8",
            )
            (r / "dist" / ".vite" / "manifest.json").write_text(
                json.dumps({"index.html": {"file": "assets/app.js", "src": "index.html", "isEntry": True}}) + "\n",
                encoding="utf-8",
            )

        _init_git(r)
        build_25()

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-25 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            unskip_25 = sum(1 for v in dec.values() if v["unskippable"])
            base_reset = _make_resetter(r, gpath, raw_g)

            def reset_25() -> None:
                base_reset()
                build_25()

            verify_select_case(
                label="TS-E2E-25. MASKED minified esbuild callee inlined at direct call + retained as value ref",
                root=r,
                reset=reset_25,
                mutate=lambda: (
                    _edit(r, "src/fmt.ts", "return x;", 'return x === "val" ? "BAD" : x;'),
                    build_25(),
                ),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=30.0,
                must_catch_substr={"a.spec.ts"},
                must_not_catch_substr={"c.spec.ts"},
                extra_check=lambda _o, _s, _l, _gt: (
                    unskip_25 == 0,
                    f"expected 0 unskippable tests, got {unskip_25}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-26: MASKED minified esbuild indirect (0, fmt)() + conditional
    #            define alias `const fn = process.env.NODE_ENV === "production" ? prodFmt : dbgFmt`
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-26-") as td:
        r = Path(td)
        port = _free_port()
        (r / "src").mkdir(parents=True)
        (r / "tests").mkdir(parents=True)
        (r / "package.json").write_text('{"name":"esbuild-indirect-inline","type":"module"}\n', encoding="utf-8")
        (r / "src" / "fmt.ts").write_text(
            "export function fmt(x: string): string { return x; }\n",
            encoding="utf-8",
        )
        (r / "src" / "prod-fmt.ts").write_text(
            'export function prodFmt(x: string): string { return "P:" + x; }\n',
            encoding="utf-8",
        )
        (r / "src" / "dbg-fmt.ts").write_text(
            'export function dbgFmt(x: string): string { return "D:" + x; }\n',
            encoding="utf-8",
        )
        (r / "src" / "a.ts").write_text(
            'import { fmt } from "./fmt.ts";\n'
            'import { prodFmt } from "./prod-fmt.ts";\n'
            'import { dbgFmt } from "./dbg-fmt.ts";\n'
            "export function runA(): string {\n"
            '  const chosen = process.env.NODE_ENV === "production" ? prodFmt : dbgFmt;\n'
            '  return chosen((0, fmt)("val"));\n'
            "}\n",
            encoding="utf-8",
        )
        (r / "src" / "b.ts").write_text(
            'import { fmt } from "./fmt.ts";\n'
            'import { prodFmt } from "./prod-fmt.ts";\n'
            'export function runB(): string { return ["1", "2"].map(fmt).join(",") + "|" + ["3"].map(prodFmt).join(""); }\n',
            encoding="utf-8",
        )
        (r / "src" / "c.ts").write_text(
            'export function runC(): string { return "decoy"; }\n',
            encoding="utf-8",
        )
        (r / "src" / "entry.ts").write_text(
            'import { runA } from "./a.ts";\n'
            'import { runB } from "./b.ts";\n'
            'import { runC } from "./c.ts";\n'
            'const ROUTES: Record<string, () => string> = { "/a": runA, "/b": runB, "/c": runC };\n'
            'const el = document.getElementById("out");\n'
            "const handler = ROUTES[window.location.pathname] ?? runC;\n"
            "if (el) el.textContent = handler();\n",
            encoding="utf-8",
        )
        (r / "index.html").write_text(
            "<!doctype html><html><body><div id='out'></div>"
            "<script type='module' src='/src/entry.ts'></script></body></html>\n",
            encoding="utf-8",
        )
        (r / "server.mjs").write_text(
            "import fs from 'node:fs';\n"
            "import http from 'node:http';\n"
            "import path from 'node:path';\n"
            "const DIST = path.resolve('dist');\n"
            "const PORT = Number(process.env.PORT);\n"
            "http.createServer((req, res) => {\n"
            "  const p = (req.url || '/').split('?')[0];\n"
            "  if (p === '/health') { res.writeHead(200); return res.end('ok'); }\n"
            "  let rel = p.replace(/^\\/+/, '');\n"
            "  let fp = path.join(DIST, rel || 'index.html');\n"
            "  if (!fs.existsSync(fp) || !fs.statSync(fp).isFile()) fp = path.join(DIST, 'index.html');\n"
            "  const ct = fp.endsWith('.js') ? 'application/javascript' : fp.endsWith('.map') ? 'application/json' : 'text/html';\n"
            "  res.writeHead(200, { 'content-type': ct });\n"
            "  res.end(fs.readFileSync(fp));\n"
            "}).listen(PORT, '127.0.0.1');\n",
            encoding="utf-8",
        )
        (r / "tests" / "a.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('indirect sequence and conditional alias inlined calls', async ({ page }) => {\n"
            "  await page.goto('/a');\n"
            "  await expect(page.locator('#out')).toHaveText('P:val');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "b.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('value-ref call retains uninlined fmt copies', async ({ page }) => {\n"
            "  await page.goto('/b');\n"
            "  await expect(page.locator('#out')).toHaveText('1,2|P:3');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "c.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('unrelated decoy route', async ({ page }) => {\n"
            "  await page.goto('/c');\n"
            "  await expect(page.locator('#out')).toHaveText('decoy');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            _pw_config_ts(port, f"PORT={port} node server.mjs", "  workers: 1,\n  fullyParallel: false,\n"),
            encoding="utf-8",
        )
        _link_playwright_node_modules(r, full_link=False)

        def build_26() -> None:
            (r / "dist" / "assets").mkdir(parents=True, exist_ok=True)
            (r / "dist" / ".vite").mkdir(parents=True, exist_ok=True)
            res = subprocess.run(
                [
                    str(ESBUILD_BIN),
                    "src/entry.ts",
                    "--bundle",
                    "--minify",
                    "--sourcemap",
                    "--format=esm",
                    '--define:process.env.NODE_ENV="production"',
                    "--outfile=dist/assets/app.js",
                ],
                cwd=str(r),
                env=_clean_base_env(),
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert res.returncode == 0, f"esbuild build_26 failed: {res.stderr}"
            (r / "dist" / "index.html").write_text(
                "<!doctype html><html><body><div id='out'></div>"
                "<script type='module' src='/assets/app.js'></script></body></html>\n",
                encoding="utf-8",
            )
            (r / "dist" / ".vite" / "manifest.json").write_text(
                json.dumps({"index.html": {"file": "assets/app.js", "src": "index.html", "isEntry": True}}) + "\n",
                encoding="utf-8",
            )

        _init_git(r)
        build_26()

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-26 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            unskip_26 = sum(1 for v in dec.values() if v["unskippable"])
            base_reset = _make_resetter(r, gpath, raw_g)

            def reset_26() -> None:
                base_reset()
                build_26()

            verify_select_case(
                label="TS-E2E-26. MASKED minified esbuild indirect (0,fmt)() and conditional define alias inlining",
                root=r,
                reset=reset_26,
                mutate=lambda: (
                    _edit(r, "src/fmt.ts", "return x;", 'return x === "val" ? "BAD" : x;'),
                    build_26(),
                ),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=30.0,
                must_catch_substr={"a.spec.ts"},
                must_not_catch_substr={"c.spec.ts"},
                extra_check=lambda _o, _s, _l, _gt: (
                    unskip_26 == 0,
                    f"expected 0 unskippable tests, got {unskip_26}",
                ),
            )

    # ------------------------------------------------------------------
    # TS-E2E-27: Separate HTTP server 1 + WebSocket server 2 (`Page.enable`
    #            required for WS_INIT_SCRIPT to inject `__sfci_tid`)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="sfci-ts-e2e-27-") as td:
        r = Path(td)
        http_port = _free_port()
        ws_port = _free_port()
        (r / "src").mkdir(parents=True)
        (r / "tests").mkdir(parents=True)
        (r / "package.json").write_text('{"name":"separate-ws-server","type":"module"}\n', encoding="utf-8")
        (r / "src" / "ws-reply.mjs").write_text(
            'export function wsReply(msg) { return "ECHO:" + msg; }\n',
            encoding="utf-8",
        )
        (r / "server-ws.mjs").write_text(
            "import crypto from 'node:crypto';\n"
            "import http from 'node:http';\n"
            "import { wsReply } from './src/ws-reply.mjs';\n"
            "const WS_PORT = Number(process.env.WS_PORT);\n"
            "const srv = http.createServer((_req, res) => { res.writeHead(200); res.end('ws'); });\n"
            "srv.on('upgrade', (req, socket) => {\n"
            "  const key = req.headers['sec-websocket-key'] || '';\n"
            "  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');\n"
            "  socket.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: ' + accept + '\\r\\n\\r\\n');\n"
            "  socket.on('data', (buf) => {\n"
            "    if (buf.length < 2) return;\n"
            "    const op = buf[0] & 0x0f;\n"
            "    if (op === 0x8) { socket.end(); return; }\n"
            "    if (op !== 0x1) return;\n"
            "    const masked = (buf[1] & 0x80) !== 0;\n"
            "    const len = buf[1] & 0x7f;\n"
            "    let off = 2;\n"
            "    const mask = masked ? buf.subarray(off, off + 4) : null;\n"
            "    if (masked) off += 4;\n"
            "    const data = Buffer.from(buf.subarray(off, off + len));\n"
            "    if (mask) for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];\n"
            "    const reply = Buffer.from(wsReply(data.toString('utf-8')), 'utf-8');\n"
            "    socket.write(Buffer.concat([Buffer.from([0x81, reply.length]), reply]));\n"
            "  });\n"
            "});\n"
            "srv.listen(WS_PORT, '127.0.0.1');\n",
            encoding="utf-8",
        )
        (r / "server-http.mjs").write_text(
            "import http from 'node:http';\n"
            "const PORT = Number(process.env.PORT);\n"
            "const WS_PORT = Number(process.env.WS_PORT);\n"
            "http.createServer((req, res) => {\n"
            "  const p = (req.url || '/').split('?')[0];\n"
            "  if (p === '/health') { res.writeHead(200); return res.end('ok'); }\n"
            "  if (p === '/ws-client') {\n"
            "    res.writeHead(200, { 'content-type': 'text/html' });\n"
            "    return res.end(`<!doctype html><body><div id='out'></div><script>const ws=new WebSocket('ws://127.0.0.1:${WS_PORT}/ws');ws.onopen=()=>ws.send('ping');ws.onmessage=e=>{document.getElementById('out').textContent=e.data;ws.close();};</script></body>`);\n"
            "  }\n"
            "  if (p === '/decoy') {\n"
            "    res.writeHead(200, { 'content-type': 'text/html' });\n"
            "    return res.end('<!doctype html><body><div id=\"out\">decoy</div></body>');\n"
            "  }\n"
            "  res.writeHead(404); res.end('404');\n"
            "}).listen(PORT, '127.0.0.1');\n",
            encoding="utf-8",
        )
        (r / "tests" / "ws.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('connects to separate WS server', async ({ page }) => {\n"
            "  await page.goto('/ws-client');\n"
            "  await expect(page.locator('#out')).toHaveText('ECHO:ping');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "tests" / "decoy.spec.ts").write_text(
            'import { test, expect } from "@playwright/test";\n'
            "test('decoy page without WS', async ({ page }) => {\n"
            "  await page.goto('/decoy');\n"
            "  await expect(page.locator('#out')).toHaveText('decoy');\n"
            "});\n",
            encoding="utf-8",
        )
        (r / "playwright.config.ts").write_text(
            'import { defineConfig } from "@playwright/test";\n'
            "export default defineConfig({\n"
            '  testDir: "./tests",\n'
            "  workers: 1,\n"
            "  fullyParallel: false,\n"
            "  webServer: [\n"
            "    {\n"
            f'      command: "WS_PORT={ws_port} node server-ws.mjs",\n'
            f'      url: "http://127.0.0.1:{ws_port}/",\n'
            "      reuseExistingServer: false,\n"
            "    },\n"
            "    {\n"
            f'      command: "PORT={http_port} WS_PORT={ws_port} node server-http.mjs",\n'
            f'      url: "http://127.0.0.1:{http_port}/health",\n'
            "      reuseExistingServer: false,\n"
            "    },\n"
            "  ],\n"
            "  use: {\n"
            f'    baseURL: "http://127.0.0.1:{http_port}",\n'
            '    browserName: "chromium",\n'
            "  },\n"
            "});\n",
            encoding="utf-8",
        )
        _link_playwright_node_modules(r, full_link=False)
        _init_git(r)

        rec_rc, _, _, rec_out, _, _ = _run_action_entry(r, "record")
        gpath = r / ".sfci" / "graph.json"
        if rec_rc != 0 or not gpath.exists():
            report(False, "TS-E2E-27 record failed", rec_out)
        else:
            raw_g = gpath.read_text(encoding="utf-8")
            dec = _decode_graph_tests(json.loads(raw_g))
            unskip_27 = sum(1 for v in dec.values() if v["unskippable"])
            reset_27 = _make_resetter(r, gpath, raw_g)
            verify_select_case(
                label="TS-E2E-27. Separate HTTP server + WebSocket server __sfci_tid injection",
                root=r,
                reset=reset_27,
                mutate=lambda: _edit(r, "src/ws-reply.mjs", '"ECHO:" + msg', '"BROKEN:" + msg'),
                expect_fail=True,
                expect_run_all=False,
                min_skip_pct=40.0,
                must_catch_substr={"ws.spec.ts"},
                must_not_catch_substr={"decoy.spec.ts"},
                extra_check=lambda _o, _s, _l, _gt: (
                    unskip_27 == 0,
                    f"expected 0 unskippable tests, got {unskip_27}",
                ),
            )

    return failures
