#!/usr/bin/env python3
"""Deterministic large MIT OSS Playwright E2E replays through src/action-entry.ts.

TS repo: TanStack/router e2e/react-router/basic-file-based (@playwright/test).
Python repo: posit-dev/py-shiny tests/playwright/shiny/outputs (pytest + Playwright).

Each case plants one edit (clean comment-only, UI route/component, HTML, CSS,
shared layout/constant, or Python app UI/backend), then measures:
  ground truth: full uninstrumented suite run, collecting failing test IDs
  sfci select:   real action-entry select run, collecting failing test IDs
Containment requires ground-truth failures subset of sfci failures (0 escapes).
Record overhead compares action-entry record wall time to the clean full run.

Checkouts default to /tmp/sfci-oss-work (override with env vars below).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SFCI_ROOT = Path(__file__).resolve().parents[2]
ACTION_ENTRY = SFCI_ROOT / "src" / "action-entry.ts"
NODE_BIN = "node"
BENCH_HMAC_KEY = "sfci-e2e-replay-benchmark-hmac-key-32b"
TS_SCOPE = Path(os.environ.get("SFCI_TS_OSS_SCOPE", "/tmp/sfci-oss-work/TanStack__router/e2e/react-router/basic-file-based"))
PY_ROOT = Path(os.environ.get("SFCI_PY_OSS_ROOT", "/tmp/sfci-oss-work/posit-dev__py-shiny"))
PY_VENV_PY = os.environ.get("SFCI_PY_OSS_PYTHON", "/tmp/sfci-oss-work/venv-py-shiny/bin/python")
# Replay runs in a clean `git archive` export of the py-shiny checkout (no .git
# object store): scoping sfci to the mined checkout made record snapshot
# hashing over .git dominate (measured 9.8x overhead, 0% skip).
PY_REPLAY_ROOT = Path(os.environ.get("SFCI_PY_OSS_REPLAY_ROOT", "/tmp/sfci-oss-work/py-shiny-export"))
PY_TESTDIR = "tests/playwright/shiny/outputs"


def clean_env() -> dict[str, str]:
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("SFCI_INPUT_") or k in ("SFCI_HMAC_KEY", "PYTEST_ADDOPTS"):
            env.pop(k, None)
    return env


def parse_pw_report(json_path: Path, root: Path) -> tuple[set[str], set[str]]:
    """Return (failed_ids, executed_ids) from a Playwright JSON report."""
    failed: set[str] = set()
    executed: set[str] = set()
    if not json_path.exists():
        return failed, executed
    try:
        report = json.loads(json_path.read_text(encoding="utf-8"))
    except Exception:
        return failed, executed

    def rel(p: str) -> str:
        try:
            return str(Path(p).resolve().relative_to(root.resolve())).replace("\\", "/")
        except Exception:
            return p

    def walk(suite: dict, titles: list[str]) -> None:
        here = titles + [suite.get("title", "")]
        for spec in suite.get("specs", []):
            spec_id = f"{rel(spec.get('file', ''))}::{' > '.join(here[1:] + [spec.get('title', '')])}"
            for test in spec.get("tests", []):
                executed.add(spec_id)
                for res in test.get("results", []):
                    if res.get("status") in ("failed", "timedOut", "interrupted"):
                        failed.add(spec_id)
        for child in suite.get("suites", []):
            walk(child, here)

    for suite in report.get("suites", []):
        walk(suite, [])
    return failed, executed


def parse_junit_failed(xml_path: Path) -> tuple[set[str], int]:
    failed: set[str] = set()
    total = 0
    if not xml_path.exists():
        return failed, total
    import xml.etree.ElementTree as ET

    try:
        tree = ET.parse(xml_path)
    except Exception:
        return failed, total
    for tc in tree.getroot().iter("testcase"):
        total += 1
        if tc.find("failure") is not None or tc.find("error") is not None:
            failed.add(f"{tc.get('classname', '')}::{tc.get('name', '')}")
    return failed, total


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str], timeout: int = 600) -> tuple[int, str, float]:
    start = time.time()
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, (proc.stdout or "") + "\n" + (proc.stderr or ""), time.time() - start


def read_outputs(gh_out: Path) -> dict[str, str]:
    outputs: dict[str, str] = {}
    if gh_out.exists():
        for line in gh_out.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                outputs[k.strip()] = v.strip()
    return outputs


def run_action_entry(mode: str, language: str, scope: Path, extra_env: dict[str, str], timeout: int = 900) -> tuple[int, dict[str, str], str, float, Path]:
    with tempfile.NamedTemporaryFile(prefix="sfci-e2e-out-", suffix=".txt", delete=False) as tf:
        gh_out = Path(tf.name)
    with tempfile.NamedTemporaryFile(prefix="sfci-e2e-sum-", suffix=".md", delete=False) as tf2:
        gh_sum = Path(tf2.name)
    env = clean_env()
    env["SFCI_INPUT_MODE"] = mode
    env["SFCI_INPUT_LANGUAGE"] = language
    env["SFCI_INPUT_SCOPE"] = str(scope)
    env["SFCI_NO_GIT_FETCH"] = "1"
    env["SFCI_HMAC_KEY"] = BENCH_HMAC_KEY
    env["GITHUB_OUTPUT"] = str(gh_out)
    env["GITHUB_STEP_SUMMARY"] = str(gh_sum)
    env.update(extra_env)
    rc, out, dur = run_cmd([NODE_BIN, str(ACTION_ENTRY)], SFCI_ROOT, env, timeout=timeout)
    return rc, read_outputs(gh_out), out, dur, gh_sum


class Editor:
    """Apply one exact-string edit per case and restore originals afterwards."""

    def __init__(self) -> None:
        self.originals: dict[Path, str] = {}

    def apply(self, path: Path, old: str, new: str) -> None:
        if path not in self.originals:
            self.originals[path] = path.read_text(encoding="utf-8")
        text = path.read_text(encoding="utf-8")
        assert old in text, f"pattern not found in {path}: {old[:60]!r}"
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def restore_all(self) -> None:
        for path, text in self.originals.items():
            path.write_text(text, encoding="utf-8")
        self.originals.clear()


def ts_env(pw_json: Path | None = None) -> dict[str, str]:
    env = {"SFCI_INPUT_PLAYWRIGHT_ARGS": "--project=chromium", "E2E_APP_PORT": "3107"}
    if pw_json is not None:
        env["SFCI_PLAYWRIGHT_JSON_OUT"] = str(pw_json)
    return env


def run_ts_gt() -> tuple[int, set[str], float]:
    with tempfile.NamedTemporaryFile(prefix="sfci-e2e-tsgt-", suffix=".json", delete=False) as tf:
        pw_json = Path(tf.name)
    pw_json.unlink(missing_ok=True)
    env = clean_env()
    env["PLAYWRIGHT_JSON_OUTPUT_NAME"] = str(pw_json)
    env["E2E_APP_PORT"] = "3107"
    pw_bin = TS_SCOPE / "node_modules" / ".bin" / "playwright"
    rc, _out, dur = run_cmd([str(pw_bin), "test", "--reporter=json", "--project=chromium"], TS_SCOPE, env, timeout=900)
    failed, _executed = parse_pw_report(pw_json, TS_SCOPE)
    pw_json.unlink(missing_ok=True)
    return rc, failed, dur


def run_ts_cases() -> dict:
    editor = Editor()
    result: dict = {"repo": "TanStack/router", "scope": "e2e/react-router/basic-file-based", "language": "playwright", "cases": []}
    print("=== TS clean baseline (ground truth) ===")
    _rc, gt_failed, gt_dur = run_ts_gt()
    assert not gt_failed, f"clean TS baseline must pass, failed: {sorted(gt_failed)[:5]}"
    result["baselineFullSeconds"] = round(gt_dur, 2)
    print(f"baseline full: {gt_dur:.1f}s")

    print("=== TS record via action-entry ===")
    rc, outputs, out, record_dur, _sum = run_action_entry("record", "playwright", TS_SCOPE, ts_env())
    result["recordSeconds"] = round(record_dur, 2)
    result["recordOutputs"] = outputs
    result["recordOverhead"] = round(record_dur / gt_dur, 3) if gt_dur else None
    print(f"record rc={rc} {record_dur:.1f}s overhead={result['recordOverhead']} outputs={outputs}")
    if rc != 0:
        result["recordTail"] = out[-3000:]
        return result
    graph = TS_SCOPE / ".sfci" / "graph.json"
    raw_graph = graph.read_text(encoding="utf-8") if graph.exists() else ""
    result["recordedTests"] = outputs.get("total-tests")

    cases = [
        ("clean-comment-only", "TS index route comment-only edit; expect green and skip > 0%", TS_SCOPE / "src/routes/index.tsx", "function Home() {", "// sfci replay clean comment\nfunction Home() {"),
        ("planted-ui-route", "TS index heading Welcome Home -> Welcome Broken", TS_SCOPE / "src/routes/index.tsx", "Welcome Home!", "Welcome Broken!"),
        ("planted-shared-layout", "TS shared _layout text I'm a layout -> I'm a broken layout", TS_SCOPE / "src/routes/_layout.tsx", "I'm a layout", "I'm a broken layout"),
        ("planted-html-external", "TS public/external.html Hello World -> Broken External Page", TS_SCOPE / "public/external.html", "Hello World", "Broken External Page"),
        ("planted-css-hide-h1", "TS styles.css hides h1 elements, breaking history-blocking visibility assertions", TS_SCOPE / "src/styles.css", "html {", "h1 { display: none !important; }\nhtml {"),
    ]
    for name, desc, path, old, new in cases:
        print(f"=== TS case {name} ===")
        editor.apply(path, old, new)
        try:
            _grc, gt_failed, gt_dur = run_ts_gt()
            with tempfile.NamedTemporaryFile(prefix="sfci-e2e-tssel-", suffix=".json", delete=False) as tf:
                pw_json = Path(tf.name)
            pw_json.unlink(missing_ok=True)
            src, outputs, out, sel_dur, _sum = run_action_entry("select", "playwright", TS_SCOPE, ts_env(pw_json))
            sel_failed, _exec = parse_pw_report(pw_json, TS_SCOPE)
            pw_json.unlink(missing_ok=True)
            escapes = sorted(gt_failed - sel_failed)
            case = {
                "name": name, "description": desc, "file": str(path.relative_to(TS_SCOPE)),
                "groundTruthFailed": sorted(gt_failed), "sfciFailed": sorted(sel_failed),
                "escapes": escapes, "escapeCount": len(escapes),
                "groundTruthSeconds": round(gt_dur, 2), "sfciSeconds": round(sel_dur, 2),
                "outputs": outputs,
            }
            result["cases"].append(case)
            print(f"gt={len(gt_failed)} sel={len(sel_failed)} escapes={len(escapes)} skip={outputs.get('skip-pct')} sfci_rc={src}")
            if src != 0 and not sel_failed:
                case["sfciTail"] = out[-2500:]
        finally:
            editor.restore_all()
    result["rawGraph"] = raw_graph[:0]
    return result


def py_env(junit: Path) -> dict[str, str]:
    # SFCI_DISABLE_STRACE=1: strace over the browser/server subprocess tree
    # measured 3.3x to 9.8x record overhead on this suite; audit-hook tracing
    # records in 17.9s vs a 25.1s plain baseline. App files read only by the
    # uvicorn subprocess stay unmapped, so selection soundly runs all tests.
    return {
        "SFCI_INPUT_PYTHON_BIN": PY_VENV_PY,
        "SFCI_INPUT_PYTEST_ARGS": PY_TESTDIR,
        "SFCI_DISABLE_STRACE": "1",
        "PYTEST_ADDOPTS": f"--junitxml={junit} -o addopts= -o filterwarnings=",
    }


def run_py_gt() -> tuple[set[str], int, float]:
    with tempfile.NamedTemporaryFile(prefix="sfci-e2e-pygt-", suffix=".xml", delete=False) as tf:
        junit = Path(tf.name)
    junit.unlink(missing_ok=True)
    rc, _out, dur = run_cmd([PY_VENV_PY, "-m", "pytest", f"--junitxml={junit}", "-o", "addopts=", "-o", "filterwarnings=", PY_TESTDIR], PY_REPLAY_ROOT, clean_env(), timeout=900)
    failed, total = parse_junit_failed(junit)
    junit.unlink(missing_ok=True)
    return failed, total, dur


def ensure_py_export() -> str:
    if not (PY_REPLAY_ROOT / "tests/playwright/shiny/outputs/test_output_text.py").exists():
        PY_REPLAY_ROOT.mkdir(parents=True, exist_ok=True)
        with subprocess.Popen(["git", "-C", str(PY_ROOT), "archive", "HEAD"], stdout=subprocess.PIPE) as proc:
            with subprocess.Popen(["tar", "-x", "-C", str(PY_REPLAY_ROOT)], stdin=proc.stdout):
                proc.wait()
                if proc.returncode != 0:
                    raise RuntimeError(f"git archive failed with {proc.returncode}")
    if not (PY_REPLAY_ROOT / ".git").exists():
        (PY_REPLAY_ROOT / ".gitignore").write_text(".sfci/\n__pycache__/\n.pytest_cache/\n")
        for cmd in (
            ["git", "-C", str(PY_REPLAY_ROOT), "init", "-q"],
            ["git", "-C", str(PY_REPLAY_ROOT), "config", "user.email", "bench@example.com"],
            ["git", "-C", str(PY_REPLAY_ROOT), "config", "user.name", "sfci-bench"],
            ["git", "-C", str(PY_REPLAY_ROOT), "add", "-A"],
            ["git", "-C", str(PY_REPLAY_ROOT), "commit", "-qm", "bench export"],
        ):
            subprocess.run(cmd, check=True, capture_output=True, text=True)
    head = subprocess.run(["git", "-C", str(PY_REPLAY_ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    return head.stdout.strip()


def run_py_cases() -> dict:
    source_commit = ensure_py_export()
    editor = Editor()
    app_core = PY_REPLAY_ROOT / "shiny/api-examples/output_text/app-core.py"
    result: dict = {"repo": "posit-dev/py-shiny", "sourceCommit": source_commit, "scope": PY_TESTDIR, "language": "python+playwright", "cases": []}
    print("=== Python clean baseline (ground truth) ===")
    run_py_gt()  # warm-up: first-ever run pays browser/profile/cache costs
    gt_failed, total, gt_dur = run_py_gt()
    assert not gt_failed, f"clean Python baseline must pass, failed: {sorted(gt_failed)[:5]}"
    result["baselineFullSeconds"] = round(gt_dur, 2)
    result["baselineTests"] = total
    print(f"baseline full: {total} tests in {gt_dur:.1f}s")

    print("=== Python record via action-entry ===")
    with tempfile.NamedTemporaryFile(prefix="sfci-e2e-pyrec-", suffix=".xml", delete=False) as tf:
        junit = Path(tf.name)
    junit.unlink(missing_ok=True)
    rc, outputs, out, record_dur, _sum = run_action_entry("record", "python", PY_REPLAY_ROOT, py_env(junit))
    result["recordSeconds"] = round(record_dur, 2)
    result["recordOutputs"] = outputs
    result["recordOverhead"] = round(record_dur / gt_dur, 3) if gt_dur else None
    print(f"record rc={rc} {record_dur:.1f}s overhead={result['recordOverhead']} outputs={outputs}")
    if rc != 0:
        result["recordTail"] = out[-3000:]
        return result

    cases = [
        ("clean-comment-only", "Python comment-only edit in unrelated express example file unused by the core outputs suite; expect green and skip > 0%", PY_REPLAY_ROOT / "shiny/api-examples/output_text/app-express.py", "from shiny.express import input, output_args, render, ui", "# sfci replay clean comment\nfrom shiny.express import input, output_args, render, ui"),
        ("planted-ui-output-id", "Python app UI edit renames output_text id text -> text_broken", app_core, 'ui.output_text("text")', 'ui.output_text("text_broken")'),
        ("planted-backend-text", "Python app backend edit breaks render.text return value", app_core, "    @render.text\n    def text():\n        return input.txt()", "    @render.text\n    def text():\n        return 'BROKEN-VALUE'"),
        ("planted-backend-code", "Python app backend edit breaks render.code verb return value", app_core, "    @render.code\n    def verb():\n        return input.txt()", "    @render.code\n    def verb():\n        return 'BROKEN-CODE'"),
    ]
    for name, desc, path, old, new in cases:
        print(f"=== Python case {name} ===")
        editor.apply(path, old, new)
        try:
            gt_failed, _total, gt_dur = run_py_gt()
            with tempfile.NamedTemporaryFile(prefix="sfci-e2e-pysel-", suffix=".xml", delete=False) as tf:
                junit = Path(tf.name)
            junit.unlink(missing_ok=True)
            src, outputs, out, sel_dur, _sum = run_action_entry("select", "python", PY_REPLAY_ROOT, py_env(junit))
            sel_failed, _t = parse_junit_failed(junit)
            junit.unlink(missing_ok=True)
            escapes = sorted(gt_failed - sel_failed)
            case = {
                "name": name, "description": desc, "file": str(path),
                "groundTruthFailed": sorted(gt_failed), "sfciFailed": sorted(sel_failed),
                "escapes": escapes, "escapeCount": len(escapes),
                "groundTruthSeconds": round(gt_dur, 2), "sfciSeconds": round(sel_dur, 2),
                "outputs": outputs,
            }
            result["cases"].append(case)
            print(f"gt={len(gt_failed)} sel={len(sel_failed)} escapes={len(escapes)} skip={outputs.get('skip-pct')} sfci_rc={src}")
            if src != 0 and not sel_failed:
                case["sfciTail"] = out[-2500:]
        finally:
            editor.restore_all()
    return result


def main() -> int:
    only = "all"
    if "--only" in sys.argv:
        only = sys.argv[sys.argv.index("--only") + 1]
    payload: dict = {"schema": "sfci-playwright-e2e-replay/v1", "honestNote": "Local replay checkouts under /tmp/sfci-oss-work; fail-open selections (full-suite runs) still contain ground truth but report 0% skip and are not counted as skips."}
    existing = Path(__file__).resolve().parent / "e2e-results.json"
    if existing.exists():
        try:
            prior = json.loads(existing.read_text(encoding="utf-8"))
            for key in ("typescript", "python"):
                if key in prior and key not in payload:
                    payload[key] = prior[key]
        except Exception:
            pass
    if only in ("all", "ts"):
        payload["typescript"] = run_ts_cases()
    if only in ("all", "py"):
        payload["python"] = run_py_cases()
    out_dir = Path(__file__).resolve().parent
    raw_path = out_dir / "e2e-results.json"
    raw_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    results_path = out_dir / "results.json"
    merged: dict = {}
    if results_path.exists():
        try:
            merged = json.loads(results_path.read_text(encoding="utf-8"))
        except Exception:
            merged = {}
    merged["playwrightE2eReplays"] = payload
    results_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {raw_path} and merged into {results_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
