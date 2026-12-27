#!/usr/bin/env python3
"""
sfci Real Historical MIT OSS Commit Replay & Empirical Recall Benchmark.

Replays genuine historical bug-fix commits across the 8 strictly MIT-licensed public
repositories in `REPO_SPECS` (`pingdotgg/t3code`, `honojs/hono`, `vueuse/vueuse`,
`fastapi/fastapi`, `fastapi/typer`, `psf/black`, `ratatui/ratatui`, and
`pytest-dev/pytest`) through the REAL `src/action-entry.ts` pipeline (including fast
git+fs reconciliation, AST hashing, selection, and whole-file execution without `-t`).
Checkouts live under `WORK_BASE` (the `SFCI_OSS_WORK` environment variable, default
`/tmp/sfci-oss-work`); clone and install each repository there before replaying.

For every real historical commit C that touched production code:
  1. Records baseline sfci dependency graph at HEAD via `src/action-entry.ts` (`mode=record`)
  2. Applies the exact historical reverse patch `git diff C C~1 -- <prod_files>`
  3. Runs ground-truth full test suite (skips if 0 tests fail -> zero vacuous cases)
  4. Runs `src/action-entry.ts` (`mode=select`), measuring real wall-clock time and skip %
  5. Verifies 100.0% reproduction of ground-truth failures
  6. Writes `REPORT.md` and `results.json` with aggregate + per-repo median speedups

Selection filtering: commits whose reverse patch produces 0 ground-truth failures are
skipped (non-vacuous filter). Commits whose ground-truth run collects fewer than 80%
of the recorded tests are skipped as ground-truth collection collapses on runtime
assertion failures; each skip is logged and counted in `REPORT.md`. `fastapi/fastapi`
excludes `tests/test_tutorial`, `tests/test_telemetry`, `tests/test_prepare_release.py`,
`tests/test_dependency_concurrency.py`,
`tests/test_dependency_concurrency_annotations.py`, and `tests/test_fastapi_cli.py`. `vueuse/vueuse` runs only the `unit` and `server`
Vitest projects; the `browser` (Playwright) and `exports` projects are excluded.
`fastapi/typer` excludes `tests/test_tutorial` (subprocess-per-example tests
that exceed the replay record timeout and fail under the sfci runner on clean
HEAD). `fastapi/typer` is the canonical name for the repository formerly
reachable as `tiangolo/typer` (GitHub redirects the old name to the new one).
The `ratatui/ratatui` rows in this corpus are compile-error replays, not runtime
test-assertion failures.

Parallel runs: replay repositories separately to per-repo results files (for example
`--repos honojs/hono --results /tmp/hono.json`), then merge them in `REPO_SPECS` order
and regenerate the report with `--merge-results <path1> <path2> ...`, or regenerate
`REPORT.md` from an existing results file with `--write-report-only`. Per-repo files
may be a plain list of rows or an object with `rows` and `skippedCollapses` keys.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SFCI_ROOT = Path(__file__).resolve().parents[2]
ACTION_ENTRY = SFCI_ROOT / "src" / "action-entry.ts"
DEFAULT_RESULTS = Path(__file__).resolve().parent / "results.json"
DEFAULT_REPORT = Path(__file__).resolve().parent / "REPORT.md"
WORK_BASE = Path(os.environ.get("SFCI_OSS_WORK", "/tmp/sfci-oss-work"))
BENCH_HMAC_KEY = "sfci-oss-replay-hmac-key"

REPO_SPECS: list[dict[str, Any]] = [
    {
        "repo": "pingdotgg/t3code",
        "label": "pingdotgg/t3code (packages/shared)",
        "checkout": WORK_BASE / "pingdotgg__t3code",
        "scope_rel": "packages/shared",
        "lang": "vitest",
        "vitest_config": "../../vite.config.ts",
        "prod_prefix": "packages/shared/src/",
        "prod_ext": (".ts", ".tsx", ".mts", ".js", ".mjs"),
        "exclude_re": r"(?:\.test\.|\.spec\.|__tests__|__snapshots__)",
        "gt_cmd_fn": lambda scope: [str(scope / "node_modules/.bin/vp"), "test", "run", "--config", "../../vite.config.ts", "--dir", "."],
        "max_commits": 16,
    },
    {
        "repo": "honojs/hono",
        "label": "honojs/hono (main src suite)",
        "checkout": WORK_BASE / "honojs__hono",
        "scope_rel": ".",
        "lang": "vitest",
        "vitest_config": "",
        "vitest_args": "--project main --coverage.enabled=false src/",
        "prod_prefix": "src/",
        "prod_ext": (".ts", ".tsx", ".mts", ".js", ".mjs"),
        "exclude_re": r"(?:\.test\.|\.spec\.|__tests__|__snapshots__)",
        "gt_cmd_fn": lambda scope: [str(scope / "node_modules/.bin/vp"), "test", "run", "--project", "main", "--coverage.enabled=false", "src/"],
        "max_commits": 16,
    },
    {
        "repo": "vueuse/vueuse",
        "label": "vueuse/vueuse (packages suite)",
        "checkout": WORK_BASE / "vueuse__vueuse",
        "scope_rel": ".",
        "lang": "vitest",
        # Wrapper widens server.fs.allow so the sfci setup file can load
        # under vueuse's jsdom unit project (see vueuse.vitest.config.mjs).
        "vitest_config": str(Path(__file__).resolve().parent / "vueuse.vitest.config.mjs"),
        # Only the unit and server projects run headlessly; the browser
        # (Playwright chromium/webkit) and exports projects are excluded.
        "vitest_args": "--project unit --project server",
        "prod_prefix": "packages/",
        "prod_ext": (".ts", ".tsx", ".mts", ".js", ".mjs"),
        "exclude_re": r"(?:\.test\.|\.spec\.|__tests__|__snapshots__)",
        "gt_cmd_fn": lambda scope: [str(scope / "node_modules/.bin/vitest"), "run", "--project", "unit", "--project", "server"],
        "max_commits": 12,
    },
    {
        "repo": "fastapi/fastapi",
        "label": "fastapi/fastapi (core suite)",
        "checkout": WORK_BASE / "fastapi__fastapi",
        "scope_rel": ".",
        "lang": "python",
        "python_bin_rel": ".venv/bin/python",
        # fastapi excludes tutorial, telemetry, prepare_release, dependency_concurrency,
        # dependency_concurrency_annotations, and fastapi_cli tests from the core suite.
        "pytest_args": "-o addopts= -W default tests --ignore=tests/test_tutorial --ignore=tests/test_telemetry --ignore=tests/test_prepare_release.py --ignore=tests/test_dependency_concurrency.py --ignore=tests/test_dependency_concurrency_annotations.py --ignore=tests/test_fastapi_cli.py -q --tb=no",
        "prod_prefix": "fastapi/",
        "prod_ext": (".py",),
        "exclude_re": r"^tests/",
        "max_commits": 12,
    },
    {
        "repo": "fastapi/typer",
        "label": "fastapi/typer (core suite)",
        "checkout": WORK_BASE / "fastapi__typer",
        "scope_rel": ".",
        "lang": "python",
        "python_bin_rel": ".venv/bin/python",
        # tests/test_tutorial spawns a subprocess per example (the full
        # suite needs ~525s under the sfci Python runner, past the replay
        # record timeout, and its email/index examples fail under that
        # runner on clean HEAD), so it is excluded from the core suite.
        "pytest_args": "tests --ignore=tests/test_tutorial -q --tb=no",
        "prod_prefix": "typer/",
        "prod_ext": (".py",),
        "exclude_re": r"^tests/",
        "max_commits": 10,
    },
    {
        "repo": "psf/black",
        "label": "psf/black (format + cli suite)",
        "checkout": WORK_BASE / "psf__black",
        "scope_rel": ".",
        "lang": "python",
        "python_bin_rel": ".venv/bin/python",
        "pytest_args": "tests/test_format.py tests/test_black.py -q --tb=no",
        "prod_prefix": "src/black/",
        "prod_ext": (".py",),
        "exclude_re": r"^tests/",
        "max_commits": 10,
    },
    {
        "repo": "ratatui/ratatui",
        "label": "ratatui/ratatui (Rust workspace)",
        "checkout": WORK_BASE / "ratatui__ratatui",
        "scope_rel": ".",
        "lang": "rust",
        "prod_prefix": ".",
        "prod_ext": (".rs",),
        "exclude_re": r"^(?!ratatui(?:-[^/]+)?/src/)|/tests/|/benches/",
        "max_commits": 8,
    },
    {
        "repo": "pytest-dev/pytest",
        "label": "pytest-dev/pytest (core suite)",
        "checkout": WORK_BASE / "pytest-dev__pytest",
        "scope_rel": ".",
        "lang": "python",
        "python_bin_rel": ".venv/bin/python",
        "pytest_args": "testing/test_assertrewrite.py testing/test_collection.py testing/test_config.py testing/test_nodes.py testing/test_parseopt.py -q --tb=no",
        "prod_prefix": "src/_pytest/",
        "prod_ext": (".py",),
        "exclude_re": r"^testing/",
        "max_commits": 6,
    },
]


def run_cmd(
    cmd: list[str], cwd: Path, env: dict[str, str] | None = None, timeout: int = 180
) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr, round(time.perf_counter() - t0, 3)
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT", round(time.perf_counter() - t0, 3)


def parse_vitest_json_failed(json_path: Path, cwd: Path) -> tuple[int, list[str]]:
    if not json_path.exists():
        return 0, []
    raw_json = json_path.read_text(encoding="utf-8")
    idx = raw_json.find("{")
    if idx == -1:
        return 0, []
    try:
        report = json.loads(raw_json[idx:])
    except json.JSONDecodeError:
        return 0, ["<parse-error>"]
    total = int(report.get("numTotalTests", 0))
    failed: list[str] = []
    for fr in report.get("testResults", []):
        raw = fr.get("name", "")
        try:
            rel = str(Path(raw).resolve().relative_to(cwd.resolve())).replace("\\", "/")
        except ValueError:
            rel = raw
        assertions = fr.get("assertionResults") or []
        any_ar_failed = False
        for ar in assertions:
            if ar.get("status") == "failed":
                any_ar_failed = True
                anc = ar.get("ancestorTitles") or []
                title = ar.get("title", "")
                full = " > ".join([*anc, title]) if anc else title
                failed.append(f"{rel}::{full}")
        if fr.get("status") == "failed" and not any_ar_failed:
            failed.append(f"{rel}::<suite-error>")
    return total, sorted(set(failed))


def parse_junit(junit_path: Path) -> tuple[int, list[str]]:
    """Return (total collected tests, failing test IDs) from a pytest JUnit XML report."""
    if not junit_path.exists():
        return 0, []
    try:
        root = ET.parse(junit_path).getroot()
    except ET.ParseError:
        return 0, ["<junit-parse-error>"]
    total = 0
    for suite in root.iter("testsuite"):
        try:
            total += int(suite.attrib.get("tests", 0))
        except ValueError:
            continue
    failed: list[str] = []
    testcase_count = 0
    for tc in root.iter("testcase"):
        testcase_count += 1
        if tc.find("failure") is not None or tc.find("error") is not None:
            cls = tc.attrib.get("classname", "")
            name = tc.attrib.get("name", "")
            failed.append(f"{cls}::{name}" if cls else name)
    if total == 0:
        total = testcase_count
    return total, sorted(set(failed))


def parse_cargo_output(output: str) -> tuple[int, list[str]]:
    """Return (total executed tests, failing test names) from `cargo test` output."""
    total = 0
    failed: list[str] = []
    for m in re.finditer(r"^test\s+(.+?)\s+\.\.\.\s+(ok|FAILED)$", output, re.MULTILINE):
        total += 1
        if m.group(2) == "FAILED":
            failed.append(m.group(1).strip())
    if not failed and ("error[E" in output or "could not compile" in output):
        failed.append("<compile-error>")
    return total, sorted(set(failed))


def parse_cargo_failed(output: str) -> list[str]:
    return parse_cargo_output(output)[1]


def run_action_entry(
    *,
    mode: str,
    language: str,
    scope: Path,
    graph_path: str,
    vitest_config: str = "",
    vitest_args: str = "",
    python_bin: str = "",
    pytest_args: str = "",
    disable_strace: bool = False,
) -> tuple[int, dict[str, str], str, float, list[str]]:
    with tempfile.NamedTemporaryFile(prefix="sfci-replay-out-", suffix=".txt", delete=False) as tf:
        gh_out = Path(tf.name)
    with tempfile.NamedTemporaryFile(prefix="sfci-replay-vjson-", suffix=".json", delete=False) as jf:
        vjson_out = Path(jf.name)
    with tempfile.NamedTemporaryFile(prefix="sfci-replay-junit-", suffix=".xml", delete=False) as xf:
        junit_out = Path(xf.name)
    vjson_out.unlink(missing_ok=True)
    junit_out.unlink(missing_ok=True)
    try:
        env = dict(os.environ)
        env["SFCI_INPUT_MODE"] = mode
        env["SFCI_INPUT_LANGUAGE"] = language
        env["SFCI_INPUT_SCOPE"] = str(scope)
        env["SFCI_INPUT_GRAPH_PATH"] = graph_path
        env["SFCI_HMAC_KEY"] = BENCH_HMAC_KEY
        env["GITHUB_OUTPUT"] = str(gh_out)
        env["SFCI_VITEST_JSON_OUT"] = str(vjson_out)
        if language == "python":
            prev_addopts = env.get("PYTEST_ADDOPTS", "").strip()
            env["PYTEST_ADDOPTS"] = f"{prev_addopts} --junitxml={junit_out}".strip()
        if disable_strace:
            env["SFCI_DISABLE_STRACE"] = "1"
        else:
            env.pop("SFCI_DISABLE_STRACE", None)
        if vitest_config:
            env["SFCI_INPUT_VITEST_CONFIG"] = vitest_config
        if vitest_args:
            env["SFCI_INPUT_VITEST_ARGS"] = vitest_args
        if python_bin:
            env["SFCI_INPUT_PYTHON_BIN"] = python_bin
        if pytest_args:
            env["SFCI_INPUT_PYTEST_ARGS"] = pytest_args
        rc, out, err, dur = run_cmd(
            ["node", str(ACTION_ENTRY)],
            SFCI_ROOT,
            env=env,
            timeout=360 if mode == "record" else 180,
        )
        outputs: dict[str, str] = {}
        if gh_out.exists():
            for line in gh_out.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    outputs[k.strip()] = v.strip()
        if language == "python":
            _, failed_ids = parse_junit(junit_out)
        elif language == "rust":
            failed_ids = parse_cargo_failed(out + "\n" + err)
        else:
            _, failed_ids = parse_vitest_json_failed(vjson_out, scope)
        return rc, outputs, out + "\n" + err, dur, failed_ids
    finally:
        gh_out.unlink(missing_ok=True)
        vjson_out.unlink(missing_ok=True)
        junit_out.unlink(missing_ok=True)


def run_cargo_gt(cwd: Path) -> tuple[int, list[str], int, float]:
    rc, out, err, dur = run_cmd(["cargo", "test", "--no-fail-fast"], cwd, timeout=240)
    total, failed = parse_cargo_output(out + "\n" + err)
    return rc, failed, total, dur


def run_pytest_gt(py_bin: str, pytest_args: str, cwd: Path) -> tuple[int, list[str], int, float]:
    with tempfile.NamedTemporaryFile(prefix="sfci-gt-junit-", suffix=".xml", delete=False) as xf:
        junit_out = Path(xf.name)
    junit_out.unlink(missing_ok=True)
    try:
        rc, _, _, dur = run_cmd(
            [py_bin, "-m", "pytest", f"--junitxml={junit_out}", *pytest_args.split()],
            cwd,
        )
        total, failed = parse_junit(junit_out)
        return rc, failed, total, dur
    finally:
        junit_out.unlink(missing_ok=True)


def run_vitest_gt(cmd: list[str], cwd: Path) -> tuple[bool, int, list[str], float]:
    with tempfile.NamedTemporaryFile(prefix="sfci-replay-vgt-", suffix=".json", delete=False) as tf:
        out_file = Path(tf.name)
    out_file.unlink(missing_ok=True)
    try:
        rc, stdout, _, dur_s = run_cmd([*cmd, "--reporter=json", f"--outputFile={out_file}"], cwd)
        raw_json = out_file.read_text(encoding="utf-8") if out_file.exists() else stdout
    finally:
        out_file.unlink(missing_ok=True)
    idx = raw_json.find("{")
    if idx == -1:
        return rc == 0, 0, [], dur_s
    try:
        report = json.loads(raw_json[idx:])
    except json.JSONDecodeError:
        return rc == 0, 0, ["<parse-error>"], dur_s
    total = int(report.get("numTotalTests", 0))
    failed: list[str] = []
    for fr in report.get("testResults", []):
        raw = fr.get("name", "")
        try:
            rel = str(Path(raw).resolve().relative_to(cwd.resolve())).replace("\\", "/")
        except ValueError:
            rel = raw
        assertions = fr.get("assertionResults") or []
        any_ar_failed = False
        for ar in assertions:
            if ar.get("status") == "failed":
                any_ar_failed = True
                anc = ar.get("ancestorTitles") or []
                title = ar.get("title", "")
                full = " > ".join([*anc, title]) if anc else title
                failed.append(f"{rel}::{full}")
        if fr.get("status") == "failed" and not any_ar_failed:
            failed.append(f"{rel}::<suite-error>")
    return bool(report.get("success")) and rc == 0, total, sorted(set(failed)), dur_s


def find_candidate_commits(spec: dict[str, Any], limit: int = 120) -> list[tuple[str, str, list[str]]]:
    checkout: Path = spec["checkout"]
    exclude = re.compile(spec["exclude_re"])
    rc, out, _, _ = run_cmd(
        ["git", "log", "--no-merges", f"-n{limit}", "--format=%H\t%s", "--", spec["prod_prefix"]],
        checkout,
    )
    if rc != 0:
        return []
    candidates: list[tuple[str, str, list[str]]] = []
    for line in out.splitlines():
        if "\t" not in line:
            continue
        sha, subject = line.split("\t", 1)
        rc_f, files_out, _, _ = run_cmd(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha, "--", spec["prod_prefix"]],
            checkout,
        )
        if rc_f != 0:
            continue
        prod_files = [
            f.strip()
            for f in files_out.splitlines()
            if f.strip().endswith(spec["prod_ext"]) and not exclude.search(f.strip())
        ]
        if 1 <= len(prod_files) <= 4:
            candidates.append((sha, subject.strip(), prod_files))
    return candidates


def replay_repo(
    spec: dict[str, Any], skip_shas: set[str] | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    checkout: Path = spec["checkout"]
    if not (checkout / ".git").exists():
        print(f"Skipping {spec['repo']}: checkout not found at {checkout}")
        return [], []

    scope = (checkout / spec["scope_rel"]).resolve()
    subprocess.check_call(["git", "checkout", "--", "."], cwd=str(checkout))
    subprocess.check_call(["git", "clean", "-fd", "-e", ".venv", "-e", "node_modules", "-e", "target"], cwd=str(checkout))

    graph_path = ".sfci/graph.json"
    (scope / graph_path).unlink(missing_ok=True)

    py_bin = os.path.abspath(str(checkout / spec["python_bin_rel"])) if spec["lang"] == "python" else ""
    vitest_cfg = spec.get("vitest_config", "")
    vitest_args = spec.get("vitest_args", "")
    pytest_args = spec.get("pytest_args", "")

    print(f"\n=== Recording baseline for {spec['label']} via action-entry.ts ===")
    rc_rec, rec_out, rec_logs, rec_s, _ = run_action_entry(
        mode="record",
        language=spec["lang"],
        scope=scope,
        graph_path=graph_path,
        vitest_config=vitest_cfg,
        vitest_args=vitest_args,
        python_bin=py_bin,
        pytest_args=pytest_args,
    )
    if rc_rec != 0 or not (scope / graph_path).exists():
        print(f"Record failed for {spec['repo']} (rc={rc_rec}): {rec_logs[-400:]}")
        return [], []

    total_recorded = int(rec_out.get("total-tests") or 0)
    print(f"Recorded {total_recorded} tests in {rec_s:.2f}s")

    candidates = find_candidate_commits(spec, limit=150)
    print(f"Scanning {len(candidates)} real historical commits for non-vacuous test failures...")

    rows: list[dict[str, Any]] = []
    skipped_collapses: list[dict[str, Any]] = []
    max_commits = spec["max_commits"]

    for sha, subject, prod_files in candidates:
        if len(rows) >= max_commits:
            break
        if skip_shas and sha[:10] in skip_shas:
            continue
        subprocess.check_call(["git", "checkout", "--", "."], cwd=str(checkout))
        subprocess.check_call(["git", "clean", "-fd", "-e", ".venv", "-e", "node_modules", "-e", "target", "-e", ".sfci"], cwd=str(checkout))

        # Produce exact historical reverse diff for production files of commit `sha`
        rc_d, patch_text, _, _ = run_cmd(
            ["git", "diff", sha, f"{sha}~1", "--", *prod_files],
            checkout,
        )
        if rc_d != 0 or not patch_text.strip():
            continue

        proc_apply = subprocess.run(
            ["git", "apply", "--check"],
            input=patch_text,
            cwd=str(checkout),
            capture_output=True,
            text=True,
        )
        if proc_apply.returncode != 0:
            continue
        subprocess.run(
            ["git", "apply"],
            input=patch_text,
            cwd=str(checkout),
            check=True,
            capture_output=True,
            text=True,
        )

        # Ground truth full suite run
        if spec["lang"] == "vitest":
            gt_ok, gt_total_tests, gt_failed, full_s = run_vitest_gt(spec["gt_cmd_fn"](scope), scope)
            if gt_ok or not gt_failed or "<parse-error>" in gt_failed:
                # Non-vacuous filter: skip commits whose reverse patch produces 0 failures.
                continue
        elif spec["lang"] == "rust":
            gt_rc, gt_failed, gt_total_tests, full_s = run_cargo_gt(scope)
            if gt_rc == 0 or gt_rc == 124 or not gt_failed:
                # Non-vacuous filter: skip commits whose reverse patch produces 0 failures.
                continue
        else:
            gt_rc, gt_failed, gt_total_tests, full_s = run_pytest_gt(py_bin, pytest_args, scope)
            if gt_rc == 0 or gt_rc == 124 or not gt_failed or "<junit-parse-error>" in gt_failed:
                # Non-vacuous filter: skip commits whose reverse patch produces 0 failures.
                continue

        failure_kind = (
            "compile-error"
            if spec["lang"] == "rust" and "<compile-error>" in gt_failed
            else "runtime"
        )
        # Ground-truth collection collapse guard (runtime assertion failures only):
        # a reverse patch that breaks collection of most of the suite does not produce
        # a trustworthy failing-ID set, so the commit is skipped, logged, and counted.
        # Compile-error replays legitimately execute few or no tests and are exempt.
        if (
            failure_kind == "runtime"
            and total_recorded > 0
            and gt_total_tests < 0.8 * total_recorded
        ):
            reason = (
                f"ground-truth collected {gt_total_tests} tests, below 80% of "
                f"{total_recorded} recorded tests on a runtime assertion failure"
            )
            print(f"[SKIP-COLLAPSE] {spec['repo']} {sha[:8]} | {reason} | {subject[:50]}")
            skipped_collapses.append(
                {
                    "repo": spec["label"],
                    "githubRepo": spec["repo"],
                    "commitSha": sha[:10],
                    "commitUrl": f"https://github.com/{spec['repo']}/commit/{sha}",
                    "subject": subject[:80],
                    "gtTotalTests": gt_total_tests,
                    "totalRecorded": total_recorded,
                    "reason": reason,
                }
            )
            continue

        # Run real action-entry.ts select + execution
        rc_sel, sel_out, sel_logs, sfci_s, sel_structured_failed = run_action_entry(
            mode="select",
            language=spec["lang"],
            scope=scope,
            graph_path=graph_path,
            vitest_config=vitest_cfg,
            vitest_args=vitest_args,
            python_bin=py_bin,
            pytest_args=pytest_args,
        )

        if rc_sel == 124:
            # Timeout is never counted as a test failure reproduction
            missed = list(gt_failed)
            recall = 0.0
            reproduced = False
        else:
            # Structured per-test failing-ID containment from JUnit XML (pytest) or JSON (Vitest)
            missed = sorted(set(gt_failed) - set(sel_structured_failed))
            recall = round((len(gt_failed) - len(missed)) / max(len(gt_failed), 1), 4)
            reproduced = rc_sel != 0 and len(sel_structured_failed) > 0 and len(missed) == 0

        sel_total = int(sel_out.get("total-tests") or total_recorded)
        sel_count = int(sel_out.get("selected-tests") or 0)
        skip_pct = float(sel_out.get("skip-pct") or 0.0)
        speedup = round(full_s / max(sfci_s, 0.01), 2)

        row = {
            "repo": spec["label"],
            "githubRepo": spec["repo"],
            "license": "MIT",
            "language": spec["lang"],
            "commitSha": sha[:10],
            "commitUrl": f"https://github.com/{spec['repo']}/commit/{sha}",
            "subject": subject[:80],
            "prodFiles": prod_files,
            "totalTests": sel_total,
            "gtTotalTests": gt_total_tests,
            "failureKind": failure_kind,
            "selectedTests": sel_count,
            "skipPct": skip_pct,
            "gtFailingCount": len(gt_failed),
            "missedCount": len(missed),
            "recall": recall,
            "reproduced": reproduced,
            "fullSeconds": full_s,
            "sfciSeconds": sfci_s,
            "speedup": speedup,
            "recordSeconds": rec_s,
        }
        rows.append(row)
        tag = "PASS" if reproduced else "MISS"
        print(
            f"[{tag}] {spec['repo']:18s} {sha[:8]} | gt_fail={len(gt_failed):2d} | "
            f"sel={sel_count:4d}/{sel_total:4d} (skip {skip_pct:5.1f}%) | "
            f"full={full_s:5.2f}s vs sfci={sfci_s:5.2f}s ({speedup:5.2f}x) | {subject[:50]}"
        )

    subprocess.check_call(["git", "checkout", "--", "."], cwd=str(checkout))
    subprocess.check_call(["git", "clean", "-fd", "-e", ".venv", "-e", "node_modules", "-e", "target"], cwd=str(checkout))
    return rows, skipped_collapses


def failure_kind_of(row: dict[str, Any]) -> str:
    kind = row.get("failureKind")
    if kind in ("runtime", "compile-error"):
        return kind
    return "compile-error" if row.get("language") == "rust" else "runtime"


LANGUAGE_LABELS = {"vitest": "TypeScript", "python": "Python", "rust": "Rust"}


def write_report(
    rows: list[dict[str, Any]],
    report_path: Path,
    results_path: Path,
    skipped_collapses: list[dict[str, Any]] | None = None,
) -> None:
    # Persist skipped collapses alongside the rows (when the caller tracked
    # them) so --write-report-only can regenerate this report byte-for-byte
    # from the results file alone.
    payload: Any = rows if skipped_collapses is None else {"rows": rows, "skippedCollapses": skipped_collapses}
    results_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    total_gt = sum(r["gtFailingCount"] for r in rows)
    total_missed = sum(r["missedCount"] for r in rows)
    recall_pct = 100.0 if total_gt == 0 else round((total_gt - total_missed) / total_gt * 100.0, 2)
    total_full = sum(r["fullSeconds"] for r in rows)
    total_sfci = sum(r["sfciSeconds"] for r in rows)
    agg_speedup = round(total_full / max(total_sfci, 0.01), 2)
    avg_skip = round(sum(r["skipPct"] for r in rows) / max(len(rows), 1), 1)

    runtime_rows = [r for r in rows if failure_kind_of(r) == "runtime"]
    compile_rows = [r for r in rows if failure_kind_of(r) == "compile-error"]
    runtime_gt = sum(r["gtFailingCount"] for r in runtime_rows)
    runtime_missed = sum(r["missedCount"] for r in runtime_rows)
    compile_gt = sum(r["gtFailingCount"] for r in compile_rows)
    compile_missed = sum(r["missedCount"] for r in compile_rows)

    by_repo: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_repo.setdefault(r["repo"], []).append(r)
    spec_order = {spec["repo"]: idx for idx, spec in enumerate(REPO_SPECS)}
    ordered_repo_labels = sorted(
        by_repo,
        key=lambda label: spec_order.get(by_repo[label][0].get("githubRepo", ""), len(spec_order)),
    )

    repo_summary_lines = [
        "| Repo (MIT) | Language | Tests | Replayed Commits | GT Failing IDs | Recall | Avg Skip % | Record (s) | Avg Full (s) | Avg sfci (s) | Median Speedup | Aggregate Speedup |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for repo in ordered_repo_labels:
        group = by_repo[repo]
        r_gt = sum(x["gtFailingCount"] for x in group)
        r_miss = sum(x["missedCount"] for x in group)
        r_rec = 100.0 if r_gt == 0 else round((r_gt - r_miss) / r_gt * 100.0, 2)
        r_skip = round(sum(x["skipPct"] for x in group) / len(group), 1)
        r_rec_s = round(group[0].get("recordSeconds", 0.0), 2)
        test_counts = [int(x.get("totalTests", 0)) for x in group]
        min_tests, max_tests = min(test_counts), max(test_counts)
        r_tests = str(min_tests) if min_tests == max_tests else f"{min_tests} to {max_tests}"
        r_lang = LANGUAGE_LABELS.get(group[0].get("language", ""), group[0].get("language", ""))
        r_avg_full = round(sum(x["fullSeconds"] for x in group) / len(group), 1)
        r_avg_sfci = round(sum(x["sfciSeconds"] for x in group) / len(group), 1)
        r_med = round(statistics.median(x["speedup"] for x in group), 2)
        r_agg = round(sum(x["fullSeconds"] for x in group) / max(sum(x["sfciSeconds"] for x in group), 0.01), 2)
        repo_summary_lines.append(
            f"| {repo} | {r_lang} | {r_tests} | {len(group)} | {r_gt} | {r_rec:.2f}% | {r_skip:.1f}% | "
            f"{r_rec_s:.2f}s | {r_avg_full:.1f}s | {r_avg_sfci:.1f}s | {r_med:.2f}x | {r_agg:.2f}x |"
        )

    skipped_lines: list[str] = []
    if skipped_collapses is not None:
        if len(skipped_collapses) == 0:
            skipped_lines = [
                "",
                "## Skipped Ground-Truth Collection Collapses",
                "",
                "Skipped ground-truth collection collapses: **0** commits in this run. No runtime assertion failure replay collected fewer than 80% of the recorded tests.",
            ]
        else:
            skipped_lines = [
                "",
                "## Skipped Ground-Truth Collection Collapses",
                "",
                f"Skipped ground-truth collection collapses: **{len(skipped_collapses)}** commits were skipped because the ground-truth run collected fewer than 80% of the recorded tests on a runtime assertion failure, so no trustworthy failing-ID set exists for them. Rust compile-error replays are exempt from this guard because a compile failure legitimately executes few or no tests.",
                "",
                "| Repo (MIT) | Commit | Subject | GT Total | Recorded Total | Reason |",
                "| --- | --- | --- | ---: | ---: | --- |",
            ]
            for s in skipped_collapses:
                subj = re.sub(r"[^\x20-\x7e]+", "", s.get("subject", "")).strip().replace("|", "\\|")
                reason = str(s.get("reason", "")).replace("|", "\\|")
                skipped_lines.append(
                    f"| {s['repo']} | [`{s['commitSha']}`]({s['commitUrl']}) | {subj} | "
                    f"{s['gtTotalTests']} | {s['totalRecorded']} | {reason} |"
                )

    compile_note = (
        f"The {len(compile_rows)} `ratatui/ratatui` rows below are compile-error replays. All other rows are runtime test-assertion failures."
        if compile_rows
        else "All rows below are runtime test-assertion failures and this report contains no Rust compile-error replays."
    )

    collapse_note = (
        "Commits whose ground-truth run collects fewer than 80% of the recorded tests are skipped as ground-truth collection collapses on runtime assertion failures and counted in the skipped-collapses section below."
        if skipped_collapses is not None
        else "Commits whose ground-truth run collects fewer than 80% of the recorded tests are skipped as ground-truth collection collapses on runtime assertion failures."
    )

    lines = [
        "# sfci Historical Reverse-Patch MIT OSS Commit Replay Report",
        "",
        "Methodology: Each row replays a genuine historical production-code commit diff in reverse (`git diff C C~1 -- <prod_files>`) against the current passing HEAD of a strictly MIT-licensed public repository, using the real `src/action-entry.ts` pipeline (with Linux `strace --seccomp-bpf` enabled on Python and Rust, Vitest `loadConfigFromFile` and whole-file execution without `-t`, and structured per-test failing-ID containment `gt_failed <= sel_failed` from pytest JUnit XML, Vitest JSON, and Cargo test output). These are reverse-patch commit replays rather than historical CI workflow-run pairs (see `mine.py` for GitHub API CI-pair mining and `SYNTHETIC_MUTATIONS.md` for controlled synthetic mutations).",
        "",
        f"Selection filtering: commits whose reverse patch produces 0 ground-truth failures are skipped, so every reported row is a non-vacuous failure. {collapse_note} `fastapi/fastapi` excludes `tests/test_tutorial`, `tests/test_telemetry`, `tests/test_prepare_release.py`, `tests/test_dependency_concurrency.py`, `tests/test_dependency_concurrency_annotations.py`, and `tests/test_fastapi_cli.py`. `vueuse/vueuse` runs only the `unit` and `server` Vitest projects; the `browser` (Playwright) and `exports` projects are excluded. `fastapi/typer` excludes `tests/test_tutorial`.",
        "",
        f"Replayed **{len(rows)}** historical reverse-patch commits across **{len(ordered_repo_labels)}** MIT repositories.",
        f"Empirical per-test failing-ID recall: **{recall_pct:.2f}%** ({total_gt - total_missed}/{total_gt} ground-truth failing test IDs reproduced; missed={total_missed}).",
        f"Runtime test-assertion failures (TypeScript and Python): **{len(runtime_rows)}** commits, **{runtime_gt - runtime_missed}/{runtime_gt}** ground-truth failing test IDs reproduced (missed={runtime_missed}).",
        f"Rust compile-error replays (`ratatui/ratatui`): **{len(compile_rows)}** commits, **{compile_gt - compile_missed}/{compile_gt}** caught (missed={compile_missed}). These rows are compile-error replays, not runtime test-assertion failures.",
        f"Aggregate wall-clock speedup (`sum(full_s)/sum(sfci_s)`): **{agg_speedup:.2f}x** ({total_full:.2f}s full vs {total_sfci:.2f}s sfci) | Average test skip rate: **{avg_skip:.1f}%**.",
        "",
        "## Per-Repository Summary",
        "",
        *repo_summary_lines,
        *skipped_lines,
        "",
        "## Replayed Historical Commits",
        "",
        compile_note,
        "",
        "| Repo (MIT) | Commit | Subject | Total | Selected | Skip % | GT Failing | Recall | Full (s) | sfci (s) | Speedup |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in rows:
        subj = re.sub(r"[^\x20-\x7e]+", "", r["subject"]).strip().replace("|", "\\|")
        lines.append(
            f"| {r['repo']} | [`{r['commitSha']}`]({r['commitUrl']}) | {subj} | {r['totalTests']} | "
            f"{r['selectedTests']} | {r['skipPct']:.1f}% | {r['gtFailingCount']} | {r['recall'] * 100:.1f}% | "
            f"{r['fullSeconds']:.2f} | {r['sfciSeconds']:.2f} | {r['speedup']:.2f}x |"
        )

    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_results_file(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]] | None]:
    """Load rows (and skipped collapses, when recorded) from a results JSON file.

    Accepts either a plain list of rows or an object with `rows` and
    `skippedCollapses` keys. A plain list yields `None` for skipped collapses
    because the file does not record them.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        return list(data.get("rows", [])), list(data.get("skippedCollapses", []))
    return list(data), None


def replay_exit_code(all_rows: list[dict[str, Any]]) -> int:
    total_missed = sum(r["missedCount"] for r in all_rows)
    all_reproduced = all(r.get("reproduced") for r in all_rows)
    return 0 if (len(all_rows) > 0 and total_missed == 0 and all_reproduced) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay real historical MIT OSS commits through sfci.")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--repos", nargs="*", help="Filter to specific owner/repo names.")
    parser.add_argument("--append", action="store_true", help="Append to existing results.json instead of overwriting.")
    parser.add_argument(
        "--merge-results",
        nargs="*",
        type=Path,
        metavar="PATH",
        help="Merge per-repo results files (in REPO_SPECS order) into --results and regenerate --report instead of replaying.",
    )
    parser.add_argument(
        "--write-report-only",
        action="store_true",
        help="Regenerate --report deterministically from the existing --results file without replaying.",
    )
    args = parser.parse_args()

    if args.merge_results is not None and args.write_report_only:
        parser.error("--merge-results and --write-report-only are mutually exclusive")

    if args.merge_results is not None:
        merged_rows: list[dict[str, Any]] = []
        merged_skipped: list[dict[str, Any]] = []
        for merge_path in args.merge_results:
            file_rows, file_skipped = load_results_file(merge_path)
            merged_rows.extend(file_rows)
            if file_skipped:
                merged_skipped.extend(file_skipped)
        spec_order = {spec["repo"]: idx for idx, spec in enumerate(REPO_SPECS)}
        # Stable sort keeps within-repo order while grouping rows in REPO_SPECS order.
        merged_rows.sort(key=lambda r: spec_order.get(r.get("githubRepo", ""), len(spec_order)))
        write_report(merged_rows, args.report, args.results, skipped_collapses=merged_skipped)
        total_missed = sum(r["missedCount"] for r in merged_rows)
        print(
            f"\nMerged {len(merged_rows)} real historical commit replays into {args.results} "
            f"and regenerated {args.report} (missed={total_missed}, skipped_collapses={len(merged_skipped)})."
        )
        return replay_exit_code(merged_rows)

    if args.write_report_only:
        if not args.results.exists():
            print(f"No results file found at {args.results}; nothing to regenerate a report from.")
            return 1
        existing_rows, existing_skipped = load_results_file(args.results)
        write_report(existing_rows, args.report, args.results, skipped_collapses=existing_skipped)
        total_missed = sum(r["missedCount"] for r in existing_rows)
        print(f"\nRegenerated {args.report} from {args.results} ({len(existing_rows)} rows, missed={total_missed}).")
        return replay_exit_code(existing_rows)

    all_rows: list[dict[str, Any]] = []
    if args.append and args.results.exists():
        all_rows, _ = load_results_file(args.results)

    seen_shas = {r["commitSha"] for r in all_rows}
    specs = [s for s in REPO_SPECS if not args.repos or s["repo"] in args.repos]
    all_skipped: list[dict[str, Any]] = []
    for spec in specs:
        repo_rows, repo_skipped = replay_repo(spec, skip_shas=seen_shas)
        all_rows.extend(repo_rows)
        all_skipped.extend(repo_skipped)

    write_report(all_rows, args.report, args.results, skipped_collapses=all_skipped)
    total_missed = sum(r["missedCount"] for r in all_rows)
    print(
        f"\nWrote {len(all_rows)} real historical commit replays to {args.report} "
        f"(missed={total_missed}, skipped_collapses={len(all_skipped)})."
    )
    return replay_exit_code(all_rows)


if __name__ == "__main__":
    raise SystemExit(main())
