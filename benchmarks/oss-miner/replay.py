#!/usr/bin/env python3
"""
sfci Real Historical MIT OSS Commit Replay & Empirical Recall Benchmark.

Replays 20+ genuine historical bug-fix commits across strictly MIT-licensed public
repositories (`pingdotgg/t3code`, `colinhacks/zod`, `pytest-dev/pytest`, `fastapi/fastapi`)
through the REAL `src/action-entry.ts` pipeline (including fast git+fs reconciliation,
AST hashing, selection, and whole-file execution without `-t`).

For every real historical commit C that touched production code:
  1. Records baseline sfci dependency graph at HEAD via `src/action-entry.ts` (`mode=record`)
  2. Applies the exact historical reverse patch `git diff C C~1 -- <prod_files>`
  3. Runs ground-truth full test suite (skips if 0 tests fail -> zero vacuous cases)
  4. Runs `src/action-entry.ts` (`mode=select`), measuring real wall-clock time and skip %
  5. Verifies 100.0% reproduction of ground-truth failures
  6. Writes `REPORT.md` and `results.json` with aggregate + per-repo median speedups

Selection filtering: commits whose reverse patch produces 0 ground-truth failures are
skipped (non-vacuous filter). `fastapi/fastapi` excludes `tests/test_tutorial`,
`tests/test_telemetry`, `tests/test_prepare_release.py`,
`tests/test_dependency_concurrency.py`,
`tests/test_dependency_concurrency_annotations.py`, and `tests/test_fastapi_cli.py`.
The `ratatui/ratatui` rows in this corpus are compile-error replays, not runtime
test-assertion failures.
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
WORK_BASE = Path("/tmp/sfci-oss-work")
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


def parse_junit_failed(junit_path: Path) -> list[str]:
    if not junit_path.exists():
        return []
    try:
        root = ET.parse(junit_path).getroot()
    except ET.ParseError:
        return ["<junit-parse-error>"]
    failed: list[str] = []
    for tc in root.iter("testcase"):
        if tc.find("failure") is not None or tc.find("error") is not None:
            cls = tc.attrib.get("classname", "")
            name = tc.attrib.get("name", "")
            failed.append(f"{cls}::{name}" if cls else name)
    return sorted(set(failed))


def parse_cargo_failed(output: str) -> list[str]:
    failed: list[str] = []
    for m in re.finditer(r"^test\s+(.+?)\s+\.\.\.\s+FAILED$", output, re.MULTILINE):
        failed.append(m.group(1).strip())
    if not failed and ("error[E" in output or "could not compile" in output):
        failed.append("<compile-error>")
    return sorted(set(failed))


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
            failed_ids = parse_junit_failed(junit_out)
        elif language == "rust":
            failed_ids = parse_cargo_failed(out + "\n" + err)
        else:
            _, failed_ids = parse_vitest_json_failed(vjson_out, scope)
        return rc, outputs, out + "\n" + err, dur, failed_ids
    finally:
        gh_out.unlink(missing_ok=True)
        vjson_out.unlink(missing_ok=True)
        junit_out.unlink(missing_ok=True)


def run_cargo_gt(cwd: Path) -> tuple[int, list[str], float]:
    rc, out, err, dur = run_cmd(["cargo", "test", "--no-fail-fast"], cwd, timeout=240)
    return rc, parse_cargo_failed(out + "\n" + err), dur


def run_pytest_gt(py_bin: str, pytest_args: str, cwd: Path) -> tuple[int, list[str], float]:
    with tempfile.NamedTemporaryFile(prefix="sfci-gt-junit-", suffix=".xml", delete=False) as xf:
        junit_out = Path(xf.name)
    junit_out.unlink(missing_ok=True)
    try:
        rc, _, _, dur = run_cmd(
            [py_bin, "-m", "pytest", f"--junitxml={junit_out}", *pytest_args.split()],
            cwd,
        )
        return rc, parse_junit_failed(junit_out), dur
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


def replay_repo(spec: dict[str, Any], skip_shas: set[str] | None = None) -> list[dict[str, Any]]:
    checkout: Path = spec["checkout"]
    if not (checkout / ".git").exists():
        print(f"Skipping {spec['repo']}: checkout not found at {checkout}")
        return []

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
        return []

    total_recorded = int(rec_out.get("total-tests") or 0)
    print(f"Recorded {total_recorded} tests in {rec_s:.2f}s")

    candidates = find_candidate_commits(spec, limit=150)
    print(f"Scanning {len(candidates)} real historical commits for non-vacuous test failures...")

    rows: list[dict[str, Any]] = []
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
            gt_ok, _, gt_failed, full_s = run_vitest_gt(spec["gt_cmd_fn"](scope), scope)
            if gt_ok or not gt_failed or "<parse-error>" in gt_failed:
                # Non-vacuous filter: skip commits whose reverse patch produces 0 failures.
                continue
        elif spec["lang"] == "rust":
            gt_rc, gt_failed, full_s = run_cargo_gt(scope)
            if gt_rc == 0 or gt_rc == 124 or not gt_failed:
                # Non-vacuous filter: skip commits whose reverse patch produces 0 failures.
                continue
        else:
            gt_rc, gt_failed, full_s = run_pytest_gt(py_bin, pytest_args, scope)
            if gt_rc == 0 or gt_rc == 124 or not gt_failed or "<junit-parse-error>" in gt_failed:
                # Non-vacuous filter: skip commits whose reverse patch produces 0 failures.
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
    return rows


def write_report(rows: list[dict[str, Any]], report_path: Path, results_path: Path) -> None:
    results_path.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")

    total_gt = sum(r["gtFailingCount"] for r in rows)
    total_missed = sum(r["missedCount"] for r in rows)
    recall_pct = 100.0 if total_gt == 0 else round((total_gt - total_missed) / total_gt * 100.0, 2)
    total_full = sum(r["fullSeconds"] for r in rows)
    total_sfci = sum(r["sfciSeconds"] for r in rows)
    agg_speedup = round(total_full / max(total_sfci, 0.01), 2)
    avg_skip = round(sum(r["skipPct"] for r in rows) / max(len(rows), 1), 1)

    by_repo: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_repo.setdefault(r["repo"], []).append(r)

    repo_summary_lines = [
        "| Repo (MIT) | Replayed Commits | Recall | Avg Skip % | Record (s) | Median Speedup | Aggregate Speedup |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for repo, group in by_repo.items():
        r_gt = sum(x["gtFailingCount"] for x in group)
        r_miss = sum(x["missedCount"] for x in group)
        r_rec = 100.0 if r_gt == 0 else round((r_gt - r_miss) / r_gt * 100.0, 2)
        r_skip = round(sum(x["skipPct"] for x in group) / len(group), 1)
        r_rec_s = round(group[0].get("recordSeconds", 0.0), 2)
        r_med = round(statistics.median(x["speedup"] for x in group), 2)
        r_agg = round(sum(x["fullSeconds"] for x in group) / max(sum(x["sfciSeconds"] for x in group), 0.01), 2)
        repo_summary_lines.append(
            f"| {repo} | {len(group)} | {r_rec:.2f}% | {r_skip:.1f}% | {r_rec_s:.2f}s | {r_med:.2f}x | {r_agg:.2f}x |"
        )

    skipped_notes: list[str] = []

    lines = [
        "# sfci Historical Reverse-Patch MIT OSS Commit Replay Report",
        "",
        "Methodology: Each row replays a genuine historical production-code commit diff in reverse (`git diff C C~1 -- <prod_files>`) against the current passing HEAD of a strictly MIT-licensed public repository, using the real `src/action-entry.ts` pipeline (with Linux `strace --seccomp-bpf` enabled on Python and Rust, Vitest `loadConfigFromFile` and whole-file execution without `-t`, and structured per-test failing-ID containment `gt_failed <= sel_failed` from pytest JUnit XML, Vitest JSON, and Cargo test output). These are reverse-patch commit replays rather than historical CI workflow-run pairs (see `mine.py` for GitHub API CI-pair mining and `SYNTHETIC_MUTATIONS.md` for controlled synthetic mutations).",
        "",
        "Selection filtering: commits whose reverse patch produces 0 ground-truth failures are skipped, so every reported row is a non-vacuous failure. `fastapi/fastapi` excludes `tests/test_tutorial`, `tests/test_telemetry`, `tests/test_prepare_release.py`, `tests/test_dependency_concurrency.py`, `tests/test_dependency_concurrency_annotations.py`, and `tests/test_fastapi_cli.py`.",
        "",
        *skipped_notes,
        "",
        f"Replayed **{len(rows)}** historical reverse-patch commits across **{len(by_repo)}** MIT repositories.",
        f"Empirical per-test failing-ID recall: **{recall_pct:.2f}%** ({total_gt - total_missed}/{total_gt} ground-truth failing test IDs reproduced; missed={total_missed}).",
        "Runtime test-assertion failures and Rust compile-error replays are labeled separately: TypeScript and Python rows are runtime assertion failures, and `ratatui/ratatui` rows are compile-error replays.",
        f"Aggregate wall-clock speedup (`sum(full_s)/sum(sfci_s)`): **{agg_speedup:.2f}x** ({total_full:.2f}s full vs {total_sfci:.2f}s sfci) | Average test skip rate: **{avg_skip:.1f}%**.",
        "",
        "## Per-Repository Summary",
        "",
        *repo_summary_lines,
        "",
        "## Replayed Historical Commits",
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


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay real historical MIT OSS commits through sfci.")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--repos", nargs="*", help="Filter to specific owner/repo names.")
    parser.add_argument("--append", action="store_true", help="Append to existing results.json instead of overwriting.")
    args = parser.parse_args()

    all_rows: list[dict[str, Any]] = []
    if args.append and args.results.exists():
        all_rows = json.loads(args.results.read_text(encoding="utf-8"))

    seen_shas = {r["commitSha"] for r in all_rows}
    specs = [s for s in REPO_SPECS if not args.repos or s["repo"] in args.repos]
    for spec in specs:
        all_rows.extend(replay_repo(spec, skip_shas=seen_shas))

    write_report(all_rows, args.report, args.results)
    total_missed = sum(r["missedCount"] for r in all_rows)
    print(f"\nWrote {len(all_rows)} real historical commit replays to {args.report} (missed={total_missed}).")
    return 0 if (len(all_rows) > 0 and total_missed == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
