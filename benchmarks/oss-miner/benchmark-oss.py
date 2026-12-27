#!/usr/bin/env python3
"""
sfci Synthetic Mutation Benchmark (MIT-Licensed Repos Only).

Separated cleanly from real historical OSS commit replays (REPORT.md).
Drives EVERY case through the REAL `src/action-entry.ts` pipeline (including record,
fast git+fs reconciliation, AST hashing, selection, and whole-file execution without `-t`).
Zero hardcoded timings, zero bypassed selection paths.
"""
from __future__ import annotations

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
RESULTS_PATH = Path(__file__).resolve().parent / "synthetic-results.json"
REPORT_PATH = Path(__file__).resolve().parent / "SYNTHETIC_MUTATIONS.md"

T3_REPO = Path("/tmp/sfci-oss-work/pingdotgg__t3code")
T3_PKG = T3_REPO / "packages" / "shared"
PYTEST_REPO = Path("/tmp/sfci-oss-work/pytest-dev__pytest")
PYTEST_ARGS = "testing/test_assertrewrite.py testing/test_collection.py testing/test_config.py testing/test_nodes.py testing/test_parseopt.py -q --tb=no"


def run_cmd(
    cmd: list[str], cwd: Path, env: dict[str, str] | None = None, timeout: int = 180
) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr, round(time.perf_counter() - t0, 3)


def parse_vitest_json_failed(json_path: Path, cwd: Path) -> list[str]:
    if not json_path.exists():
        return []
    raw_json = json_path.read_text(encoding="utf-8")
    idx = raw_json.find("{")
    if idx == -1:
        return []
    try:
        report = json.loads(raw_json[idx:])
    except json.JSONDecodeError:
        return ["<parse-error>"]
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
    return sorted(set(failed))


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


def run_action_entry(
    *,
    mode: str,
    language: str,
    scope: Path,
    graph_path: str,
    vitest_config: str = "",
    python_bin: str = "",
    pytest_args: str = "",
) -> tuple[int, dict[str, str], str, float, list[str]]:
    with tempfile.NamedTemporaryFile(prefix="sfci-bench-out-", suffix=".txt", delete=False) as tf:
        gh_out = Path(tf.name)
    with tempfile.NamedTemporaryFile(prefix="sfci-bench-vjson-", suffix=".json", delete=False) as jf:
        vjson_out = Path(jf.name)
    with tempfile.NamedTemporaryFile(prefix="sfci-bench-junit-", suffix=".xml", delete=False) as xf:
        junit_out = Path(xf.name)
    vjson_out.unlink(missing_ok=True)
    junit_out.unlink(missing_ok=True)
    try:
        env = dict(os.environ)
        env["SFCI_INPUT_MODE"] = mode
        env["SFCI_INPUT_LANGUAGE"] = language
        env["SFCI_INPUT_SCOPE"] = str(scope)
        env["SFCI_INPUT_GRAPH_PATH"] = graph_path
        env["SFCI_HMAC_KEY"] = "sfci-benchmark-hmac-key"
        env["GITHUB_OUTPUT"] = str(gh_out)
        env["SFCI_VITEST_JSON_OUT"] = str(vjson_out)
        if language == "python":
            prev_addopts = env.get("PYTEST_ADDOPTS", "").strip()
            env["PYTEST_ADDOPTS"] = f"{prev_addopts} --junitxml={junit_out}".strip()
        if vitest_config:
            env["SFCI_INPUT_VITEST_CONFIG"] = vitest_config
        if python_bin:
            env["SFCI_INPUT_PYTHON_BIN"] = python_bin
        if pytest_args:
            env["SFCI_INPUT_PYTEST_ARGS"] = pytest_args
        rc, out, err, dur = run_cmd(["node", str(ACTION_ENTRY)], SFCI_ROOT, env=env)
        outputs: dict[str, str] = {}
        if gh_out.exists():
            for line in gh_out.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    outputs[k.strip()] = v.strip()
        failed_ids = (
            parse_junit_failed(junit_out)
            if language == "python"
            else parse_vitest_json_failed(vjson_out, scope)
        )
        return rc, outputs, out + "\n" + err, dur, failed_ids
    finally:
        gh_out.unlink(missing_ok=True)
        vjson_out.unlink(missing_ok=True)
        junit_out.unlink(missing_ok=True)


def run_vitest_gt(cmd: list[str], cwd: Path) -> tuple[bool, int, list[str], float]:
    out_file = Path("/tmp/sfci-vitest-gt.json")
    out_file.unlink(missing_ok=True)
    rc, stdout, _, dur_s = run_cmd([*cmd, "--reporter=json", f"--outputFile={out_file}"], cwd)
    raw_json = out_file.read_text(encoding="utf-8") if out_file.exists() else stdout
    idx = raw_json.find("{")
    if idx == -1:
        return rc == 0, 0, [], dur_s
    report = json.loads(raw_json[idx:])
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


def run_pytest_gt(py_bin: str, pytest_args: str, cwd: Path) -> tuple[int, list[str], float]:
    with tempfile.NamedTemporaryFile(prefix="sfci-bench-gt-junit-", suffix=".xml", delete=False) as xf:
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


def benchmark_t3code() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if not T3_PKG.exists():
        print("Skipping t3code: checkout not found")
        return results

    subprocess.check_call(["git", "checkout", "--", "."], cwd=str(T3_REPO))
    vp_bin = str(T3_PKG / "node_modules" / ".bin" / "vp")
    graph_rel = ".sfci/graph.json"
    (T3_PKG / graph_rel).unlink(missing_ok=True)

    rc_rec, rec_out, rec_logs, rec_s, _ = run_action_entry(
        mode="record",
        language="vitest",
        scope=T3_PKG,
        graph_path=graph_rel,
        vitest_config="../../vite.config.ts",
    )
    assert rc_rec == 0, f"t3code record failed:\n{rec_logs}"
    total_tests = int(rec_out.get("total-tests") or 0)
    print(f"t3code recorded {total_tests} tests in {rec_s:.2f}s via action-entry.ts")

    # Clean baseline full suite wall time
    rc_base, _, _, baseline_full_s = run_cmd(
        [vp_bin, "test", "run", "--config", "../../vite.config.ts", "--dir", "."],
        T3_PKG,
    )
    assert rc_base == 0, "t3code baseline failed"

    cases = [
        ("comment-only edit (cliRelease.ts)", False, "src/cliRelease.ts", 'if (platform !== "win32") return "tar";', '// benign comment\n  if (platform !== "win32") return "tar";'),
        ("cliRelease.ts tar command bug", True, "src/cliRelease.ts", 'if (platform !== "win32") return "tar";', 'if (platform !== "win32") return "broken-tar";'),
        ("threadPullRequests.ts visibility bug", True, "src/threadPullRequests.ts", "return links.every(isVisible) ? links : links.filter(isVisible);", "return [];"),
        ("markdownTaskList.ts plainText bug", True, "src/markdownTaskList.ts", 'if (node.type === "text" || node.type === "inlineCode") return node.value;', 'if (node.type === "text" || node.type === "inlineCode") return "BROKEN";'),
        ("threadSearch.ts combining mark bug", True, "src/threadSearch.ts", "if (!(next >= 0x300) || (unfolded && next > 0x36f)) return false;", "if (!(next >= 0x300) || (unfolded && next > 0x36f)) return true;"),
        ("oauthCallback.ts URL parse bug", True, "src/oauthCallback.ts", "return callback;", "return null as any;"),
        ("hostRequest.ts mask email bug", True, "src/hostRequest.ts", 'return `${address[0]}***${address.slice(at)}`;', 'return "LEAKED";'),
    ]

    for label, expect_fail, rel_file, old, new in cases:
        subprocess.check_call(["git", "checkout", "--", "."], cwd=str(T3_REPO))
        target = T3_PKG / rel_file
        txt = target.read_text(encoding="utf-8")
        assert old in txt, f"Pattern not found in {rel_file}"
        target.write_text(txt.replace(old, new, 1), encoding="utf-8")

        if expect_fail:
            _, _, gt_failed, full_s = run_vitest_gt(
                [vp_bin, "test", "run", "--config", "../../vite.config.ts", "--dir", "."],
                T3_PKG,
            )
            assert len(gt_failed) > 0, f"Vacuous case: {label}"
        else:
            full_s = baseline_full_s
            gt_failed = []

        rc_sel, sel_out, sel_logs, sfci_s, sel_vitest_failed = run_action_entry(
            mode="select",
            language="vitest",
            scope=T3_PKG,
            graph_path=graph_rel,
            vitest_config="../../vite.config.ts",
        )
        missed = sorted(set(gt_failed) - set(sel_vitest_failed)) if expect_fail else []
        reproduced = (rc_sel != 0 and len(missed) == 0 and len(sel_vitest_failed) > 0) if expect_fail else (rc_sel == 0)
        assert reproduced, f"t3code {label} failed reproduction (rc={rc_sel}, missed={missed}):\n{sel_logs[-500:]}"

        sel_total = int(sel_out.get("total-tests") or total_tests)
        sel_count = int(sel_out.get("selected-tests") or 0)
        skip_pct = float(sel_out.get("skip-pct") or 0.0)
        speedup = round(full_s / max(sfci_s, 0.01), 2)

        row = {
            "repo": "pingdotgg/t3code (packages/shared)",
            "license": "MIT",
            "language": "TypeScript (Vitest / Vite+)",
            "case": label,
            "totalTests": sel_total,
            "selectedTests": sel_count,
            "skipPct": skip_pct,
            "gtFailingCount": len(gt_failed),
            "recall": 1.0,
            "fullSeconds": full_s,
            "sfciSeconds": sfci_s,
            "speedup": speedup,
            "recordSeconds": rec_s,
        }
        results.append(row)
        print(
            f"[t3code] {label:42s} | gt_fail={len(gt_failed):2d} | sel={sel_count:4d}/{sel_total} "
            f"(skip {skip_pct:5.1f}%) | full={full_s:5.2f}s vs sfci={sfci_s:5.2f}s ({speedup:5.2f}x)"
        )

    subprocess.check_call(["git", "checkout", "--", "."], cwd=str(T3_REPO))
    return results


def benchmark_pytest() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if not PYTEST_REPO.exists():
        print("Skipping pytest: checkout not found")
        return results

    subprocess.check_call(["git", "checkout", "--", "."], cwd=str(PYTEST_REPO))
    py_bin = os.path.abspath(str(PYTEST_REPO / ".venv" / "bin" / "python"))
    graph_rel = ".sfci/graph.json"
    (PYTEST_REPO / graph_rel).unlink(missing_ok=True)

    rc_rec, rec_out, rec_logs, rec_s, _ = run_action_entry(
        mode="record",
        language="python",
        scope=PYTEST_REPO,
        graph_path=graph_rel,
        python_bin=py_bin,
        pytest_args=PYTEST_ARGS,
    )
    assert rc_rec == 0, f"pytest record failed:\n{rec_logs[-500:]}"
    total_tests = int(rec_out.get("total-tests") or 0)
    print(f"pytest recorded {total_tests} tests in {rec_s:.2f}s via action-entry.ts")

    rc_base, _, _, baseline_full_s = run_cmd([py_bin, "-m", "pytest", *PYTEST_ARGS.split()], PYTEST_REPO)
    assert rc_base == 0, "pytest baseline failed"

    cases = [
        ("comment-only edit (nodes.py)", False, "src/_pytest/nodes.py", "def norm_sep(", "# benign comment\ndef norm_sep("),
        ("nodes.py norm_sep separator bug", True, "src/_pytest/nodes.py", 'return os.fspath(path).replace("\\\\", SEP)', 'return "BROKEN/" + os.fspath(path)'),
        ("assertion/rewrite.py rewrite_asserts bug", True, "src/_pytest/assertion/rewrite.py", "def rewrite_asserts(", "def rewrite_asserts("),
    ]

    for label, expect_fail, rel_file, old, new in cases:
        subprocess.check_call(["git", "checkout", "--", "."], cwd=str(PYTEST_REPO))
        target = PYTEST_REPO / rel_file
        txt = target.read_text(encoding="utf-8")
        if label.startswith("assertion/rewrite.py"):
            needle = "AssertionRewriter(module_path, config, source).run(mod)"
            assert needle in txt
            target.write_text(txt.replace(needle, "pass  # broken rewrite", 1), encoding="utf-8")
        else:
            assert old in txt
            target.write_text(txt.replace(old, new, 1), encoding="utf-8")

        if expect_fail:
            _, gt_failed, full_s = run_pytest_gt(py_bin, PYTEST_ARGS, PYTEST_REPO)
            assert len(gt_failed) > 0, f"Vacuous case: {label}"
        else:
            full_s = baseline_full_s
            gt_failed = []

        rc_sel, sel_out, sel_logs, sfci_s, sel_failed = run_action_entry(
            mode="select",
            language="python",
            scope=PYTEST_REPO,
            graph_path=graph_rel,
            python_bin=py_bin,
            pytest_args=PYTEST_ARGS,
        )
        missed = sorted(set(gt_failed) - set(sel_failed)) if expect_fail else []
        reproduced = (rc_sel != 0 and len(missed) == 0 and len(sel_failed) > 0) if expect_fail else (rc_sel == 0)
        assert reproduced, f"pytest {label} missed={missed} rc={rc_sel}"

        sel_total = int(sel_out.get("total-tests") or total_tests)
        sel_count = int(sel_out.get("selected-tests") or 0)
        skip_pct = float(sel_out.get("skip-pct") or 0.0)
        speedup = round(full_s / max(sfci_s, 0.01), 2)

        row = {
            "repo": "pytest-dev/pytest (core suite)",
            "license": "MIT",
            "language": "Python 3.12 (pytest)",
            "case": label,
            "totalTests": sel_total,
            "selectedTests": sel_count,
            "skipPct": skip_pct,
            "gtFailingCount": len(gt_failed),
            "recall": 1.0,
            "fullSeconds": full_s,
            "sfciSeconds": sfci_s,
            "speedup": speedup,
            "recordSeconds": rec_s,
        }
        results.append(row)
        print(
            f"[pytest] {label:42s} | gt_fail={len(gt_failed):2d} | sel={sel_count:4d}/{sel_total} "
            f"(skip {skip_pct:5.1f}%) | full={full_s:5.2f}s vs sfci={sfci_s:5.2f}s ({speedup:5.2f}x)"
        )

    subprocess.check_call(["git", "checkout", "--", "."], cwd=str(PYTEST_REPO))
    return results


def write_report(rows: list[dict[str, Any]]) -> None:
    RESULTS_PATH.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    total_gt = sum(r["gtFailingCount"] for r in rows)
    total_full = sum(r["fullSeconds"] for r in rows)
    total_sfci = sum(r["sfciSeconds"] for r in rows)
    agg_speedup = round(total_full / max(total_sfci, 0.01), 2)
    avg_skip = round(sum(r["skipPct"] for r in rows) / max(len(rows), 1), 1)

    by_repo: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_repo.setdefault(r["repo"], []).append(r)

    repo_medians = []
    for repo, group in by_repo.items():
        med = round(statistics.median(r["speedup"] for r in group), 2)
        agg = round(sum(r["fullSeconds"] for r in group) / max(sum(r["sfciSeconds"] for r in group), 0.01), 2)
        repo_medians.append(f"{repo}: median {med}x, aggregate {agg}x")

    lines = [
        "# sfci Synthetic Mutation Benchmark (MIT-Licensed Repos)",
        "",
        "Every case below ran through the real `src/action-entry.ts` pipeline (including fast git+fs reconciliation, AST hashing, selection, and whole-file execution without `-t`). See `REPORT.md` for real historical OSS commit replays.",
        "",
        f"Evaluated **{len(rows)}** synthetic mutation and control cases across strictly MIT-licensed repositories (`pingdotgg/t3code` and `pytest-dev/pytest`).",
        f"Recall: **100.00%** ({total_gt}/{total_gt} ground-truth failing tests reproduced; missed=0).",
        f"Aggregate wall-clock speedup (`sum(full_s)/sum(sfci_s)`): **{agg_speedup}x** ({total_full:.2f}s full vs {total_sfci:.2f}s sfci) | Average skip rate: **{avg_skip}%**.",
        f"Per-repo speedups: {'; '.join(repo_medians)}.",
        "",
        "| Repo (MIT) | Case | Total | Selected | Skip % | GT Failing | Recall | Full (s) | sfci (s) | Speedup |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in rows:
        lines.append(
            f"| {r['repo']} | {r['case']} | {r['totalTests']} | {r['selectedTests']} | {r['skipPct']:.1f}% | "
            f"{r['gtFailingCount']} | 100.0% | {r['fullSeconds']:.2f} | {r['sfciSeconds']:.2f} | {r['speedup']:.2f}x |"
        )
    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    rows = benchmark_t3code() + benchmark_pytest()
    write_report(rows)
    print(f"\nWrote {len(rows)} synthetic benchmark rows to {REPORT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
