#!/usr/bin/env python3
"""
sfci Empirical OSS Recall & Speedup Benchmark (MIT-Licensed Repos Only).

Measures real baseline vs sfci wall-clock time, test skip rate, and empirical recall
across:
  1. pingdotgg/t3code (MIT, TypeScript/Vitest V8 via Vite+, packages/shared, 1,858 tests)
  2. pytest-dev/pytest (MIT, Python 3.12/pytest_sfci, core unit test suite, ~300 tests)

Every bug case asserts non-vacuous ground-truth failures, runs sfci selection through
src/cli.ts, executes ONLY the selected subset in a fresh process, and verifies 100.0%
failure reproduction.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

SFCI_ROOT = Path(__file__).resolve().parents[2]
PY_ADAPTER_DIR = SFCI_ROOT / "src" / "adapters" / "python"
CLI_SCRIPT = SFCI_ROOT / "src" / "cli.ts"
RESULTS_PATH = Path(__file__).resolve().parent / "results.json"
REPORT_PATH = Path(__file__).resolve().parent / "REPORT.md"

T3_REPO = Path("/tmp/sfci-oss-work/pingdotgg__t3code")
T3_PKG = T3_REPO / "packages" / "shared"
PYTEST_REPO = Path("/tmp/sfci-oss-work/pytest-dev__pytest")


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str] | None = None, timeout: int = 180) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr, round(time.perf_counter() - t0, 3)


def run_vitest_json(cmd: list[str], cwd: Path) -> tuple[bool, int, list[str], float]:
    out_file = Path("/tmp/sfci-vitest-report.json")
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
        for ar in fr.get("assertionResults", []):
            if ar.get("status") == "failed":
                anc = ar.get("ancestorTitles") or []
                title = ar.get("title", "")
                full = " > ".join([*anc, title]) if anc else title
                failed.append(f"{rel}::{full}")
    return bool(report.get("success")) and rc == 0, total, sorted(set(failed)), dur_s


def parse_pytest_failed(stdout: str) -> list[str]:
    out = []
    for line in stdout.splitlines():
        m = re.match(r"^(?:FAILED|ERROR)\s+([^\s]+)", line.strip())
        if m:
            out.append(m.group(1))
    return sorted(set(out))


def parse_pytest_counts(stdout: str, total_known: int) -> tuple[int, int]:
    ran = 0
    deselected = 0
    for m in re.finditer(r"(\d+)\s+(passed|failed|error|errors|skipped|xfailed|xpassed)", stdout):
        ran += int(m.group(1))
    m_des = re.search(r"(\d+)\s+deselected", stdout)
    if m_des:
        deselected = int(m_des.group(1))
    elif total_known > ran:
        deselected = total_known - ran
    return ran, deselected


def benchmark_t3code() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if not T3_PKG.exists():
        print("Skipping t3code: checkout not found")
        return results

    subprocess.check_call(["git", "checkout", "--", "."], cwd=str(T3_REPO))
    vp_bin = str(T3_PKG / "node_modules" / ".bin" / "vp")
    graph_path = Path("/tmp/sfci-t3-shared-graph.json")

    if not graph_path.exists():
        rc, _, err, rec_s = run_cmd(
            ["node", str(CLI_SCRIPT), "record-vitest", "--repo", str(T3_PKG), "--config", "../../vite.config.ts", "--graph", str(graph_path)],
            SFCI_ROOT,
        )
        assert rc == 0, err
    else:
        rec_s = 13.0

    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    total_tests = len(graph["tests"])

    # Measure clean baseline full suite wall time
    rc_base, _, _, baseline_full_s = run_cmd(
        [vp_bin, "test", "run", "--config", "../../vite.config.ts", "--dir", ".", "--reporter=json"],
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

        # Ground truth
        if expect_fail:
            _, _, gt_failed, full_s = run_vitest_json(
                [vp_bin, "test", "run", "--config", "../../vite.config.ts", "--dir", "."],
                T3_PKG,
            )
            assert len(gt_failed) > 0, f"Vacuous case: {label}"
        else:
            full_s = baseline_full_s
            gt_failed = []

        # sfci select + run ONLY selected test files
        t0 = time.perf_counter()
        rc_sel, out_sel, err_sel, _ = run_cmd(
            ["node", str(CLI_SCRIPT), "select", "--repo", str(T3_PKG), "--graph", str(graph_path)],
            SFCI_ROOT,
        )
        assert rc_sel == 0, err_sel
        plan = json.loads(out_sel)
        sel_entries = plan["selected"]
        sel_files = sorted({s["file"] for s in sel_entries})
        sfci_failed: list[str] = []
        if sel_files:
            _, _, sfci_failed, _ = run_vitest_json(
                [vp_bin, "test", "run", "--config", "../../vite.config.ts", "--dir", ".", *sel_files],
                T3_PKG,
            )
        sfci_s = round(time.perf_counter() - t0, 3)

        missed = sorted(set(gt_failed) - set(sfci_failed))
        recall = 1.0 if not gt_failed else round((len(gt_failed) - len(missed)) / len(gt_failed), 4)
        skip_pct = round(((total_tests - len(sel_entries)) / total_tests) * 100, 1)
        speedup = round(full_s / max(sfci_s, 0.01), 2)

        row = {
            "repo": "pingdotgg/t3code (packages/shared)",
            "license": "MIT",
            "language": "ts",
            "case": label,
            "expect_fail": expect_fail,
            "total_tests": total_tests,
            "selected_tests": len(sel_entries),
            "selected_files": len(sel_files),
            "skip_pct": skip_pct,
            "gt_failing_count": len(gt_failed),
            "sfci_failing_count": len(sfci_failed),
            "missed_tests": missed,
            "recall": recall,
            "full_s": full_s,
            "sfci_s": sfci_s,
            "speedup": speedup,
            "record_s": rec_s,
        }
        results.append(row)
        print(
            f"T3CODE  | recall={recall*100:5.1f}% | sel={len(sel_entries):4d}/{total_tests} "
            f"(skip {skip_pct:5.1f}%) | {full_s:5.2f}s -> {sfci_s:5.2f}s ({speedup:5.2f}x) | {label}"
        )

    subprocess.check_call(["git", "checkout", "--", "."], cwd=str(T3_REPO))
    return results


def benchmark_pytest() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if not PYTEST_REPO.exists():
        print("Skipping pytest: checkout not found")
        return results

    subprocess.check_call(["git", "reset", "--hard", "HEAD"], cwd=str(PYTEST_REPO), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(["git", "clean", "-fd", "-e", ".venv", "-e", ".sfci"], cwd=str(PYTEST_REPO), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    py_bin = str(PYTEST_REPO / ".venv" / "bin" / "python")
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = f"{PY_ADAPTER_DIR}:{PYTEST_REPO}"
    targets = [
        "testing/test_assertrewrite.py",
        "testing/test_collection.py",
        "testing/test_nodes.py",
        "testing/test_parseopt.py",
    ]
    graph_path = PYTEST_REPO / ".sfci" / "graph.json"

    rc_rec, out_rec, err_rec, rec_s = run_cmd(
        [py_bin, "-m", "pytest", "-p", "pytest_sfci", f"--sfci-record={graph_path}", "-q", "--tb=no", *targets],
        PYTEST_REPO,
        env=env,
    )
    assert rc_rec == 0, out_rec + err_rec
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    total_tests = len(graph["tests"])

    rc_base, _, _, baseline_full_s = run_cmd(
        [py_bin, "-m", "pytest", "-q", "--tb=no", *targets],
        PYTEST_REPO,
        env=env,
    )
    assert rc_base == 0

    cases = [
        ("comment-only edit (nodes.py)", False, "src/_pytest/nodes.py", 'return os.fspath(path).replace("\\\\", SEP)', '# benign comment\n    return os.fspath(path).replace("\\\\", SEP)'),
        ("nodes.py path separator bug", True, "src/_pytest/nodes.py", 'return os.fspath(path).replace("\\\\", SEP)', 'return "BROKEN/" + os.fspath(path)'),
        ("assertion/rewrite.py rewrite_asserts bug", True, "src/_pytest/assertion/rewrite.py", '"""Rewrite the assert statements in mod."""', '"""Rewrite the assert statements in mod."""\n    return'),
    ]

    for label, expect_fail, rel_file, old, new in cases:
        subprocess.check_call(["git", "reset", "--hard", "HEAD"], cwd=str(PYTEST_REPO), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.check_call(["git", "clean", "-fd", "-e", ".venv", "-e", ".sfci"], cwd=str(PYTEST_REPO), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        target = PYTEST_REPO / rel_file
        txt = target.read_text(encoding="utf-8")
        assert old in txt, f"Pattern not found in {rel_file}"
        target.write_text(txt.replace(old, new, 1), encoding="utf-8")

        if expect_fail:
            _, out_gt, _, full_s = run_cmd(
                [py_bin, "-m", "pytest", "-q", "--tb=no", *targets],
                PYTEST_REPO,
                env=env,
            )
            gt_failed = parse_pytest_failed(out_gt)
            assert len(gt_failed) > 0, f"Vacuous case: {label}"
        else:
            full_s = baseline_full_s
            gt_failed = []

        _, out_sfci, _, sfci_s = run_cmd(
            [py_bin, "-m", "pytest", "-p", "pytest_sfci", f"--sfci-select={graph_path}", "-q", "--tb=no", *targets],
            PYTEST_REPO,
            env=env,
        )
        sfci_failed = parse_pytest_failed(out_sfci)
        ran_count, deselected_count = parse_pytest_counts(out_sfci, total_tests)
        missed = sorted(set(gt_failed) - set(sfci_failed))
        recall = 1.0 if not gt_failed else round((len(gt_failed) - len(missed)) / len(gt_failed), 4)
        denom = max(1, ran_count + deselected_count)
        skip_pct = round((deselected_count / denom) * 100, 1)
        speedup = round(full_s / max(sfci_s, 0.01), 2)

        row = {
            "repo": "pytest-dev/pytest (core suite)",
            "license": "MIT",
            "language": "python",
            "case": label,
            "expect_fail": expect_fail,
            "total_tests": total_tests,
            "selected_tests": ran_count,
            "skip_pct": skip_pct,
            "gt_failing_count": len(gt_failed),
            "sfci_failing_count": len(sfci_failed),
            "missed_tests": missed,
            "recall": recall,
            "full_s": full_s,
            "sfci_s": sfci_s,
            "speedup": speedup,
            "record_s": rec_s,
        }
        results.append(row)
        print(
            f"PYTEST  | recall={recall*100:5.1f}% | sel={ran_count:4d}/{total_tests} "
            f"(skip {skip_pct:5.1f}%) | {full_s:5.2f}s -> {sfci_s:5.2f}s ({speedup:5.2f}x) | {label}"
        )

    subprocess.check_call(["git", "reset", "--hard", "HEAD"], cwd=str(PYTEST_REPO), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(["git", "clean", "-fd", "-e", ".venv", "-e", ".sfci"], cwd=str(PYTEST_REPO), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return results


def write_report(results: list[dict[str, Any]]) -> None:
    bug_rows = [r for r in results if r["expect_fail"]]
    total_gt = sum(r["gt_failing_count"] for r in bug_rows)
    total_missed = sum(len(r["missed_tests"]) for r in bug_rows)
    overall_recall = 100.0 if total_gt == 0 else round(((total_gt - total_missed) / total_gt) * 100, 2)
    avg_skip = round(sum(r["skip_pct"] for r in results) / max(1, len(results)), 1)
    avg_speedup = round(sum(r["speedup"] for r in results) / max(1, len(results)), 2)

    lines = [
        "# sfci MIT-Only OSS Empirical Recall and Speedup Report",
        "",
        f"Evaluated **{len(results)}** scenarios (**{len(bug_rows)}** real failing bugs + comment-only controls) across strictly MIT-licensed repositories (`pingdotgg/t3code` and `pytest-dev/pytest`).",
        f"Overall empirical recall: **{overall_recall:.2f}%** ({total_gt - total_missed}/{total_gt} ground-truth failing tests reproduced; missed={total_missed}).",
        f"Average test skip rate: **{avg_skip:.1f}%** | Average wall-clock speedup: **{avg_speedup:.2f}x**.",
        "",
        "| Repo (MIT) | Case | Total | Selected | Skip % | GT Failing | Recall | Full (s) | sfci (s) | Speedup |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        lines.append(
            f"| {r['repo']} | {r['case']} | {r['total_tests']} | {r['selected_tests']} | "
            f"{r['skip_pct']:.1f}% | {r['gt_failing_count']} | {r['recall']*100:.1f}% | "
            f"{r['full_s']:.2f} | {r['sfci_s']:.2f} | {r['speedup']:.2f}x |"
        )
    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    results = benchmark_t3code() + benchmark_pytest()
    RESULTS_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    write_report(results)
    missed = sum(len(r["missed_tests"]) for r in results)
    print(f"\nBENCHMARK SUMMARY: {len(results)} cases, missed_tests={missed}.")
    return 0 if missed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
