#!/usr/bin/env python3
"""
sfci MIT-Only OSS Historical Bug Replay & Empirical Recall Benchmark.

Replays real historical fail-then-fix PR commit pairs from benchmarks/oss-miner/dataset.json
(strictly MIT-licensed public repos) in isolated scratch checkouts using sfci's real pytest
plugin and Vitest V8 adapter.

For every pair that reproduces a real local test failure on broken_sha:
  1. Verifies baseline_sha passes cleanly
  2. Records sfci dependency graph at baseline_sha
  3. Applies the exact diff to broken_sha (leaving HEAD at baseline_sha)
  4. Runs ground-truth full test suite on broken_sha (measures full_s + gt_failing_tests)
  5. Runs sfci selection + ONLY selected tests on broken_sha (measures sfci_s + sfci_failing_tests)
  6. Grades Recall (100% = every ground-truth failing test was selected and reproduced),
     Skip %, and Wall-Clock Speedup (full_s / sfci_s).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

SFCI_ROOT = Path(__file__).resolve().parents[2]
PY_ADAPTER_DIR = SFCI_ROOT / "src" / "adapters" / "python"
CLI_SCRIPT = SFCI_ROOT / "src" / "cli.ts"
DEFAULT_DATASET = Path(__file__).resolve().parent / "dataset.json"
DEFAULT_RESULTS = Path(__file__).resolve().parent / "results.json"
DEFAULT_REPORT = Path(__file__).resolve().parent / "REPORT.md"

WORK_BASE = Path("/tmp/sfci-oss-work")

# Strictly MIT-licensed public repositories
REPO_CONFIGS: dict[str, dict[str, Any]] = {
    "pytest-dev/pytest": {
        "lang": "python",
        "license": "MIT",
        "install": ["uv", "pip", "install", "-e", ".", "hypothesis", "xmlschema", "argcomplete", "attrs", "pexpect"],
        "pytest_args": ["testing/test_assertrewrite.py", "testing/test_collection.py", "testing/test_config.py", "testing/test_nodes.py", "testing/test_parseopt.py"],
    },
    "fastapi/fastapi": {
        "lang": "python",
        "license": "MIT",
        "install": ["uv", "pip", "install", "-e", ".", "pytest", "pytest-timeout", "httpx", "anyio", "pydantic>=2", "starlette", "python-multipart", "dirty-equals"],
        "pytest_args": ["tests/test_tutorial/test_first_steps", "tests/test_tutorial/test_path_params", "tests/test_tutorial/test_query_params", "tests/test_tutorial/test_body"],
    },
    "pydantic/pydantic": {
        "lang": "python",
        "license": "MIT",
        "install": ["uv", "pip", "install", "-e", ".", "pytest", "dirty-equals", "pytest-mock", "email-validator"],
        "pytest_args": ["tests/test_fields.py", "tests/test_validators.py", "tests/test_config.py", "tests/test_main.py"],
    },
    "honojs/hono": {
        "lang": "ts",
        "license": "MIT",
        "install": ["pnpm", "install", "--frozen-lockfile"],
        "vitest_cwd": ".",
    },
    "colinhacks/zod": {
        "lang": "ts",
        "license": "MIT",
        "install": ["pnpm", "install", "--frozen-lockfile"],
        "vitest_cwd": ".",
    },
    "pingdotgg/t3code": {
        "lang": "ts",
        "license": "MIT",
        "install": ["pnpm", "install", "--frozen-lockfile"],
        "vitest_cwd": "apps/web",
    },
}


def run_cmd(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout: int = 180,
) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr, round(time.perf_counter() - t0, 3)
    except subprocess.TimeoutExpired as exc:
        return 124, str(exc.stdout or ""), str(exc.stderr or "TIMEOUT"), round(time.perf_counter() - t0, 3)


def ensure_repo_checkout(repo: str) -> Path:
    WORK_BASE.mkdir(parents=True, exist_ok=True)
    slug = repo.replace("/", "__")
    checkout = WORK_BASE / slug
    if not (checkout / ".git").exists():
        shutil.rmtree(checkout, ignore_errors=True)
        subprocess.check_call(
            ["git", "clone", "--filter=blob:none", f"https://github.com/{repo}.git", str(checkout)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    return checkout


def fetch_commits(checkout: Path, repo: str, head_repo: str, shas: list[str]) -> bool:
    for sha in shas:
        if not sha:
            continue
        rc, _, _, _ = run_cmd(["git", "cat-file", "-e", f"{sha}^{{commit}}"], checkout)
        if rc == 0:
            continue
        fetched = False
        for src in dict.fromkeys([head_repo, repo]):
            if not src:
                continue
            url = f"https://github.com/{src}.git"
            rc2, _, _, _ = run_cmd(["git", "fetch", "--depth=50", url, sha], checkout, timeout=90)
            if rc2 == 0:
                fetched = True
                break
        if not fetched:
            return False
    return True


def checkout_clean(checkout: Path, sha: str) -> None:
    subprocess.check_call(
        ["git", "checkout", "--force", "--detach", sha],
        cwd=str(checkout),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.check_call(
        ["git", "clean", "-fd", "-e", ".venv", "-e", "node_modules"],
        cwd=str(checkout),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def apply_working_tree_from(checkout: Path, target_sha: str) -> None:
    diff_out = subprocess.check_output(
        ["git", "diff", "--name-status", "HEAD", target_sha],
        cwd=str(checkout),
        text=True,
    )
    for line in diff_out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status = parts[0]
        if status == "D":
            p = checkout / parts[1]
            if p.exists():
                p.unlink()
        elif status.startswith("R") and len(parts) >= 3:
            old_p = checkout / parts[1]
            if old_p.exists():
                old_p.unlink()
            subprocess.check_call(
                ["git", "checkout", target_sha, "--", parts[2]],
                cwd=str(checkout),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            subprocess.check_call(
                ["git", "checkout", target_sha, "--", parts[1]],
                cwd=str(checkout),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )


def ensure_python_venv(checkout: Path, cfg: dict[str, Any]) -> Path:
    venv = checkout / ".venv"
    py_bin = venv / "bin" / "python"
    if not py_bin.exists():
        subprocess.check_call(
            ["uv", "venv", "--python", "3.12", str(venv)],
            cwd=str(checkout),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    env = dict(os.environ)
    env["VIRTUAL_ENV"] = str(venv)
    env["PATH"] = f"{venv / 'bin'}:{env.get('PATH', '')}"
    rc, _, err, _ = run_cmd(cfg["install"], checkout, env=env, timeout=180)
    if rc != 0:
        raise RuntimeError(f"uv pip install failed: {err[:300]}")
    return py_bin


def parse_pytest_failed_ids(stdout: str) -> list[str]:
    failed = []
    for line in stdout.splitlines():
        m = re.match(r"^(?:FAILED|ERROR)\s+([^\s]+)", line.strip())
        if m:
            failed.append(m.group(1))
    return sorted(set(failed))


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


def replay_python_pair(checkout: Path, cfg: dict[str, Any], pair: dict[str, Any]) -> dict[str, Any]:
    repo = pair["repo"]
    head_repo = pair.get("headRepo") or repo
    base_sha = pair.get("base_sha") or ""
    broken_sha = pair["broken_sha"]
    fix_sha = pair["fix_sha"]

    if not fetch_commits(checkout, repo, head_repo, [fix_sha, broken_sha, base_sha]):
        return {"repo": repo, "broken_sha": broken_sha, "status": "skipped_fetch_failed"}

    baseline_sha = fix_sha
    checkout_clean(checkout, baseline_sha)
    try:
        py_bin = ensure_python_venv(checkout, cfg)
    except Exception as exc:
        return {"repo": repo, "broken_sha": broken_sha, "status": f"skipped_install_failed: {exc}"}

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = f"{PY_ADAPTER_DIR}:{checkout}"

    # Include any test files touched by the fix in addition to the repo's core test slice
    pytest_targets = list(cfg.get("pytest_args", ["tests"]))
    for tf in pair.get("fixTestFiles", []):
        if tf.endswith(".py") and (checkout / tf).exists() and tf not in pytest_targets:
            pytest_targets.append(tf)
    pytest_targets = [t for t in pytest_targets if (checkout / t).exists()]
    if not pytest_targets:
        return {"repo": repo, "broken_sha": broken_sha, "status": "skipped_no_test_targets"}

    graph_path = checkout / ".sfci" / "graph.json"

    rc_rec, out_rec, err_rec, rec_s = run_cmd(
        [str(py_bin), "-m", "pytest", "-p", "pytest_sfci", f"--sfci-record={graph_path}", "-q", "--tb=no", *pytest_targets],
        checkout,
        env=env,
        timeout=180,
    )
    if rc_rec != 0 or not graph_path.exists():
        return {
            "repo": repo,
            "broken_sha": broken_sha,
            "fix_sha": fix_sha,
            "status": "skipped_baseline_failed",
            "detail": (out_rec + "\n" + err_rec)[-250:],
        }

    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    total_tests = len(graph.get("tests", []))

    apply_working_tree_from(checkout, broken_sha)

    rc_gt, out_gt, _, full_s = run_cmd(
        [str(py_bin), "-m", "pytest", "-q", "--tb=no", *pytest_targets],
        checkout,
        env=env,
        timeout=180,
    )
    gt_failed = parse_pytest_failed_ids(out_gt)
    if rc_gt == 0 or not gt_failed:
        return {
            "repo": repo,
            "broken_sha": broken_sha,
            "fix_sha": fix_sha,
            "status": "skipped_no_local_repro",
        }

    rc_sfci, out_sfci, _, sfci_s = run_cmd(
        [str(py_bin), "-m", "pytest", "-p", "pytest_sfci", f"--sfci-select={graph_path}", "-q", "--tb=no", *pytest_targets],
        checkout,
        env=env,
        timeout=180,
    )
    sfci_failed = parse_pytest_failed_ids(out_sfci)
    ran_count, deselected_count = parse_pytest_counts(out_sfci, total_tests)
    missed = sorted(set(gt_failed) - set(sfci_failed))
    recall = round((len(gt_failed) - len(missed)) / len(gt_failed), 4)
    denom = max(1, ran_count + deselected_count)
    skip_pct = round((deselected_count / denom) * 100, 1)
    speedup = round(full_s / max(sfci_s, 0.01), 2)

    return {
        "repo": repo,
        "license": "MIT",
        "language": "python",
        "prUrl": pair.get("prUrl", ""),
        "baseline_sha": baseline_sha[:10],
        "broken_sha": broken_sha[:10],
        "replay_mode": "reverse",
        "status": "replayed",
        "total_tests": total_tests,
        "selected_tests": ran_count,
        "deselected_tests": deselected_count,
        "skip_pct": skip_pct,
        "gt_failing_count": len(gt_failed),
        "gt_failing_tests": gt_failed,
        "sfci_failing_tests": sfci_failed,
        "missed_tests": missed,
        "recall": recall,
        "record_s": rec_s,
        "full_s": full_s,
        "sfci_s": sfci_s,
        "speedup": speedup,
    }


def parse_vitest_json_failures(stdout: str, vitest_cwd: Path) -> tuple[bool, int, list[str]]:
    idx = stdout.find("{")
    if idx == -1:
        return False, 0, []
    try:
        report = json.loads(stdout[idx:])
    except json.JSONDecodeError:
        return False, 0, []
    total = int(report.get("numTotalTests", 0))
    failed: list[str] = []
    for file_res in report.get("testResults", []):
        raw_name = file_res.get("name", "")
        try:
            rel = str(Path(raw_name).resolve().relative_to(vitest_cwd.resolve())).replace("\\", "/")
        except ValueError:
            rel = raw_name
        for ar in file_res.get("assertionResults", []):
            if ar.get("status") == "failed":
                anc = ar.get("ancestorTitles") or []
                full = " > ".join([*anc, ar.get("title", "")]) if anc else ar.get("title", "")
                failed.append(f"{rel}::{full}")
    return bool(report.get("success")), total, sorted(set(failed))


def replay_ts_pair(checkout: Path, cfg: dict[str, Any], pair: dict[str, Any]) -> dict[str, Any]:
    repo = pair["repo"]
    head_repo = pair.get("headRepo") or repo
    base_sha = pair.get("base_sha") or ""
    broken_sha = pair["broken_sha"]
    fix_sha = pair["fix_sha"]

    if not fetch_commits(checkout, repo, head_repo, [fix_sha, broken_sha, base_sha]):
        return {"repo": repo, "broken_sha": broken_sha, "status": "skipped_fetch_failed"}

    baseline_sha = fix_sha
    checkout_clean(checkout, baseline_sha)

    # Install JS deps once per repo checkout (fast with pnpm store cache; CI=true avoids prompts)
    if not (checkout / "node_modules").exists():
        install_env = dict(os.environ)
        install_env["CI"] = "true"
        rc_i, _, err_i, _ = run_cmd(cfg["install"], checkout, env=install_env, timeout=240)
        if rc_i != 0:
            return {"repo": repo, "broken_sha": broken_sha, "status": f"skipped_install_failed: {err_i[:200]}"}

    vitest_cwd = (checkout / cfg.get("vitest_cwd", ".")).resolve()
    vitest_bin = checkout / "node_modules" / ".bin" / "vitest"
    if not vitest_bin.exists():
        vitest_bin = vitest_cwd / "node_modules" / ".bin" / "vitest"
    if not vitest_bin.exists():
        vitest_bin = SFCI_ROOT / "node_modules" / ".bin" / "vitest"

    graph_path = vitest_cwd / ".sfci" / "graph.json"

    # 1. Record baseline graph on passing baseline_sha
    rc_rec, _, err_rec, rec_s = run_cmd(
        ["node", str(CLI_SCRIPT), "record-vitest", "--repo", str(vitest_cwd), "--graph", str(graph_path)],
        SFCI_ROOT,
        timeout=240,
    )
    if rc_rec != 0 or not graph_path.exists():
        return {
            "repo": repo,
            "broken_sha": broken_sha,
            "fix_sha": fix_sha,
            "status": "skipped_baseline_failed",
            "detail": err_rec[-250:],
        }

    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    total_tests = len(graph.get("tests", []))

    # 2. Apply broken_sha diff to working tree (HEAD stays at baseline_sha)
    apply_working_tree_from(checkout, broken_sha)

    # 3. Ground truth: run full Vitest suite on broken_sha
    rc_gt, out_gt, _, full_s = run_cmd(
        [str(vitest_bin), "run", "--reporter=json"],
        vitest_cwd,
        timeout=240,
    )
    gt_ok, _, gt_failed = parse_vitest_json_failures(out_gt, vitest_cwd)
    if gt_ok or not gt_failed:
        return {
            "repo": repo,
            "broken_sha": broken_sha,
            "fix_sha": fix_sha,
            "status": "skipped_no_local_repro",
        }

    # 4. Run sfci selection + ONLY selected tests on broken_sha
    t0 = time.perf_counter()
    rc_sel, out_sel, _, _ = run_cmd(
        ["node", str(CLI_SCRIPT), "select", "--repo", str(vitest_cwd), "--graph", str(graph_path)],
        SFCI_ROOT,
        timeout=120,
    )
    if rc_sel != 0:
        return {"repo": repo, "broken_sha": broken_sha, "status": "skipped_select_error"}
    plan = json.loads(out_sel)
    selected_entries = plan.get("selected", [])
    selected_files = sorted({s["file"] for s in selected_entries})
    sfci_failed: list[str] = []
    if selected_files:
        args = [str(vitest_bin), "run", "--reporter=json"]
        if not plan.get("runAll"):
            args.extend(selected_files)
        _, out_sub, _, _ = run_cmd(args, vitest_cwd, timeout=240)
        _, _, sfci_failed = parse_vitest_json_failures(out_sub, vitest_cwd)
    sfci_s = round(time.perf_counter() - t0, 3)

    missed = sorted(set(gt_failed) - set(sfci_failed))
    recall = round((len(gt_failed) - len(missed)) / len(gt_failed), 4)
    sel_count = len(selected_entries)
    skip_pct = round(((max(total_tests, sel_count) - sel_count) / max(1, total_tests)) * 100, 1)
    speedup = round(full_s / max(sfci_s, 0.01), 2)

    return {
        "repo": repo,
        "license": "MIT",
        "language": "ts",
        "prUrl": pair.get("prUrl", ""),
        "baseline_sha": baseline_sha[:10],
        "broken_sha": broken_sha[:10],
        "replay_mode": "reverse",
        "status": "replayed",
        "total_tests": total_tests,
        "selected_tests": sel_count,
        "deselected_tests": max(0, total_tests - sel_count),
        "skip_pct": skip_pct,
        "gt_failing_count": len(gt_failed),
        "gt_failing_tests": gt_failed,
        "sfci_failing_tests": sfci_failed,
        "missed_tests": missed,
        "recall": recall,
        "record_s": rec_s,
        "full_s": full_s,
        "sfci_s": sfci_s,
        "speedup": speedup,
    }


def write_report(results: list[dict[str, Any]], report_path: Path) -> None:
    replayed = [r for r in results if r.get("status") == "replayed"]
    total_gt = sum(r["gt_failing_count"] for r in replayed)
    total_missed = sum(len(r["missed_tests"]) for r in replayed)
    overall_recall = 100.0 if total_gt == 0 else round(((total_gt - total_missed) / total_gt) * 100, 2)
    avg_skip = round(sum(r["skip_pct"] for r in replayed) / max(1, len(replayed)), 1)
    avg_speedup = round(sum(r["speedup"] for r in replayed) / max(1, len(replayed)), 2)

    lines = [
        "# sfci MIT-Only OSS Empirical Recall Benchmark Report",
        "",
        f"Replayed real historical fail-then-fix commit pairs: **{len(replayed)}** (from {len(results)} attempted across strictly MIT-licensed repositories).",
        f"Overall empirical recall: **{overall_recall:.2f}%** ({total_gt - total_missed}/{total_gt} ground-truth failing tests reproduced; missed={total_missed}).",
        f"Average test skip rate: **{avg_skip:.1f}%** | Average wall-clock speedup: **{avg_speedup:.2f}x**.",
        "",
        "| Repo (MIT) | Broken SHA | Total | Selected | Skip % | GT Failing | Recall | Full (s) | sfci (s) | Speedup |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in replayed:
        lines.append(
            f"| {r['repo']} | `{r['broken_sha']}` | {r['total_tests']} | {r['selected_tests']} | "
            f"{r['skip_pct']:.1f}% | {r['gt_failing_count']} | {r['recall']*100:.1f}% | "
            f"{r['full_s']:.2f} | {r['sfci_s']:.2f} | {r['speedup']:.2f}x |"
        )
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay mined MIT OSS fail-then-fix pairs against sfci.")
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET))
    parser.add_argument("--repos", nargs="*", help="Filter to specific MIT repos.")
    parser.add_argument("--max-per-repo", type=int, default=6)
    parser.add_argument("--results", default=str(DEFAULT_RESULTS))
    parser.add_argument("--report", default=str(DEFAULT_REPORT))
    args = parser.parse_args()

    dataset = json.loads(Path(args.dataset).read_text(encoding="utf-8"))
    target_repos = set(args.repos) if args.repos else set(REPO_CONFIGS.keys())

    by_repo: dict[str, list[dict[str, Any]]] = {}
    for item in dataset:
        r = item["repo"]
        if item.get("license") != "MIT":
            continue
        if r in target_repos and r in REPO_CONFIGS:
            by_repo.setdefault(r, []).append(item)

    results: list[dict[str, Any]] = []
    for repo, pairs in by_repo.items():
        cfg = REPO_CONFIGS[repo]
        pairs.sort(key=lambda x: (not x.get("hasProdFix", False)))
        checkout = ensure_repo_checkout(repo)
        replayed_for_repo = 0
        for pair in pairs:
            if replayed_for_repo >= args.max_per_repo:
                break
            res = (
                replay_python_pair(checkout, cfg, pair)
                if cfg["lang"] == "python"
                else replay_ts_pair(checkout, cfg, pair)
            )
            results.append(res)
            if res["status"] == "replayed":
                replayed_for_repo += 1
                print(
                    f"REPLAYED | {repo:18s} | {res['broken_sha']} | "
                    f"recall={res['recall']*100:5.1f}% | sel={res['selected_tests']:3d}/{res['total_tests']:3d} "
                    f"(skip {res['skip_pct']:5.1f}%) | {res['full_s']:.2f}s -> {res['sfci_s']:.2f}s ({res['speedup']:.2f}x)"
                )
            else:
                print(f"SKIPPED  | {repo:18s} | {pair['broken_sha'][:10]} | {res['status']}")

    Path(args.results).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    write_report(results, Path(args.report))
    replayed = [r for r in results if r.get("status") == "replayed"]
    missed_total = sum(len(r["missed_tests"]) for r in replayed)
    print(f"\nOSS REPLAY SUMMARY: {len(replayed)} replayed, missed_tests={missed_total}.")
    return 0 if missed_total == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
