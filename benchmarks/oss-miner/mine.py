#!/usr/bin/env python3
"""
sfci OSS Historical Fail-Then-Fix PR Commit Pair Miner.

Mines merged pull requests across target open-source repositories via `gh api` to find
consecutive commit pairs (commit_a -> commit_b) where:
  1. A test check run FAILED on commit_a and PASSED on commit_b
  2. commit_a -> commit_b modified real source code (filtering out CI flakes and empty reruns)
  3. The pair carries full provenance (repo, PR number/URL, base SHA, failing SHA, fixed SHA,
     changed files, and check run names) ready for batch recall evaluation.

Usage:
  python3 benchmarks/oss-miner/mine.py --self-test
  python3 benchmarks/oss-miner/mine.py --repos fastapi/fastapi vitest-dev/vitest --prs-per-repo 15 --out benchmarks/oss-miner/corpus.jsonl
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_REPOS: list[tuple[str, str]] = [
    ("fastapi/fastapi", "python"),
    ("pydantic/pydantic", "python"),
    ("pytest-dev/pytest", "python"),
    ("psf/black", "python"),
    ("tiangolo/sqlmodel", "python"),
    ("vitest-dev/vitest", "ts"),
    ("colinhacks/zod", "ts"),
    ("honojs/hono", "ts"),
    ("pingdotgg/t3code", "ts"),
    ("vitejs/vite", "ts"),
    ("trpc/trpc", "ts"),
    ("reduxjs/redux-toolkit", "ts"),
    ("TanStack/query", "ts"),
]

TEST_CHECK_RE = re.compile(
    r"(test|pytest|vitest|jest|unit|spec|ci|backend|frontend|check)",
    re.IGNORECASE,
)
NON_TEST_CHECK_RE = re.compile(
    r"(lint|eslint|ruff|flake8|prettier|format|biome|codecov|label|cla|dco|license|stale|deploy|preview|vercel|netlify|docker|release|size|spell)",
    re.IGNORECASE,
)
CODE_EXT_RE = re.compile(r"\.(?:py|ts|tsx|mts|cts|js|jsx|mjs|cjs|json|yaml|yml|toml|sql)$", re.IGNORECASE)
TEST_FILE_RE = re.compile(r"(?:^|/)(?:tests?|__tests__)/|(?:_test|\.test|\.spec)\.[a-z]+$|(?:^|/)test_[^/]+\.py$", re.IGNORECASE)


def is_test_check_name(name: str) -> bool:
    if not name:
        return False
    if NON_TEST_CHECK_RE.search(name):
        return False
    return bool(TEST_CHECK_RE.search(name))


def is_code_file(path: str) -> bool:
    return bool(CODE_EXT_RE.search(path))


def is_test_file(path: str) -> bool:
    return bool(TEST_FILE_RE.search(path))


def extract_fail_then_fix_pairs(
    repo: str,
    language: str,
    pr: dict[str, Any],
    commits: list[str],
    check_runs_by_sha: dict[str, list[dict[str, Any]]],
    compare_files_fn: Any,
) -> list[dict[str, Any]]:
    """Pure pair extractor with automatic flake filtering."""
    pairs: list[dict[str, Any]] = []
    if len(commits) < 2:
        return pairs

    base_sha = pr.get("base", {}).get("sha", "")
    pr_number = pr.get("number")
    pr_url = pr.get("html_url", "")

    for i in range(len(commits) - 1):
        sha_a = commits[i]
        sha_b = commits[i + 1]
        runs_a = check_runs_by_sha.get(sha_a, [])
        runs_b = check_runs_by_sha.get(sha_b, [])
        if not runs_a or not runs_b:
            continue

        failed_a = {
            r["name"]
            for r in runs_a
            if r.get("conclusion") == "failure" and is_test_check_name(r.get("name", ""))
        }
        passed_b = {
            r["name"]
            for r in runs_b
            if r.get("conclusion") == "success" and is_test_check_name(r.get("name", ""))
        }
        flipped = sorted(failed_a & passed_b)
        if not flipped:
            continue

        diff_files = compare_files_fn(sha_a, sha_b)
        code_files = [f for f in diff_files if is_code_file(f)]
        if not code_files:
            # No code changed between failing and passing commit -> likely a CI flake/rerun
            continue

        prod_files = [f for f in code_files if not is_test_file(f)]
        test_files = [f for f in code_files if is_test_file(f)]

        pairs.append(
            {
                "repo": repo,
                "language": language,
                "prNumber": pr_number,
                "prUrl": pr_url,
                "baseSha": base_sha,
                "failingSha": sha_a,
                "fixedSha": sha_b,
                "flippedChecks": flipped,
                "fixChangedFiles": code_files,
                "fixProdFiles": prod_files,
                "fixTestFiles": test_files,
                "hasProdFix": len(prod_files) > 0,
            }
        )
    return pairs


def gh_api_json(endpoint: str) -> Any:
    out = subprocess.check_output(
        ["gh", "api", endpoint],
        stderr=subprocess.PIPE,
        text=True,
    )
    return json.loads(out)


def verify_mit_license(repo: str) -> tuple[bool, str]:
    """Verify via GitHub API that the repository is strictly MIT-licensed (spdx_id == 'MIT')."""
    try:
        meta = gh_api_json(f"repos/{repo}")
        spdx = ((meta.get("license") or {}).get("spdx_id")) or "NONE"
        return (spdx == "MIT"), spdx
    except subprocess.CalledProcessError:
        return False, "ERROR"


def mine_repo(
    repo: str,
    language: str,
    prs_limit: int = 30,
    max_pairs: int = 10,
) -> list[dict[str, Any]]:
    """
    Verify MIT license first, then fetch recent pull_request workflow runs (including fork PRs),
    group chronologically by (head_repo, head_branch, workflow_name), and detect (sha_a -> sha_b)
    transitions where a test workflow flipped from failure to success with real code changes.
    """
    is_mit, spdx = verify_mit_license(repo)
    if not is_mit:
        print(f"REJECTED (non-MIT license={spdx}): {repo}", file=sys.stderr)
        return []
    pages = max(1, min(5, (prs_limit + 29) // 30))
    runs: list[dict[str, Any]] = []
    for page in range(1, pages + 1):
        try:
            resp = gh_api_json(
                f"repos/{repo}/actions/runs?event=pull_request&per_page=100&page={page}"
            )
            runs.extend(resp.get("workflow_runs", []))
        except subprocess.CalledProcessError:
            break

    # Group runs chronologically by (head_repo, head_branch, workflow_name)
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for run in runs:
        wname = run.get("name", "")
        if not is_test_check_name(wname):
            continue
        if run.get("status") != "completed":
            continue
        head_repo = (run.get("head_repository") or {}).get("full_name") or repo
        head_branch = run.get("head_branch") or ""
        if not head_branch:
            continue
        groups.setdefault((head_repo, head_branch, wname), []).append(run)

    seen_sha_pairs: set[tuple[str, str]] = set()
    found: list[dict[str, Any]] = []

    for (head_repo, _branch, wname), group_runs in groups.items():
        if len(found) >= max_pairs:
            break
        group_runs.sort(key=lambda r: r.get("created_at", ""))
        for i in range(len(group_runs) - 1):
            if len(found) >= max_pairs:
                break
            r_a = group_runs[i]
            r_b = group_runs[i + 1]
            if r_a.get("conclusion") != "failure" or r_b.get("conclusion") != "success":
                continue
            sha_a = r_a.get("head_sha", "")
            sha_b = r_b.get("head_sha", "")
            if not sha_a or not sha_b or sha_a == sha_b:
                continue
            if (sha_a, sha_b) in seen_sha_pairs:
                continue
            seen_sha_pairs.add((sha_a, sha_b))

            # Compare sha_a...sha_b on head_repo (works for both fork and same-repo PRs)
            diff_files: list[str] = []
            for cmp_repo in (head_repo, repo):
                try:
                    cmp = gh_api_json(f"repos/{cmp_repo}/compare/{sha_a}...{sha_b}")
                    diff_files = [f["filename"] for f in cmp.get("files", []) if "filename" in f]
                    if diff_files:
                        break
                except subprocess.CalledProcessError:
                    continue

            code_files = [f for f in diff_files if is_code_file(f)]
            if not code_files:
                # Filter out flakes / empty reruns / docs-only edits
                continue

            prod_files = [f for f in code_files if not is_test_file(f)]
            test_files = [f for f in code_files if is_test_file(f)]

            pr_refs = r_b.get("pull_requests") or r_a.get("pull_requests") or []
            pr_num = pr_refs[0].get("number") if pr_refs else None
            base_sha = (pr_refs[0].get("base") or {}).get("sha", "") if pr_refs else ""
            if not base_sha:
                try:
                    pulls_for_sha = gh_api_json(f"repos/{repo}/commits/{sha_b}/pulls")
                    if isinstance(pulls_for_sha, list) and pulls_for_sha:
                        pr_num = pr_num or pulls_for_sha[0].get("number")
                        base_sha = (pulls_for_sha[0].get("base") or {}).get("sha", "")
                except subprocess.CalledProcessError:
                    pass
            if not base_sha:
                try:
                    c_info = gh_api_json(f"repos/{head_repo}/commits/{sha_a}")
                    parents = c_info.get("parents") or []
                    if parents:
                        base_sha = parents[0].get("sha", "")
                except subprocess.CalledProcessError:
                    pass
            pr_url = f"https://github.com/{repo}/pull/{pr_num}" if pr_num else r_b.get("html_url", "")

            found.append(
                {
                    "repo": repo,
                    "license": "MIT",
                    "headRepo": head_repo,
                    "language": language,
                    "prNumber": pr_num,
                    "prUrl": pr_url,
                    "base_sha": base_sha,
                    "broken_sha": sha_a,
                    "fix_sha": sha_b,
                    "flippedChecks": [wname],
                    "fixChangedFiles": code_files,
                    "fixProdFiles": prod_files,
                    "fixTestFiles": test_files,
                    "hasProdFix": len(prod_files) > 0,
                }
            )

    return found[:max_pairs]


def self_test() -> None:
    pr = {"number": 42, "html_url": "https://github.com/org/repo/pull/42", "base": {"sha": "base000"}}
    checks = {
        "aaa": [
            {"name": "unit-tests", "conclusion": "failure"},
            {"name": "ruff-lint", "conclusion": "failure"},
        ],
        "bbb": [
            {"name": "unit-tests", "conclusion": "success"},
            {"name": "ruff-lint", "conclusion": "success"},
        ],
        "ccc": [
            {"name": "unit-tests", "conclusion": "failure"},
        ],
        "ddd": [
            {"name": "unit-tests", "conclusion": "success"},
        ],
    }

    def fake_compare(a: str, b: str) -> list[str]:
        if (a, b) == ("aaa", "bbb"):
            return ["src/billing.py", "tests/test_billing.py"]
        if (a, b) == ("ccc", "ddd"):
            return ["README.md"]  # Flake/docs-only -> must be filtered out!
        return []

    pairs = extract_fail_then_fix_pairs("org/repo", "python", pr, ["aaa", "bbb", "ccc", "ddd"], checks, fake_compare)
    assert len(pairs) == 1, f"Expected 1 real pair, got {pairs}"
    assert pairs[0]["failingSha"] == "aaa"
    assert pairs[0]["fixedSha"] == "bbb"
    assert pairs[0]["flippedChecks"] == ["unit-tests"]
    assert pairs[0]["hasProdFix"] is True
    print("sfci oss-miner self-test passed (flake filter + check-run matcher verified).")


def main() -> int:
    parser = argparse.ArgumentParser(description="Mine historical fail-then-fix PR commit pairs for sfci recall benchmarks.")
    parser.add_argument("--self-test", action="store_true", help="Run offline unit self-test and exit.")
    parser.add_argument("--repos", nargs="*", help="Repos in owner/name format (default: all 6 target repos).")
    parser.add_argument("--prs-per-repo", type=int, default=20, help="Merged PRs to scan per repo.")
    parser.add_argument("--max-pairs-per-repo", type=int, default=20, help="Max pairs to collect per repo.")
    parser.add_argument("--out", type=str, default="", help="Optional output JSONL path.")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    lang_map = dict(DEFAULT_REPOS)
    targets = [(r, lang_map.get(r, "unknown")) for r in args.repos] if args.repos else DEFAULT_REPOS

    all_pairs: list[dict[str, Any]] = []
    for repo, lang in targets:
        pairs = mine_repo(repo, lang, prs_limit=args.prs_per_repo, max_pairs=args.max_pairs_per_repo)
        print(f"{repo:24s} | lang={lang:6s} | pairs={len(pairs):3d} (prod_fix={sum(1 for p in pairs if p['hasProdFix'])})")
        all_pairs.extend(pairs)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if out_path.suffix == ".json":
            out_path.write_text(json.dumps(all_pairs, indent=2) + "\n", encoding="utf-8")
        else:
            with out_path.open("w", encoding="utf-8") as fh:
                for p in all_pairs:
                    fh.write(json.dumps(p) + "\n")
        print(f"Wrote {len(all_pairs)} pairs to {out_path}")
    else:
        print(f"Total mined pairs: {len(all_pairs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
