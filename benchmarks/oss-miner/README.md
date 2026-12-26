# sfci OSS Failure Miner

Mines historical fail-then-fix commit pairs from merged pull requests on real open-source repositories (`PostHog/posthog`, `fastapi/fastapi`, `n8n-io/n8n`, `vitest-dev/vitest`, `home-assistant/core`, and `pingdotgg/t3code`) to build an empirical recall benchmark corpus.

## How it works

1. Scans recently merged pull requests via `gh api` with two or more commits.
2. Compares GitHub Actions check runs across consecutive commits `(commit_a, commit_b)` to find test checks that failed on `commit_a` and passed on `commit_b`.
3. Filters out flakes and empty reruns by requiring real code file changes in the diff between `commit_a` and `commit_b`.
4. Emits JSONL records with full provenance (`repo`, `language`, `prNumber`, `prUrl`, `baseSha`, `failingSha`, `fixedSha`, `flippedChecks`, `fixChangedFiles`, `fixProdFiles`, `fixTestFiles`, and `hasProdFix`).

## Usage

```bash
python3 benchmarks/oss-miner/mine.py --self-test
python3 benchmarks/oss-miner/mine.py --prs-per-repo 40 --max-pairs-per-repo 25 --out benchmarks/oss-miner/corpus.jsonl
```
