# sfci OSS Failure Miner (MIT-Licensed Repositories Only)

Mines historical fail-then-fix commit pairs from pull requests on strictly MIT-licensed open-source repositories (`license.spdx_id == "MIT"` verified via GitHub API) to build an empirical recall benchmark corpus.

## How it works

1. Verifies each repository's GitHub API `license.spdx_id == "MIT"` and rejects any non-MIT repository automatically.
2. Fetches recent `pull_request` GitHub Actions workflow runs via official `gh api` endpoints, grouping chronologically by `(head_repo, head_branch, workflow_name)`.
3. Detects consecutive commit pairs `(broken_sha -> fix_sha)` where a test workflow flipped from `failure` to `success`.
4. Filters out flakes and empty reruns by requiring real code file changes in `compare/{broken_sha}...{fix_sha}`.
5. Replays mined pairs via `replay.py` in isolated scratch checkouts using `sfci`'s real pytest plugin and Vitest V8 adapter to measure empirical recall, skip rate, and wall-clock speedup.

## Usage

```bash
python3 benchmarks/oss-miner/mine.py --self-test
python3 benchmarks/oss-miner/mine.py --prs-per-repo 150 --max-pairs-per-repo 20 --out benchmarks/oss-miner/dataset.json
python3 benchmarks/oss-miner/replay.py
```
