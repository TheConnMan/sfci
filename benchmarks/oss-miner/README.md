# sfci OSS Failure Miner and Commit Replay Suite (MIT-Licensed Repositories Only)

Two complementary empirical evaluation harnesses for strictly MIT-licensed open-source repositories (`license.spdx_id == "MIT"` verified via GitHub API):

1. `mine.py`: Mines historical fail-then-fix pull-request CI workflow-run pairs (`broken_sha -> fix_sha`) via official `gh api` endpoints, grouping chronologically by `(head_repo, head_branch, workflow_name)` and filtering out flakes by requiring real code diffs.
2. `replay.py`: Replays historical production-code commits in reverse (`git diff C C~1 -- <prod_files>`) against passing HEAD checkouts through the real `src/action-entry.ts` pipeline (with Linux `strace` enabled on Python, Vitest `loadConfigFromFile` and whole-file execution without `-t`, and structured per-test failing-ID containment `gt_failed <= sel_failed` from pytest and Vitest JSON reports) to produce `REPORT.md` and `results.json`.
3. `benchmark-oss.py`: Runs controlled synthetic mutations through the same `src/action-entry.ts` pipeline with structured per-test failing-ID verification to produce `SYNTHETIC_MUTATIONS.md`.

## Usage

```bash
python3 benchmarks/oss-miner/mine.py --self-test
python3 benchmarks/oss-miner/mine.py --prs-per-repo 150 --max-pairs-per-repo 20 --out benchmarks/oss-miner/dataset.json
python3 benchmarks/oss-miner/replay.py
python3 benchmarks/oss-miner/benchmark-oss.py
```
