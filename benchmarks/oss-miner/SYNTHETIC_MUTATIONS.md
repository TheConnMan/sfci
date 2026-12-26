# sfci Synthetic Mutation Benchmark (MIT-Licensed Repos)

Every case below ran through the real `src/action-entry.ts` pipeline (including fast git+fs reconciliation, AST hashing, selection, and whole-file execution without `-t`). See `REPORT.md` for real historical OSS commit replays.

Evaluated **10** synthetic mutation and control cases across strictly MIT-licensed repositories (`pingdotgg/t3code` and `pytest-dev/pytest`).
Recall: **100.00%** (103/103 ground-truth failing tests reproduced; missed=0).
Aggregate wall-clock speedup (`sum(full_s)/sum(sfci_s)`): **1.79x** (105.28s full vs 58.68s sfci) | Average skip rate: **78.1%**.
Per-repo speedups: pingdotgg/t3code (packages/shared): median 2.84x, aggregate 2.72x; pytest-dev/pytest (core suite): median 0.96x, aggregate 1.26x.

| Repo (MIT) | Case | Total | Selected | Skip % | GT Failing | Recall | Full (s) | sfci (s) | Speedup |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| pingdotgg/t3code (packages/shared) | comment-only edit (cliRelease.ts) | 1848 | 40 | 97.8% | 0 | 100.0% | 8.17 | 3.32 | 2.46x |
| pingdotgg/t3code (packages/shared) | cliRelease.ts tar command bug | 1848 | 43 | 97.7% | 1 | 100.0% | 8.83 | 3.42 | 2.59x |
| pingdotgg/t3code (packages/shared) | threadPullRequests.ts visibility bug | 1848 | 44 | 97.6% | 2 | 100.0% | 8.37 | 3.56 | 2.35x |
| pingdotgg/t3code (packages/shared) | markdownTaskList.ts plainText bug | 1848 | 45 | 97.6% | 2 | 100.0% | 8.18 | 2.88 | 2.84x |
| pingdotgg/t3code (packages/shared) | threadSearch.ts combining mark bug | 1848 | 43 | 97.7% | 3 | 100.0% | 8.75 | 2.82 | 3.11x |
| pingdotgg/t3code (packages/shared) | oauthCallback.ts URL parse bug | 1848 | 45 | 97.6% | 2 | 100.0% | 8.20 | 2.84 | 2.88x |
| pingdotgg/t3code (packages/shared) | hostRequest.ts mask email bug | 1848 | 43 | 97.7% | 1 | 100.0% | 8.26 | 2.79 | 2.96x |
| pytest-dev/pytest (core suite) | comment-only edit (nodes.py) | 625 | 21 | 96.6% | 0 | 100.0% | 15.66 | 4.88 | 3.21x |
| pytest-dev/pytest (core suite) | nodes.py norm_sep separator bug | 625 | 625 | 0.0% | 45 | 100.0% | 15.45 | 16.05 | 0.96x |
| pytest-dev/pytest (core suite) | assertion/rewrite.py rewrite_asserts bug | 625 | 620 | 0.8% | 47 | 100.0% | 15.43 | 16.12 | 0.96x |
