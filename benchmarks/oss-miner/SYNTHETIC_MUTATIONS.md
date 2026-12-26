# sfci Synthetic Mutation Benchmark (MIT-Licensed Repos)

Every case below ran through the real `src/action-entry.ts` pipeline (including fast git+fs reconciliation, AST hashing, selection, and whole-file execution without `-t`). See `REPORT.md` for real historical OSS commit replays.

Evaluated **10** synthetic mutation and control cases across strictly MIT-licensed repositories (`pingdotgg/t3code` and `pytest-dev/pytest`).
Recall: **100.00%** (103/103 ground-truth failing tests reproduced; missed=0).
Aggregate wall-clock speedup (`sum(full_s)/sum(sfci_s)`): **1.86x** (105.46s full vs 56.74s sfci) | Average skip rate: **69.6%**.
Per-repo speedups: pingdotgg/t3code (packages/shared): median 2.85x, aggregate 2.84x; pytest-dev/pytest (core suite): median 1.01x, aggregate 1.27x.

| Repo (MIT) | Case | Total | Selected | Skip % | GT Failing | Recall | Full (s) | sfci (s) | Speedup |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| pingdotgg/t3code (packages/shared) | comment-only edit (cliRelease.ts) | 1848 | 388 | 79.0% | 0 | 100.0% | 8.37 | 2.88 | 2.91x |
| pingdotgg/t3code (packages/shared) | cliRelease.ts tar command bug | 1848 | 389 | 79.0% | 1 | 100.0% | 8.27 | 2.91 | 2.84x |
| pingdotgg/t3code (packages/shared) | threadPullRequests.ts visibility bug | 1848 | 391 | 78.8% | 2 | 100.0% | 9.32 | 3.20 | 2.91x |
| pingdotgg/t3code (packages/shared) | markdownTaskList.ts plainText bug | 1848 | 388 | 79.0% | 2 | 100.0% | 8.78 | 3.04 | 2.88x |
| pingdotgg/t3code (packages/shared) | threadSearch.ts combining mark bug | 1848 | 391 | 78.8% | 3 | 100.0% | 8.74 | 3.26 | 2.68x |
| pingdotgg/t3code (packages/shared) | oauthCallback.ts URL parse bug | 1848 | 392 | 78.8% | 2 | 100.0% | 8.46 | 2.97 | 2.84x |
| pingdotgg/t3code (packages/shared) | hostRequest.ts mask email bug | 1848 | 389 | 79.0% | 1 | 100.0% | 8.13 | 2.85 | 2.85x |
| pytest-dev/pytest (core suite) | comment-only edit (nodes.py) | 625 | 27 | 95.7% | 0 | 100.0% | 15.33 | 4.69 | 3.27x |
| pytest-dev/pytest (core suite) | nodes.py norm_sep separator bug | 625 | 625 | 0.0% | 45 | 100.0% | 14.98 | 15.97 | 0.94x |
| pytest-dev/pytest (core suite) | assertion/rewrite.py rewrite_asserts bug | 625 | 324 | 48.2% | 47 | 100.0% | 15.09 | 14.96 | 1.01x |
