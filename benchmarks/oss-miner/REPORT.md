# sfci MIT-Only OSS Empirical Recall and Speedup Report

Evaluated **10** scenarios (**8** real failing bugs + comment-only controls) across strictly MIT-licensed repositories (`pingdotgg/t3code` and `pytest-dev/pytest`).
Overall empirical recall: **100.00%** (103/103 ground-truth failing tests reproduced; missed=0).
Average test skip rate: **82.2%** | Average wall-clock speedup: **8.86x**.

| Repo (MIT) | Case | Total | Selected | Skip % | GT Failing | Recall | Full (s) | sfci (s) | Speedup |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| pingdotgg/t3code (packages/shared) | comment-only edit (cliRelease.ts) | 1858 | 4 | 99.8% | 0 | 100.0% | 7.95 | 0.68 | 11.72x |
| pingdotgg/t3code (packages/shared) | cliRelease.ts tar command bug | 1858 | 5 | 99.7% | 1 | 100.0% | 8.12 | 0.67 | 12.12x |
| pingdotgg/t3code (packages/shared) | threadPullRequests.ts visibility bug | 1858 | 7 | 99.6% | 2 | 100.0% | 8.18 | 0.71 | 11.58x |
| pingdotgg/t3code (packages/shared) | markdownTaskList.ts plainText bug | 1858 | 7 | 99.6% | 2 | 100.0% | 8.37 | 0.69 | 12.08x |
| pingdotgg/t3code (packages/shared) | threadSearch.ts combining mark bug | 1858 | 7 | 99.6% | 3 | 100.0% | 7.96 | 0.68 | 11.79x |
| pingdotgg/t3code (packages/shared) | oauthCallback.ts URL parse bug | 1858 | 8 | 99.6% | 2 | 100.0% | 8.30 | 0.69 | 12.06x |
| pingdotgg/t3code (packages/shared) | hostRequest.ts mask email bug | 1858 | 5 | 99.7% | 1 | 100.0% | 8.70 | 0.71 | 12.18x |
| pytest-dev/pytest (core suite) | comment-only edit (nodes.py) | 304 | 22 | 92.9% | 0 | 100.0% | 11.76 | 3.82 | 3.08x |
| pytest-dev/pytest (core suite) | nodes.py path separator bug | 304 | 309 | 0.0% | 45 | 100.0% | 11.46 | 11.55 | 0.99x |
| pytest-dev/pytest (core suite) | assertion/rewrite.py rewrite_asserts bug | 304 | 210 | 32.0% | 47 | 100.0% | 11.74 | 11.46 | 1.02x |
