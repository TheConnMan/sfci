# sfci Historical Reverse-Patch MIT OSS Commit Replay Report

Methodology: Each row replays a genuine historical production-code commit diff in reverse (`git diff C C~1 -- <prod_files>`) against the current passing HEAD of a strictly MIT-licensed public repository, using the real `src/action-entry.ts` pipeline (with Linux `strace` enabled on Python, Vitest `loadConfigFromFile` + whole-file execution without `-t`, and structured per-test failing-ID containment `gt_failed <= sel_failed` from both pytest and Vitest JSON reports). These are reverse-patch commit replays rather than historical CI workflow-run pairs (see `mine.py` for GitHub API CI-pair mining and `SYNTHETIC_MUTATIONS.md` for controlled synthetic mutations).

Skipped repo note: `colinhacks/zod` uses Vitest 4 multi-project workspaces (`test.projects` referencing `./vitest.compile.config.ts` and `typecheck.enabled: true` at the repository root), so standalone `packages/zod` Vitest invocation fails on startup even without sfci.

Replayed **22** historical reverse-patch commits across **2** MIT repositories.
Empirical per-test failing-ID recall: **100.00%** (56/56 ground-truth failing test IDs reproduced; missed=0).
Aggregate wall-clock speedup (`sum(full_s)/sum(sfci_s)`): **1.51x** (211.42s full vs 140.41s sfci) | Average test skip rate: **64.7%**.

## Per-Repository Summary

| Repo (MIT) | Replayed Commits | Recall | Avg Skip % | Record (s) | Median Speedup | Aggregate Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| pingdotgg/t3code (packages/shared) | 16 | 100.00% | 88.9% | 13.40s | 2.33x | 2.35x |
| pytest-dev/pytest (core suite) | 6 | 100.00% | 0.1% | 71.31s | 0.94x | 0.94x |

## Replayed Historical Commits

| Repo (MIT) | Commit | Subject | Total | Selected | Skip % | GT Failing | Recall | Full (s) | sfci (s) | Speedup |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| pingdotgg/t3code (packages/shared) | [`252fe84de1`](https://github.com/pingdotgg/t3code/commit/252fe84de19fd2ac9ea8e60ea1173689d1ff80bc) | fix(markdown): display math with a lone = or - line renders as one formula (#664 | 1848 | 616 | 66.7% | 2 | 100.0% | 8.25 | 3.83 | 2.16x |
| pingdotgg/t3code (packages/shared) | [`dec8daca0e`](https://github.com/pingdotgg/t3code/commit/dec8daca0e22c2de6ab2bd698dc788e6241963ce) | fix(server): replies that quote a skill now join the running turn (#65914) | 1848 | 193 | 89.6% | 1 | 100.0% | 8.17 | 3.49 | 2.34x |
| pingdotgg/t3code (packages/shared) | [`feb433be1e`](https://github.com/pingdotgg/t3code/commit/feb433be1e343bbc24ae8be987ac127382ff10f3) | fix(client-runtime): timeline no longer claims a watch on an ended pull request  | 1848 | 73 | 96.0% | 1 | 100.0% | 8.23 | 3.43 | 2.40x |
| pingdotgg/t3code (packages/shared) | [`6a821f181a`](https://github.com/pingdotgg/t3code/commit/6a821f181adebcce86264d66823eb150734a6e52) | fix(claude): reverting a refused message no longer ends background work (#66406) | 1848 | 81 | 95.6% | 1 | 100.0% | 8.15 | 3.57 | 2.28x |
| pingdotgg/t3code (packages/shared) | [`40261ac6b3`](https://github.com/pingdotgg/t3code/commit/40261ac6b309919bfd3575cea003d3e3d515c431) | fix(web): imported themes color CSS class, id and pseudo-class selectors (#65857 | 1848 | 56 | 97.0% | 1 | 100.0% | 8.22 | 3.58 | 2.30x |
| pingdotgg/t3code (packages/shared) | [`60d560c779`](https://github.com/pingdotgg/t3code/commit/60d560c7794ecb3b98e47d08d018cd7b78c96979) | fix(shared): count Rails schema dumps as generated in diffs (#65577) | 1848 | 93 | 95.0% | 2 | 100.0% | 8.19 | 3.31 | 2.48x |
| pingdotgg/t3code (packages/shared) | [`38aee532c8`](https://github.com/pingdotgg/t3code/commit/38aee532c86510737a191886fd73acb0f43810ee) | fix(shared): imported themes such as SynthWave '84 color strings in code (#65387 | 1848 | 56 | 97.0% | 1 | 100.0% | 8.34 | 3.35 | 2.49x |
| pingdotgg/t3code (packages/shared) | [`eff3ed7b0b`](https://github.com/pingdotgg/t3code/commit/eff3ed7b0b24e85fe542e00f29292397dd720f4e) | fix(shared): count Visual Basic test files as tests in diffs (#65323) | 1848 | 93 | 95.0% | 1 | 100.0% | 8.13 | 3.19 | 2.55x |
| pingdotgg/t3code (packages/shared) | [`b1ad05ba15`](https://github.com/pingdotgg/t3code/commit/b1ad05ba15aca85873cf226d8294c8efc704c548) | fix(clients): pull request artifact links open the Artifacts tab (#64839) | 1848 | 56 | 97.0% | 1 | 100.0% | 8.11 | 3.39 | 2.39x |
| pingdotgg/t3code (packages/shared) | [`6abd1fd552`](https://github.com/pingdotgg/t3code/commit/6abd1fd552b2baf9c28101b544d2377d1c773da7) | fix(composer): adding a quote below a divider keeps the divider (#65818) | 1848 | 193 | 89.6% | 1 | 100.0% | 8.54 | 3.53 | 2.42x |
| pingdotgg/t3code (packages/shared) | [`38a3ed1bd1`](https://github.com/pingdotgg/t3code/commit/38a3ed1bd11810251e6ec52900e6e633517ebda0) | perf(server): more git reads on Windows start without a console host (#65050) | 1848 | 96 | 94.8% | 3 | 100.0% | 8.19 | 3.55 | 2.31x |
| pingdotgg/t3code (packages/shared) | [`4e9259b8df`](https://github.com/pingdotgg/t3code/commit/4e9259b8df3cbe7e8d229d3c28103845bc36a4fb) | fix(server): macOS without developer tools no longer reopens Apple's install dia | 1848 | 96 | 94.8% | 1 | 100.0% | 8.43 | 3.68 | 2.29x |
| pingdotgg/t3code (packages/shared) | [`3f38cc2267`](https://github.com/pingdotgg/t3code/commit/3f38cc2267d9fff2715b2bc899fe5ad84fa00952) | fix(shared): preview go.mod as text when Windows labels it as MPEG video (#64864 | 1848 | 842 | 54.4% | 2 | 100.0% | 8.73 | 3.89 | 2.24x |
| pingdotgg/t3code (packages/shared) | [`c2fda13356`](https://github.com/pingdotgg/t3code/commit/c2fda133563ea5937582dbdd812c138af9c7a68e) | refactor(markdown): file previews split long Markdown with a parser instead of r | 1848 | 47 | 97.5% | 7 | 100.0% | 7.72 | 3.35 | 2.30x |
| pingdotgg/t3code (packages/shared) | [`5d2e69c174`](https://github.com/pingdotgg/t3code/commit/5d2e69c174195d07530317899de7db0fa9b7650f) | fix(server): stop reporting Antigravity quota errors for managed accounts (#5749 | 1848 | 98 | 94.7% | 2 | 100.0% | 8.12 | 3.49 | 2.33x |
| pingdotgg/t3code (packages/shared) | [`7debdbe4ef`](https://github.com/pingdotgg/t3code/commit/7debdbe4ef09934e4dce57760335fc2c187fe32b) | fix(markdown): bare file URLs in chat are clickable (#65121) | 1848 | 602 | 67.4% | 5 | 100.0% | 8.61 | 3.48 | 2.48x |
| pytest-dev/pytest (core suite) | [`f822919845`](https://github.com/pytest-dev/pytest/commit/f8229198459edd2083b38436fce6ba54eb30d826) | fix(rewrite): skip assertion rewriting in class bodies (#15476) | 625 | 620 | 0.8% | 2 | 100.0% | 15.88 | 16.85 | 0.94x |
| pytest-dev/pytest (core suite) | [`98b6887efe`](https://github.com/pytest-dev/pytest/commit/98b6887efeeb73a0b0e3703c4e313824183a7f8a) | Warn when `monkeypatch.setenv(prepend=...)` hits a set but empty variable, add ` | 625 | 625 | 0.0% | 1 | 100.0% | 15.47 | 16.30 | 0.95x |
| pytest-dev/pytest (core suite) | [`dcd0e636b4`](https://github.com/pytest-dev/pytest/commit/dcd0e636b4ce69021a9f607b060ea0056c339fd2) | Fix IndexError in Collector.repr_failure for CollectError without args | 625 | 625 | 0.0% | 1 | 100.0% | 15.94 | 16.75 | 0.95x |
| pytest-dev/pytest (core suite) | [`2348a08745`](https://github.com/pytest-dev/pytest/commit/2348a08745117305bd52a01326c600af3df6fc05) | config: preserve indentation and blank lines in help texts | 625 | 625 | 0.0% | 15 | 100.0% | 15.71 | 16.85 | 0.93x |
| pytest-dev/pytest (core suite) | [`98fcf2690f`](https://github.com/pytest-dev/pytest/commit/98fcf2690fef1477596fdb9be5a313b1870bfcd4) | Classify plugin startup import failures (#993) | 309 | 309 | 0.0% | 1 | 100.0% | 0.30 | 1.09 | 0.28x |
| pytest-dev/pytest (core suite) | [`cd1a87a915`](https://github.com/pytest-dev/pytest/commit/cd1a87a9157a58f881e8be0c0bfdad65b3fca1b5) | assertion/rewrite: always use checked-hash pyc invalidation | 625 | 625 | 0.0% | 4 | 100.0% | 16.00 | 16.47 | 0.97x |
