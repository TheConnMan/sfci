# sfci Real Historical MIT OSS Commit Replay Report

Every row below replays a genuine historical production-code commit diff from a strictly MIT-licensed public repository through the real `src/action-entry.ts` pipeline (including fast git+fs reconciliation, AST hashing, selection, and whole-file execution without `-t`). Zero synthetic mutations are included here (see `SYNTHETIC_MUTATIONS.md` for controlled synthetic mutations).

Replayed **30** real historical commits across **2** MIT repositories.
Empirical recall: **100.00%** (75/75 ground-truth failing tests reproduced; missed=0).
Aggregate wall-clock speedup (`sum(full_s)/sum(sfci_s)`): **1.81x** (286.28s full vs 158.33s sfci) | Average test skip rate: **62.3%**.

## Per-Repository Summary

| Repo (MIT) | Replayed Commits | Recall | Avg Skip % | Median Speedup | Aggregate Speedup |
| --- | ---: | ---: | ---: | ---: | ---: |
| pingdotgg/t3code (packages/shared) | 24 | 100.00% | 75.9% | 2.70x | 2.70x |
| pytest-dev/pytest (core suite) | 6 | 100.00% | 8.0% | 0.97x | 0.98x |

## Replayed Historical Commits

| Repo (MIT) | Commit | Subject | Total | Selected | Skip % | GT Failing | Recall | Full (s) | sfci (s) | Speedup |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| pingdotgg/t3code (packages/shared) | [`252fe84de1`](https://github.com/pingdotgg/t3code/commit/252fe84de19fd2ac9ea8e60ea1173689d1ff80bc) | fix(markdown): display math with a lone = or - line renders as one formula (#664 | 1848 | 417 | 77.4% | 2 | 100.0% | 8.60 | 3.35 | 2.57x |
| pingdotgg/t3code (packages/shared) | [`dec8daca0e`](https://github.com/pingdotgg/t3code/commit/dec8daca0e22c2de6ab2bd698dc788e6241963ce) | fix(server): replies that quote a skill now join the running turn (#65914) | 1848 | 388 | 79.0% | 1 | 100.0% | 8.47 | 3.58 | 2.37x |
| pingdotgg/t3code (packages/shared) | [`feb433be1e`](https://github.com/pingdotgg/t3code/commit/feb433be1e343bbc24ae8be987ac127382ff10f3) | fix(client-runtime): timeline no longer claims a watch on an ended pull request  | 1848 | 398 | 78.5% | 1 | 100.0% | 9.03 | 3.23 | 2.80x |
| pingdotgg/t3code (packages/shared) | [`6a821f181a`](https://github.com/pingdotgg/t3code/commit/6a821f181adebcce86264d66823eb150734a6e52) | fix(claude): reverting a refused message no longer ends background work (#66406) | 1848 | 429 | 76.8% | 1 | 100.0% | 8.48 | 3.14 | 2.70x |
| pingdotgg/t3code (packages/shared) | [`40261ac6b3`](https://github.com/pingdotgg/t3code/commit/40261ac6b309919bfd3575cea003d3e3d515c431) | fix(web): imported themes color CSS class, id and pseudo-class selectors (#65857 | 1848 | 404 | 78.1% | 1 | 100.0% | 8.94 | 3.46 | 2.58x |
| pingdotgg/t3code (packages/shared) | [`60d560c779`](https://github.com/pingdotgg/t3code/commit/60d560c7794ecb3b98e47d08d018cd7b78c96979) | fix(shared): count Rails schema dumps as generated in diffs (#65577) | 1848 | 441 | 76.1% | 2 | 100.0% | 8.67 | 3.04 | 2.85x |
| pingdotgg/t3code (packages/shared) | [`38aee532c8`](https://github.com/pingdotgg/t3code/commit/38aee532c86510737a191886fd73acb0f43810ee) | fix(shared): imported themes such as SynthWave '84 color strings in code (#65387 | 1848 | 404 | 78.1% | 1 | 100.0% | 8.78 | 3.38 | 2.60x |
| pingdotgg/t3code (packages/shared) | [`eff3ed7b0b`](https://github.com/pingdotgg/t3code/commit/eff3ed7b0b24e85fe542e00f29292397dd720f4e) | fix(shared): count Visual Basic test files as tests in diffs (#65323) | 1848 | 441 | 76.1% | 1 | 100.0% | 8.77 | 3.03 | 2.90x |
| pytest-dev/pytest (core suite) | [`f822919845`](https://github.com/pytest-dev/pytest/commit/f8229198459edd2083b38436fce6ba54eb30d826) | fix(rewrite): skip assertion rewriting in class bodies (#15476) | 625 | 324 | 48.2% | 2 | 100.0% | 16.18 | 15.11 | 1.07x |
| pytest-dev/pytest (core suite) | [`98b6887efe`](https://github.com/pytest-dev/pytest/commit/98b6887efeeb73a0b0e3703c4e313824183a7f8a) | Warn when `monkeypatch.setenv(prepend=...)` hits a set but empty variable, add ` | 625 | 625 | 0.0% | 1 | 100.0% | 16.22 | 16.61 | 0.98x |
| pytest-dev/pytest (core suite) | [`dcd0e636b4`](https://github.com/pytest-dev/pytest/commit/dcd0e636b4ce69021a9f607b060ea0056c339fd2) | Fix IndexError in Collector.repr_failure for CollectError without args | 625 | 625 | 0.0% | 1 | 100.0% | 16.21 | 16.65 | 0.97x |
| pytest-dev/pytest (core suite) | [`2348a08745`](https://github.com/pytest-dev/pytest/commit/2348a08745117305bd52a01326c600af3df6fc05) | config: preserve indentation and blank lines in help texts | 625 | 625 | 0.0% | 15 | 100.0% | 15.99 | 16.50 | 0.97x |
| pytest-dev/pytest (core suite) | [`98fcf2690f`](https://github.com/pytest-dev/pytest/commit/98fcf2690fef1477596fdb9be5a313b1870bfcd4) | Classify plugin startup import failures (#993) | 309 | 309 | 0.0% | 1 | 100.0% | 0.29 | 0.93 | 0.32x |
| pytest-dev/pytest (core suite) | [`cd1a87a915`](https://github.com/pytest-dev/pytest/commit/cd1a87a9157a58f881e8be0c0bfdad65b3fca1b5) | assertion/rewrite: always use checked-hash pyc invalidation | 625 | 625 | 0.0% | 4 | 100.0% | 15.77 | 16.33 | 0.97x |
| pingdotgg/t3code (packages/shared) | [`b1ad05ba15`](https://github.com/pingdotgg/t3code/commit/b1ad05ba15aca85873cf226d8294c8efc704c548) | fix(clients): pull request artifact links open the Artifacts tab (#64839) | 1848 | 404 | 78.1% | 1 | 100.0% | 8.28 | 3.04 | 2.72x |
| pingdotgg/t3code (packages/shared) | [`6abd1fd552`](https://github.com/pingdotgg/t3code/commit/6abd1fd552b2baf9c28101b544d2377d1c773da7) | fix(composer): adding a quote below a divider keeps the divider (#65818) | 1848 | 391 | 78.8% | 1 | 100.0% | 8.72 | 2.88 | 3.03x |
| pingdotgg/t3code (packages/shared) | [`38a3ed1bd1`](https://github.com/pingdotgg/t3code/commit/38a3ed1bd11810251e6ec52900e6e633517ebda0) | perf(server): more git reads on Windows start without a console host (#65050) | 1848 | 444 | 76.0% | 3 | 100.0% | 8.22 | 3.28 | 2.51x |
| pingdotgg/t3code (packages/shared) | [`4e9259b8df`](https://github.com/pingdotgg/t3code/commit/4e9259b8df3cbe7e8d229d3c28103845bc36a4fb) | fix(server): macOS without developer tools no longer reopens Apple's install dia | 1848 | 444 | 76.0% | 1 | 100.0% | 8.27 | 3.06 | 2.70x |
| pingdotgg/t3code (packages/shared) | [`3f38cc2267`](https://github.com/pingdotgg/t3code/commit/3f38cc2267d9fff2715b2bc899fe5ad84fa00952) | fix(shared): preview go.mod as text when Windows labels it as MPEG video (#64864 | 1848 | 828 | 55.2% | 2 | 100.0% | 8.95 | 3.40 | 2.63x |
| pingdotgg/t3code (packages/shared) | [`c2fda13356`](https://github.com/pingdotgg/t3code/commit/c2fda133563ea5937582dbdd812c138af9c7a68e) | refactor(markdown): file previews split long Markdown with a parser instead of r | 1848 | 388 | 79.0% | 7 | 100.0% | 7.64 | 2.47 | 3.10x |
| pingdotgg/t3code (packages/shared) | [`5d2e69c174`](https://github.com/pingdotgg/t3code/commit/5d2e69c174195d07530317899de7db0fa9b7650f) | fix(server): stop reporting Antigravity quota errors for managed accounts (#5749 | 1848 | 394 | 78.7% | 2 | 100.0% | 8.40 | 3.07 | 2.74x |
| pingdotgg/t3code (packages/shared) | [`7debdbe4ef`](https://github.com/pingdotgg/t3code/commit/7debdbe4ef09934e4dce57760335fc2c187fe32b) | fix(markdown): bare file URLs in chat are clickable (#65121) | 1848 | 588 | 68.2% | 5 | 100.0% | 8.53 | 3.39 | 2.52x |
| pingdotgg/t3code (packages/shared) | [`9e8ba4b833`](https://github.com/pingdotgg/t3code/commit/9e8ba4b83344d59cbde88e7964bcc07c639e814c) | fix(web): imported themes such as Catppuccin color diff code blocks (#64630) | 1848 | 404 | 78.1% | 1 | 100.0% | 8.57 | 3.52 | 2.43x |
| pingdotgg/t3code (packages/shared) | [`b76bd8b5cb`](https://github.com/pingdotgg/t3code/commit/b76bd8b5cb0cd3b29bfc45e85a69697fc87de47e) | feat(server): GitHub Copilot runs through its SDK as a built-in provider (#64534 | 1848 | 469 | 74.6% | 1 | 100.0% | 8.59 | 3.55 | 2.42x |
| pingdotgg/t3code (packages/shared) | [`8148e5bd9b`](https://github.com/pingdotgg/t3code/commit/8148e5bd9b152437e1edd65169caa2cd0a8a3e43) | fix(shared): accented letters in the static branch prefix are no longer dropped  | 1848 | 391 | 78.8% | 1 | 100.0% | 8.59 | 2.91 | 2.95x |
| pingdotgg/t3code (packages/shared) | [`9469342df3`](https://github.com/pingdotgg/t3code/commit/9469342df36acb995f6ba1b91d1a6ccb9c8fe4c4) | fix(shared): keep the skill menu closed for Unicode prices (#64363) | 1848 | 566 | 69.4% | 2 | 100.0% | 8.27 | 3.13 | 2.64x |
| pingdotgg/t3code (packages/shared) | [`40c2f88e9d`](https://github.com/pingdotgg/t3code/commit/40c2f88e9d3b7fdb0d60d64d1825a09b99f99009) | fix(mobile-nitro): tints stay valid for any theme colour (#64129) | 1848 | 405 | 78.1% | 10 | 100.0% | 8.67 | 3.33 | 2.60x |
| pingdotgg/t3code (packages/shared) | [`16bfd14525`](https://github.com/pingdotgg/t3code/commit/16bfd145255f690f97af651f6fe1f1c105c7b2e2) | fix(shared): branch search finds names typed without accents (#63580) | 1848 | 447 | 75.8% | 1 | 100.0% | 8.93 | 3.09 | 2.89x |
| pingdotgg/t3code (packages/shared) | [`028d0babcb`](https://github.com/pingdotgg/t3code/commit/028d0babcb3f79624b69e55b497143fa7c231dbe) | fix(server): turns Claude starts on its own can ask you and use T3 tools (#63072 | 1848 | 408 | 77.9% | 1 | 100.0% | 8.72 | 2.92 | 2.99x |
| pingdotgg/t3code (packages/shared) | [`b09092a3f2`](https://github.com/pingdotgg/t3code/commit/b09092a3f2966f1bbaebf3410b7b99a2f7a40cf1) | fix(usage): keep calendar-day keys in ISO format (#62454) | 1848 | 393 | 78.7% | 2 | 100.0% | 8.52 | 2.95 | 2.89x |
