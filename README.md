<img src="sfci.svg" width="520" alt="sfci · Stupid Fast CI">

# Stupid fast and simple CI. Test only what changed.

![sfci demo](docs/sfci_launch.gif)

Drop-in GitHub Action and CLI for stock `ubuntu-latest` runners. No custom containers, no warm pools, no committed cache files. Designed for unit and component suites (Vitest, `node --test`, pytest, and Cargo) paired with a mandatory full run in the merge queue; tests touching databases, network sockets, subprocesses, native Node addons, or secret env vars stay `unskippable` by design.

## Install

```yaml
on:
  push:
    branches: [main]
  pull_request:
  merge_group:

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0, filter: blob:none }
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npm ci
      - uses: TheConnMan/sfci@v1
        with:
          language: auto
          hmac-key: ${{ secrets.SFCI_HMAC_KEY }}
```

Pushes to `main` record a compact string-interned dependency graph into `actions/cache`. For pytest, a push with a warm graph re-records only the affected tests and merges them in (`run-all=false`); delete the cache to force a full recording. PRs run only tests whose AST, file, directory, or env inputs changed, including on diverged branches and blobless (`fetch-depth: 0`, `filter: blob:none`) clones. `merge_group` automatically runs in `audit` mode (full suite, alerting if PR selection would have skipped any failing test). Pure Python and Rust workflows can omit `actions/setup-node` because the action provisions a private Node 22 for its own steps without changing the job `PATH` or the project's Node version, and caches its own runtime dependencies. `node --test` suites still need Node 22.18+ on the project runtime. Anything unrecognized, corrupt, or unparseable fails open to the full suite. `hmac-key` is optional (any random string in repo secrets); omit it to run zero-secret, or set it to let non-secret env-reading tests, and pytest tests that spawn subprocesses, skip safely via keyed digests.

## Live results

All runs used stock `ubuntu-latest` runners or `src/action-entry.ts` with exact per-test failing-ID verification (`gt_failed <= sel_failed`). Across the hardened 6-repo corpus (60 TypeScript and Python commits reproducing 301/301 runtime test-assertion failures plus 4 Rust compile-error replays on `ratatui/ratatui`), the 10-repo MIT OSS sweep (105 commits, 729/729 failing test IDs), and 171 adversarial gauntlet cases, `sfci` recorded 0 escapes. Modular suites see large skip rates and speedups; tightly coupled core-hub edits safely run near-full without missing failures.

| Repo / Suite | What ran | Before | With `sfci` | Escapes / Status | Proof |
| --- | --- | ---: | ---: | --- | --- |
| `pingdotgg/t3code` PR #66142 (verbatim) | Cold `ubuntu-latest` test job (1,845 tests) | 57s job (27.0s Vitest) | **20s to 33s** job (**1.4s to 2.8s** Vitest, 91.3% skipped) | 0 escapes (2 / 2 green) | [PR #5](https://github.com/TheConnMan/t3code/pull/5) |
| `pingdotgg/t3code` PR #66142 (verbatim) | Cold `sfci lint` (`tsc`, 374 files) | 13.4s `tsc` | **5.2s to 5.7s** (2/374 files, 99.5% skipped) | 0 escapes (2 / 2 green) | [PR #5](https://github.com/TheConnMan/t3code/pull/5) |
| `TheConnMan/t3code` PR #1 | Cold `ubuntu-latest` single-fn PR (1,846 tests) | 57s job (27.0s Vitest) | **30s** job (**3.3s** Vitest, 91.5% skipped; `tsc` **2.2s**) | Green (in video) | [Run 52036198246](https://github.com/TheConnMan/t3code/actions/runs/52036198246) |
| `TheConnMan/t3code` bug PR | Planted regression in `changedFileKind.ts` | Fails full suite | **Caught red** in 43s (5.8s Vitest, 91.5% skipped) | 0 escapes (2 / 2 caught) | [Run 52036357090](https://github.com/TheConnMan/t3code/actions/runs/52036357090) |
| `vueuse/vueuse` | 15 historical bug commits (687 tests) | 21.5s avg full | **5.2s avg** (**5.55x** median, 82.6% skipped) | 0 escapes (21 / 21 caught) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `honojs/hono` (Vitest 5 multi-project) | 16 historical commits (5,846 tests) | 13.48s avg full | **3.50x** median speedup (92.9% avg skip, up to 7.35x) | 0 escapes (49 / 49 caught) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `pingdotgg/t3code` (`packages/shared`) | 16 historical commits (1,845 tests) | 14.14s avg full | **2.79x** median speedup (85.5% avg skip) | 0 escapes (32 / 32 caught) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `tiangolo/typer` (Python pytest) | 7 historical bug commits (588 tests) | 17.3s avg full | 17.5s avg (**40.5%** skipped, `strace` on) | 0 escapes (88 / 88 caught) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `psf/black` (Python pytest) | 10 historical commits (651 tests) | 45.2s avg full | **1.10x** agg (up to **5.59x** / 59.4% skip on CLI edits; runs full on core formatter) | 0 escapes (10 / 10 caught) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `fastapi/fastapi` (Python pytest) | 12 core-hub commits (3,309 tests) | 26.2s avg full | **0.94x** agg (0.1% skip; core routing/OpenAPI hubs run full safely) | 0 escapes (186 / 186 caught) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `ratatui/ratatui` (Rust workspace) | 4 compile-error replays (89 workspace targets) | 2.75s avg full | **0.75x** agg (up to **1.81x** on macro crate; 5.9% avg skip) | 0 escapes (4 / 4 caught) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `pytest-dev/pytest` (self-hosting) | 6 core commits (625 tests) | 18.6s avg full | **0.99x** agg (5.5% avg skip, up to 32.3% / 1.16x) | 0 escapes (24 / 24 caught) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| 10-repo MIT OSS sweep (total) | 105 bug commits (`t3code`, `vueuse`, `hono`, `svelte`, `typer`, `anyio`, `attrs`, `loguru`, `poetry-core`, `pydantic-settings`) | Full suite | Selective or fail-open | 0 escapes (729 / 729 caught) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| Adversarial gauntlet | 102 Python (`strace`) + 52 TS/Node + 17 Rust | 171 cases | **171 / 171** pass | 0 escapes | [gauntlet](benchmarks/gauntlet/run-gauntlet.py) |

## How it works

![sfci architecture](docs/architecture.png)

## Selective lint and local dev loop

```bash
# Selective lint / signature-aware typecheck (Biome, ESLint, Ruff, Prettier, tsc, rustfmt, clippy)
node src/cli.ts lint --tool auto --base origin/main --scope .

# Local agent / dev inner loop
SFCI_INPUT_MODE=record SFCI_INPUT_LANGUAGE=auto SFCI_INPUT_SCOPE=. node src/action-entry.ts
SFCI_INPUT_MODE=select SFCI_INPUT_LANGUAGE=auto SFCI_INPUT_SCOPE=. node src/action-entry.ts
```

Supports Vitest 2/3/4/5 (including `vp test`, `test.projects`, `it.concurrent`, and `tsconfig` path aliases), `node --test` (Node 22.18+), pytest (Python 3.12+ with Linux `strace --seccomp-bpf` and `pytest-xdist`), Cargo (`cargo test` / `cargo-nextest`), Biome, ESLint, Ruff, Prettier, `tsc`, `rustfmt`, and `clippy`. Details in [DESIGN.md](DESIGN.md) and [REPORT.md](benchmarks/oss-miner/REPORT.md).

MIT. [Open `sfci.svg`](sfci.svg?raw=true) locally to roll the logo drum.
