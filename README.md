<img src="sfci.svg" width="520" alt="sfci · Stupid Fast CI">

# Stupid fast and simple CI. Test only what changed.

![sfci demo](docs/sfci_launch.gif)

Drop-in GitHub Action and CLI for stock `ubuntu-latest` runners. No custom containers, no warm pools, no committed cache files. Version 2 adds distributed tracing for Playwright end-to-end suites on top of the unit selection engine, so Python (`pytest` plus Playwright) and TypeScript (`@playwright/test`) browser tests can skip the same way Vitest, `node --test`, pytest unit tests, and Cargo tests already do. Tests touching Redis, queues, external APIs, or other services sfci cannot causally track stay `unskippable` by design, and anything unrecognized fails open to the full suite. Details for the graph schema, ports, tracers, and merger live in [DESIGN.md](DESIGN.md).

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
      - uses: TheConnMan/sfci@v2
        with:
          language: auto
          hmac-key: ${{ secrets.SFCI_HMAC_KEY }}
```

Pushes to `main` record a compact string-interned dependency graph into `actions/cache`. For pytest, a push with a warm graph re-records only the affected tests and merges them in (`run-all=false`); delete the cache to force a full recording. PRs run only tests whose AST, file, directory, or env inputs changed, including on diverged branches and blobless (`fetch-depth: 0`, `filter: blob:none`) clones. Pure Python and Rust workflows can omit `actions/setup-node` because the action provisions a private Node 22 for its own steps without changing the job `PATH` or the project's Node version, and caches its own runtime dependencies. `node --test` suites still need Node 22.18+ on the project runtime. Anything unrecognized, corrupt, or unparseable fails open to the full suite. `hmac-key` is optional (any random string in repo secrets); omit it to run zero-secret, or set it to let non-secret env-reading tests, and pytest tests that spawn subprocesses, skip safely via keyed digests. Secret-like env vars stay `unskippable` unless you list them in `hmac-tracked-env-keys`, which requires an `hmac-key` of at least 32 bytes and stores keyed HMAC digests only. Full-env reads always stay `unskippable`.

## Usage by stack

1. Python unit tests (`pytest`): set `language: auto` or `language: python`. sfci records per-test function hashes, file assets, subprocess touches, and env digests, then selects on PRs. Set `pytest-args` for extra pytest arguments.
2. Python plus Playwright (`pytest` driving Playwright browser tests): set `language: auto` so Playwright projects are detected, or `language: playwright` to force the Playwright path alongside the Python suite in the same scope. sfci traces the browser with raw CDP, traces the local backend server in process and in subprocesses, and merges both traces into one graph. SQLite, Postgres, and MySQL reads and writes are tracked causally per database instance, while Redis, queues, and external APIs stay `unskippable` because sfci cannot prove their causal edges.
3. TypeScript and JavaScript unit tests: set `language: auto` (or `vitest`, `node-test`, or `ts` for one stack) and sfci handles Vitest, `node --test`, and TypeScript typecheck selection. Set `vitest-config`, `vitest-args`, or `node-test-args` when the project needs them.
4. TypeScript plus Playwright (`@playwright/test`): set `language: auto`, or `language: playwright` to force the Playwright path. sfci launches Chromium with raw CDP, preloads the Node server with `--import` tracing, resolves bundled browser code through source maps, and merges browser and server traces through the same pure domain merger Python uses. Set `playwright-config` and `playwright-args` (for example `--project chromium`) when needed, and set `record-workers: "1"` when a shared local server needs single-worker recording for higher V8 precision.
5. Rust (`cargo`): set `language: auto` or `language: rust`. sfci hashes Rust items, reads the `cargo metadata` crate graph, and selects affected `cargo test` targets. Set `cargo-args` for extra arguments and `cargo-runner: nextest` for `cargo-nextest`.

For Vite apps behind Playwright, enable source maps and the build manifest so bundled browser code and built CSS or HTML resolve back to tracked sources precisely. The recommended Vite config is `build: { sourcemap: true, manifest: true }`. Without that, sfci still fails open soundly, but selection skips less because unproven bundled code stays `unskippable`.

### Modes

1. `mode: auto` (default): record on the default branch, select on pull requests, and audit on `merge_group` events.
2. `mode: record`: run the suite under tracing and save the graph (for Python with a warm graph, sfci incrementally re-records only affected tests and falls back to a full recording whenever selection runs everything). Caches save only on passing default-branch record runs.
3. `mode: select`: restore the cached graph and run only the affected tests for the diff.
4. `mode: audit`: run the full suite, then report any failing test that selection would have skipped as an escape (`audit-escapes` output). `merge_group` audit applies to repositories with a GitHub merge queue enabled, and `mode: audit` can also be invoked explicitly on pull requests to check selection parity without a merge queue. As in v1, an optional `canary-rate` also audits a fraction of skipped tests on PRs.

### Honest boundaries

1. Record overhead on large suites measured 1.05x to 1.27x in the v2 proofs below. Tiny suites pay more, because fixed snapshot hashing dominates: the 6-test Python Playwright kitchen sink replay recorded at 2.287x in audit hook tracing mode (the `strace` variant measured 3.3x to 9.8x there), while the amortized 20-test gauntlet benchmark stays the record overhead gate at 1.24x.
2. Database causality covers SQLite, Postgres, and MySQL through hooked drivers, SQL parsing, and boot-time trigger, view, and foreign-key introspection, including `SAVEPOINT`, `TRUNCATE`, and `DROP SCHEMA` reset barriers. Redis, message queues, and external APIs have no hooked causal tracking, so tests touching them stay `unskippable` and fail open rather than risk an escape.
3. Browser precision depends on resolvable bundles. A served chunk with a `.js.map`, a byte-bound esbuild metafile, or an exact Vite manifest entry resolves to its source files. Anything else is marked `missing-sourcemap` and runs, with a Step Summary hint telling you what to enable. Non-Chromium browser engines (Firefox and WebKit) also stay `unskippable`.

## Verified v2 results

### Large MIT OSS Playwright proofs

Every row below ran the real `src/action-entry.ts` pipeline. Local replays plant one edit, measure a full uninstrumented ground truth run, then require ground truth failing IDs to be contained in sfci failing IDs. Live runs executed on stock `ubuntu-latest` GitHub Actions runners in the public fork `TheConnMan/router` with `build.sourcemap: true` and `build.manifest: true`, with the push record run saving the graph cache that later runs restored. Full method, per-case timings, and earlier attempt disclosures live in [REPORT.md](benchmarks/oss-miner/REPORT.md).

| Proof | Suite | Record overhead | Skip range | Escapes | Evidence |
| --- | --- | ---: | ---: | ---: | --- |
| TanStack/router (MIT, local) | 206 `@playwright/test` tests | 1.267x (46.81s clean full, 59.28s record) | 66.0% clean; 55.8% to 66.0% on modular route, layout, and HTML edits; 0.0% on global CSS edit | 0 | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| posit-dev/py-shiny (MIT, local) | 6-test Playwright kitchen sink | 2.287x on this tiny suite (fixed snapshot hashing dominates) | 0.0% (sound run-all for app edits) | 0 | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| Live push record, `TheConnMan/router` | 206 `@playwright/test` tests on `ubuntu-latest` | 1.05x job wall (147s vs 140s baseline) | 0.0% (record) | n/a | [Run 53217794451](https://github.com/TheConnMan/router/actions/runs/53217794451) |
| Live clean PR, `TheConnMan/router` | Leaf route comment on `ubuntu-latest` | n/a | 60.2% (82 of 206 selected) | 0 (`audit-escapes=0`) | [Run 53218540558](https://github.com/TheConnMan/router/actions/runs/53218540558) |
| Live planted bug PR, `TheConnMan/router` | Home heading edit on `ubuntu-latest` | n/a | 50.0% (103 of 206 selected) | 0 (`audit-escapes=0`, caught red with 3 heading failures) | [Run 53218544562](https://github.com/TheConnMan/router/actions/runs/53218544562) |

Zero leaked secrets were verified in the cached graph on the push, clean, and planted live runs: the dummy ambient secret and the HMAC key never appear in `.sfci/graph.json`, no `envHmacKey` field is present, and the dummy secret name is absent from the env snapshot. The planted audit job concludes failure because the planted bug fails the full audit run, while `audit-escapes=0` records that selection contained every ground truth failure. Merge queue is not enabled on the fork, so the live audit parity ran as explicit `mode: audit` on each pull request, which is the same engine `merge_group` invokes.

### Adversarial gauntlet

The end-to-end adversarial gauntlet runs through the real `src/action-entry.ts` shipping path with ground truth failure containment on every case. Current total is 233 cases with 0 escapes: 111 Python, 24 Python E2E, 27 TS E2E, 54 TS, and 17 Rust. Run it locally with `python3 benchmarks/gauntlet/run-gauntlet.py`. Missing Playwright or Chromium there is a hard error, never a skip.

## Live results

### GitHub Actions proofs (`TheConnMan/t3code`, `packages/shared`, `sfci@v1` at `f8266b7`)

All live runs executed on fresh `ubuntu-latest` VMs with `fetch-depth: 0`, `filter: blob:none`, and warm `pnpm`/Vite caches (attempt 1, zero retries) against `TheConnMan/sfci@v1` at `f8266b7` (later commits on `main` added Python subprocess tracing and incremental Python recording without changing TypeScript test or lint selection). Baseline and record timings come from the same `main` commit ([Run 52123817209](https://github.com/TheConnMan/t3code/actions/runs/52123817209): uninstrumented full Vitest took **28.3s** test step / **27.8s** Vitest / **72s** job wall across 1,858 passing tests; `mode: record` took **33.2s** test step / **31.6s** Vitest / **88s** job wall and wrote the graph to `actions/cache`; full `tsc --noEmit` took **9.7s** in `baseline-typecheck-shared` and **12.9s** in `typecheck-shared`). Both PR runs restored that cached graph. Full job wall times include ~35s of `fetch-depth: 0` checkout on a 66k-commit repository plus ~14s of dependency restore in both baseline and `sfci` jobs. Because Vitest executes whole selected files without `-t`, Vitest ran 164 tests across 8 files on PR #5 (161 / 1,845 recorded tests selected) and 158 across 7 files on PR #6 (155 / 1,845 selected).

| Workflow proof | Scope / Change | Baseline (no `sfci`) | With `sfci@v1` (`f8266b7`) | Result | Proof |
| --- | --- | ---: | ---: | --- | --- |
| `pingdotgg/t3code` PR #66142 (verbatim fork replay) | Test job (1,845 tracked tests) | 28.3s step / 27.8s Vitest (72s job) | **5.3s** step / **2.4s** Vitest (**91.3%** skipped, 65s job) | Attempt 1 green (161 / 1,845 selected) | [PR #5](https://github.com/TheConnMan/t3code/pull/5) · [Run 52124115701](https://github.com/TheConnMan/t3code/actions/runs/52124115701) |
| `pingdotgg/t3code` PR #66142 (verbatim fork replay) | `sfci lint` (`tsc`, 374 files) | 9.7s `tsc` (59s job) | **7.4s** (`5 / 374` files, **98.7%** skipped, 49s job) | Attempt 1 green | [PR #5](https://github.com/TheConnMan/t3code/pull/5) · [Run 52124115701](https://github.com/TheConnMan/t3code/actions/runs/52124115701) |
| `TheConnMan/t3code` planted bug PR | 1-line regression in `changedFileKind.ts` (test job) | Fails full suite (28.3s step) | **4.9s** step / **2.5s** Vitest (**91.6%** skipped, 62s job) | **Caught red** on attempt 1 (2 / 2 failing tests) | [PR #6](https://github.com/TheConnMan/t3code/pull/6) · [Run 52124307045](https://github.com/TheConnMan/t3code/actions/runs/52124307045) |
| `TheConnMan/t3code` planted bug PR | `sfci lint` (`tsc`, 374 files) | 9.7s `tsc` (59s job) | **3.0s** (`1 / 374` files, **99.7%** skipped, 60s job) | Attempt 1 green | [PR #6](https://github.com/TheConnMan/t3code/pull/6) · [Run 52124307045](https://github.com/TheConnMan/t3code/actions/runs/52124307045) |

### Historical reverse-patch MIT OSS corpus

Every OSS row below is generated deterministically from committed per-commit rows in [results.json](benchmarks/oss-miner/results.json) by [replay.py](benchmarks/oss-miner/replay.py) (reversing historical production diffs onto `HEAD` through `src/action-entry.ts` with exact per-test failing-ID containment `gt_failed <= sel_failed`; 2 ground-truth collection collapses were skipped and logged in [REPORT.md](benchmarks/oss-miner/REPORT.md)). `Avg full` is the raw test runner; `Avg sfci` is full `action-entry.ts` wall time including selection, graph load, and Linux `strace`. Across **74** TypeScript and Python runtime-assertion commits (**340 / 340** failing test IDs), **4** Rust compile-error replays on `ratatui/ratatui` (**4 / 4** caught, tracked separately), and **233** adversarial gauntlet cases, `sfci` recorded **0 escapes**. Modular TypeScript suites see strong speedups (**2.36x to 2.67x** aggregate, up to **4.46x** median); tightly coupled Python core hubs and short Rust compile replays safely run near-full with tracing overhead (**1.08x** aggregate across all 78 commits: 1910.49s full vs 1774.62s `sfci`).

| Repo / Suite (MIT) | Commits & Subset | Record (s) | Avg Full | Avg `sfci` (Skip %, Med / Agg) | Recall / Status | Proof |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `pingdotgg/t3code` (TS Vitest) | 12 commits (`packages/shared`, 1,858 tests) | 19.4s | 11.3s | **4.2s** (87.6% skip; **2.67x** med / **2.67x** agg) | 18 / 18 (0 missed) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `honojs/hono` (TS Vitest 5) | 16 commits (`--project main` `src/`, 5,862 tests) | 17.0s | 8.4s | **3.6s** (93.0% skip; **4.46x** med / **2.36x** agg) | 57 / 57 (0 missed) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `vueuse/vueuse` (TS Vitest) | 12 commits (`unit` + `server` projects, 941 to 968 tests) | 33.8s | 26.0s | **21.3s** (19.3% skip; 0.98x med / **1.22x** agg) | 18 / 18 (0 missed) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `psf/black` (Python pytest) | 10 commits (`test_format` + `test_black`, 651 tests) | 70.9s | 36.1s | **31.6s** (11.9% skip; 1.00x med / **1.14x** agg) | 10 / 10 (0 missed) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `pytest-dev/pytest` (Python pytest) | 5 commits (5 core `testing/` files, 640 tests) | 147.2s | 14.7s | 16.2s (5.8% skip; 0.94x med / 0.91x agg) | 19 / 19 (0 missed) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `fastapi/typer` (Python pytest) | 8 commits (core suite, excl. `test_tutorial`, 745 tests) | 215.6s | 82.2s | 90.9s (5.6% skip; 0.95x med / 0.90x agg) | 31 / 31 (0 missed) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `fastapi/fastapi` (Python pytest) | 11 commits (core suite, 6 paths excl., 3,331 tests) | 235.3s | 20.3s | 23.6s (0.8% skip; 0.86x med / 0.86x agg) | 187 / 187 (0 missed) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `ratatui/ratatui` (Rust Cargo) | 4 compile-error replays (89 workspace targets) | 60.8s | 3.3s | 7.0s (5.9% skip; 0.64x med / 0.47x agg) | 4 / 4 compile errors | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| Adversarial gauntlet | 111 Python + 24 Python E2E + 27 TS E2E + 54 TS + 17 Rust | n/a | 233 cases | **233 / 233** pass (single command) | 0 escapes | [gauntlet](benchmarks/gauntlet/run-gauntlet.py) |

## How it works

![sfci architecture](docs/architecture.png)

One pure domain selector (`src/domain/selector.ts`) owns selection for every language and for E2E graphs. Language adapters record traces and hashes, the driven ports collect NDJSON spans and resolve source maps, and `mergeDistributedTraces` in `src/domain/e2e-merge.ts` merges browser and server traces into the unified v3 graph before selection runs. Adapters never duplicate selection logic. The full topology, signal ownership rules, and component contracts live in [DESIGN.md](DESIGN.md).

## Selective lint and local dev loop

```bash
# Selective lint / signature-aware typecheck (Biome, ESLint, Ruff, Prettier, tsc, rustfmt, clippy)
node src/cli.ts lint --tool auto --base origin/main --scope .

# Local agent / dev inner loop
SFCI_INPUT_MODE=record SFCI_INPUT_LANGUAGE=auto SFCI_INPUT_SCOPE=. node src/action-entry.ts
SFCI_INPUT_MODE=select SFCI_INPUT_LANGUAGE=auto SFCI_INPUT_SCOPE=. node src/action-entry.ts
```

Supports Vitest 2/3/4/5 (including `vp test`, `test.projects`, `it.concurrent`, and `tsconfig` path aliases), `node --test` (Node 22.18+), pytest (Python 3.12+ with Linux `strace --seccomp-bpf` and `pytest-xdist`), Playwright for Python and `@playwright/test` (Chromium via raw CDP), Cargo (`cargo test` / `cargo-nextest`), Biome, ESLint, Ruff, Prettier, `tsc`, `rustfmt`, and `clippy`. Details in [DESIGN.md](DESIGN.md) and [REPORT.md](benchmarks/oss-miner/REPORT.md).

MIT. [Open `sfci.svg`](sfci.svg?raw=true) locally to roll the logo drum.

