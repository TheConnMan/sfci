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

Pushes to `main` record a compact string-interned dependency graph into `actions/cache`. For pytest, a push with a warm graph re-records only the affected tests and merges them in (`run-all=false`); delete the cache to force a full recording. PRs run only tests whose AST, file, directory, or env inputs changed, including on diverged branches and blobless (`fetch-depth: 0`, `filter: blob:none`) clones. `merge_group` automatically runs in `audit` mode (full suite, alerting if PR selection would have skipped any failing test). Pure Python and Rust workflows can omit `actions/setup-node` because the action provisions a private Node 22 for its own steps without changing the job `PATH` or the project's Node version, and caches its own runtime dependencies. `node --test` suites still need Node 22.18+ on the project runtime. Anything unrecognized, corrupt, or unparseable fails open to the full suite (`node --test` suites can relax one case with [`trust-graph`](#trust-graph-opt-in-node---test-only)). `hmac-key` is optional (any random string in repo secrets); omit it to run zero-secret, or set it to let non-secret env-reading tests, and pytest tests that spawn subprocesses, skip safely via keyed digests.

### `trust-graph` (opt-in, `node --test` only)

By default, editing any JS/TS file the recorded graph has never seen runs the full suite. Set `trust-graph: true` (CLI: `sfci select --trust-graph`) to treat an ordinary modified source file that is absent from the graph as unused by the tests. Everything else still fails open: known tool configs and any `*.config.*` file, dotfiles, `node_modules`, non-JS/TS files, added, deleted, or renamed files, mode and symlink changes, and stale graphs. New tests and `unskippable` tests still run.

This trades soundness for speed. Absence from the graph is not proof, and a real dependency the recorder [cannot see](DESIGN.md#trust-graph-limitations) is skipped without a warning. Before enabling it, run `mode: audit` with `trust-graph: true` on recent changes, and keep the `merge_group` run on with the same setting: audit still runs the full suite and reports in `audit-escapes` any failure that selection would have skipped.

## Live results

### GitHub Actions proofs (`TheConnMan/t3code`, `packages/shared`, `sfci@v1` at `f8266b7`)

All live runs executed on fresh `ubuntu-latest` VMs with `fetch-depth: 0`, `filter: blob:none`, and warm `pnpm`/Vite caches (attempt 1, zero retries) against `TheConnMan/sfci@v1` at `f8266b7` (later commits on `main` added Python subprocess tracing and incremental Python recording without changing TypeScript test or lint selection). Baseline and record timings come from the same `main` commit ([Run 52123817209](https://github.com/TheConnMan/t3code/actions/runs/52123817209): uninstrumented full Vitest took **28.3s** test step / **27.8s** Vitest / **72s** job wall across 1,858 passing tests; `mode: record` took **33.2s** test step / **31.6s** Vitest / **88s** job wall and wrote the graph to `actions/cache`; full `tsc --noEmit` took **9.7s** in `baseline-typecheck-shared` and **12.9s** in `typecheck-shared`). Both PR runs restored that cached graph. Full job wall times include ~35s of `fetch-depth: 0` checkout on a 66k-commit repository plus ~14s of dependency restore in both baseline and `sfci` jobs. Because Vitest executes whole selected files without `-t`, Vitest ran 164 tests across 8 files on PR #5 (161 / 1,845 recorded tests selected) and 158 across 7 files on PR #6 (155 / 1,845 selected).

| Workflow proof | Scope / Change | Baseline (no `sfci`) | With `sfci@v1` (`f8266b7`) | Result | Proof |
| --- | --- | ---: | ---: | --- | --- |
| `pingdotgg/t3code` PR #66142 (verbatim fork replay) | Test job (1,845 tracked tests) | 28.3s step / 27.8s Vitest (72s job) | **5.3s** step / **2.4s** Vitest (**91.3%** skipped, 65s job) | Attempt 1 green (161 / 1,845 selected) | [PR #5](https://github.com/TheConnMan/t3code/pull/5) · [Run 52124115701](https://github.com/TheConnMan/t3code/actions/runs/52124115701) |
| `pingdotgg/t3code` PR #66142 (verbatim fork replay) | `sfci lint` (`tsc`, 374 files) | 9.7s `tsc` (59s job) | **7.4s** (`5 / 374` files, **98.7%** skipped, 49s job) | Attempt 1 green | [PR #5](https://github.com/TheConnMan/t3code/pull/5) · [Run 52124115701](https://github.com/TheConnMan/t3code/actions/runs/52124115701) |
| `TheConnMan/t3code` planted bug PR | 1-line regression in `changedFileKind.ts` (test job) | Fails full suite (28.3s step) | **4.9s** step / **2.5s** Vitest (**91.6%** skipped, 62s job) | **Caught red** on attempt 1 (2 / 2 failing tests) | [PR #6](https://github.com/TheConnMan/t3code/pull/6) · [Run 52124307045](https://github.com/TheConnMan/t3code/actions/runs/52124307045) |
| `TheConnMan/t3code` planted bug PR | `sfci lint` (`tsc`, 374 files) | 9.7s `tsc` (59s job) | **3.0s** (`1 / 374` files, **99.7%** skipped, 60s job) | Attempt 1 green | [PR #6](https://github.com/TheConnMan/t3code/pull/6) · [Run 52124307045](https://github.com/TheConnMan/t3code/actions/runs/52124307045) |

### Historical reverse-patch MIT OSS corpus and adversarial gauntlet

Every OSS row below is generated deterministically from committed per-commit rows in [results.json](benchmarks/oss-miner/results.json) by [replay.py](benchmarks/oss-miner/replay.py) (reversing historical production diffs onto `HEAD` through `src/action-entry.ts` with exact per-test failing-ID containment `gt_failed <= sel_failed`; 2 ground-truth collection collapses were skipped and logged in [REPORT.md](benchmarks/oss-miner/REPORT.md)). `Avg full` is the raw test runner; `Avg sfci` is full `action-entry.ts` wall time including selection, graph load, and Linux `strace`. Across **74** TypeScript and Python runtime-assertion commits (**340 / 340** failing test IDs), **4** Rust compile-error replays on `ratatui/ratatui` (**4 / 4** caught, tracked separately), and **171** adversarial gauntlet cases, `sfci` recorded **0 escapes**. Modular TypeScript suites see strong speedups (**2.36x to 2.67x** aggregate, up to **4.46x** median); tightly coupled Python core hubs and short Rust compile replays safely run near-full with tracing overhead (**1.08x** aggregate across all 78 commits: 1910.49s full vs 1774.62s `sfci`).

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
| Adversarial gauntlet | 102 Python (`strace`) + 52 TS/Node + 17 Rust | n/a | 171 cases | **171 / 171** pass (single command) | 0 escapes | [gauntlet](benchmarks/gauntlet/run-gauntlet.py) |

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
