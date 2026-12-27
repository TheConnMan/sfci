<img src="sfci.svg" width="520" alt="sfci · Stupid Fast CI">

# Stupid fast and simple CI. Test only what changed.

![sfci demo](docs/sfci_launch.gif)

Drop-in GitHub Action and CLI for stock `ubuntu-latest` runners. No custom containers, no warm pools, no committed cache files.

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
        with: { fetch-depth: 0 }
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npm ci
      - uses: TheConnMan/sfci@v1
        with:
          language: auto
          hmac-key: ${{ secrets.SFCI_HMAC_KEY }}
```

Pushes to `main` record the dependency graph into `actions/cache`. PRs run only tests whose AST, file, directory, or env inputs changed. `merge_group` runs the full suite. Anything unrecognized, corrupt, or unparseable fails open to the full suite. `hmac-key` is optional (any random string in repo secrets); omit it to run zero-secret, or set it to let env-reading tests skip safely via keyed digests.

## Live results

All runs used stock `ubuntu-latest` runners or `src/action-entry.ts` with exact failing-ID verification (`gt_failed <= sel_failed`).

| Repo / Suite | What ran | Before | With `sfci` | Recall / Status | Proof |
| --- | --- | ---: | ---: | --- | --- |
| `pingdotgg/t3code` PR #66142 (verbatim) | Cold `ubuntu-latest` test job (1,845 tests) | 57s job (27.0s Vitest) | **20s to 33s** job (**1.4s to 2.8s** Vitest, 91.3% skipped) | 2 / 2 green | [PR #5](https://github.com/TheConnMan/t3code/pull/5) |
| `pingdotgg/t3code` PR #66142 (verbatim) | Cold `sfci lint` (`tsc`, 374 files) | 13.4s `tsc` | **5.2s to 5.7s** (2/374 files, 99.5% skipped) | 2 / 2 green | [PR #5](https://github.com/TheConnMan/t3code/pull/5) |
| `TheConnMan/t3code` PR #1 | Cold `ubuntu-latest` single-fn PR (1,846 tests) | 57s job (27.0s Vitest) | **30s** job (**3.3s** Vitest, 91.5% skipped; `tsc` **2.2s**) | Green (in video) | [Run 52036198246](https://github.com/TheConnMan/t3code/actions/runs/52036198246) |
| `TheConnMan/t3code` bug PR | Planted regression in `changedFileKind.ts` | Fails full suite | **Caught red** in 43s (5.8s Vitest, 91.5% skipped) | 2 / 2 caught | [Run 52036357090](https://github.com/TheConnMan/t3code/actions/runs/52036357090) |
| `vueuse/vueuse` | 15 historical bug commits (687 tests) | 21.5s avg | **5.2s avg** (**5.55x median**, 82.6% skipped) | **100.00%** (21/21) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `honojs/hono` | 7 historical bug commits (7,000 tests) | 29.3s avg | **17.6s avg** (**1.69x median**, 97.7% skipped) | **100.00%** (33/33) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `tiangolo/typer` | 7 historical bug commits (588 tests) | 17.3s avg | 17.5s avg (**40.5% skipped**, `strace` on) | **100.00%** (88/88) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| 10-repo MIT OSS sweep (total) | 105 bug commits (`t3code`, `vueuse`, `hono`, `svelte`, `typer`, `anyio`, `attrs`, `loguru`, `poetry-core`, `pydantic-settings`) | Full suite | Selective or fail-open | **100.00%** (729/729) | [REPORT.md](benchmarks/oss-miner/REPORT.md) |
| `TheConnMan/sfci` | Dogfood + cold `--omit=dev` E2E | Full CI | **14s** dogfood / **22s** cold E2E | Green | [Run 52031947124](https://github.com/TheConnMan/sfci/actions/runs/52031947124) |
| Adversarial gauntlet | 73 Python (`strace` on) + 41 TS/Node + 17 Rust | 131 cases | **131 / 131** pass (0 missed) | **100.00%** | [gauntlet](benchmarks/gauntlet/run-gauntlet.py) |

## How it works

![sfci architecture](docs/architecture.png)

## Selective lint and local dev loop

```bash
# Selective lint / exported-signature typecheck (Biome, ESLint, Ruff, Prettier, tsc)
node src/cli.ts lint --tool auto --base origin/main --scope .

# Local agent / dev inner loop
SFCI_INPUT_MODE=record SFCI_INPUT_LANGUAGE=auto SFCI_INPUT_SCOPE=. node src/action-entry.ts
SFCI_INPUT_MODE=select SFCI_INPUT_LANGUAGE=auto SFCI_INPUT_SCOPE=. node src/action-entry.ts
```

Supports Vitest 2/3/4 (and `vp test`), `node --test` (Node 22.18+), pytest (Python 3.12+ with Linux `strace`), Rust (`cargo test` / `cargo nextest`, `rustfmt`, `clippy`), Biome, ESLint, Ruff, Prettier, and `tsc`. Details in [DESIGN.md](DESIGN.md) and [REPORT.md](benchmarks/oss-miner/REPORT.md).

MIT. [Open `sfci.svg`](sfci.svg?raw=true) locally to roll the logo drum.
