<img src="sfci.svg" width="520" alt="sfci · Stupid Fast CI">

# Stupid fast and simple CI. Test only what changed.

![sfci 15-second launch demo](docs/sfci_launch.gif)

Most teams spend weeks tuning path filters, matrix shards, and custom caching rules just to keep pull request CI bearable. Every time a shared utility or monorepo package changes, the filters either run too much or quietly miss a broken test.

`sfci` replaces hand-maintained CI filters with deterministic dependency-graph test and lint selection on stock GitHub Actions runners (`ubuntu-latest`, standard `actions/cache`, zero custom containers). On `main`, `sfci` records which functions, modules, files, directories, and environment variables every test actually touched. On every pull request, `sfci` hashes each changed file's normalized runtime AST and runs only the tests and lint targets whose real inputs changed, failing open to the full suite whenever anything is unknown, corrupt, or ambiguous.

## Drop-in GitHub Actions setup

Add `sfci` to your workflow alongside your existing Node.js 22.18+ (and Python 3.12+ if testing Python) setup and a `merge_group` trigger so merges always run the full suite:

```yaml
name: CI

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
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
      - uses: TheConnMan/sfci@v1
        with:
          language: auto
          scope: .
          hmac-key: ${{ secrets.SFCI_HMAC_KEY }}
```

1. On `push` to `main`, `sfci` runs your full test suite, records the dependency graph, and caches `.sfci/graph.json` through standard `actions/cache`. Nothing is ever committed to your repository.
2. On `pull_request`, `sfci` restores the `main` graph, diffs strictly against `graph.baseCommit`, selects only affected tests (running whole Vitest files without `-t` or deselected pytest items via `sfci_py.pytest_sfci`), and executes nothing else.
3. On `merge_group`, `sfci` runs the full suite unconditionally as your merge-queue backstop.

## Selective linting and typechecking (`sfci lint`)

Tests are rarely the only slow step in CI. `sfci lint` applies the same AST engine to linting and typechecking:

```bash
node src/cli.ts lint --tool auto --base origin/main --scope .
```

1. Single-file linters (`biome`, `ruff`, `prettier`, and non-type-aware `eslint`) run only on changed files matching that tool's extensions, skipping 100% on docs-only changes and failing open to a full lint whenever any linter config, `package.json`, `pyproject.toml`, or lockfile changes.
2. Type-aware linting and `tsc` hash each file's exported type and value signature separately from its internal function bodies. Editing a function body re-checks only that file; changing an exported type, return signature, or export list propagates transitively to every importing file.

## Local dev loop for humans and coding agents

Run `sfci` locally so your inner loop (or coding agent) executes only the tests affected by your uncommitted edits:

```bash
# Once on a clean baseline commit
SFCI_INPUT_MODE=record SFCI_INPUT_LANGUAGE=auto SFCI_INPUT_SCOPE=. node src/action-entry.ts

# On every edit during development
SFCI_INPUT_MODE=select SFCI_INPUT_LANGUAGE=auto SFCI_INPUT_SCOPE=. node src/action-entry.ts
```

## When sfci runs the full suite

The first question any senior engineer asks is simple: how do you know a real regression will not slip through? Rather than promising impossible static guarantees, `sfci` measures dependency recall empirically and fails open to the full suite across five explicit layers whenever inputs are unknown, ambiguous, or untraceable.

1. **Normalized runtime AST hashing.** TypeScript and JavaScript files are transformed with `oxc-transform` (honoring `tsconfig.json` `extends` chains) and parsed with `oxc-parser`; Python files are parsed with `ast`. Comments and erased type annotations produce identical hashes, while runtime semantics (`a?.b?.c` vs `a.b.c`, `let` vs `const`, `export default` vs named export, `declare` fields, decorators, `String.raw`, docstrings, metaclasses, and duplicate definitions) always invalidate. A full-hash backstop automatically invalidates `<module>` if a file's runtime AST changes without any named symbol moving.
2. **Runtime code and OS-boundary IO tracing.** Vitest and `node --test` capture V8 precise function coverage plus hooked `node:fs`, `node:fs/promises`, `process.env`, `child_process`, `worker_threads`, and `net` reads across the full file lifecycle (including `setupFiles`, `beforeAll`, `afterAll`, and `globalSetup` closures). Python 3.12+ uses `sys.monitoring` (`PY_START` and `PY_RESUME`), per-module import frames, `FixtureDef`-keyed shared fixture tracking, `lru_cache`/`cached_property` hooks, and Linux `strace` (`openat`, `stat`, `readlink`, `chdir`, `connect`, `execve`, `clone3`) to catch C extensions and subprocesses.
3. **Strict fail-open invariants.** Unrecognized changed files (`.snap`, `.wasm`, `.so`, `.css`, `.vue`, `requirements/base.txt`), config files (`pytest.ini`, `conftest.py`, `vitest.config.*`, `.env*`), lockfiles, parse errors, stale `baseCommit`, corrupt or incomplete caches, missing provenance fields, and gitignored recorded assets (such as monorepo `dist/` outputs) all fail open automatically. Only a tiny explicit allowlist (`*.md`, `LICENSE`, `.gitignore`, `.editorconfig`) is ignored when untracked.
4. **Zero plaintext secrets in cache.** `SFCI_HMAC_KEY` is never persisted (only a non-reversible fingerprint is stored). Non-secret environment variables are stored as keyed HMAC digests with explicit `null` sentinels for unset keys, secret-pattern env vars mark tests unskippable, and serialized graphs (including parametrized test IDs) are scrubbed and verified against secret and URL-credential values before caching.
5. **Adversarial gauntlet and mandatory merge-queue backstop.** Every release must pass a 114-case end-to-end adversarial gauntlet (73 Python with Linux `strace` enabled and 41 TypeScript/Vitest/Node cases) plus structured per-test failing-ID replay benchmarks on strictly MIT-licensed public repositories, paired with a full `merge_group` run before merge.

## Verified numbers

All measurements below ran through the real `src/action-entry.ts` and `src/lint-entry.ts` shipping paths with structured per-test failing-ID verification (`gt_failed <= sel_failed`), zero warm containers, and zero custom runners.

| Benchmark | Scope | Verified Result | Recall / Pass Rate | Notes |
| --- | --- | --- | --- | --- |
| Live cold GitHub Actions (`pingdotgg/t3code` PR #66142 verbatim) | `packages/shared` tests (1,845 tests, `ubuntu-latest`) | **20s to 33s** cold job wall vs 57s baseline (Vitest **1.43s to 2.81s** vs 27.0s, **91.3% skipped**) | 2 / 2 deterministic runs green | [PR #5](https://github.com/TheConnMan/t3code/pull/5) · [Attempt 1](https://github.com/TheConnMan/t3code/actions/runs/52037599693/attempts/1) · [Attempt 2](https://github.com/TheConnMan/t3code/actions/runs/52037599693/attempts/2) |
| Live cold GitHub Actions (`pingdotgg/t3code` PR #66142 verbatim) | `packages/shared` typecheck (`sfci lint`, 374 TS files) | **5.16s to 5.67s** vs 13.4s full `tsc` (**99.5% skipped**, 2/374 files; 31s to 32s job wall) | 2 / 2 deterministic runs green | [PR #5](https://github.com/TheConnMan/t3code/pull/5) |
| Live cold GitHub Actions (`TheConnMan/t3code` single-fn PR #1) | `packages/shared` tests + typecheck (1,846 tests, `ubuntu-latest`) | **30s** cold test job vs 57s baseline (Vitest **3.28s** vs 27.0s = **8.2x**, **91.5% skipped**; `sfci lint` **2.21s**, **99.7% skipped**) | Green (matches launch video) | [Run 52036198246](https://github.com/TheConnMan/t3code/actions/runs/52036198246) |
| Live cold GitHub Actions (`TheConnMan/t3code` bug catch) | Planted regression in `changedFileKind.ts` (`ubuntu-latest`) | Caught RED in **43s** (Vitest 5.78s, **91.5% skipped**) | Caught 2 / 2 broken assertions | [Run 52036357090](https://github.com/TheConnMan/t3code/actions/runs/52036357090) |
| Live cold GitHub Actions (`TheConnMan/sfci`) | Dogfood job (`ubuntu-latest`) | **14s** wall clock | 100% green | [Run 52031947124](https://github.com/TheConnMan/sfci/actions/runs/52031947124) |
| Live cold GitHub Actions (`TheConnMan/sfci`) | Cold `--omit=dev` action E2E | **22s** wall clock | 100% green | Executes `action-entry.ts` from clean `--omit=dev` install |
| Adversarial soundness gauntlet | 73 Python (`strace` on) + 41 TS/Node | **114 / 114** pass | **100.00%** (0 missed) | Includes randomized differential mutation tests |
| Historical MIT reverse-patch replays | `pingdotgg/t3code` (`packages/shared`, 1,848 tests) | **88.9% avg skip** (8.2s to 3.5s, **2.35x**) | **100.00%** (32 / 32 IDs) | Structured Vitest JSON failing-ID match ([REPORT.md](benchmarks/oss-miner/REPORT.md)) |
| Historical MIT reverse-patch replays | `pytest-dev/pytest` (self-hosting core suite) | **0.1% avg skip** (0.94x, fails open) | **100.00%** (24 / 24 IDs) | Self-hosting core edits touch pytest itself ([REPORT.md](benchmarks/oss-miner/REPORT.md)) |
| Synthetic mutation suite | `t3code` + `pytest` (10 cases) | **69.6% avg skip** (1.86x aggregate) | **100.00%** (103 / 103 IDs) | Controlled single-bug mutations ([SYNTHETIC_MUTATIONS.md](benchmarks/oss-miner/SYNTHETIC_MUTATIONS.md)) |

Expanded 10-repository MIT empirical replay results across non-self-hosting Python and TypeScript repositories are being finalized against our 365-pair curated MIT corpus and will be appended to [REPORT.md](benchmarks/oss-miner/REPORT.md) once complete.

## Supported runtimes

1. **TypeScript and JavaScript:** Vitest 2/3/4 (including Vite+ `vp test`) and Node.js built-in `node --test` on Node.js 22.18+.
2. **Python:** pytest on Python 3.12+ (`sys.monitoring`, plus automatic Linux `strace` OS-boundary tracing when installed).
3. **Linters and typecheckers:** Biome, ESLint, Ruff, Prettier, and TypeScript (`tsc`).

## Architecture

![sfci architecture](docs/architecture.png)

`sfci` follows a strict hexagonal layout enforced by AST checks (`scripts/check-arch.mjs`): `src/domain/` has zero framework, filesystem, process, or network imports, and every driven port (`AstHasherPort`, `GraphStorePort`, `VcsPort`, `LintRunner`) has per-port contract tests under `tests/contracts/`.

```bash
npm run check                                           # strict tsc + Biome + AST architecture guard
npm test                                                # 53 unit, lint, signature, and port contract tests
python3 src/adapters/python/sfci_py/hasher.py --self-test
python3 benchmarks/gauntlet/run-gauntlet.py             # 114 end-to-end adversarial cases
```

See [DESIGN.md](DESIGN.md) for the full architecture and Phase 2 cross-process E2E test selection design.

## License

MIT. [Save the rolling Dusk logo](sfci.svg?raw=true) and open it locally in a browser to roll the drum one click at a time.
