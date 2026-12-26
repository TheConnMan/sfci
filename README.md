# sfci

Stupid fast and simple CI. Test only what changed.

Every team keeps hand-tuning path filters, matrix shards, and package caches just to keep PR CI tolerable. `sfci` replaces brittle CI config with deterministic function-level regression test selection: hash normalized runtime functions plus module skeletons, record per-test code and IO dependencies on the default branch, and on every PR run only the tests whose inputs changed, backed by a mandatory full merge-queue run and a public MIT OSS recall benchmark.

## Drop-in GitHub Actions usage

Add one step to your workflow on stock `ubuntu-latest` runners (Node.js 22.18+):

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: TheConnMan/sfci@v1
  with:
    language: auto
    scope: .
    hmac-key: ${{ secrets.SFCI_HMAC_KEY }}
```

On pushes to the default branch, `sfci` runs the full suite, records the dependency graph (storing only non-reversible HMAC digests for non-secret env vars and never persisting `SFCI_HMAC_KEY`), and saves it via `actions/cache`. On pull requests, `sfci` restores the baseline graph, diffs strictly from `graph.baseCommit`, selects only affected tests, executes whole selected Vitest files without `-t` (or deselected pytest items via `sfci_py.pytest_sfci`), and fails open on any missing, corrupt, or unrecognized input.

## Repository layout

1. `src/domain/`: Pure dependency graph types and fail-open selection engine with zero framework or IO imports, enforced by `scripts/check-arch.mjs`.
2. `src/adapters/ts/`: TypeScript and JavaScript post-transform hasher (`oxc-transform` + `oxc-parser`), Vitest V8 setup and runner, and `node --test` adapter with preload IO hooks.
3. `src/adapters/python/sfci_py/`: Python 3.12+ AST hasher, `sys.monitoring` tracer, `pytest_sfci` plugin, and Linux `strace` OS-boundary tracer.
4. `tests/contracts/`: Per-port contract suites for `AstHasherPort`, `GraphStorePort`, and `VcsPort`.
5. `benchmarks/gauntlet/`: 90-case end-to-end adversarial soundness gauntlet (57 Python + 33 TypeScript/Vitest/Node-test).
6. `benchmarks/oss-miner/`: Historical reverse-patch MIT OSS commit replay report (`REPORT.md`), GitHub Actions CI-pair miner (`mine.py`), and controlled synthetic mutation benchmark (`SYNTHETIC_MUTATIONS.md`).

## Verification

```bash
npm run check
npm test
python3 src/adapters/python/sfci_py/hasher.py --self-test
python3 benchmarks/gauntlet/run-gauntlet.py
```

See [DESIGN.md](DESIGN.md) for the full architecture and Phase 2 cross-process E2E test selection design.
