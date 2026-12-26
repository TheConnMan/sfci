# sfci

Stupid fast and simple CI. Test only what changed.

Every team keeps hand-tuning path filters, matrix shards, and package caches just to keep PR CI tolerable. `sfci` replaces brittle CI config with deterministic function-level regression test selection: hash each function's normalized AST, record which functions and IO inputs each test actually touches on `main`, and on every PR run only the tests whose inputs changed.

## How it works

1. On `main` or merge-queue runs, a lightweight runtime adapter records per-test dependencies using native runtime hooks (`V8 Profiler.startPreciseCoverage` for JS/TS at ~30% overhead, Python 3.12 `sys.monitoring` `PY_START` at ~21% overhead) plus file reads, directory listings, and environment variables.
2. Each source file is hashed at two levels: a canonical AST SHA-256 per function (stripping comments, whitespace, formatting, and static types) and a `<module>` skeleton hash covering top-level constants, imports, and class method tables.
3. On pull requests, `sfci` diffs changed files against the recorded graph in milliseconds and runs only the exact tests that could possibly be affected.

## Soundness guarantees (fail-open by construction)

The hardest objection to test selection is proving that a broken test will never be silently skipped. `sfci` enforces five layers of defense:

1. Module-level constants and new subclass method overrides invalidate the file's `<module>` skeleton hash, catching changes whose function bodies did not move.
2. Non-code assets, environment variable reads, and directory listings (`readdir`/`glob`, which catch newly added migration or plugin files) are recorded per test and checked on every PR.
3. Unmapped runtime symbols fall back to the file's full normalized AST hash, and lockfile or always-run path changes trigger a full run.
4. Tests that cross process boundaries (database sockets, localhost servers, E2E browsers) are marked unskippable by default so PR selection stays honest while merge-queue runs remain the full safety net.
5. Every adapter is validated empirically against historical non-flake PR CI failures mined from large open-source repositories, targeting 100% recall before trusting skip rates.

## Architecture

1. `src/domain/`: Pure dependency graph types and fail-open selection engine with zero framework or IO imports, tested via in-memory fakes.
2. `src/adapters/ts/`: TypeScript and JavaScript AST hasher (`oxc-parser`) and Vitest V8 coverage hook.
3. `src/adapters/python/`: Python 3.12+ `ast` hasher and `sys.monitoring` (`PY_START`) tracer.
4. `action.yml`: Drop-in GitHub Actions composite wrapper (`uses: TheConnMan/sfci@v1`).

## Quick start

```bash
node --test src/domain/selector.test.ts
python3 src/adapters/python/hasher.py --self-test
```

## Early spike results

Validated on `packages/shared` of a large TypeScript monorepo (1,858 tests across 136 files, 7.65s full run): comment and type-only edits ran 0/1,858 tests in 238ms, a single-function edit in a 1,848-line shared utility file ran 7/1,858 tests (99.6% skipped) in 935ms, and injecting a real bug into that function failed all 7 selected tests in 983ms.
