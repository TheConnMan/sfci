<img src="sfci.svg" width="520" alt="sfci · Stupid Fast CI">

Stupid fast and simple CI. Test only what changed.

[Save the logo](sfci.svg?raw=true) and open it locally in a browser to roll the drum one click at a time.

Status: Active prototype under heavy adversarial battle-testing. Do not adopt `action.yml` in production CI yet (the action intentionally exits 1 until the full CLI, OS-level IO tracer, and OSS recall benchmark are wired).

Every team keeps hand-tuning path filters, matrix shards, and package caches just to keep PR CI tolerable. `sfci` replaces brittle CI config with deterministic function-level regression test selection: hash normalized runtime functions plus module skeletons, record per-test code and OS-level IO dependencies on `main`, and on every PR run only the tests whose inputs changed, backed by a mandatory full merge-queue run and a public OSS recall benchmark.

## Design and roadmap

See [DESIGN.md](DESIGN.md) for the Council-hardened architecture, soundness contract, OSS failure-mining validation plan, and Phase 2 cross-process E2E test selection design.

## Repository layout

1. `src/domain/`: Pure dependency graph types and fail-open selection engine with zero framework or IO imports, tested via in-memory fakes.
2. `src/adapters/ts/`: TypeScript and JavaScript hashing and runtime capture adapter.
3. `src/adapters/python/`: Python 3.12+ AST hasher and `sys.monitoring` tracer adapter.
4. `benchmarks/gauntlet/`: Auto-graded adversarial soundness gauntlet.
5. `action.yml`: GitHub Actions entry point (fails explicitly until wired).

## Quick start

```bash
node --test src/domain/selector.test.ts
python3 src/adapters/python/hasher.py --self-test
python3 benchmarks/gauntlet/run-gauntlet.py
```
