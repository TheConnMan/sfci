# sfci

Stupid fast and simple CI. Test only what changed.

## Architecture

Hexagonal layout. Keep `src/domain/` pure TypeScript with zero framework, filesystem, process, or network imports. Every driven port (`AstHasherPort`, `GraphStorePort`, `VcsPort`, `RuntimeTracerPort`) lives under `src/adapters/` and has an in-memory fake for unit tests.

There is ONE canonical selection engine (`src/domain/selector.ts`) invoked by a single CLI for every language. Never duplicate selection logic in language adapters.

## Soundness rules

1. Fail open by default. Any parse error, missing file hash, unrecognized added file, lockfile change, stale `baseCommit`, or unmapped runtime symbol schedules affected tests (or all tests when global).
2. Never store plaintext environment variable values in any cache or graph file. Store keyed HMAC digests with explicit `null` sentinels for unset keys, and mark secret-like or full-env reads `unskippable`.
3. Never treat a test that never executed (for example an unawaited coroutine or crashed setup) as passing or recorded.
4. Every soundness fix must add a regression case to `benchmarks/gauntlet/` that asserts ground truth actually fails (no vacuous passes) AND executes the selected subset to confirm it reproduces the failure.

## Git

Commit directly to feature branches (`task/<short-description>`) or `main` while pre-v1 only when working solo; keep commits concise with prose only (no em dashes, emojis, or dash bullets). Never include host-specific paths, usernames, or credentials.

## Verification

Run unit tests (`node --test src/domain/selector.test.ts`), language adapter self-tests (`python3 src/adapters/python/hasher.py --self-test`), and the adversarial gauntlet (`python3 benchmarks/gauntlet/run-gauntlet.py`) before pushing.
