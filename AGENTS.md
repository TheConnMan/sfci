# sfci

Stupid fast and simple CI. Test only what changed.

## Architecture

Hexagonal layout. Keep `src/domain/` pure TypeScript with zero framework, filesystem, process, or network imports. Every driven port (`AstHasherPort`, `GraphStorePort`, `VcsPort`) lives under `src/adapters/` and has an in-memory fake or per-port contract test suite under `tests/contracts/`.

There is ONE canonical selection engine (`src/domain/selector.ts`) invoked by a single CLI for every language. Never duplicate selection logic in language adapters.

## Soundness rules

1. Fail open by default. Any parse error, missing file hash, unrecognized changed file (outside the tiny safe-ignore allowlist), lockfile change, stale `baseCommit`, corrupt cache, or unmapped runtime symbol schedules affected tests (or all tests when global). The only exception is the default-off `trust-graph` option, whose limits are listed in `DESIGN.md`.
2. Never store plaintext environment variable values or `SFCI_HMAC_KEY` in any cache or graph file. Store only keyed HMAC digests with explicit `null` sentinels for unset keys and a non-reversible `hmacKeyFingerprint`. Ambient CI secret-matching env reads stay `unskippable` by default; only values synthesized inside a tracked test or fixture file that neither equal nor contain any ambient env value may be auto-exempted. Opt-in `hmac-tracked-env-keys` requires `SFCI_HMAC_KEY` of at least 32 bytes and stores keyed HMAC digests only; full-env reads always stay `unskippable`.
3. Never treat a test that never executed (for example an unawaited coroutine, crashed setup, or Vitest `-t` silent skip) as passing or recorded.
4. Every soundness fix must add a regression case to `benchmarks/gauntlet/` that asserts ground truth actually fails (no vacuous passes) AND executes through the real `src/action-entry.ts` shipping path to confirm it reproduces the failure.

## Git

Commit directly to feature branches (`task/<short-description>`) or `main` while pre-v1 only when working solo; keep commits concise with prose only (no em dashes, emojis, or dash bullets). Never include host-specific paths, usernames, or credentials.

## Verification

Run guardrails (`npm run check`), unit and port contract tests (`npm test`), Python hasher self-test (`python3 src/adapters/python/sfci_py/hasher.py --self-test`), and the 234-case end-to-end adversarial gauntlet (`python3 benchmarks/gauntlet/run-gauntlet.py`) before pushing.
