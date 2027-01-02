# sfci Design and Roadmap

Tagline: Stupid fast and simple CI. Test only what changed.

## Product posture

`sfci` delivers fast, high-recall PR test selection for unit and component suites paired with a mandatory full run in the merge queue (`mode: audit` automatically verifies whether PR selection would have skipped any merge-queue failure, alongside optional 1 to 2% canary audits on PRs). Tests that touch external networks, databases, subprocesses, native Node addons, or secret env vars remain `unskippable` in v1 rather than risking silent escapes. Instead of promising theoretical perfection on dynamic languages, `sfci` backs its fail-open design with a 171-case adversarial gauntlet and an 8-repository, 3-language MIT OSS empirical corpus.

Core drop-in constraints:

1. No custom warm containers or special runner infrastructure. `sfci` works drop-in on stock GitHub Actions (`ubuntu-latest`) with standard `actions/cache`, blobless (`fetch-depth: 0`, `filter: blob:none`) clones, cached action dependencies, and private Node 22 provisioning for pure Python and Rust repos that leaves the job `PATH` and project Node version unchanged.
2. Keep the UX stupid simple ("Stupid Fast CI. Test only what changed."): a repository drops in one workflow step (`uses: TheConnMan/sfci@v1`) without rewriting its build system, test suite, or CI runners.
3. Measure all real-world benchmarks honestly, publishing both modular high-skip suites (`honojs/hono`, `pingdotgg/t3code`, `vueuse/vueuse`) and tightly coupled core-hub suites (`fastapi/fastapi`, `fastapi/typer`, `psf/black`, `pytest-dev/pytest`, `ratatui/ratatui`) with record overhead and zero asterisks.

## Hardened architecture (v0.4)

1. **Single selection engine (`src/domain/selector.ts`).** One pure TypeScript CLI owns diffing, global invalidation, new-test reconciliation, and fail-open rules across TypeScript, Node, Python, and Rust. Language adapters emit a versioned, string-interned graph schema (`stringTable` cutting multi-thousand-test graphs by 16x+) and never re-implement selection.
2. **Cache provenance, VCS reachability, and zero secret leakage.** Every graph records immutable `baseCommit`, `scope`, `language`, OS/arch, runtime version, and adapter version. Caches save only on passing record runs on the default branch. PR selection verifies shared history via `git merge-base`. When a commit object is missing, `sfci` runs a bounded `git fetch --no-tags origin <commit>` and never passes `--depth` or `--filter`, so a full clone stays full and blobless checkouts can still find shared history. Diverged branches against an advanced `main` select cleanly instead of failing open. Environment snapshots store only keyed HMACs with explicit `null` sentinels for unset keys, never plaintext values.
3. **New tests, unknown files, and merge-queue auditing.** Selection reconciles live framework test discovery against the graph: brand-new test files or test IDs run immediately, changed test files run whole, and unrecognized source/config files fail open. `mode: audit` executes the full suite in `merge_group` and flags any failure that PR selection would have skipped.
4. **TypeScript, JavaScript, and selective `tsc`/lint.** Test hashing transforms TS/TSX/JSX via `oxc-transform` honoring `tsconfig.json` `extends` chains and pairs with Vitest V8 `Profiler.startPreciseCoverage`, `AsyncLocalStorage` plus concurrent-overlap fan-out for `it.concurrent`, `process.dlopen` fail-open for native `.node` addons, `tsconfig` `paths` / `#imports` / workspace package resolution, `test.projects` wrapping, and preserved `isolate: false` with monotonic worker propagation. Selective `tsc` keeps bodies for inferred exports, resolves `paths`/`#imports`/workspaces (failing open on unresolved internal imports), preserves ambient `.d.ts` files and fails open on ambient/global augmentations, and promotes ESLint and Biome to type-aware mode when cross-file rules are enabled.
5. **Python hashing, pytest plugin, and OS tracing.** Includes class decorators, metaclasses, ordered method headers, return annotations, docstrings, type parameters, and `PY_RESUME` alongside `PY_START`. Supports `pytest-xdist` worker shard recording and controller merging, per-PID `strace` scope stacks with fork inheritance, and `strace --seccomp-bpf` auto-detection on Linux. A child process that calls `execve` is tracked instead of pinned: every repo file it touches (`.py` included) becomes a hashed asset, its inherited environment becomes one keyed digest, and it stays unskippable when it forks without `execve`, calls `os.fork` or `os.forkpty` from Python, reads a pre-existing file outside the repo (including any `/etc` file that is not a standard OS lookup), reads the repo's own `.git`, talks to an endpoint not bound in the trace, or inherits a secret-like variable. Set `SFCI_DEBUG_TAINT=<file>` to log why a test was pinned. On a warm graph, `mode: record` runs the canonical selector first and re-records only the selected tests, falling back to a full recording whenever selection would run everything or the merge cannot be verified. Each test that mutates module state records the edges a later reader inherits, so the link survives when only one of the two is re-recorded.
6. **Rust Cargo workspaces.** `RustAstHasher` parses Rust items while preserving doc comments, attributes, `macro_rules!` (including metavariable token trees), `const`/`static`, and generics, paired with `cargo metadata` crate graphs, unambiguous `name@version` package specs, batched parallel `cargo test -p ...` execution, Linux `strace --seccomp-bpf` runtime IO capture, and selective `rustfmt`/`clippy`.

## Trust-graph limitations

`trust-graph` (default off, `node-test` graphs only) lets the selector ignore a content-only edit to an ordinary JS/TS file that appears nowhere in the recorded graph. The recorder has known gaps, and with the option on an edit to any of these files can skip a test that would fail:

1. Modules that were requested but never evaluated, such as a file with a syntax error whose import the test expects to reject, or a module after a sibling that threw.
2. JS/TS source read as data by a package (compilers, linters, bundlers) where no repository frame is on the captured stack, and reads through APIs the recorder does not hook, such as `fs.cpSync` and `fs.openAsBlob`.
3. Branches the recording never took: conditional imports, skipped tests, or behavior that depends on time, platform, or randomness.
4. Anything loaded by a test that ends through `process.reallyExit`, which discards the recorded reads without marking the test unskippable.
5. Symlink targets under `--preserve-symlinks`, where the graph holds the link path and git reports the target.
6. The path `src/adapters/ts/node-test-preload.ts`, which the recorder leaves out because it is sfci's own preload. Do not enable the option on sfci itself.

To audit it, run `mode: audit` with the same `trust-graph` value. Audit applies the option to the selection it checks, runs the full suite anyway, and counts skipped failures in `audit-escapes`. It can only expose a gap when a test fails, so a clean audit is evidence rather than proof. Vitest, Playwright, pytest, and Cargo graphs ignore the option.

## Phase 2: Beyond unit tests (integration, API, and E2E tests)

CI is only as fast as its slowest link, and in full-stack web apps that link is often integration and E2E tests (Playwright, Cypress, API suites hitting a local backend and database). Pure in-process tracing stops at the network socket, which intentionally keeps those tests in the `unskippable` bucket in v1.

The cross-process extension uses the exact same function-hash engine with distributed test-context propagation:

1. The test runner injects an `X-SFCI-Test-Id` header (or W3C `traceparent` baggage) on every outbound HTTP, gRPC, or WebSocket request initiated by a test.
2. A lightweight `sfci` server middleware inside the backend service under test attaches V8/Python/Go function coverage and SQL query/table capture to `AsyncLocalStorage` (Node) or `contextvars` (Python) keyed by `X-SFCI-Test-Id`.
3. Every backend function, GraphQL/RPC handler, SQL migration, and database table touched during that E2E test is attributed directly back to the test ID in the shared graph.
4. On a PR, editing a backend checkout helper runs only the browser specs whose traced requests actually entered that backend function while the merge queue still runs the full E2E suite in `mode: audit`.
