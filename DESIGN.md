# sfci Design and Roadmap

Tagline: Stupid fast and simple CI. Test only what changed.

## Product posture

`sfci` delivers fast, high-recall PR test selection for unit and component suites paired with a mandatory full run in the merge queue (`mode: audit` automatically verifies whether PR selection would have skipped any merge-queue failure, alongside optional 1 to 2% canary audits on PRs). Tests that touch external networks, databases, subprocesses, native Node addons, or secret env vars remain `unskippable` in v1 rather than risking silent escapes. Instead of promising theoretical perfection on dynamic languages, `sfci` backs its fail-open design with a 138-case adversarial gauntlet and a 6-repository, 3-language MIT OSS empirical corpus.

Core drop-in constraints:

1. No custom warm containers or special runner infrastructure. `sfci` works drop-in on stock cold GitHub Actions (`ubuntu-latest`) with standard `actions/cache`, blobless (`fetch-depth: 0`, `filter: blob:none`) clones, cached action dependencies, and private Node 22 provisioning for pure Python and Rust repos that leaves the job `PATH` and project Node version unchanged.
2. Keep the UX stupid simple ("Stupid Fast CI. Test only what changed."): a repository drops in one workflow step (`uses: TheConnMan/sfci@v1`) without rewriting its build system, test suite, or CI runners.
3. Measure all real-world benchmarks honestly, publishing both modular high-skip suites (`honojs/hono`, `pingdotgg/t3code`) and tightly coupled core-hub suites (`fastapi/fastapi`, `psf/black`, `pytest-dev/pytest`, `ratatui/ratatui`) with record overhead and zero asterisks.

## Hardened architecture (v0.4)

1. **Single selection engine (`src/domain/selector.ts`).** One pure TypeScript CLI owns diffing, global invalidation, new-test reconciliation, and fail-open rules across TypeScript, Node, Python, and Rust. Language adapters emit a versioned, string-interned graph schema (`stringTable` cutting multi-thousand-test graphs by 16x+) and never re-implement selection.
2. **Cache provenance, VCS reachability, and zero secret leakage.** Every graph records immutable `baseCommit`, `scope`, `language`, OS/arch, runtime version, and adapter version. Caches save only on passing full runs on the default branch. PR selection verifies shared history via `git merge-base`. When a commit object is missing, `sfci` runs a bounded `git fetch --no-tags origin <commit>` and never passes `--depth` or `--filter`, so a full clone stays full and blobless checkouts can still find shared history. Diverged branches against an advanced `main` select cleanly instead of failing open. Environment snapshots store only keyed HMACs with explicit `null` sentinels for unset keys, never plaintext values.
3. **New tests, unknown files, and merge-queue auditing.** Selection reconciles live framework test discovery against the graph: brand-new test files or test IDs run immediately, changed test files run whole, and unrecognized source/config files fail open. `mode: audit` executes the full suite in `merge_group` and flags any failure that PR selection would have skipped.
4. **TypeScript, JavaScript, and selective `tsc`/lint.** Test hashing transforms TS/TSX/JSX via `oxc-transform` honoring `tsconfig.json` `extends` chains and pairs with Vitest V8 `Profiler.startPreciseCoverage`, `AsyncLocalStorage` plus concurrent-overlap fan-out for `it.concurrent`, `process.dlopen` fail-open for native `.node` addons, `tsconfig` `paths` / `#imports` / workspace package resolution, `test.projects` wrapping, and preserved `isolate: false` with monotonic worker propagation. Selective `tsc` keeps bodies for inferred exports, resolves `paths`/`#imports`/workspaces (failing open on unresolved internal imports), preserves ambient `.d.ts` files and fails open on ambient/global augmentations, and promotes ESLint and Biome to type-aware mode when cross-file rules are enabled.
5. **Python hashing, pytest plugin, and OS tracing.** Includes class decorators, metaclasses, ordered method headers, return annotations, docstrings, type parameters, and `PY_RESUME` alongside `PY_START`. Supports `pytest-xdist` worker shard recording and controller merging, per-PID `strace` scope stacks with fork inheritance, and `strace --seccomp-bpf` auto-detection on Linux.
6. **Rust Cargo workspaces.** `RustAstHasher` parses Rust items while preserving doc comments, attributes, `macro_rules!` (including metavariable token trees), `const`/`static`, and generics, paired with `cargo metadata` crate graphs, unambiguous `name@version` package specs, batched parallel `cargo test -p ...` execution, Linux `strace --seccomp-bpf` runtime IO capture, and selective `rustfmt`/`clippy`.

## Phase 2: Beyond unit tests (integration, API, and E2E tests)

CI is only as fast as its slowest link, and in full-stack web apps that link is often integration and E2E tests (Playwright, Cypress, API suites hitting a local backend and database). Pure in-process tracing stops at the network socket, which intentionally keeps those tests in the `unskippable` bucket in v1.

The cross-process extension uses the exact same function-hash engine with distributed test-context propagation:

1. The test runner injects an `X-SFCI-Test-Id` header (or W3C `traceparent` baggage) on every outbound HTTP, gRPC, or WebSocket request initiated by a test.
2. A lightweight `sfci` server middleware inside the backend service under test attaches V8/Python/Go function coverage and SQL query/table capture to `AsyncLocalStorage` (Node) or `contextvars` (Python) keyed by `X-SFCI-Test-Id`.
3. Every backend function, GraphQL/RPC handler, SQL migration, and database table touched during that E2E test is attributed directly back to the test ID in the shared graph.
4. On a PR, editing a backend checkout helper runs only the browser specs whose traced requests actually entered that backend function while the merge queue still runs the full E2E suite in `mode: audit`.
