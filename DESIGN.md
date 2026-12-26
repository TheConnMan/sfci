# sfci Design and Roadmap

Tagline: Stupid fast and simple CI. Test only what changed.

## Product posture

`sfci` delivers fast, high-recall PR test selection paired with a mandatory full run in the merge queue (plus optional 1 to 2% canary audits on skipped tests and automatic logging of any merge-queue failure that PR selection skipped). Instead of promising hand-waved perfection, `sfci` proves its recall publicly on a continuous leaderboard of real historical non-flake PR CI failures mined from large open-source repositories.

Core drop-in constraints:

1. No custom warm containers or special runner infrastructure. `sfci` must work 100% drop-in on stock cold GitHub Actions (`ubuntu-latest`) with standard `actions/cache`.
2. Keep the UX stupid simple ("Stupid Fast CI. Test only what changed."): a repository drops in one workflow step (`uses: TheConnMan/sfci@v1`) without rewriting its build system, test suite, or CI runners.
3. Measure all real-world benchmarks (including `pingdotgg/t3code` and OSS targets like `vitest`, `n8n`, `fastapi`, `PostHog`, and `home-assistant`) honestly on cold GitHub Actions runners so the pitch is proven end-to-end with zero asterisks.

## Council-hardened architecture (v0.2)

1. **Single selection engine (`src/domain/selector.ts`).** One TypeScript CLI owns diffing, global invalidation, new-test reconciliation, and fail-open rules across all languages. Language adapters emit a versioned graph JSON or SQLite schema and never re-implement selection.
2. **Cache provenance and zero secret leakage.** Every graph records immutable `baseCommit`, `scope`, `language`, OS/arch, runtime version, and adapter version. Caches save only on passing full runs on the default branch. PR selection diffs strictly against `graph.baseCommit` (falling back to full run if unreachable). Environment snapshots store only keyed HMACs with explicit `null` sentinels for unset keys, never plaintext values.
3. **New tests and unknown files.** Selection reconciles live framework test discovery against the graph: any brand-new test file or test ID runs immediately, changed test files run whole, and newly added unknown source/config files fail open.
4. **TypeScript and JavaScript hashing.** Hash post-transform JavaScript produced by the repository's own TypeScript transform (`oxc-transform`, Vite, or esbuild honoring `tsconfig` flags like `useDefineForClassFields`, `emitDecoratorMetadata`, and `const enum`) instead of hand-erasing TS AST nodes. Fail open on any parse error. Pair with Vitest V8 `Profiler.startPreciseCoverage` mapped via source-mapped spans.
5. **Python hashing and pytest plugin.** Include class decorators, class keywords (`metaclass`, `__init_subclass__`), ordered method headers/decorators, and return annotations in `<module>`. Preserve duplicate-definition order, recurse `walk()` through compound blocks (`if`, `try`, `with`, `match`), hook `PY_RESUME` alongside `PY_START`, attribute `<module>` edges from per-file transitive imports (never process-wide `sys.modules`), retain import/setup function edges, and propagate shared-process state monotonically (or isolate per test file).
6. **OS-boundary IO and process tracing.** On Linux CI runners, capture `open`/`openat`, `stat`/`fstatat` (`Path.exists()`), `readlink` (symlinks), `getdents` (directory listings / negative dependencies), `connect` (auto-marking DB/HTTP/Redis tests `unskippable`), and `execve`/`fork` (subprocesses) at the OS boundary (`strace` or eBPF/`LD_PRELOAD`) so C extensions (`sqlite3`, `libpq`, `numpy`, native Node addons) cannot silently escape.

## Phase 2: Beyond unit tests (integration, API, and E2E tests)

CI is only as fast as its slowest link, and in real repos that link is usually integration and E2E tests (Playwright, Cypress, API suites hitting a local backend and database). Pure in-process tracing stops at the network socket, which forces those tests into the `unskippable` bucket.

The cross-process extension uses the exact same function-hash engine with distributed test-context propagation:

1. The test runner injects an `X-SFCI-Test-Id` header (or W3C `traceparent` baggage) on every outbound HTTP, gRPC, or WebSocket request initiated by a test.
2. A lightweight `sfci` server middleware inside the backend service under test attaches V8/Python/Go function coverage and SQL query/table capture to `AsyncLocalStorage` (Node) or `contextvars` (Python) keyed by `X-SFCI-Test-Id`.
3. Every backend function, GraphQL/RPC handler, SQL migration, and database table touched during that E2E test is attributed directly back to the test ID in the shared graph.
4. On a PR, editing a backend checkout helper runs only the 2 Playwright specs whose traced requests actually entered that backend function, skipping the other 180 browser specs safely while the merge queue still runs the full E2E suite.

## Ground-truth OSS validation plan

1. Expand `benchmarks/gauntlet/` to 35+ adversarial cases covering every Council counterexample (both Python and TypeScript) with real subset execution and precision bounds.
2. Build `benchmarks/oss-miner/` to mine historical fail-then-fix PR commit pairs (where commit A failed test X and commit B edited code and turned test X green, filtering out flakes automatically) across `PostHog/posthog`, `fastapi/fastapi`, `n8n-io/n8n`, `vitest-dev/vitest`, `home-assistant/core`, and `pingdotgg/t3code`.
3. Fan out a DeepSeek evaluation batch across 100+ verified real bugs to measure recall (target 100.0%) and test-time reduction, turning every escape into a permanent gauntlet regression test.
4. Once recall is proven at 100% on the OSS corpus, run an honest cold GitHub Actions (`ubuntu-latest` + `actions/cache`) benchmark on a fresh `pingdotgg/t3code` fork with the single drop-in workflow step.
