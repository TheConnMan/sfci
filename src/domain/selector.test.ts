import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isSecretEnvKey, mergeDuplicateTestRecords, selectAffectedTests } from "./selector.ts";
import type { AstHasherPort, DependencyGraph, FileHashes, WorkspaceSnapshot } from "./types.ts";

class FakeAstHasher implements AstHasherPort {
  private readonly table: Record<string, FileHashes | Error>;
  constructor(table: Record<string, FileHashes | Error>) {
    this.table = table;
  }
  canHash(relPath: string): boolean {
    return relPath.endsWith(".ts") || relPath.endsWith(".py");
  }
  async hashSource(relPath: string, _code: string): Promise<FileHashes> {
    const entry = this.table[relPath];
    if (!entry) throw new Error(`Missing fake hash for ${relPath}`);
    if (entry instanceof Error) throw entry;
    return entry;
  }
}

function baseGraph(): DependencyGraph {
  return {
    version: 3,
    language: "ts",
    baseCommit: "abc1234",
    hmacKeyFingerprint: "fp_0123456789ab",
    meta: {
      scope: ".",
      os: "linux",
      arch: "x64",
      runtimeVersion: "node-v24.0.0",
      adapterVersion: "0.3.0",
    },
    globalHashes: { "pnpm-lock.yaml": "lock_v1" },
    envSnapshot: { TAX_MODE: "hmac_us", OPTIONAL_FLAG: null },
    dirHashes: { migrations: "dir_v1" },
    fileHashes: {
      "src/utils.ts": {
        module: "mod_v1",
        full: "full_v1",
        functions: { fnA: "a_v1", fnB: "b_v1" },
      },
    },
    assetHashes: { "config/rates.json": "cfg_v1" },
    testFileHashes: {
      "src/a.test.ts": "ta_v1",
      "src/b.test.ts": "tb_v1",
      "src/e2e.test.ts": "te_v1",
    },
    tests: [
      {
        id: "tA",
        file: "src/a.test.ts",
        name: "tests fnA",
        durationMs: 10,
        modules: ["src/utils.ts"],
        functions: ["src/utils.ts::fnA"],
        assets: ["config/rates.json"],
        envKeys: ["TAX_MODE", "OPTIONAL_FLAG"],
        dirReads: [],
        unskippable: false,
      },
      {
        id: "tB",
        file: "src/b.test.ts",
        name: "tests fnB",
        durationMs: 12,
        modules: ["src/utils.ts"],
        functions: ["src/utils.ts::fnB"],
        assets: [],
        envKeys: [],
        dirReads: ["migrations"],
        unskippable: false,
      },
      {
        id: "tE2E",
        file: "src/e2e.test.ts",
        name: "hits postgres",
        durationMs: 500,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: true,
      },
    ],
  };
}

function baseSnapshot(overrides: Partial<WorkspaceSnapshot> = {}): WorkspaceSnapshot {
  const hashMap: Record<string, string> = {
    "config/rates.json": "cfg_v1",
    "src/a.test.ts": "ta_v1",
    "src/b.test.ts": "tb_v1",
  };
  return {
    baseCommitValid: true,
    changedFiles: [],
    globalHashes: { "pnpm-lock.yaml": "lock_v1" },
    envHmacValid: true,
    currentEnv: { TAX_MODE: "hmac_us", OPTIONAL_FLAG: null },
    currentDirHashes: { migrations: "dir_v1" },
    readText: () => "source",
    hashRawFile: (p) => hashMap[p] ?? "other",
    ...overrides,
  };
}

describe("selectAffectedTests soundness invariants", () => {
  it("skips all skippable tests on comment/type-only edits while keeping unskippable tests", async () => {
    const graph = baseGraph();
    const utilsHash = graph.fileHashes["src/utils.ts"];
    assert.ok(utilsHash);
    const hasher = new FakeAstHasher({ "src/utils.ts": utilsHash });
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      hasher,
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(
      plan.selected.map((s) => s.testId),
      ["tE2E"],
    );
    assert.equal(plan.fileLevelWouldRunCount, 3);
  });

  it("selects only tests calling the edited function inside a shared file", async () => {
    const graph = baseGraph();
    const hasher = new FakeAstHasher({
      "src/utils.ts": {
        module: "mod_v1",
        full: "full_v2",
        functions: { fnA: "a_v2", fnB: "b_v1" },
      },
    });
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      hasher,
    );
    assert.deepEqual(
      plan.selected.map((s) => s.testId),
      ["tA", "tE2E"],
    );
  });

  it("activates full-hash fail-safe backstop when full changes while no selectable symbol changed", async () => {
    const graph = baseGraph();
    const hasher = new FakeAstHasher({
      "src/utils.ts": {
        module: "mod_v1",
        full: "full_v2",
        functions: { fnA: "a_v1", fnB: "b_v1" },
      },
    });
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      hasher,
    );
    assert.deepEqual(
      plan.selected.map((s) => s.testId),
      ["tA", "tB", "tE2E"],
    );
  });

  it("merges dependency edges when duplicate test IDs exist in graph.tests", async () => {
    const graph = baseGraph();
    graph.tests.push({
      id: "tA",
      file: "src/a.test.ts",
      name: "tests fnA",
      durationMs: 5,
      modules: ["src/utils.ts"],
      functions: ["src/utils.ts::fnB"],
      assets: [],
      envKeys: [],
      dirReads: [],
      unskippable: false,
    });
    const hasher = new FakeAstHasher({
      "src/utils.ts": {
        module: "mod_v1",
        full: "full_v2",
        functions: { fnA: "a_v2", fnB: "b_v1" },
      },
    });
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      hasher,
    );
    assert.deepEqual(
      plan.selected.map((s) => s.testId),
      ["tA", "tE2E"],
    );
  });

  it("marks env-reading tests affected when HMAC key is missing or mismatched", async () => {
    const graph = baseGraph();
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ envHmacValid: false, currentEnv: {} }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(
      plan.selected.map((s) => s.testId),
      ["tA", "tE2E"],
    );
    assert.match(plan.selected[0]?.why ?? "", /HMAC key/);
  });

  it("inverts unknown-file rule: fails open on .snap, requirements/base.txt, .vue, .css, .so", async () => {
    const graph = baseGraph();
    for (const file of [
      "tests/__snapshots__/a.snap",
      "requirements/base.txt",
      "src/App.vue",
      "styles/main.css",
      "native/ext.so",
    ]) {
      const plan = await selectAffectedTests(
        graph,
        baseSnapshot({ changedFiles: [file] }),
        new FakeAstHasher({}),
      );
      assert.equal(plan.runAll, true, `Expected fail-open for ${file}`);
    }
  });

  it("ignores only tiny explicit safe-ignore allowlist (*.md, LICENSE, .gitignore, .editorconfig)", async () => {
    const graph = baseGraph();
    for (const file of ["README.md", "docs/guide.md", "LICENSE", ".gitignore", ".editorconfig"]) {
      const plan = await selectAffectedTests(
        graph,
        baseSnapshot({ changedFiles: [file] }),
        new FakeAstHasher({}),
      );
      assert.equal(plan.runAll, false, `Expected safe ignore for ${file}`);
      assert.deepEqual(
        plan.selected.map((s) => s.testId),
        ["tE2E"],
      );
    }
  });

  it("ignores sfci's own .sfci cache files", async () => {
    const graph = baseGraph();
    for (const file of [".sfci/graph.json", "packages/app/.sfci/graph.json"]) {
      const plan = await selectAffectedTests(
        graph,
        baseSnapshot({ changedFiles: [file] }),
        new FakeAstHasher({}),
      );
      assert.equal(plan.runAll, false, `Expected safe ignore for ${file}`);
    }
  });

  it("fails open to run-all when a benign runtime env global changes", async () => {
    const graph = baseGraph();
    graph.globalHashes["env:HOME"] = "home_v1";
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ globalHashes: { "pnpm-lock.yaml": "lock_v1", "env:HOME": "home_v2" } }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, true);
    assert.match(plan.runAllReason ?? "", /env:HOME/);
  });

  it("never lets dirHashes['.'] disable fail-open across subdirectories", async () => {
    const graph = baseGraph();
    graph.dirHashes["."] = "root_dir_v1";
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({
        changedFiles: ["requirements/base.txt"],
        currentDirHashes: { migrations: "dir_v1", ".": "root_dir_v2" },
      }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, true);
  });

  it("uses exact parent dirHashes for proven added file inside tracked non-root directory", async () => {
    const graph = baseGraph();
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({
        changedFiles: ["migrations/002_add.sql"],
        addedOrDeletedFiles: ["migrations/002_add.sql"],
        currentDirHashes: { migrations: "dir_v2" },
      }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(
      plan.selected.map((s) => s.testId),
      ["tB", "tE2E"],
    );
  });

  it("fails open when an existing unknown file is modified alongside a sibling addition in a tracked dir", async () => {
    const graph = baseGraph();
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({
        changedFiles: ["migrations/001_init.dat", "migrations/002_add.sql"],
        addedOrDeletedFiles: ["migrations/002_add.sql"],
        currentDirHashes: { migrations: "dir_v2" },
      }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, true);
    assert.match(plan.runAllReason ?? "", /001_init\.dat/);
  });

  it("unconditionally re-hashes recorded assets even when omitted from git changedFiles", async () => {
    const graph = baseGraph();
    const map: Record<string, string> = {
      "config/rates.json": "cfg_v2",
      "src/a.test.ts": "ta_v1",
      "src/b.test.ts": "tb_v1",
      "src/e2e.test.ts": "te_v1",
    };
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({
        changedFiles: [],
        hashRawFile: (p) => map[p] ?? "other",
      }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(
      plan.selected.map((s) => s.testId),
      ["tA", "tE2E"],
    );
  });

  it("fails open on stale baseCommit", async () => {
    const graph = baseGraph();
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ baseCommitValid: false, baseCommitError: "baseCommit unreachable" }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, true);
    assert.match(plan.runAllReason ?? "", /unreachable/);
    assert.equal(plan.selected.length, 3);
  });

  it("reconciles live test discovery: schedules brand-new test file and new test in existing file", async () => {
    const graph = baseGraph();
    const discoveredTests = [
      { id: "tA", file: "src/a.test.ts", name: "tests fnA" },
      { id: "tA_new", file: "src/a.test.ts", name: "tests new case" },
      { id: "tB", file: "src/b.test.ts", name: "tests fnB" },
      { id: "tE2E", file: "src/e2e.test.ts", name: "hits postgres" },
      { id: "tNewFile", file: "src/new.test.ts", name: "brand new file" },
    ];
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({
        changedFiles: ["src/new.test.ts"],
        discoveredTests,
      }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(
      plan.selected.map((s) => s.testId),
      ["tA_new", "tE2E", "tNewFile"],
    );
  });

  it("uses Object.hasOwn so Object.prototype names like toString still trigger unmapped-symbol fail-open", async () => {
    const graph = baseGraph();
    graph.tests[0]?.functions.push("src/utils.ts::toString");
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      new FakeAstHasher({
        "src/utils.ts": {
          module: "mod_v1",
          full: "full_v2",
          functions: { fnA: "a_v1", fnB: "b_v1" },
        },
      }),
    );
    assert.deepEqual(
      plan.selected.map((s) => s.testId),
      ["tA", "tB", "tE2E"],
    );
  });

  it("flags expanded secret-like env variable names", () => {
    for (const key of [
      "GITHUB_TOKEN",
      "GITHUB_PAT",
      "STRIPE_SECRET_KEY",
      "DATABASE_URL",
      "SENTRY_DSN",
      "DB_PASS",
      "JWT_SIGNING_KEY",
      "PRIVATE_PEM",
      "SESSION_ID",
      "USER_COOKIE",
      "GCP_CREDENTIAL",
    ]) {
      assert.equal(isSecretEnvKey(key), true, `Expected ${key} to be secret`);
    }
    assert.equal(isSecretEnvKey("TAX_MODE"), false);
    assert.equal(isSecretEnvKey("BYPASS_CACHE"), false);
    assert.equal(isSecretEnvKey("GITHUB_SHA"), false);
    assert.equal(isSecretEnvKey("GITHUB_ACTIONS"), false);
    assert.equal(isSecretEnvKey("GITHUB_REPOSITORY"), false);
  });

  it("does not fail open on plain-modified unreferenced sibling tests or scripts in split Python jobs when observedRepoPaths is present", async () => {
    const pyGraph: DependencyGraph = {
      ...baseGraph(),
      language: "python",
      observedRepoPaths: ["app/preloaded_plugin.py"],
    };
    for (const file of [
      "tests/test_engine.py",
      "tests/test_browser.py",
      "deploy/check-boundaries.py",
      "deploy/try.sh",
    ]) {
      const plan = await selectAffectedTests(
        pyGraph,
        baseSnapshot({
          changedFiles: [file],
          addedOrDeletedFiles: [],
          plainModifiedRegularFiles: [file],
        }),
        new FakeAstHasher({}),
      );
      assert.equal(plan.runAll, false, `Expected no fail-open for plain-modified ${file}`);
      assert.deepEqual(
        plan.selected.map((s) => s.testId),
        ["tE2E"],
      );
    }

    // If the path WAS observed unattributed (e.g. pre-loaded plugin, stat, pkgutil), fail open!
    const observedPlan = await selectAffectedTests(
      pyGraph,
      baseSnapshot({
        changedFiles: ["app/preloaded_plugin.py"],
        addedOrDeletedFiles: [],
        plainModifiedRegularFiles: ["app/preloaded_plugin.py"],
      }),
      new FakeAstHasher({}),
    );
    assert.equal(observedPlan.runAll, true);
  });

  it("still fails open on symlinks/mode changes, missing observedRepoPaths, newly added files, config/startup files, TS/Rust unrecorded files", async () => {
    const pyGraph: DependencyGraph = {
      ...baseGraph(),
      language: "python",
      observedRepoPaths: [],
    };

    // Symlink retarget / typechange / chmod +x -> NOT in plainModifiedRegularFiles -> fails open
    for (const file of ["app/impl.py", "deploy/try.sh"]) {
      const plan = await selectAffectedTests(
        pyGraph,
        baseSnapshot({
          changedFiles: [file],
          addedOrDeletedFiles: [],
          plainModifiedRegularFiles: [],
        }),
        new FakeAstHasher({}),
      );
      assert.equal(plan.runAll, true, `Expected fail-open when ${file} is not plain-modified`);
    }

    // Missing observedUnattributedPaths (legacy graph or Vitest/Node/Rust) -> fails open
    const legacyPyGraph: DependencyGraph = { ...baseGraph(), language: "python" };
    const legacyPlan = await selectAffectedTests(
      legacyPyGraph,
      baseSnapshot({
        changedFiles: ["tests/test_engine.py"],
        addedOrDeletedFiles: [],
        plainModifiedRegularFiles: ["tests/test_engine.py"],
      }),
      new FakeAstHasher({}),
    );
    assert.equal(legacyPlan.runAll, true);

    // TS/Node without observedUnattributedPaths still fails open
    const tsPlan = await selectAffectedTests(
      baseGraph(),
      baseSnapshot({
        changedFiles: ["src/other.test.ts"],
        addedOrDeletedFiles: [],
        plainModifiedRegularFiles: ["src/other.test.ts"],
      }),
      new FakeAstHasher({}),
    );
    assert.equal(tsPlan.runAll, true);

    // Newly added unreferenced .py or .sh still fails open
    for (const file of ["app/optional_mod.py", "deploy/new_hook.sh"]) {
      const plan = await selectAffectedTests(
        pyGraph,
        baseSnapshot({
          changedFiles: [file],
          addedOrDeletedFiles: [file],
          plainModifiedRegularFiles: [],
        }),
        new FakeAstHasher({}),
      );
      assert.equal(plan.runAll, true, `Expected fail-open for newly added ${file}`);
    }

    // Config/startup files fail open even when plain-modified
    for (const file of [
      "sitecustomize.py",
      "usercustomize.py",
      "playwright.config.ts",
      "vitest.workspace.ts",
      "tsconfig.test.json",
    ]) {
      const graph = file.endsWith(".py") ? pyGraph : baseGraph();
      const plan = await selectAffectedTests(
        graph,
        baseSnapshot({
          changedFiles: [file],
          addedOrDeletedFiles: [],
          plainModifiedRegularFiles: [file],
        }),
        new FakeAstHasher({}),
      );
      assert.equal(plan.runAll, true, `Expected fail-open for config/startup file ${file}`);
    }

    // Cross-language unreferenced file (.js in python job) fails open
    const crossLang = await selectAffectedTests(
      pyGraph,
      baseSnapshot({
        changedFiles: ["web/static/app.js"],
        addedOrDeletedFiles: [],
        plainModifiedRegularFiles: ["web/static/app.js"],
      }),
      new FakeAstHasher({}),
    );
    assert.equal(crossLang.runAll, true);

    // Rust unrecorded .rs file still fails open (proc-macro crates rely on this)
    const rustGraph: DependencyGraph = { ...baseGraph(), language: "rust" };
    const rustPlan = await selectAffectedTests(
      rustGraph,
      baseSnapshot({
        changedFiles: ["crates/macros/src/lib.rs"],
        addedOrDeletedFiles: [],
        plainModifiedRegularFiles: ["crates/macros/src/lib.rs"],
      }),
      new FakeAstHasher({}),
    );
    assert.equal(rustPlan.runAll, true);
  });

  it("fails open on new framework/ORM config basenames", async () => {
    const configFiles = [
      "playwright.config.ts",
      "next.config.mjs",
      "nuxt.config.ts",
      "svelte.config.js",
      "astro.config.mjs",
      "webpack.config.js",
      "rspack.config.mjs",
      "tailwind.config.ts",
      "postcss.config.cjs",
      "prisma/schema.prisma",
      "drizzle.config.ts",
      "alembic.ini",
    ];
    for (const file of configFiles) {
      const plan = await selectAffectedTests(
        baseGraph(),
        baseSnapshot({
          changedFiles: [file],
          addedOrDeletedFiles: [],
          plainModifiedRegularFiles: [file],
        }),
        new FakeAstHasher({}),
      );
      assert.equal(plan.runAll, true, `Expected fail-open for config file ${file}`);
    }
  });

  it("disables unreferenced non-test file skip relaxation when meta.e2eMode is true while allowing proven sibling test files", async () => {
    const e2ePyGraph: DependencyGraph = {
      ...baseGraph(),
      language: "python",
      meta: { ...baseGraph().meta, e2eMode: true },
      observedRepoPaths: [],
    };

    // Untraced seed, migration, build-constant, shell script, and uncollected test_seed.py MUST fail open in E2E mode
    for (const file of [
      "scripts/seed.py",
      "scripts/test_seed.py",
      "migrations/0001_init.py",
      "app/constants.py",
      "deploy/setup.sh",
    ]) {
      const plan = await selectAffectedTests(
        e2ePyGraph,
        baseSnapshot({
          changedFiles: [file],
          addedOrDeletedFiles: [],
          plainModifiedRegularFiles: [file],
        }),
        new FakeAstHasher({}),
      );
      assert.equal(plan.runAll, true, `Expected E2E fail-open for untraced non-test file ${file}`);
    }

    // Sibling test file proven via discovery evidence stays skippable when never observed
    const siblingPlan = await selectAffectedTests(
      e2ePyGraph,
      baseSnapshot({
        changedFiles: ["tests/test_other_suite.py"],
        addedOrDeletedFiles: [],
        plainModifiedRegularFiles: ["tests/test_other_suite.py"],
        provenSiblingTestFiles: ["tests/test_other_suite.py"],
      }),
      new FakeAstHasher({}),
    );
    assert.equal(siblingPlan.runAll, false);
  });

  it("preserves dbReads, dbWrites, mutates, and unskippableReason in mergeDuplicateTestRecords", () => {
    const merged = mergeDuplicateTestRecords([
      {
        id: "t1",
        file: "tests/a.spec.ts",
        name: "a",
        durationMs: 10,
        modules: ["src/a.ts"],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        dbReads: ["pg:1::users"],
        dbWrites: ["pg:1::sessions"],
        mutates: ["ctx:1"],
        unskippable: false,
      },
      {
        id: "t1",
        file: "tests/a.spec.ts",
        name: "a",
        durationMs: 15,
        modules: ["src/b.ts"],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        dbReads: ["pg:1::orders"],
        mutates: ["cache:a"],
        unskippable: true,
        unskippableReason: "incomplete-server-trace",
      },
    ]);
    const rec = merged.get("t1");
    assert.ok(rec);
    assert.equal(rec.durationMs, 25);
    assert.deepEqual(rec.dbReads, ["pg:1::orders", "pg:1::users"]);
    assert.deepEqual(rec.dbWrites, ["pg:1::sessions"]);
    assert.deepEqual(rec.mutates, ["cache:a", "ctx:1"]);
    assert.equal(rec.unskippable, true);
    assert.equal(rec.unskippableReason, "incomplete-server-trace");
  });
});

/** mulberry32: a tiny seeded generator, so any failure replays from the printed seed. */
function seededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const JS_TS_EXTENSIONS = ["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx"];

interface TrustCase {
  graph: DependencyGraph;
  snapshot: WorkspaceSnapshot;
  hashes: Record<string, FileHashes>;
  /** Unrecorded ordinary sources edited in this case. */
  unrecorded: string[];
  /** Test IDs an independent model says must run once the unrecorded edits are trusted. */
  expected: Set<string>;
}

/** Random node-test graph plus random real edits, with the expected selection built alongside. */
function generateTrustCase(rand: () => number): TrustCase {
  const int = (n: number) => Math.floor(rand() * n);
  const chance = (p: number) => rand() < p;
  const ext = () => JS_TS_EXTENSIONS[int(JS_TS_EXTENSIONS.length)] ?? "ts";
  const hash = (v: string): FileHashes => ({ module: "m", full: v, functions: { f: v, g: "g" } });

  const modules = Array.from({ length: 2 + int(6) }, (_, i) => `src/Mod${i}.${ext()}`);
  const edited = new Set(modules.filter(() => chance(0.25)));
  const assetEdited = chance(0.2);
  const envEdited = chance(0.2);
  const dirEdited = chance(0.2);
  const editedTests = new Set<string>();
  const expected = new Set<string>();

  const tests = Array.from({ length: 1 + int(7) }, (_, i) => {
    const file = `test/t${i}.test.ts`;
    const used = modules.filter(() => chance(0.35));
    const calls = used.filter(() => chance(0.7));
    const readsAsset = chance(0.25);
    const readsEnv = chance(0.25);
    const readsDir = chance(0.25);
    const unskippable = chance(0.15);
    if (chance(0.15)) editedTests.add(file);
    if (
      unskippable ||
      editedTests.has(file) ||
      calls.some((m) => edited.has(m)) ||
      (readsAsset && assetEdited) ||
      (readsEnv && envEdited) ||
      (readsDir && dirEdited)
    ) {
      expected.add(file);
    }
    return {
      id: file,
      file,
      name: file,
      durationMs: 1,
      modules: used,
      functions: [...used.map((m) => `${m}::g`), ...calls.map((m) => `${m}::f`)],
      assets: readsAsset ? ["data/rates.json"] : [],
      envKeys: readsEnv ? ["TAX_MODE"] : [],
      dirReads: readsDir ? ["data"] : [],
      unskippable,
    };
  });

  const graph: DependencyGraph = {
    ...baseGraph(),
    language: "node-test",
    envSnapshot: { TAX_MODE: "v1" },
    dirHashes: { data: "v1" },
    fileHashes: Object.fromEntries(modules.map((m) => [m, hash("v1")])),
    assetHashes: { "data/rates.json": "v1" },
    testFileHashes: Object.fromEntries(tests.map((t) => [t.file, "v1"])),
    tests,
  };

  const discovered = tests.map(({ id, file, name }) => ({ id, file, name }));
  const added: string[] = [];
  if (chance(0.2)) {
    const file = "test/brand-new.test.ts";
    discovered.push({ id: file, file, name: file });
    added.push(file);
    expected.add(file);
  }

  const unrecorded = Array.from(
    { length: 1 + int(4) },
    (_, i) => `${["lib", "tools/deep", "constructor"][int(3)]}/extra${i}.${ext()}`,
  );
  const plain = [
    ...unrecorded,
    ...edited,
    ...editedTests,
    ...(assetEdited ? ["data/rates.json"] : []),
  ];
  const rawEdited = new Set([...editedTests, ...(assetEdited ? ["data/rates.json"] : [])]);
  return {
    graph,
    hashes: Object.fromEntries(modules.map((m) => [m, hash(edited.has(m) ? "v2" : "v1")])),
    snapshot: baseSnapshot({
      changedFiles: [...plain, ...added].sort(),
      addedOrDeletedFiles: added,
      plainModifiedRegularFiles: plain,
      currentEnv: { TAX_MODE: envEdited ? "v2" : "v1" },
      currentDirHashes: { data: dirEdited ? "v2" : "v1" },
      discoveredTests: discovered,
      hashRawFile: (p) => (rawEdited.has(p) ? "v2" : "v1"),
    }),
    unrecorded,
    expected,
  };
}

/** Each hazard turns an otherwise trusted case into one that must still run everything. */
const TRUST_HAZARDS: Record<string, (c: TrustCase) => void> = {
  ...Object.fromEntries(
    [
      "vitest.config.ts",
      "knip.config.mts",
      "lib/app.config.js",
      "package.json",
      ".mocharc.cjs",
      ".github/actions/x/index.js",
      "node_modules/vendored/index.js",
      "packages/a/node_modules/b/index.mjs",
      "src/template.css",
      "src/data.json",
      "src/native.node",
      "src/extensionless",
      "src/typescript.ts.snap",
    ].map((file) => [
      `plain edit of ${file}`,
      (c: TrustCase) => {
        c.snapshot.changedFiles.push(file);
        c.snapshot.plainModifiedRegularFiles?.push(file);
      },
    ]),
  ),
  "added source": (c) => {
    c.snapshot.changedFiles.push("lib/added.ts");
    c.snapshot.addedOrDeletedFiles?.push("lib/added.ts");
  },
  "deleted source": (c) => {
    c.snapshot.changedFiles.push("lib/deleted.ts");
    c.snapshot.addedOrDeletedFiles?.push("lib/deleted.ts");
  },
  "renamed source": (c) => {
    c.snapshot.changedFiles.push("lib/old.ts", "lib/new.ts");
    c.snapshot.addedOrDeletedFiles?.push("lib/old.ts", "lib/new.ts");
  },
  "mode, symlink, or type change": (c) => {
    c.snapshot.changedFiles.push("lib/not-plain.ts");
  },
  "path reported both modified and deleted": (c) => {
    c.snapshot.changedFiles.push("lib/both.ts");
    c.snapshot.plainModifiedRegularFiles?.push("lib/both.ts");
    c.snapshot.addedOrDeletedFiles?.push("lib/both.ts");
  },
  "no raw git proof": (c) => {
    c.snapshot.plainModifiedRegularFiles = undefined;
  },
  "recorded path spelled with other case": (c) => {
    const file = (Object.keys(c.graph.fileHashes)[0] ?? "").toLowerCase();
    c.snapshot.changedFiles.push(file);
    c.snapshot.plainModifiedRegularFiles?.push(file);
  },
  "recorded path spelled with other Unicode form": (c) => {
    c.graph.tests[0]?.assets.push("lib/caf\u00e9.ts");
    c.snapshot.changedFiles.push("lib/cafe\u0301.ts");
    c.snapshot.plainModifiedRegularFiles?.push("lib/cafe\u0301.ts");
  },
  "module edge without a file hash": (c) => {
    c.graph.tests[0]?.modules.push("lib/unhashed.ts");
    c.snapshot.changedFiles.push("lib/unhashed.ts");
    c.snapshot.plainModifiedRegularFiles?.push("lib/unhashed.ts");
  },
  "function edge without a file hash": (c) => {
    c.graph.tests[0]?.functions.push("lib/unhashed.ts::run");
    c.snapshot.changedFiles.push("lib/unhashed.ts");
    c.snapshot.plainModifiedRegularFiles?.push("lib/unhashed.ts");
  },
  "stale base commit": (c) => {
    c.snapshot.baseCommitValid = false;
  },
  "lockfile change": (c) => {
    c.snapshot.globalHashes = { "pnpm-lock.yaml": "lock_v2" };
  },
  ...Object.fromEntries(
    ["ts", "playwright", "python", "rust"].map((language) => [
      `${language} graph`,
      (c: TrustCase) => {
        c.graph.language = language;
      },
    ]),
  ),
};

describe("trustGraph policy (seeded generated cases)", () => {
  // Replay a failure with SFCI_PROPERTY_SEED=<seed from the message>
  const rawSeed = Number(process.env["SFCI_PROPERTY_SEED"] ?? 20260731);
  assert.ok(Number.isSafeInteger(rawSeed), "SFCI_PROPERTY_SEED must be an integer");
  const seed = rawSeed >>> 0;
  const select = (c: TrustCase, trustGraph?: boolean) =>
    selectAffectedTests(c.graph, c.snapshot, new NodeSourceHasher(c.hashes), { trustGraph });

  class NodeSourceHasher extends FakeAstHasher {
    override canHash(relPath: string): boolean {
      return /\.[cm]?[jt]sx?$/i.test(relPath);
    }
  }

  it("stays off by default and selects exactly the modelled tests when on", async () => {
    let partial = 0;
    let recordedEdits = 0;
    for (let i = 0; i < 1500; i++) {
      const caseSeed = (seed + i) >>> 0;
      const label = `SFCI_PROPERTY_SEED=${caseSeed}`;
      const c = generateTrustCase(seededRandom(caseSeed));
      for (const off of [undefined, false]) {
        const plan = await select(c, off);
        assert.equal(plan.runAll, true, label);
        assert.match(plan.runAllReason ?? "", /^unrecognized file changed: /, label);
        assert.equal(plan.selected.length, c.snapshot.discoveredTests?.length, label);
      }
      const plan = await select(c, true);
      assert.equal(plan.runAll, false, `${label}: ${plan.runAllReason}`);
      assert.deepEqual(plan.selected.map((s) => s.testId).sort(), [...c.expected].sort(), label);

      // Trusting the unrecorded edits must equal never having made them, with the option off
      const extra = new Set(c.unrecorded);
      c.snapshot.changedFiles = c.snapshot.changedFiles.filter((f) => !extra.has(f));
      assert.deepEqual(plan, await select(c), label);

      if (plan.selected.length > 0 && plan.skippedCount > 0) partial++;
      if (plan.changedSymbols.length > 0) recordedEdits++;
    }
    assert.ok(partial > 300, `only ${partial} cases both selected and skipped tests`);
    assert.ok(recordedEdits > 300, `only ${recordedEdits} cases edited recorded code`);
  });

  for (const [name, apply] of Object.entries(TRUST_HAZARDS)) {
    it(`still runs everything on ${name}`, async () => {
      for (let i = 0; i < 40; i++) {
        const caseSeed = (seed + i) >>> 0;
        const label = `SFCI_PROPERTY_SEED=${caseSeed}`;
        const c = generateTrustCase(seededRandom(caseSeed));
        assert.equal((await select(c, true)).runAll, false, `${label}: control must be trusted`);
        apply(c);
        const plan = await select(c, true);
        assert.equal(plan.runAll, true, label);
        assert.equal(plan.selected.length, c.snapshot.discoveredTests?.length, label);
      }
    });
  }

  it("keeps always-run prefixes ahead of trust", async () => {
    const c = generateTrustCase(seededRandom(seed));
    const plan = await selectAffectedTests(c.graph, c.snapshot, new NodeSourceHasher(c.hashes), {
      trustGraph: true,
      alwaysRunPrefixes: [c.unrecorded[0] ?? "missing"],
    });
    assert.match(plan.runAllReason ?? "", /^always-run path changed: /);
  });
});
