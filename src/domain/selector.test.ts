import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  isSecretEnvKey,
  mergeDuplicateTestRecords,
  propagateNonStatelessSiblingEdges,
  selectAffectedTests,
} from "./selector.ts";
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

  it("only isolates sibling test-body edits when all referenced modules are proven stateless", async () => {
    const makeBodyHasher = (bodies: Record<string, string>) => ({
      canHash: () => true,
      hashSource: async () => ({ module: "m1", full: "f1", functions: {}, stateless: true }),
      hashTestFile: async () => ({ skeleton: "skel1", bodies }),
    });

    const mkGraph = (stateless: boolean): DependencyGraph => ({
      ...baseGraph(),
      fileHashes: {
        "src/store.ts": {
          module: "m1",
          full: "f1",
          functions: { put: "h_put", get: "h_get" },
          stateless,
        },
      },
      assetHashes: {},
      dirHashes: {},
      envSnapshot: {},
      testFileHashes: { "tests/store.test.ts": "tf_old" },
      testFileBodies: {
        "tests/store.test.ts": { skeleton: "skel1", bodies: { a: "ba_old", b: "bb_same" } },
      },
      tests: [
        {
          id: "tests/store.test.ts::a",
          file: "tests/store.test.ts",
          name: "a",
          durationMs: 1,
          modules: ["src/store.ts"],
          functions: ["src/store.ts::put"],
          assets: [],
          envKeys: [],
          dirReads: [],
          unskippable: false,
        },
        {
          id: "tests/store.test.ts::b",
          file: "tests/store.test.ts",
          name: "b",
          durationMs: 1,
          modules: ["src/store.ts"],
          functions: ["src/store.ts::get"],
          assets: [],
          envKeys: [],
          dirReads: [],
          unskippable: false,
        },
      ],
    });

    const snap = baseSnapshot({
      changedFiles: ["tests/store.test.ts"],
      hashRawFile: () => "tf_new",
      readText: () => "edited test file",
    });

    // Stateful module (stateless: false): editing test a MUST select BOTH a and b
    const statefulPlan = await selectAffectedTests(
      mkGraph(false),
      snap,
      makeBodyHasher({ a: "ba_new", b: "bb_same" }),
    );
    assert.deepEqual(statefulPlan.selected.map((s) => s.testId).sort(), [
      "tests/store.test.ts::a",
      "tests/store.test.ts::b",
    ]);

    // Pure stateless module (stateless: true): editing test a skips unchanged sibling b
    const purePlan = await selectAffectedTests(
      mkGraph(true),
      snap,
      makeBodyHasher({ a: "ba_new", b: "bb_same" }),
    );
    assert.deepEqual(
      purePlan.selected.map((s) => s.testId),
      ["tests/store.test.ts::a"],
    );
  });

  it("propagates non-stateless sibling edges bidirectionally for Rust targets while preserving pure isolation", () => {
    const fileHashesStateful: Record<string, FileHashes> = {
      "src/lib.rs": {
        module: "m1",
        full: "f1",
        functions: { put: "h_put", get: "h_get" },
        stateless: false,
      },
      "tests/t.rs": {
        module: "tm1",
        full: "tf1",
        functions: { a: "h_a", b: "h_b" },
        stateless: true,
      },
    };
    // Intentionally place `b` BEFORE `a` to prove propagation works in both directions.
    const statefulRecords = [
      {
        id: "rs::test::t::b",
        file: "tests/t.rs",
        name: "b",
        durationMs: 1,
        modules: ["src/lib.rs"],
        functions: ["src/lib.rs::get", "tests/t.rs::b"],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      },
      {
        id: "rs::test::t::a",
        file: "tests/t.rs",
        name: "a",
        durationMs: 1,
        modules: ["src/lib.rs"],
        functions: ["src/lib.rs::put", "tests/t.rs::a"],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      },
    ];
    propagateNonStatelessSiblingEdges(
      statefulRecords,
      fileHashesStateful,
      {},
      {},
      { bidirectional: true },
    );
    assert.deepEqual(statefulRecords[0]?.functions, [
      "src/lib.rs::get",
      "src/lib.rs::put",
      "tests/t.rs::a",
      "tests/t.rs::b",
    ]);
    assert.deepEqual(statefulRecords[1]?.functions, [
      "src/lib.rs::get",
      "src/lib.rs::put",
      "tests/t.rs::a",
      "tests/t.rs::b",
    ]);

    // When test file itself is non-stateless (e.g. external crate call in tests/t.rs) even if
    // src/lib.rs is stateless, bidirectional propagation must still union sibling edges.
    const nonStatelessTestFileHashes: Record<string, FileHashes> = {
      "src/lib.rs": {
        module: "m1",
        full: "f1",
        functions: { flag: "h_flag" },
        stateless: true,
      },
      "tests/t.rs": {
        module: "tm1",
        full: "tf1",
        functions: { a: "h_a", b: "h_b" },
        stateless: false,
      },
    };
    const extTestRecords = [
      {
        id: "rs::test::t::a",
        file: "tests/t.rs",
        name: "a",
        durationMs: 1,
        modules: ["src/lib.rs"],
        functions: ["src/lib.rs::flag"],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      },
      {
        id: "rs::test::t::b",
        file: "tests/t.rs",
        name: "b",
        durationMs: 1,
        modules: ["src/lib.rs"],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      },
    ];
    propagateNonStatelessSiblingEdges(
      extTestRecords,
      nonStatelessTestFileHashes,
      {},
      {},
      { bidirectional: true },
    );
    assert.deepEqual(extTestRecords[1]?.functions, ["src/lib.rs::flag"]);

    // Pure crate with an #[ignore] (skipped) test must preserve exact function isolation
    const pureHashes: Record<string, FileHashes> = {
      "src/lib.rs": {
        module: "m1",
        full: "f1",
        functions: { alpha: "h_a", beta: "h_b" },
        stateless: true,
      },
      "tests/multi.rs": {
        module: "tm1",
        full: "tf1",
        functions: { int_one: "h1", int_two: "h2" },
        stateless: true,
      },
    };
    const pureRecords = [
      {
        id: "single_crate::test::multi::int_one",
        file: "tests/multi.rs",
        name: "int_one",
        durationMs: 1,
        modules: ["src/lib.rs"],
        functions: ["src/lib.rs::alpha", "tests/multi.rs::int_one"],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      },
      {
        id: "single_crate::test::multi::int_two",
        file: "tests/multi.rs",
        name: "int_two",
        durationMs: 1,
        modules: ["src/lib.rs"],
        functions: ["src/lib.rs::beta", "tests/multi.rs::int_two"],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      },
      {
        id: "single_crate::test::multi::ignored_test",
        file: "tests/multi.rs",
        name: "ignored_test",
        durationMs: 0,
        modules: ["src/lib.rs"],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
        skipped: true,
      },
    ];
    propagateNonStatelessSiblingEdges(pureRecords, pureHashes, {}, {}, { bidirectional: true });
    assert.deepEqual(pureRecords[0]?.functions, ["src/lib.rs::alpha", "tests/multi.rs::int_one"]);
    assert.deepEqual(pureRecords[1]?.functions, ["src/lib.rs::beta", "tests/multi.rs::int_two"]);
  });
});
