import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isSecretEnvKey, selectAffectedTests } from "./selector.ts";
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
    version: 2,
    language: "ts",
    baseCommit: "abc1234",
    envHmacKey: "0123456789abcdef0123456789abcdef",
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
  return {
    baseCommitValid: true,
    changedFiles: [],
    globalHashes: { "pnpm-lock.yaml": "lock_v1" },
    currentEnv: { TAX_MODE: "hmac_us", OPTIONAL_FLAG: null },
    currentDirHashes: { migrations: "dir_v1" },
    readText: () => "source",
    hashRawFile: (p) =>
      ({ "config/rates.json": "cfg_v1", "src/a.test.ts": "ta_v1", "src/b.test.ts": "tb_v1" })[p] ??
      "other",
    ...overrides,
  };
}

describe("selectAffectedTests soundness invariants", () => {
  it("skips all skippable tests on comment/type-only edits while keeping unskippable tests", async () => {
    const graph = baseGraph();
    const hasher = new FakeAstHasher({ "src/utils.ts": graph.fileHashes["src/utils.ts"]! });
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      hasher,
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(plan.selected.map((s) => s.testId), ["tE2E"]);
    assert.equal(plan.fileLevelWouldRunCount, 3);
  });

  it("selects only tests calling the edited function inside a shared file", async () => {
    const graph = baseGraph();
    const hasher = new FakeAstHasher({
      "src/utils.ts": { module: "mod_v1", full: "full_v2", functions: { fnA: "a_v2", fnB: "b_v1" } },
    });
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      hasher,
    );
    assert.deepEqual(plan.selected.map((s) => s.testId), ["tA", "tE2E"]);
  });

  it("catches module-level constant or subclass override changes via <module> skeleton hash", async () => {
    const graph = baseGraph();
    const hasher = new FakeAstHasher({
      "src/utils.ts": { module: "mod_v2", full: "full_v2", functions: { fnA: "a_v1", fnB: "b_v1" } },
    });
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      hasher,
    );
    assert.deepEqual(plan.selected.map((s) => s.testId), ["tA", "tB", "tE2E"]);
  });

  it("catches external config asset, env var (including null->set after JSON roundtrip), and dir changes", async () => {
    const graph = JSON.parse(JSON.stringify(baseGraph())) as DependencyGraph;
    assert.equal(graph.envSnapshot.OPTIONAL_FLAG, null);
    const hasher = new FakeAstHasher({});

    const assetPlan = await selectAffectedTests(
      graph,
      baseSnapshot({
        changedFiles: ["config/rates.json"],
        hashRawFile: (p) => (p === "config/rates.json" ? "cfg_v2" : "ta_v1"),
      }),
      hasher,
    );
    assert.deepEqual(assetPlan.selected.map((s) => s.testId), ["tA", "tE2E"]);

    const envPlan = await selectAffectedTests(
      graph,
      baseSnapshot({ currentEnv: { TAX_MODE: "hmac_us", OPTIONAL_FLAG: "hmac_on" } }),
      hasher,
    );
    assert.deepEqual(envPlan.selected.map((s) => s.testId), ["tA", "tE2E"]);

    const dirPlan = await selectAffectedTests(
      graph,
      baseSnapshot({ currentDirHashes: { migrations: "dir_v2" } }),
      hasher,
    );
    assert.deepEqual(dirPlan.selected.map((s) => s.testId), ["tB", "tE2E"]);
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

  it("fails open on unrecognized added source or config files like conftest.py", async () => {
    const graph = baseGraph();
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["tests/conftest.py"] }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, true);
    assert.match(plan.runAllReason ?? "", /conftest\.py/);
  });

  it("does not fail open on benign unrecognized docs like README.md", async () => {
    const graph = baseGraph();
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["README.md"] }),
      new FakeAstHasher({}),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(plan.selected.map((s) => s.testId), ["tE2E"]);
  });

  it("uses Object.hasOwn so Object.prototype names like toString still trigger unmapped-symbol fail-open", async () => {
    const graph = baseGraph();
    graph.tests[0]!.functions.push("src/utils.ts::toString");
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      new FakeAstHasher({
        "src/utils.ts": { module: "mod_v1", full: "full_v2", functions: { fnA: "a_v1", fnB: "b_v1" } },
      }),
    );
    assert.deepEqual(plan.selected.map((s) => s.testId), ["tA", "tE2E"]);
    assert.match(plan.selected[0]!.why, /unmapped symbol/);
  });

  it("fails open on AST parse error for a changed source file", async () => {
    const graph = baseGraph();
    const plan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      new FakeAstHasher({
        "src/utils.ts": new Error("Unexpected token"),
      }),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(plan.selected.map((s) => s.testId), ["tA", "tB", "tE2E"]);
  });

  it("flags secret-like env variable names", () => {
    assert.equal(isSecretEnvKey("GITHUB_TOKEN"), true);
    assert.equal(isSecretEnvKey("STRIPE_SECRET_KEY"), true);
    assert.equal(isSecretEnvKey("DATABASE_URL"), true);
    assert.equal(isSecretEnvKey("TAX_MODE"), false);
    assert.equal(isSecretEnvKey("SFCI_GAUNTLET_MODE"), false);
  });
});
