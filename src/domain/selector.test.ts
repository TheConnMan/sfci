import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { selectAffectedTests } from "./selector.ts";
import type { AstHasherPort, DependencyGraph, FileHashes, WorkspaceSnapshot } from "./types.ts";

class FakeAstHasher implements AstHasherPort {
  private readonly table: Record<string, FileHashes>;
  constructor(table: Record<string, FileHashes>) {
    this.table = table;
  }
  canHash(relPath: string): boolean {
    return relPath.endsWith(".ts");
  }
  async hashSource(relPath: string, _code: string): Promise<FileHashes> {
    const entry = this.table[relPath];
    if (!entry) throw new Error(`Missing fake hash for ${relPath}`);
    return entry;
  }
}

function baseGraph(): DependencyGraph {
  return {
    version: 1,
    language: "ts",
    baseCommit: "abc1234",
    globalHashes: { "pnpm-lock.yaml": "lock_v1" },
    envSnapshot: { TAX_MODE: "us" },
    dirHashes: { "migrations": "dir_v1" },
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
        envKeys: ["TAX_MODE"],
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
    changedFiles: [],
    globalHashes: { "pnpm-lock.yaml": "lock_v1" },
    currentEnv: { TAX_MODE: "us" },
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

  it("catches external config asset, env var, and new-file directory (negative dependency) changes", async () => {
    const graph = baseGraph();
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
      baseSnapshot({ currentEnv: { TAX_MODE: "eu" } }),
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

  it("fails open on lockfile changes and on unmapped runtime symbols", async () => {
    const graph = baseGraph();
    const lockPlan = await selectAffectedTests(
      graph,
      baseSnapshot({ globalHashes: { "pnpm-lock.yaml": "lock_v2" } }),
      new FakeAstHasher({}),
    );
    assert.equal(lockPlan.runAll, true);
    assert.equal(lockPlan.selected.length, 3);

    graph.tests[0]!.functions.push("src/utils.ts::dynamicHelper");
    const unmappedPlan = await selectAffectedTests(
      graph,
      baseSnapshot({ changedFiles: ["src/utils.ts"] }),
      new FakeAstHasher({
        "src/utils.ts": { module: "mod_v1", full: "full_v2", functions: { fnA: "a_v1", fnB: "b_v1" } },
      }),
    );
    assert.deepEqual(unmappedPlan.selected.map((s) => s.testId), ["tA", "tE2E"]);
  });
});
