import assert from "node:assert/strict";
import * as NodeCrypto from "node:crypto";
import { describe, it } from "node:test";
import {
  type ClosureWorkspaceAccess,
  computeClosureDigest,
  partitionByResultCache,
} from "./closure.ts";
import { mergeIncrementalGraph } from "./incremental.ts";
import type {
  DependencyGraph,
  FileHashes,
  ResultCacheEntry,
  SelectionPlan,
  TestRecord,
} from "./types.ts";

function sha256(s: string): string {
  return NodeCrypto.createHash("sha256").update(s, "utf-8").digest("hex");
}

function makeRecord(overrides: Partial<TestRecord> = {}): TestRecord {
  return {
    id: "src/math.test.ts::adds",
    file: "src/math.test.ts",
    name: "adds",
    durationMs: 4,
    modules: ["src/math.ts"],
    functions: ["src/math.ts::add"],
    assets: ["data/rates.json"],
    envKeys: ["APP_MODE"],
    dirReads: ["data"],
    unskippable: false,
    ...overrides,
  };
}

function makeWs(overrides: Partial<ClosureWorkspaceAccess> = {}): ClosureWorkspaceAccess {
  const files: Record<string, FileHashes> = {
    "src/math.ts": { module: "m1", full: "f1", functions: { add: "h_add", sub: "h_sub" } },
  };
  return {
    language: "ts",
    meta: {
      scope: ".",
      os: "linux",
      arch: "x64",
      runtimeVersion: "node-v24.0.0",
      adapterVersion: "0.7.0",
    },
    globalHashes: { "package.json": "pkg1" },
    hmacKeyFingerprint: "fp1234",
    getFileHashes: async (rel) => files[rel],
    getRawFileHash: (rel) => (rel === "src/math.test.ts" ? "tf1" : "asset1"),
    getDirHash: () => "dir1",
    getEnvDigest: () => "env_hmac_1",
    ...overrides,
  };
}

describe("closureDigest & partitionByResultCache soundness", () => {
  it("produces stable digests for identical closures and invalidates on any input change", async () => {
    const rec = makeRecord();
    const baseWs = makeWs();
    const d0 = await computeClosureDigest(rec, baseWs, sha256);
    assert.ok(d0);

    // Sibling function edit in same file does NOT change closureDigest
    const siblingEditedWs = makeWs({
      getFileHashes: async () => ({
        module: "m1",
        full: "f2",
        functions: { add: "h_add", sub: "h_sub_changed" },
      }),
    });
    assert.equal(await computeClosureDigest(rec, siblingEditedWs, sha256), d0);

    // Called function edit invalidates digest
    const fnEditedWs = makeWs({
      getFileHashes: async () => ({
        module: "m1",
        full: "f2",
        functions: { add: "h_add_changed", sub: "h_sub" },
      }),
    });
    assert.notEqual(await computeClosureDigest(rec, fnEditedWs, sha256), d0);

    // Asset edit invalidates digest
    const assetEditedWs = makeWs({
      getRawFileHash: (rel) => (rel === "src/math.test.ts" ? "tf1" : "asset2"),
    });
    assert.notEqual(await computeClosureDigest(rec, assetEditedWs, sha256), d0);

    // Directory listing change invalidates digest
    const dirEditedWs = makeWs({ getDirHash: () => "dir2" });
    assert.notEqual(await computeClosureDigest(rec, dirEditedWs, sha256), d0);

    // Env value change invalidates digest
    const envEditedWs = makeWs({ getEnvDigest: () => "env_hmac_2" });
    assert.notEqual(await computeClosureDigest(rec, envEditedWs, sha256), d0);

    // Unskippable test is never cacheable
    assert.equal(
      await computeClosureDigest(makeRecord({ unskippable: true }), baseWs, sha256),
      undefined,
    );

    // E2E mode and DB/mutable-state records are never cacheable
    assert.equal(
      await computeClosureDigest(rec, makeWs({ meta: { ...baseWs.meta, e2eMode: true } }), sha256),
      undefined,
    );
    assert.equal(
      await computeClosureDigest(makeRecord({ dbReads: ["pg::users"] }), baseWs, sha256),
      undefined,
    );
    assert.equal(
      await computeClosureDigest(makeRecord({ dbWrites: ["pg::orders"] }), baseWs, sha256),
      undefined,
    );
    assert.equal(
      await computeClosureDigest(makeRecord({ mutates: ["cache::global"] }), baseWs, sha256),
      undefined,
    );

    // Missing HMAC key for env-reading test is never cacheable
    assert.equal(
      await computeClosureDigest(rec, makeWs({ hmacKeyFingerprint: "" }), sha256),
      undefined,
    );

    // Missing asset or directory hash entries (undefined/empty/type-mismatch) must fail open
    assert.equal(
      await computeClosureDigest(
        rec,
        makeWs({ getRawFileHash: (rel) => (rel === "data/rates.json" ? undefined : "tf1") }),
        sha256,
      ),
      undefined,
    );
    assert.equal(
      await computeClosureDigest(
        rec,
        makeWs({ getRawFileHash: (rel) => (rel === "data/rates.json" ? "NOT_A_FILE" : "tf1") }),
        sha256,
      ),
      undefined,
    );
    assert.equal(
      await computeClosureDigest(rec, makeWs({ getDirHash: () => undefined }), sha256),
      undefined,
    );
    assert.equal(
      await computeClosureDigest(rec, makeWs({ getDirHash: () => "NOT_A_DIR" }), sha256),
      undefined,
    );
    // Negative dependency sentinel ("MISSING") changes digest when file appears on disk
    const missingAssetDigest = await computeClosureDigest(
      rec,
      makeWs({ getRawFileHash: (rel) => (rel === "data/rates.json" ? "MISSING" : "tf1") }),
      sha256,
    );
    assert.ok(missingAssetDigest && missingAssetDigest !== d0);

    // Unmapped runtime symbol pins to full normalized AST
    const unmappedRec = makeRecord({ functions: ["src/math.ts::<anonymous>"] });
    const u0 = await computeClosureDigest(unmappedRec, baseWs, sha256);
    const u1 = await computeClosureDigest(unmappedRec, siblingEditedWs, sha256);
    assert.ok(u0 && u1 && u0 !== u1);
  });

  it("never bypasses plan.runAll and detects newly added runtime edges", async () => {
    const rec = makeRecord();
    const ws = makeWs();
    const digest = await computeClosureDigest(rec, ws, sha256);
    assert.ok(digest);

    const entry: ResultCacheEntry = {
      closureDigest: digest,
      language: "ts",
      scope: ".",
      testId: rec.id,
      file: rec.file,
      name: rec.name,
      record: rec,
      hmacKeyFingerprint: "fp1234",
      meta: ws.meta,
      passedAt: "2026-12-31T17:00:00.000Z",
      durationMs: 4,
    };
    const candidates = new Map([[rec.id, [entry]]]);

    const runAllPlan: SelectionPlan = {
      runAll: true,
      runAllReason: "unrecognized file changed: foo.snap",
      changedSymbols: [],
      selected: [{ testId: rec.id, file: rec.file, name: rec.name, why: "runAll" }],
      skippedCount: 0,
      totalCount: 1,
      fileLevelWouldRunCount: 1,
    };
    const currentRecords = new Map([[rec.id, rec]]);
    const runAllPart = await partitionByResultCache(
      runAllPlan,
      candidates,
      ws,
      sha256,
      currentRecords,
    );
    assert.equal(runAllPart.cacheHits.length, 0);
    assert.equal(runAllPart.toExecute.length, 1);

    const selectPlan: SelectionPlan = {
      runAll: false,
      changedSymbols: ["src/math.ts::add"],
      selected: [{ testId: rec.id, file: rec.file, name: rec.name, why: "function changed" }],
      skippedCount: 0,
      totalCount: 1,
      fileLevelWouldRunCount: 1,
    };
    const hitPart = await partitionByResultCache(
      selectPlan,
      candidates,
      ws,
      sha256,
      currentRecords,
    );
    assert.equal(hitPart.cacheHits.length, 1);
    assert.equal(hitPart.toExecute.length, 0);

    // Current graph record marked unskippable, skipped, or DB/mutating MUST NEVER be overridden by a cached pass
    for (const badCurrent of [
      makeRecord({ unskippable: true }),
      makeRecord({ skipped: true }),
      makeRecord({ dbReads: ["pg::users"] }),
      makeRecord({ dbWrites: ["pg::orders"] }),
      makeRecord({ mutates: ["cache::global"] }),
    ]) {
      const blocked = await partitionByResultCache(
        selectPlan,
        candidates,
        ws,
        sha256,
        new Map([[rec.id, badCurrent]]),
      );
      assert.equal(blocked.cacheHits.length, 0);
      assert.equal(blocked.toExecute.length, 1);
    }

    // E2E mode workspace MUST NEVER cache-hit
    const e2eBlocked = await partitionByResultCache(
      selectPlan,
      candidates,
      makeWs({ meta: { ...ws.meta, e2eMode: true } }),
      sha256,
      currentRecords,
    );
    assert.equal(e2eBlocked.cacheHits.length, 0);
    assert.equal(e2eBlocked.toExecute.length, 1);

    // Skipped/ignored records must never produce a closure digest or cache hit
    const skippedRec: TestRecord = { ...rec, skipped: true };
    assert.equal(await computeClosureDigest(skippedRec, ws, sha256), undefined);
    const skippedEntry: ResultCacheEntry = { ...entry, record: skippedRec };
    const skippedPart = await partitionByResultCache(
      selectPlan,
      new Map([[rec.id, [skippedEntry]]]),
      ws,
      sha256,
      currentRecords,
    );
    assert.equal(skippedPart.cacheHits.length, 0);
    assert.equal(skippedPart.toExecute.length, 1);

    // Forged entry whose inner record.id does not match entry.testId must never hit
    const forgedEntry: ResultCacheEntry = {
      ...entry,
      record: { ...rec, id: "src/other.test.ts::other", file: "src/other.test.ts", name: "other" },
    };
    const forgedPart = await partitionByResultCache(
      selectPlan,
      new Map([[rec.id, [forgedEntry]]]),
      ws,
      sha256,
      currentRecords,
    );
    assert.equal(forgedPart.cacheHits.length, 0);
    assert.equal(forgedPart.toExecute.length, 1);
  });

  it("binds raw test file hash unless file is proven stateless-isolated (prevents sibling/revert cache hits)", async () => {
    const pureRec = makeRecord({
      id: "tests/s.test.ts::b",
      file: "tests/s.test.ts",
      name: "b",
      modules: ["src/store.ts"],
      functions: ["src/store.ts::get"],
      assets: [],
      envKeys: [],
      dirReads: [],
    });

    const mkBodyWs = (opts: {
      stateless: boolean;
      rawHash: string;
      isolated?: boolean;
      bodyA?: string;
    }) =>
      makeWs({
        getFileHashes: async () => ({
          module: "m1",
          full: "f1",
          functions: { get: "h_get", put: "h_put" },
          stateless: opts.stateless,
        }),
        getRawFileHash: () => opts.rawHash,
        getTestFileBodies: async () => ({
          skeleton: "skel1",
          bodies: { a: opts.bodyA ?? "ba_1", b: "bb_same" },
        }),
        ...(opts.isolated !== undefined
          ? { isTestFileBodyIsolated: () => opts.isolated === true }
          : {}),
      });

    // Stateful module (stateless: false): sibling edit changing raw file hash MUST invalidate b's digest
    const statefulD0 = await computeClosureDigest(
      pureRec,
      mkBodyWs({ stateless: false, rawHash: "raw_v0", isolated: true, bodyA: "ba_1" }),
      sha256,
    );
    const statefulD1 = await computeClosureDigest(
      pureRec,
      mkBodyWs({ stateless: false, rawHash: "raw_v1", isolated: true, bodyA: "ba_2" }),
      sha256,
    );
    assert.ok(statefulD0 && statefulD1);
    assert.notEqual(statefulD0, statefulD1);

    // Even when record's own module is stateless, omitted or false isTestFileBodyIsolated binds raw file hash
    const unisolatedD0 = await computeClosureDigest(
      pureRec,
      mkBodyWs({ stateless: true, rawHash: "raw_v0", isolated: false, bodyA: "ba_1" }),
      sha256,
    );
    const unisolatedD1 = await computeClosureDigest(
      pureRec,
      mkBodyWs({ stateless: true, rawHash: "raw_v1", isolated: false, bodyA: "ba_2" }),
      sha256,
    );
    assert.ok(unisolatedD0 && unisolatedD1);
    assert.notEqual(unisolatedD0, unisolatedD1);

    const omittedPredD0 = await computeClosureDigest(
      pureRec,
      mkBodyWs({ stateless: true, rawHash: "raw_v0", bodyA: "ba_1" }),
      sha256,
    );
    const omittedPredD1 = await computeClosureDigest(
      pureRec,
      mkBodyWs({ stateless: true, rawHash: "raw_v1", bodyA: "ba_2" }),
      sha256,
    );
    assert.ok(omittedPredD0 && omittedPredD1);
    assert.notEqual(omittedPredD0, omittedPredD1);

    // Proven stateless + isTestFileBodyIsolated() === true: sibling body edit keeps b's digest stable
    const isolatedD0 = await computeClosureDigest(
      pureRec,
      mkBodyWs({ stateless: true, rawHash: "raw_v0", isolated: true, bodyA: "ba_1" }),
      sha256,
    );
    const isolatedD1 = await computeClosureDigest(
      pureRec,
      mkBodyWs({ stateless: true, rawHash: "raw_v1", isolated: true, bodyA: "ba_2" }),
      sha256,
    );
    assert.ok(isolatedD0 && isolatedD1);
    assert.equal(isolatedD0, isolatedD1);

    // Missing test file raw hash always fails open (returns undefined)
    assert.equal(
      await computeClosureDigest(
        pureRec,
        mkBodyWs({ stateless: true, rawHash: "MISSING", isolated: true }),
        sha256,
      ),
      undefined,
    );
  });
});

describe("mergeIncrementalGraph invariants", () => {
  it("prunes deleted tests, drops selected tests even when subset omits them, and refreshes fileHashes", async () => {
    const prior: DependencyGraph = {
      version: 3,
      language: "ts",
      baseCommit: "aaa",
      hmacKeyFingerprint: "",
      meta: { os: "linux", runtimeVersion: "node-v24", adapterVersion: "0.7.0" },
      globalHashes: { "package.json": "p1" },
      envSnapshot: {},
      dirHashes: {},
      fileHashes: {
        "src/a.ts": { module: "m1", full: "f1", functions: { a: "h1", b: "h2" } },
      },
      assetHashes: {},
      testFileHashes: { "src/a.test.ts": "t1" },
      tests: [
        {
          id: "src/a.test.ts::t_keep",
          file: "src/a.test.ts",
          name: "t_keep",
          durationMs: 1,
          modules: ["src/a.ts"],
          functions: ["src/a.ts::a"],
          assets: [],
          envKeys: [],
          dirReads: [],
          unskippable: false,
        },
        {
          id: "src/a.test.ts::t_rerun",
          file: "src/a.test.ts",
          name: "t_rerun",
          durationMs: 1,
          modules: ["src/a.ts"],
          functions: ["src/a.ts::b"],
          assets: [],
          envKeys: [],
          dirReads: [],
          unskippable: false,
        },
        {
          id: "src/a.test.ts::t_deleted",
          file: "src/a.test.ts",
          name: "t_deleted",
          durationMs: 1,
          modules: ["src/a.ts"],
          functions: ["src/a.ts::b"],
          assets: [],
          envKeys: [],
          dirReads: [],
          unskippable: false,
        },
      ],
    };

    const merged = await mergeIncrementalGraph({
      prior,
      subset: undefined,
      discoveredIds: ["src/a.test.ts::t_keep", "src/a.test.ts::t_rerun"],
      selectedIds: ["src/a.test.ts::t_rerun"],
      headCommit: "bbb",
      hashSourceFile: async () => ({
        module: "m1",
        full: "f2",
        functions: { a: "h1", b: "h2_new" },
      }),
    });

    assert.equal(merged.baseCommit, "bbb");
    assert.deepEqual(
      merged.tests.map((t) => t.id),
      ["src/a.test.ts::t_keep"],
    );
    assert.equal(merged.fileHashes["src/a.ts"]?.functions["b"], "h2_new");

    // Preserve e2eMode when set on either prior or subset
    const mergedFromPriorE2e = await mergeIncrementalGraph({
      prior: { ...prior, meta: { ...prior.meta, e2eMode: true } },
      subset: { ...prior, meta: { ...prior.meta, e2eMode: undefined }, tests: [] },
      discoveredIds: ["src/a.test.ts::t_keep"],
      selectedIds: [],
      headCommit: "ccc",
      hashSourceFile: async () => ({
        module: "m1",
        full: "f2",
        functions: { a: "h1", b: "h2_new" },
      }),
    });
    assert.equal(mergedFromPriorE2e.meta.e2eMode, true);
  });

  it("re-propagates non-stateless sibling edges across the full merged graph in execution order", async () => {
    const testRecord = (id: string, name: string, functions: string[]): TestRecord => ({
      id,
      file: "t.test.ts",
      name,
      durationMs: 1,
      modules: ["src/lib.ts"],
      functions,
      assets: [],
      envKeys: [],
      dirReads: [],
      unskippable: false,
    });
    const baseHashes: FileHashes = {
      module: "m1",
      full: "f1",
      functions: { put: "h_put", get: "h_get" },
      stateless: true,
    };
    const prior: DependencyGraph = {
      version: 3,
      language: "ts",
      baseCommit: "aaa",
      hmacKeyFingerprint: "",
      meta: { os: "linux", runtimeVersion: "node-v24", adapterVersion: "0.7.0" },
      globalHashes: {},
      envSnapshot: {},
      dirHashes: {},
      fileHashes: { "src/lib.ts": baseHashes },
      assetHashes: {},
      testFileHashes: { "t.test.ts": "t1" },
      testFileBodies: {
        "t.test.ts": { skeleton: "s1", bodies: { a: "ha", b: "hb" } },
      },
      tests: [
        testRecord("t.test.ts::a", "a", ["src/lib.ts::put"]),
        testRecord("t.test.ts::b", "b", ["src/lib.ts::get"]),
      ],
    };
    const merged = await mergeIncrementalGraph({
      prior,
      subset: {
        ...prior,
        tests: [testRecord("t.test.ts::b", "b", ["src/lib.ts::get"])],
      },
      discoveredIds: ["t.test.ts::a", "t.test.ts::b"],
      selectedIds: ["t.test.ts::b"],
      headCommit: "bbb",
      hashSourceFile: async () => ({
        module: "m1",
        full: "f2",
        functions: { put: "h_put", get: "h_get_new" },
        stateless: false,
      }),
    });
    const a = merged.tests.find((t) => t.id === "t.test.ts::a");
    const b = merged.tests.find((t) => t.id === "t.test.ts::b");
    assert.deepEqual(a?.functions, ["src/lib.ts::put"]);
    assert.deepEqual(b?.functions, ["src/lib.ts::get", "src/lib.ts::put"]);
  });
});
