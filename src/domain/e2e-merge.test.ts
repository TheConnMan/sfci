import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  type ClientRequestRecord,
  mergeDistributedTraces,
  type TokenMap,
  type TraceSpan,
} from "./e2e-merge.ts";
import type { TestRecord } from "./types.ts";

function makeTest(id: string, overrides: Partial<TestRecord> = {}): TestRecord {
  return {
    id,
    file: `tests/${id}.spec.ts`,
    name: id,
    durationMs: 100,
    modules: [],
    functions: [],
    assets: [],
    envKeys: [],
    dirReads: [],
    unskippable: false,
    ...overrides,
  };
}

describe("mergeDistributedTraces", () => {
  it("merges __server_boot__ only into tests contacting that server", () => {
    const tests = [makeTest("t1"), makeTest("t2")];
    const tokenMap: TokenMap = { "tok-1": "t1", "tok-2": "t2" };
    const spans: TraceSpan[] = [
      {
        kind: "server_boot",
        serverId: "srv-1",
        host: "127.0.0.1",
        port: 4000,
        modules: ["src/server/boot.ts"],
        functions: ["src/server/boot.ts::initApp"],
        assets: ["config/app.yaml"],
      },
      {
        kind: "server_request",
        serverId: "srv-1",
        reqId: "req-1",
        testToken: "tok-1",
        completed: true,
        modules: ["src/server/routes.ts"],
        functions: ["src/server/routes.ts::getUsers"],
      },
    ];
    const clientReqs: ClientRequestRecord[] = [
      { testToken: "tok-1", reqId: "req-1", host: "localhost", port: 4000 },
    ];

    const merged = mergeDistributedTraces(tests, spans, clientReqs, tokenMap);
    const t1 = merged.find((t) => t.id === "t1");
    const t2 = merged.find((t) => t.id === "t2");
    assert.ok(t1 && t2);
    assert.deepEqual(t1.modules, ["src/server/boot.ts", "src/server/routes.ts"]);
    assert.deepEqual(t1.functions, [
      "src/server/boot.ts::initApp",
      "src/server/routes.ts::getUsers",
    ]);
    assert.deepEqual(t1.assets, ["config/app.yaml"]);
    assert.equal(t1.unskippable, false);

    // t2 never contacted srv-1
    assert.deepEqual(t2.modules, []);
    assert.deepEqual(t2.assets, []);
  });

  it("merges __suite_setup__/globalSetup spans and storageState assets into dependent tests", () => {
    const tests = [makeTest("tAuth"), makeTest("tPublic")];
    const spans: TraceSpan[] = [
      {
        kind: "suite_setup",
        setupId: "auth-setup",
        dependentTestIds: ["tAuth"],
        modules: ["src/auth/login.ts"],
        storageStateAssets: [".auth/user.json"],
      },
      {
        kind: "suite_setup",
        setupId: "__suite_setup__",
        modules: ["src/global-setup.ts"],
      },
    ];

    const merged = mergeDistributedTraces(tests, spans, [], {});
    const tAuth = merged.find((t) => t.id === "tAuth");
    const tPublic = merged.find((t) => t.id === "tPublic");
    assert.ok(tAuth && tPublic);
    assert.deepEqual(tAuth.modules, ["src/auth/login.ts", "src/global-setup.ts"]);
    assert.deepEqual(tAuth.assets, [".auth/user.json"]);
    assert.deepEqual(tPublic.modules, ["src/global-setup.ts"]);
    assert.deepEqual(tPublic.assets, []);
  });

  it("propagates shared Page/BrowserContext mutations across sequential tests and isolates after close", () => {
    const tests = [
      makeTest("t1", { modules: ["src/login.ts"], functions: ["src/login.ts::doLogin"] }),
      makeTest("t2", { modules: ["src/dashboard.ts"] }),
      makeTest("t3", { modules: ["src/public.ts"] }),
    ];
    const tokenMap: TokenMap = { "tok-1": "t1", "tok-2": "t2", "tok-3": "t3" };
    const spans: TraceSpan[] = [
      {
        kind: "browser_context",
        contextId: "ctx-1",
        testToken: "tok-1",
        order: 1,
        mutatesState: true,
        mutates: ["localStorage:auth"],
      },
      {
        kind: "browser_context",
        contextId: "ctx-1",
        testToken: "tok-2",
        order: 2,
        closedAfter: true,
      },
      {
        kind: "browser_context",
        contextId: "ctx-1",
        testToken: "tok-3",
        order: 3,
      },
    ];

    const merged = mergeDistributedTraces(tests, spans, [], tokenMap);
    const t2 = merged.find((t) => t.id === "t2");
    const t3 = merged.find((t) => t.id === "t3");
    assert.ok(t2 && t3);
    assert.deepEqual(t2.modules, ["src/dashboard.ts", "src/login.ts"]);
    assert.deepEqual(t2.functions, ["src/login.ts::doLogin"]);
    // Closed context isolates t3
    assert.deepEqual(t3.modules, ["src/public.ts"]);
    assert.deepEqual(t3.functions, []);
  });

  it("enforces per-request completeness via X-SFCI-Req-Id for truncated and uninstrumented servers", () => {
    const tests = [makeTest("tTruncated"), makeTest("tDropped"), makeTest("tUninstrumented")];
    const tokenMap: TokenMap = {
      "tok-trunc": "tTruncated",
      "tok-drop": "tDropped",
      "tok-uninst": "tUninstrumented",
    };
    const spans: TraceSpan[] = [
      {
        kind: "server_boot",
        serverId: "srv-1",
        host: "127.0.0.1",
        port: 5000,
      },
      {
        kind: "server_request",
        serverId: "srv-1",
        reqId: "req-trunc",
        testToken: "tok-trunc",
        completed: false,
        modules: ["src/partial.ts"],
      },
    ];
    const clientReqs: ClientRequestRecord[] = [
      { testToken: "tok-trunc", reqId: "req-trunc", host: "127.0.0.1", port: 5000 },
      { testToken: "tok-drop", reqId: "req-missing", host: "127.0.0.1", port: 5000 },
      { testToken: "tok-uninst", reqId: "req-ext", host: "127.0.0.1", port: 9999 },
    ];

    const merged = mergeDistributedTraces(tests, spans, clientReqs, tokenMap);
    const tTrunc = merged.find((t) => t.id === "tTruncated");
    const tDrop = merged.find((t) => t.id === "tDropped");
    const tUninst = merged.find((t) => t.id === "tUninstrumented");
    assert.ok(tTrunc && tDrop && tUninst);

    assert.equal(tTrunc.unskippable, true);
    assert.equal(tTrunc.unskippableReason, "incomplete-server-trace");
    assert.deepEqual(tTrunc.modules, ["src/partial.ts"]);

    assert.equal(tDrop.unskippable, true);
    assert.equal(tDrop.unskippableReason, "incomplete-server-trace");

    assert.equal(tUninst.unskippable, true);
    assert.equal(tUninst.unskippableReason, "uninstrumented-server");
  });

  it("conservatively attributes tokenless post-boot server requests and marks mutating ones unattributed-request", () => {
    const tests = [makeTest("t1"), makeTest("t2")];
    const tokenMap: TokenMap = {
      "tok-1": { testId: "t1", startedAtMs: 100, endedAtMs: 200 },
      "tok-2": { testId: "t2", startedAtMs: 300, endedAtMs: 400 },
    };
    const spans: TraceSpan[] = [
      { kind: "server_boot", serverId: "srv-1", host: "127.0.0.1", port: 5001 },
      {
        kind: "server_request",
        serverId: "srv-1",
        reqId: "r1",
        testToken: "tok-1",
        completed: true,
        startedAtMs: 110,
        endedAtMs: 190,
      },
      {
        kind: "server_request",
        serverId: "srv-1",
        reqId: "r2",
        testToken: "tok-2",
        completed: true,
        startedAtMs: 310,
        endedAtMs: 390,
      },
      {
        kind: "server_request",
        serverId: "srv-1",
        completed: true,
        startedAtMs: 150,
        endedAtMs: 180,
        modules: ["src/webhook.ts"],
        mutatesState: true,
      },
    ];
    const clientReqs: ClientRequestRecord[] = [
      { testToken: "tok-1", reqId: "r1", host: "127.0.0.1", port: 5001 },
      { testToken: "tok-2", reqId: "r2", host: "127.0.0.1", port: 5001 },
    ];

    const merged = mergeDistributedTraces(tests, spans, clientReqs, tokenMap);
    const t1 = merged.find((t) => t.id === "t1");
    const t2 = merged.find((t) => t.id === "t2");
    assert.ok(t1 && t2);

    assert.deepEqual(t1.modules, ["src/webhook.ts"]);
    assert.equal(t1.unskippable, true);
    assert.equal(t1.unskippableReason, "unattributed-request");
    // t2 ran after the mutating tokenless request so it is also conservatively tainted
    assert.deepEqual(t2.modules, ["src/webhook.ts"]);
    assert.equal(t2.unskippable, true);
    assert.equal(t2.unskippableReason, "unattributed-request");
  });

  it("computes DB R/W causal closure per dbInstanceId with isolation, wildcards, and DROP SCHEMA/TRUNCATE reset barriers", () => {
    const tests = [
      makeTest("tWriteA", { modules: ["src/write_a.ts"] }),
      makeTest("tReadA", { modules: ["src/read_a.ts"] }),
      makeTest("tAfterReset", { modules: ["src/after_reset.ts"] }),
      makeTest("tOtherDb", { modules: ["src/other_db.ts"] }),
    ];
    const tokenMap: TokenMap = {
      "tok-wa": { testId: "tWriteA", workerId: "w0", order: 1 },
      "tok-ra": { testId: "tReadA", workerId: "w0", order: 2 },
      "tok-ar": { testId: "tAfterReset", workerId: "w0", order: 3 },
      "tok-odb": { testId: "tOtherDb", workerId: "w0", order: 4 },
    };
    const spans: TraceSpan[] = [
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/app",
        testToken: "tok-wa",
        operation: "write",
        tables: ["users"],
        completedAtMs: 100,
      },
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/app",
        testToken: "tok-ra",
        operation: "read",
        tables: ["users"],
        completedAtMs: 200,
      },
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/app",
        operation: "reset",
        tables: ["*"],
        resetKind: "drop_schema_cascade",
        completedAtMs: 250,
      },
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/app",
        testToken: "tok-ar",
        operation: "read",
        tables: ["users"],
        completedAtMs: 300,
      },
      {
        kind: "db_event",
        dbInstanceId: "sqlite:other-inode",
        testToken: "tok-odb",
        operation: "read",
        tables: ["users"],
        completedAtMs: 350,
      },
    ];

    const merged = mergeDistributedTraces(tests, spans, [], tokenMap);
    const tReadA = merged.find((t) => t.id === "tReadA");
    const tAfterReset = merged.find((t) => t.id === "tAfterReset");
    const tOtherDb = merged.find((t) => t.id === "tOtherDb");
    assert.ok(tReadA && tAfterReset && tOtherDb);

    // tReadA inherits tWriteA's module via shared users table
    assert.deepEqual(tReadA.modules, ["src/read_a.ts", "src/write_a.ts"]);
    assert.deepEqual(tReadA.dbReads, ["pg:127.0.0.1:5432/app::users"]);
    // tAfterReset is isolated by DROP SCHEMA CASCADE barrier
    assert.deepEqual(tAfterReset.modules, ["src/after_reset.ts"]);
    // tOtherDb is isolated by distinct dbInstanceId
    assert.deepEqual(tOtherDb.modules, ["src/other_db.ts"]);
  });

  it("handles wildcard '*' SQL and mutual closure across concurrent workers", () => {
    const tests = [
      makeTest("tW1", { modules: ["src/w1.ts"] }),
      makeTest("tW2", { modules: ["src/w2.ts"] }),
    ];
    const tokenMap: TokenMap = {
      "tok-w1": { testId: "tW1", workerId: "w1" },
      "tok-w2": { testId: "tW2", workerId: "w2" },
    };
    const spans: TraceSpan[] = [
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/shared",
        testToken: "tok-w1",
        workerId: "w1",
        operation: "write",
        tables: ["*"], // DDL / CALL / UDF / unparseable SQL
      },
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/shared",
        testToken: "tok-w1",
        workerId: "w1",
        operation: "read",
        tables: ["orders"],
      },
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/shared",
        testToken: "tok-w2",
        workerId: "w2",
        operation: "write",
        tables: ["orders"],
      },
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/shared",
        testToken: "tok-w2",
        workerId: "w2",
        operation: "read",
        tables: ["invoices"],
      },
    ];

    const merged = mergeDistributedTraces(tests, spans, [], tokenMap);
    const tW1 = merged.find((t) => t.id === "tW1");
    const tW2 = merged.find((t) => t.id === "tW2");
    assert.ok(tW1 && tW2);
    assert.deepEqual(tW1.modules, ["src/w1.ts", "src/w2.ts"]);
    assert.deepEqual(tW2.modules, ["src/w1.ts", "src/w2.ts"]);
  });

  it("ignores stdlib-only context-less frames and attributes repo background frames (marking mutators background-worker)", () => {
    const tests = [makeTest("t1"), makeTest("t2")];
    const tokenMap: TokenMap = { "tok-1": "t1", "tok-2": "t2" };
    const spans: TraceSpan[] = [
      { kind: "server_boot", serverId: "srv-1", host: "127.0.0.1", port: 5002 },
      {
        kind: "server_request",
        serverId: "srv-1",
        reqId: "r1",
        testToken: "tok-1",
        completed: true,
      },
      {
        kind: "background_frame",
        serverId: "srv-1",
        hasRepoCode: false,
      },
      {
        kind: "background_frame",
        serverId: "srv-1",
        hasRepoCode: true,
        modules: ["src/jobs/sweeper.ts"],
        mutatesState: true,
      },
    ];
    const clientReqs: ClientRequestRecord[] = [
      { testToken: "tok-1", reqId: "r1", host: "127.0.0.1", port: 5002 },
    ];

    const merged = mergeDistributedTraces(tests, spans, clientReqs, tokenMap);
    const t1 = merged.find((t) => t.id === "t1");
    const t2 = merged.find((t) => t.id === "t2");
    assert.ok(t1 && t2);
    assert.deepEqual(t1.modules, ["src/jobs/sweeper.ts"]);
    assert.equal(t1.unskippable, true);
    assert.equal(t1.unskippableReason, "background-worker");
    // t2 did not contact srv-1
    assert.deepEqual(t2.modules, []);
    assert.equal(t2.unskippable, false);
  });

  it("releases external-socket taint only when 100% of connections to an endpoint are hooked DB drivers", () => {
    const tests = [makeTest("tHooked"), makeTest("tMixed")];
    const tokenMap: TokenMap = { "tok-h": "tHooked", "tok-m": "tMixed" };
    const spans: TraceSpan[] = [
      {
        kind: "socket_event",
        testToken: "tok-h",
        host: "127.0.0.1",
        port: 5432,
        hookedDbDriver: true,
      },
      {
        kind: "socket_event",
        testToken: "tok-m",
        host: "127.0.0.1",
        port: 5433,
        hookedDbDriver: true,
      },
      {
        kind: "socket_event",
        testToken: "tok-m",
        host: "127.0.0.1",
        port: 5433,
        hookedDbDriver: false,
      },
    ];

    const merged = mergeDistributedTraces(tests, spans, [], tokenMap);
    const tHooked = merged.find((t) => t.id === "tHooked");
    const tMixed = merged.find((t) => t.id === "tMixed");
    assert.ok(tHooked && tMixed);
    assert.equal(tHooked.unskippable, false);
    assert.equal(tMixed.unskippable, true);
    assert.equal(tMixed.unskippableReason, "external-socket");
  });
});
