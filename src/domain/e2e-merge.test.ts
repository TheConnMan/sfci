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

  it("attributes tokenless DB writes (with or without server_request) as unattributed-request", () => {
    // Case A: tokenless server_request + linked tokenless db_event write, then B reads table u
    const tests = [makeTest("A"), makeTest("B")];
    const tokenMap: TokenMap = { "tok-a": "A", "tok-b": "B" };
    const spans: TraceSpan[] = [
      { kind: "server_boot", serverId: "s", host: "127.0.0.1", port: 4100 },
      { kind: "server_request", serverId: "s", reqId: "ra", testToken: "tok-a", completed: true },
      { kind: "server_request", serverId: "s", reqId: "rb", testToken: "tok-b", completed: true },
      {
        kind: "server_request",
        serverId: "s",
        reqId: "zz",
        completed: true,
        modules: ["src/hook.ts"],
      },
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/app",
        serverId: "s",
        reqId: "zz",
        operation: "write",
        tables: ["u"],
      },
      {
        kind: "db_event",
        dbInstanceId: "pg:127.0.0.1:5432/app",
        testToken: "tok-b",
        operation: "read",
        tables: ["u"],
      },
    ];
    const clientReqs: ClientRequestRecord[] = [
      { testToken: "tok-a", reqId: "ra", host: "127.0.0.1", port: 4100 },
      { testToken: "tok-b", reqId: "rb", host: "127.0.0.1", port: 4100 },
    ];
    const merged = mergeDistributedTraces(tests, spans, clientReqs, tokenMap);
    assert.equal(merged.find((t) => t.id === "A")?.unskippableReason, "unattributed-request");
    assert.equal(merged.find((t) => t.id === "B")?.unskippableReason, "unattributed-request");

    // Case B: standalone tokenless db_event write with no server_request
    const mergedOnlyDb = mergeDistributedTraces(
      [makeTest("A"), makeTest("B")],
      [
        { kind: "server_boot", serverId: "s", host: "127.0.0.1", port: 4100 },
        { kind: "server_request", serverId: "s", reqId: "ra", testToken: "tok-a", completed: true },
        {
          kind: "db_event",
          dbInstanceId: "pg:127.0.0.1:5432/app",
          serverId: "s",
          operation: "write",
          tables: ["u"],
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:127.0.0.1:5432/app",
          testToken: "tok-b",
          operation: "read",
          tables: ["u"],
        },
      ],
      [{ testToken: "tok-a", reqId: "ra", host: "127.0.0.1", port: 4100 }],
      tokenMap,
    );
    assert.equal(mergedOnlyDb.find((t) => t.id === "A")?.unskippableReason, "unattributed-request");
    assert.equal(mergedOnlyDb.find((t) => t.id === "B")?.unskippableReason, "unattributed-request");
  });

  it("treats unresolvable tokens on server_request and clientRequests as unattributed and fails open", () => {
    const tests = [makeTest("A"), makeTest("B")];
    const tokenMap: TokenMap = { "tok-a": "A", "tok-b": "B" };
    const spans: TraceSpan[] = [
      { kind: "server_boot", serverId: "s", host: "127.0.0.1", port: 4200 },
      { kind: "server_request", serverId: "s", reqId: "ra", testToken: "tok-a", completed: true },
      { kind: "server_request", serverId: "s", reqId: "rb", testToken: "tok-b", completed: true },
      {
        kind: "server_request",
        serverId: "s",
        reqId: "zz",
        testToken: "stale",
        completed: true,
        modules: ["src/hook.ts"],
        mutatesState: true,
      },
    ];
    const clientReqs: ClientRequestRecord[] = [
      { testToken: "tok-a", reqId: "ra", host: "127.0.0.1", port: 4200 },
      { testToken: "tok-b", reqId: "rb", host: "127.0.0.1", port: 4200 },
    ];
    const merged = mergeDistributedTraces(tests, spans, clientReqs, tokenMap);
    for (const id of ["A", "B"]) {
      const t = merged.find((x) => x.id === id);
      assert.ok(t);
      assert.ok(t.modules.includes("src/hook.ts"));
      assert.equal(t.unskippable, true);
      assert.equal(t.unskippableReason, "unattributed-request");
    }

    // Unknown client request token also fails open conservatively
    const mergedUnknownClient = mergeDistributedTraces(
      [makeTest("A")],
      [{ kind: "server_boot", serverId: "s", host: "127.0.0.1", port: 4200 }],
      [{ testToken: "ghost", reqId: "r-ghost", host: "127.0.0.1", port: 4200 }],
      { "tok-a": "A" },
    );
    assert.equal(mergedUnknownClient[0]?.unskippable, true);
    assert.equal(mergedUnknownClient[0]?.unskippableReason, "unattributed-request");
  });

  it("preserves span-level and record-level dbWrites alongside unrelated db_event spans and respects order", () => {
    const tests = [
      makeTest("A", { modules: ["src/A.ts"], dbWrites: ["d::u"] }),
      makeTest("B", { modules: ["src/B.ts"] }),
    ];
    const tokenMap: TokenMap = {
      "tok-a": { testId: "A", workerId: "w0", order: 1 },
      "tok-b": { testId: "B", workerId: "w0", order: 2 },
    };
    const spans: TraceSpan[] = [
      {
        kind: "db_event",
        dbInstanceId: "other-db",
        testToken: "tok-a",
        operation: "read",
        tables: ["other"],
        completedAtMs: 5,
      },
      {
        kind: "db_event",
        dbInstanceId: "d",
        testToken: "tok-b",
        operation: "read",
        tables: ["u"],
        completedAtMs: 20,
      },
    ];
    const merged = mergeDistributedTraces(tests, spans, [], tokenMap);
    const b = merged.find((t) => t.id === "B");
    assert.ok(b);
    assert.deepEqual(b.modules, ["src/A.ts", "src/B.ts"]);
  });

  it("computes transitive causal closure across DB and BrowserContext channels and across multiple DBs", () => {
    // A writes d::u -> B reads d::u & mutates browser context x -> C reuses x
    const mergedCrossChannel = mergeDistributedTraces(
      [
        makeTest("A", { modules: ["src/A.ts"] }),
        makeTest("B", { modules: ["src/B.ts"] }),
        makeTest("C", { modules: ["src/C.ts"] }),
      ],
      [
        {
          kind: "db_event",
          dbInstanceId: "d",
          testToken: "ta",
          operation: "write",
          tables: ["u"],
          completedAtMs: 10,
        },
        {
          kind: "db_event",
          dbInstanceId: "d",
          testToken: "tb",
          operation: "read",
          tables: ["u"],
          completedAtMs: 20,
        },
        {
          kind: "browser_context",
          contextId: "x",
          testToken: "tb",
          order: 1,
          mutatesState: true,
        },
        {
          kind: "browser_context",
          contextId: "x",
          testToken: "tc",
          order: 2,
        },
      ],
      [],
      {
        ta: { testId: "A", workerId: "w0", order: 1 },
        tb: { testId: "B", workerId: "w0", order: 2 },
        tc: { testId: "C", workerId: "w0", order: 3 },
      },
    );
    const c1 = mergedCrossChannel.find((t) => t.id === "C");
    assert.ok(c1);
    assert.deepEqual(c1.modules, ["src/A.ts", "src/B.ts", "src/C.ts"]);

    // A -> B via d2 and B -> C via d1, with d1 appearing before d2 in spans
    const mergedMultiDb = mergeDistributedTraces(
      [
        makeTest("A", { modules: ["src/A.ts"] }),
        makeTest("B", { modules: ["src/B.ts"] }),
        makeTest("C", { modules: ["src/C.ts"] }),
      ],
      [
        {
          kind: "db_event",
          dbInstanceId: "d1",
          testToken: "tb",
          operation: "write",
          tables: ["t1"],
          completedAtMs: 30,
        },
        {
          kind: "db_event",
          dbInstanceId: "d1",
          testToken: "tc",
          operation: "read",
          tables: ["t1"],
          completedAtMs: 40,
        },
        {
          kind: "db_event",
          dbInstanceId: "d2",
          testToken: "ta",
          operation: "write",
          tables: ["t2"],
          completedAtMs: 10,
        },
        {
          kind: "db_event",
          dbInstanceId: "d2",
          testToken: "tb",
          operation: "read",
          tables: ["t2"],
          completedAtMs: 20,
        },
      ],
      [],
      {
        ta: { testId: "A", workerId: "w0", order: 1 },
        tb: { testId: "B", workerId: "w0", order: 2 },
        tc: { testId: "C", workerId: "w0", order: 3 },
      },
    );
    const c2 = mergedMultiDb.find((t) => t.id === "C");
    assert.ok(c2);
    assert.deepEqual(c2.modules, ["src/A.ts", "src/B.ts", "src/C.ts"]);
  });

  it("enforces endpoint identity when matching client requests to server_request spans", () => {
    const merged = mergeDistributedTraces(
      [makeTest("A")],
      [
        { kind: "server_boot", serverId: "srv-81", host: "localhost", port: 81 },
        {
          kind: "server_request",
          serverId: "srv-81",
          host: "localhost",
          port: 81,
          reqId: "r",
          testToken: "ta",
          completed: true,
        },
      ],
      [{ testToken: "ta", reqId: "r", host: "localhost", port: 82 }],
      { ta: "A" },
    );
    assert.equal(merged[0]?.unskippable, true);
    assert.equal(merged[0]?.unskippableReason, "uninstrumented-server");
  });

  it("marks tokenless mutating server_request unattributed-request even when reqId matches client", () => {
    const merged = mergeDistributedTraces(
      [makeTest("A")],
      [
        { kind: "server_boot", serverId: "srv-1", host: "127.0.0.1", port: 8080 },
        {
          kind: "server_request",
          serverId: "srv-1",
          host: "127.0.0.1",
          port: 8080,
          reqId: "r",
          completed: true,
          mutatesState: true,
        },
      ],
      [{ testToken: "ta", reqId: "r", host: "127.0.0.1", port: 8080 }],
      { ta: "A" },
    );
    assert.equal(merged[0]?.unskippable, true);
    assert.equal(merged[0]?.unskippableReason, "unattributed-request");
  });

  it("honors verified reset barriers in multiworker DB closure", () => {
    const merged = mergeDistributedTraces(
      [makeTest("W1", { modules: ["src/w1.ts"] }), makeTest("W2", { modules: ["src/w2.ts"] })],
      [
        {
          kind: "db_event",
          dbInstanceId: "pg:127.0.0.1:5432/app",
          testToken: "t1",
          workerId: "w1",
          operation: "write",
          tables: ["users"],
          completedAtMs: 100,
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:127.0.0.1:5432/app",
          workerId: "w1",
          operation: "reset",
          tables: ["users"],
          resetKind: "truncate",
          completedAtMs: 150,
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:127.0.0.1:5432/app",
          testToken: "t2",
          workerId: "w2",
          operation: "read",
          tables: ["users"],
          startedAtMs: 200,
          completedAtMs: 210,
        },
      ],
      [],
      {
        t1: { testId: "W1", workerId: "w1" },
        t2: { testId: "W2", workerId: "w2" },
      },
    );
    const w2 = merged.find((t) => t.id === "W2");
    assert.ok(w2);
    assert.deepEqual(w2.modules, ["src/w2.ts"]);
  });

  it("merges duplicate input test IDs without overwriting earlier dependencies or unskippable status", () => {
    const merged = mergeDistributedTraces(
      [
        makeTest("a", {
          modules: ["src/first.ts"],
          unskippable: true,
          unskippableReason: "external-socket",
        }),
        makeTest("a", {
          modules: ["src/second.ts"],
          unskippable: false,
        }),
      ],
      [],
      [],
      {},
    );
    assert.equal(merged.length, 1);
    assert.deepEqual(merged[0]?.modules, ["src/first.ts", "src/second.ts"]);
    assert.equal(merged[0]?.unskippable, true);
    assert.equal(merged[0]?.unskippableReason, "external-socket");
  });

  it("taints all callers on a partially hooked DB endpoint with external-socket", () => {
    const merged = mergeDistributedTraces(
      [makeTest("A"), makeTest("B")],
      [
        {
          kind: "socket_event",
          testToken: "ta",
          host: "localhost",
          port: 5432,
          hookedDbDriver: true,
        },
        {
          kind: "socket_event",
          testToken: "tb",
          host: "localhost",
          port: 5432,
          hookedDbDriver: false,
        },
      ],
      [],
      { ta: "A", tb: "B" },
    );
    assert.equal(merged.find((t) => t.id === "A")?.unskippable, true);
    assert.equal(merged.find((t) => t.id === "A")?.unskippableReason, "external-socket");
    assert.equal(merged.find((t) => t.id === "B")?.unskippable, true);
    assert.equal(merged.find((t) => t.id === "B")?.unskippableReason, "external-socket");
  });

  it("propagates tokenless server_request dbWrites across distinct servers sharing a dbInstanceId", () => {
    const tests = [makeTest("a"), makeTest("b")];
    const tokenMap: TokenMap = {
      ta: { testId: "a", workerId: "w0", order: 1, startedAtMs: 10, endedAtMs: 20 },
      tb: { testId: "b", workerId: "w0", order: 2, startedAtMs: 30, endedAtMs: 40 },
    };
    const spans: TraceSpan[] = [
      { kind: "server_boot", serverId: "srv-a", host: "127.0.0.1", port: 4301 },
      { kind: "server_boot", serverId: "srv-b", host: "127.0.0.1", port: 4302 },
      {
        kind: "server_request",
        serverId: "srv-a",
        host: "127.0.0.1",
        port: 4301,
        reqId: "ra",
        testToken: "ta",
        completed: true,
        startedAtMs: 10,
        endedAtMs: 20,
      },
      {
        kind: "server_request",
        serverId: "srv-a",
        host: "127.0.0.1",
        port: 4301,
        completed: true,
        startedAtMs: 25,
        endedAtMs: 26,
        modules: ["srv/seed.ts"],
        functions: ["srv/seed.ts::seed"],
        dbWrites: ["pg:x/app::users"],
      },
      {
        kind: "server_request",
        serverId: "srv-b",
        host: "127.0.0.1",
        port: 4302,
        reqId: "rb",
        testToken: "tb",
        completed: true,
        startedAtMs: 31,
        endedAtMs: 33,
        dbReads: ["pg:x/app::users"],
      },
    ];
    const clientReqs: ClientRequestRecord[] = [
      {
        testToken: "ta",
        reqId: "ra",
        host: "127.0.0.1",
        port: 4301,
        startedAtMs: 10,
        endedAtMs: 20,
      },
      {
        testToken: "tb",
        reqId: "rb",
        host: "127.0.0.1",
        port: 4302,
        startedAtMs: 31,
        endedAtMs: 33,
      },
    ];

    const merged = mergeDistributedTraces(tests, spans, clientReqs, tokenMap);
    const b = merged.find((t) => t.id === "b");
    assert.ok(b);
    assert.ok(b.modules.includes("srv/seed.ts"));
    assert.ok(b.functions.includes("srv/seed.ts::seed"));
    assert.equal(b.unskippable, true);
    assert.equal(b.unskippableReason, "unattributed-request");
  });

  it("propagates server_boot and background_frame dbWrites on uncontacted servers to readers sharing dbInstanceId", () => {
    const mergedBoot = mergeDistributedTraces(
      [makeTest("b")],
      [
        {
          kind: "server_boot",
          serverId: "srv-uncontacted",
          host: "127.0.0.1",
          port: 4401,
          modules: ["srv/boot_seed.ts"],
          functions: ["srv/boot_seed.ts::seed"],
          dbWrites: ["pg:x/app::users"],
        },
        { kind: "server_boot", serverId: "srv-b", host: "127.0.0.1", port: 4402 },
        {
          kind: "server_request",
          serverId: "srv-b",
          host: "127.0.0.1",
          port: 4402,
          reqId: "rb",
          testToken: "tb",
          completed: true,
          startedAtMs: 30,
          endedAtMs: 35,
          dbReads: ["pg:x/app::users"],
        },
      ],
      [{ testToken: "tb", reqId: "rb", host: "127.0.0.1", port: 4402 }],
      { tb: { testId: "b", workerId: "w0", order: 1 } },
    );
    const bBoot = mergedBoot.find((t) => t.id === "b");
    assert.ok(bBoot);
    assert.ok(bBoot.modules.includes("srv/boot_seed.ts"));
    assert.ok(bBoot.functions.includes("srv/boot_seed.ts::seed"));

    const mergedBg = mergeDistributedTraces(
      [makeTest("b")],
      [
        { kind: "server_boot", serverId: "srv-uncontacted", host: "127.0.0.1", port: 4401 },
        { kind: "server_boot", serverId: "srv-b", host: "127.0.0.1", port: 4402 },
        {
          kind: "background_frame",
          serverId: "srv-uncontacted",
          hasRepoCode: true,
          startedAtMs: 15,
          endedAtMs: 16,
          modules: ["srv/bg.ts"],
          dbWrites: ["pg:x/app::users"],
          mutatesState: true,
        },
        {
          kind: "server_request",
          serverId: "srv-b",
          host: "127.0.0.1",
          port: 4402,
          reqId: "rb",
          testToken: "tb",
          completed: true,
          startedAtMs: 30,
          endedAtMs: 35,
          dbReads: ["pg:x/app::users"],
        },
      ],
      [{ testToken: "tb", reqId: "rb", host: "127.0.0.1", port: 4402 }],
      { tb: { testId: "b", workerId: "w0", order: 1 } },
    );
    const bBg = mergedBg.find((t) => t.id === "b");
    assert.ok(bBg);
    assert.ok(bBg.modules.includes("srv/bg.ts"));
    assert.equal(bBg.unskippable, true);
    assert.equal(bBg.unskippableReason, "background-worker");
  });

  it("treats overlapping reader/writer windows without workerId as concurrent instead of silently skipping", () => {
    const merged = mergeDistributedTraces(
      [
        makeTest("writer", { modules: ["src/w.ts"] }),
        makeTest("reader", { modules: ["src/r.ts"] }),
      ],
      [
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "tw",
          operation: "write",
          tables: ["users"],
          startedAtMs: 100,
          endedAtMs: 300,
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "tr",
          operation: "read",
          tables: ["users"],
          startedAtMs: 150,
          endedAtMs: 250,
        },
      ],
      [],
      {
        tw: { testId: "writer", startedAtMs: 100, endedAtMs: 300 },
        tr: { testId: "reader", startedAtMs: 150, endedAtMs: 250 },
      },
    );
    const reader = merged.find((t) => t.id === "reader");
    assert.ok(reader);
    assert.ok(reader.modules.includes("src/w.ts"));

    // Untimed events with no workerId (even if reader is registered before writer) must not assume sequential
    const mergedUntimed = mergeDistributedTraces(
      [
        makeTest("reader", { modules: ["src/r.ts"] }),
        makeTest("writer", { modules: ["src/w.ts"] }),
      ],
      [
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "tw",
          operation: "write",
          tables: ["users"],
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "tr",
          operation: "read",
          tables: ["users"],
        },
      ],
      [],
      {
        tw: { testId: "writer" },
        tr: { testId: "reader" },
      },
    );
    const readerUntimed = mergedUntimed.find((t) => t.id === "reader");
    assert.ok(readerUntimed);
    assert.ok(readerUntimed.modules.includes("src/w.ts"));

    // Unattributed untimed write with no-workerId reader must still taint reader
    const mergedUnattr = mergeDistributedTraces(
      [makeTest("reader", { modules: ["src/r.ts"] }), makeTest("other", { modules: ["src/o.ts"] })],
      [
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "to",
          operation: "write",
          tables: ["t1"],
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "to",
          operation: "write",
          tables: ["t2"],
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          operation: "write",
          tables: ["users"],
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "tr",
          operation: "read",
          tables: ["users"],
        },
      ],
      [],
      {
        to: { testId: "other" },
        tr: { testId: "reader" },
      },
    );
    const readerUnattr = mergedUnattr.find((t) => t.id === "reader");
    assert.ok(readerUnattr);
    assert.equal(readerUnattr.unskippable, true);
    assert.equal(readerUnattr.unskippableReason, "unattributed-request");
  });

  it("fails open (no barrier) on truncate reset events missing tables while full schema resets clear", () => {
    const mergedTruncateNoTables = mergeDistributedTraces(
      [
        makeTest("writer", { modules: ["src/w.ts"] }),
        makeTest("reader", { modules: ["src/r.ts"] }),
      ],
      [
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "tw",
          operation: "write",
          tables: ["users"],
          completedAtMs: 10,
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          operation: "reset",
          resetKind: "truncate",
          completedAtMs: 20,
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "tr",
          operation: "read",
          tables: ["users"],
          completedAtMs: 30,
        },
      ],
      [],
      {
        tw: { testId: "writer", workerId: "w0", order: 1 },
        tr: { testId: "reader", workerId: "w0", order: 2 },
      },
    );
    const readerTrunc = mergedTruncateNoTables.find((t) => t.id === "reader");
    assert.ok(readerTrunc);
    assert.ok(readerTrunc.modules.includes("src/w.ts"));

    const mergedDropSchema = mergeDistributedTraces(
      [
        makeTest("writer", { modules: ["src/w.ts"] }),
        makeTest("reader", { modules: ["src/r.ts"] }),
      ],
      [
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "tw",
          operation: "write",
          tables: ["users"],
          completedAtMs: 10,
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          operation: "reset",
          resetKind: "drop_schema_cascade",
          completedAtMs: 20,
        },
        {
          kind: "db_event",
          dbInstanceId: "pg:local/app",
          testToken: "tr",
          operation: "read",
          tables: ["users"],
          completedAtMs: 30,
        },
      ],
      [],
      {
        tw: { testId: "writer", workerId: "w0", order: 1 },
        tr: { testId: "reader", workerId: "w0", order: 2 },
      },
    );
    const readerDrop = mergedDropSchema.find((t) => t.id === "reader");
    assert.ok(readerDrop);
    assert.ok(!readerDrop.modules.includes("src/w.ts"));
  });

  it("matches client and server requests by both reqId and testToken so reused reqIds stay skippable", () => {
    const merged = mergeDistributedTraces(
      [makeTest("a"), makeTest("b")],
      [
        { kind: "server_boot", serverId: "api", host: "127.0.0.1", port: 4500 },
        {
          kind: "server_request",
          serverId: "api",
          host: "127.0.0.1",
          port: 4500,
          reqId: "req-1",
          testToken: "ta",
          completed: true,
          modules: ["srv/a.ts"],
        },
        {
          kind: "server_request",
          serverId: "api",
          host: "127.0.0.1",
          port: 4500,
          reqId: "req-1",
          testToken: "tb",
          completed: true,
          modules: ["srv/b.ts"],
        },
      ],
      [
        { testToken: "ta", reqId: "req-1", host: "127.0.0.1", port: 4500 },
        { testToken: "tb", reqId: "req-1", host: "127.0.0.1", port: 4500 },
      ],
      {
        ta: { testId: "a", workerId: "w0", order: 1 },
        tb: { testId: "b", workerId: "w1", order: 1 },
      },
    );
    const a = merged.find((t) => t.id === "a");
    const b = merged.find((t) => t.id === "b");
    assert.ok(a && b);
    assert.equal(a.unskippable, false);
    assert.equal(b.unskippable, false);
    assert.deepEqual(a.modules, ["srv/a.ts"]);
    assert.deepEqual(b.modules, ["srv/b.ts"]);
  });

  it("completes non-redirect server_requests when browser closes on navigation commit while failing open on unfinished redirects", () => {
    const merged = mergeDistributedTraces(
      [makeTest("t-ok"), makeTest("t-redir")],
      [
        {
          kind: "server_request",
          serverId: "srv",
          host: "127.0.0.1",
          port: 4600,
          reqId: "r-ok",
          testToken: "tok-ok",
          completed: true,
          modules: ["srv/page.ts"],
        },
        {
          kind: "server_request",
          serverId: "srv",
          host: "127.0.0.1",
          port: 4600,
          reqId: "r-redir",
          testToken: "tok-redir",
          completed: true,
          isRedirect: true,
          modules: ["srv/redir.ts"],
        },
      ],
      [
        { testToken: "tok-ok", reqId: "r-ok", host: "127.0.0.1", port: 4600, finished: false },
        {
          testToken: "tok-redir",
          reqId: "r-redir",
          host: "127.0.0.1",
          port: 4600,
          finished: false,
        },
      ],
      {
        "tok-ok": { testId: "t-ok", workerId: "w0", order: 1 },
        "tok-redir": { testId: "t-redir", workerId: "w0", order: 2 },
      },
    );
    const okTest = merged.find((t) => t.id === "t-ok");
    const redirTest = merged.find((t) => t.id === "t-redir");
    assert.ok(okTest && redirTest);
    assert.equal(okTest.unskippable, false);
    assert.equal(redirTest.unskippable, true);
    assert.equal(redirTest.unskippableReason, "incomplete-server-trace");
  });

  it("fails open on premature server close (completed: false) regardless of client finished flag for both tests and suite_setup", () => {
    const merged = mergeDistributedTraces(
      [makeTest("t-partial-unfin"), makeTest("t-partial-fin"), makeTest("t-setup-dep")],
      [
        {
          kind: "suite_setup",
          setupId: "__suite_setup__:file:setup.spec.ts",
          dependentTestIds: ["t-setup-dep"],
        },
        {
          kind: "server_request",
          serverId: "srv",
          host: "127.0.0.1",
          port: 4601,
          reqId: "r-unfin",
          testToken: "tok-unfin",
          completed: false,
          modules: ["srv/partial.ts"],
        },
        {
          kind: "server_request",
          serverId: "srv",
          host: "127.0.0.1",
          port: 4601,
          reqId: "r-fin",
          testToken: "tok-fin",
          completed: false,
          modules: ["srv/partial.ts"],
        },
        {
          kind: "server_request",
          serverId: "srv",
          host: "127.0.0.1",
          port: 4601,
          reqId: "r-setup",
          testToken: "__suite_setup__:file:setup.spec.ts",
          completed: false,
          modules: ["srv/setup.ts"],
        },
      ],
      [
        {
          testToken: "tok-unfin",
          reqId: "r-unfin",
          host: "127.0.0.1",
          port: 4601,
          finished: false,
        },
        {
          testToken: "tok-fin",
          reqId: "r-fin",
          host: "127.0.0.1",
          port: 4601,
          finished: true,
        },
        {
          testToken: "__suite_setup__:file:setup.spec.ts",
          reqId: "r-setup",
          host: "127.0.0.1",
          port: 4601,
          finished: false,
        },
      ],
      {
        "tok-unfin": { testId: "t-partial-unfin", workerId: "w0", order: 1 },
        "tok-fin": { testId: "t-partial-fin", workerId: "w0", order: 2 },
      },
    );
    for (const id of ["t-partial-unfin", "t-partial-fin", "t-setup-dep"]) {
      const rec = merged.find((t) => t.id === id);
      assert.ok(rec, `missing ${id}`);
      assert.equal(rec.unskippable, true, `${id} must fail open on completed:false`);
      assert.equal(rec.unskippableReason, "incomplete-server-trace");
    }
  });

  it("preserves skipped: true through mergeDistributedTraces", () => {
    const merged = mergeDistributedTraces(
      [makeTest("t-pass"), makeTest("t-skip", { skipped: true })],
      [],
      [],
      {},
    );
    assert.equal(merged.find((t) => t.id === "t-pass")?.skipped, undefined);
    assert.equal(merged.find((t) => t.id === "t-skip")?.skipped, true);
  });
});
