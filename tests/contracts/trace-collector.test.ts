import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  applyTraceCollectionTaints,
  InMemoryTraceCollector,
  NdjsonTraceCollector,
  type TraceCollection,
  type TraceCollectorPort,
} from "../../src/adapters/e2e/trace-collector.ts";
import { mergeDistributedTraces, type TraceSpan } from "../../src/domain/e2e-merge.ts";
import type { TestRecord } from "../../src/domain/types.ts";

function makeTmpDir(prefix: string): string {
  return NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), prefix));
}

function sampleSpans(): TraceSpan[] {
  return [
    {
      kind: "server_boot",
      serverId: "srv-1",
      host: "127.0.0.1",
      port: 5000,
      modules: ["src/boot.ts"],
      functions: ["src/boot.ts::initApp"],
    },
    {
      kind: "server_request",
      serverId: "srv-1",
      reqId: "r1",
      testToken: "tok-1",
      completed: true,
      modules: ["src/routes.ts"],
      functions: ["src/routes.ts::getUsers"],
    },
    {
      kind: "db_event",
      dbInstanceId: "pg:127.0.0.1:5432/app",
      testToken: "tok-1",
      operation: "read",
      tables: ["users"],
    },
    {
      kind: "suite_setup",
      setupId: "auth-setup",
      dependentTestIds: ["t1"],
      storageStateAssets: [".auth/user.json"],
    },
  ];
}

function assertSampleCollection(col: TraceCollection): void {
  assert.deepEqual(
    col.spans.map((s) => s.kind),
    ["server_boot", "server_request", "db_event", "suite_setup"],
  );
  const boot = col.spans[0];
  assert.ok(boot?.kind === "server_boot");
  assert.deepEqual(boot.modules, ["src/boot.ts"]);
  assert.equal(col.unknownIncomplete, false);
  assert.deepEqual(col.incompleteServerIds, []);
  assert.deepEqual(col.truncatedFiles, []);
  assert.equal(col.corruptLines, 0);
  assert.equal(col.scrubbed, false);
}

function withSecretEnv(fn: () => void): void {
  const savedKey = process.env["DATABASE_PASSWORD"];
  const savedHmac = process.env["SFCI_HMAC_KEY"];
  try {
    process.env["DATABASE_PASSWORD"] = "super_secret_db_pass_99";
    process.env["SFCI_HMAC_KEY"] = "zQ7hmac";
    fn();
  } finally {
    if (savedKey === undefined) delete process.env["DATABASE_PASSWORD"];
    else process.env["DATABASE_PASSWORD"] = savedKey;
    if (savedHmac === undefined) delete process.env["SFCI_HMAC_KEY"];
    else process.env["SFCI_HMAC_KEY"] = savedHmac;
  }
}

function assertScrubbed(col: TraceCollection): void {
  const serialized = JSON.stringify(col.spans);
  assert.ok(!serialized.includes("super_secret_db_pass_99"), "env secret leaked into spans");
  assert.ok(!serialized.includes("zQ7hmac"), "hmac key leaked into spans");
  assert.ok(!serialized.includes("hunter2pass"), "url credentials leaked into spans");
  assert.equal(col.scrubbed, true);
  assert.ok(col.scrubbedServerIds.includes("srv-1"));
  assert.ok(col.scrubbedTestTokens.includes("tok-1"));
  const request = col.spans.find((s) => s.kind === "server_request");
  assert.ok(request?.kind === "server_request");
  assert.equal(request.unskippable, true);
  assert.equal(request.unskippableReason, "redacted-secret");
}

function secretSpans(): TraceSpan[] {
  return [
    {
      kind: "server_request",
      serverId: "srv-1",
      reqId: "r1",
      testToken: "tok-1",
      completed: true,
      modules: ["src/super_secret_db_pass_99.ts"],
      assets: ["config/zQ7hmac.json"],
    },
    {
      kind: "db_event",
      dbInstanceId: "postgres://admin:hunter2pass@127.0.0.1:5432/app",
      testToken: "tok-1",
      operation: "read",
      tables: ["users"],
    },
  ];
}

interface CollectorHarness {
  collector: TraceCollectorPort;
  dir: string;
  cleanup: () => void;
}

function ndjsonHarness(files: Record<string, string>): CollectorHarness {
  const dir = makeTmpDir("sfci-trace-contract-");
  for (const [name, content] of Object.entries(files)) {
    NodeFS.writeFileSync(NodePath.join(dir, name), content, "utf-8");
  }
  return {
    collector: new NdjsonTraceCollector(),
    dir,
    cleanup: () => NodeFS.rmSync(dir, { recursive: true, force: true }),
  };
}

describe("TraceCollectorPort contract: NdjsonTraceCollector", () => {
  it("loads PID-scoped NDJSON files in name order and ignores other files", () => {
    const spans = sampleSpans();
    const byKind = (kind: TraceSpan["kind"]): string =>
      `${JSON.stringify(spans.find((s) => s.kind === kind))}\n`;
    const harness = ndjsonHarness({
      "1001.ndjson": byKind("server_boot") + byKind("server_request"),
      "1002.ndjson": byKind("db_event") + byKind("suite_setup"),
      "notes.txt": "not a trace file",
      "server.json": JSON.stringify(spans[0]),
    });
    try {
      const col = harness.collector.load(harness.dir);
      assertSampleCollection(col);
      assert.deepEqual(col.spans, spans);
    } finally {
      harness.cleanup();
    }
  });

  it("accepts .jsonl files and a final line without a trailing newline", () => {
    const spans = sampleSpans();
    const content = `${JSON.stringify(spans[0])}\n${JSON.stringify(spans[1])}`;
    const harness = ndjsonHarness({ "2001.jsonl": content });
    try {
      const col = harness.collector.load(harness.dir);
      assert.equal(col.spans.length, 2);
      assert.deepEqual(col.truncatedFiles, []);
      assert.equal(col.unknownIncomplete, false);
    } finally {
      harness.cleanup();
    }
  });

  it("marks a partial trailing line incomplete-server-trace instead of ignoring it", () => {
    const spans = sampleSpans();
    const content =
      `${JSON.stringify(spans[0])}\n${JSON.stringify(spans[1])}\n` +
      '{"kind":"server_request","serverId":"srv-';
    const harness = ndjsonHarness({ "4242.ndjson": content });
    try {
      const col = harness.collector.load(harness.dir);
      assert.equal(col.spans.length, 2);
      assert.deepEqual(col.truncatedFiles, ["4242.ndjson"]);
      assert.deepEqual(col.incompleteServerIds, ["srv-1"]);
      assert.equal(col.unknownIncomplete, false);
      assert.ok(col.diagnostics.some((d) => d.includes("4242.ndjson")));
    } finally {
      harness.cleanup();
    }
  });

  it("reports unknownIncomplete when a truncated file has no readable server span", () => {
    const harness = ndjsonHarness({ "9999.ndjson": '{"kind":"server_request","serv' });
    try {
      const col = harness.collector.load(harness.dir);
      assert.deepEqual(col.spans, []);
      assert.equal(col.unknownIncomplete, true);
      assert.deepEqual(col.truncatedFiles, ["9999.ndjson"]);
    } finally {
      harness.cleanup();
    }
  });

  it("marks corrupt complete lines incomplete and keeps the valid spans", () => {
    const spans = sampleSpans();
    const content = `${JSON.stringify(spans[0])}\n{broken json\n${JSON.stringify(spans[1])}\n`;
    const harness = ndjsonHarness({ "3001.ndjson": content });
    try {
      const col = harness.collector.load(harness.dir);
      assert.equal(col.spans.length, 2);
      assert.equal(col.corruptLines, 1);
      assert.deepEqual(col.incompleteServerIds, ["srv-1"]);
    } finally {
      harness.cleanup();
    }
  });

  it("returns an unknown-incomplete empty collection for a missing directory", () => {
    const missing = NodePath.join(makeTmpDir("sfci-trace-missing-"), "nope");
    const col = new NdjsonTraceCollector().load(missing);
    assert.deepEqual(col.spans, []);
    assert.equal(col.unknownIncomplete, true);
  });

  it("scrubs secrets and URL credentials from every loaded span payload", () => {
    withSecretEnv(() => {
      const content = `${secretSpans()
        .map((s) => JSON.stringify(s))
        .join("\n")}\n`;
      const harness = ndjsonHarness({ "5001.ndjson": content });
      try {
        assertScrubbed(harness.collector.load(harness.dir));
      } finally {
        harness.cleanup();
      }
    });
  });

  it("keeps complete spans from a truncated file mergeable by the domain merger", () => {
    const spans = sampleSpans();
    const content =
      `${JSON.stringify(spans[0])}\n${JSON.stringify(spans[1])}\n` +
      '{"kind":"server_request","serverId":"srv-';
    const harness = ndjsonHarness({ "4242.ndjson": content });
    try {
      const col = harness.collector.load(harness.dir);
      const test: TestRecord = {
        id: "t1",
        file: "tests/a.spec.ts",
        name: "a",
        durationMs: 10,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      };
      const merged = mergeDistributedTraces(
        [test],
        col.spans,
        [{ testToken: "tok-1", reqId: "r1", host: "127.0.0.1", port: 5000 }],
        { "tok-1": "t1" },
      );
      assert.deepEqual(merged[0]?.modules, ["src/boot.ts", "src/routes.ts"]);
      assert.deepEqual(col.incompleteServerIds, ["srv-1"]);
    } finally {
      harness.cleanup();
    }
  });

  it("never stores plaintext secrets from redacted server or token identities", () => {
    const saved = process.env["DATABASE_PASSWORD"];
    try {
      process.env["DATABASE_PASSWORD"] = "MY_SUPER_SECRET_TOKEN_9876";
      const span: TraceSpan = {
        kind: "server_request",
        serverId: "srv-MY_SUPER_SECRET_TOKEN_9876",
        testToken: "tok-MY_SUPER_SECRET_TOKEN_9876",
        completed: true,
        modules: ["src/a.ts"],
      };
      const harness = ndjsonHarness({ "7001.ndjson": `${JSON.stringify(span)}\n` });
      try {
        const col = harness.collector.load(harness.dir);
        const serialized = JSON.stringify(col);
        assert.ok(!serialized.includes("MY_SUPER_SECRET_TOKEN_9876"));
        assert.equal(col.scrubbed, true);
        assert.equal(col.scrubbedUnattributed, true);
        assert.ok(col.scrubbedServerIds.every((id) => id.includes("<redacted:")));
        assert.ok(col.scrubbedTestTokens.every((t) => t.includes("<redacted:")));
      } finally {
        harness.cleanup();
      }
    } finally {
      if (saved === undefined) delete process.env["DATABASE_PASSWORD"];
      else process.env["DATABASE_PASSWORD"] = saved;
    }
  });

  it("defaults a missing hasRepoCode to true so background frames are not dropped", () => {
    const spans = sampleSpans();
    const bgLine = '{"kind":"background_frame","serverId":"srv-1","modules":["src/bg.ts"]}';
    const content = `${JSON.stringify(spans[0])}\n${JSON.stringify(spans[1])}\n${bgLine}\n`;
    const harness = ndjsonHarness({ "8001.ndjson": content });
    try {
      const col = harness.collector.load(harness.dir);
      assert.equal(col.corruptLines, 0);
      const bg = col.spans.find((s) => s.kind === "background_frame");
      assert.ok(bg?.kind === "background_frame");
      assert.equal(bg.hasRepoCode, true);
      const test: TestRecord = {
        id: "t1",
        file: "tests/a.spec.ts",
        name: "a",
        durationMs: 10,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      };
      const merged = mergeDistributedTraces(
        [test],
        col.spans,
        [{ testToken: "tok-1", reqId: "r1", host: "127.0.0.1", port: 5000 }],
        { "tok-1": "t1" },
      );
      assert.ok((merged[0]?.modules ?? []).includes("src/bg.ts"));
    } finally {
      harness.cleanup();
    }
  });
});

describe("TraceCollectorPort contract: InMemoryTraceCollector", () => {
  it("round-trips spans and reports caller-supplied incompleteness", () => {
    const collector = new InMemoryTraceCollector(sampleSpans(), {
      incompleteServerIds: ["srv-9"],
    });
    collector.addSpan({ kind: "background_frame", serverId: "srv-1", hasRepoCode: false });
    const col = collector.load("ignored");
    assert.equal(col.spans.length, 5);
    assert.deepEqual(col.incompleteServerIds, ["srv-9"]);
    assert.equal(col.unknownIncomplete, false);
  });

  it("scrubs secrets from in-memory spans exactly like the NDJSON loader", () => {
    withSecretEnv(() => {
      const collector = new InMemoryTraceCollector(secretSpans());
      assertScrubbed(collector.load("ignored"));
    });
  });
});

describe("cli.ts merge-e2e bridge", () => {
  it("merges NDJSON spans through the canonical merger and fails open on truncation", () => {
    const dir = makeTmpDir("sfci-merge-e2e-");
    try {
      const spansDir = NodePath.join(dir, "spans");
      NodeFS.mkdirSync(spansDir, { recursive: true });
      const spans = sampleSpans();
      NodeFS.writeFileSync(
        NodePath.join(spansDir, "4242.ndjson"),
        `${JSON.stringify(spans[0])}\n${JSON.stringify(spans[1])}\n{"kind":"server_request","ser`,
        "utf-8",
      );
      const testsPath = NodePath.join(dir, "tests.json");
      const outPath = NodePath.join(dir, "merged.json");
      const makeTest = (id: string): TestRecord => ({
        id,
        file: `tests/${id}.spec.ts`,
        name: id,
        durationMs: 10,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      });
      NodeFS.writeFileSync(
        testsPath,
        JSON.stringify({
          tests: [makeTest("t1"), makeTest("t2")],
          clientRequests: [{ testToken: "tok-1", reqId: "r1", host: "127.0.0.1", port: 5000 }],
          tokenMap: { "tok-1": "t1", "tok-2": "t2" },
        }),
        "utf-8",
      );
      const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
      const run = spawnSync(
        process.execPath,
        [cliPath, "merge-e2e", "--tests", testsPath, "--spans-dir", spansDir, "--out", outPath],
        { encoding: "utf-8" },
      );
      assert.equal(run.status, 0, run.stderr);
      const payload: unknown = JSON.parse(NodeFS.readFileSync(outPath, "utf-8"));
      assert.ok(isRecord(payload));
      assert.deepEqual(payload["incompleteServerIds"], ["srv-1"]);
      const mergedTests = payload["tests"];
      assert.ok(Array.isArray(mergedTests));
      const t1 = mergedTests.find((t) => isRecord(t) && t["id"] === "t1");
      const t2 = mergedTests.find((t) => isRecord(t) && t["id"] === "t2");
      assert.ok(isRecord(t1) && isRecord(t2));
      assert.deepEqual(t1["modules"], ["src/boot.ts", "src/routes.ts"]);
      assert.equal(t1["unskippable"], true);
      assert.equal(t1["unskippableReason"], "incomplete-server-trace");
      assert.equal(t2["unskippable"], false);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exits 2 with usage when required flags are missing", () => {
    const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
    const run = spawnSync(process.execPath, [cliPath, "merge-e2e"], { encoding: "utf-8" });
    assert.equal(run.status, 2);
    assert.ok((run.stderr ?? "").includes("merge-e2e"));
  });

  it("taints all tests when a scrubbed span cannot be attributed", () => {
    const dir = makeTmpDir("sfci-merge-e2e-scrub-");
    try {
      const spansDir = NodePath.join(dir, "spans");
      NodeFS.mkdirSync(spansDir, { recursive: true });
      const dbSpan = {
        kind: "db_event",
        dbInstanceId: "postgres://admin:pw12345@127.0.0.1:5432/app",
        operation: "read",
        tables: ["users"],
      };
      NodeFS.writeFileSync(
        NodePath.join(spansDir, "9001.ndjson"),
        `${JSON.stringify(dbSpan)}\n`,
        "utf-8",
      );
      const testsPath = NodePath.join(dir, "tests.json");
      const outPath = NodePath.join(dir, "merged.json");
      NodeFS.writeFileSync(
        testsPath,
        JSON.stringify({
          tests: [
            {
              id: "t1",
              file: "tests/a.spec.ts",
              name: "a",
              durationMs: 10,
              modules: [],
              functions: [],
              assets: [],
              envKeys: [],
              dirReads: [],
              unskippable: false,
            },
          ],
          clientRequests: [],
          tokenMap: {},
        }),
        "utf-8",
      );
      const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
      const run = spawnSync(
        process.execPath,
        [cliPath, "merge-e2e", "--tests", testsPath, "--spans-dir", spansDir, "--out", outPath],
        { encoding: "utf-8" },
      );
      assert.equal(run.status, 0, run.stderr);
      const rawOut = NodeFS.readFileSync(outPath, "utf-8");
      assert.ok(!rawOut.includes("pw12345"));
      const payload: unknown = JSON.parse(rawOut);
      assert.ok(isRecord(payload));
      assert.equal(payload["scrubbed"], true);
      assert.equal(payload["scrubbedUnattributed"], true);
      const mergedTests = payload["tests"];
      assert.ok(Array.isArray(mergedTests));
      const t1 = mergedTests.find((t) => isRecord(t) && t["id"] === "t1");
      assert.ok(isRecord(t1));
      assert.equal(t1["unskippable"], true);
      assert.equal(t1["unskippableReason"], "redacted-secret");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("propagates incomplete-trace taint through DB causal edges", () => {
    const dir = makeTmpDir("sfci-merge-e2e-causal-");
    try {
      const spansDir = NodePath.join(dir, "spans");
      NodeFS.mkdirSync(spansDir, { recursive: true });
      const lines = [
        JSON.stringify({
          kind: "server_boot",
          serverId: "srv-1",
          host: "127.0.0.1",
          port: 5000,
        }),
        JSON.stringify({
          kind: "server_request",
          serverId: "srv-1",
          reqId: "r1",
          testToken: "tok-1",
          completed: true,
        }),
        JSON.stringify({
          kind: "db_event",
          dbInstanceId: "pg:127.0.0.1:5432/app",
          serverId: "srv-1",
          testToken: "tok-1",
          operation: "write",
          tables: ["users"],
        }),
        JSON.stringify({
          kind: "db_event",
          dbInstanceId: "pg:127.0.0.1:5432/app",
          serverId: "srv-1",
          testToken: "tok-2",
          operation: "read",
          tables: ["users"],
        }),
      ];
      NodeFS.writeFileSync(
        NodePath.join(spansDir, "4242.ndjson"),
        `${lines.join("\n")}\n{"kind":"server_request","ser`,
        "utf-8",
      );
      const makeTest = (id: string): TestRecord => ({
        id,
        file: `tests/${id}.spec.ts`,
        name: id,
        durationMs: 10,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      });
      const testsPath = NodePath.join(dir, "tests.json");
      const outPath = NodePath.join(dir, "merged.json");
      NodeFS.writeFileSync(
        testsPath,
        JSON.stringify({
          tests: [makeTest("t1"), makeTest("t2")],
          clientRequests: [{ testToken: "tok-1", reqId: "r1", host: "127.0.0.1", port: 5000 }],
          tokenMap: { "tok-1": "t1", "tok-2": "t2" },
        }),
        "utf-8",
      );
      const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
      const run = spawnSync(
        process.execPath,
        [cliPath, "merge-e2e", "--tests", testsPath, "--spans-dir", spansDir, "--out", outPath],
        { encoding: "utf-8" },
      );
      assert.equal(run.status, 0, run.stderr);
      const payload: unknown = JSON.parse(NodeFS.readFileSync(outPath, "utf-8"));
      assert.ok(isRecord(payload));
      const mergedTests = payload["tests"];
      assert.ok(Array.isArray(mergedTests));
      const t1 = mergedTests.find((t) => isRecord(t) && t["id"] === "t1");
      const t2 = mergedTests.find((t) => isRecord(t) && t["id"] === "t2");
      assert.ok(isRecord(t1) && isRecord(t2));
      assert.equal(t1["unskippable"], true);
      assert.equal(t1["unskippableReason"], "incomplete-server-trace");
      assert.equal(t2["unskippable"], true);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("taints all tests when a scrubbed span's server or token cannot be attributed", () => {
    const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
    const variants: Array<Record<string, unknown>> = [
      {
        kind: "db_event",
        serverId: "srv-orphan",
        dbInstanceId: "postgres://admin:pw12345@127.0.0.1:5432/app",
        operation: "read",
        tables: ["users"],
      },
      {
        kind: "db_event",
        testToken: "tok-unknown",
        dbInstanceId: "postgres://admin:pw12345@127.0.0.1:5432/app",
        operation: "read",
        tables: ["users"],
      },
    ];
    for (const [index, span] of variants.entries()) {
      const dir = makeTmpDir(`sfci-merge-e2e-orphan-${index}-`);
      try {
        const spansDir = NodePath.join(dir, "spans");
        NodeFS.mkdirSync(spansDir, { recursive: true });
        NodeFS.writeFileSync(
          NodePath.join(spansDir, "9101.ndjson"),
          `${JSON.stringify(span)}\n`,
          "utf-8",
        );
        const testsPath = NodePath.join(dir, "tests.json");
        const outPath = NodePath.join(dir, "merged.json");
        NodeFS.writeFileSync(
          testsPath,
          JSON.stringify({
            tests: [
              {
                id: "t1",
                file: "tests/a.spec.ts",
                name: "a",
                durationMs: 10,
                modules: [],
                functions: [],
                assets: [],
                envKeys: [],
                dirReads: [],
                unskippable: false,
              },
            ],
            clientRequests: [],
            tokenMap: {},
          }),
          "utf-8",
        );
        const run = spawnSync(
          process.execPath,
          [cliPath, "merge-e2e", "--tests", testsPath, "--spans-dir", spansDir, "--out", outPath],
          { encoding: "utf-8" },
        );
        assert.equal(run.status, 0, run.stderr);
        const payload: unknown = JSON.parse(NodeFS.readFileSync(outPath, "utf-8"));
        assert.ok(isRecord(payload));
        assert.equal(payload["scrubbed"], true);
        const mergedTests = payload["tests"];
        assert.ok(Array.isArray(mergedTests));
        const t1 = mergedTests.find((t) => isRecord(t) && t["id"] === "t1");
        assert.ok(isRecord(t1));
        assert.equal(t1["unskippable"], true);
        assert.equal(t1["unskippableReason"], "redacted-secret");
      } finally {
        NodeFS.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("errors on a malformed client request instead of silently discarding it", () => {
    const dir = makeTmpDir("sfci-merge-e2e-bad-req-");
    try {
      const spansDir = NodePath.join(dir, "spans");
      NodeFS.mkdirSync(spansDir, { recursive: true });
      NodeFS.writeFileSync(NodePath.join(spansDir, "1001.ndjson"), "", "utf-8");
      const testsPath = NodePath.join(dir, "tests.json");
      NodeFS.writeFileSync(
        testsPath,
        JSON.stringify({
          tests: [
            {
              id: "t1",
              file: "tests/a.spec.ts",
              name: "a",
              durationMs: 10,
              modules: [],
              functions: [],
              assets: [],
              envKeys: [],
              dirReads: [],
              unskippable: false,
            },
          ],
          clientRequests: [{ testToken: "tok-1", reqId: "r1", host: "127.0.0.1", port: "5000" }],
          tokenMap: { "tok-1": "t1" },
        }),
        "utf-8",
      );
      const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
      const run = spawnSync(
        process.execPath,
        [cliPath, "merge-e2e", "--tests", testsPath, "--spans-dir", spansDir],
        { encoding: "utf-8" },
      );
      assert.notEqual(run.status, 0);
      assert.ok((run.stderr ?? "").includes("clientRequests[0].port"));
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("applyTraceCollectionTaints shares incomplete and scrubbed taint semantics across CLI and Playwright callers", () => {
    const mkTest = (id: string, reason?: TestRecord["unskippableReason"]): TestRecord => ({
      id,
      file: `tests/${id}.spec.ts`,
      name: id,
      durationMs: 10,
      modules: [],
      functions: [],
      assets: [],
      envKeys: [],
      dirReads: [],
      unskippable: reason !== undefined,
      ...(reason !== undefined ? { unskippableReason: reason } : {}),
    });

    const tests = [mkTest("t1"), mkTest("t2"), mkTest("t3", "non-chromium")];
    const collection: TraceCollection = {
      spans: [
        {
          kind: "server_boot",
          serverId: "srv-1",
          host: "127.0.0.1",
          port: 4000,
          modules: [],
          functions: [],
        },
        {
          kind: "server_request",
          serverId: "srv-1",
          reqId: "r1",
          testToken: "tok-1",
          completed: true,
          modules: [],
          functions: [],
        },
      ],
      incompleteServerIds: ["srv-1"],
      unknownIncomplete: false,
      truncatedFiles: ["4000.ndjson"],
      corruptLines: 0,
      scrubbed: true,
      scrubbedServerIds: [],
      scrubbedTestTokens: ["tok-2"],
      scrubbedUnattributed: false,
      diagnostics: [],
    };
    const tokenMap = { "tok-1": "t1", "tok-2": "t2", "tok-3": "t3" };
    applyTraceCollectionTaints(tests, collection, [], tokenMap);

    assert.equal(tests[0]?.unskippable, true);
    assert.equal(tests[0]?.unskippableReason, "incomplete-server-trace");
    assert.equal(tests[1]?.unskippable, true);
    assert.equal(tests[1]?.unskippableReason, "redacted-secret");
    // Existing unskippableReason is preserved
    assert.equal(tests[2]?.unskippable, true);
    assert.equal(tests[2]?.unskippableReason, "non-chromium");
  });
});

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
