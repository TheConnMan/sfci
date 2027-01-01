import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeHttp from "node:http";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import * as NodeURL from "node:url";
import type { ClientRequestRecord } from "../../domain/e2e-merge.ts";
import type { DependencyGraph, TestRecord, UnskippableReason } from "../../domain/types.ts";
import {
  FakeSourceMapResolver,
  UNMAPPED_SYMBOL,
  VlqSourceMapResolver,
} from "../e2e/sourcemap-resolver.ts";
import { ambientEnvMaterial, hashDirListing, isEphemeralOutputDir } from "../shared/crypto.ts";
import { isAmbientNoiseKey, isRecord } from "../shared/node-io-hooks.ts";
import { CURRENT_ADAPTER_VERSION } from "../shared/runtime.ts";
import { JsonGraphStore } from "../store/json-store.ts";
import { OxcAstHasher } from "./oxc-hasher.ts";
import {
  buildPreloadNodeOptions,
  type CdpOwner,
  canonicalPlaywrightTestId,
  computeScriptSourceHash,
  flattenV8ExecutedRanges,
  injectRemoteDebuggingArgs,
  isLoopbackHost,
  PlaywrightBrowserTracer,
  parseNetworkUrl,
  RawCdpClient,
  WS_INIT_SCRIPT,
} from "./playwright-preload.ts";
import {
  discoverPlaywrightTests,
  escapePlaywrightFileArg,
  findPlaywrightConfig,
  formatUnskippableSummaryLines,
  forwardFilterFlags,
  hasDynamicSubsetPlaywrightFlag,
  hasPlaywrightConfig,
  mergeSerializedBuckets,
  parsePlaywrightJsonReport,
  recordPlaywrightGraph,
  resolveBrowserScriptCoverage,
  runPlaywrightFiles,
} from "./playwright-runner.ts";

const REPO_ROOT = NodePath.resolve(
  NodePath.dirname(NodeURL.fileURLToPath(import.meta.url)),
  "../../..",
);
const ACTION_ENTRY = NodePath.join(REPO_ROOT, "src/action-entry.ts");
const ACTION_YML = NodePath.join(REPO_ROOT, "action.yml");

// ---------------------------------------------------------------------------
// Test Helpers
// ---------------------------------------------------------------------------

function parseGitHubOutput(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const eq = line.indexOf("=");
    if (eq > 0) out[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return out;
}

function runAction(
  cwd: string,
  envOverrides: Record<string, string>,
): {
  status: number;
  outputs: Record<string, string>;
  summary: string;
  stdout: string;
  stderr: string;
} {
  const outDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-act-"));
  const outputPath = NodePath.join(outDir, "github_output");
  const summaryPath = NodePath.join(outDir, "github_summary");
  NodeFS.writeFileSync(outputPath, "", "utf-8");
  NodeFS.writeFileSync(summaryPath, "", "utf-8");
  try {
    const cleanEnv: NodeJS.ProcessEnv = { ...process.env };
    delete cleanEnv["NODE_TEST_CONTEXT"];
    const proc = spawnSync(process.execPath, [ACTION_ENTRY], {
      cwd,
      encoding: "utf-8",
      env: {
        ...cleanEnv,
        GITHUB_OUTPUT: outputPath,
        GITHUB_STEP_SUMMARY: summaryPath,
        SFCI_NO_GIT_FETCH: "1",
        ...envOverrides,
      },
    });
    return {
      status: proc.status ?? 1,
      outputs: parseGitHubOutput(NodeFS.readFileSync(outputPath, "utf-8")),
      summary: NodeFS.readFileSync(summaryPath, "utf-8"),
      stdout: proc.stdout ?? "",
      stderr: proc.stderr ?? "",
    };
  } finally {
    NodeFS.rmSync(outDir, { recursive: true, force: true });
  }
}

function initGitRepo(dir: string): void {
  execFileSync("git", ["init", "-q", "-b", "main"], { cwd: dir });
  execFileSync("git", ["config", "user.email", "ci@example.com"], { cwd: dir });
  execFileSync("git", ["config", "user.name", "ci"], { cwd: dir });
}

function commitAll(dir: string, msg: string): void {
  execFileSync("git", ["add", "."], { cwd: dir });
  execFileSync("git", ["commit", "-q", "-m", msg], { cwd: dir });
}

function sha256(text: string): string {
  return NodeCrypto.createHash("sha256").update(text, "utf-8").digest("hex");
}

function encodeVlq(value: number): string {
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let n = (Math.abs(value) << 1) | (value < 0 ? 1 : 0);
  let out = "";
  do {
    let digit = n & 31;
    n >>>= 5;
    if (n > 0) digit |= 32;
    out += B64[digit] ?? "";
  } while (n > 0);
  return out;
}

function buildVlqMappings(
  lines: Array<Array<{ genCol: number; src?: number; origLine?: number; origCol?: number }>>,
): string {
  let prevSrc = 0;
  let prevLine = 0;
  let prevCol = 0;
  return lines
    .map((segs) => {
      let prevGen = 0;
      return segs
        .map((s) => {
          let enc = encodeVlq(s.genCol - prevGen);
          prevGen = s.genCol;
          if (s.src !== undefined) {
            enc += encodeVlq(s.src - prevSrc);
            prevSrc = s.src;
            enc += encodeVlq((s.origLine ?? 0) - prevLine);
            prevLine = s.origLine ?? 0;
            enc += encodeVlq((s.origCol ?? 0) - prevCol);
            prevCol = s.origCol ?? 0;
          }
          return enc;
        })
        .join(",");
    })
    .join(";");
}

/**
 * Minimal RFC 6455 WebSocket mock CDP server for deterministic protocol testing.
 */
async function startMockCdpServer(
  onClientMessage: (
    msg: Record<string, unknown>,
    send: (payload: Record<string, unknown>) => void,
  ) => void,
): Promise<{
  wsUrl: string;
  port: number;
  broadcast: (payload: Record<string, unknown>) => void;
  close: () => Promise<void>;
}> {
  const sockets = new Set<import("node:stream").Duplex>();

  const encodeServerTextFrame = (text: string): Buffer => {
    const data = Buffer.from(text, "utf-8");
    let header: Buffer;
    if (data.length < 126) {
      header = Buffer.from([0x81, data.length]);
    } else if (data.length < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x81;
      header[1] = 126;
      header.writeUInt16BE(data.length, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x81;
      header[1] = 127;
      header.writeUInt32BE(Math.floor(data.length / 0x100000000), 2);
      header.writeUInt32BE(data.length >>> 0, 6);
    }
    return Buffer.concat([header, data]);
  };

  const server = NodeHttp.createServer((_req, res) => {
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    if (typeof key !== "string") {
      socket.destroy();
      return;
    }
    const accept = NodeCrypto.createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    sockets.add(socket);

    const send = (payload: Record<string, unknown>): void => {
      if (!socket.destroyed) socket.write(encodeServerTextFrame(JSON.stringify(payload)));
    };

    let buf: Buffer = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const b0 = buf[0] ?? 0;
        const b1 = buf[1] ?? 0;
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = buf.readUInt32BE(2) * 0x100000000 + buf.readUInt32BE(6);
          off = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < off + maskLen + len) return;
        const mask = masked ? buf.subarray(off, off + 4) : undefined;
        let payload = buf.subarray(off + maskLen, off + maskLen + len);
        buf = buf.subarray(off + maskLen + len);
        if (mask) {
          const out = Buffer.allocUnsafe(payload.length);
          for (let i = 0; i < payload.length; i++) {
            out[i] = (payload[i] ?? 0) ^ (mask[i & 3] ?? 0);
          }
          payload = out;
        }
        if (opcode === 0x8) {
          socket.end();
          return;
        }
        if (opcode === 0x1) {
          const parsed: unknown = JSON.parse(payload.toString("utf-8"));
          if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
            onClientMessage(parsed as Record<string, unknown>, send);
          }
        }
      }
    });
    socket.on("close", () => sockets.delete(socket));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    wsUrl: `ws://127.0.0.1:${addr.port}/devtools/browser/mock`,
    port: addr.port,
    broadcast: (payload) => {
      const frame = encodeServerTextFrame(JSON.stringify(payload));
      for (const s of sockets) {
        if (!s.destroyed) s.write(frame);
      }
    },
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/**
 * Locate an installed `@playwright/test` package if available on this runner
 * (CI `verify` installs it via `npm install --no-save @playwright/test`).
 */
function findInstalledPlaywrightNodeModules(): string | undefined {
  const candidates = [
    process.env["SFCI_TEST_PLAYWRIGHT_DIR"]
      ? NodePath.resolve(process.env["SFCI_TEST_PLAYWRIGHT_DIR"], "node_modules")
      : undefined,
    NodePath.join(REPO_ROOT, "node_modules"),
  ].filter((p): p is string => Boolean(p));

  for (const nm of candidates) {
    if (
      NodeFS.existsSync(NodePath.join(nm, "@playwright/test/package.json")) &&
      NodeFS.existsSync(NodePath.join(nm, ".bin/playwright"))
    ) {
      return nm;
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// 1. Preload & Utility Unit Tests
// ---------------------------------------------------------------------------

describe("Playwright preload helpers", () => {
  it("preserves existing NODE_OPTIONS flags when injecting or swapping preloads", () => {
    const pwUrl = "file:///opt/sfci/src/adapters/ts/playwright-preload.ts";
    const srvUrl = "file:///opt/sfci/src/adapters/e2e/node-server-preload.ts";

    const injected = buildPreloadNodeOptions(
      "--max-old-space-size=4096 --enable-source-maps --import file:///user/hook.mjs",
      pwUrl,
      [pwUrl, srvUrl],
    );
    assert.ok(injected.includes("--max-old-space-size=4096"));
    assert.ok(injected.includes("--enable-source-maps"));
    assert.ok(injected.includes("--import file:///user/hook.mjs"));
    assert.ok(injected.endsWith(`--import ${pwUrl}`));

    // Swap from playwright-preload to node-server-preload for webServer without losing user flags
    const swapped = buildPreloadNodeOptions(injected, srvUrl, [pwUrl, srvUrl]);
    assert.ok(swapped.includes("--max-old-space-size=4096"));
    assert.ok(swapped.includes("--import file:///user/hook.mjs"));
    assert.ok(!swapped.includes(pwUrl));
    assert.ok(swapped.includes(`--import ${srvUrl}`));

    // Strip both preloads (for Playwright internal driver) while preserving user flags
    const cleaned = buildPreloadNodeOptions(
      `--max-old-space-size=2048 --import=${pwUrl}`,
      undefined,
      [pwUrl, srvUrl],
    );
    assert.equal(cleaned, "--max-old-space-size=2048");
  });

  it("injects --remote-debugging-port=0 with unique launch tag and respects explicit ports", () => {
    const def = injectRemoteDebuggingArgs(["--disable-gpu"]);
    assert.equal(def.explicitPort, undefined);
    assert.ok(def.args.includes("--disable-gpu"));
    assert.ok(def.args.includes("--remote-debugging-port=0"));
    assert.ok(def.args.includes("--remote-debugging-address=127.0.0.1"));
    assert.ok(def.launchTag?.startsWith("--sfci-launch-id="));

    const explicit = injectRemoteDebuggingArgs(["--remote-debugging-port=9222"]);
    assert.equal(explicit.explicitPort, 9222);
    assert.equal(explicit.launchTag, undefined);
    assert.ok(explicit.args.includes("--remote-debugging-port=9222"));
    assert.ok(!explicit.args.includes("--remote-debugging-port=0"));
  });

  it("classifies loopback vs external hosts and parses network URLs cleanly", () => {
    assert.equal(isLoopbackHost("127.0.0.1"), true);
    assert.equal(isLoopbackHost("localhost"), true);
    assert.equal(isLoopbackHost("::1"), true);
    assert.equal(isLoopbackHost("[::1]"), true);
    assert.equal(isLoopbackHost("127.0.1.9"), true);
    assert.equal(isLoopbackHost("api.example.com"), false);
    assert.equal(isLoopbackHost("10.0.0.1"), false);

    assert.equal(parseNetworkUrl("file:///repo/test.html"), undefined);
    assert.equal(parseNetworkUrl("data:text/plain,hi"), undefined);
    const ws = parseNetworkUrl("ws://127.0.0.1:4123/chat?__sfci_tid=t-0-1&__sfci_rid=ws-1");
    assert.ok(ws);
    assert.equal(ws.host, "127.0.0.1");
    assert.equal(ws.port, 4123);
    assert.equal(ws.searchParams.get("__sfci_tid"), "t-0-1");
    assert.ok(WS_INIT_SCRIPT.includes("__sfci_tid"));
    assert.ok(WS_INIT_SCRIPT.includes('Object.defineProperty(ws, "url"'));
  });

  it("marks non-chromium browsers unskippable and strips X-SFCI headers on external APIRequestContext redirects", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-tracer-unit-"));
    try {
      const tracer = new PlaywrightBrowserTracer({
        gitRoot: dir,
        role: "worker",
        workerId: "0",
      });
      await tracer.beginTest({
        id: "e2e/ff.spec.ts::[firefox]::opens",
        file: "e2e/ff.spec.ts",
        name: "[firefox] opens",
        projectName: "firefox",
        workerId: "0",
      });

      class FakeBrowserContext {
        async newPage(): Promise<object> {
          return {};
        }
        async close(): Promise<void> {}
        async storageState(): Promise<object> {
          return {};
        }
        async addCookies(): Promise<void> {}
        async clearCookies(): Promise<void> {}
      }
      class FakeBrowser {
        private readonly bt: FakeBrowserType;
        constructor(bt: FakeBrowserType) {
          this.bt = bt;
        }
        browserType(): FakeBrowserType {
          return this.bt;
        }
        async newContext(): Promise<FakeBrowserContext> {
          return new FakeBrowserContext();
        }
        async close(): Promise<void> {}
      }
      class FakeBrowserType {
        name(): string {
          return "firefox";
        }
        async launch(): Promise<FakeBrowser> {
          return new FakeBrowser(this);
        }
        async launchPersistentContext(): Promise<FakeBrowserContext> {
          return new FakeBrowserContext();
        }
        async connect(): Promise<FakeBrowser> {
          return new FakeBrowser(this);
        }
        async connectOverCDP(): Promise<FakeBrowser> {
          return new FakeBrowser(this);
        }
      }

      const seenFetches: Array<{ url: string; headers: Record<string, string> }> = [];
      class FakeApiRequestContext {
        async storageState(): Promise<object> {
          return {};
        }
        async fetch(
          url: string,
          opts?: Record<string, unknown>,
        ): Promise<{ status: () => number; headers: () => Record<string, string> }> {
          const hdrs =
            opts && typeof opts["headers"] === "object" && opts["headers"] !== null
              ? (opts["headers"] as Record<string, string>)
              : {};
          seenFetches.push({ url, headers: { ...hdrs } });
          if (url.startsWith("http://127.0.0.1:4000/redirect-ext")) {
            return {
              status: () => 302,
              headers: () => ({ location: "https://external.example.com/landing" }),
            };
          }
          return { status: () => 200, headers: () => ({}) };
        }
      }
      class FakeApiRequest {
        async newContext(): Promise<FakeApiRequestContext> {
          return new FakeApiRequestContext();
        }
      }

      const fakeFirefox = new FakeBrowserType();
      const fakeRequest = new FakeApiRequest();

      tracer.patchPlaywrightCore({ chromium: fakeFirefox, request: fakeRequest });

      const br = await fakeFirefox.launch();
      await br.newContext();
      const shard1 = tracer.serializeShard();
      assert.equal(shard1.buckets["t-0-0"]?.unskippable, true);
      assert.equal(shard1.buckets["t-0-0"]?.unskippableReason, "non-chromium");

      await tracer.beginTest({
        id: "e2e/api.spec.ts::[chromium]::redirect",
        file: "e2e/api.spec.ts",
        name: "[chromium] redirect",
        projectName: "chromium",
        workerId: "0",
      });
      const reqCtx = await fakeRequest.newContext();
      await reqCtx.fetch("http://127.0.0.1:4000/redirect-ext", {
        headers: { Authorization: "Bearer ok" },
      });

      assert.equal(seenFetches.length, 2);
      assert.equal(seenFetches[0]?.headers["X-SFCI-Test-Id"], "t-0-1");
      assert.ok(seenFetches[0]?.headers["X-SFCI-Req-Id"]);
      assert.equal(seenFetches[1]?.url, "https://external.example.com/landing");
      assert.equal(seenFetches[1]?.headers["X-SFCI-Test-Id"], undefined);
      assert.equal(seenFetches[1]?.headers["X-SFCI-Req-Id"], undefined);
      const shard2 = tracer.serializeShard();
      assert.equal(shard2.buckets["t-0-1"]?.unskippable, true);
      assert.equal(shard2.buckets["t-0-1"]?.unskippableReason, "external-socket");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// 2. Raw CDP WebSocket Client Protocol Tests
// ---------------------------------------------------------------------------

describe("RawCdpClient protocol over RFC 6455 WebSocket", () => {
  it("auto-attaches page/worker/OOPIF, injects loopback headers only, merges V8 deltas, and fails open on service workers and external origins", async () => {
    const receivedMethods: Array<{
      method: string;
      sessionId?: string | undefined;
      params: Record<string, unknown>;
    }> = [];
    const continuedRequests: Array<{ requestId: string; headers?: unknown }> = [];

    const mock = await startMockCdpServer((msg, send) => {
      const id = typeof msg["id"] === "number" ? msg["id"] : 0;
      const method = typeof msg["method"] === "string" ? msg["method"] : "";
      const sessionId = typeof msg["sessionId"] === "string" ? msg["sessionId"] : undefined;
      const params =
        typeof msg["params"] === "object" && msg["params"] !== null
          ? (msg["params"] as Record<string, unknown>)
          : {};
      receivedMethods.push({ method, sessionId, params });

      if (method === "Fetch.continueRequest") {
        continuedRequests.push({
          requestId: String(params["requestId"] ?? ""),
          headers: params["headers"],
        });
        send({ id, result: {} });
        return;
      }
      if (method === "Profiler.takePreciseCoverage") {
        if (sessionId === "sess-page") {
          send({
            id,
            result: {
              result: [
                {
                  scriptId: "s-1",
                  url: "http://127.0.0.1:3000/dist/app.js",
                  functions: [
                    {
                      functionName: "render",
                      ranges: [{ startOffset: 10, endOffset: 40, count: 1 }],
                    },
                  ],
                },
              ],
            },
          });
          return;
        }
        if (sessionId === "sess-worker") {
          send({
            id,
            result: {
              result: [
                {
                  scriptId: "s-2",
                  url: "http://127.0.0.1:3000/dist/worker.js",
                  functions: [
                    {
                      functionName: "compute",
                      ranges: [{ startOffset: 0, endOffset: 25, count: 1 }],
                    },
                  ],
                },
              ],
            },
          });
          return;
        }
      }
      if (method === "Debugger.getScriptSource") {
        const scId = String(params["scriptId"] ?? "");
        send({
          id,
          result: {
            scriptSource:
              scId === "s-1"
                ? "export function render() { return 1; }\n"
                : "export function compute() { return 2; }\n",
          },
        });
        return;
      }
      if (method === "Page.enable" && sessionId === "sess-worker") {
        // Workers reject Page.enable; RawCdpClient must tolerate per-domain errors
        send({ id, error: { code: -32601, message: "Page.enable not supported on worker" } });
        return;
      }
      send({ id, result: {} });
    });

    const unskippableReasons: UnskippableReason[] = [];
    const clientRequests: ClientRequestRecord[] = [];
    const capturedSources = new Map<string, string>();
    let reqSeq = 0;

    const owner: CdpOwner = {
      getActiveToken: () => "t-0-1",
      nextReqId: () => `r-mock-${++reqSeq}`,
      isInternalPort: (p) => p === mock.port,
      markActiveUnskippable: (reason) => {
        unskippableReasons.push(reason);
      },
      recordFileAsset: () => undefined,
      recordContactedServer: () => undefined,
      recordClientRequest: (testToken, reqId, host, port, finished) => {
        const rec: ClientRequestRecord = { testToken, reqId, host, port, finished };
        clientRequests.push(rec);
        return rec;
      },
      mergeCoverageIntoBucket: () => undefined,
      hasScriptSource: (url) => capturedSources.has(url),
      recordScriptSource: (url, code) => {
        capturedSources.set(url, code);
      },
    };

    const client = new RawCdpClient(mock.wsUrl, owner);
    try {
      await client.start();

      // Verify browser-level Fetch.enable (loopback only) + Target.setAutoAttach
      assert.ok(receivedMethods.some((m) => m.method === "Fetch.enable" && !m.sessionId));
      assert.ok(
        receivedMethods.some(
          (m) =>
            m.method === "Target.setAutoAttach" &&
            !m.sessionId &&
            m.params["autoAttach"] === true &&
            m.params["waitForDebuggerOnStart"] === true &&
            m.params["flatten"] === true,
        ),
      );

      // Attach a page target and a worker target
      mock.broadcast({
        method: "Target.attachedToTarget",
        params: {
          sessionId: "sess-page",
          targetInfo: { type: "page", targetId: "t-page", url: "http://127.0.0.1:3000/" },
        },
      });
      mock.broadcast({
        method: "Target.attachedToTarget",
        params: {
          sessionId: "sess-worker",
          targetInfo: {
            type: "worker",
            targetId: "t-worker",
            url: "http://127.0.0.1:3000/dist/worker.js",
          },
        },
      });
      await new Promise((r) => setTimeout(r, 80));

      assert.ok(
        receivedMethods.some(
          (m) => m.method === "Target.setAutoAttach" && m.sessionId === "sess-page",
        ),
      );
      assert.ok(
        receivedMethods.some(
          (m) => m.method === "Runtime.runIfWaitingForDebugger" && m.sessionId === "sess-worker",
        ),
      );

      // Loopback Fetch pause injects X-SFCI-Test-Id and X-SFCI-Req-Id
      mock.broadcast({
        method: "Fetch.requestPaused",
        params: {
          requestId: "f-loopback",
          networkId: "n-1",
          request: { url: "http://127.0.0.1:3000/api/items", method: "GET", headers: {} },
        },
      });
      // External Fetch pause MUST NOT inject X-SFCI-* headers and MUST mark external-socket
      mock.broadcast({
        method: "Fetch.requestPaused",
        params: {
          requestId: "f-ext",
          networkId: "n-2",
          request: { url: "https://api.example.com/v1/data", method: "GET", headers: {} },
        },
      });
      // Service Worker target MUST mark unprofiled-target
      mock.broadcast({
        method: "Target.attachedToTarget",
        params: {
          sessionId: "sess-sw",
          targetInfo: {
            type: "service_worker",
            targetId: "t-sw",
            url: "http://127.0.0.1:3000/sw.js",
          },
        },
      });
      await new Promise((r) => setTimeout(r, 80));

      const loopCont = continuedRequests.find((c) => c.requestId === "f-loopback");
      assert.ok(loopCont && Array.isArray(loopCont.headers));
      const loopHdrs = loopCont.headers as Array<{ name: string; value: string }>;
      assert.ok(loopHdrs.some((h) => h.name === "X-SFCI-Test-Id" && h.value === "t-0-1"));
      assert.ok(loopHdrs.some((h) => h.name === "X-SFCI-Req-Id" && h.value.startsWith("r-mock-")));

      const extCont = continuedRequests.find((c) => c.requestId === "f-ext");
      assert.ok(extCont);
      assert.equal(
        extCont.headers,
        undefined,
        "external requests must never receive X-SFCI headers",
      );
      assert.ok(unskippableReasons.includes("external-socket"));
      assert.ok(unskippableReasons.includes("unprofiled-target"));

      // Network.loadingFinished marks client request finished
      mock.broadcast({ method: "Network.loadingFinished", params: { requestId: "n-1" } });
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(clientRequests[0]?.finished, true);

      // Flush merges V8 coverage across both page and worker sessions + fetches script sources
      const flushed = await client.flushCoverage();
      assert.ok(flushed.scripts.has("http://127.0.0.1:3000/dist/app.js"));
      assert.ok(flushed.scripts.has("http://127.0.0.1:3000/dist/worker.js"));
      assert.ok(capturedSources.has("http://127.0.0.1:3000/dist/app.js"));
      assert.ok(capturedSources.has("http://127.0.0.1:3000/dist/worker.js"));
    } finally {
      await client.close();
      await mock.close();
    }
  });

  it("fails open as unprofiled-target when a profiled local target detaches before coverage flush (Acceptance Finding 6)", async () => {
    const mock = await startMockCdpServer((msg, send) => {
      const id = typeof msg["id"] === "number" ? msg["id"] : 0;
      send({ id, result: {} });
    });
    const unskippableReasons: UnskippableReason[] = [];
    const owner: CdpOwner = {
      getActiveToken: () => "t-0-9",
      nextReqId: () => "r-1",
      isInternalPort: (p) => p === mock.port,
      markActiveUnskippable: (reason) => {
        unskippableReasons.push(reason);
      },
      recordFileAsset: () => undefined,
      recordContactedServer: () => undefined,
      recordClientRequest: (testToken, reqId, host, port, finished) => ({
        testToken,
        reqId,
        host,
        port,
        finished,
      }),
      mergeCoverageIntoBucket: () => undefined,
      hasScriptSource: () => false,
      recordScriptSource: () => undefined,
    };

    const client = new RawCdpClient(mock.wsUrl, owner);
    try {
      await client.start();
      mock.broadcast({
        method: "Target.attachedToTarget",
        params: {
          sessionId: "sess-ephemeral",
          targetInfo: {
            type: "page",
            targetId: "t-ephemeral",
            url: "http://127.0.0.1:3000/popup",
          },
        },
      });
      await new Promise((r) => setTimeout(r, 50));
      mock.broadcast({
        sessionId: "sess-ephemeral",
        method: "Debugger.scriptParsed",
        params: {
          scriptId: "s-ephemeral",
          url: "http://127.0.0.1:3000/assets/popup.js",
          sourceMapURL: "",
        },
      });
      // Target detaches BEFORE flushCoverage ever runs on it -> must fail open, never silently drop!
      mock.broadcast({
        method: "Target.detachedFromTarget",
        params: { sessionId: "sess-ephemeral" },
      });
      await new Promise((r) => setTimeout(r, 50));
      assert.ok(
        unskippableReasons.includes("unprofiled-target"),
        `expected unprofiled-target on pre-flush detach, got ${JSON.stringify(unskippableReasons)}`,
      );
    } finally {
      await client.close();
      await mock.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 3. Playwright JSON Report Discovery & Canonical Project IDs
// ---------------------------------------------------------------------------

describe("parsePlaywrightJsonReport and canonical project IDs", () => {
  it("preserves Playwright project names in canonical test IDs and extracts project dependencies", () => {
    const repo = "/tmp/fake-repo";
    const report = {
      config: {
        configFile: `${repo}/playwright.config.ts`,
        rootDir: `${repo}/e2e`,
        globalSetup: `${repo}/e2e/global-setup.ts`,
        filteredProjects: [
          { name: "setup", dependencies: [], use: {} },
          {
            name: "chromium",
            dependencies: ["setup"],
            use: { storageState: `${repo}/e2e/.auth/user.json` },
          },
          { name: "firefox", dependencies: ["setup"], use: {} },
        ],
      },
      suites: [
        {
          title: "auth.setup.ts",
          file: "auth.setup.ts",
          specs: [
            {
              title: "authenticate",
              file: "auth.setup.ts",
              tests: [
                {
                  projectName: "setup",
                  status: "expected",
                  results: [{ status: "passed" }],
                },
              ],
            },
          ],
        },
        {
          title: "checkout.spec.ts",
          file: "checkout.spec.ts",
          suites: [
            {
              title: "Cart",
              file: "checkout.spec.ts",
              specs: [
                {
                  title: "adds item",
                  file: "checkout.spec.ts",
                  tests: [
                    {
                      projectName: "chromium",
                      status: "expected",
                      results: [{ status: "passed" }],
                    },
                    {
                      projectName: "firefox",
                      status: "unexpected",
                      results: [{ status: "failed" }],
                    },
                  ],
                },
                {
                  title: "skipped test",
                  file: "checkout.spec.ts",
                  tests: [
                    {
                      projectName: "chromium",
                      status: "skipped",
                      results: [{ status: "skipped" }],
                    },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };

    const parsed = parsePlaywrightJsonReport(report, repo, repo);
    assert.deepEqual(
      parsed.tests.map((t) => t.id),
      [
        "e2e/auth.setup.ts::[setup]::authenticate",
        "e2e/checkout.spec.ts::[chromium]::Cart > adds item",
        "e2e/checkout.spec.ts::[chromium]::Cart > skipped test",
        "e2e/checkout.spec.ts::[firefox]::Cart > adds item",
      ],
    );
    assert.equal(parsed.executedCount, 3);
    assert.equal(parsed.passedCount, 2);
    assert.equal(parsed.failedCount, 1);
    assert.equal(parsed.skippedCount, 1);
    assert.equal(parsed.failures.length, 1);
    assert.equal(parsed.failures[0]?.id, "e2e/checkout.spec.ts::[firefox]::Cart > adds item");
    assert.deepEqual(parsed.configMeta.projectDependencies["chromium"], ["setup"]);
    assert.deepEqual(parsed.configMeta.projectStorageStates["chromium"], ["e2e/.auth/user.json"]);
    assert.equal(parsed.configMeta.globalSetup, "e2e/global-setup.ts");

    assert.deepEqual(
      canonicalPlaywrightTestId("e2e/checkout.spec.ts", "chromium", ["Cart", "adds item"]),
      {
        id: "e2e/checkout.spec.ts::[chromium]::Cart > adds item",
        file: "e2e/checkout.spec.ts",
        name: "[chromium] Cart > adds item",
      },
    );
  });
});

// ---------------------------------------------------------------------------
// 4. Browser V8 Coverage Resolution via SourceMapResolverPort
// ---------------------------------------------------------------------------

describe("resolveBrowserScriptCoverage through SourceMapResolverPort", () => {
  it("resolves bundled TSX via VLQ sourcemap with all sources[] module edges, esbuild metafile, Vite moduleGraph, and fails open on missing sourcemaps", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-smap-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "public"), { recursive: true });

      const constCode = "export const API_PREFIX = '/api';\n";
      const appCode =
        "export function renderTotal(a: number, b: number): number { return a + b; }\n" +
        "export function unusedHelper(): number { return 0; }\n";
      const unbundledCode = "export function greet(name) { return 'hi ' + name; }\n";
      NodeFS.writeFileSync(NodePath.join(dir, "src/constants.ts"), constCode);
      NodeFS.writeFileSync(NodePath.join(dir, "src/App.tsx"), appCode);
      NodeFS.writeFileSync(NodePath.join(dir, "public/unbundled.js"), unbundledCode);

      const bundleCode = "const API_PREFIX='/api';function renderTotal(a,b){return a+b}\n";
      const returnIdx = bundleCode.indexOf("return a+b");
      const origReturnCol = appCode.indexOf("return a + b");
      const mapText = JSON.stringify({
        version: 3,
        sources: ["../src/constants.ts", "../src/App.tsx"],
        names: [],
        mappings: buildVlqMappings([
          [
            { genCol: 0, src: 0, origLine: 0, origCol: 0 },
            { genCol: returnIdx, src: 1, origLine: 0, origCol: origReturnCol },
          ],
        ]),
      });
      const inlineBundle =
        `${bundleCode}//# sourceMappingURL=data:application/json;base64,` +
        `${Buffer.from(mapText, "utf-8").toString("base64")}\n`;

      const hasher = new OxcAstHasher(dir);
      const vlqResolver = new VlqSourceMapResolver(dir, { hasher });

      // 1. Inline base64 VLQ sourcemap (like Vite dev TSX)
      const vlqRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:5173/src/App.tsx": [
            {
              functionName: "renderTotal",
              ranges: [{ startOffset: returnIdx, endOffset: returnIdx + 10, count: 1 }],
            },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:5173/src/App.tsx": { code: inlineBundle },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(vlqRes.missingSourcemap, false);
      assert.deepEqual(vlqRes.modules, ["src/App.tsx", "src/constants.ts"]);
      assert.deepEqual(vlqRes.functions, ["src/App.tsx::renderTotal"]);

      // 2. Byte-bound esbuild metafile fallback (no .js.map)
      const metaBundle = "function bundled(){return 123}\n";
      NodeFS.writeFileSync(NodePath.join(dir, "dist/app.js"), metaBundle);
      const metafileText = JSON.stringify({
        outputs: {
          "dist/app.js": {
            bytes: Buffer.byteLength(metaBundle, "utf-8"),
            inputs: {
              "src/App.tsx": { bytesInOutput: 20 },
              "src/constants.ts": { bytesInOutput: 10 },
            },
          },
        },
      });
      const metaRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/dist/app.js": [
            { functionName: "bundled", ranges: [{ startOffset: 0, endOffset: 20, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: { "http://127.0.0.1:4173/dist/app.js": { code: metaBundle } },
        resolver: vlqResolver,
        hasher,
        metafileText,
      });
      assert.equal(metaRes.missingSourcemap, false);
      assert.deepEqual(metaRes.modules, ["src/App.tsx", "src/constants.ts"]);
      assert.ok(metaRes.functions.includes(`src/App.tsx::${UNMAPPED_SYMBOL}`));

      // 3. Hash-bound Vite moduleGraph fallback (no .js.map)
      const viteCode = "export const v = 1;\n";
      const moduleGraphText = JSON.stringify({
        "/src/App.tsx": {
          servedSha256: sha256(viteCode),
          imports: ["src/constants.ts"],
        },
      });
      const graphRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:5173/src/App.tsx": [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: 10, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: { "http://127.0.0.1:5173/src/App.tsx": { code: viteCode } },
        resolver: vlqResolver,
        hasher,
        moduleGraphText,
      });
      assert.equal(graphRes.missingSourcemap, false);
      assert.deepEqual(graphRes.modules, ["src/App.tsx", "src/constants.ts"]);

      // 4. Missing sourcemap fail-open when bundled chunk has no map/metafile/moduleGraph
      const noMapRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/dist/app.js": [
            { functionName: "bundled", ranges: [{ startOffset: 0, endOffset: 20, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: { "http://127.0.0.1:4173/dist/app.js": { code: metaBundle } },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(noMapRes.missingSourcemap, true);
      assert.deepEqual(noMapRes.missingSourcemapUrls, ["http://127.0.0.1:4173/dist/app.js"]);

      // 5. Unbundled repo static JS served verbatim attributes directly via OxcAstHasher
      const greetStart = unbundledCode.indexOf("return 'hi '");
      const unbundledRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:3000/public/unbundled.js": [
            {
              functionName: "greet",
              ranges: [{ startOffset: greetStart, endOffset: greetStart + 12, count: 1 }],
            },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:3000/public/unbundled.js": { code: unbundledCode },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(unbundledRes.missingSourcemap, false);
      assert.deepEqual(unbundledRes.modules, ["public/unbundled.js"]);
      assert.deepEqual(unbundledRes.functions, ["public/unbundled.js::greet"]);

      // 6. Injectable SourceMapResolverPort fake works cleanly
      const fake = new FakeSourceMapResolver({
        modules: ["src/App.tsx"],
        functions: ["src/App.tsx::renderTotal"],
        missingSourcemap: false,
        diagnostics: [],
      });
      const fakeRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/dist/app.js": [
            { functionName: "renderTotal", ranges: [{ startOffset: 0, endOffset: 5, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: { "http://127.0.0.1:4173/dist/app.js": { code: metaBundle } },
        resolver: fake,
        hasher,
      });
      assert.equal(fake.calls.length, 1);
      assert.deepEqual(fakeRes.modules, ["src/App.tsx"]);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("subtracts count=0 V8 ranges from enclosing count>0 script/wrapper ranges so neverCalledFn is never attributed (Group 2.1)", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-zero-range-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist"), { recursive: true });
      const origSrc = [
        "export function usedFn(): string { return 'used'; }",
        "export function neverCalledFn(): string { return 'never'; }",
        "export const neverArrow = (): string => { return 'arrow'; };",
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dir, "src/spa.ts"), origSrc);
      const bundleCode =
        "(() => { function usedFn(){return 'used'} function neverCalledFn(){return 'never'} const neverArrow = () => {return 'arrow'}; usedFn(); })();\n";
      const usedStart = bundleCode.indexOf("function usedFn");
      const usedEnd = bundleCode.indexOf(" function neverCalledFn");
      const neverStart = bundleCode.indexOf("function neverCalledFn");
      const neverEnd = bundleCode.indexOf(" const neverArrow");
      const arrowStart = bundleCode.indexOf("() => {return 'arrow'}");
      const arrowEnd = arrowStart + "() => {return 'arrow'}".length;

      const mapText = JSON.stringify({
        version: 3,
        sources: ["../src/spa.ts"],
        names: ["usedFn", "neverCalledFn", "neverArrow"],
        mappings: buildVlqMappings([
          [
            { genCol: usedStart, src: 0, origLine: 0, origCol: 0 },
            { genCol: bundleCode.indexOf("return 'used'"), src: 0, origLine: 0, origCol: 35 },
            { genCol: neverStart, src: 0, origLine: 1, origCol: 0 },
            { genCol: bundleCode.indexOf("return 'never'"), src: 0, origLine: 1, origCol: 42 },
            { genCol: bundleCode.indexOf("const neverArrow"), src: 0, origLine: 2, origCol: 0 },
            { genCol: arrowStart, src: 0, origLine: 2, origCol: 26 },
          ],
        ]),
      });

      const rawV8 = [
        { functionName: "", ranges: [{ startOffset: 0, endOffset: bundleCode.length, count: 1 }] },
        {
          functionName: "usedFn",
          ranges: [{ startOffset: usedStart, endOffset: usedEnd, count: 1 }],
        },
        {
          functionName: "neverCalledFn",
          ranges: [{ startOffset: neverStart, endOffset: neverEnd, count: 0 }],
        },
        {
          functionName: "neverArrow",
          ranges: [{ startOffset: arrowStart, endOffset: arrowEnd, count: 0 }],
        },
      ];
      const flattened = flattenV8ExecutedRanges(rawV8);
      for (const fn of flattened) {
        assert.notEqual(fn.functionName, "neverCalledFn");
        assert.notEqual(fn.functionName, "neverArrow");
      }

      const hasher = new OxcAstHasher(dir);
      const vlqResolver = new VlqSourceMapResolver(dir, { hasher });
      const res = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: { "http://127.0.0.1:4173/dist/spa.js": rawV8 },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4173/dist/spa.js": { code: bundleCode, sourceMapText: mapText },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(res.missingSourcemap, false);
      assert.deepEqual(res.modules, ["src/spa.ts"]);
      assert.deepEqual(res.functions, ["src/spa.ts::usedFn"]);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("ignores Vite modulepreload-polyfill chunks (with no map or empty-sources map) while still failing open on other unmapped bundles (Finding 5)", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-polyfill-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist/assets"), { recursive: true });
      const hasher = new OxcAstHasher(dir);
      const vlqResolver = new VlqSourceMapResolver(dir, { hasher });

      // 1. Real Vite 8.4.6 shape: dist/assets/modulepreload-polyfill-BnyTyFZV.js with NO .map and NO sourceMappingURL
      const vite8PolyfillCode =
        '(function(){const e=document.createElement("link").relList;if(e&&e.supports&&e.supports("modulepreload"))return;for(const t of document.querySelectorAll(\'link[rel="modulepreload"]\'))r(t);new MutationObserver(t=>{for(const n of t)if(n.type==="childList")for(const i of n.addedNodes)i.tagName==="LINK"&&i.rel==="modulepreload"&&r(i)}).observe(document,{childList:!0,subtree:!0});function s(t){const n={};return t.integrity&&(n.integrity=t.integrity),t.referrerPolicy&&(n.referrerPolicy=t.referrerPolicy),t.crossOrigin==="use-credentials"?n.credentials="include":t.crossOrigin==="anonymous"?n.credentials="omit":n.credentials="same-origin",n}function r(t){if(t.ep)return;t.ep=!0;const n=s(t);fetch(t.href,n)}})();';
      NodeFS.writeFileSync(
        NodePath.join(dir, "dist/assets/modulepreload-polyfill-BnyTyFZV.js"),
        vite8PolyfillCode,
      );
      const vite8Res = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/assets/modulepreload-polyfill-BnyTyFZV.js": [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: 120, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4173/assets/modulepreload-polyfill-BnyTyFZV.js": {
            code: vite8PolyfillCode,
          },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(
        vite8Res.missingSourcemap,
        false,
        `expected Vite 8 mapless modulepreload-polyfill to stay skippable, diagnostics: ${vite8Res.diagnostics.join("; ")}`,
      );
      assert.deepEqual(vite8Res.missingSourcemapUrls, []);

      // 2. Empty-sources sourcemap shape also stays skippable
      const polyfillCode =
        '(function(){const t=document.createElement("link").relList;if(t&&t.supports&&t.supports("modulepreload"))return;window.dispatchEvent(new Event("vite:preloadError"));})();\n';
      const emptyMap = JSON.stringify({
        version: 3,
        file: "modulepreload-polyfill-B5Qt9EMX.js",
        sources: [],
        sourcesContent: [],
        names: [],
        mappings: "",
      });

      const polyRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/assets/modulepreload-polyfill-B5Qt9EMX.js": [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: 50, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4173/assets/modulepreload-polyfill-B5Qt9EMX.js": {
            code: `${polyfillCode}//# sourceMappingURL=modulepreload-polyfill-B5Qt9EMX.js.map\n`,
            sourceMapText: emptyMap,
          },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(polyRes.missingSourcemap, false);
      assert.deepEqual(polyRes.missingSourcemapUrls, []);

      // 3. A modulepreload-polyfill-*.js that HAS real user sources in its sourcemap MUST still attribute them
      const realSrc = "export function trackPreload(): number { return 1; }\n";
      NodeFS.writeFileSync(NodePath.join(dir, "src/preload-hook.ts"), realSrc);
      const realMap = JSON.stringify({
        version: 3,
        file: "modulepreload-polyfill-real.js",
        sources: ["../../src/preload-hook.ts"],
        names: [],
        mappings: buildVlqMappings([[{ genCol: 0, src: 0, origLine: 0, origCol: 0 }]]),
      });
      const realPolyRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/dist/assets/modulepreload-polyfill-real.js": [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: 40, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4173/dist/assets/modulepreload-polyfill-real.js": {
            code: `${polyfillCode}//# sourceMappingURL=modulepreload-polyfill-real.js.map\n`,
            sourceMapText: realMap,
          },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(realPolyRes.missingSourcemap, false);
      assert.deepEqual(realPolyRes.modules, ["src/preload-hook.ts"]);

      // 4. Non-polyfill chunk without a map MUST fail open even if it mentions modulepreload + relList
      const spoofRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/assets/app-deadbeef.js": [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: 40, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4173/assets/app-deadbeef.js": {
            code: vite8PolyfillCode,
          },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(spoofRes.missingSourcemap, true);
      assert.deepEqual(spoofRes.missingSourcemapUrls, [
        "http://127.0.0.1:4173/assets/app-deadbeef.js",
      ]);

      // 5. Polyfill filename without Vite polyfill markers MUST still fail open
      const fakeNameRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/assets/modulepreload-polyfill-fake.js": [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: 20, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4173/assets/modulepreload-polyfill-fake.js": {
            code: "window.__userBundle = 1;\n",
          },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(fakeNameRes.missingSourcemap, true);
      assert.deepEqual(fakeNameRes.missingSourcemapUrls, [
        "http://127.0.0.1:4173/assets/modulepreload-polyfill-fake.js",
      ]);

      // 6. Arbitrary chunk with empty sources[] MUST still fail open as missing-sourcemap
      const appCode = "window.__appRan = true;\n";
      const emptyAppMap = JSON.stringify({
        version: 3,
        file: "app-deadbeef.js",
        sources: [],
        sourcesContent: [],
        names: [],
        mappings: "",
      });
      const appRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/assets/app-deadbeef.js": [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: 20, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4173/assets/app-deadbeef.js": {
            code: `${appCode}//# sourceMappingURL=app-deadbeef.js.map\n`,
            sourceMapText: emptyAppMap,
          },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(appRes.missingSourcemap, true);
      assert.deepEqual(appRes.missingSourcemapUrls, [
        "http://127.0.0.1:4173/assets/app-deadbeef.js",
      ]);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("resolves Vite worker relative source paths to existing repo files while failing open on truly nonexistent source-map modules (Round 1 Finding 6 & Acceptance Finding 4)", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-missing-mod-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "web/src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist/assets"), { recursive: true });
      // Real file is at web/src/worker.ts; Vite's worker Rollup sub-build emits "../web/src/worker.ts"
      // relative to dist/ instead of dist/assets/.
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/worker.ts"),
        "export function runWork() { return 'ok'; }\nself.onmessage = () => postMessage(runWork());\n",
      );
      const bundleCode =
        "function runWork(){return'ok'}self.onmessage=()=>{postMessage(runWork())};\n";
      NodeFS.writeFileSync(NodePath.join(dir, "dist/assets/worker-abc123.js"), bundleCode);
      const viteWorkerMap = JSON.stringify({
        version: 3,
        sources: ["../web/src/worker.ts"],
        names: [],
        mappings: buildVlqMappings([[{ genCol: 0, src: 0, origLine: 0, origCol: 0 }]]),
      });
      const workerUrl = "http://127.0.0.1:4173/dist/assets/worker-abc123.js";
      const hasher = new OxcAstHasher(dir);
      const vlqResolver = new VlqSourceMapResolver(dir, { hasher });

      const resolvedVite = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          [workerUrl]: [
            { functionName: "runWork", ranges: [{ startOffset: 0, endOffset: 30, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          [workerUrl]: {
            code: `${bundleCode}//# sourceMappingURL=worker-abc123.js.map\n`,
            sourceMapText: viteWorkerMap,
          },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(resolvedVite.missingSourcemap, false);
      assert.deepEqual(resolvedVite.modules, ["web/src/worker.ts"]);
      assert.ok(resolvedVite.promotedAssets.includes("dist/assets/worker-abc123.js"));

      // Truly nonexistent source-map module MUST still fail open as missing-sourcemap
      const brokenMap = JSON.stringify({
        version: 3,
        sources: ["../web/src/does-not-exist.ts"],
        names: [],
        mappings: buildVlqMappings([[{ genCol: 0, src: 0, origLine: 0, origCol: 0 }]]),
      });
      const brokenUrl = "http://127.0.0.1:4173/dist/assets/broken-abc123.js";
      const res = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          [brokenUrl]: [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: 30, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          [brokenUrl]: {
            code: `${bundleCode}//# sourceMappingURL=broken-abc123.js.map\n`,
            sourceMapText: brokenMap,
          },
        },
        resolver: vlqResolver,
        hasher,
      });
      assert.equal(res.missingSourcemap, true);
      assert.deepEqual(res.missingSourcemapUrls, [brokenUrl]);

      // FakeSourceMapResolver returning a nonexistent module path also fails open
      const fakeMissing = new FakeSourceMapResolver({
        modules: ["dist/web/src/nonexistent.ts"],
        functions: ["dist/web/src/nonexistent.ts::onMsg"],
        missingSourcemap: false,
        diagnostics: [],
      });
      const fakeRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          [brokenUrl]: [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: 10, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: { [brokenUrl]: { code: bundleCode } },
        resolver: fakeMissing,
        hasher,
      });
      assert.equal(fakeRes.missingSourcemap, true);
      assert.deepEqual(fakeRes.missingSourcemapUrls, [brokenUrl]);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// 5. Step Summary Diagnostics & action.yml Contract
// ---------------------------------------------------------------------------

describe("Step Summary unskippableReason diagnostics and action.yml wiring", () => {
  it("formats unskippableReason breakdown table with actionable missing-sourcemap fix hint", () => {
    const tests: TestRecord[] = [
      {
        id: "t1",
        file: "e2e/a.spec.ts",
        name: "a",
        durationMs: 10,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      },
      {
        id: "t2",
        file: "e2e/b.spec.ts",
        name: "b",
        durationMs: 10,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: true,
        unskippableReason: "missing-sourcemap",
      },
      {
        id: "t3",
        file: "e2e/c.spec.ts",
        name: "c",
        durationMs: 10,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: true,
        unskippableReason: "missing-sourcemap",
      },
      {
        id: "t4",
        file: "e2e/d.spec.ts",
        name: "d",
        durationMs: 10,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: true,
        unskippableReason: "non-chromium",
      },
    ];
    const lines = formatUnskippableSummaryLines(tests, ["http://127.0.0.1:4173/assets/index.js"]);
    const text = lines.join("\n");
    assert.match(text, /Unskippable Test Breakdown \(3 of 4\)/);
    assert.match(text, /`missing-sourcemap` \| 2 \|/);
    assert.match(text, /build: \{ sourcemap: true, manifest: true \}/);
    assert.match(text, /`non-chromium` \| 1 \|/);
    assert.match(text, /http:\/\/127\.0\.0\.1:4173\/assets\/index\.js/);

    assert.deepEqual(formatUnskippableSummaryLines([tests[0] as TestRecord]), []);

    const ymlText = NodeFS.readFileSync(ACTION_YML, "utf-8");
    const verMatch = /ADAPTER_VER="v([^"]+)"/.exec(ymlText);
    assert.ok(verMatch?.[1], "expected ADAPTER_VER in action.yml");
    assert.equal(
      verMatch[1],
      CURRENT_ADAPTER_VERSION,
      `action.yml ADAPTER_VER (v${verMatch[1]}) must match CURRENT_ADAPTER_VERSION (${CURRENT_ADAPTER_VERSION})`,
    );
  });

  it("forwards Playwright flags and positional spec filters verbatim to --list while stripping only list-conflicting flags", () => {
    assert.deepEqual(
      forwardFilterFlags([
        "--project=chromium",
        "--browser",
        "chromium",
        "--workers",
        "4",
        "--retries=2",
        "--headed",
        "--add-reporter",
        "html",
        "--ui",
        "--ui-host",
        "127.0.0.1",
        "--ui-port=9323",
        "--debug",
        "cli",
        "--shuffle",
        "42",
        "-u",
        "changed",
        "e2e/alpha.spec.ts",
        "e2e/beta.spec.ts",
      ]),
      [
        "--project=chromium",
        "--browser",
        "chromium",
        "--workers",
        "4",
        "--retries=2",
        "--headed",
        "--debug",
        "cli",
        "--shuffle",
        "42",
        "-u",
        "changed",
        "e2e/alpha.spec.ts",
        "e2e/beta.spec.ts",
      ],
    );
    assert.deepEqual(
      forwardFilterFlags([
        "--project",
        "p1",
        "p2",
        "-g",
        "smoke",
        "--reporter",
        "dot",
        "--add-reporter=line",
        "--",
        "--reporter",
        "e2e/-weird.spec.ts",
      ]),
      ["--project", "p1", "p2", "-g", "smoke", "--", "--reporter", "e2e/-weird.spec.ts"],
    );
    assert.equal(hasDynamicSubsetPlaywrightFlag(["--only-changed"]), true);
    assert.equal(hasDynamicSubsetPlaywrightFlag(["--only-changed=main"]), true);
    assert.equal(hasDynamicSubsetPlaywrightFlag(["--last-failed"]), true);
    assert.equal(hasDynamicSubsetPlaywrightFlag(["--last-failed-file", "lf.json"]), false);
    assert.equal(hasDynamicSubsetPlaywrightFlag(["--", "--only-changed"]), false);
  });

  it("does not leak value-taking, optional-value, variadic, or unknown Playwright flags as positional --list filters (Round 1 regression)", () => {
    const installedPwNodeModules = findInstalledPlaywrightNodeModules();
    if (!installedPwNodeModules) return;
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-flags-r1-"));
    try {
      initGitRepo(dir);
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "pw-flags-r1", type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/feature.ts"),
        "export function featureVal(): string { return 'v1'; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/chromium.spec.ts"),
        'import { test, expect } from "@playwright/test";\n' +
          'test("chromium path", async () => { expect(1 + 1).toBe(2); });\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/other.spec.ts"),
        'import { test, expect } from "@playwright/test";\n' +
          'import { featureVal } from "../src/feature.ts";\n' +
          'test("other path", async () => { expect(featureVal()).toBe("v1"); });\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        'export default { testDir: "./e2e", workers: 1, retries: 0 };\n',
      );
      commitAll(dir, "init");

      // 1. Exact Round 1 failing input through real action-entry.ts:
      //    SFCI_INPUT_PLAYWRIGHT_ARGS="--browser chromium" must discover BOTH specs and catch other.spec.ts.
      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_INPUT_SCOPE: dir,
        SFCI_INPUT_PLAYWRIGHT_ARGS: "--browser chromium",
      });
      assert.equal(rec.status, 0, `record failed:\n${rec.stdout}\n${rec.stderr}`);
      assert.equal(rec.outputs["total-tests"], "2");

      NodeFS.writeFileSync(
        NodePath.join(dir, "src/feature.ts"),
        "export function featureVal(): string { return 'BROKEN'; }\n",
      );
      const sel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_INPUT_SCOPE: dir,
        SFCI_INPUT_PLAYWRIGHT_ARGS: "--browser chromium",
      });
      assert.notEqual(
        sel.status,
        0,
        `expected select with --browser chromium to fail on broken other.spec.ts, got exit 0: ${JSON.stringify(sel.outputs)}`,
      );
      assert.equal(sel.outputs["run-all"], "false");
      assert.equal(sel.outputs["total-tests"], "2");
      assert.equal(sel.outputs["selected-tests"], "1");
      assert.equal(sel.outputs["skipped-tests"], "1");

      // 2. Value-taking, optional-value, UI/reporter, and unknown flags in discoverPlaywrightTests
      for (const extra of [
        ["--browser", "chromium"],
        ["--add-reporter", "chromium"],
        ["--last-failed-file", "chromium.json"],
        ["--debug", "cli"],
        ["--shuffle", "42"],
        ["-u", "changed"],
        ["--ui"],
        ["--ui-host", "chromium"],
        ["--ui-port", "9323"],
      ]) {
        const res = discoverPlaywrightTests(dir, dir, undefined, extra);
        assert.ok(res, `expected discovery to succeed for ${JSON.stringify(extra)}`);
        assert.equal(
          res.tests.length,
          2,
          `expected 2 tests for ${JSON.stringify(extra)}, got ${res.tests.map((t) => t.id).join(", ")}`,
        );
      }

      // Dynamic subset flags and unknown future options must fail open (undefined -> runAll=true),
      // never leak option values as positional filters.
      for (const failOpenArgs of [
        ["--only-changed"],
        ["--only-changed", "HEAD"],
        ["--last-failed"],
        ["--unknown-future-flag", "chromium"],
      ]) {
        const res = discoverPlaywrightTests(dir, dir, undefined, failOpenArgs);
        assert.equal(
          res,
          undefined,
          `expected fail-open undefined for ${JSON.stringify(failOpenArgs)}, got ${res?.tests.length} tests`,
        );
      }

      // 3. Variadic --project p1 p2 must discover and execute BOTH projects cleanly
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/feature.ts"),
        "export function featureVal(): string { return 'v1'; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        'export default { testDir: "./e2e", workers: 1, retries: 0, projects: [{ name: "p1" }, { name: "p2" }] };\n',
      );
      const multiDisc = discoverPlaywrightTests(dir, dir, undefined, ["--project", "p1", "p2"]);
      assert.ok(multiDisc, "expected variadic --project p1 p2 discovery to succeed");
      assert.equal(multiDisc.tests.length, 4);
      const multiRun = runPlaywrightFiles(dir, dir, ["e2e/other.spec.ts"], undefined, [
        "--project",
        "p1",
        "p2",
      ]);
      assert.equal(multiRun.exitCode, 0);
      assert.equal(multiRun.executedCount, 2);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("excludes Playwright output dirs and gitignored build dirs from hashDirListing while keeping tracked dirs and real files", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-hashdir-"));
    try {
      initGitRepo(dir);
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, ".gitignore"), "dist/\n.vite/\n.turbo/\nbuild/\n");
      NodeFS.writeFileSync(NodePath.join(dir, "src/app.ts"), "export const x = 1;\n");
      commitAll(dir, "init");

      const baseHash = hashDirListing(dir, dir);

      // Creating Playwright output dirs and gitignored build dirs must NOT change hashDirListing
      for (const ephemeral of [
        "test-results",
        "playwright-report",
        "blob-report",
        "dist",
        ".vite",
        ".turbo",
        "build",
      ]) {
        NodeFS.mkdirSync(NodePath.join(dir, ephemeral), { recursive: true });
        NodeFS.writeFileSync(NodePath.join(dir, ephemeral, "out.txt"), "generated\n");
      }
      assert.equal(hashDirListing(dir, dir), baseHash);
      assert.equal(hashDirListing(dir), baseHash);
      assert.equal(isEphemeralOutputDir(dir, "dist"), true);
      assert.equal(isEphemeralOutputDir(dir, "dist/client"), true);
      assert.equal(isEphemeralOutputDir(dir, "test-results"), true);
      assert.equal(isEphemeralOutputDir(dir, "src"), false);

      // Adding a real non-ignored file MUST change hashDirListing
      NodeFS.writeFileSync(NodePath.join(dir, "extra.txt"), "real\n");
      const withExtra = hashDirListing(dir, dir);
      assert.notEqual(withExtra, baseHash);
      NodeFS.rmSync(NodePath.join(dir, "extra.txt"));
      assert.equal(hashDirListing(dir, dir), baseHash);

      // A non-gitignored `.next` directory MUST NOT be ignored
      NodeFS.mkdirSync(NodePath.join(dir, ".next"), { recursive: true });
      assert.notEqual(hashDirListing(dir, dir), baseHash);
      assert.equal(isEphemeralOutputDir(dir, ".next"), false);
      NodeFS.rmSync(NodePath.join(dir, ".next"), { recursive: true, force: true });
      assert.equal(hashDirListing(dir, dir), baseHash);

      // A force-added tracked file inside a gitignored `dist/` MUST NOT be ignored
      NodeFS.writeFileSync(NodePath.join(dir, "dist/tracked.js"), "export const t = 1;\n");
      execFileSync("git", ["add", "-f", "dist/tracked.js"], { cwd: dir, stdio: "ignore" });
      execFileSync("git", ["commit", "-q", "-m", "force track dist"], {
        cwd: dir,
        stdio: "ignore",
      });
      assert.notEqual(hashDirListing(dir, dir), baseHash);
      assert.equal(isEphemeralOutputDir(dir, "dist"), false);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("handles Vite 8 rolldown-runtime and preload-helper chunks cleanly while failing open on oversized or unknown chunks", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-vite8-"));
    try {
      const hasher = new OxcAstHasher(dir);
      const resolver = new VlqSourceMapResolver(dir, { hasher });
      const rolldownCode =
        "var t=Object.defineProperty;export var r=(e)=>t(e,Symbol.toStringTag,{value:'Module'}),m='__esModule';\n";
      const preloadCode =
        "const rel='modulepreload';export function __vitePreload(fn){return fn();}\n";

      const okRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/assets/rolldown-runtime-abc123.js": [
            {
              functionName: "",
              ranges: [{ startOffset: 0, endOffset: rolldownCode.length, count: 1 }],
            },
          ],
          "http://127.0.0.1:4173/assets/preload-helper-def456.js": [
            {
              functionName: "",
              ranges: [{ startOffset: 0, endOffset: preloadCode.length, count: 1 }],
            },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4173/assets/rolldown-runtime-abc123.js": { code: rolldownCode },
          "http://127.0.0.1:4173/assets/preload-helper-def456.js": { code: preloadCode },
        },
        resolver,
        hasher,
      });
      assert.equal(okRes.missingSourcemap, false);

      // Oversized or non-matching chunk named rolldown-runtime MUST fail open
      const badCode = `console.log('user-code');${" ".repeat(4200)}`;
      const badRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4173/assets/rolldown-runtime-evil.js": [
            { functionName: "", ranges: [{ startOffset: 0, endOffset: badCode.length, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4173/assets/rolldown-runtime-evil.js": { code: badCode },
        },
        resolver,
        hasher,
      });
      assert.equal(badRes.missingSourcemap, true);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("ignores ephemeral GITHUB_ARTIFACTS* env noise without suppressing secret-matching GITHUB_ARTIFACTS_TOKEN", () => {
    assert.equal(isAmbientNoiseKey("GITHUB_ARTIFACTS"), true);
    assert.equal(isAmbientNoiseKey("GITHUB_ARTIFACTS_LIST"), true);
    assert.equal(isAmbientNoiseKey("GITHUB_ARTIFACTS_DIR"), true);
    assert.equal(isAmbientNoiseKey("GITHUB_ARTIFACTS_TOKEN"), false);

    const base = ambientEnvMaterial({ APP_MODE: "prod" });
    const withNoise = ambientEnvMaterial({
      APP_MODE: "prod",
      GITHUB_ARTIFACTS: "/tmp/a",
      GITHUB_ARTIFACTS_LIST: "/tmp/b",
      GITHUB_ARTIFACTS_DIR: "/tmp/c",
    });
    assert.equal(withNoise, base);
    const withSecret = ambientEnvMaterial({
      APP_MODE: "prod",
      GITHUB_ARTIFACTS_TOKEN: "top-secret-val",
    });
    assert.ok(withSecret.includes("GITHUB_ARTIFACTS_TOKEN\0"));
    assert.equal(withSecret.includes("top-secret-val"), false);
  });

  it("exposes playwright language, record-workers, playwright-config, and playwright-args in action.yml", () => {
    const yml = NodeFS.readFileSync(ACTION_YML, "utf-8");
    assert.match(yml, /auto, python, vitest, node-test, playwright, ts, or rust/);
    assert.match(yml, /^\s+record-workers:/m);
    assert.match(yml, /^\s+playwright-config:/m);
    assert.match(yml, /^\s+playwright-args:/m);
    assert.match(yml, /SFCI_INPUT_RECORD_WORKERS:\s*\$\{\{\s*inputs\.record-workers\s*\}\}/);
    assert.match(yml, /SFCI_INPUT_PLAYWRIGHT_CONFIG:\s*\$\{\{\s*inputs\.playwright-config\s*\}\}/);
    assert.match(yml, /SFCI_INPUT_PLAYWRIGHT_ARGS:\s*\$\{\{\s*inputs\.playwright-args\s*\}\}/);
  });
});

// ---------------------------------------------------------------------------
// 6. action-entry.ts Integration Tests (Auto-Detect, record-workers, 0-Exec Invariant, Audit)
// ---------------------------------------------------------------------------

describe("action-entry.ts Playwright integration (shim-driven, always runs)", () => {
  function createShimPlaywrightRepo(configName = "playwright.config.ts"): string {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-shim-"));
    initGitRepo(dir);
    NodeFS.mkdirSync(NodePath.join(dir, "node_modules/.bin"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });

    NodeFS.writeFileSync(
      NodePath.join(dir, "package.json"),
      JSON.stringify({ name: "pw-shim-app", type: "module" }),
    );
    NodeFS.writeFileSync(NodePath.join(dir, configName), "export default { testDir: './e2e' };\n");
    NodeFS.writeFileSync(
      NodePath.join(dir, "src/alpha.ts"),
      "export function alpha(): number { return 1; }\n",
    );
    NodeFS.writeFileSync(
      NodePath.join(dir, "src/beta.ts"),
      "export function beta(): number { return 2; }\n",
    );
    NodeFS.writeFileSync(NodePath.join(dir, "e2e/alpha.spec.ts"), "// alpha spec\n");
    NodeFS.writeFileSync(NodePath.join(dir, "e2e/beta.spec.ts"), "// beta spec\n");

    // Local shim playwright CLI writing JSON reports + worker shard files
    const shimScript = `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
const cwd = process.cwd();
const jsonOut = process.env.PLAYWRIGHT_JSON_OUTPUT_NAME;
const shardDir = process.env.SFCI_PW_SHARD_DIR;
const logFile = process.env.SFCI_SHIM_LOG;
if (logFile) {
  fs.appendFileSync(logFile, JSON.stringify({ args, nodeOptions: process.env.NODE_OPTIONS || "" }) + "\\n");
}

const isList = args.includes("--list");
const fileArgs = args.filter((a) => !a.startsWith("-") && a !== "test");
const allFiles = ["alpha.spec.ts", "beta.spec.ts"];
const selectedFiles = fileArgs.length > 0
  ? allFiles.filter((f) =>
      fileArgs.some((fa) => {
        try {
          return new RegExp(fa).test("e2e/" + f);
        } catch {
          return fa.endsWith(f);
        }
      }),
    )
  : allFiles;

const zeroExecOnSubset =
  (process.env.SFCI_SHIM_ZERO_EXEC_SUBSET === "1" ||
    process.env.SFCI_SHIM_ZERO_EXEC_EXIT1 === "1") &&
  fileArgs.length > 0;
const zeroExecExit1 = process.env.SFCI_SHIM_ZERO_EXEC_EXIT1 === "1" && fileArgs.length > 0;
const dropBetaOnSubset = process.env.SFCI_SHIM_DROP_BETA === "1" && fileArgs.length > 0;
const failAlpha = process.env.SFCI_SHIM_FAIL_ALPHA === "1";
const failBeta = process.env.SFCI_SHIM_FAIL_BETA === "1";

const buildSuite = (file) => {
  const isAlpha = file === "alpha.spec.ts";
  const shouldFail = (isAlpha && failAlpha) || (!isAlpha && failBeta);
  const results = isList || zeroExecOnSubset
    ? []
    : [{ status: shouldFail ? "failed" : "passed" }];
  return {
    title: file,
    file,
    specs: [
      {
        title: isAlpha ? "renders alpha" : "renders beta",
        file,
        tests: [
          {
            projectName: "chromium",
            status: isList || zeroExecOnSubset ? "skipped" : (shouldFail ? "unexpected" : "expected"),
            results,
          },
        ],
      },
    ],
  };
};

const executedSelectedFiles = dropBetaOnSubset
  ? selectedFiles.filter((f) => f !== "beta.spec.ts")
  : selectedFiles;
const suites = zeroExecOnSubset ? [] : executedSelectedFiles.map(buildSuite);
const report = {
  config: {
    configFile: path.join(cwd, ${JSON.stringify(configName)}),
    rootDir: path.join(cwd, "e2e"),
    filteredProjects: [{ name: "chromium", dependencies: [], use: {} }],
  },
  suites,
};
if (jsonOut) {
  fs.mkdirSync(path.dirname(jsonOut), { recursive: true });
  fs.writeFileSync(jsonOut, JSON.stringify(report), "utf-8");
}

if (!isList && shardDir) {
  const alphaCode = fs.readFileSync(path.join(cwd, "src/alpha.ts"), "utf-8");
  const betaCode = fs.readFileSync(path.join(cwd, "src/beta.ts"), "utf-8");
  const shard = {
    pid: process.pid,
    role: "worker",
    workerId: "0",
    tests: [
      {
        token: "t-0-0",
        id: "e2e/alpha.spec.ts::[chromium]::renders alpha",
        file: "e2e/alpha.spec.ts",
        name: "[chromium] renders alpha",
        projectName: "chromium",
        durationMs: 12,
        workerId: "0",
        order: 0,
        startedAtMs: 1000,
        endedAtMs: 1012,
        status: "passed",
      },
      {
        token: "t-0-1",
        id: "e2e/beta.spec.ts::[chromium]::renders beta",
        file: "e2e/beta.spec.ts",
        name: "[chromium] renders beta",
        projectName: "chromium",
        durationMs: 15,
        workerId: "0",
        order: 1,
        startedAtMs: 1020,
        endedAtMs: 1035,
        status: "passed",
      },
    ],
    tokenMap: {
      "t-0-0": { testId: "e2e/alpha.spec.ts::[chromium]::renders alpha", workerId: "0", order: 0 },
      "t-0-1": { testId: "e2e/beta.spec.ts::[chromium]::renders beta", workerId: "0", order: 1 },
    },
    buckets: {
      "t-0-0": {
        scripts: {
          "http://127.0.0.1:3000/src/alpha.ts": [
            { functionName: "alpha", ranges: [{ startOffset: alphaCode.indexOf("return 1"), endOffset: alphaCode.indexOf("return 1") + 8, count: 1 }] },
          ],
        },
        scriptSourcemaps: {},
        assets: [],
        dirReads: [],
        envKeys: [],
        unskippable: false,
        contextsUsed: ["ctx-1"],
        contextMutated: [],
        contextClosed: ["ctx-1"],
        storageStateAssets: [],
      },
      "t-0-1": {
        scripts: {
          "http://127.0.0.1:3000/src/beta.ts": [
            { functionName: "beta", ranges: [{ startOffset: betaCode.indexOf("return 2"), endOffset: betaCode.indexOf("return 2") + 8, count: 1 }] },
          ],
        },
        scriptSourcemaps: {},
        assets: [],
        dirReads: [],
        envKeys: [],
        unskippable: process.env.SFCI_SHIM_UNSKIPPABLE_BETA === "1",
        ...(process.env.SFCI_SHIM_UNSKIPPABLE_BETA === "1" ? { unskippableReason: "missing-sourcemap" } : {}),
        contextsUsed: ["ctx-2"],
        contextMutated: [],
        contextClosed: ["ctx-2"],
        storageStateAssets: [],
      },
    },
    clientRequests: [],
    scriptSources: {
      "http://127.0.0.1:3000/src/alpha.ts": { code: alphaCode },
      "http://127.0.0.1:3000/src/beta.ts": { code: betaCode },
    },
  };
  fs.mkdirSync(shardDir, { recursive: true });
  fs.writeFileSync(path.join(shardDir, "pw-worker-0.json"), JSON.stringify(shard), "utf-8");
}

const anyFailed = !isList && !zeroExecOnSubset && (
  (selectedFiles.includes("alpha.spec.ts") && failAlpha) ||
  (selectedFiles.includes("beta.spec.ts") && failBeta)
);
process.exit(anyFailed || zeroExecExit1 ? 1 : 0);
`;
    const binPath = NodePath.join(dir, "node_modules/.bin/playwright");
    NodeFS.writeFileSync(binPath, shimScript, "utf-8");
    NodeFS.chmodSync(binPath, 0o755);

    commitAll(dir, "init");
    return dir;
  }

  it("auto-detects playwright.config.{ts,js,mjs}, honors record-workers, selects whole files, enforces executedCount > 0, and detects audit escapes", () => {
    for (const cfg of ["playwright.config.ts", "playwright.config.js", "playwright.config.mjs"]) {
      const probeDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-detect-"));
      try {
        NodeFS.writeFileSync(NodePath.join(probeDir, cfg), "export default {};\n");
        assert.equal(hasPlaywrightConfig(probeDir), true);
        assert.equal(findPlaywrightConfig(probeDir), NodePath.join(probeDir, cfg));
      } finally {
        NodeFS.rmSync(probeDir, { recursive: true, force: true });
      }
    }

    const dir = createShimPlaywrightRepo("playwright.config.ts");
    const logDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-shim-log-"));
    const logFile = NodePath.join(logDir, "shim.log");
    try {
      // 1. Record with language=auto and record-workers=1
      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "auto",
        SFCI_INPUT_LANGUAGE: "auto",
        SFCI_INPUT_RECORD_WORKERS: "1",
        SFCI_SHIM_LOG: logFile,
        SFCI_SHIM_UNSKIPPABLE_BETA: "1",
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, rec.stderr);
      assert.equal(rec.outputs["language"], "playwright");
      assert.equal(rec.outputs["mode"], "record");
      assert.equal(rec.outputs["total-tests"], "2");
      assert.equal(rec.outputs["should-save-cache"], "true");
      assert.match(rec.summary, /Unskippable Test Breakdown \(1 of 2\)/);
      assert.match(rec.summary, /`missing-sourcemap` \| 1 \|/);

      const recLogLines = NodeFS.readFileSync(logFile, "utf-8").trim().split("\n");
      const recCall = JSON.parse(recLogLines[0] ?? "{}") as { args: string[]; nodeOptions: string };
      assert.ok(
        recCall.args.includes("--workers=1"),
        "record-workers must pass --workers=1 on record",
      );
      assert.ok(recCall.nodeOptions.includes("playwright-preload.ts"));

      const graph = JSON.parse(
        NodeFS.readFileSync(NodePath.join(dir, ".sfci/graph.json"), "utf-8"),
      ) as DependencyGraph;
      assert.equal(graph.version, 3);
      assert.equal(graph.language, "playwright");
      assert.equal(graph.meta.e2eMode, true);

      // Re-record clean (both skippable) for select + audit tests
      NodeFS.writeFileSync(logFile, "", "utf-8");
      const recClean = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "auto",
        SFCI_INPUT_RECORD_WORKERS: "1",
        SFCI_SHIM_LOG: logFile,
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(recClean.status, 0, recClean.stderr);

      // 2. Edit src/alpha.ts -> select runs ONLY alpha.spec.ts (skips beta.spec.ts), without --workers=1
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/alpha.ts"),
        "export function alpha(): number { return 10; }\n",
      );
      commitAll(dir, "edit alpha");
      NodeFS.writeFileSync(logFile, "", "utf-8");
      const sel = runAction(dir, {
        SFCI_INPUT_MODE: "auto",
        SFCI_INPUT_LANGUAGE: "auto",
        SFCI_INPUT_RECORD_WORKERS: "1",
        SFCI_SHIM_LOG: logFile,
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(sel.status, 0, sel.stderr);
      assert.equal(sel.outputs["mode"], "select");
      assert.equal(sel.outputs["run-all"], "false");
      assert.equal(sel.outputs["selected-tests"], "1");
      assert.equal(sel.outputs["skipped-tests"], "1");
      const selCalls = NodeFS.readFileSync(logFile, "utf-8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l) as { args: string[] });
      const runCall = selCalls.find((c) => !c.args.includes("--list"));
      assert.ok(runCall);
      assert.ok(runCall.args.includes(escapePlaywrightFileArg("e2e/alpha.spec.ts")));
      assert.ok(!runCall.args.includes(escapePlaywrightFileArg("e2e/beta.spec.ts")));
      assert.ok(
        !runCall.args.some((a) => a.startsWith("--workers")),
        "record-workers must not be passed in select mode",
      );

      // 3. Silent 0-execution filter failure (both exit 0 and Playwright exit 1 "No tests found") fails open to full suite
      NodeFS.writeFileSync(logFile, "", "utf-8");
      const zeroExec = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_SHIM_LOG: logFile,
        SFCI_SHIM_ZERO_EXEC_SUBSET: "1",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(zeroExec.status, 0, zeroExec.stderr);
      assert.equal(zeroExec.outputs["run-all"], "true");
      assert.match(zeroExec.summary, /executed-count invariant violated/);

      const zeroExecExit1Res = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_SHIM_LOG: logFile,
        SFCI_SHIM_ZERO_EXEC_EXIT1: "1",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(zeroExecExit1Res.status, 0, zeroExecExit1Res.stderr);
      assert.equal(zeroExecExit1Res.outputs["run-all"], "true");
      assert.match(zeroExecExit1Res.summary, /executed-count invariant violated/);

      // 4. merge_group auto -> mode: audit catches failure in selected alpha (0 escapes)
      const auditCaught = runAction(dir, {
        SFCI_INPUT_MODE: "auto",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_SHIM_FAIL_ALPHA: "1",
        GITHUB_EVENT_NAME: "merge_group",
      });
      assert.notEqual(auditCaught.status, 0);
      assert.equal(auditCaught.outputs["mode"], "audit");
      assert.equal(auditCaught.outputs["audit-escapes"], "0");
      assert.equal(auditCaught.outputs["audit-passed"], "true");

      // 5. mode: audit detects escape when unselected beta fails!
      const auditEscape = runAction(dir, {
        SFCI_INPUT_MODE: "audit",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_SHIM_FAIL_BETA: "1",
        GITHUB_EVENT_NAME: "merge_group",
      });
      assert.notEqual(auditEscape.status, 0);
      assert.equal(auditEscape.outputs["mode"], "audit");
      assert.equal(auditEscape.outputs["audit-escapes"], "1");
      assert.equal(auditEscape.outputs["audit-passed"], "false");
      assert.match(auditEscape.summary, /e2e\/beta\.spec\.ts::\[chromium\]::renders beta/);

      // 6. Partial missing selected file fails open even when executedCount > 0 (Finding 3)
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/beta.ts"),
        "export function beta(): number { return 20; }\n",
      );
      commitAll(dir, "edit beta as well");
      const missingSubset = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_SHIM_LOG: logFile,
        SFCI_SHIM_DROP_BETA: "1",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(missingSubset.status, 0, missingSubset.stderr);
      assert.equal(missingSubset.outputs["run-all"], "true");
      assert.match(
        missingSubset.summary,
        /selected file\(s\) missing from Playwright JSON report: e2e\/beta\.spec\.ts/,
      );

      // 7. Ambiguous auto-detection when both playwright.config.ts and vitest.config.ts exist
      NodeFS.writeFileSync(NodePath.join(dir, "vitest.config.ts"), "export default {};\n");
      const ambig = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "auto",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(ambig.status, 0);
      assert.match(ambig.stderr, /Ambiguous language: auto/);
    } finally {
      NodeFS.rmSync(logDir, { recursive: true, force: true });
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("escapes regex metacharacters in Playwright file args and keeps preload/taint shift-left invariants intact (Findings 2, 3, 7)", () => {
    const bracketPattern = escapePlaywrightFileArg("tests/ids/[slug].spec.ts");
    const bracketRe = new RegExp(bracketPattern);
    assert.equal(bracketRe.test("tests/ids/[slug].spec.ts"), true);
    assert.equal(bracketRe.test("/repo/tests/ids/[slug].spec.ts"), true);
    assert.equal(bracketRe.test("tests/ids/s.spec.ts"), false);
    assert.equal(bracketRe.test("tests/ids/[slug].spec.ts.bak"), false);

    const parenPattern = escapePlaywrightFileArg("tests/(auth)/login+v2.spec.ts");
    const parenRe = new RegExp(parenPattern);
    assert.equal(parenRe.test("tests/(auth)/login+v2.spec.ts"), true);
    assert.equal(parenRe.test("tests/auth/loginv2.spec.ts"), false);

    // Shift-left check for Finding 2: node-io-hooks must skip playwright-preload.ts frames
    const hooksSrc = NodeFS.readFileSync(
      NodePath.join(REPO_ROOT, "src/adapters/shared/node-io-hooks.ts"),
      "utf-8",
    );
    assert.match(hooksSrc, /playwright-preload\.ts/);

    // Shift-left check for Finding 7: cli.ts and playwright-runner.ts share applyTraceCollectionTaints
    const cliSrc = NodeFS.readFileSync(NodePath.join(REPO_ROOT, "src/cli.ts"), "utf-8");
    const pwRunnerSrc = NodeFS.readFileSync(
      NodePath.join(REPO_ROOT, "src/adapters/ts/playwright-runner.ts"),
      "utf-8",
    );
    assert.match(cliSrc, /applyTraceCollectionTaints\(/);
    assert.match(pwRunnerSrc, /applyTraceCollectionTaints\(/);
    assert.doesNotMatch(cliSrc, /function buildServerTestContacts\(/);
    assert.doesNotMatch(pwRunnerSrc, /function buildServerTestContacts\(/);
  });
});

// ---------------------------------------------------------------------------
// 7. Real @playwright/test + Chromium Headless Shell E2E Tests
// ---------------------------------------------------------------------------

const installedPwNodeModules = findInstalledPlaywrightNodeModules();

describe("Real @playwright/test + Chromium + Node webServer E2E suite", {
  skip: installedPwNodeModules === undefined,
}, () => {
  it("records and selects full-stack bundled TSX + page.request + globalSetup/storageState/setup-project + 4 workers + WS + setInputFiles + audit", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-real-e2e-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "server"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "fixtures"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e/.auth"), { recursive: true });

      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "real-pw-e2e", type: "module" }),
      );
      NodeFS.writeFileSync(NodePath.join(dir, "fixtures/upload.txt"), "hello-upload\n");

      // Frontend TypeScript modules bundled with a real VLQ .js.map
      const calcTs =
        "export function computeTotal(a: number, b: number): number { return a + b; }\n" +
        "export function unusedCalc(): number { return 999; }\n";
      const bannerTs = "export const BANNER = 'SFCI-APP';\n";
      NodeFS.writeFileSync(NodePath.join(dir, "src/calc.ts"), calcTs);
      NodeFS.writeFileSync(NodePath.join(dir, "src/banner.ts"), bannerTs);

      const bundleJs =
        "const BANNER='SFCI-APP';\n" +
        "function computeTotal(a,b){return a+b;}\n" +
        "window.renderApp=function(){document.getElementById('out').textContent=BANNER+':'+computeTotal(2,3);};\n";
      const retIdx = bundleJs.split("\n")[1]?.indexOf("return a+b") ?? 0;
      const origRetCol = calcTs.indexOf("return a + b");
      const bundleMap = JSON.stringify({
        version: 3,
        sources: ["../src/banner.ts", "../src/calc.ts"],
        names: [],
        mappings: buildVlqMappings([
          [{ genCol: 0, src: 0, origLine: 0, origCol: 0 }],
          [{ genCol: retIdx, src: 1, origLine: 0, origCol: origRetCol }],
          [],
        ]),
      });
      NodeFS.writeFileSync(
        NodePath.join(dir, "dist/app.js"),
        `${bundleJs}//# sourceMappingURL=app.js.map\n`,
      );
      NodeFS.writeFileSync(NodePath.join(dir, "dist/app.js.map"), bundleMap);
      // Second bundle with NO sourcemap to prove missing-sourcemap fail-open
      NodeFS.writeFileSync(
        NodePath.join(dir, "dist/nomap.js"),
        "window.noMapRun=function(){return 42;};\n",
      );

      // Backend Node HTTP server with two independent route handlers + auth endpoint
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/alpha.mjs"),
        "export function getAlpha() { return { alpha: 100 }; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/beta.mjs"),
        "export function getBeta() { return { beta: 200 }; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/app.mjs"),
        `import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { getAlpha } from "./alpha.mjs";
import { getBeta } from "./beta.mjs";

const port = Number(process.env.APP_PORT || "0");
const root = process.cwd();
const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  if (urlPath === "/health") {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
    return;
  }
  if (urlPath === "/api/login") {
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Set-Cookie": "sid=demo-session; Path=/",
    });
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  if (urlPath === "/api/alpha") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(getAlpha()));
    return;
  }
  if (urlPath === "/api/beta") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(getBeta()));
    return;
  }
  if (urlPath === "/dist/app.js" || urlPath === "/dist/app.js.map" || urlPath === "/dist/nomap.js") {
    const filePath = path.join(root, urlPath.slice(1));
    res.writeHead(200, { "Content-Type": "application/javascript" });
    res.end(fs.readFileSync(filePath, "utf-8"));
    return;
  }
  if (urlPath === "/nomap") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end('<!doctype html><body><script src="/dist/nomap.js"></script><script>window.noMapRun();</script></body>');
    return;
  }
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end('<!doctype html><body><div id="out"></div><input id="f" type="file" /><script src="/dist/app.js"></script><script>window.renderApp();</script></body>');
});
server.listen(port, "127.0.0.1", () => {
  console.log("READY:" + server.address().port);
});
`,
      );

      // Allocate an ephemeral port for webServer
      const probeSrv = NodeHttp.createServer();
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
      const addr = probeSrv.address();
      assert.ok(addr && typeof addr === "object");
      const appPort = addr.port;
      await new Promise<void>((r) => probeSrv.close(() => r()));

      // globalSetup writes a marker file; setup project authenticates and writes storageState
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/global-setup.mjs"),
        `export default async function globalSetup() {
  await fetch("http://127.0.0.1:${appPort}/health");
}\n`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 4,
  globalSetup: "./e2e/global-setup.mjs",
  webServer: {
    command: "APP_PORT=${appPort} node server/app.mjs",
    url: "http://127.0.0.1:${appPort}/health",
    reuseExistingServer: false,
  },
  use: {
    baseURL: "http://127.0.0.1:${appPort}",
  },
  projects: [
    { name: "setup", testMatch: /.*\\.setup\\.mjs/ },
    {
      name: "chromium",
      dependencies: ["setup"],
      testMatch: /.*\\.spec\\.mjs/,
      use: {
        browserName: "chromium",
        storageState: "e2e/.auth/user.json",
      },
    },
  ],
};
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/auth.setup.mjs"),
        `import { test, expect } from "@playwright/test";
test("authenticate", async ({ page }) => {
  const res = await page.request.get("/api/login");
  expect(res.ok()).toBeTruthy();
  await page.context().storageState({ path: "e2e/.auth/user.json" });
});
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/ui-alpha.spec.mjs"),
        `import { test, expect } from "@playwright/test";
test("renders bundled app and hits alpha", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#out")).toHaveText("SFCI-APP:5");
  await page.locator("#f").setInputFiles("fixtures/upload.txt");
  const resp = await page.request.get("/api/alpha");
  const data = await resp.json();
  expect(data.alpha).toBe(100);
});
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/api-beta.spec.mjs"),
        `import { test, expect } from "@playwright/test";
test("hits beta API only", async ({ request }) => {
  const resp = await request.get("/api/beta");
  const data = await resp.json();
  expect(data.beta).toBeGreaterThanOrEqual(200);
  expect(data.beta).toBeLessThan(500);
});
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/nomap.spec.mjs"),
        `import { test } from "@playwright/test";
test("loads bundle without sourcemap", async ({ page }) => {
  await page.goto("/nomap");
});
`,
      );

      commitAll(dir, "init full-stack playwright app");

      const testHmacKey = "test-playwright-hmac-key-0123456789abcdef";

      // 1. Record through real action-entry.ts (language: auto detects playwright.config.mjs)
      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "auto",
        SFCI_INPUT_LANGUAGE: "auto",
        SFCI_INPUT_RECORD_WORKERS: "1",
        SFCI_HMAC_KEY: testHmacKey,
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `record failed:\nSTDOUT:\n${rec.stdout}\nSTDERR:\n${rec.stderr}`);
      assert.equal(rec.outputs["language"], "playwright");
      assert.equal(rec.outputs["mode"], "record");
      assert.equal(rec.outputs["total-tests"], "4");
      assert.equal(
        rec.outputs["should-save-cache"],
        "true",
        `graph was not saved!\nSTDOUT:\n${rec.stdout}\nSTDERR:\n${rec.stderr}`,
      );

      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      assert.ok(graph);
      assert.equal(graph.version, 3);
      assert.equal(graph.language, "playwright");
      assert.equal(graph.meta.e2eMode, true);

      const byId = new Map(graph.tests.map((t) => [t.id, t]));
      const uiAlpha = byId.get(
        "e2e/ui-alpha.spec.mjs::[chromium]::renders bundled app and hits alpha",
      );
      const apiBeta = byId.get("e2e/api-beta.spec.mjs::[chromium]::hits beta API only");
      const noMap = byId.get("e2e/nomap.spec.mjs::[chromium]::loads bundle without sourcemap");
      assert.ok(uiAlpha, `missing uiAlpha in ${[...byId.keys()].join(", ")}`);
      assert.ok(apiBeta, `missing apiBeta in ${[...byId.keys()].join(", ")}`);
      assert.ok(noMap, `missing noMap in ${[...byId.keys()].join(", ")}`);

      // Proven attribution: uiAlpha has bundled TSX sources, backend alpha.mjs, upload fixture, storageState, and is skippable!
      assert.equal(
        uiAlpha.unskippable,
        false,
        `uiAlpha unexpectedly unskippable: ${uiAlpha.unskippableReason}\nSUMMARY:\n${rec.summary}\nUIALPHA:\n${JSON.stringify(uiAlpha)}`,
      );
      assert.ok(
        uiAlpha.modules.includes("src/calc.ts"),
        `expected src/calc.ts in ${uiAlpha.modules}`,
      );
      assert.ok(
        uiAlpha.modules.includes("src/banner.ts"),
        `expected src/banner.ts in ${uiAlpha.modules}`,
      );
      assert.ok(
        uiAlpha.functions.includes("src/calc.ts::computeTotal"),
        `expected computeTotal in ${uiAlpha.functions}`,
      );
      assert.ok(
        uiAlpha.modules.includes("server/alpha.mjs"),
        `expected server/alpha.mjs in ${uiAlpha.modules}`,
      );
      assert.ok(
        uiAlpha.assets.includes("fixtures/upload.txt"),
        `expected fixtures/upload.txt in ${uiAlpha.assets}`,
      );
      assert.ok(
        uiAlpha.assets.includes("e2e/.auth/user.json"),
        `expected storageState in ${uiAlpha.assets}`,
      );

      // apiBeta has server/beta.mjs::getBeta and NOT server/alpha.mjs::getAlpha or src/calc.ts, and is skippable!
      assert.equal(
        apiBeta.unskippable,
        false,
        `apiBeta unexpectedly unskippable: ${apiBeta.unskippableReason}`,
      );
      assert.ok(apiBeta.modules.includes("server/beta.mjs"));
      assert.ok(apiBeta.functions.includes("server/beta.mjs::getBeta"));
      assert.ok(!apiBeta.functions.includes("server/alpha.mjs::getAlpha"));
      assert.ok(!apiBeta.modules.includes("src/calc.ts"));

      // noMap failed open with missing-sourcemap and Step Summary printed the fix hint
      assert.equal(noMap.unskippable, true);
      assert.equal(noMap.unskippableReason, "missing-sourcemap");
      assert.match(rec.summary, /`missing-sourcemap` \| 1 \|/);
      assert.match(rec.summary, /build: \{ sourcemap: true, manifest: true \}/);

      // 2. Edit server/beta.mjs -> PR select skips ui-alpha.spec.mjs and runs api-beta + nomap!
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/beta.mjs"),
        "export function getBeta() { return { beta: 201 }; }\n",
      );
      execFileSync("git", ["add", "server/beta.mjs"], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "touch beta handler"], { cwd: dir });

      const sel = runAction(dir, {
        SFCI_INPUT_MODE: "auto",
        SFCI_INPUT_LANGUAGE: "auto",
        SFCI_HMAC_KEY: testHmacKey,
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(sel.status, 0, `select failed:\n${sel.stdout}\n${sel.stderr}`);
      assert.equal(sel.outputs["mode"], "select");
      assert.equal(sel.outputs["run-all"], "false", `unexpected run-all:\n${sel.summary}`);
      assert.ok(
        Number(sel.outputs["skipped-tests"]) >= 1,
        `expected skipped >= 1, got ${JSON.stringify(sel.outputs)}\nSUMMARY:\n${sel.summary}`,
      );

      // 3. Break server/beta.mjs -> merge_group mode: auto runs audit and catches with 0 escapes
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/beta.mjs"),
        "export function getBeta() { return { beta: 999 }; }\n",
      );
      const auditRes = runAction(dir, {
        SFCI_INPUT_MODE: "auto",
        SFCI_INPUT_LANGUAGE: "auto",
        SFCI_HMAC_KEY: testHmacKey,
        GITHUB_EVENT_NAME: "merge_group",
      });
      assert.notEqual(auditRes.status, 0);
      assert.equal(auditRes.outputs["mode"], "audit");
      assert.equal(auditRes.outputs["audit-escapes"], "0");
      assert.equal(auditRes.outputs["audit-passed"], "true");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("propagates shared BrowserContext closure, captures file:// assets, and keeps loopback WS ws.url clean under 4 workers", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-ws-ctx-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "server"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "fixtures"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "ws-ctx-app", type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "fixtures/local.html"),
        "<!doctype html><body><div id='local'>local-ok</div></body>\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/ws-handler.mjs"),
        "export function formatReply(msg) { return 'echo:' + msg; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/ws-server.mjs"),
        `import crypto from "node:crypto";
import http from "node:http";
import { formatReply } from "./ws-handler.mjs";

const port = Number(process.env.WS_PORT || "0");
const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  if (urlPath === "/health") {
    res.writeHead(200);
    res.end("ok");
    return;
  }
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end(\`<!doctype html><body><div id="ws-out"></div><div id="ws-url"></div><script>
    const ws = new WebSocket("ws://127.0.0.1:\${port}/ws");
    document.getElementById("ws-url").textContent = ws.url;
    ws.onopen = () => ws.send("ping");
    ws.onmessage = (ev) => { document.getElementById("ws-out").textContent = ev.data; };
  </script></body>\`);
});

server.on("upgrade", (req, socket) => {
  const key = req.headers["sec-websocket-key"];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\\r\\n" +
    "Upgrade: websocket\\r\\n" +
    "Connection: Upgrade\\r\\n" +
    "Sec-WebSocket-Accept: " + accept + "\\r\\n\\r\\n"
  );
  socket.on("data", (buf) => {
    if (buf.length < 2) return;
    const opcode = buf[0] & 0x0f;
    if (opcode === 0x8) { socket.end(); return; }
    if (opcode !== 0x1) return;
    const masked = (buf[1] & 0x80) !== 0;
    const len = buf[1] & 0x7f;
    const off = 2;
    const mask = masked ? buf.subarray(off, off + 4) : null;
    const payload = Buffer.from(buf.subarray(off + (masked ? 4 : 0), off + (masked ? 4 : 0) + len));
    if (mask) {
      for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
    }
    const reply = Buffer.from(formatReply(payload.toString("utf-8")), "utf-8");
    socket.write(Buffer.concat([Buffer.from([0x81, reply.length]), reply]));
  });
});

server.listen(port, "127.0.0.1");
`,
      );

      const probeSrv = NodeHttp.createServer();
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
      const addr = probeSrv.address();
      assert.ok(addr && typeof addr === "object");
      const wsPort = addr.port;
      await new Promise<void>((r) => probeSrv.close(() => r()));

      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 4,
  webServer: {
    command: "WS_PORT=${wsPort} node server/ws-server.mjs",
    url: "http://127.0.0.1:${wsPort}/health",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${wsPort}", browserName: "chromium" },
};
`,
      );

      const localHtmlUrl = NodeURL.pathToFileURL(NodePath.join(dir, "fixtures/local.html")).href;
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/ws-and-file.spec.mjs"),
        `import { test, expect } from "@playwright/test";

test("loopback WebSocket keeps clean ws.url and attributes backend handler", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#ws-url")).toHaveText("ws://127.0.0.1:${wsPort}/ws");
  await expect(page.locator("#ws-out")).toHaveText("echo:ping");
});

test("file:// navigation records local asset", async ({ page }) => {
  await page.goto(${JSON.stringify(localHtmlUrl)});
  await expect(page.locator("#local")).toHaveText("local-ok");
});
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/shared-ctx.spec.mjs"),
        `import { test, expect } from "@playwright/test";

test.describe.configure({ mode: "serial" });
let sharedCtx;
let sharedPage;

test.beforeAll(async ({ browser }) => {
  sharedCtx = await browser.newContext();
  sharedPage = await sharedCtx.newPage();
});

test.afterAll(async () => {
  await sharedCtx.close();
});

test("first sets state on shared context", async () => {
  await sharedPage.goto(${JSON.stringify(localHtmlUrl)});
  await sharedPage.evaluate(() => { window.__sharedVal = "from-first"; });
});

test("second reads state from shared context", async () => {
  const val = await sharedPage.evaluate(() => window.__sharedVal);
  expect(val).toBe("from-first");
});
`,
      );

      commitAll(dir, "init ws and shared context suite");

      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: "ws-ctx-hmac-key-0123456789abcdef",
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `record failed:\n${rec.stdout}\n${rec.stderr}`);
      assert.equal(rec.outputs["should-save-cache"], "true");

      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      assert.ok(graph);
      const byId = new Map(graph.tests.map((t) => [t.id, t]));

      const wsTest = byId.get(
        "e2e/ws-and-file.spec.mjs::loopback WebSocket keeps clean ws.url and attributes backend handler",
      );
      const fileTest = byId.get("e2e/ws-and-file.spec.mjs::file:// navigation records local asset");
      const secondShared = byId.get(
        "e2e/shared-ctx.spec.mjs::second reads state from shared context",
      );

      assert.ok(wsTest, `missing wsTest in ${[...byId.keys()].join(", ")}`);
      assert.equal(wsTest.unskippable, false, `wsTest unskippable: ${wsTest.unskippableReason}`);
      assert.ok(wsTest.modules.includes("server/ws-handler.mjs"));
      assert.ok(wsTest.functions.includes("server/ws-handler.mjs::formatReply"));

      assert.ok(fileTest);
      assert.equal(fileTest.unskippable, false);
      assert.ok(fileTest.assets.includes("fixtures/local.html"));

      // Shared BrowserContext closure propagated first test's fixtures/local.html asset into second test!
      assert.ok(secondShared);
      assert.ok(
        secondShared.assets.includes("fixtures/local.html"),
        `expected shared context closure to propagate fixtures/local.html into secondShared, got ${JSON.stringify(secondShared.assets)}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("traces main-process globalSetup seed reads and worker fs/env/secret reads end-to-end (Findings 1 & 2)", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-io-seed-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "server"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "fixtures"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });

      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\nfixtures/seed.json\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "io-seed-app", type: "module" }),
      );
      NodeFS.writeFileSync(NodePath.join(dir, "README.md"), "# Seed App\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "fixtures/seed.json"),
        JSON.stringify({ greeting: "hello-seed" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "fixtures/pricing.json"),
        JSON.stringify({ currency: "USD" }),
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "server/app.mjs"),
        `import http from "node:http";
const port = Number(process.env.SEED_PORT || "0");
let seedData = { greeting: "unseeded" };
const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  if (urlPath === "/health") {
    res.writeHead(200);
    res.end("ok");
    return;
  }
  if (urlPath === "/api/seed" && req.method === "POST") {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      seedData = JSON.parse(body);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ seeded: true }));
    });
    return;
  }
  if (urlPath === "/api/seed") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(seedData));
    return;
  }
  res.writeHead(404);
  res.end("not found");
});
server.listen(port, "127.0.0.1");
`,
      );

      const probeSrv = NodeHttp.createServer();
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
      const addr = probeSrv.address();
      assert.ok(addr && typeof addr === "object");
      const seedPort = addr.port;
      await new Promise<void>((r) => probeSrv.close(() => r()));

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/global-setup.mjs"),
        `import fs from "node:fs";
import path from "node:path";
export default async function globalSetup() {
  const seed = fs.readFileSync(path.join(process.cwd(), "fixtures/seed.json"), "utf-8");
  const res = await fetch("http://127.0.0.1:${seedPort}/api/seed", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: seed,
  });
  if (!res.ok) throw new Error("seed failed: " + res.status);
}
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 2,
  globalSetup: "./e2e/global-setup.mjs",
  webServer: {
    command: "SEED_PORT=${seedPort} node server/app.mjs",
    url: "http://127.0.0.1:${seedPort}/health",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${seedPort}", browserName: "chromium" },
};
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/seeded.spec.mjs"),
        `import { test, expect } from "@playwright/test";
test("reads seeded value from server", async ({ request }) => {
  const res = await request.get("/api/seed");
  const data = await res.json();
  expect(data.greeting).toBe("hello-seed");
});
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/pricing.spec.mjs"),
        `import fs from "node:fs";
import path from "node:path";
import { test, expect } from "@playwright/test";
test("reads worker env and tracked pricing fixture", async () => {
  const cfg = JSON.parse(fs.readFileSync(path.join(process.cwd(), "fixtures/pricing.json"), "utf-8"));
  expect(cfg.currency).toBe("USD");
  const mode = process.env.PRICE_MODE || "net";
  expect(mode).toBe("net");
});
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/secret-env.spec.mjs"),
        `import { test, expect } from "@playwright/test";
test("reads ambient secret env key", async () => {
  expect(process.env.STRIPE_SECRET_KEY).toBeTruthy();
});
`,
      );

      commitAll(dir, "init seed and worker io app");

      const testHmacKey = "seed-and-worker-io-hmac-key-0123456789abcdef";
      const secretVal = "sk_test_99887766554433221100";

      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: testHmacKey,
        PRICE_MODE: "net",
        STRIPE_SECRET_KEY: secretVal,
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `record failed:\n${rec.stdout}\n${rec.stderr}`);

      const rawGraph = NodeFS.readFileSync(NodePath.join(dir, ".sfci/graph.json"), "utf-8");
      assert.ok(!rawGraph.includes(secretVal), "secret env value leaked into graph.json");
      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      assert.ok(graph);

      const byId = new Map(graph.tests.map((t) => [t.id, t]));
      const seeded = byId.get("e2e/seeded.spec.mjs::reads seeded value from server");
      const pricing = byId.get(
        "e2e/pricing.spec.mjs::reads worker env and tracked pricing fixture",
      );
      const secretSpec = byId.get("e2e/secret-env.spec.mjs::reads ambient secret env key");

      assert.ok(seeded, `missing seeded in ${[...byId.keys()].join(", ")}`);
      assert.equal(seeded.unskippable, false, `seeded unskippable: ${seeded.unskippableReason}`);
      assert.ok(
        seeded.assets.includes("fixtures/seed.json"),
        `expected fixtures/seed.json in seeded.assets, got ${JSON.stringify(seeded.assets)}`,
      );
      assert.ok(graph.assetHashes["fixtures/seed.json"], "seed.json hash must be recorded");

      assert.ok(pricing);
      assert.equal(pricing.unskippable, false, `pricing unskippable: ${pricing.unskippableReason}`);
      assert.ok(
        pricing.assets.includes("fixtures/pricing.json"),
        `expected fixtures/pricing.json in pricing.assets, got ${JSON.stringify(pricing.assets)}`,
      );
      assert.ok(
        pricing.envKeys.includes("PRICE_MODE"),
        `expected PRICE_MODE in pricing.envKeys, got ${JSON.stringify(pricing.envKeys)}`,
      );

      assert.ok(secretSpec);
      assert.equal(secretSpec.unskippable, true);
      assert.equal(secretSpec.unskippableReason, "secret-env");

      // Commit a docs-only README change, then change PRICE_MODE=gross -> pricing.spec.mjs MUST run and fail!
      NodeFS.writeFileSync(NodePath.join(dir, "README.md"), "# Seed App (docs update)\n");
      commitAll(dir, "docs update");

      const envChangeSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: testHmacKey,
        PRICE_MODE: "gross",
        STRIPE_SECRET_KEY: secretVal,
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(
        envChangeSel.status,
        0,
        `expected select to run and fail pricing.spec.mjs under PRICE_MODE=gross!\nSTDOUT:\n${envChangeSel.stdout}\nSUMMARY:\n${envChangeSel.summary}`,
      );
      assert.equal(envChangeSel.outputs["run-all"], "false");

      // Restore PRICE_MODE=net, rewrite gitignored fixtures/seed.json -> seeded.spec.mjs MUST run and fail!
      NodeFS.writeFileSync(
        NodePath.join(dir, "fixtures/seed.json"),
        JSON.stringify({ greeting: "broken-seed" }),
      );
      const seedChangeSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: testHmacKey,
        PRICE_MODE: "net",
        STRIPE_SECRET_KEY: secretVal,
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(
        seedChangeSel.status,
        0,
        `expected select to run and fail seeded.spec.mjs after gitignored seed.json rewrite!\nSTDOUT:\n${seedChangeSel.stdout}\nSUMMARY:\n${seedChangeSel.summary}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("executes bracketed spec paths and records spec-side imports including tsconfig aliases, helpers, and dynamic import (Findings 3 & 4)", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-bracket-imp-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "web/src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e/helpers"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e/ids"), { recursive: true });

      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "bracket-imports-app" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "tsconfig.json"),
        JSON.stringify({
          compilerOptions: {
            baseUrl: ".",
            paths: {
              "@web/*": ["./web/src/*"],
            },
          },
        }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.ts"),
        'export default { testDir: "./e2e", workers: 2 };\n',
      );
      NodeFS.writeFileSync(NodePath.join(dir, "web/src/rates.ts"), "export const RATE = 3;\n");
      NodeFS.writeFileSync(NodePath.join(dir, "web/src/dyn.mjs"), "export const BONUS = 7;\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/helpers/calc.ts"),
        "export function doubleVal(n: number): number { return n * 2; }\n",
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/rates.spec.ts"),
        `import { test, expect } from "@playwright/test";
import { RATE } from "@web/rates";
import { doubleVal } from "./helpers/calc";

test("uses aliased app module, helper, and dynamic import", async () => {
  const dyn = await import("../web/src/dyn.mjs");
  expect(RATE).toBe(3);
  expect(doubleVal(RATE) + dyn.BONUS).toBe(13);
});
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/ids/[slug].spec.ts"),
        `import { test, expect } from "@playwright/test";
test("bracketed slug route", async () => {
  expect("slug-ok").toBe("slug-ok");
});
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/ids/one.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("plain sibling spec", async () => {
  expect(1 + 1).toBe(2);
});
`,
      );

      commitAll(dir, "init bracket and spec-imports app");

      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `record failed:\n${rec.stdout}\n${rec.stderr}`);

      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      assert.ok(graph);
      const byId = new Map(graph.tests.map((t) => [t.id, t]));
      const ratesTest = byId.get(
        "e2e/rates.spec.ts::uses aliased app module, helper, and dynamic import",
      );
      const oneTest = byId.get("e2e/ids/one.spec.ts::plain sibling spec");
      assert.ok(ratesTest, `missing ratesTest in ${[...byId.keys()].join(", ")}`);
      assert.ok(oneTest);

      assert.equal(
        ratesTest.unskippable,
        false,
        `ratesTest unskippable: ${ratesTest.unskippableReason}`,
      );
      assert.ok(
        ratesTest.modules.includes("web/src/rates.ts"),
        `expected web/src/rates.ts in ${JSON.stringify(ratesTest.modules)}`,
      );
      assert.ok(
        ratesTest.modules.includes("e2e/helpers/calc.ts"),
        `expected e2e/helpers/calc.ts in ${JSON.stringify(ratesTest.modules)}`,
      );
      assert.ok(
        ratesTest.modules.includes("web/src/dyn.mjs"),
        `expected web/src/dyn.mjs in ${JSON.stringify(ratesTest.modules)}`,
      );
      assert.ok(!oneTest.modules.includes("web/src/rates.ts"));
      assert.ok(!oneTest.modules.includes("e2e/helpers/calc.ts"));

      // Finding 4a: Changing web/src/rates.ts selects ONLY rates.spec.ts (run-all=false) and fails it
      NodeFS.writeFileSync(NodePath.join(dir, "web/src/rates.ts"), "export const RATE = 4;\n");
      const rateSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(
        rateSel.status,
        0,
        `expected rates.spec.ts to run and fail!\nSTDOUT:\n${rateSel.stdout}\nSUMMARY:\n${rateSel.summary}`,
      );
      assert.equal(rateSel.outputs["run-all"], "false");
      assert.equal(rateSel.outputs["selected-tests"], "1");
      assert.equal(rateSel.outputs["skipped-tests"], "2");

      // Finding 4b: Editing only e2e/helpers/calc.ts selects ONLY rates.spec.ts (not run-all unrecognized file)
      NodeFS.writeFileSync(NodePath.join(dir, "web/src/rates.ts"), "export const RATE = 3;\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/helpers/calc.ts"),
        "export function doubleVal(n: number): number { return n * 2 + 0; }\n",
      );
      const helperSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(
        helperSel.status,
        0,
        `helper select failed:\n${helperSel.stdout}\n${helperSel.stderr}`,
      );
      assert.equal(helperSel.outputs["run-all"], "false");
      assert.equal(helperSel.outputs["selected-tests"], "1");
      assert.equal(helperSel.outputs["skipped-tests"], "2");

      // Finding 4c: Editing dynamic-imported web/src/dyn.mjs selects ONLY rates.spec.ts
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/helpers/calc.ts"),
        "export function doubleVal(n: number): number { return n * 2; }\n",
      );
      NodeFS.writeFileSync(NodePath.join(dir, "web/src/dyn.mjs"), "export const BONUS = 8;\n");
      const dynSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(dynSel.status, 0, "expected rates.spec.ts to run and fail on dyn.mjs edit");
      assert.equal(dynSel.outputs["run-all"], "false");
      assert.equal(dynSel.outputs["selected-tests"], "1");

      // Finding 3: Break e2e/ids/[slug].spec.ts AND touch e2e/ids/one.spec.ts -> both execute and failure is caught!
      NodeFS.writeFileSync(NodePath.join(dir, "web/src/dyn.mjs"), "export const BONUS = 7;\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/ids/[slug].spec.ts"),
        `import { test, expect } from "@playwright/test";
test("bracketed slug route", async () => {
  expect("slug-broken").toBe("slug-ok");
});
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/ids/one.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("plain sibling spec", async () => {
  expect(2 + 2).toBe(4);
});
`,
      );
      const bracketSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(
        bracketSel.status,
        0,
        `expected bracketed [slug].spec.ts to execute and fail!\nSTDOUT:\n${bracketSel.stdout}\nSUMMARY:\n${bracketSel.summary}`,
      );
      assert.equal(bracketSel.outputs["run-all"], "false");
      assert.equal(bracketSel.outputs["selected-tests"], "2");
      assert.equal(bracketSel.outputs["skipped-tests"], "1");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps Express-like full-env boot clean, strips gitignored dist/sourcemap assets, attributes adjacent-map Web Workers, isolates record-workers=1 dynamic imports, and pins Service Workers as unprofiled-target (Acceptance Findings 1, 2, 4, 5, 7)", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-accept-journey-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist/assets"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "server"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "vendor_dep/node_modules/fake-debug"), {
        recursive: true,
      });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });

      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\ndist/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "accept-journey-app", type: "module" }),
      );
      NodeFS.writeFileSync(NodePath.join(dir, "README.md"), "# Accept Journey\n");

      // Simulate Express's `debug` dependency enumerating process.env at boot inside node_modules/
      NodeFS.writeFileSync(
        NodePath.join(dir, "vendor_dep/node_modules/fake-debug/package.json"),
        JSON.stringify({ name: "fake-debug", main: "index.cjs" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "vendor_dep/node_modules/fake-debug/index.cjs"),
        "const keys = Object.keys(process.env);\nmodule.exports = { envCount: keys.length };\n",
      );

      // Tracked source HTML templates corresponding to the built dist/*.html outputs
      NodeFS.writeFileSync(
        NodePath.join(dir, "index.html"),
        '<!doctype html><body><div id="out"></div><script type="module" src="/src/stock.ts"></script></body>\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "cart.html"),
        '<!doctype html><body><div id="out"></div><script type="module" src="/src/cart.ts"></script></body>\n',
      );

      // Two independent frontend modules + a Web Worker module
      const stockSrc = "export function renderStock(): string { return 'STOCK:42'; }\n";
      const cartSrc = "export function renderCart(): string { return 'CART:7'; }\n";
      const workerSrc = "export function computeWork(v: string): string { return 'WORK:' + v; }\n";
      NodeFS.writeFileSync(NodePath.join(dir, "src/stock.ts"), stockSrc);
      NodeFS.writeFileSync(NodePath.join(dir, "src/cart.ts"), cartSrc);
      NodeFS.writeFileSync(NodePath.join(dir, "src/worker.ts"), workerSrc);
      NodeFS.writeFileSync(NodePath.join(dir, "src/w2-only.mjs"), "export const W2_TAG = 'w2';\n");

      const writeBuiltAssets = (stockText: string, hashSuffix: string): void => {
        const stockJs = `function renderStock(){return ${JSON.stringify(stockText)};}document.getElementById("out").textContent=renderStock();\n`;
        const cartJs =
          'function renderCart(){return "CART:7";}document.getElementById("out").textContent=renderCart();\n';
        const workerJs =
          'function computeWork(v){return "WORK:"+v;}self.onmessage=e=>{self.postMessage(computeWork(String(e.data)));};\n';
        const stockMap = JSON.stringify({
          version: 3,
          sources: ["../../src/stock.ts"],
          names: [],
          mappings: buildVlqMappings([
            [
              {
                genCol: stockJs.indexOf("return"),
                src: 0,
                origLine: 0,
                origCol: stockSrc.indexOf("return"),
              },
            ],
          ]),
        });
        const cartMap = JSON.stringify({
          version: 3,
          sources: ["../../src/cart.ts"],
          names: [],
          mappings: buildVlqMappings([
            [
              {
                genCol: cartJs.indexOf("return"),
                src: 0,
                origLine: 0,
                origCol: cartSrc.indexOf("return"),
              },
            ],
          ]),
        });
        const workerMap = JSON.stringify({
          version: 3,
          sources: ["../../src/worker.ts"],
          names: [],
          mappings: buildVlqMappings([
            [
              {
                genCol: workerJs.indexOf("return"),
                src: 0,
                origLine: 0,
                origCol: workerSrc.indexOf("return"),
              },
            ],
          ]),
        });
        NodeFS.writeFileSync(
          NodePath.join(dir, "dist/index.html"),
          `<!doctype html><body><div id="out"></div><script src="/assets/stock.js?v=${hashSuffix}"></script></body>\n`,
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, "dist/cart.html"),
          `<!doctype html><body><div id="out"></div><script src="/assets/cart.js?v=${hashSuffix}"></script></body>\n`,
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, "dist/assets/stock.js"),
          `${stockJs}//# sourceMappingURL=stock.js.map\n`,
        );
        NodeFS.writeFileSync(NodePath.join(dir, "dist/assets/stock.js.map"), stockMap);
        NodeFS.writeFileSync(
          NodePath.join(dir, "dist/assets/cart.js"),
          `${cartJs}//# sourceMappingURL=cart.js.map\n`,
        );
        NodeFS.writeFileSync(NodePath.join(dir, "dist/assets/cart.js.map"), cartMap);
        // Web Worker with valid adjacent .map on disk (and server returns SPA HTML 200 for .map URL!)
        NodeFS.writeFileSync(
          NodePath.join(dir, "dist/assets/worker.js"),
          `${workerJs}//# sourceMappingURL=worker.js.map\n`,
        );
        NodeFS.writeFileSync(NodePath.join(dir, "dist/assets/worker.js.map"), workerMap);
      };
      writeBuiltAssets("STOCK:42", "v1");

      NodeFS.writeFileSync(
        NodePath.join(dir, "server/w1.mjs"),
        "export function h1() { return 'w1'; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/w2.mjs"),
        "export function h2() { return 'w2'; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/w3.mjs"),
        "export function h3() { return 'w3'; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/w4.mjs"),
        "export function h4() { return 'w4'; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/app.mjs"),
        `import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { h1 } from "./w1.mjs";
import { h2 } from "./w2.mjs";
import { h3 } from "./w3.mjs";
import { h4 } from "./w4.mjs";

const cjsReq = createRequire(import.meta.url);
const fakeDbg = cjsReq("../vendor_dep/node_modules/fake-debug/index.cjs");
const root = process.cwd();
const port = Number(process.env.ACCEPT_PORT || "0");

http.createServer((req, res) => {
  const u = (req.url || "/").split("?")[0];
  if (u === "/health") { res.writeHead(200); res.end("ok:" + fakeDbg.envCount); return; }
  if (u === "/api/w1") { res.writeHead(200); res.end(h1()); return; }
  if (u === "/api/w2") { res.writeHead(200); res.end(h2()); return; }
  if (u === "/api/w3") { res.writeHead(200); res.end(h3()); return; }
  if (u === "/api/w4") { res.writeHead(200); res.end(h4()); return; }
  if (u === "/stock") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(fs.readFileSync(path.join(root, "dist/index.html"), "utf-8"));
    return;
  }
  if (u === "/cart") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(fs.readFileSync(path.join(root, "dist/cart.html"), "utf-8"));
    return;
  }
  if (u === "/worker-page") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end('<!doctype html><body><div id="out"></div><script>const w=new Worker("/assets/worker.js");w.onmessage=e=>{document.getElementById("out").textContent=e.data;};w.postMessage("go");</script></body>');
    return;
  }
  if (u === "/sw.js") {
    res.writeHead(200, { "Content-Type": "application/javascript" });
    res.end("self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));self.addEventListener('fetch',e=>{if(e.request.url.includes('/api/sw-hit'))e.respondWith(new Response('from-sw'));});");
    return;
  }
  if (u === "/sw-page") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end('<!doctype html><body><div id="out"></div><script>navigator.serviceWorker.register("/sw.js").then(()=>navigator.serviceWorker.ready).then(()=>fetch("/api/sw-hit")).then(r=>r.text()).then(t=>{document.getElementById("out").textContent=t;});</script></body>');
    return;
  }
  // Simulate Express SPA fallback returning 200 HTML for /assets/worker.js.map while dist/assets/worker.js.map exists on disk!
  if (u === "/assets/worker.js.map") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<!doctype html><body>SPA fallback</body>");
    return;
  }
  if (u.startsWith("/assets/")) {
    res.writeHead(200, { "Content-Type": "application/javascript" });
    res.end(fs.readFileSync(path.join(root, "dist", u.slice(1)), "utf-8"));
    return;
  }
  res.writeHead(404);
  res.end("nf");
}).listen(port, "127.0.0.1");
`,
      );

      const probeSrv = NodeHttp.createServer();
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
      const addr = probeSrv.address();
      assert.ok(addr && typeof addr === "object");
      const acceptPort = addr.port;
      await new Promise<void>((r) => probeSrv.close(() => r()));

      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 4,
  webServer: {
    command: "ACCEPT_PORT=${acceptPort} node server/app.mjs",
    url: "http://127.0.0.1:${acceptPort}/health",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${acceptPort}", browserName: "chromium" },
};
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/stock.spec.mjs"),
        `import { test, expect } from "@playwright/test";
test("stock page", async ({ page }) => {
  await page.goto("/stock");
  await expect(page.locator("#out")).toHaveText("STOCK:42");
});
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/cart.spec.mjs"),
        `import { test, expect } from "@playwright/test";
test("cart page", async ({ page }) => {
  await page.goto("/cart");
  await expect(page.locator("#out")).toHaveText("CART:7");
});
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/worker.spec.mjs"),
        `import { test, expect } from "@playwright/test";
test("adjacent-map web worker", async ({ page }) => {
  await page.goto("/worker-page");
  await expect(page.locator("#out")).toHaveText("WORK:go");
});
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/workers-seq.spec.mjs"),
        `import { test, expect } from "@playwright/test";
test("w1", async ({ request }) => { expect(await (await request.get("/api/w1")).text()).toBe("w1"); });
test("w2", async ({ request }) => {
  const dyn = await import("../src/w2-only.mjs");
  expect(await (await request.get("/api/w2")).text()).toBe(dyn.W2_TAG);
});
test("w3", async ({ request }) => { expect(await (await request.get("/api/w3")).text()).toBe("w3"); });
test("w4", async ({ request }) => { expect(await (await request.get("/api/w4")).text()).toBe("w4"); });
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/sw.spec.mjs"),
        `import { test } from "@playwright/test";
test("service worker", async ({ page }) => {
  await page.goto("/sw-page");
  await page.waitForTimeout(200);
});
`,
      );

      commitAll(dir, "init acceptance journey app");

      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_INPUT_RECORD_WORKERS: "1",
        SFCI_HMAC_KEY: "accept-journey-hmac-key-0123456789abcdef",
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `record failed:\n${rec.stdout}\n${rec.stderr}`);

      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      assert.ok(graph);
      const byId = new Map(graph.tests.map((t) => [t.id, t]));

      const stockTest = byId.get("e2e/stock.spec.mjs::stock page");
      const cartTest = byId.get("e2e/cart.spec.mjs::cart page");
      const workerTest = byId.get("e2e/worker.spec.mjs::adjacent-map web worker");
      const w2Test = byId.get("e2e/workers-seq.spec.mjs::w2");
      const w3Test = byId.get("e2e/workers-seq.spec.mjs::w3");
      const w4Test = byId.get("e2e/workers-seq.spec.mjs::w4");
      const swTest = byId.get("e2e/sw.spec.mjs::service worker");

      assert.ok(stockTest && cartTest && workerTest && w2Test && w3Test && w4Test && swTest);

      // Finding 1: node_modules fake-debug Object.keys(process.env) must NOT pin tests full-env!
      for (const t of [stockTest, cartTest, workerTest, w2Test, w3Test, w4Test]) {
        assert.equal(
          t.unskippable,
          false,
          `${t.id} unexpectedly unskippable: ${t.unskippableReason}`,
        );
      }

      // Finding 2: gitignored dist/ files & sfci sourcemap fetches must NOT appear in recorded assets!
      for (const t of [stockTest, cartTest, workerTest]) {
        assert.ok(
          !t.assets.some((a) => a.startsWith("dist/")),
          `${t.id} leaked built dist/ assets: ${JSON.stringify(t.assets)}`,
        );
      }

      // Finding 4: Web Worker with valid adjacent .map resolves src/worker.ts::computeWork cleanly!
      assert.ok(workerTest.modules.includes("src/worker.ts"));
      assert.ok(workerTest.functions.includes("src/worker.ts::computeWork"));

      // Finding 5: record-workers=1 isolates w2's dynamic import & handler from w3 and w4!
      assert.ok(w2Test.modules.includes("src/w2-only.mjs"));
      assert.ok(w2Test.functions.includes("server/w2.mjs::h2"));
      assert.ok(!w3Test.modules.includes("src/w2-only.mjs"));
      assert.ok(!w4Test.modules.includes("src/w2-only.mjs"));
      assert.ok(!w3Test.functions.includes("server/w2.mjs::h2"));
      assert.ok(!w4Test.functions.includes("server/w2.mjs::h2"));

      // Finding 7: Service Worker stays unprofiled-target (NOT incomplete-server-trace)!
      assert.equal(swTest.unskippable, true);
      assert.equal(swTest.unskippableReason, "unprofiled-target");

      // README-only PR selects ONLY the unskippable SW test (all 7 skippable tests skipped!)
      NodeFS.writeFileSync(NodePath.join(dir, "README.md"), "# Accept Journey v2\n");
      commitAll(dir, "readme edit");
      const readmeSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: "accept-journey-hmac-key-0123456789abcdef",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(readmeSel.status, 0, readmeSel.stderr);
      assert.equal(readmeSel.outputs["run-all"], "false");
      assert.equal(readmeSel.outputs["selected-tests"], "1");
      assert.equal(readmeSel.outputs["skipped-tests"], "7");

      // One-module frontend edit (src/stock.ts) + rebuild of gitignored dist/ selects ONLY stock (+ SW), NOT cart or w1..w4!
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/stock.ts"),
        "export function renderStock(): string { return 'STOCK:42'; /* changed */ }\nexport const EXTRA_STOCK = 1;\n",
      );
      writeBuiltAssets("STOCK:42", "v2");
      commitAll(dir, "frontend stock module edit");
      const stockSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: "accept-journey-hmac-key-0123456789abcdef",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(stockSel.status, 0, stockSel.stderr);
      assert.equal(stockSel.outputs["run-all"], "false");
      assert.equal(stockSel.outputs["selected-tests"], "2");
      assert.equal(stockSel.outputs["skipped-tests"], "6");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("Group 1 Escapes 1 & 2 (masked with decoy.spec.ts): catches esbuild minified inlined constant under BOTH metafile and sourcemap+tsconfig-alias", async () => {
    assert.ok(installedPwNodeModules);
    const esbuildBin = NodePath.join(REPO_ROOT, "node_modules/.bin/esbuild");
    const pwBin = NodePath.join(installedPwNodeModules, ".bin/playwright");
    assert.ok(
      NodeFS.existsSync(esbuildBin),
      "expected esbuild binary in REPO_ROOT/node_modules/.bin",
    );

    for (const mode of ["metafile", "sourcemap"] as const) {
      const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), `sfci-g1-esb-${mode}-`));
      try {
        initGitRepo(dir);
        NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
        NodeFS.mkdirSync(NodePath.join(dir, "web/src"), { recursive: true });
        NodeFS.mkdirSync(NodePath.join(dir, "dist"), { recursive: true });
        NodeFS.mkdirSync(NodePath.join(dir, "server"), { recursive: true });
        NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });

        NodeFS.writeFileSync(
          NodePath.join(dir, ".gitignore"),
          "node_modules/\n.sfci/\ntest-results/\ndist/\n",
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, "package.json"),
          JSON.stringify({ name: `esb-${mode}-app`, type: "module" }),
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, "tsconfig.base.json"),
          JSON.stringify({
            compilerOptions: {
              baseUrl: ".",
              paths: { "@rates/*": ["./web/src/*"] },
            },
          }),
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, "tsconfig.json"),
          JSON.stringify({ extends: "./tsconfig.base.json" }),
        );
        NodeFS.writeFileSync(NodePath.join(dir, "web/src/rates.ts"), "export const RATE = 3;\n");
        NodeFS.writeFileSync(
          NodePath.join(dir, "web/src/alpha.ts"),
          `import { RATE } from ${mode === "sourcemap" ? '"@rates/rates"' : '"./rates"'};
export function renderAlpha(): string { return "TOTAL:" + String(RATE * 10); }
const el = document.getElementById("out");
if (el) el.textContent = renderAlpha();
`,
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, "web/src/beta.ts"),
          `export function renderBeta(): string { return "BETA:OK"; }
const el = document.getElementById("out");
if (el) el.textContent = renderBeta();
`,
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, "web/alpha.html"),
          '<!doctype html><body><div id="out"></div><script src="/dist/alpha.js"></script></body>\n',
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, "web/beta.html"),
          '<!doctype html><body><div id="out"></div><script src="/dist/beta.js"></script></body>\n',
        );

        const buildBundles = (): void => {
          const commonArgs = [
            "web/src/alpha.ts",
            "web/src/beta.ts",
            "--bundle",
            "--minify",
            "--outdir=dist",
          ];
          if (mode === "metafile") {
            execFileSync(esbuildBin, [...commonArgs, "--metafile=dist/metafile.json"], {
              cwd: dir,
            });
          } else {
            execFileSync(esbuildBin, [...commonArgs, "--sourcemap"], { cwd: dir });
          }
        };
        buildBundles();

        // Confirm the inlined constant really IS absent from outputs[chunk].inputs / .js.map sources[]!
        if (mode === "metafile") {
          const meta: unknown = JSON.parse(
            NodeFS.readFileSync(NodePath.join(dir, "dist/metafile.json"), "utf-8"),
          );
          assert.ok(isRecord(meta) && isRecord(meta["outputs"]));
          const outAlpha = meta["outputs"]["dist/alpha.js"];
          assert.ok(isRecord(outAlpha) && isRecord(outAlpha["inputs"]));
          assert.equal(
            Object.hasOwn(outAlpha["inputs"], "web/src/rates.ts"),
            false,
            "fixture must omit 100%-inlined web/src/rates.ts from outputs['dist/alpha.js'].inputs",
          );
        } else {
          const smap: unknown = JSON.parse(
            NodeFS.readFileSync(NodePath.join(dir, "dist/alpha.js.map"), "utf-8"),
          );
          assert.ok(isRecord(smap) && Array.isArray(smap["sources"]));
          assert.equal(
            smap["sources"].some((s) => typeof s === "string" && s.includes("rates.ts")),
            false,
            "fixture must omit 100%-inlined web/src/rates.ts from dist/alpha.js.map sources[]",
          );
        }

        const probeSrv = NodeHttp.createServer();
        await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
        const addr = probeSrv.address();
        assert.ok(addr && typeof addr === "object");
        const port = addr.port;
        await new Promise<void>((r) => probeSrv.close(() => r()));

        NodeFS.writeFileSync(
          NodePath.join(dir, "server/app.mjs"),
          `import http from "http";
import fs from "fs";
import path from "path";
const ROOT = process.cwd();
http.createServer((req, res) => {
  const u = (req.url || "/").split("?")[0];
  if (u === "/health") { res.writeHead(200); res.end("ok"); return; }
  const target = u === "/alpha" ? "web/alpha.html" : u === "/beta" ? "web/beta.html" : u.slice(1);
  fs.readFile(path.join(ROOT, target), (err, buf) => {
    if (err) { res.writeHead(404); res.end("nf"); return; }
    const ct = target.endsWith(".html") ? "text/html" : "application/javascript";
    res.writeHead(200, { "Content-Type": ct });
    res.end(buf);
  });
}).listen(${port}, "127.0.0.1");
`,
        );

        NodeFS.writeFileSync(
          NodePath.join(dir, "playwright.config.mjs"),
          `export default {
  testDir: "./e2e",
  workers: 2,
  webServer: {
    command: "node server/app.mjs",
    url: "http://127.0.0.1:${port}/health",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
        );

        NodeFS.writeFileSync(
          NodePath.join(dir, "e2e/alpha.spec.ts"),
          `import { test, expect } from "@playwright/test";
test("alpha shows inlined rate total", async ({ page }) => {
  await page.goto("/alpha");
  await expect(page.locator("#out")).toHaveText("TOTAL:30");
});
`,
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, "e2e/beta.spec.ts"),
          `import { test, expect } from "@playwright/test";
test("beta page stays unrelated", async ({ page }) => {
  await page.goto("/beta");
  await expect(page.locator("#out")).toHaveText("BETA:OK");
});
`,
        );
        // Decoy spec imports web/src/rates.ts so selector CANNOT mask a missing edge via unrecognized-file run-all!
        NodeFS.writeFileSync(
          NodePath.join(dir, "e2e/decoy.spec.ts"),
          `import { test, expect } from "@playwright/test";
import { RATE } from "../web/src/rates";
test("decoy reads rate directly without failing on change", async () => {
  expect(typeof RATE).toBe("number");
});
`,
        );

        commitAll(dir, `init esbuild ${mode} masked fixture`);

        const rec = runAction(dir, {
          SFCI_INPUT_MODE: "record",
          SFCI_INPUT_LANGUAGE: "playwright",
          GITHUB_EVENT_NAME: "push",
          GITHUB_REF: "refs/heads/main",
        });
        assert.equal(rec.status, 0, `${mode} record failed:\n${rec.stdout}\n${rec.stderr}`);

        const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
        assert.ok(graph);
        const byId = new Map(graph.tests.map((t) => [t.id, t]));
        const alphaT = byId.get("e2e/alpha.spec.ts::alpha shows inlined rate total");
        const betaT = byId.get("e2e/beta.spec.ts::beta page stays unrelated");
        assert.ok(alphaT && betaT);
        assert.equal(
          alphaT.unskippable,
          false,
          `${mode} alpha unskippable: ${alphaT.unskippableReason}`,
        );
        assert.ok(
          alphaT.modules.includes("web/src/rates.ts"),
          `${mode}: expected web/src/rates.ts in alpha modules, got ${JSON.stringify(alphaT.modules)}`,
        );

        // Mutate inlined constant and rebuild
        NodeFS.writeFileSync(NodePath.join(dir, "web/src/rates.ts"), "export const RATE = 4;\n");
        buildBundles();

        // Ground truth: plain Playwright MUST fail alpha.spec.ts
        const plainPw = spawnSync(pwBin, ["test", "e2e/alpha.spec.ts"], {
          cwd: dir,
          encoding: "utf-8",
        });
        assert.notEqual(plainPw.status, 0, `${mode}: plain Playwright must fail alpha.spec.ts`);

        // Shipping path: sfci select MUST select alpha.spec.ts (exit non-zero, run-all=false) and skip beta.spec.ts!
        const sel = runAction(dir, {
          SFCI_INPUT_MODE: "select",
          SFCI_INPUT_LANGUAGE: "playwright",
          GITHUB_EVENT_NAME: "pull_request",
        });
        assert.notEqual(
          sel.status,
          0,
          `${mode}: sfci select escaped! Expected alpha.spec.ts failure!\nSTDOUT:\n${sel.stdout}\nSUMMARY:\n${sel.summary}`,
        );
        assert.equal(sel.outputs["run-all"], "false");
        assert.equal(
          sel.outputs["selected-tests"],
          "2",
          `${mode}: expected alpha + decoy selected`,
        );
        assert.equal(sel.outputs["skipped-tests"], "1", `${mode}: expected beta skipped`);
      } finally {
        NodeFS.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("Group 1 Escapes 3 & 4 + Group 2.4 (masked with decoy.spec.ts): catches Vite-built CSS & HTML under fs.readFile callback server (zero background-worker) and fails open on unmapped built HTML", async () => {
    assert.ok(installedPwNodeModules);
    const viteBin = NodePath.join(REPO_ROOT, "node_modules/.bin/vite");
    const pwBin = NodePath.join(installedPwNodeModules, ".bin/playwright");
    assert.ok(NodeFS.existsSync(viteBin), "expected vite binary in REPO_ROOT/node_modules/.bin");

    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-g1-vite-css-html-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "web/src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "server"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });

      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\ndist/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "vite-css-html-app", type: "module" }),
      );
      // Enable Vite build manifest so hashed CSS assets map verifiably to exact source CSS
      NodeFS.writeFileSync(
        NodePath.join(dir, "vite.config.mjs"),
        `import { resolve } from "node:path";
export default {
  root: "web",
  build: {
    outDir: "../dist",
    emptyOutDir: true,
    sourcemap: true,
    manifest: true,
    rollupOptions: {
      input: {
        alpha: resolve("web/alpha.html"),
        beta: resolve("web/beta.html"),
      },
    },
  },
};
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/alpha.html"),
        '<!doctype html><html><head><link rel="stylesheet" href="/src/linked.css"></head><body><h1 id="title">ALPHA-V1</h1><div id="out"></div><script type="module" src="/src/alpha.ts"></script></body></html>\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/linked.css"),
        "#title { letter-spacing: 1px; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/beta.html"),
        '<!doctype html><html><head></head><body><h1 id="title">BETA-V1</h1><div id="out"></div><script type="module" src="/src/beta.ts"></script></body></html>\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/tokens.css"),
        ":root { --alpha-fg: rgb(255, 0, 0); }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/alpha.css"),
        '@import "./tokens.css";\n#out { color: var(--alpha-fg); }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/alpha.ts"),
        'import "./alpha.css";\nexport function initAlpha() { const el = document.getElementById("out"); if (el) el.textContent = "A-READY"; }\ninitAlpha();\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/beta.css"),
        "#out { color: rgb(0, 128, 0); }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/beta.ts"),
        'import "./beta.css";\nexport function initBeta() { const el = document.getElementById("out"); if (el) el.textContent = "B-READY"; }\ninitBeta();\n',
      );

      const runViteBuild = (): void => {
        execFileSync(viteBin, ["build"], { cwd: dir, stdio: "pipe" });
        // Also drop an unmapped built HTML with NO tracked source HTML to prove fail-open!
        NodeFS.writeFileSync(
          NodePath.join(dir, "dist/orphan.html"),
          '<!doctype html><body><div id="orphan">ORPHAN</div></body>\n',
        );
      };
      runViteBuild();

      const probeSrv = NodeHttp.createServer();
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
      const addr = probeSrv.address();
      assert.ok(addr && typeof addr === "object");
      const port = addr.port;
      await new Promise<void>((r) => probeSrv.close(() => r()));

      // fs.readFile callback server (Group 2.4!) using plain "http", "fs", "path"
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/app.mjs"),
        `import http from "http";
import fs from "fs";
import path from "path";
const DIST_DIR = path.join(process.cwd(), "dist");
const MIME = { ".html": "text/html", ".js": "application/javascript", ".css": "text/css", ".map": "application/json" };
http.createServer((req, res) => {
  const u = (req.url || "/").split("?")[0];
  if (u === "/health") { res.writeHead(200); res.end("ok"); return; }
  const full = path.join(DIST_DIR, u.replace(/^\\/+/, ""));
  fs.readFile(full, (err, buf) => {
    if (err) { res.writeHead(404); res.end("nf"); return; }
    res.writeHead(200, { "Content-Type": MIME[path.extname(full)] || "application/octet-stream" });
    res.end(buf);
  });
}).listen(${port}, "127.0.0.1");
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 2,
  webServer: {
    command: "node server/app.mjs",
    url: "http://127.0.0.1:${port}/health",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
      );

      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/alpha.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("alpha verifies built HTML and CSS color", async ({ page }) => {
  await page.goto("/alpha.html");
  await expect(page.locator("#title")).toHaveText("ALPHA-V1");
  await expect(page.locator("#out")).toHaveText("A-READY");
  const color = await page.locator("#out").evaluate((el) => getComputedStyle(el).color);
  expect(color).toBe("rgb(255, 0, 0)");
});
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/beta.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("beta page stays independent", async ({ page }) => {
  await page.goto("/beta.html");
  await expect(page.locator("#title")).toHaveText("BETA-V1");
  await expect(page.locator("#out")).toHaveText("B-READY");
});
`,
      );
      // Decoy spec reads web/alpha.html, web/src/alpha.css, and web/src/tokens.css so selector
      // cannot mask a missing edge on alpha.spec.ts via unrecognized-file run-all!
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/decoy.spec.ts"),
        `import fs from "node:fs";
import path from "node:path";
import { test, expect } from "@playwright/test";
test("decoy touches alpha HTML and CSS without asserting values", async () => {
  expect(fs.readFileSync(path.join(process.cwd(), "web/alpha.html"), "utf-8").length).toBeGreaterThan(0);
  expect(fs.readFileSync(path.join(process.cwd(), "web/src/alpha.css"), "utf-8").length).toBeGreaterThan(0);
  expect(fs.readFileSync(path.join(process.cwd(), "web/src/tokens.css"), "utf-8").length).toBeGreaterThan(0);
});
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/orphan.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("orphan built HTML with no tracked source fails open", async ({ page }) => {
  await page.goto("/orphan.html");
  await expect(page.locator("#orphan")).toHaveText("ORPHAN");
});
`,
      );

      commitAll(dir, "init vite built css+html callback-server fixture");

      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `vite record failed:\n${rec.stdout}\n${rec.stderr}`);

      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      assert.ok(graph);
      const byId = new Map(graph.tests.map((t) => [t.id, t]));
      const alphaT = byId.get("e2e/alpha.spec.ts::alpha verifies built HTML and CSS color");
      const betaT = byId.get("e2e/beta.spec.ts::beta page stays independent");
      const orphanT = byId.get(
        "e2e/orphan.spec.ts::orphan built HTML with no tracked source fails open",
      );
      assert.ok(alphaT && betaT && orphanT);

      // Group 2.4: fs.readFile callback server with Vite build must NOT mark alpha/beta background-worker!
      assert.equal(alphaT.unskippable, false, `alpha unskippable: ${alphaT.unskippableReason}`);
      assert.equal(betaT.unskippable, false, `beta unskippable: ${betaT.unskippableReason}`);
      assert.ok(
        alphaT.assets.includes("web/alpha.html"),
        `expected web/alpha.html in ${JSON.stringify(alphaT.assets)}`,
      );
      assert.ok(
        alphaT.assets.includes("web/src/alpha.css"),
        `expected web/src/alpha.css in ${JSON.stringify(alphaT.assets)}`,
      );
      assert.ok(
        alphaT.assets.includes("web/src/linked.css"),
        `expected web/src/linked.css in ${JSON.stringify(alphaT.assets)}`,
      );
      assert.ok(
        alphaT.assets.includes("web/src/tokens.css"),
        `expected web/src/tokens.css in ${JSON.stringify(alphaT.assets)}`,
      );
      assert.ok(!betaT.assets.includes("web/alpha.html"));
      assert.ok(!betaT.assets.includes("web/src/alpha.css"));
      assert.ok(!betaT.assets.includes("web/src/linked.css"));

      // Unmapped gitignored dist/orphan.html MUST fail open (missing-sourcemap)
      assert.equal(orphanT.unskippable, true);
      assert.equal(orphanT.unskippableReason, "missing-sourcemap");

      // Escape 3: Edit web/src/alpha.css and rebuild -> plain Playwright fails, sfci select fails with run-all=false & beta skipped!
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/alpha.css"),
        '@import "./tokens.css";\n#out { color: rgb(0, 0, 255); }\n',
      );
      runViteBuild();
      const plainCss = spawnSync(pwBin, ["test", "e2e/alpha.spec.ts"], {
        cwd: dir,
        encoding: "utf-8",
      });
      assert.notEqual(plainCss.status, 0, "plain Playwright must fail on alpha.css color change");
      const cssSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(
        cssSel.status,
        0,
        `Vite CSS edit escaped!\nSTDOUT:\n${cssSel.stdout}\nSUMMARY:\n${cssSel.summary}`,
      );
      assert.equal(cssSel.outputs["run-all"], "false");
      assert.equal(
        cssSel.outputs["skipped-tests"],
        "1",
        "beta.spec.ts must stay skipped on alpha.css edit",
      );

      // Escape 4: Restore alpha.css, edit web/alpha.html and rebuild -> plain Playwright fails, sfci select fails with run-all=false & beta skipped!
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/alpha.css"),
        '@import "./tokens.css";\n#out { color: var(--alpha-fg); }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/alpha.html"),
        '<!doctype html><html><head><link rel="stylesheet" href="/src/linked.css"></head><body><h1 id="title">ALPHA-BROKEN</h1><div id="out"></div><script type="module" src="/src/alpha.ts"></script></body></html>\n',
      );
      runViteBuild();
      const plainHtml = spawnSync(pwBin, ["test", "e2e/alpha.spec.ts"], {
        cwd: dir,
        encoding: "utf-8",
      });
      assert.notEqual(plainHtml.status, 0, "plain Playwright must fail on alpha.html title change");
      const htmlSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(
        htmlSel.status,
        0,
        `Vite HTML edit escaped!\nSTDOUT:\n${htmlSel.stdout}\nSUMMARY:\n${htmlSel.summary}`,
      );
      assert.equal(htmlSel.outputs["run-all"], "false");
      assert.equal(
        htmlSel.outputs["skipped-tests"],
        "1",
        "beta.spec.ts must stay skipped on alpha.html edit",
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("Group 2.1, 2.2 & 2.3: skips unexecuted bundled functions, avoids static-server mutator smearing, and isolates webServer readiness URL (>= 60% skip)", async () => {
    assert.ok(installedPwNodeModules);
    const esbuildBin = NodePath.join(REPO_ROOT, "node_modules/.bin/esbuild");
    assert.ok(NodeFS.existsSync(esbuildBin));

    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-g2-precision-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "web/src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "public"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "server"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });

      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\ndist/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "g2-precision-app", type: "module" }),
      );

      // Bundled SPA with usedFn() and neverCalledFn()
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/spa.ts"),
        `export function usedFn(): string { return "USED:1"; }
export function neverCalledFn(): string { return "NEVER:1"; }
(window as Record<string, unknown>).__keep = neverCalledFn;
const el = document.getElementById("out");
if (el) el.textContent = usedFn();
`,
      );
      const buildSpa = (): void => {
        execFileSync(
          esbuildBin,
          ["web/src/spa.ts", "--bundle", "--sourcemap", "--outfile=dist/spa.js"],
          { cwd: dir },
        );
      };
      buildSpa();

      for (const n of [1, 2, 3, 4]) {
        const extraScript = n === 1 ? '<script src="/dist/spa.js"></script>' : "";
        NodeFS.writeFileSync(
          NodePath.join(dir, `public/p${n}.html`),
          `<!doctype html><body><div id="p">P${n}</div><div id="out"></div>${extraScript}</body>\n`,
        );
      }

      const probeSrv = NodeHttp.createServer();
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
      const addr = probeSrv.address();
      assert.ok(addr && typeof addr === "object");
      const port = addr.port;
      await new Promise<void>((r) => probeSrv.close(() => r()));

      // Plain node:http static server reading top-level const STATIC_DIR via non-"node:" imports
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/app.mjs"),
        `import http from "http";
import fs from "fs";
import path from "path";
const STATIC_DIR = path.join(process.cwd(), "public");
const DIST_DIR = path.join(process.cwd(), "dist");
http.createServer((req, res) => {
  const u = (req.url || "/").split("?")[0];
  const full = u.startsWith("/dist/")
    ? path.join(DIST_DIR, u.slice("/dist/".length))
    : path.join(STATIC_DIR, u.replace(/^\\/+/, "") || "p1.html");
  fs.readFile(full, (err, buf) => {
    if (err) { res.writeHead(404); res.end("nf"); return; }
    res.writeHead(200, { "Content-Type": full.endsWith(".js") ? "application/javascript" : "text/html" });
    res.end(buf);
  });
}).listen(${port}, "127.0.0.1");
`,
      );

      // Point webServer.url DIRECTLY at /p1.html (Group 2.3 readiness probe test!)
      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 2,
  webServer: {
    command: "node server/app.mjs",
    url: "http://127.0.0.1:${port}/p1.html",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
      );

      for (const n of [1, 2, 3, 4]) {
        const extraAssert =
          n === 1 ? '  await expect(page.locator("#out")).toHaveText("USED:1");\n' : "";
        NodeFS.writeFileSync(
          NodePath.join(dir, `e2e/p${n}.spec.ts`),
          `import { test, expect } from "@playwright/test";
test("page ${n}", async ({ page }) => {
  await page.goto("/p${n}.html");
  await expect(page.locator("#p")).toHaveText("P${n}");
${extraAssert}});
`,
        );
      }

      commitAll(dir, "init precision suite");

      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `precision record failed:\n${rec.stdout}\n${rec.stderr}`);

      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      assert.ok(graph);
      const byId = new Map(graph.tests.map((t) => [t.id, t]));
      const t1 = byId.get("e2e/p1.spec.ts::page 1");
      const t2 = byId.get("e2e/p2.spec.ts::page 2");
      const t3 = byId.get("e2e/p3.spec.ts::page 3");
      const t4 = byId.get("e2e/p4.spec.ts::page 4");
      assert.ok(t1 && t2 && t3 && t4);

      for (const t of [t1, t2, t3, t4]) {
        assert.equal(t.unskippable, false, `${t.id} unskippable: ${t.unskippableReason}`);
      }
      // Group 2.1: usedFn recorded, neverCalledFn NOT recorded!
      assert.ok(
        t1.functions.includes("web/src/spa.ts::usedFn"),
        `got ${JSON.stringify(t1.functions)}`,
      );
      assert.ok(
        !t1.functions.includes("web/src/spa.ts::neverCalledFn"),
        `got ${JSON.stringify(t1.functions)}`,
      );
      // Group 2.2 & 2.3: readiness URL /p1.html must NOT smear onto p2, p3, p4!
      for (const other of [t2, t3, t4]) {
        assert.ok(
          !other.assets.includes("public/p1.html"),
          `${other.id} inherited readiness route public/p1.html: ${JSON.stringify(other.assets)}`,
        );
      }

      // Edit ONLY neverCalledFn -> 0/4 selected (100% skip)!
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/spa.ts"),
        `export function usedFn(): string { return "USED:1"; }
export function neverCalledFn(): string { return "NEVER:EDITED"; }
(window as Record<string, unknown>).__keep = neverCalledFn;
const el = document.getElementById("out");
if (el) el.textContent = usedFn();
`,
      );
      buildSpa();
      const unusedSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(unusedSel.status, 0, unusedSel.stderr);
      assert.equal(unusedSel.outputs["run-all"], "false");
      assert.equal(unusedSel.outputs["selected-tests"], "0");
      assert.equal(unusedSel.outputs["skipped-tests"], "4");

      // Restore spa.ts, edit ONLY public/p1.html -> 1/4 selected, 3/4 skipped (75% >= 60%)!
      NodeFS.writeFileSync(
        NodePath.join(dir, "web/src/spa.ts"),
        `export function usedFn(): string { return "USED:1"; }
export function neverCalledFn(): string { return "NEVER:1"; }
(window as Record<string, unknown>).__keep = neverCalledFn;
const el = document.getElementById("out");
if (el) el.textContent = usedFn();
`,
      );
      buildSpa();
      NodeFS.writeFileSync(
        NodePath.join(dir, "public/p1.html"),
        '<!doctype html><body><div id="p">P1</div><div id="out"></div><!-- edit --><script src="/dist/spa.js"></script></body>\n',
      );
      const p1Sel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.equal(p1Sel.status, 0, p1Sel.stderr);
      assert.equal(p1Sel.outputs["run-all"], "false");
      assert.equal(p1Sel.outputs["selected-tests"], "1");
      assert.equal(p1Sel.outputs["skipped-tests"], "3");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("Group 2.5: achieves >= 60% skip with zero false unskippable on a real Vite dev server", async () => {
    assert.ok(installedPwNodeModules);
    const viteBin = NodePath.join(REPO_ROOT, "node_modules/.bin/vite");
    assert.ok(NodeFS.existsSync(viteBin));

    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-g2-vite-dev-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });

      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "vite-dev-precision-app", type: "module" }),
      );

      const routes = [
        { name: "alpha", color: "rgb(255, 0, 0)" },
        { name: "beta", color: "rgb(0, 128, 0)" },
        { name: "gamma", color: "rgb(0, 0, 255)" },
        { name: "delta", color: "rgb(128, 0, 128)" },
      ];
      for (const r of routes) {
        NodeFS.writeFileSync(
          NodePath.join(dir, `${r.name}.html`),
          `<!doctype html><html><body><div id="out"></div><script type="module" src="/src/${r.name}.ts"></script></body></html>\n`,
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, `src/${r.name}.css`),
          `#out { color: ${r.color}; }\n`,
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, `src/${r.name}.ts`),
          `import "./${r.name}.css";
export function render_${r.name}(): string { return "${r.name.toUpperCase()}:OK"; }
const el = document.getElementById("out");
if (el) el.textContent = render_${r.name}();
`,
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, `e2e/${r.name}.spec.ts`),
          `import { test, expect } from "@playwright/test";
test("${r.name} vite dev route", async ({ page }) => {
  await page.goto("/${r.name}.html");
  await expect(page.locator("#out")).toHaveText("${r.name.toUpperCase()}:OK");
  const color = await page.locator("#out").evaluate((el) => getComputedStyle(el).color);
  expect(color).toBe("${r.color}");
});
`,
        );
      }

      const probeSrv = NodeHttp.createServer();
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
      const addr = probeSrv.address();
      assert.ok(addr && typeof addr === "object");
      const port = addr.port;
      await new Promise<void>((r) => probeSrv.close(() => r()));

      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 2,
  webServer: {
    command: "${viteBin} --host 127.0.0.1 --port ${port} --strictPort",
    url: "http://127.0.0.1:${port}/alpha.html",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
      );

      commitAll(dir, "init vite dev server precision app");

      const viteHmacKey = "vite-dev-hmac-key-0123456789abcdef";
      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: viteHmacKey,
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `vite dev record failed:\n${rec.stdout}\n${rec.stderr}`);

      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      assert.ok(graph);
      assert.equal(graph.tests.length, 4);
      for (const t of graph.tests) {
        assert.equal(
          t.unskippable,
          false,
          `Vite dev test ${t.id} unexpectedly unskippable: ${t.unskippableReason}`,
        );
      }

      // Edit src/alpha.css -> selects ONLY alpha.spec.ts (fails it!), skips 3/4 (75% >= 60%)!
      NodeFS.writeFileSync(NodePath.join(dir, "src/alpha.css"), "#out { color: rgb(1, 2, 3); }\n");
      const cssSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: viteHmacKey,
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(
        cssSel.status,
        0,
        `Vite dev CSS edit must fail alpha.spec.ts!\nSTDOUT:\n${cssSel.stdout}\nSUMMARY:\n${cssSel.summary}`,
      );
      assert.equal(cssSel.outputs["run-all"], "false");
      assert.equal(cssSel.outputs["selected-tests"], "1");
      assert.equal(cssSel.outputs["skipped-tests"], "3");

      // Restore CSS, edit src/beta.ts -> selects ONLY beta.spec.ts (skips 3/4 = 75%)!
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/alpha.css"),
        "#out { color: rgb(255, 0, 0); }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/beta.ts"),
        `import "./beta.css";
export function render_beta(): string { return "BETA:BROKEN"; }
const el = document.getElementById("out");
if (el) el.textContent = render_beta();
`,
      );
      const tsSel = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: viteHmacKey,
        GITHUB_EVENT_NAME: "pull_request",
      });
      assert.notEqual(
        tsSel.status,
        0,
        `Vite dev TS edit must fail beta.spec.ts!\nSTDOUT:\n${tsSel.stdout}\nSUMMARY:\n${tsSel.summary}`,
      );
      assert.equal(tsSel.outputs["run-all"], "false");
      assert.equal(tsSel.outputs["selected-tests"], "1");
      assert.equal(tsSel.outputs["skipped-tests"], "3");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("Finding 2, 5, 6, 7, 9, 10 E2E regressions: query-stripped URLs, unmapped built CSS fail-open, inline module HTML matching, non-Vite /@id/app.js, globalSetup third-party POST /seed, and Vite import.meta.env.VITE_LABEL", async () => {
    assert.ok(installedPwNodeModules);
    const viteBin = NodePath.join(REPO_ROOT, "node_modules/.bin/vite");
    assert.ok(NodeFS.existsSync(viteBin));

    // A. Finding 2 + Finding 7 unit-level verification
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-review-unit-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/app.ts"),
        "export function greet() { return 'hi'; }\ngreet();\n",
      );
      const bundleCode = "function greet(){return'hi'}greet();\n";
      const mapText = JSON.stringify({
        version: 3,
        sources: ["src/app.ts"],
        names: [],
        mappings: buildVlqMappings([[{ genCol: 0, src: 0, origLine: 0, origCol: 0 }]]),
      });
      const hasher = new OxcAstHasher(dir);
      const vlq = new VlqSourceMapResolver(dir, { hasher });

      // Finding 7: non-Vite loopback app serving /@id/app.js with valid source map MUST NOT be dropped!
      const nonViteRes = resolveBrowserScriptCoverage({
        gitRoot: dir,
        bucketScripts: {
          "http://127.0.0.1:4555/@id/app.js": [
            { functionName: "greet", ranges: [{ startOffset: 0, endOffset: 28, count: 1 }] },
          ],
        },
        bucketSourcemaps: {},
        scriptSources: {
          "http://127.0.0.1:4555/@id/app.js": {
            code: `${bundleCode}//# sourceMappingURL=app.js.map\n`,
            sourceMapText: mapText,
          },
        },
        resolver: vlq,
        hasher,
      });
      assert.equal(nonViteRes.missingSourcemap, false);
      assert.deepEqual(nonViteRes.modules, ["src/app.ts"]);
      assert.ok(nonViteRes.functions.includes("src/app.ts::greet"));

      // Finding 2: PlaywrightBrowserTracer strips query params and hash fragments from persisted URLs
      const tracer = new PlaywrightBrowserTracer({
        gitRoot: dir,
        role: "worker",
        workerId: "w0",
      });
      tracer.recordNetworkWebUrl(
        "http://127.0.0.1:4555/callback?token=super_secret_token_999#hash",
      );
      tracer.recordScriptSource(
        "http://127.0.0.1:4555/app.js?token=super_secret_token_999",
        bundleCode,
        "http://127.0.0.1:4555/app.js.map?token=super_secret_token_999",
        mapText,
      );
      tracer.mergeCoverageIntoBucket(
        "t-0",
        new Map([
          [
            "http://127.0.0.1:4555/app.js?token=super_secret_token_999",
            [{ functionName: "greet", ranges: [{ startOffset: 0, endOffset: 10, count: 1 }] }],
          ],
        ]),
        new Map([
          [
            "http://127.0.0.1:4555/app.js?token=super_secret_token_999",
            "http://127.0.0.1:4555/app.js.map?token=super_secret_token_999",
          ],
        ]),
      );
      const shardJson = JSON.stringify(tracer.serializeShard());
      assert.equal(
        shardJson.includes("super_secret_token_999"),
        false,
        `shard persisted query parameter secret: ${shardJson}`,
      );
      assert.ok(shardJson.includes("http://127.0.0.1:4555/callback"));
      assert.ok(shardJson.includes("http://127.0.0.1:4555/app.js"));
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }

    // B. Finding 10: Real Vite dev server with import.meta.env.VITE_LABEL records VITE_LABEL in envKeys
    const viteDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-f10-vite-env-"));
    try {
      initGitRepo(viteDir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(viteDir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(viteDir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(viteDir, "e2e"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(viteDir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(viteDir, "package.json"),
        JSON.stringify({ name: "vite-env-app", type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(viteDir, "index.html"),
        '<!doctype html><html><body><div id="lbl"></div><script type="module" src="/src/main.ts"></script></body></html>\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(viteDir, "src/main.ts"),
        `const label = (import.meta as unknown as { env: Record<string, string> }).env.VITE_LABEL || "none";
const el = document.getElementById("lbl");
if (el) el.textContent = label;
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(viteDir, "e2e/env.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("renders VITE_LABEL", async ({ page }) => {
  await page.goto("/index.html");
  await expect(page.locator("#lbl")).toHaveText("one");
});
`,
      );
      const probeSrv = NodeHttp.createServer();
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
      const addr = probeSrv.address();
      assert.ok(addr && typeof addr === "object");
      const port = addr.port;
      await new Promise<void>((r) => probeSrv.close(() => r()));

      NodeFS.writeFileSync(
        NodePath.join(viteDir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 1,
  webServer: {
    command: "${viteBin} --host 127.0.0.1 --port ${port} --strictPort",
    url: "http://127.0.0.1:${port}/index.html",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
      );
      commitAll(viteDir, "init vite env app");

      const envHmacKey = "vite-env-hmac-key-0123456789abcdef";
      const rec = runAction(viteDir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: envHmacKey,
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
        VITE_LABEL: "one",
      });
      assert.equal(rec.status, 0, `vite env record failed:\n${rec.stdout}\n${rec.stderr}`);
      const graph = new JsonGraphStore().load(NodePath.join(viteDir, ".sfci/graph.json"));
      assert.ok(graph);
      assert.equal(graph.tests.length, 1);
      assert.equal(
        graph.tests[0]?.unskippable,
        false,
        `expected skippable Vite env test, got ${graph.tests[0]?.unskippableReason}`,
      );
      assert.ok(
        graph.tests[0]?.envKeys.includes("VITE_LABEL"),
        `expected VITE_LABEL in envKeys, got ${JSON.stringify(graph.tests[0]?.envKeys)}`,
      );

      // Unchanged VITE_LABEL=one MUST skip (proves selection below is driven by VITE_LABEL, not HMAC mismatch!)
      const sameSel = runAction(viteDir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: envHmacKey,
        GITHUB_EVENT_NAME: "pull_request",
        VITE_LABEL: "one",
      });
      assert.equal(sameSel.status, 0, sameSel.stderr);
      assert.equal(sameSel.outputs["selected-tests"], "0");
      assert.equal(sameSel.outputs["skipped-tests"], "1");

      // Changing VITE_LABEL=one -> two MUST select the test (and fail it!)
      const sel = runAction(viteDir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "playwright",
        SFCI_HMAC_KEY: envHmacKey,
        GITHUB_EVENT_NAME: "pull_request",
        VITE_LABEL: "two",
      });
      assert.notEqual(
        sel.status,
        0,
        `VITE_LABEL=two must select and fail test!\nSTDOUT:\n${sel.stdout}\nSUMMARY:\n${sel.summary}`,
      );
      assert.equal(sel.outputs["selected-tests"], "1");
    } finally {
      NodeFS.rmSync(viteDir, { recursive: true, force: true });
    }

    // C. Findings 5, 6, 9: Real E2E for unmapped built CSS (theme.css), inline module HTML ambiguity + manifest endsWith, and third-party globalSetup POST /seed
    const appDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-f569-e2e-"));
    try {
      initGitRepo(appDir);
      NodeFS.mkdirSync(NodePath.join(appDir, "node_modules"), { recursive: true });
      for (const entry of NodeFS.readdirSync(installedPwNodeModules)) {
        NodeFS.symlinkSync(
          NodePath.join(installedPwNodeModules, entry),
          NodePath.join(appDir, "node_modules", entry),
        );
      }
      // Third-party package used by globalSetup to POST /seed (no repo frame directly calling fetch)
      NodeFS.mkdirSync(NodePath.join(appDir, "node_modules/seed-client"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(appDir, "node_modules/seed-client/package.json"),
        JSON.stringify({ name: "seed-client", type: "module", main: "index.js" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(appDir, "node_modules/seed-client/index.js"),
        `export function sendSeed(url) {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      fetch(url, { method: "POST", body: "seed=1" }).then((r) => r.text()).then(resolve, reject);
    }, 5);
  });
}
`,
      );
      NodeFS.mkdirSync(NodePath.join(appDir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(appDir, "admin"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(appDir, "dist/assets"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(appDir, "dist/.vite"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(appDir, "server"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(appDir, "e2e"), { recursive: true });

      NodeFS.writeFileSync(
        NodePath.join(appDir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\ndist/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(appDir, "package.json"),
        JSON.stringify({ name: "f569-app", type: "module" }),
      );
      NodeFS.writeFileSync(NodePath.join(appDir, "src/base.css"), "body { color: black; }\n");
      NodeFS.writeFileSync(NodePath.join(appDir, "src/app.ts"), "export const APP = 1;\n");
      NodeFS.writeFileSync(NodePath.join(appDir, "src/shared.ts"), "export const SHARED = 2;\n");
      // Tracked HTML with inline <script type="module">import "./src/app.ts"</script>
      NodeFS.writeFileSync(
        NodePath.join(appDir, "alt.html"),
        '<!doctype html><html><body><script type="module">import "./src/app.ts";</script></body></html>\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(appDir, "main.html"),
        '<!doctype html><html><body><script type="module" src="/src/app.ts"></script></body></html>\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(appDir, "admin/index.html"),
        "<!doctype html><html><body>Admin</body></html>\n",
      );

      // Built files in gitignored dist/
      // 1) dist/index.html — manifest ONLY has "admin/index.html" (must NOT match via endsWith!)
      NodeFS.writeFileSync(
        NodePath.join(appDir, "dist/.vite/manifest.json"),
        JSON.stringify({
          "admin/index.html": { file: "admin/index.html", src: "admin/index.html", isEntry: true },
        }),
      );
      NodeFS.writeFileSync(
        NodePath.join(appDir, "dist/index.html"),
        '<!doctype html><html><body><div id="r">root</div></body></html>\n',
      );
      // 2) dist/ambig.html linking dist/assets/app.js whose sourcemap maps to src/app.ts (matches BOTH main.html and inline alt.html -> ambiguous -> fail open!)
      const appJsCode = "console.log(1);\n";
      const appJsMap = JSON.stringify({
        version: 3,
        sources: ["../../src/app.ts"],
        names: [],
        mappings: buildVlqMappings([[{ genCol: 0, src: 0, origLine: 0, origCol: 0 }]]),
      });
      NodeFS.writeFileSync(
        NodePath.join(appDir, "dist/assets/app.js"),
        `${appJsCode}//# sourceMappingURL=app.js.map\n`,
      );
      NodeFS.writeFileSync(NodePath.join(appDir, "dist/assets/app.js.map"), appJsMap);
      NodeFS.writeFileSync(
        NodePath.join(appDir, "dist/ambig.html"),
        '<!doctype html><html><body><div id="r">ambig</div><script src="/dist/assets/app.js"></script></body></html>\n',
      );
      // 3) dist/assets/theme.css (unmapped built CSS, no .css.map, not in manifest) on a page that ALSO loads tracked src/base.css
      NodeFS.writeFileSync(
        NodePath.join(appDir, "dist/assets/theme.css"),
        "body { background: pink; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(appDir, "theme-page.html"),
        '<!doctype html><html><head><link rel="stylesheet" href="/src/base.css"><link rel="stylesheet" href="/dist/assets/theme.css"></head><body><div id="r">theme</div></body></html>\n',
      );

      NodeFS.writeFileSync(
        NodePath.join(appDir, "server/seed-logic.mjs"),
        "export function runSeedLogic() { return 'seeded-v1'; }\n",
      );

      const probeSrv = NodeHttp.createServer();
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", () => r()));
      const addr = probeSrv.address();
      assert.ok(addr && typeof addr === "object");
      const port = addr.port;
      await new Promise<void>((r) => probeSrv.close(() => r()));

      NodeFS.writeFileSync(
        NodePath.join(appDir, "server/app.mjs"),
        `import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { runSeedLogic } from "./seed-logic.mjs";
let seedState = "empty";
function handleSeed(res) {
  seedState = runSeedLogic();
  res.writeHead(200);
  res.end(seedState);
}
function handleStatus(res) {
  res.writeHead(200);
  res.end(seedState);
}
function handleHealth(res) {
  res.writeHead(200);
  res.end("ok");
}
function handleStatic(u, res) {
  const rel = u.replace(/^\\/+/, "") || "dist/index.html";
  const full = path.join(process.cwd(), rel);
  if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
    res.writeHead(404);
    res.end("nf");
    return;
  }
  const ct = full.endsWith(".css") ? "text/css" : full.endsWith(".js") ? "application/javascript" : "text/html";
  res.writeHead(200, { "Content-Type": ct });
  res.end(fs.readFileSync(full));
}
http.createServer((req, res) => {
  const u = (req.url || "/").split("?")[0];
  if (u === "/health") return handleHealth(res);
  if (req.method === "POST" && u === "/seed") return handleSeed(res);
  if (u === "/status") return handleStatus(res);
  return handleStatic(u, res);
}).listen(${port}, "127.0.0.1");
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(appDir, "e2e/global-setup.mjs"),
        `import { sendSeed } from "seed-client";
export default async function globalSetup() {
  await sendSeed("http://127.0.0.1:${port}/seed");
}
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(appDir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 1,
  globalSetup: "./e2e/global-setup.mjs",
  webServer: {
    command: "node server/app.mjs",
    url: "http://127.0.0.1:${port}/health",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(appDir, "e2e/suite.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("seed-status", async ({ request }) => {
  const res = await request.get("/status");
  expect(await res.text()).toBe("seeded-v1");
});
test("unmapped-theme-css", async ({ page }) => {
  await page.goto("/theme-page.html");
  await expect(page.locator("#r")).toHaveText("theme");
});
test("manifest-endswith-index", async ({ page }) => {
  await page.goto("/dist/index.html");
  await expect(page.locator("#r")).toHaveText("root");
});
test("ambiguous-inline-html", async ({ page }) => {
  await page.goto("/dist/ambig.html");
  await expect(page.locator("#r")).toHaveText("ambig");
});
`,
      );
      commitAll(appDir, "init f569 suite");

      const rec = runAction(appDir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `f569 record failed:\n${rec.stdout}\n${rec.stderr}`);
      const graph = new JsonGraphStore().load(NodePath.join(appDir, ".sfci/graph.json"));
      assert.ok(graph);
      const byName = new Map(graph.tests.map((t) => [t.name, t]));

      // Finding 9: globalSetup POST /seed via third-party node_modules helper MUST attach server/seed-logic.mjs!
      const tSeed = byName.get("seed-status");
      assert.ok(tSeed);
      assert.ok(
        tSeed.modules.includes("server/seed-logic.mjs"),
        `globalSetup third-party POST /seed must record server/seed-logic.mjs, got ${JSON.stringify(tSeed.modules)}`,
      );

      // Finding 5: unmapped dist/assets/theme.css MUST fail open (missing-sourcemap), NOT be discharged by src/base.css!
      const tTheme = byName.get("unmapped-theme-css");
      assert.ok(tTheme);
      assert.equal(tTheme.unskippable, true, "unmapped built theme.css must fail open");
      assert.equal(tTheme.unskippableReason, "missing-sourcemap");

      // Finding 6a: dist/index.html must NOT match admin/index.html via endsWith -> fail open!
      const tIdx = byName.get("manifest-endswith-index");
      assert.ok(tIdx);
      assert.equal(tIdx.unskippable, true, "dist/index.html must not match admin/index.html");
      assert.equal(tIdx.unskippableReason, "missing-sourcemap");
      assert.equal(tIdx.assets.includes("admin/index.html"), false);

      // Finding 6b: dist/ambig.html must see inline <script type="module"> in alt.html -> ambiguous -> fail open!
      const tAmbig = byName.get("ambiguous-inline-html");
      assert.ok(tAmbig);
      assert.equal(
        tAmbig.unskippable,
        true,
        `ambiguous inline module HTML must fail open, got assets=${JSON.stringify(tAmbig.assets)}`,
      );
      assert.equal(tAmbig.unskippableReason, "missing-sourcemap");
    } finally {
      NodeFS.rmSync(appDir, { recursive: true, force: true });
    }
  });
});

function allocateFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = NodeHttp.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const addr = s.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      s.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

describe("Playwright hardening: noopener popups and 20-test amortized overhead", {
  skip: installedPwNodeModules === undefined,
}, () => {
  it("records noopener popups without CDP stall and attributes popup JS cleanly", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-noopener-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "public"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "server"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "noopener-app", type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "public/popup.js"),
        "export function popupBanner() { return 'popup-ready'; }\ndocument.getElementById('pop').textContent = popupBanner();\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "public/popup.html"),
        "<!doctype html><html><body><div id='pop'></div><script type='module' src='/public/popup.js'></script></body></html>\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "public/index.html"),
        "<!doctype html><html><body><a id='open' href='/public/popup.html' target='_blank' rel='noopener noreferrer'>Open</a></body></html>\n",
      );
      const port = await allocateFreePort();
      NodeFS.writeFileSync(
        NodePath.join(dir, "server/app.mjs"),
        `import fs from "node:fs";
import http from "node:http";
import path from "node:path";
http.createServer((req, res) => {
  const p = (req.url || "/").split("?")[0];
  if (p === "/health") { res.writeHead(200); return res.end("ok"); }
  const fp = path.resolve(p.replace(/^\\/+/, "") || "public/index.html");
  if (!fs.existsSync(fp) || !fs.statSync(fp).isFile()) { res.writeHead(404); return res.end("404"); }
  const ct = fp.endsWith(".js") ? "application/javascript" : "text/html";
  res.writeHead(200, { "content-type": ct });
  res.end(fs.readFileSync(fp));
}).listen(${port}, "127.0.0.1");
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 1,
  timeout: 15000,
  webServer: {
    command: "node server/app.mjs",
    url: "http://127.0.0.1:${port}/health",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/noopener.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("opens noopener popup without stalling", async ({ context, page }) => {
  await page.goto("/public/index.html");
  const popupPromise = context.waitForEvent("page");
  await page.click("#open");
  const popup = await popupPromise;
  await expect(popup.locator("#pop")).toHaveText("popup-ready");
  await popup.close();
});
`,
      );
      commitAll(dir, "init noopener");
      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "playwright",
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, `noopener record failed:\n${rec.stdout}\n${rec.stderr}`);
      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      assert.ok(graph);
      assert.equal(graph.tests.length, 1);
      const t = graph.tests[0];
      assert.ok(t);
      assert.equal(
        t.unskippable,
        false,
        `noopener test unexpectedly tainted: ${JSON.stringify(t)}`,
      );
      assert.ok(
        t.functions.includes("public/popup.js::popupBanner"),
        `expected popup.js::popupBanner, got ${JSON.stringify(t.functions)}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps TS Playwright amortized 20-test record overhead <= 1.35x on a realistic static-server + minified-sourcemap app", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-overhead20-"));
    const extSrvDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-extsrv-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist/assets"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist/.vite"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\ndist/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "overhead-app", type: "module" }),
      );

      // Generate realistic 500-function source + single-line minified bundle + VLQ sourcemap
      const srcLines = [
        "export function usedFn(x) { return x * 2; }",
        "export function unusedFn(x) { return x + 999; }",
      ];
      for (let i = 0; i < 400; i++) {
        srcLines.push(`export function helper${i}(v) { return v + ${i}; }`);
      }
      srcLines.push("window.__val = usedFn(21);");
      NodeFS.writeFileSync(NodePath.join(dir, "src/app.js"), `${srcLines.join("\n")}\n`);
      NodeFS.writeFileSync(
        NodePath.join(dir, "index.html"),
        '<!doctype html><html><body><div id="out"></div><script type="module" src="/src/app.js"></script></body></html>\n',
      );

      const encVlq = (val: number): string => {
        const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let v = val < 0 ? (-val << 1) | 1 : val << 1;
        let s = "";
        do {
          let d = v & 31;
          v >>>= 5;
          if (v > 0) d |= 32;
          s += b64[d] ?? "";
        } while (v > 0);
        return s;
      };
      const bundleChunks = srcLines.map((line) => line.replace(/^export /, ""));
      const exactSegs: string[] = [];
      let curOffset = 0;
      let lastSegCol = 0;
      let lastOrigLine = 0;
      for (let i = 0; i < bundleChunks.length; i++) {
        exactSegs.push(
          encVlq(curOffset - lastSegCol) + encVlq(0) + encVlq(i - lastOrigLine) + encVlq(0),
        );
        lastSegCol = curOffset;
        lastOrigLine = i;
        curOffset += (bundleChunks[i] ?? "").length;
      }
      const bundleCode = `${bundleChunks.join("")}\n//# sourceMappingURL=app.js.map\n`;
      const mapText = JSON.stringify({
        version: 3,
        sources: ["../../src/app.js"],
        names: [],
        mappings: exactSegs.join(","),
      });
      NodeFS.writeFileSync(NodePath.join(dir, "dist/assets/app.js"), bundleCode);
      NodeFS.writeFileSync(NodePath.join(dir, "dist/assets/app.js.map"), mapText);
      NodeFS.writeFileSync(
        NodePath.join(dir, "dist/index.html"),
        '<!doctype html><html><body><div id="out"></div><input id="note" /><button id="inc">Inc</button>' +
          '<div id="count">0</div><script src="/assets/app.js"></script>' +
          '<script>let c=0;document.getElementById("out").textContent="used:"+window.__val;' +
          'document.getElementById("inc").addEventListener("click",()=>{c+=1;document.getElementById("count").textContent=String(c);});' +
          'fetch("/api/ping").then(r=>r.json()).then(()=>{document.body.dataset.ping="pong";});</script></body></html>\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "dist/.vite/manifest.json"),
        JSON.stringify({
          "index.html": { file: "assets/app.js", src: "index.html", isEntry: true },
        }),
      );

      // External static server (outside repo, mimicking `vite preview`) with ZERO artificial delays
      const extServerPath = NodePath.join(extSrvDir, "preview-server.mjs");
      NodeFS.writeFileSync(
        extServerPath,
        `import fs from "node:fs";
import http from "node:http";
import path from "node:path";
const DIST = path.resolve(process.env.DIST_DIR);
const PORT = Number(process.env.PORT);
http.createServer((req, res) => {
  const p = (req.url || "/").split("?")[0];
  if (p === "/health") { res.writeHead(200); return res.end("ok"); }
  if (p === "/api/ping") {
    res.writeHead(200, { "content-type": "application/json" });
    return res.end('{"ok":true}');
  }
  const rel = p.replace(/^\\/+/, "") || "index.html";
  const fp = path.join(DIST, rel);
  if (!fs.existsSync(fp) || !fs.statSync(fp).isFile()) { res.writeHead(404); return res.end("404"); }
  const ct = rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".map") ? "application/json" : "text/html";
  res.writeHead(200, { "content-type": ct });
  res.end(fs.readFileSync(fp));
}).listen(PORT, "127.0.0.1");
`,
      );

      const port = await allocateFreePort();
      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 1,
  fullyParallel: false,
  webServer: {
    command: "PORT=${port} DIST_DIR=./dist node ${extServerPath.replaceAll("\\", "/")}",
    url: "http://127.0.0.1:${port}/health",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
      );
      // Realistic interactive E2E work (input fill, button clicks, DOM assertions) with ZERO artificial delays
      const specLines = [
        'import { test, expect } from "@playwright/test";',
        "async function runCase(page, n) {",
        '  await page.goto("/index.html?n=" + n);',
        '  await page.waitForFunction(() => document.body.dataset.ping === "pong");',
        '  await expect(page.locator("#out")).toHaveText("used:42");',
        '  const input = page.locator("#note");',
        '  const btn = page.locator("#inc");',
        '  const count = page.locator("#count");',
        "  for (let s = 1; s <= 4; s++) {",
        '    await input.fill("step-" + n + "-" + s);',
        "    await btn.click();",
        "    await expect(count).toHaveText(String(s));",
        "  }",
        "}",
      ];
      for (let i = 1; i <= 20; i++) {
        specLines.push(
          `test("case_${String(i).padStart(2, "0")}", async ({ page }) => { await runCase(page, ${i}); });`,
        );
      }
      NodeFS.writeFileSync(NodePath.join(dir, "e2e/bench20.spec.ts"), `${specLines.join("\n")}\n`);
      commitAll(dir, "init overhead 20");

      const pwBin = NodePath.join(installedPwNodeModules, ".bin/playwright");
      const runRaw = (): number => {
        const t0 = performance.now();
        const res = spawnSync(pwBin, ["test", "--reporter=dot"], {
          cwd: dir,
          encoding: "utf-8",
          timeout: 120_000,
        });
        const dt = performance.now() - t0;
        assert.equal(res.status, 0, `raw playwright failed:\n${res.stdout}\n${res.stderr}`);
        return dt;
      };
      const rawBest = Math.min(runRaw(), runRaw());
      assert.ok(rawBest >= 2_000, `expected >=2000ms raw 20-test baseline, got ${rawBest}ms`);

      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      const runRecord = async (): Promise<number> => {
        const t0 = performance.now();
        await recordPlaywrightGraph(dir, graphPath);
        return performance.now() - t0;
      };
      const recBest = Math.min(await runRecord(), await runRecord());
      const ratio = recBest / rawBest;

      const graph = new JsonGraphStore().load(graphPath);
      assert.ok(graph);
      assert.equal(graph.tests.length, 20);
      for (const t of graph.tests) {
        assert.equal(t.unskippable, false, `${t.name} unexpectedly tainted: ${JSON.stringify(t)}`);
        assert.ok(t.functions.includes("src/app.js::usedFn"), `${t.name} missing usedFn`);
        assert.equal(
          t.functions.includes("src/app.js::unusedFn"),
          false,
          `${t.name} included unusedFn`,
        );
      }
      assert.ok(
        ratio <= 1.35,
        `TS Playwright 20-test amortized record overhead ${ratio.toFixed(2)}x exceeded 1.35x (raw=${rawBest.toFixed(0)}ms, sfci=${recBest.toFixed(0)}ms)`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
      NodeFS.rmSync(extSrvDir, { recursive: true, force: true });
    }
  });

  it("injects __sfci_tid on separate WebSocket server, attributes mapped inline <script> in HTML, and keeps Cache-Control:max-age repeat fetch skippable", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-cdp-domains-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist/assets"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist/.vite"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\ndist/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "cdp-domains-app", type: "module" }),
      );

      // Build minified bundle with external .map, then inline the bundle into HTML with sourceMappingURL
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/inline-fmt.ts"),
        'export function inlineFmt(x: string): string { return "INLINE:" + x; }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/inline-entry.ts"),
        'import { inlineFmt } from "./inline-fmt.ts";\n' +
          'const el = document.getElementById("inline-out");\n' +
          'if (el) el.textContent = inlineFmt("ok");\n',
      );
      const esbuildBin = NodePath.join(installedPwNodeModules, ".bin/esbuild");
      const build = spawnSync(
        esbuildBin,
        [
          "src/inline-entry.ts",
          "--bundle",
          "--minify",
          "--sourcemap=external",
          "--format=iife",
          "--outfile=dist/assets/inline-app.js",
        ],
        { cwd: dir, encoding: "utf-8" },
      );
      assert.equal(build.status, 0, `esbuild failed: ${build.stderr}`);
      const inlineBundle = NodeFS.readFileSync(
        NodePath.join(dir, "dist/assets/inline-app.js"),
        "utf-8",
      ).trim();

      // Separate backend WS module + server 2 (WS) + server 1 (HTTP)
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/ws-reply.mjs"),
        'export function wsReply(msg) { return "WS:" + msg; }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/api-handler.mjs"),
        "export function apiPayload() { return JSON.stringify({ value: 7 }); }\n",
      );
      const httpPort = await allocateFreePort();
      const wsPort = await allocateFreePort();
      NodeFS.writeFileSync(
        NodePath.join(dir, "server-ws.mjs"),
        `import crypto from "node:crypto";
import http from "node:http";
import { wsReply } from "./src/ws-reply.mjs";
const WS_PORT = Number(process.env.WS_PORT);
const srv = http.createServer((req, res) => {
  res.writeHead(200);
  res.end("ws-ok");
});
srv.on("upgrade", (req, socket) => {
  const key = req.headers["sec-websocket-key"] || "";
  const accept = crypto.createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\\r\\n" +
      "Upgrade: websocket\\r\\n" +
      "Connection: Upgrade\\r\\n" +
      "Sec-WebSocket-Accept: " + accept + "\\r\\n\\r\\n"
  );
  socket.on("data", (buf) => {
    if (buf.length < 2) return;
    const opcode = buf[0] & 0x0f;
    if (opcode === 0x8) { socket.end(); return; }
    if (opcode !== 0x1) return;
    const masked = (buf[1] & 0x80) !== 0;
    const len = buf[1] & 0x7f;
    let off = 2;
    const mask = masked ? buf.subarray(off, off + 4) : null;
    if (masked) off += 4;
    const data = Buffer.from(buf.subarray(off, off + len));
    if (mask) for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
    const reply = Buffer.from(wsReply(data.toString("utf-8")), "utf-8");
    const frame = Buffer.concat([Buffer.from([0x81, reply.length]), reply]);
    socket.write(frame);
  });
});
srv.listen(WS_PORT, "127.0.0.1");
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "server-http.mjs"),
        `import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { apiPayload } from "./src/api-handler.mjs";
const PORT = Number(process.env.PORT);
const WS_PORT = Number(process.env.WS_PORT);
const INLINE_CODE = ${JSON.stringify(inlineBundle)};
http.createServer((req, res) => {
  const p = (req.url || "/").split("?")[0];
  if (p === "/health") { res.writeHead(200); return res.end("ok"); }
  if (p === "/ws-page") {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(
      "<!doctype html><body><div id='ws-out'></div><script>" +
      "const ws = new WebSocket('ws://127.0.0.1:" + WS_PORT + "/ws');" +
      "ws.onopen = () => ws.send('hello');" +
      "ws.onmessage = (e) => { document.getElementById('ws-out').textContent = e.data; ws.close(); };" +
      "</script></body>"
    );
  }
  if (p === "/inline-page") {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(
      "<!doctype html><body><div id='inline-out'></div><script>" +
      INLINE_CODE + "\\n//# sourceMappingURL=/assets/inline-app.js.map\\n</script></body>"
    );
  }
  if (p === "/assets/inline-app.js.map") {
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(fs.readFileSync(path.resolve("dist/assets/inline-app.js.map")));
  }
  if (p === "/cache-page") {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end("<!doctype html><body><div id='c-out'>ready</div></body>");
  }
  if (p === "/api/cached") {
    res.writeHead(200, {
      "content-type": "application/json",
      "cache-control": "public, max-age=600",
    });
    return res.end(apiPayload());
  }
  res.writeHead(404);
  res.end("404");
}).listen(PORT, "127.0.0.1");
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 1,
  fullyParallel: false,
  webServer: [
    {
      command: "WS_PORT=${wsPort} node server-ws.mjs",
      url: "http://127.0.0.1:${wsPort}/",
      reuseExistingServer: false,
    },
    {
      command: "PORT=${httpPort} WS_PORT=${wsPort} node server-http.mjs",
      url: "http://127.0.0.1:${httpPort}/health",
      reuseExistingServer: false,
    },
  ],
  use: { baseURL: "http://127.0.0.1:${httpPort}", browserName: "chromium" },
};
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/cdp-domains.spec.ts"),
        `import { test, expect } from "@playwright/test";

test("separate WS server receives __sfci_tid and attributes wsReply", async ({ page }) => {
  await page.goto("/ws-page");
  await expect(page.locator("#ws-out")).toHaveText("WS:hello");
});

test("inlined minified script inside HTML resolves external sourceMappingURL", async ({ page }) => {
  await page.goto("/inline-page");
  await expect(page.locator("#inline-out")).toHaveText("INLINE:ok");
});

test("repeat fetch with Cache-Control max-age=600 stays skippable", async ({ page }) => {
  await page.goto("/cache-page");
  const vals = await page.evaluate(async () => {
    const a = await fetch("/api/cached").then((r) => r.json());
    const b = await fetch("/api/cached").then((r) => r.json());
    return [a.value, b.value];
  });
  expect(vals).toEqual([7, 7]);
});
`,
      );
      commitAll(dir, "init cdp domains regression");

      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      await recordPlaywrightGraph(dir, graphPath);
      const graph = new JsonGraphStore().load(graphPath);
      assert.ok(graph);
      assert.equal(graph.tests.length, 3);
      for (const t of graph.tests) {
        assert.equal(t.unskippable, false, `${t.name} must stay skippable: ${JSON.stringify(t)}`);
      }
      const wsTest = graph.tests.find((t) => t.name.includes("separate WS server"));
      const inlineTest = graph.tests.find((t) => t.name.includes("inlined minified script"));
      const cacheTest = graph.tests.find((t) => t.name.includes("Cache-Control"));
      assert.ok(wsTest && inlineTest && cacheTest);

      assert.ok(
        wsTest.functions.includes("src/ws-reply.mjs::wsReply"),
        `WS test must attribute src/ws-reply.mjs::wsReply, got ${JSON.stringify(wsTest.functions)}`,
      );
      assert.equal(
        inlineTest.functions.includes("src/ws-reply.mjs::wsReply"),
        false,
        "non-WS test must not be smeared with wsReply",
      );
      assert.ok(
        inlineTest.functions.includes("src/inline-fmt.ts::inlineFmt"),
        `inline <script> test must attribute src/inline-fmt.ts::inlineFmt, got ${JSON.stringify(inlineTest.functions)}`,
      );
      assert.ok(
        cacheTest.functions.includes("src/api-handler.mjs::apiPayload"),
        `cached fetch test must attribute apiPayload, got ${JSON.stringify(cacheTest.functions)}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("preserves vite.config.ts env, fs, and taint reads during vite preview resolveConfig while ignoring third-party plugin route scans", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-vite-preview-cfg-"));
    try {
      initGitRepo(dir);
      NodeFS.mkdirSync(NodePath.join(dir, "node_modules"), { recursive: true });
      for (const entry of NodeFS.readdirSync(installedPwNodeModules)) {
        NodeFS.symlinkSync(
          NodePath.join(installedPwNodeModules, entry),
          NodePath.join(dir, "node_modules", entry),
        );
      }
      // Fake third-party plugin inside node_modules scanning src/routes/** during configResolved
      NodeFS.mkdirSync(NodePath.join(dir, "node_modules/fake-route-scanner"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, "node_modules/fake-route-scanner/package.json"),
        JSON.stringify({ name: "fake-route-scanner", type: "module", main: "index.js" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "node_modules/fake-route-scanner/index.js"),
        `import fs from "node:fs";
import path from "node:path";
export function fakeRouteScanner() {
  return {
    name: "fake-route-scanner",
    configResolved(cfg) {
      const routesDir = path.join(cfg.root, "src/routes");
      if (fs.existsSync(routesDir)) {
        for (const f of fs.readdirSync(routesDir)) {
          fs.readFileSync(path.join(routesDir, f), "utf-8");
        }
      }
    },
  };
}
`,
      );

      NodeFS.mkdirSync(NodePath.join(dir, "src/routes"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "content"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\ndist/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "vite-preview-cfg-app", type: "module" }),
      );
      NodeFS.writeFileSync(NodePath.join(dir, "banner.json"), '{"banner":"HELLO-BANNER"}\n');
      NodeFS.writeFileSync(NodePath.join(dir, "content/hello.md"), "# Hello Markdown\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/routes/unused-leaf.ts"),
        "export const LEAF = 'unused';\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/main.ts"),
        'Promise.all([fetch("/api/hello").then(r => r.text()), fetch("/api/banner").then(r => r.text())]).then(([h, b]) => { document.getElementById("out")!.textContent = h + "|" + b; });\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "index.html"),
        '<!doctype html><html><body><div id="out"></div><script type="module" src="/src/main.ts"></script></body></html>\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "vite.config.ts"),
        `import fs from "node:fs";
import path from "node:path";
import { defineConfig } from "vite";
import { fakeRouteScanner } from "fake-route-scanner";

const greeting = process.env.APP_GREETING || "default-hi";
let bannerVal = "";

export default defineConfig({
  build: { sourcemap: true, manifest: true },
  plugins: [
    fakeRouteScanner(),
    {
      name: "repo-config-plugin",
      configResolved(cfg) {
        const bannerRaw = fs.readFileSync(path.join(cfg.root, "banner.json"), "utf-8");
        const mdRaw = fs.readFileSync(path.join(cfg.root, "content/hello.md"), "utf-8");
        bannerVal = JSON.parse(bannerRaw).banner + ":" + mdRaw.trim();
      },
      configurePreviewServer(server) {
        server.middlewares.use((req, res, next) => {
          if (req.url === "/api/hello") {
            res.setHeader("content-type", "text/plain");
            res.end(greeting);
            return;
          }
          if (req.url === "/api/banner") {
            res.setHeader("content-type", "text/plain");
            res.end(bannerVal);
            return;
          }
          next();
        });
      },
    },
  ],
});
`,
      );

      const viteBin = NodePath.join(dir, "node_modules/.bin/vite");
      const buildRes = spawnSync(viteBin, ["build"], { cwd: dir, encoding: "utf-8" });
      assert.equal(buildRes.status, 0, `vite build failed: ${buildRes.stderr}`);

      const port = await allocateFreePort();
      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 1,
  fullyParallel: false,
  webServer: {
    command: "APP_GREETING=hi-from-env ./node_modules/.bin/vite preview --host 127.0.0.1 --port ${port} --strictPort",
    url: "http://127.0.0.1:${port}/",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/preview.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("serves config env and configResolved assets", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#out")).toHaveText("hi-from-env|HELLO-BANNER:# Hello Markdown");
});
`,
      );
      commitAll(dir, "init vite preview config test");

      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      await recordPlaywrightGraph(dir, graphPath);
      const graph = new JsonGraphStore().load(graphPath);
      assert.ok(graph);
      assert.equal(graph.tests.length, 1);
      const t = graph.tests[0];
      assert.ok(t);
      assert.equal(t.unskippable, false, `expected skippable test, got ${JSON.stringify(t)}`);
      assert.ok(
        t.envKeys.includes("APP_GREETING"),
        `expected APP_GREETING in envKeys, got ${JSON.stringify(t.envKeys)}`,
      );
      assert.ok(
        t.assets.includes("banner.json"),
        `expected banner.json in assets, got ${JSON.stringify(t.assets)}`,
      );
      assert.ok(
        t.assets.includes("content/hello.md"),
        `expected content/hello.md in assets, got ${JSON.stringify(t.assets)}`,
      );
      assert.equal(
        t.assets.includes("src/routes/unused-leaf.ts"),
        false,
        `third-party plugin route scan must NOT taint assets: ${JSON.stringify(t.assets)}`,
      );
      assert.equal(
        t.dirReads.includes("src/routes"),
        false,
        `third-party plugin route scan must NOT taint dirReads: ${JSON.stringify(t.dirReads)}`,
      );

      // Repro C: full-env / subprocess taint during vite.config.ts resolveConfig must NOT be dropped!
      NodeFS.writeFileSync(
        NodePath.join(dir, "vite.config.ts"),
        `import { defineConfig } from "vite";
const _keys = Object.keys(process.env);
export default defineConfig({
  build: { sourcemap: true, manifest: true },
  plugins: [
    {
      name: "taint-plugin",
      configurePreviewServer(server) {
        server.middlewares.use((req, res, next) => {
          if (req.url === "/api/hello") { res.end("ok:" + _keys.length); return; }
          if (req.url === "/api/banner") { res.end("b"); return; }
          next();
        });
      },
    },
  ],
});
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/preview.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("tainted resolveConfig marks test unskippable", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#out")).toContainText("ok:");
});
`,
      );
      commitAll(dir, "add full-env taint to vite.config.ts");

      const graphPath2 = NodePath.join(dir, ".sfci/graph2.json");
      await recordPlaywrightGraph(dir, graphPath2);
      const graph2 = new JsonGraphStore().load(graphPath2);
      assert.ok(graph2);
      const t2 = graph2.tests[0];
      assert.ok(t2);
      assert.equal(t2.unskippable, true, "full-env during vite preview resolveConfig must taint");
      assert.equal(t2.unskippableReason, "full-env");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("deduplicates script-<hash>.json by full content hash so equal-length ?tenant=a and ?tenant=b bundles never collide", async () => {
    assert.ok(installedPwNodeModules);
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-script-hash-dedup-"));
    try {
      initGitRepo(dir);
      NodeFS.symlinkSync(installedPwNodeModules, NodePath.join(dir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "dist"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "e2e"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, ".gitignore"),
        "node_modules/\n.sfci/\ntest-results/\ndist/\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "tenant-dedup-app", type: "module" }),
      );

      // Equal-length source modules & bundles for tenant=a and tenant=b
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/tenant-a.ts"),
        'export function runA(): string { return "TENANT-A"; }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/tenant-b.ts"),
        'export function runB(): string { return "TENANT-B"; }\n',
      );
      const codeA =
        'function runA(){return"TENANT-A"}document.getElementById("out").textContent=runA();';
      const codeB =
        'function runB(){return"TENANT-B"}document.getElementById("out").textContent=runB();';
      assert.equal(codeA.length, codeB.length, "bundles must have identical byte length");

      const mapA = JSON.stringify({
        version: 3,
        sources: ["../src/tenant-a.ts"],
        names: [],
        mappings: "AAAA,SAAS",
      });
      const mapB = JSON.stringify({
        version: 3,
        sources: ["../src/tenant-b.ts"],
        names: [],
        mappings: "AAAA,SAAS",
      });

      // Unit check on PlaywrightBrowserTracer shardDir persistence (zero filename collision)
      const tmpShardDir = NodePath.join(dir, ".sfci/tmp-shards");
      const tracer = new PlaywrightBrowserTracer({
        gitRoot: dir,
        role: "worker",
        workerId: "w0",
        shardDir: tmpShardDir,
      });
      const hA = tracer.recordScriptSource(
        "http://127.0.0.1:4100/bundle.js?tenant=a",
        codeA,
        "/a.js.map",
        mapA,
      );
      const hB = tracer.recordScriptSource(
        "http://127.0.0.1:4100/bundle.js?tenant=b",
        codeB,
        "/b.js.map",
        mapB,
      );
      assert.notEqual(hA, hB, "equal-length different-content bundles must get distinct hashes");
      assert.equal(
        hA,
        computeScriptSourceHash("http://127.0.0.1:4100/bundle.js", codeA, "/a.js.map", mapA),
      );
      const scriptFiles = NodeFS.readdirSync(tmpShardDir).filter((f) => f.startsWith("script-"));
      assert.equal(
        scriptFiles.length,
        2,
        `expected 2 script files, got ${JSON.stringify(scriptFiles)}`,
      );
      NodeFS.rmSync(tmpShardDir, { recursive: true, force: true });

      // End-to-end Playwright + Chromium check with /bundle.js?tenant=a vs /bundle.js?tenant=b
      const port = await allocateFreePort();
      NodeFS.writeFileSync(
        NodePath.join(dir, "server.mjs"),
        `import http from "node:http";
const PORT = Number(process.env.PORT);
const CODE_A = ${JSON.stringify(`${codeA}\n//# sourceMappingURL=/bundle-a.js.map\n`)};
const CODE_B = ${JSON.stringify(`${codeB}\n//# sourceMappingURL=/bundle-b.js.map\n`)};
const MAP_A = ${JSON.stringify(mapA)};
const MAP_B = ${JSON.stringify(mapB)};
http.createServer((req, res) => {
  const u = new URL(req.url || "/", "http://127.0.0.1");
  if (u.pathname === "/health") { res.writeHead(200); return res.end("ok"); }
  if (u.pathname === "/page") {
    const t = u.searchParams.get("tenant") || "a";
    res.writeHead(200, { "content-type": "text/html" });
    return res.end("<!doctype html><body><div id='out'></div><script src='/bundle.js?tenant=" + t + "'></script></body>");
  }
  if (u.pathname === "/bundle.js") {
    const t = u.searchParams.get("tenant") || "a";
    res.writeHead(200, { "content-type": "application/javascript" });
    return res.end(t === "b" ? CODE_B : CODE_A);
  }
  if (u.pathname === "/bundle-a.js.map") {
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(MAP_A);
  }
  if (u.pathname === "/bundle-b.js.map") {
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(MAP_B);
  }
  res.writeHead(404);
  res.end("404");
}).listen(PORT, "127.0.0.1");
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "playwright.config.mjs"),
        `export default {
  testDir: "./e2e",
  workers: 1,
  fullyParallel: false,
  webServer: {
    command: "PORT=${port} node server.mjs",
    url: "http://127.0.0.1:${port}/health",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:${port}", browserName: "chromium" },
};
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "e2e/tenants.spec.ts"),
        `import { test, expect } from "@playwright/test";
test("tenant A bundle", async ({ page }) => {
  await page.goto("/page?tenant=a");
  await expect(page.locator("#out")).toHaveText("TENANT-A");
});
test("tenant B bundle", async ({ page }) => {
  await page.goto("/page?tenant=b");
  await expect(page.locator("#out")).toHaveText("TENANT-B");
});
`,
      );
      commitAll(dir, "init tenant dedup e2e");

      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      await recordPlaywrightGraph(dir, graphPath);
      const graph = new JsonGraphStore().load(graphPath);
      assert.ok(graph);
      const tA = graph.tests.find((t) => t.name.includes("tenant A"));
      const tB = graph.tests.find((t) => t.name.includes("tenant B"));
      assert.ok(tA && tB);
      assert.equal(tA.unskippable, false);
      assert.equal(tB.unskippable, false);
      assert.ok(
        tA.modules.includes("src/tenant-a.ts") && !tA.modules.includes("src/tenant-b.ts"),
        `tenant A must map only to src/tenant-a.ts, got ${JSON.stringify(tA.modules)}`,
      );
      assert.ok(
        tB.modules.includes("src/tenant-b.ts") && !tB.modules.includes("src/tenant-a.ts"),
        `tenant B must map only to src/tenant-b.ts, got ${JSON.stringify(tB.modules)}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("merges NDJSON buckets without overwriting and preserves tracer state if appendCompletedTestSync fails", () => {
    const merged = mergeSerializedBuckets(
      {
        scripts: {
          "http://127.0.0.1:3000/a.js": [
            { functionName: "a", ranges: [{ startOffset: 0, endOffset: 5, count: 1 }] },
          ],
        },
        scriptSourcemaps: { "http://127.0.0.1:3000/a.js": "a.js.map" },
        scriptHashes: { "http://127.0.0.1:3000/a.js": "hash-a" },
        assets: ["a.json"],
        dirReads: ["dir-a"],
        envKeys: ["ENV_A"],
        unskippable: true,
        unskippableReason: "subprocess",
        contextsUsed: ["ctx-1"],
        contextMutated: [],
        contextClosed: [],
        storageStateAssets: [],
      },
      {
        scripts: {
          "http://127.0.0.1:3000/b.js": [
            { functionName: "b", ranges: [{ startOffset: 0, endOffset: 5, count: 1 }] },
          ],
        },
        scriptSourcemaps: { "http://127.0.0.1:3000/b.js": "b.js.map" },
        scriptHashes: { "http://127.0.0.1:3000/b.js": "hash-b" },
        assets: ["b.json"],
        dirReads: ["dir-b"],
        envKeys: ["ENV_B"],
        unskippable: false,
        contextsUsed: ["ctx-2"],
        contextMutated: ["ctx-2"],
        contextClosed: ["ctx-1"],
        storageStateAssets: ["auth.json"],
      },
    );
    assert.deepEqual(Object.keys(merged.scripts).sort(), [
      "http://127.0.0.1:3000/a.js",
      "http://127.0.0.1:3000/b.js",
    ]);
    assert.deepEqual(merged.assets, ["a.json", "b.json"]);
    assert.deepEqual(merged.dirReads, ["dir-a", "dir-b"]);
    assert.deepEqual(merged.envKeys, ["ENV_A", "ENV_B"]);
    assert.equal(merged.unskippable, true);
    assert.equal(merged.unskippableReason, "subprocess");
    assert.deepEqual(merged.scriptHashes, {
      "http://127.0.0.1:3000/a.js": "hash-a",
      "http://127.0.0.1:3000/b.js": "hash-b",
    });

    // Write-before-delete check: block shardDir with a regular file so appendFileSync fails
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-append-fail-"));
    try {
      const blockingFile = NodePath.join(dir, "not-a-dir");
      NodeFS.writeFileSync(blockingFile, "block");
      const tracer = new PlaywrightBrowserTracer({
        gitRoot: dir,
        role: "worker",
        workerId: "w0",
      });
      tracer.recordEnvKey("KEEP_ME", "t-w0-0");
      tracer.recordClientRequest("t-w0-0", "r-1", "127.0.0.1", 4000, true);
      tracer.appendCompletedTestSync(blockingFile, "t-w0-0");
      const shard = tracer.serializeShard();
      assert.ok(
        shard.buckets["t-w0-0"]?.envKeys.includes("KEEP_ME"),
        "failed appendCompletedTestSync must preserve in-memory bucket",
      );
      assert.equal(
        shard.clientRequests.length,
        1,
        "failed appendCompletedTestSync must preserve in-memory clientRequests",
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});
