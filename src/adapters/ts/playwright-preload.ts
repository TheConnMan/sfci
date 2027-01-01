/**
 * Node `--import` preload for `@playwright/test` E2E recording.
 *
 * Implements the S1b-proven raw `--remote-debugging-port=0` CDP WebSocket client
 * (browser + page Target.setAutoAttach, merged per-process V8 coverage deltas across
 * popups/OOPIFs/workers, loopback-only Fetch header injection, loopback WS addInitScript
 * with clean ws.url override, APIRequestContext + Node HTTP/fetch patching with redirect
 * stripping, external-origin and non-Chromium fail-open, Service Worker fail-open,
 * setInputFiles/file:// asset hooks, shared BrowserContext closure, globalSetup/beforeAll/
 * worker-fixture closure, per-test HEAD /__sfci_flush, and webServer NODE_OPTIONS swap
 * to node-server-preload.ts).
 */
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeHttp from "node:http";
import * as NodeHttps from "node:https";
import * as NodeModule from "node:module";
import * as NodeNet from "node:net";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import type { ClientRequestRecord, TestTokenMeta } from "../../domain/e2e-merge.ts";
import { isSecretEnvKey } from "../../domain/selector.ts";
import type { UnskippableReason } from "../../domain/types.ts";
import {
  captureRawFs,
  createRepoPathMapper,
  installEnvProxy,
  installNodeFsHooks,
  isObject,
  isRecord,
  type NodeIoHookSink,
  parseHmacTrackedEnvKeys,
  patchMethod,
  patchProtoMethod,
  SecretEnvProvenance,
  wrapCustomPromisify,
} from "../shared/node-io-hooks.ts";

export const SFCI_TEST_ID_HEADER = "x-sfci-test-id";
export const SFCI_REQ_ID_HEADER = "x-sfci-req-id";
export const SFCI_FLUSH_PATH = "/__sfci_flush";

/** Lightweight inline copy of `extractSourceMappingUrl` so preload never imports `oxc-parser`. */
function extractSourceMappingUrl(bundleCode: string): string | undefined {
  const patterns = [
    /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/g,
    /\/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*\//g,
  ];
  let best: { index: number; url: string } | undefined;
  for (const re of patterns) {
    for (const match of bundleCode.matchAll(re)) {
      const url = match[1];
      if (url !== undefined && (best === undefined || (match.index ?? 0) >= best.index)) {
        best = { index: match.index ?? 0, url };
      }
    }
  }
  return best?.url;
}

const LOOPBACK_IPV4_RE = /^127(?:\.\d+){3}$/;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"]);
const NON_NETWORK_SCHEMES = new Set([
  "about",
  "data",
  "blob",
  "javascript",
  "chrome",
  "chrome-extension",
  "devtools",
  "edge",
  "view-source",
]);

const LOOPBACK_FETCH_PATTERNS = [
  { urlPattern: "http://127.0.0.1:*" },
  { urlPattern: "http://localhost:*" },
  { urlPattern: "http://[::1]:*" },
  { urlPattern: "https://127.0.0.1:*" },
  { urlPattern: "https://localhost:*" },
  { urlPattern: "https://[::1]:*" },
];

export const WS_INIT_SCRIPT = `(() => {
  if (window.__sfciWsWrapped) return;
  window.__sfciWsWrapped = true;
  const RealWebSocket = window.WebSocket;
  let seq = 0;
  function isLoopbackHost(host) {
    if (!host) return false;
    const h = String(host).toLowerCase();
    return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]" || /^127(?:\\.\\d+){3}$/.test(h);
  }
  function WrappedWebSocket(url, protocols) {
    let parsed;
    try {
      parsed = new URL(String(url), window.location.href);
    } catch (_err) {
      return protocols !== undefined ? new RealWebSocket(url, protocols) : new RealWebSocket(url);
    }
    const cleanUrl = parsed.toString();
    const tid = window.__sfci_tid;
    if (tid && isLoopbackHost(parsed.hostname)) {
      seq += 1;
      const rid = \`ws-\${tid}-\${seq}\`;
      parsed.searchParams.set("__sfci_tid", String(tid));
      parsed.searchParams.set("__sfci_rid", rid);
    }
    const targetUrl = parsed.toString();
    const ws = protocols !== undefined ? new RealWebSocket(targetUrl, protocols) : new RealWebSocket(targetUrl);
    try {
      Object.defineProperty(ws, "url", { configurable: true, get: () => cleanUrl });
    } catch (_err) {}
    return ws;
  }
  WrappedWebSocket.prototype = RealWebSocket.prototype;
  WrappedWebSocket.CONNECTING = RealWebSocket.CONNECTING;
  WrappedWebSocket.OPEN = RealWebSocket.OPEN;
  WrappedWebSocket.CLOSING = RealWebSocket.CLOSING;
  WrappedWebSocket.CLOSED = RealWebSocket.CLOSED;
  window.WebSocket = WrappedWebSocket;
})();`;

export interface ParsedNetworkUrl {
  scheme: string;
  host: string;
  port: number;
  origin: string;
  pathname: string;
  searchParams: URLSearchParams;
}

/**
 * Strip query strings, hash fragments, and URL credentials from a browser URL
 * before recording or persisting it in worker shards/spans (`origin + pathname`
 * for network URLs; path-only for `file://`).
 */
export function sanitizeBrowserUrl(url: string): string {
  if (!url) return url;
  if (url.startsWith("data:") || url.startsWith("blob:")) return url;
  try {
    const parsed = new URL(url);
    const scheme = parsed.protocol.toLowerCase();
    if (scheme === "http:" || scheme === "https:" || scheme === "ws:" || scheme === "wss:") {
      return `${parsed.origin}${parsed.pathname}`;
    }
    if (scheme === "file:") {
      return `file://${parsed.pathname}`;
    }
  } catch {
    // fallback below
  }
  return url.split(/[?#]/)[0] ?? url;
}

function sanitizeSourceMapRef(ref: string | undefined): string | undefined {
  if (!ref || ref.startsWith("data:")) return ref;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(ref)) return sanitizeBrowserUrl(ref);
  return ref.split(/[?#]/)[0] ?? ref;
}

export function isLoopbackHost(host: string | undefined | null): boolean {
  if (!host) return false;
  let h = host.trim().toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) {
    h = h.slice(1, -1);
    if (h === "::1") return true;
  }
  return LOOPBACK_HOSTS.has(h) || LOOPBACK_IPV4_RE.test(h);
}

export function parseNetworkUrl(url: string | undefined | null): ParsedNetworkUrl | undefined {
  if (!url || typeof url !== "string") return undefined;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return undefined;
  }
  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (!scheme || NON_NETWORK_SCHEMES.has(scheme) || scheme === "file") return undefined;
  if (scheme !== "http" && scheme !== "https" && scheme !== "ws" && scheme !== "wss") {
    return undefined;
  }
  const host = parsed.hostname;
  if (!host) return undefined;
  const port = parsed.port
    ? Number(parsed.port)
    : scheme === "https" || scheme === "wss"
      ? 443
      : 80;
  if (!Number.isFinite(port) || port <= 0) return undefined;
  return {
    scheme,
    host,
    port,
    origin: parsed.origin,
    pathname: parsed.pathname,
    searchParams: parsed.searchParams,
  };
}

/**
 * Split NODE_OPTIONS respecting simple single/double quotes and backslashes so
 * existing user flags (such as --max-old-space-size or user --import entries)
 * are always preserved verbatim.
 */
function tokenizeNodeOptions(raw: string): string[] {
  const tokens: string[] = [];
  let cur = "";
  let quote: "'" | '"' | undefined;
  let started = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i] ?? "";
    if (quote !== undefined) {
      if (ch === quote) {
        quote = undefined;
      } else if (quote === '"' && ch === "\\" && i + 1 < raw.length) {
        i += 1;
        cur += raw[i] ?? "";
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      started = true;
    } else if (ch === "\\" && i + 1 < raw.length) {
      i += 1;
      cur += raw[i] ?? "";
      started = true;
    } else if (/\s/.test(ch)) {
      if (started) {
        tokens.push(cur);
        cur = "";
        started = false;
      }
    } else {
      cur += ch;
      started = true;
    }
  }
  if (started) tokens.push(cur);
  return tokens;
}

function formatNodeOptionToken(token: string): string {
  if (/[\s"'\\]/.test(token)) {
    return `"${token.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
  }
  return token;
}

/**
 * Build a NODE_OPTIONS string that preserves all existing user options, strips any
 * listed sfci preload URLs (both `--import=<url>` and `--import <url>`), and optionally
 * appends `--import <preloadUrl>`.
 */
export function buildPreloadNodeOptions(
  existingNodeOptions: string | undefined,
  preloadUrl: string | undefined,
  stripPreloadUrls: readonly string[] = [],
): string {
  const stripSet = new Set(stripPreloadUrls.filter((u) => u.length > 0));
  if (preloadUrl) stripSet.add(preloadUrl);
  const tokens = existingNodeOptions ? tokenizeNodeOptions(existingNodeOptions) : [];
  const kept: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i] ?? "";
    if (tok === "--import" && i + 1 < tokens.length) {
      const next = tokens[i + 1] ?? "";
      if (stripSet.has(next)) {
        i += 1;
        continue;
      }
    } else if (tok.startsWith("--import=")) {
      const val = tok.slice("--import=".length);
      if (stripSet.has(val)) continue;
    }
    kept.push(tok);
  }
  if (preloadUrl) {
    kept.push("--import", preloadUrl);
  }
  return kept.map(formatNodeOptionToken).join(" ");
}

export function injectRemoteDebuggingArgs(args: readonly string[] | undefined): {
  args: string[];
  explicitPort: number | undefined;
  launchTag: string | undefined;
} {
  const cleaned: string[] = [];
  let explicitPort: number | undefined;
  let hasAddr = false;
  for (const rawArg of args ?? []) {
    const s = String(rawArg);
    if (s.startsWith("--remote-debugging-port=")) {
      const val = Number(s.slice("--remote-debugging-port=".length).trim());
      if (Number.isFinite(val) && val > 0) {
        explicitPort = val;
        cleaned.push(s);
      }
      continue;
    }
    if (s.startsWith("--remote-debugging-address=")) {
      hasAddr = true;
    }
    cleaned.push(s);
  }
  let launchTag: string | undefined;
  if (explicitPort === undefined) {
    cleaned.push("--remote-debugging-port=0");
    launchTag = `--sfci-launch-id=${process.pid}-${NodeCrypto.randomBytes(6).toString("hex")}`;
    cleaned.push(launchTag);
  }
  if (!hasAddr) {
    cleaned.push("--remote-debugging-address=127.0.0.1");
  }
  return { args: cleaned, explicitPort, launchTag };
}

export function canonicalPlaywrightTestId(
  relFile: string,
  projectName: string | undefined,
  titlePathWithoutFile: readonly string[],
): { id: string; file: string; name: string } {
  const normFile = relFile.replaceAll("\\", "/");
  const fullTitle = titlePathWithoutFile.filter((p) => p.length > 0).join(" > ") || "<test>";
  const proj = projectName?.trim() ?? "";
  if (proj.length > 0) {
    return {
      id: `${normFile}::[${proj}]::${fullTitle}`,
      file: normFile,
      name: `[${proj}] ${fullTitle}`,
    };
  }
  return {
    id: `${normFile}::${fullTitle}`,
    file: normFile,
    name: fullTitle,
  };
}

// ---------------------------------------------------------------------------
// Zero-Dependency RFC 6455 Raw WebSocket Client (over raw node:net.connect)
// ---------------------------------------------------------------------------

const RAW_NET_CONNECT = NodeNet.connect.bind(NodeNet);
const RAW_HTTP_REQUEST = NodeHttp.request.bind(NodeHttp);
const RAW_HTTPS_REQUEST = NodeHttps.request.bind(NodeHttps);

export class RawWebSocket {
  private readonly socket: NodeNet.Socket;
  private buffer: Buffer = Buffer.alloc(0);
  private fragments: Buffer[] = [];
  private closed = false;
  private readonly onMessage: (text: string) => void;
  private readonly onClose: () => void;

  private constructor(
    socket: NodeNet.Socket,
    initialTail: Buffer,
    onMessage: (text: string) => void,
    onClose: () => void,
  ) {
    this.socket = socket;
    this.onMessage = onMessage;
    this.onClose = onClose;
    this.socket.on("data", (chunk: Buffer) => {
      this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
      this.drainFrames();
    });
    this.socket.on("close", () => this.markClosed());
    this.socket.on("error", () => this.markClosed());
    if (initialTail.length > 0) {
      this.buffer = initialTail;
      queueMicrotask(() => this.drainFrames());
    }
  }

  static connect(
    wsUrl: string,
    onMessage: (text: string) => void,
    onClose: () => void,
    timeoutMs = 10_000,
  ): Promise<RawWebSocket> {
    const parsed = new URL(wsUrl);
    const host = parsed.hostname || "127.0.0.1";
    const port = parsed.port ? Number(parsed.port) : parsed.protocol === "wss:" ? 443 : 80;
    const path = `${parsed.pathname || "/"}${parsed.search || ""}`;
    const wsKey = NodeCrypto.randomBytes(16).toString("base64");
    const expectedAccept = NodeCrypto.createHash("sha1")
      .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");

    return new Promise((resolve, reject) => {
      let settled = false;
      const socket = RAW_NET_CONNECT({ host, port });
      socket.setNoDelay(true);

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        socket.destroy();
        reject(new Error(`WebSocket handshake timed out for ${wsUrl}`));
      }, timeoutMs);

      const fail = (err: Error): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        reject(err);
      };

      let headerBuf: Buffer = Buffer.alloc(0);

      const onData = (chunk: Buffer): void => {
        headerBuf = headerBuf.length === 0 ? chunk : Buffer.concat([headerBuf, chunk]);
        const sepIdx = headerBuf.indexOf("\r\n\r\n");
        if (sepIdx === -1) return;
        const headerText = headerBuf.subarray(0, sepIdx).toString("latin1");
        const tail = headerBuf.subarray(sepIdx + 4);
        socket.off("data", onData);
        socket.off("error", onError);
        socket.off("close", onEarlyClose);

        const lines = headerText.split("\r\n");
        const statusLine = lines[0] ?? "";
        if (!statusLine.includes("101")) {
          fail(new Error(`WebSocket handshake failed: ${statusLine}`));
          return;
        }
        let gotAccept = "";
        for (let i = 1; i < lines.length; i++) {
          const line = lines[i] ?? "";
          const colon = line.indexOf(":");
          if (colon > 0) {
            const k = line.slice(0, colon).trim().toLowerCase();
            if (k === "sec-websocket-accept") {
              gotAccept = line.slice(colon + 1).trim();
            }
          }
        }
        if (gotAccept && gotAccept !== expectedAccept) {
          fail(new Error("WebSocket Sec-WebSocket-Accept mismatch"));
          return;
        }
        settled = true;
        clearTimeout(timer);
        resolve(new RawWebSocket(socket, tail, onMessage, onClose));
      };

      const onError = (err: Error): void => fail(err);
      const onEarlyClose = (): void => fail(new Error("WebSocket closed during handshake"));

      socket.on("data", onData);
      socket.on("error", onError);
      socket.on("close", onEarlyClose);
      socket.on("connect", () => {
        const req =
          `GET ${path} HTTP/1.1\r\n` +
          `Host: ${host}:${port}\r\n` +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Key: ${wsKey}\r\n` +
          "Sec-WebSocket-Version: 13\r\n\r\n";
        socket.write(req, "ascii");
      });
    });
  }

  sendText(text: string): Promise<void> {
    if (this.closed) return Promise.reject(new Error("WebSocket is closed"));
    return this.writeFrame(0x1, Buffer.from(text, "utf-8"));
  }

  private writeFrame(opcode: number, payload: Buffer): Promise<void> {
    if (this.closed || this.socket.destroyed) {
      return Promise.reject(new Error("WebSocket is closed"));
    }
    const len = payload.length;
    let headerLen = 2;
    if (len >= 126 && len < 65536) headerLen = 4;
    else if (len >= 65536) headerLen = 10;

    const frame = Buffer.allocUnsafe(headerLen + 4 + len);
    frame[0] = 0x80 | (opcode & 0x0f);
    if (len < 126) {
      frame[1] = 0x80 | len;
    } else if (len < 65536) {
      frame[1] = 0x80 | 126;
      frame.writeUInt16BE(len, 2);
    } else {
      frame[1] = 0x80 | 127;
      const hi = Math.floor(len / 0x100000000);
      const lo = len >>> 0;
      frame.writeUInt32BE(hi, 2);
      frame.writeUInt32BE(lo, 6);
    }
    const m0 = (Math.random() * 256) | 0;
    const m1 = (Math.random() * 256) | 0;
    const m2 = (Math.random() * 256) | 0;
    const m3 = (Math.random() * 256) | 0;
    frame[headerLen] = m0;
    frame[headerLen + 1] = m1;
    frame[headerLen + 2] = m2;
    frame[headerLen + 3] = m3;
    const dataOffset = headerLen + 4;
    const maskBytes = [m0, m1, m2, m3];
    for (let i = 0; i < len; i++) {
      frame[dataOffset + i] = (payload[i] ?? 0) ^ (maskBytes[i & 3] ?? 0);
    }

    try {
      this.socket.write(frame);
      return Promise.resolve();
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private drainFrames(): void {
    while (!this.closed && this.buffer.length >= 2) {
      const b0 = this.buffer[0] ?? 0;
      const b1 = this.buffer[1] ?? 0;
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let length = b1 & 0x7f;
      let offset = 2;

      if (length === 126) {
        if (this.buffer.length < 4) return;
        length = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (this.buffer.length < 10) return;
        const hi = this.buffer.readUInt32BE(2);
        const lo = this.buffer.readUInt32BE(6);
        length = hi * 0x100000000 + lo;
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (this.buffer.length < offset + maskLen + length) return;

      const maskKey = masked ? this.buffer.subarray(offset, offset + 4) : undefined;
      const payloadStart = offset + maskLen;
      let payload = this.buffer.subarray(payloadStart, payloadStart + length);
      this.buffer = this.buffer.subarray(payloadStart + length);

      if (maskKey) {
        const unmasked = Buffer.allocUnsafe(payload.length);
        for (let i = 0; i < payload.length; i++) {
          unmasked[i] = (payload[i] ?? 0) ^ (maskKey[i & 3] ?? 0);
        }
        payload = unmasked;
      }

      if (opcode === 0x8) {
        this.markClosed();
        this.socket.end();
        return;
      }
      if (opcode === 0x9) {
        void this.writeFrame(0xa, payload).catch(() => undefined);
        continue;
      }
      if (opcode === 0xa) {
        continue;
      }
      if (opcode === 0x0 || opcode === 0x1 || opcode === 0x2) {
        this.fragments.push(Buffer.from(payload));
        if (fin) {
          const full =
            this.fragments.length === 1
              ? (this.fragments[0] ?? Buffer.alloc(0))
              : Buffer.concat(this.fragments);
          this.fragments = [];
          this.onMessage(full.toString("utf-8"));
        }
      }
    }
  }

  private markClosed(): void {
    if (this.closed) return;
    this.closed = true;
    this.onClose();
  }

  async close(): Promise<void> {
    if (this.closed) return;
    try {
      await this.writeFrame(0x8, Buffer.alloc(0));
    } catch {
      // ignore close write errors
    }
    this.markClosed();
    try {
      this.socket.destroy();
    } catch {
      // ignore
    }
  }
}

// ---------------------------------------------------------------------------
// Raw Loopback HTTP Helpers (Never Recorded as User Client Requests)
// ---------------------------------------------------------------------------

function rawLoopbackGetText(urlStr: string, timeoutMs = 2000): Promise<string | undefined> {
  const parsed = parseNetworkUrl(urlStr);
  if (!parsed || !isLoopbackHost(parsed.host)) return Promise.resolve(undefined);
  if (parsed.scheme !== "http" && parsed.scheme !== "https") return Promise.resolve(undefined);
  const reqFn = parsed.scheme === "https" ? RAW_HTTPS_REQUEST : RAW_HTTP_REQUEST;
  const url = new URL(urlStr);
  return new Promise((resolve) => {
    let done = false;
    const finish = (val: string | undefined): void => {
      if (done) return;
      done = true;
      resolve(val);
    };
    const internalNonce = process.env["SFCI_INTERNAL_NONCE"];
    const req = reqFn(
      {
        hostname: url.hostname === "localhost" ? "127.0.0.1" : url.hostname,
        port: parsed.port,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        ...(internalNonce ? { headers: { "X-SFCI-Internal": internalNonce } } : {}),
        timeout: timeoutMs,
      },
      (res) => {
        if ((res.statusCode ?? 0) < 200 || (res.statusCode ?? 0) >= 300) {
          res.resume();
          finish(undefined);
          return;
        }
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => finish(Buffer.concat(chunks).toString("utf-8")));
        res.on("error", () => finish(undefined));
      },
    );
    req.on("timeout", () => {
      req.destroy();
      finish(undefined);
    });
    req.on("error", () => finish(undefined));
    req.end();
  });
}

const LOOPBACK_KEEPALIVE_AGENT = new NodeHttp.Agent({ keepAlive: true, maxSockets: 4 });

function rawLoopbackHead(
  host: string,
  port: number,
  path: string,
  timeoutMs = 2000,
): Promise<boolean> {
  const tryHost = (targetHost: string): Promise<boolean> =>
    new Promise((resolve) => {
      let done = false;
      const finish = (ok: boolean): void => {
        if (done) return;
        done = true;
        resolve(ok);
      };
      const req = RAW_HTTP_REQUEST(
        {
          hostname: targetHost,
          port,
          path,
          method: "HEAD",
          agent: LOOPBACK_KEEPALIVE_AGENT,
          timeout: timeoutMs,
        },
        (res) => {
          res.resume();
          res.on("end", () => finish(true));
          res.on("error", () => finish(false));
        },
      );
      req.on("timeout", () => {
        req.destroy();
        finish(false);
      });
      req.on("error", () => finish(false));
      req.end();
    });

  if (host.trim().toLowerCase() === "localhost") {
    return tryHost("127.0.0.1").then((ok) => (ok ? true : tryHost("::1")));
  }
  return tryHost(host);
}

// ---------------------------------------------------------------------------
// DevToolsActivePort Discovery (--remote-debugging-port=0, Race-Free)
// ---------------------------------------------------------------------------

function readDevToolsActivePort(
  filePath: string,
  readFileSync: typeof NodeFS.readFileSync,
): { wsUrl: string; port: number } | undefined {
  try {
    const lines = readFileSync(filePath, "utf-8")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    const portStr = lines[0];
    const wsPath = lines[1];
    if (!portStr || !wsPath || !/^\d+$/.test(portStr) || !wsPath.startsWith("/")) return undefined;
    const port = Number(portStr);
    if (!Number.isFinite(port) || port <= 0) return undefined;
    return { wsUrl: `ws://127.0.0.1:${port}${wsPath}`, port };
  } catch {
    return undefined;
  }
}

function findUserDataDirByLaunchTag(
  launchTag: string,
  readdirSync: typeof NodeFS.readdirSync,
  readFileSync: typeof NodeFS.readFileSync,
): string | undefined {
  let entries: string[];
  try {
    entries = readdirSync("/proc");
  } catch {
    return undefined;
  }
  for (const entry of entries) {
    if (!/^\d+$/.test(entry)) continue;
    let raw: Buffer;
    try {
      raw = readFileSync(`/proc/${entry}/cmdline`);
    } catch {
      continue;
    }
    if (!raw.includes(launchTag) || raw.includes("--type=")) continue;
    const text = raw.toString("utf-8");
    const match = /--user-data-dir=([^\0\s]+)/.exec(text);
    if (match?.[1]) return match[1];
  }
  return undefined;
}

function snapshotDevToolsActivePortFiles(readdirSync: typeof NodeFS.readdirSync): Set<string> {
  const out = new Set<string>();
  const tmpDir = NodeOS.tmpdir();
  let entries: string[];
  try {
    entries = readdirSync(tmpDir);
  } catch {
    return out;
  }
  for (const name of entries) {
    if (name.startsWith("playwright_chromiumdev_profile-")) {
      out.add(NodePath.join(tmpDir, name, "DevToolsActivePort"));
    }
  }
  return out;
}

async function discoverCdpWsUrl(options: {
  explicitPort?: number | undefined;
  launchTag?: string | undefined;
  userDataDir?: string | undefined;
  preFiles?: ReadonlySet<string> | undefined;
  readdirSync: typeof NodeFS.readdirSync;
  readFileSync: typeof NodeFS.readFileSync;
  timeoutMs?: number | undefined;
}): Promise<{ wsUrl: string; port: number }> {
  const deadline = Date.now() + (options.timeoutMs ?? 10_000);
  if (options.explicitPort !== undefined && options.explicitPort > 0) {
    const port = options.explicitPort;
    while (Date.now() < deadline) {
      const text = await rawLoopbackGetText(`http://127.0.0.1:${port}/json/version`, 1000);
      if (text) {
        try {
          const data: unknown = JSON.parse(text);
          if (
            isRecord(data) &&
            typeof data["webSocketDebuggerUrl"] === "string" &&
            data["webSocketDebuggerUrl"].startsWith("ws://")
          ) {
            return { wsUrl: data["webSocketDebuggerUrl"], port };
          }
        } catch {
          // retry
        }
      }
      await new Promise((r) => setTimeout(r, 40));
    }
    throw new Error(`Timed out waiting for Chromium CDP on port ${port}`);
  }

  while (Date.now() < deadline) {
    if (options.userDataDir) {
      const found = readDevToolsActivePort(
        NodePath.join(options.userDataDir, "DevToolsActivePort"),
        options.readFileSync,
      );
      if (found) return found;
    }
    if (options.launchTag) {
      const udd = findUserDataDirByLaunchTag(
        options.launchTag,
        options.readdirSync,
        options.readFileSync,
      );
      if (udd) {
        const found = readDevToolsActivePort(
          NodePath.join(udd, "DevToolsActivePort"),
          options.readFileSync,
        );
        if (found) return found;
      }
    }
    if (options.preFiles && (!options.launchTag || !NodeFS.existsSync("/proc"))) {
      const curFiles = snapshotDevToolsActivePortFiles(options.readdirSync);
      for (const cand of curFiles) {
        if (options.preFiles.has(cand)) continue;
        const found = readDevToolsActivePort(cand, options.readFileSync);
        if (found) return found;
      }
    }
    await new Promise((r) => setTimeout(r, 5));
  }
  throw new Error(
    "Timed out discovering Chromium DevToolsActivePort for --remote-debugging-port=0",
  );
}

// ---------------------------------------------------------------------------
// Recorded Shard Payload Schema
// ---------------------------------------------------------------------------

export interface V8ExecutedFunctionEntry {
  functionName: string;
  ranges: Array<{
    startOffset: number;
    endOffset: number;
    count: number;
    afterHole?: boolean | undefined;
  }>;
}

export interface CapturedScriptSource {
  code: string;
  sourceMapUrl?: string | undefined;
  sourceMapText?: string | undefined;
}

export interface SerializedBrowserBucket {
  scripts: Record<string, V8ExecutedFunctionEntry[]>;
  scriptSourcemaps: Record<string, string>;
  scriptHashes?: Record<string, string> | undefined;
  nodeModules?: string[] | undefined;
  webUrls?: string[] | undefined;
  assets: string[];
  dirReads: string[];
  envKeys: string[];
  unskippable: boolean;
  unskippableReason?: UnskippableReason | undefined;
  contextsUsed: string[];
  contextMutated: string[];
  contextClosed: string[];
  storageStateAssets: string[];
}

export interface SerializedPlaywrightTestMeta {
  token: string;
  id: string;
  file: string;
  name: string;
  projectName?: string | undefined;
  durationMs: number;
  workerId: string;
  order: number;
  startedAtMs: number;
  endedAtMs: number;
  status?: string | undefined;
}

export interface PlaywrightWorkerShard {
  pid: number;
  role: "main" | "worker";
  workerId: string;
  tests: SerializedPlaywrightTestMeta[];
  tokenMap: Record<string, TestTokenMeta>;
  buckets: Record<string, SerializedBrowserBucket>;
  clientRequests: ClientRequestRecord[];
  scriptSources: Record<string, CapturedScriptSource>;
  scriptSourcesByHash?: Record<string, CapturedScriptSource> | undefined;
  moduleImportGraph?: Record<string, string[]> | undefined;
  projectDependencies?: Record<string, string[]> | undefined;
  projectStorageStates?: Record<string, string[]> | undefined;
  viteDevOrigins?: string[] | undefined;
  globalSetup?: string | undefined;
}

const SCRIPT_HASH_MARKER = "#sfci-h=";

export function stripScriptHashKey(key: string): string {
  const idx = key.indexOf(SCRIPT_HASH_MARKER);
  return idx >= 0 ? key.slice(0, idx) : key;
}

export function extractScriptHashFromKey(key: string): string | undefined {
  const idx = key.indexOf(SCRIPT_HASH_MARKER);
  if (idx < 0) return undefined;
  const h = key.slice(idx + SCRIPT_HASH_MARKER.length);
  return h.length > 0 ? h : undefined;
}

function sanitizeScriptKey(rawKey: string): string {
  const hash = extractScriptHashFromKey(rawKey);
  const base = sanitizeBrowserUrl(stripScriptHashKey(rawKey));
  return hash ? `${base}${SCRIPT_HASH_MARKER}${hash}` : base;
}

export function computeScriptSourceHash(
  sanitizedUrl: string,
  source: string,
  sourceMapUrl?: string,
  sourceMapText?: string,
): string {
  const h = NodeCrypto.createHash("sha256")
    .update(sanitizedUrl, "utf-8")
    .update("\0", "utf-8")
    .update(source, "utf-8")
    .update("\0", "utf-8")
    .update(sourceMapUrl ?? "", "utf-8");
  if (sourceMapText !== undefined) {
    h.update("\0", "utf-8").update(sourceMapText, "utf-8");
  }
  return h.digest("hex").slice(0, 24);
}

// ---------------------------------------------------------------------------
// Raw CDP Client (Browser + Page Target.setAutoAttach & V8 Coverage)
// ---------------------------------------------------------------------------

export interface CdpOwner {
  getActiveToken(): string | undefined;
  nextReqId(): string;
  isInternalPort(port: number): boolean;
  markActiveUnskippable(reason: UnskippableReason, token?: string): void;
  recordFileAsset(rawPath: string, token?: string): void;
  recordNetworkWebUrl?(url: string, token?: string): void;
  recordViteDevOrigin?(origin: string): void;
  isViteDevOrigin?(origin: string): boolean;
  recordContactedServer(host: string, port: number): void;
  recordClientRequest(
    testToken: string,
    reqId: string,
    host: string,
    port: number,
    finished: boolean,
  ): ClientRequestRecord;
  mergeCoverageIntoBucket(
    token: string,
    scripts: Map<string, V8ExecutedFunctionEntry[]>,
    sourcemaps: Map<string, string>,
    scriptHashes?: Map<string, string>,
  ): void;
  hasScriptSource(url: string): boolean;
  recordScriptSource(
    url: string,
    code: string,
    sourceMapUrl?: string,
    sourceMapText?: string,
  ): unknown;
}

interface SessionInfo {
  type: string;
  url: string;
  targetId: string;
  profiled: boolean;
  sawLocalScript: boolean;
  flushedOnce: boolean;
}

function isValidSourceMapJson(text: string): boolean {
  try {
    const parsed: unknown = JSON.parse(text);
    return (
      isRecord(parsed) &&
      (typeof parsed["mappings"] === "string" || Array.isArray(parsed["sections"]))
    );
  } catch {
    return false;
  }
}

export function isViteDevInternalPath(pathname: string): boolean {
  if (
    pathname.startsWith("/@vite/") ||
    pathname.startsWith("/@react-refresh") ||
    pathname.startsWith("/@id/") ||
    pathname.startsWith("/node_modules/") ||
    pathname.includes("/.vite/deps/")
  ) {
    return true;
  }
  if (pathname.startsWith("/@fs/")) {
    const fsPath = pathname.slice("/@fs".length).replaceAll("\\", "/");
    if (fsPath.split("/").includes("node_modules")) return true;
  }
  return false;
}

export function isViteClientScriptCode(code: string): boolean {
  return (
    code.includes("createHotContext") &&
    (code.includes("updateStyle") ||
      code.includes("@vite/env") ||
      code.includes("vite:beforeUpdate") ||
      code.includes("__vite__"))
  );
}

function isLocalUserScriptUrl(
  url: string,
  isProvenViteOrigin: (origin: string) => boolean,
  hasSourceMap: boolean,
): boolean {
  if (!url || url === "about:blank") return false;
  if (url.startsWith("file://")) return true;
  const p = parseNetworkUrl(url);
  if (!p || !isLoopbackHost(p.host)) return false;
  if (!hasSourceMap && isProvenViteOrigin(p.origin) && isViteDevInternalPath(p.pathname)) {
    return false;
  }
  return true;
}

/**
 * Flatten raw V8 precise coverage ranges for a single script snapshot using
 * V8's nested-interval semantics (the narrowest enclosing range governs each
 * offset). Zero-count child blocks and zero-count nested functions are
 * subtracted from enclosing positive-count script/wrapper ranges so unexecuted
 * functions are never attributed as executed.
 */
export function flattenV8ExecutedRanges(
  fnEntries: readonly V8ExecutedFunctionEntry[],
): V8ExecutedFunctionEntry[] {
  interface RawInterval {
    start: number;
    end: number;
    len: number;
    count: number;
    functionName: string;
    afterHole: boolean;
  }

  const dedup = new Map<string, RawInterval>();
  let anyPositive = false;
  for (const fn of fnEntries) {
    const name = fn.functionName;
    for (const r of fn.ranges) {
      if (r.startOffset < 0 || r.endOffset <= r.startOffset) continue;
      if (r.count > 0) anyPositive = true;
      const key = `${r.startOffset}:${r.endOffset}`;
      const prev = dedup.get(key);
      if (!prev) {
        dedup.set(key, {
          start: r.startOffset,
          end: r.endOffset,
          len: r.endOffset - r.startOffset,
          count: r.count,
          functionName: name,
          afterHole: r.afterHole === true,
        });
      } else {
        if (r.count > prev.count) prev.count = r.count;
        if (prev.functionName === "" && name !== "") prev.functionName = name;
        if (r.afterHole !== true) prev.afterHole = false;
      }
    }
  }
  if (!anyPositive) return [];

  const intervals = [...dedup.values()];
  // Fast path: if no zero-count range exists and only 1 interval exists, return directly.
  const hasZero = intervals.some((iv) => iv.count <= 0);
  if (!hasZero && intervals.length === 1) {
    const only = intervals[0];
    if (!only) return [];
    return [
      {
        functionName: only.functionName,
        ranges: [
          {
            startOffset: only.start,
            endOffset: only.end,
            count: only.count,
            ...(only.afterHole ? { afterHole: true } : {}),
          },
        ],
      },
    ];
  }

  const coordSet = new Set<number>();
  const startsByPos = new Map<number, RawInterval[]>();
  const endsByPos = new Map<number, RawInterval[]>();
  for (const iv of intervals) {
    coordSet.add(iv.start);
    coordSet.add(iv.end);
    let sList = startsByPos.get(iv.start);
    if (!sList) {
      sList = [];
      startsByPos.set(iv.start, sList);
    }
    sList.push(iv);
    let eList = endsByPos.get(iv.end);
    if (!eList) {
      eList = [];
      endsByPos.set(iv.end, eList);
    }
    eList.push(iv);
  }
  const coords = [...coordSet].sort((a, b) => a - b);

  const active: RawInterval[] = [];
  const emittedByName = new Map<
    string,
    Array<{
      startOffset: number;
      endOffset: number;
      count: number;
      afterHole?: boolean | undefined;
    }>
  >();

  for (let i = 0; i + 1 < coords.length; i++) {
    const pos = coords[i] ?? 0;
    const nextPos = coords[i + 1] ?? pos;

    const ending = endsByPos.get(pos);
    if (ending) {
      for (const iv of ending) {
        const idx = active.indexOf(iv);
        if (idx >= 0) active.splice(idx, 1);
      }
    }
    const starting = startsByPos.get(pos);
    if (starting) {
      for (const iv of starting) active.push(iv);
    }

    if (active.length === 0 || nextPos <= pos) continue;

    // Narrowest enclosing interval governs [pos, nextPos).
    let best = active[0];
    for (let j = 1; j < active.length; j++) {
      const cand = active[j];
      if (!cand || !best) continue;
      if (
        cand.len < best.len ||
        (cand.len === best.len && cand.count > best.count) ||
        (cand.len === best.len &&
          cand.count === best.count &&
          cand.functionName !== "" &&
          best.functionName === "")
      ) {
        best = cand;
      }
    }
    if (!best || best.count <= 0) continue;

    const afterHole = best.afterHole || pos > best.start;
    let ranges = emittedByName.get(best.functionName);
    if (!ranges) {
      ranges = [];
      emittedByName.set(best.functionName, ranges);
    }
    const last = ranges[ranges.length - 1];
    if (last && last.endOffset === pos && last.count === best.count) {
      last.endOffset = nextPos;
    } else {
      ranges.push({
        startOffset: pos,
        endOffset: nextPos,
        count: best.count,
        ...(afterHole ? { afterHole: true } : {}),
      });
    }
  }

  const out: V8ExecutedFunctionEntry[] = [];
  for (const [functionName, ranges] of emittedByName.entries()) {
    if (ranges.length > 0) out.push({ functionName, ranges });
  }
  return out;
}

export class RawCdpClient {
  readonly wsUrl: string;
  private readonly owner: CdpOwner;
  private ws: RawWebSocket | undefined;
  private nextId = 0;
  private readonly pending = new Map<
    number,
    {
      resolve: (res: Record<string, unknown>) => void;
      reject: (err: Error) => void;
      method: string;
      timer: NodeJS.Timeout;
    }
  >();
  private readonly sessions = new Map<string, SessionInfo>();
  private readonly pendingSetups = new Set<Promise<void>>();
  private readonly pendingViteProbes = new Set<Promise<void>>();
  private flushChain: Promise<void> = Promise.resolve();
  private readonly scriptUrls = new Map<string, string>();
  private readonly scriptSourcemaps = new Map<string, string>();
  private readonly scriptV8Hashes = new Map<string, string>();
  private readonly fetchedContentHashBySig = new Map<string, string>();
  private readonly responseMetaByRawUrl = new Map<
    string,
    { sid: string; requestId: string; sourceMapHeader?: string | undefined }
  >();
  private readonly documentUrls = new Set<string>();
  private readonly networkIdToReq = new Map<string, ClientRequestRecord>();
  private readonly docScriptIds = new Map<string, string>();
  private readonly debuggerEnabledSids = new Set<string>();
  private closed = false;

  constructor(wsUrl: string, owner: CdpOwner) {
    this.wsUrl = wsUrl;
    this.owner = owner;
  }

  async start(): Promise<void> {
    this.ws = await RawWebSocket.connect(
      this.wsUrl,
      (text) => this.handleMessage(text),
      () => this.handleClose(),
      10_000,
    );
    await this.tryRpc("Fetch.enable", { patterns: LOOPBACK_FETCH_PATTERNS });
    await this.rpc("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });
  }

  sendFireAndForget(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): void {
    if (!this.ws || this.closed) return;
    this.nextId += 1;
    const payload: Record<string, unknown> = { id: this.nextId, method, params };
    if (sessionId) payload["sessionId"] = sessionId;
    void this.ws.sendText(JSON.stringify(payload)).catch(() => undefined);
  }

  rpc(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
    timeoutMs = 10_000,
  ): Promise<Record<string, unknown>> {
    if (!this.ws || this.closed) {
      return Promise.reject(new Error("CDP WebSocket not connected"));
    }
    this.nextId += 1;
    const id = this.nextId;
    const payload: Record<string, unknown> = { id, method, params };
    if (sessionId) payload["sessionId"] = sessionId;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, method, timer });
      this.ws?.sendText(JSON.stringify(payload)).catch((err: unknown) => {
        const entry = this.pending.get(id);
        if (entry) {
          clearTimeout(entry.timer);
          this.pending.delete(id);
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    });
  }

  async tryRpc(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
    timeoutMs = 8_000,
  ): Promise<Record<string, unknown> | undefined> {
    try {
      return await this.rpc(method, params, sessionId, timeoutMs);
    } catch {
      return undefined;
    }
  }

  private handleClose(): void {
    this.closed = true;
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error("CDP connection closed"));
      this.pending.delete(id);
    }
  }

  private handleMessage(raw: string): void {
    let msg: unknown;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (!isRecord(msg)) return;

    const idVal = msg["id"];
    if (typeof idVal === "number") {
      const entry = this.pending.get(idVal);
      if (!entry) return;
      clearTimeout(entry.timer);
      this.pending.delete(idVal);
      if (msg["error"] !== undefined) {
        entry.reject(new Error(`${entry.method}: ${JSON.stringify(msg["error"])}`));
      } else {
        entry.resolve(isRecord(msg["result"]) ? msg["result"] : {});
      }
      return;
    }

    const method = typeof msg["method"] === "string" ? msg["method"] : "";
    const params = isRecord(msg["params"]) ? msg["params"] : {};
    const sid = typeof msg["sessionId"] === "string" ? msg["sessionId"] : undefined;

    if (method === "Target.attachedToTarget") {
      const childSid = typeof params["sessionId"] === "string" ? params["sessionId"] : "";
      const ti = isRecord(params["targetInfo"]) ? params["targetInfo"] : {};
      if (childSid) {
        this.sessions.set(childSid, {
          type: typeof ti["type"] === "string" ? ti["type"] : "",
          url: typeof ti["url"] === "string" ? ti["url"] : "",
          targetId: typeof ti["targetId"] === "string" ? ti["targetId"] : "",
          profiled: false,
          sawLocalScript: false,
          flushedOnce: false,
        });
        const setupPromise = this.setupSession(childSid, ti).finally(() => {
          this.pendingSetups.delete(setupPromise);
        });
        this.pendingSetups.add(setupPromise);
      }
    } else if (method === "Target.detachedFromTarget") {
      const childSid = typeof params["sessionId"] === "string" ? params["sessionId"] : "";
      if (childSid) {
        const detached = this.sessions.get(childSid);
        this.sessions.delete(childSid);
        this.debuggerEnabledSids.delete(childSid);
        if (
          detached?.sawLocalScript &&
          !detached.flushedOnce &&
          (detached.type === "page" ||
            detached.type === "iframe" ||
            detached.type === "worker" ||
            detached.type === "shared_worker")
        ) {
          this.owner.markActiveUnskippable("unprofiled-target");
        }
      }
    } else if (method === "Debugger.scriptParsed") {
      const scriptId = typeof params["scriptId"] === "string" ? params["scriptId"] : "";
      const url = typeof params["url"] === "string" ? params["url"] : "";
      const smap = typeof params["sourceMapURL"] === "string" ? params["sourceMapURL"] : "";
      const v8Hash = typeof params["hash"] === "string" ? params["hash"] : "";
      if (sid && scriptId) {
        const key = `${sid}\0${scriptId}`;
        if (url) this.scriptUrls.set(key, url);
        if (smap) this.scriptSourcemaps.set(key, smap);
        if (v8Hash) this.scriptV8Hashes.set(key, v8Hash);
        const cleanUrl = url ? sanitizeBrowserUrl(url) : "";
        const parsedScript = parseNetworkUrl(url);
        if (
          parsedScript &&
          isLoopbackHost(parsedScript.host) &&
          parsedScript.pathname === "/@vite/client" &&
          !this.owner.isViteDevOrigin?.(parsedScript.origin)
        ) {
          const probe = this.probeViteClientScript(sid, scriptId, parsedScript.origin).finally(
            () => {
              this.pendingViteProbes.delete(probe);
            },
          );
          this.pendingViteProbes.add(probe);
        }
        const sess = this.sessions.get(sid);
        if (
          sess &&
          isLocalUserScriptUrl(
            url,
            (origin) => this.owner.isViteDevOrigin?.(origin) === true,
            Boolean(smap),
          ) &&
          !(this.documentUrls.has(cleanUrl) && !smap)
        ) {
          sess.sawLocalScript = true;
          if (sess.type === "worker" || sess.type === "shared_worker") {
            void this.fetchAndCacheScriptSource(sid, scriptId, url, smap || undefined);
          }
        }
      }
    } else if (method === "Fetch.requestPaused") {
      void this.handleFetchPaused(sid, params);
    } else if (method === "Network.requestWillBeSent") {
      this.handleNetworkRequest(params);
    } else if (method === "Network.responseReceived") {
      this.handleNetworkResponse(sid, params);
    } else if (method === "Network.webSocketCreated") {
      this.handleWsCreated(params);
    } else if (method === "Network.loadingFinished" || method === "Network.loadingFailed") {
      const netId = typeof params["requestId"] === "string" ? params["requestId"] : "";
      if (netId) {
        const rec = this.networkIdToReq.get(netId);
        if (rec) {
          this.networkIdToReq.delete(netId);
          rec.finished = true;
          rec.endedAtMs = Date.now();
        }
      }
    }
  }

  private async setupSession(sid: string, targetInfo: Record<string, unknown>): Promise<void> {
    const tType = typeof targetInfo["type"] === "string" ? targetInfo["type"] : "";
    let resumed: Promise<unknown> | undefined;
    try {
      if (tType === "service_worker") {
        this.owner.markActiveUnskippable("unprofiled-target");
        return;
      }

      // Flush existing sessions before starting coverage on a new target so same-process
      // popups sharing the V8 isolate do not wipe uncollected opener deltas.
      const activeTok = this.owner.getActiveToken();
      if (activeTok && this.sessions.size > 1) {
        const flushed = await this.flushCoverage(sid);
        if (flushed.scripts.size > 0 || flushed.sourcemaps.size > 0) {
          this.owner.mergeCoverageIntoBucket(
            activeTok,
            flushed.scripts,
            flushed.sourcemaps,
            flushed.scriptHashes,
          );
        }
      }

      // Chromium answers nothing on a paused `noopener` popup until it is resumed, so never
      // await a reply before sending `Runtime.runIfWaitingForDebugger`: CDP executes commands
      // on one session in send order, keeping coverage, Debugger.scriptParsed, Page init scripts,
      // and cache-disabling ahead of page scripts without stalling popups.
      const isPageLike = tType === "page" || tType === "iframe";
      this.debuggerEnabledSids.add(sid);
      const enabledCalls: Array<Promise<unknown>> = [
        this.tryRpc("Profiler.enable", {}, sid),
        this.tryRpc("Debugger.enable", {}, sid),
        this.tryRpc("Debugger.setSkipAllPauses", { skip: true }, sid),
        this.tryRpc("Network.enable", {}, sid),
      ];
      if (isPageLike) {
        enabledCalls.push(this.tryRpc("Page.enable", {}, sid));
      }
      const enabled = Promise.all(enabledCalls);

      const batch2: Array<Promise<unknown>> = [
        this.tryRpc("Profiler.startPreciseCoverage", { callCount: true, detailed: true }, sid),
        this.tryRpc("Network.setCacheDisabled", { cacheDisabled: true }, sid),
        this.tryRpc(
          "Target.setAutoAttach",
          { autoAttach: true, waitForDebuggerOnStart: true, flatten: true },
          sid,
        ),
      ];

      if (isPageLike) {
        const curTok = this.owner.getActiveToken();
        const targetUrl = typeof targetInfo["url"] === "string" ? targetInfo["url"] : "";
        const isBlank = !targetUrl || targetUrl === "about:blank";
        batch2.push(
          this.tryRpc(
            "Page.addScriptToEvaluateOnNewDocument",
            { source: WS_INIT_SCRIPT },
            sid,
            2_000,
          ),
        );
        if (curTok) {
          batch2.push(this.installTokenOnSession(sid, curTok, isBlank));
        }
      }

      resumed = this.tryRpc("Runtime.runIfWaitingForDebugger", {}, sid);
      await enabled;
      const results = await Promise.all(batch2);
      const covRes = results[0];
      const info = this.sessions.get(sid);
      if (covRes !== undefined && info) {
        info.profiled = true;
      } else if (
        tType === "page" ||
        tType === "iframe" ||
        tType === "worker" ||
        tType === "shared_worker"
      ) {
        this.owner.markActiveUnskippable("unprofiled-target");
      }
    } finally {
      await (resumed ?? this.tryRpc("Runtime.runIfWaitingForDebugger", {}, sid));
    }
  }

  private async installTokenOnSession(
    sid: string,
    token: string | undefined,
    skipEvaluate = false,
  ): Promise<void> {
    const expr = `window.__sfci_tid = ${JSON.stringify(token ?? null)};`;
    const prevId = this.docScriptIds.get(sid);
    if (prevId) this.docScriptIds.delete(sid);

    const tasks: Array<Promise<Record<string, unknown> | undefined>> = [];
    if (prevId) {
      tasks.push(
        this.tryRpc("Page.removeScriptToEvaluateOnNewDocument", { identifier: prevId }, sid, 2_000),
      );
    }
    let addIdx = -1;
    if (token) {
      addIdx = tasks.length;
      tasks.push(
        this.tryRpc("Page.addScriptToEvaluateOnNewDocument", { source: expr }, sid, 2_000),
      );
    }
    if (!skipEvaluate) {
      tasks.push(this.tryRpc("Runtime.evaluate", { expression: expr }, sid, 2_000));
    }
    const results = await Promise.all(tasks);
    if (addIdx >= 0) {
      const addRes = results[addIdx];
      if (addRes && typeof addRes["identifier"] === "string") {
        this.docScriptIds.set(sid, addRes["identifier"]);
      }
    }
  }

  private async handleFetchPaused(
    sid: string | undefined,
    params: Record<string, unknown>,
  ): Promise<void> {
    const fetchReqId = typeof params["requestId"] === "string" ? params["requestId"] : "";
    if (!fetchReqId) return;
    const req = isRecord(params["request"]) ? params["request"] : {};
    const url = typeof req["url"] === "string" ? req["url"] : "";
    const method = (typeof req["method"] === "string" ? req["method"] : "GET").toUpperCase();
    const rawHeaders = isRecord(req["headers"]) ? req["headers"] : {};

    const parsed = parseNetworkUrl(url);
    if (!parsed || !isLoopbackHost(parsed.host)) {
      if (parsed) this.owner.markActiveUnskippable("external-socket");
      this.sendFireAndForget("Fetch.continueRequest", { requestId: fetchReqId }, sid);
      return;
    }

    if (
      method === "OPTIONS" ||
      parsed.pathname === SFCI_FLUSH_PATH ||
      this.owner.isInternalPort(parsed.port)
    ) {
      this.sendFireAndForget("Fetch.continueRequest", { requestId: fetchReqId }, sid);
      return;
    }

    const headersList: Array<{ name: string; value: string }> = [];
    let hasTid = false;
    let hasRid = false;
    for (const [k, v] of Object.entries(rawHeaders)) {
      const kl = k.toLowerCase();
      if (kl === SFCI_TEST_ID_HEADER) hasTid = true;
      else if (kl === SFCI_REQ_ID_HEADER) hasRid = true;
      headersList.push({ name: k, value: String(v) });
    }

    if (hasRid) {
      this.sendFireAndForget("Fetch.continueRequest", { requestId: fetchReqId }, sid);
      return;
    }

    const token = this.owner.getActiveToken();
    if (token) {
      const netId = typeof params["networkId"] === "string" ? params["networkId"] : "";
      const existing = netId ? this.networkIdToReq.get(netId) : undefined;
      if (existing) {
        if (!hasTid) {
          headersList.push({ name: "X-SFCI-Test-Id", value: existing.testToken });
        }
        headersList.push({ name: "X-SFCI-Req-Id", value: existing.reqId });
      } else {
        const rid = this.owner.nextReqId();
        if (!hasTid) headersList.push({ name: "X-SFCI-Test-Id", value: token });
        headersList.push({ name: "X-SFCI-Req-Id", value: rid });
        const rec = this.owner.recordClientRequest(token, rid, parsed.host, parsed.port, !netId);
        if (netId) this.networkIdToReq.set(netId, rec);
      }
    }

    this.sendFireAndForget(
      "Fetch.continueRequest",
      { requestId: fetchReqId, headers: headersList },
      sid,
    );
  }

  private handleNetworkRequest(params: Record<string, unknown>): void {
    const req = isRecord(params["request"]) ? params["request"] : {};
    const url = typeof req["url"] === "string" ? req["url"] : "";
    if (!url) return;
    if (url.startsWith("file://")) {
      this.owner.recordFileAsset(url);
      return;
    }
    const parsed = parseNetworkUrl(url);
    if (!parsed) return;
    if (!isLoopbackHost(parsed.host)) {
      this.owner.markActiveUnskippable("external-socket");
    } else if (!this.owner.isInternalPort(parsed.port)) {
      this.owner.recordContactedServer(parsed.host, parsed.port);
    }
  }

  private handleNetworkResponse(sid: string | undefined, params: Record<string, unknown>): void {
    const netId = typeof params["requestId"] === "string" ? params["requestId"] : "";
    const resType = typeof params["type"] === "string" ? params["type"] : "";
    const resp = isRecord(params["response"]) ? params["response"] : {};
    const url = typeof resp["url"] === "string" ? resp["url"] : "";
    const status = typeof resp["status"] === "number" ? resp["status"] : 200;
    // A non-redirect response means no further redirect hop can reuse this reqId; the
    // server's own `server_request.completed` flag remains authoritative for handler completion
    // (including SSE/streaming responses and mid-handler crashes). This avoids false
    // `incomplete-server-trace` when a test closes the page right after navigation commit
    // before Chromium emits `Network.loadingFinished`.
    if (netId && (status < 300 || status >= 400)) {
      const rec = this.networkIdToReq.get(netId);
      if (rec) {
        this.networkIdToReq.delete(netId);
        rec.finished = true;
        rec.endedAtMs = Date.now();
      }
    }
    const mime = (typeof resp["mimeType"] === "string" ? resp["mimeType"] : "").toLowerCase();
    const isDoc = resType === "Document" || mime.startsWith("text/html");
    const isCss = resType === "Stylesheet" || mime.startsWith("text/css");
    const isScript =
      resType === "Script" ||
      mime.includes("javascript") ||
      mime.includes("ecmascript") ||
      /\.[cm]?[jt]sx?(?:[?#]|$)/i.test(url);
    const cleanUrl = url ? sanitizeBrowserUrl(url) : "";
    if (cleanUrl && isDoc) {
      this.documentUrls.add(cleanUrl);
    }
    if (cleanUrl && isScript && sid && netId && status >= 200 && status < 400) {
      let sourceMapHeader: string | undefined;
      const respHdrs = resp["headers"];
      if (isRecord(respHdrs)) {
        for (const [hk, hv] of Object.entries(respHdrs)) {
          const low = hk.toLowerCase();
          if ((low === "sourcemap" || low === "x-sourcemap") && typeof hv === "string" && hv) {
            sourceMapHeader = hv.trim();
            break;
          }
        }
      }
      this.responseMetaByRawUrl.set(url, {
        sid,
        requestId: netId,
        ...(sourceMapHeader !== undefined ? { sourceMapHeader } : {}),
      });
      const parsedScript = parseNetworkUrl(url);
      if (
        parsedScript &&
        isLoopbackHost(parsedScript.host) &&
        parsedScript.pathname === "/@vite/client" &&
        !this.owner.isViteDevOrigin?.(parsedScript.origin)
      ) {
        const probe = this.probeViteClientResponse(sid, netId, parsedScript.origin).finally(() => {
          this.pendingViteProbes.delete(probe);
        });
        this.pendingViteProbes.add(probe);
      }
      const sess = this.sessions.get(sid);
      if (
        sess &&
        isLocalUserScriptUrl(
          url,
          (origin) => this.owner.isViteDevOrigin?.(origin) === true,
          Boolean(sourceMapHeader),
        )
      ) {
        sess.sawLocalScript = true;
      }
    }
    if (cleanUrl && status >= 200 && status < 400 && (isDoc || isCss)) {
      const parsed = parseNetworkUrl(url);
      const isProvenViteInternal =
        parsed !== undefined &&
        this.owner.isViteDevOrigin?.(parsed.origin) === true &&
        isViteDevInternalPath(parsed.pathname);
      if (
        parsed &&
        isLoopbackHost(parsed.host) &&
        !this.owner.isInternalPort(parsed.port) &&
        !isProvenViteInternal
      ) {
        this.owner.recordNetworkWebUrl?.(cleanUrl);
      }
    }
  }

  private handleWsCreated(params: Record<string, unknown>): void {
    const url = typeof params["url"] === "string" ? params["url"] : "";
    const parsed = parseNetworkUrl(url);
    if (!parsed) return;
    if (!isLoopbackHost(parsed.host)) {
      this.owner.markActiveUnskippable("external-socket");
    } else if (!this.owner.isInternalPort(parsed.port)) {
      this.owner.recordContactedServer(parsed.host, parsed.port);
      const tid = parsed.searchParams.get("__sfci_tid");
      const rid = parsed.searchParams.get("__sfci_rid");
      if (tid && rid) {
        this.owner.recordClientRequest(tid, rid, parsed.host, parsed.port, true);
      }
    }
  }

  hasPageSessions(): boolean {
    for (const info of this.sessions.values()) {
      if (info.type === "page" || info.type === "iframe") return true;
    }
    return false;
  }

  hasProfiledSessions(): boolean {
    if (this.pendingSetups.size > 0) return true;
    for (const info of this.sessions.values()) {
      if (info.profiled) return true;
    }
    return false;
  }

  private async probeViteClientScript(
    sid: string,
    scriptId: string,
    origin: string,
  ): Promise<void> {
    const srcRes = await this.tryRpc("Debugger.getScriptSource", { scriptId }, sid, 2_000);
    const code =
      srcRes && typeof srcRes["scriptSource"] === "string" ? srcRes["scriptSource"] : undefined;
    if (code && isViteClientScriptCode(code)) {
      this.owner.recordViteDevOrigin?.(origin);
    }
  }

  private async probeViteClientResponse(
    sid: string,
    requestId: string,
    origin: string,
  ): Promise<void> {
    const bodyRes = await this.tryRpc("Network.getResponseBody", { requestId }, sid, 2_000);
    const body =
      bodyRes && typeof bodyRes["body"] === "string"
        ? bodyRes["base64Encoded"] === true
          ? Buffer.from(bodyRes["body"], "base64").toString("utf-8")
          : bodyRes["body"]
        : undefined;
    if (body && isViteClientScriptCode(body)) {
      this.owner.recordViteDevOrigin?.(origin);
    }
  }

  private async fetchAndCacheScriptSource(
    sid: string,
    scriptId: string,
    url: string,
    smap: string | undefined,
  ): Promise<string | undefined> {
    const cleanUrl = sanitizeBrowserUrl(url);
    const key = `${sid}\0${scriptId}`;
    const v8Hash = this.scriptV8Hashes.get(key) ?? "";
    const respMeta = this.responseMetaByRawUrl.get(url);
    const effectiveSmap = smap ?? respMeta?.sourceMapHeader;
    const cleanHintMap = sanitizeSourceMapRef(effectiveSmap);
    const sig = v8Hash ? `${cleanUrl}\0${v8Hash}\0${cleanHintMap ?? ""}` : undefined;
    if (sig) {
      const cachedHash = this.fetchedContentHashBySig.get(sig);
      if (cachedHash !== undefined) return cachedHash;
    }

    let code: string | undefined;
    const isInlineDocumentScript = this.documentUrls.has(cleanUrl);

    if (scriptId) {
      if (!this.debuggerEnabledSids.has(sid)) {
        this.debuggerEnabledSids.add(sid);
        await this.tryRpc("Debugger.enable", {}, sid, 2_000);
        await this.tryRpc("Debugger.setSkipAllPauses", { skip: true }, sid, 2_000);
      }
      const srcRes = await this.tryRpc("Debugger.getScriptSource", { scriptId }, sid, 3_000);
      code =
        srcRes && typeof srcRes["scriptSource"] === "string" ? srcRes["scriptSource"] : undefined;
    }
    if (code === undefined && !isInlineDocumentScript && respMeta) {
      const bodyRes = await this.tryRpc(
        "Network.getResponseBody",
        { requestId: respMeta.requestId },
        respMeta.sid,
        3_000,
      );
      if (bodyRes && typeof bodyRes["body"] === "string") {
        code =
          bodyRes["base64Encoded"] === true
            ? Buffer.from(bodyRes["body"], "base64").toString("utf-8")
            : bodyRes["body"];
      }
    }
    if (code === undefined && url.startsWith("file://")) {
      try {
        code = NodeFS.readFileSync(NodeURL.fileURLToPath(url), "utf-8");
      } catch {
        // ignore unreadable file:// script
      }
    }
    if (code === undefined && !isInlineDocumentScript && !url.startsWith("file://")) {
      code = await rawLoopbackGetText(url, 2_000);
    }
    if (code === undefined) return undefined;

    const parsedScript = parseNetworkUrl(url);
    if (
      parsedScript &&
      isLoopbackHost(parsedScript.host) &&
      parsedScript.pathname === "/@vite/client" &&
      isViteClientScriptCode(code)
    ) {
      this.owner.recordViteDevOrigin?.(parsedScript.origin);
    }
    const mapRef = effectiveSmap || extractSourceMappingUrl(code);
    let mapText: string | undefined;
    if (mapRef && !mapRef.startsWith("data:") && !url.startsWith("file://")) {
      try {
        const resolvedMapUrl = new URL(mapRef, url).href;
        const p = parseNetworkUrl(resolvedMapUrl);
        if (p && isLoopbackHost(p.host)) {
          const rawMap = await rawLoopbackGetText(resolvedMapUrl, 2_000);
          if (rawMap !== undefined && isValidSourceMapJson(rawMap)) {
            mapText = rawMap;
          }
        }
      } catch {
        // ignore unresolvable map URL; runner falls back to disk or missing-sourcemap
      }
    }
    const recorded = this.owner.recordScriptSource(
      cleanUrl,
      code,
      sanitizeSourceMapRef(mapRef),
      mapText,
    );
    const contentHash = typeof recorded === "string" && recorded.length > 0 ? recorded : undefined;
    if (sig && contentHash !== undefined) {
      this.fetchedContentHashBySig.set(sig, contentHash);
    }
    return contentHash;
  }

  async setActiveTokenOnPages(token: string | undefined): Promise<void> {
    const tasks: Array<Promise<unknown>> = [];
    for (const [sid, info] of this.sessions.entries()) {
      if (info.type === "page" || info.type === "iframe") {
        tasks.push(this.installTokenOnSession(sid, token));
      }
    }
    await Promise.all(tasks);
  }

  async flushCoverage(excludeSid?: string): Promise<{
    scripts: Map<string, V8ExecutedFunctionEntry[]>;
    sourcemaps: Map<string, string>;
    scriptHashes: Map<string, string>;
  }> {
    let result: {
      scripts: Map<string, V8ExecutedFunctionEntry[]>;
      sourcemaps: Map<string, string>;
      scriptHashes: Map<string, string>;
    } = { scripts: new Map(), sourcemaps: new Map(), scriptHashes: new Map() };
    const run = async (): Promise<void> => {
      result = await this.flushCoverageUnlocked(excludeSid);
    };
    const next = this.flushChain.then(run, run);
    this.flushChain = next.catch(() => undefined);
    await next;
    return result;
  }

  private async flushCoverageUnlocked(excludeSid?: string): Promise<{
    scripts: Map<string, V8ExecutedFunctionEntry[]>;
    sourcemaps: Map<string, string>;
    scriptHashes: Map<string, string>;
  }> {
    const mergedScripts = new Map<string, V8ExecutedFunctionEntry[]>();
    const sourcemaps = new Map<string, string>();
    const scriptHashes = new Map<string, string>();
    // When called outside setupSession (excludeSid === undefined), wait for any in-flight
    // Target.attachedToTarget setup so newly attached targets are never skipped silently.
    if (excludeSid === undefined && this.pendingSetups.size > 0) {
      await Promise.allSettled([...this.pendingSetups]);
    }
    if (excludeSid === undefined && this.pendingViteProbes.size > 0) {
      await Promise.allSettled([...this.pendingViteProbes]);
    }
    const targets: Array<{ sid: string; info: SessionInfo }> = [];
    for (const [sid, info] of this.sessions.entries()) {
      if (excludeSid !== undefined && sid === excludeSid) continue;
      if (info.profiled) targets.push({ sid, info });
    }
    if (targets.length === 0) return { scripts: mergedScripts, sourcemaps, scriptHashes };

    const results = await Promise.all(
      targets.map(({ sid }) => this.tryRpc("Profiler.takePreciseCoverage", {}, sid, 5_000)),
    );

    interface ExecutedScriptItem {
      cleanUrl: string;
      cleanSmap: string | undefined;
      executedFuncs: V8ExecutedFunctionEntry[];
      fetchKey?: string | undefined;
      contentHash?: string | undefined;
    }
    const executedItems: ExecutedScriptItem[] = [];
    const pendingFetchesByKey = new Map<string, Promise<string | undefined>>();

    for (let i = 0; i < targets.length; i++) {
      const target = targets[i];
      if (!target) continue;
      const { sid, info } = target;
      const res = results[i];
      if (!res) {
        if (this.sessions.has(sid) || info.sawLocalScript || !info.flushedOnce) {
          this.owner.markActiveUnskippable("unprofiled-target");
        }
        continue;
      }
      info.flushedOnce = true;
      const scriptList = Array.isArray(res["result"]) ? res["result"] : [];
      for (const script of scriptList) {
        if (!isRecord(script)) continue;
        const scriptId = typeof script["scriptId"] === "string" ? script["scriptId"] : "";
        const key = `${sid}\0${scriptId}`;
        const url =
          (typeof script["url"] === "string" && script["url"]) || this.scriptUrls.get(key) || "";
        if (!url) continue;
        const cleanUrl = sanitizeBrowserUrl(url);
        const smap =
          this.scriptSourcemaps.get(key) ?? this.responseMetaByRawUrl.get(url)?.sourceMapHeader;
        const cleanSmap = sanitizeSourceMapRef(smap);
        // Inline <script> blocks inside HTML documents are produced by the already-traced
        // server route/template (or file:// HTML asset), not standalone JS bundles, UNLESS
        // they declare a sourceMappingURL (captured via Debugger.scriptParsed).
        if (this.documentUrls.has(cleanUrl) && !smap) continue;

        const funcs = Array.isArray(script["functions"]) ? script["functions"] : [];
        const rawEntries: V8ExecutedFunctionEntry[] = [];
        for (const fn of funcs) {
          if (!isRecord(fn) || !Array.isArray(fn["ranges"])) continue;
          const allRanges: Array<{ startOffset: number; endOffset: number; count: number }> = [];
          for (const r of fn["ranges"]) {
            if (!isRecord(r)) continue;
            const count = typeof r["count"] === "number" ? r["count"] : 0;
            const startOffset = typeof r["startOffset"] === "number" ? r["startOffset"] : -1;
            const endOffset = typeof r["endOffset"] === "number" ? r["endOffset"] : -1;
            if (startOffset >= 0 && endOffset > startOffset) {
              allRanges.push({ startOffset, endOffset, count });
            }
          }
          if (allRanges.length > 0) {
            rawEntries.push({
              functionName: typeof fn["functionName"] === "string" ? fn["functionName"] : "",
              ranges: allRanges,
            });
          }
        }
        const executedFuncs = flattenV8ExecutedRanges(rawEntries);
        if (executedFuncs.length > 0) {
          const item: ExecutedScriptItem = {
            cleanUrl,
            cleanSmap,
            executedFuncs,
          };
          const isLocalScript =
            url.startsWith("file://") ||
            (() => {
              const p = parseNetworkUrl(url);
              return p !== undefined && isLoopbackHost(p.host);
            })();
          if (isLocalScript && scriptId) {
            const v8Hash = this.scriptV8Hashes.get(key) ?? "";
            const sig = v8Hash ? `${cleanUrl}\0${v8Hash}\0${cleanSmap ?? ""}` : undefined;
            const cachedHash = sig ? this.fetchedContentHashBySig.get(sig) : undefined;
            if (cachedHash !== undefined) {
              item.contentHash = cachedHash;
            } else {
              const fetchKey = sig ?? `${sid}\0${scriptId}`;
              item.fetchKey = fetchKey;
              if (!pendingFetchesByKey.has(fetchKey)) {
                pendingFetchesByKey.set(
                  fetchKey,
                  this.fetchAndCacheScriptSource(sid, scriptId, url, smap),
                );
              }
            }
          }
          executedItems.push(item);
        }
      }
    }

    const resolvedHashes = new Map<string, string | undefined>();
    if (pendingFetchesByKey.size > 0) {
      const entries = [...pendingFetchesByKey.entries()];
      const hashes = await Promise.all(entries.map(([, p]) => p));
      for (let i = 0; i < entries.length; i++) {
        const entry = entries[i];
        if (entry) resolvedHashes.set(entry[0], hashes[i]);
      }
    }

    for (const item of executedItems) {
      const contentHash =
        item.contentHash ?? (item.fetchKey ? resolvedHashes.get(item.fetchKey) : undefined);
      let scriptKey = item.cleanUrl;
      if (contentHash) {
        const existingHash = scriptHashes.get(item.cleanUrl);
        if (existingHash !== undefined && existingHash !== contentHash) {
          scriptKey = `${item.cleanUrl}${SCRIPT_HASH_MARKER}${contentHash}`;
        }
        scriptHashes.set(scriptKey, contentHash);
      }
      const list = mergedScripts.get(scriptKey);
      if (list) list.push(...item.executedFuncs);
      else mergedScripts.set(scriptKey, [...item.executedFuncs]);
      if (item.cleanSmap) sourcemaps.set(scriptKey, item.cleanSmap);
    }

    return { scripts: mergedScripts, sourcemaps, scriptHashes };
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.ws) {
      const ws = this.ws;
      this.ws = undefined;
      await ws.close();
    }
  }
}

// ---------------------------------------------------------------------------
// Playwright Browser & Request Tracer Orchestrator
// ---------------------------------------------------------------------------

interface InternalBucket {
  scripts: Map<string, V8ExecutedFunctionEntry[]>;
  scriptSourcemaps: Map<string, string>;
  scriptHashes: Map<string, string>;
  nodeModules: Set<string>;
  webUrls: Set<string>;
  assets: Set<string>;
  dirReads: Set<string>;
  envKeys: Set<string>;
  unskippable: boolean;
  unskippableReason: UnskippableReason | undefined;
  contextsUsed: Set<string>;
  contextMutated: Set<string>;
  contextClosed: Set<string>;
  storageStateAssets: Set<string>;
}

function createInternalBucket(): InternalBucket {
  return {
    scripts: new Map(),
    scriptSourcemaps: new Map(),
    scriptHashes: new Map(),
    nodeModules: new Set(),
    webUrls: new Set(),
    assets: new Set(),
    dirReads: new Set(),
    envKeys: new Set(),
    unskippable: false,
    unskippableReason: undefined,
    contextsUsed: new Set(),
    contextMutated: new Set(),
    contextClosed: new Set(),
    storageStateAssets: new Set(),
  };
}

function markInternalBucketUnskippable(bucket: InternalBucket, reason: UnskippableReason): void {
  bucket.unskippable = true;
  if (bucket.unskippableReason === undefined) bucket.unskippableReason = reason;
}

function extractInputFilePaths(files: unknown): string[] {
  if (files === undefined || files === null) return [];
  const items = Array.isArray(files) ? files : [files];
  const out: string[] = [];
  for (const item of items) {
    if (typeof item === "string" && item.length > 0) {
      out.push(item);
    }
  }
  return out;
}

function normalizeHeaderEntries(headers: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  if (headers instanceof Headers) {
    headers.forEach((v, k) => {
      out[k] = v;
    });
    return out;
  }
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair) && typeof pair[0] === "string" && pair[1] !== undefined) {
        out[pair[0]] = String(pair[1]);
      }
    }
    return out;
  }
  if (isRecord(headers)) {
    for (const [k, v] of Object.entries(headers)) {
      if (v !== undefined) out[k] = String(v);
    }
  }
  return out;
}

function stripSfciHeadersFromRecord(headers: Record<string, string>): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const low = k.toLowerCase();
    if (low === SFCI_TEST_ID_HEADER || low === SFCI_REQ_ID_HEADER) continue;
    clean[k] = v;
  }
  return clean;
}

export class PlaywrightBrowserTracer implements CdpOwner {
  readonly gitRoot: string;
  readonly role: "main" | "worker";
  readonly workerId: string;
  private readonly rawFs = captureRawFs();
  private readonly mapper;

  private activeTestToken: string | undefined;
  private activeHookToken: string | undefined;
  private readonly defaultSetupToken: string;
  private reqSeq = 0;
  private ctxSeq = 0;
  private testOrder = 0;
  private inInternalHttp = false;

  private readonly buckets = new Map<string, InternalBucket>();
  private readonly testMetas: SerializedPlaywrightTestMeta[] = [];
  private readonly tokenMap: Record<string, TestTokenMeta> = {};
  private readonly clientRequests: ClientRequestRecord[] = [];
  private readonly contactedServers = new Map<string, { host: string; port: number }>();
  private readonly scriptSources = new Map<string, CapturedScriptSource>();
  private readonly scriptSourcesByHash = new Map<string, CapturedScriptSource>();
  private readonly viteDevOrigins = new Set<string>();
  private readonly internalPorts = new Set<number>();

  private readonly cdpClients: RawCdpClient[] = [];
  private readonly browserToCdp = new WeakMap<object, RawCdpClient>();
  private readonly contextIds = new WeakMap<object, string>();
  private readonly browserOpenContexts = new WeakMap<object, Set<string>>();
  private readonly nonChromiumBrowsers = new WeakSet<object>();
  private readonly nonChromiumContexts = new WeakSet<object>();
  private readonly nonChromiumContextIds = new Set<string>();
  private readonly requestContextBaseUrls = new WeakMap<object, string>();

  private readonly patchedProtos = new WeakSet<object>();
  private readonly moduleImportGraph = new Map<string, Set<string>>();
  private readonly projectDependencies: Record<string, string[]> = {};
  private readonly projectStorageStates: Record<string, string[]> = {};
  private globalSetupPath: string | undefined;
  private getCurrentTestInfoFn: (() => unknown) | undefined;
  private getLoadingFileSuiteFn: (() => unknown) | undefined;
  private readonly rawWriteFileSync = NodeFS.writeFileSync.bind(NodeFS);
  private readonly rawAppendFileSync = NodeFS.appendFileSync.bind(NodeFS);
  private readonly rawRenameSync = NodeFS.renameSync.bind(NodeFS);
  private readonly shardDir: string | undefined;
  private readonly persistedScriptHashes = new Set<string>();

  constructor(options: {
    gitRoot: string;
    role: "main" | "worker";
    workerId: string;
    collectorDir?: string | undefined;
    shardDir?: string | undefined;
    ignoredInternalFiles?: readonly string[] | undefined;
  }) {
    this.gitRoot = NodePath.resolve(options.gitRoot);
    this.role = options.role;
    this.workerId = options.workerId;
    this.shardDir = options.shardDir;
    this.defaultSetupToken =
      options.role === "main"
        ? "__suite_setup__:globalSetup"
        : `__suite_setup__:worker-${options.workerId}`;
    this.mapper = createRepoPathMapper({
      gitRoot: this.gitRoot,
      rawFs: this.rawFs,
      collectorDir: options.collectorDir,
      ignoredInternalFiles: options.ignoredInternalFiles,
    });
  }

  setCurrentTestInfoGetter(fn: () => unknown): void {
    this.getCurrentTestInfoFn = fn;
  }

  setLoadingFileSuiteGetter(fn: () => unknown): void {
    this.getLoadingFileSuiteFn = fn;
  }

  hasActiveTestToken(): boolean {
    return this.activeTestToken !== undefined;
  }

  private getCurrentlyLoadingSpecRel(): string | undefined {
    if (!this.getLoadingFileSuiteFn) return undefined;
    const suite = this.getLoadingFileSuiteFn();
    if (!isRecord(suite)) return undefined;
    const loc = isRecord(suite["location"]) ? suite["location"] : undefined;
    const rawFile =
      (typeof suite["_file"] === "string" && suite["_file"]) ||
      (loc && typeof loc["file"] === "string" && loc["file"]) ||
      undefined;
    if (!rawFile) return undefined;
    return this.mapper.toRepoRel(rawFile);
  }

  getActiveToken(): string | undefined {
    // Attribute `beforeAll` / `afterAll` hooks to a file+project suite_setup token so
    // every test in that spec file & project inherits their setup side effects.
    if (this.getCurrentTestInfoFn) {
      const ti = this.getCurrentTestInfoFn();
      if (isRecord(ti)) {
        const hookFn = ti["_currentHookType"];
        const hookType = typeof hookFn === "function" ? Reflect.apply(hookFn, ti, []) : undefined;
        if (hookType === "beforeAll" || hookType === "afterAll") {
          const fileVal = typeof ti["file"] === "string" ? ti["file"] : "";
          const rel = fileVal ? (this.mapper.toRepoRel(fileVal) ?? fileVal) : "unknown";
          const proj =
            isRecord(ti["project"]) && typeof ti["project"]["name"] === "string"
              ? ti["project"]["name"]
              : "";
          return `__suite_setup__:file:${rel}:${proj}`;
        }
      }
    }
    if (this.activeHookToken) return this.activeHookToken;
    if (this.activeTestToken) return this.activeTestToken;
    const loadingSpecRel = this.getCurrentlyLoadingSpecRel();
    if (loadingSpecRel) {
      return `__suite_setup__:file:${loadingSpecRel}:*`;
    }
    return this.defaultSetupToken;
  }

  recordModuleImportEdge(parentRel: string, childRel: string): void {
    if (
      !parentRel ||
      !childRel ||
      parentRel === "." ||
      childRel === "." ||
      parentRel === childRel
    ) {
      return;
    }
    let set = this.moduleImportGraph.get(parentRel);
    if (!set) {
      set = new Set();
      this.moduleImportGraph.set(parentRel, set);
    }
    set.add(childRel);
  }

  recordRuntimeImport(childRel: string, token?: string): void {
    if (!childRel || childRel === ".") return;
    const b = this.bucket(token);
    if (/\.[cm]?[jt]sx?$/i.test(childRel)) {
      b.nodeModules.add(childRel);
    } else {
      b.assets.add(childRel);
    }
  }

  attachSpecModuleClosure(specRel: string, token: string): void {
    const visited = new Set<string>();
    const queue = [specRel];
    while (queue.length > 0) {
      const cur = queue.pop();
      if (!cur || visited.has(cur)) continue;
      visited.add(cur);
      const children = this.moduleImportGraph.get(cur);
      if (!children) continue;
      for (const child of children) {
        if (!visited.has(child)) {
          queue.push(child);
          if (child !== specRel) {
            this.recordRuntimeImport(child, token);
          }
        }
      }
    }
  }

  nextReqId(): string {
    this.reqSeq += 1;
    return `r-${process.pid}-${this.reqSeq}`;
  }

  isInternalPort(port: number): boolean {
    return this.internalPorts.has(port);
  }

  private bucket(token?: string): InternalBucket {
    const tok = token ?? this.getActiveToken() ?? this.defaultSetupToken;
    let b = this.buckets.get(tok);
    if (!b) {
      b = createInternalBucket();
      this.buckets.set(tok, b);
    }
    return b;
  }

  markActiveUnskippable(reason: UnskippableReason, token?: string): void {
    markInternalBucketUnskippable(this.bucket(token), reason);
  }

  recordFileAsset(rawPath: string, token?: string): void {
    const rel = this.mapper.toRepoRel(rawPath);
    if (!rel || rel === ".") return;
    this.bucket(token).assets.add(rel);
  }

  recordNetworkWebUrl(url: string, token?: string): void {
    const clean = sanitizeBrowserUrl(url);
    if (!clean) return;
    this.bucket(token).webUrls.add(clean);
  }

  recordViteDevOrigin(origin: string): void {
    if (!origin) return;
    this.viteDevOrigins.add(origin);
  }

  isViteDevOrigin(origin: string): boolean {
    return this.viteDevOrigins.has(origin);
  }

  /**
   * True ONLY for Playwright's own `webServer` readiness poller (`GET`/`HEAD`
   * called from `isURLAvailable`/`httpStatusCode`/`webServerPlugin` inside
   * `node_modules/playwright(-core)/` with no repo frame on the stack).
   * Never exempts mutating requests (`POST`/`PUT`/`DELETE`) or third-party
   * `globalSetup` HTTP clients.
   */
  isPlaywrightWebServerReadinessProbe(method: string): boolean {
    const upper = method.toUpperCase();
    if (upper !== "GET" && upper !== "HEAD") return false;
    if (this.mapper.callerIsRepoCode()) return false;
    const stack = new Error().stack ?? "";
    const hasPlaywrightPkg = /[\\/]node_modules[\\/]playwright(?:-core)?[\\/]/.test(stack);
    const hasReadinessFrame =
      /(?:^|\s)at\s+(?:async\s+)?(?:isURLAvailable|httpStatusCode)\b/.test(stack) ||
      /webServerPlugin\b/.test(stack);
    return hasPlaywrightPkg && hasReadinessFrame;
  }

  recordDirRead(rel: string, token?: string): void {
    if (!rel) return;
    this.bucket(token).dirReads.add(rel);
  }

  recordEnvKey(prop: string, token?: string): void {
    this.bucket(token).envKeys.add(prop);
  }

  recordContactedServer(host: string, port: number): void {
    if (!isLoopbackHost(host) || this.isInternalPort(port)) return;
    const key = `${host.toLowerCase()}:${port}`;
    if (!this.contactedServers.has(key)) {
      this.contactedServers.set(key, { host, port });
    }
  }

  recordClientRequest(
    testToken: string,
    reqId: string,
    host: string,
    port: number,
    finished: boolean,
  ): ClientRequestRecord {
    this.bucket(testToken);
    this.recordContactedServer(host, port);
    const now = Date.now();
    const rec: ClientRequestRecord = {
      testToken,
      reqId,
      host,
      port,
      finished,
      startedAtMs: now,
      ...(finished ? { endedAtMs: now } : {}),
    };
    this.clientRequests.push(rec);
    return rec;
  }

  dropUnconnectedClientRequest(rec: ClientRequestRecord): void {
    const idx = this.clientRequests.indexOf(rec);
    if (idx >= 0) this.clientRequests.splice(idx, 1);
  }

  mergeCoverageIntoBucket(
    token: string,
    scripts: Map<string, V8ExecutedFunctionEntry[]>,
    sourcemaps: Map<string, string>,
    scriptHashes?: Map<string, string>,
  ): void {
    const b = this.bucket(token);
    const mappedKeys = new Map<string, string>();
    for (const [rawKey, funcs] of scripts.entries()) {
      const incomingHash = scriptHashes?.get(rawKey) ?? extractScriptHashFromKey(rawKey);
      const baseUrl = sanitizeBrowserUrl(stripScriptHashKey(rawKey));
      let targetKey = baseUrl;
      if (incomingHash) {
        const existingHash = b.scriptHashes.get(baseUrl);
        if (existingHash !== undefined && existingHash !== incomingHash) {
          targetKey = `${baseUrl}${SCRIPT_HASH_MARKER}${incomingHash}`;
        }
        b.scriptHashes.set(targetKey, incomingHash);
      }
      mappedKeys.set(rawKey, targetKey);
      const existing = b.scripts.get(targetKey);
      if (existing) existing.push(...funcs);
      else b.scripts.set(targetKey, [...funcs]);
    }
    for (const [rawKey, rawSmap] of sourcemaps.entries()) {
      const targetKey = mappedKeys.get(rawKey) ?? sanitizeScriptKey(rawKey);
      const smap = sanitizeSourceMapRef(rawSmap);
      if (smap) b.scriptSourcemaps.set(targetKey, smap);
    }
  }

  private scriptSourceFilePath(shardDir: string, contentHash: string): string {
    return NodePath.join(shardDir, `script-${contentHash}.json`);
  }

  hasScriptSource(url: string): boolean {
    const cleanUrl = sanitizeBrowserUrl(url);
    return this.scriptSources.has(cleanUrl);
  }

  recordScriptSource(
    url: string,
    code: string,
    sourceMapUrl?: string,
    sourceMapText?: string,
  ): string {
    const cleanUrl = sanitizeBrowserUrl(url);
    const cleanMapUrl = sanitizeSourceMapRef(sourceMapUrl);
    const contentHash = computeScriptSourceHash(cleanUrl, code, cleanMapUrl, sourceMapText);
    if (this.persistedScriptHashes.has(contentHash) || this.scriptSourcesByHash.has(contentHash)) {
      return contentHash;
    }
    const payload: CapturedScriptSource = {
      code,
      ...(cleanMapUrl !== undefined ? { sourceMapUrl: cleanMapUrl } : {}),
      ...(sourceMapText !== undefined ? { sourceMapText } : {}),
    };
    if (this.shardDir) {
      try {
        this.rawFs.mkdirSync(this.shardDir, { recursive: true });
        const outPath = this.scriptSourceFilePath(this.shardDir, contentHash);
        if (!this.rawFs.existsSync(outPath)) {
          const tmpPath = `${outPath}.${process.pid}.tmp`;
          this.rawWriteFileSync(
            tmpPath,
            JSON.stringify({ url: cleanUrl, hash: contentHash, ...payload }),
            "utf-8",
          );
          this.rawRenameSync(tmpPath, outPath);
        }
        this.persistedScriptHashes.add(contentHash);
        return contentHash;
      } catch {
        // fall through to in-memory shard map
      }
    }
    this.scriptSourcesByHash.set(contentHash, payload);
    if (!this.scriptSources.has(cleanUrl)) {
      this.scriptSources.set(cleanUrl, payload);
    }
    return contentHash;
  }

  recordConfigFromTestInfo(testInfo: Record<string, unknown>): void {
    const cfg = testInfo["config"];
    if (!isRecord(cfg)) return;
    if (typeof cfg["globalSetup"] === "string" && cfg["globalSetup"]) {
      this.globalSetupPath = this.mapper.toRepoRel(cfg["globalSetup"]) ?? cfg["globalSetup"];
    }
    const projects = cfg["projects"];
    if (!Array.isArray(projects)) return;
    for (const proj of projects) {
      if (!isRecord(proj) || typeof proj["name"] !== "string") continue;
      const pName = proj["name"];
      if (Array.isArray(proj["dependencies"])) {
        const deps = proj["dependencies"].filter((d): d is string => typeof d === "string");
        if (deps.length > 0) this.projectDependencies[pName] = deps;
      }
      const useObj = proj["use"];
      if (
        isRecord(useObj) &&
        typeof useObj["storageState"] === "string" &&
        useObj["storageState"]
      ) {
        const rel = this.mapper.toRepoRel(useObj["storageState"]);
        if (rel) {
          const list = this.projectStorageStates[pName] ?? [];
          if (!list.includes(rel)) list.push(rel);
          this.projectStorageStates[pName] = list;
        }
      }
    }
  }

  async beginTest(meta: {
    id: string;
    file: string;
    name: string;
    projectName?: string | undefined;
    workerId: string;
  }): Promise<{ token: string; order: number; startedAtMs: number }> {
    // Flush any pre-test worker/setup browser coverage before binding the first test token;
    // subsequent tests already flushed during the prior test's endTest so stale coverage never
    // smears into the worker-wide setup bucket.
    if (this.testOrder === 0) {
      await this.flushCdpCoverage(this.defaultSetupToken);
    }
    const order = this.testOrder;
    this.testOrder += 1;
    const token = `t-${meta.workerId}-${order}`;
    const startedAtMs = Date.now();
    this.activeTestToken = token;
    this.bucket(token);
    this.attachSpecModuleClosure(meta.file, token);
    this.tokenMap[token] = {
      testId: meta.id,
      workerId: meta.workerId,
      order,
      startedAtMs,
    };

    const tasks: Array<Promise<void>> = [];
    for (const client of this.cdpClients) {
      if (client.hasPageSessions()) {
        tasks.push(client.setActiveTokenOnPages(token).catch(() => undefined));
      }
    }
    await Promise.all(tasks);
    return { token, order, startedAtMs };
  }

  async endTest(meta: {
    token: string;
    id: string;
    file: string;
    name: string;
    projectName?: string | undefined;
    workerId: string;
    order: number;
    startedAtMs: number;
    status?: string | undefined;
  }): Promise<void> {
    this.attachSpecModuleClosure(meta.file, meta.token);
    await this.flushCdpCoverage(meta.token);
    await this.flushContactedServers();
    const endedAtMs = Date.now();
    const entry = this.tokenMap[meta.token];
    if (entry) entry.endedAtMs = endedAtMs;
    this.testMetas.push({
      token: meta.token,
      id: meta.id,
      file: meta.file,
      name: meta.name,
      ...(meta.projectName !== undefined ? { projectName: meta.projectName } : {}),
      durationMs: Math.max(0, endedAtMs - meta.startedAtMs),
      workerId: meta.workerId,
      order: meta.order,
      startedAtMs: meta.startedAtMs,
      endedAtMs,
      ...(meta.status !== undefined ? { status: meta.status } : {}),
    });
    if (this.activeTestToken === meta.token) {
      this.activeTestToken = undefined;
    }
  }

  async flushCdpCoverage(token?: string): Promise<void> {
    const tok = token ?? this.getActiveToken();
    if (!tok) return;
    for (const client of [...this.cdpClients]) {
      if (!client.hasProfiledSessions()) continue;
      try {
        const { scripts, sourcemaps, scriptHashes } = await client.flushCoverage();
        this.mergeCoverageIntoBucket(tok, scripts, sourcemaps, scriptHashes);
      } catch {
        this.markActiveUnskippable("unprofiled-target", tok);
      }
    }
  }

  async flushContactedServers(): Promise<void> {
    if (this.contactedServers.size === 0) return;
    this.inInternalHttp = true;
    try {
      await Promise.all(
        [...this.contactedServers.values()].map(({ host, port }) =>
          rawLoopbackHead(host, port, SFCI_FLUSH_PATH, 2_000).catch(() => false),
        ),
      );
    } finally {
      this.inInternalHttp = false;
    }
  }

  private getOrCreateContextId(ctx: object): string {
    const existing = this.contextIds.get(ctx);
    if (existing) return existing;
    this.ctxSeq += 1;
    const cid = `ctx-${process.pid}-${this.ctxSeq}`;
    this.contextIds.set(ctx, cid);
    return cid;
  }

  private recordContextUse(
    ctx: object,
    opts: {
      mutated?: boolean;
      closed?: boolean;
      storageStatePath?: string | undefined;
      browser?: object | undefined;
      nonChromium?: boolean;
    } = {},
  ): void {
    const cid = this.getOrCreateContextId(ctx);
    const isNonChrom =
      opts.nonChromium === true ||
      this.nonChromiumContexts.has(ctx) ||
      this.nonChromiumContextIds.has(cid) ||
      (opts.browser !== undefined && this.nonChromiumBrowsers.has(opts.browser));
    if (isNonChrom) {
      this.nonChromiumContexts.add(ctx);
      this.nonChromiumContextIds.add(cid);
    }
    if (opts.closed) {
      this.nonChromiumContextIds.delete(cid);
      if (opts.browser) {
        this.browserOpenContexts.get(opts.browser)?.delete(cid);
      }
    } else if (opts.browser) {
      let set = this.browserOpenContexts.get(opts.browser);
      if (!set) {
        set = new Set();
        this.browserOpenContexts.set(opts.browser, set);
      }
      set.add(cid);
    }

    const b = this.bucket();
    b.contextsUsed.add(cid);
    if (isNonChrom) markInternalBucketUnskippable(b, "non-chromium");
    if (opts.mutated) b.contextMutated.add(cid);
    if (opts.closed) b.contextClosed.add(cid);
    if (opts.storageStatePath) {
      const rel = this.mapper.toRepoRel(opts.storageStatePath);
      if (rel && rel !== ".") {
        b.storageStateAssets.add(rel);
        b.assets.add(rel);
      }
    }
  }

  private closeBrowserContexts(browser: object): void {
    const cids = this.browserOpenContexts.get(browser);
    this.browserOpenContexts.delete(browser);
    this.nonChromiumBrowsers.delete(browser);
    if (!cids || cids.size === 0) return;
    const b = this.bucket();
    for (const cid of cids) {
      this.nonChromiumContextIds.delete(cid);
      b.contextClosed.add(cid);
    }
  }

  private async attachCdpWsForBrowser(
    browserObj: object,
    wsUrl: string,
    port?: number,
  ): Promise<boolean> {
    try {
      if (port !== undefined && port > 0) this.internalPorts.add(port);
      const client = new RawCdpClient(wsUrl, this);
      await client.start();
      this.cdpClients.push(client);
      this.browserToCdp.set(browserObj, client);
      const tok = this.getActiveToken();
      if (tok) {
        await client.setActiveTokenOnPages(tok).catch(() => undefined);
      }
      return true;
    } catch {
      this.markActiveUnskippable("unprofiled-target");
      return false;
    }
  }

  private async attachCdpForBrowser(
    browserObj: object,
    opts: {
      explicitPort?: number | undefined;
      launchTag?: string | undefined;
      userDataDir?: string | undefined;
      preFiles?: ReadonlySet<string> | undefined;
    },
  ): Promise<boolean> {
    try {
      const { wsUrl, port } = await discoverCdpWsUrl({
        explicitPort: opts.explicitPort,
        launchTag: opts.launchTag,
        userDataDir: opts.userDataDir,
        preFiles: opts.preFiles,
        readdirSync: this.rawFs.readdirSync,
        readFileSync: this.rawFs.readFileSync,
      });
      return await this.attachCdpWsForBrowser(browserObj, wsUrl, port);
    } catch {
      this.markActiveUnskippable("unprofiled-target");
      return false;
    }
  }

  private async detachCdpForBrowser(browserObj: object): Promise<void> {
    const client = this.browserToCdp.get(browserObj);
    if (!client) return;
    await this.flushCdpCoverage();
    this.browserToCdp.delete(browserObj);
    const idx = this.cdpClients.indexOf(client);
    if (idx >= 0) this.cdpClients.splice(idx, 1);
    await client.close().catch(() => undefined);
  }

  // -------------------------------------------------------------------------
  // Playwright Public Prototype Patching (Version-Independent)
  // -------------------------------------------------------------------------

  patchPlaywrightCore(pwCore: unknown): void {
    if (!isObject(pwCore)) return;
    const chromium = Reflect.get(pwCore, "chromium");
    if (isObject(chromium)) {
      const btProto = Object.getPrototypeOf(chromium);
      if (isObject(btProto) && btProto !== Object.prototype) this.patchBrowserTypeProto(btProto);
    }
    const requestObj = Reflect.get(pwCore, "request");
    if (isObject(requestObj)) {
      const arProto = Object.getPrototypeOf(requestObj);
      if (isObject(arProto) && arProto !== Object.prototype) this.patchApiRequestProto(arProto);
    }
  }

  private getBrowserTypeName(btObj: unknown): string {
    if (!isObject(btObj)) return "";
    const nameFn = Reflect.get(btObj, "name");
    if (typeof nameFn === "function") {
      try {
        const res = Reflect.apply(nameFn, btObj, []);
        if (typeof res === "string") return res;
      } catch {
        // ignore
      }
    }
    const rawName = Reflect.get(btObj, "_name");
    return typeof rawName === "string" ? rawName : "";
  }

  private isNonChromiumBrowser(brObj: object): boolean {
    if (this.nonChromiumBrowsers.has(brObj)) return true;
    const btFn = Reflect.get(brObj, "browserType");
    if (typeof btFn === "function") {
      try {
        const bt = Reflect.apply(btFn, brObj, []);
        const name = this.getBrowserTypeName(bt);
        if (name && name !== "chromium") return true;
      } catch {
        // ignore
      }
    }
    return false;
  }

  private patchBrowserTypeProto(proto: object): void {
    if (this.patchedProtos.has(proto)) return;
    this.patchedProtos.add(proto);
    const tracer = this;

    patchProtoMethod(
      proto,
      "launch",
      (orig) =>
        async function patchedLaunch(this: unknown, ...args: unknown[]) {
          const bName = tracer.getBrowserTypeName(this);
          if (bName && bName !== "chromium") {
            tracer.markActiveUnskippable("non-chromium");
            const br = await Promise.resolve(orig.apply(this, args));
            if (isObject(br)) {
              tracer.nonChromiumBrowsers.add(br);
              tracer.patchBrowserInstance(br);
            }
            return br;
          }
          const opts = isRecord(args[0]) ? { ...args[0] } : {};
          const rawArgs = Array.isArray(opts["args"])
            ? opts["args"].filter((a): a is string => typeof a === "string")
            : undefined;
          const injected = injectRemoteDebuggingArgs(rawArgs);
          opts["args"] = injected.args;
          if (injected.explicitPort !== undefined) tracer.internalPorts.add(injected.explicitPort);
          const preFiles =
            injected.explicitPort === undefined
              ? snapshotDevToolsActivePortFiles(tracer.rawFs.readdirSync)
              : undefined;
          const nextArgs = [opts, ...args.slice(1)];
          const br = await Promise.resolve(orig.apply(this, nextArgs));
          if (isObject(br)) {
            tracer.patchBrowserInstance(br);
            await tracer.attachCdpForBrowser(br, {
              explicitPort: injected.explicitPort,
              launchTag: injected.launchTag,
              preFiles,
            });
          }
          return br;
        },
    );

    patchProtoMethod(
      proto,
      "launchPersistentContext",
      (orig) =>
        async function patchedLpc(this: unknown, ...args: unknown[]) {
          const bName = tracer.getBrowserTypeName(this);
          if (bName && bName !== "chromium") {
            tracer.markActiveUnskippable("non-chromium");
            const ctx = await Promise.resolve(orig.apply(this, args));
            if (isObject(ctx)) {
              tracer.patchContextInstance(ctx);
              tracer.recordContextUse(ctx, { mutated: true, nonChromium: true });
            }
            return ctx;
          }
          const userDataDir = typeof args[0] === "string" ? args[0] : undefined;
          const opts = isRecord(args[1]) ? { ...args[1] } : {};
          const rawArgs = Array.isArray(opts["args"])
            ? opts["args"].filter((a): a is string => typeof a === "string")
            : undefined;
          const injected = injectRemoteDebuggingArgs(rawArgs);
          opts["args"] = injected.args;
          if (injected.explicitPort !== undefined) tracer.internalPorts.add(injected.explicitPort);
          const preFiles =
            injected.explicitPort === undefined
              ? snapshotDevToolsActivePortFiles(tracer.rawFs.readdirSync)
              : undefined;
          const ctx = await Promise.resolve(orig.apply(this, [args[0], opts, ...args.slice(2)]));
          if (isObject(ctx)) {
            tracer.patchContextInstance(ctx);
            await tracer.attachCdpForBrowser(ctx, {
              explicitPort: injected.explicitPort,
              launchTag: injected.launchTag,
              userDataDir,
              preFiles,
            });
            const addInit = Reflect.get(ctx, "addInitScript");
            if (typeof addInit === "function") {
              await Promise.resolve(Reflect.apply(addInit, ctx, [WS_INIT_SCRIPT])).catch(
                () => undefined,
              );
            }
            tracer.recordContextUse(ctx, { mutated: true });
          }
          return ctx;
        },
    );

    patchProtoMethod(
      proto,
      "connect",
      (orig) =>
        async function patchedConnect(this: unknown, ...args: unknown[]) {
          const bName = tracer.getBrowserTypeName(this);
          const br = await Promise.resolve(orig.apply(this, args));
          if (isObject(br)) {
            tracer.patchBrowserInstance(br);
            if (bName && bName !== "chromium") {
              tracer.markActiveUnskippable("non-chromium");
              tracer.nonChromiumBrowsers.add(br);
            } else {
              // Remote Playwright browser without local CDP cannot be profiled reliably.
              tracer.markActiveUnskippable("unprofiled-target");
            }
          }
          return br;
        },
    );

    patchProtoMethod(
      proto,
      "connectOverCDP",
      (orig) =>
        async function patchedConnectOverCdp(this: unknown, ...args: unknown[]) {
          const bName = tracer.getBrowserTypeName(this);
          const endpoint =
            typeof args[0] === "string"
              ? args[0]
              : isRecord(args[0]) && typeof args[0]["endpointURL"] === "string"
                ? args[0]["endpointURL"]
                : undefined;
          const br = await Promise.resolve(orig.apply(this, args));
          if (isObject(br)) {
            tracer.patchBrowserInstance(br);
            if (bName && bName !== "chromium") {
              tracer.markActiveUnskippable("non-chromium");
              tracer.nonChromiumBrowsers.add(br);
              return br;
            }
            let attached = false;
            if (endpoint) {
              const p = parseNetworkUrl(endpoint);
              if (p && isLoopbackHost(p.host)) {
                tracer.internalPorts.add(p.port);
                if (p.scheme === "ws" || p.scheme === "wss") {
                  attached = await tracer.attachCdpWsForBrowser(br, endpoint, p.port);
                } else {
                  attached = await tracer.attachCdpForBrowser(br, { explicitPort: p.port });
                }
              }
            }
            if (!attached) tracer.markActiveUnskippable("unprofiled-target");
          }
          return br;
        },
    );
  }

  private patchBrowserInstance(browserObj: object): void {
    const proto = Object.getPrototypeOf(browserObj);
    if (!isObject(proto) || proto === Object.prototype || this.patchedProtos.has(proto)) return;
    this.patchedProtos.add(proto);
    const tracer = this;

    patchProtoMethod(
      proto,
      "newContext",
      (orig) =>
        async function patchedNewContext(this: unknown, ...args: unknown[]) {
          const opts = isRecord(args[0]) ? args[0] : {};
          const storageStatePath =
            typeof opts["storageState"] === "string" ? opts["storageState"] : undefined;
          const baseURL = typeof opts["baseURL"] === "string" ? opts["baseURL"] : undefined;
          const br = isObject(this) ? this : undefined;
          const nonChrom = br ? tracer.isNonChromiumBrowser(br) : false;
          if (nonChrom) tracer.markActiveUnskippable("non-chromium");
          const ctx = await Promise.resolve(orig.apply(this, args));
          if (isObject(ctx)) {
            tracer.patchContextInstance(ctx);
            const reqCtx = Reflect.get(ctx, "request");
            if (isObject(reqCtx)) {
              tracer.patchApiRequestContextInstance(reqCtx);
              if (baseURL) tracer.requestContextBaseUrls.set(reqCtx, baseURL);
            }
            if (!nonChrom && tracer.cdpClients.length === 0) {
              const addInit = Reflect.get(ctx, "addInitScript");
              if (typeof addInit === "function") {
                await Promise.resolve(Reflect.apply(addInit, ctx, [WS_INIT_SCRIPT])).catch(
                  () => undefined,
                );
              }
            }
            tracer.recordContextUse(ctx, {
              storageStatePath,
              browser: br,
              nonChromium: nonChrom,
            });
          }
          return ctx;
        },
    );

    patchProtoMethod(
      proto,
      "close",
      (orig) =>
        async function patchedBrowserClose(this: unknown, ...args: unknown[]) {
          if (isObject(this)) {
            await tracer.detachCdpForBrowser(this);
            tracer.closeBrowserContexts(this);
          }
          return orig.apply(this, args);
        },
    );
  }

  private patchContextInstance(ctxObj: object): void {
    const reqCtx = Reflect.get(ctxObj, "request");
    if (isObject(reqCtx)) this.patchApiRequestContextInstance(reqCtx);
    const onFn = Reflect.get(ctxObj, "on");
    if (typeof onFn === "function" && !this.patchedProtos.has(ctxObj)) {
      this.patchedProtos.add(ctxObj);
      try {
        Reflect.apply(onFn, ctxObj, [
          "page",
          (page: unknown) => {
            if (isObject(page)) this.patchPageInstance(page);
          },
        ]);
      } catch {
        // ignore
      }
    }

    const proto = Object.getPrototypeOf(ctxObj);
    if (!isObject(proto) || proto === Object.prototype || this.patchedProtos.has(proto)) return;
    this.patchedProtos.add(proto);
    const tracer = this;

    patchProtoMethod(
      proto,
      "newPage",
      (orig) =>
        async function patchedNewPage(this: unknown, ...args: unknown[]) {
          if (isObject(this)) tracer.recordContextUse(this);
          const page = await Promise.resolve(orig.apply(this, args));
          if (isObject(page)) tracer.patchPageInstance(page);
          return page;
        },
    );

    patchProtoMethod(
      proto,
      "close",
      (orig) =>
        async function patchedCtxClose(this: unknown, ...args: unknown[]) {
          await tracer.flushCdpCoverage();
          if (isObject(this)) {
            tracer.recordContextUse(this, { closed: true });
            await tracer.detachCdpForBrowser(this);
          }
          return orig.apply(this, args);
        },
    );

    patchProtoMethod(
      proto,
      "storageState",
      (orig) =>
        async function patchedStorageState(this: unknown, ...args: unknown[]) {
          const opts = isRecord(args[0]) ? args[0] : {};
          const pathArg = typeof opts["path"] === "string" ? opts["path"] : undefined;
          const res = await Promise.resolve(orig.apply(this, args));
          if (isObject(this) && pathArg) {
            tracer.recordContextUse(this, { storageStatePath: pathArg });
          }
          return res;
        },
    );

    for (const mutMethod of ["addCookies", "clearCookies"]) {
      patchProtoMethod(
        proto,
        mutMethod,
        (orig) =>
          async function patchedCtxMut(this: unknown, ...args: unknown[]) {
            if (isObject(this)) tracer.recordContextUse(this, { mutated: true });
            return orig.apply(this, args);
          },
      );
    }
  }

  private getPageContext(pageObj: unknown): object | undefined {
    if (!isObject(pageObj)) return undefined;
    const ctxFn = Reflect.get(pageObj, "context");
    if (typeof ctxFn === "function") {
      try {
        const ctx = Reflect.apply(ctxFn, pageObj, []);
        if (isObject(ctx)) return ctx;
      } catch {
        // ignore
      }
    }
    return undefined;
  }

  private patchPageInstance(pageObj: object): void {
    const mainFrameFn = Reflect.get(pageObj, "mainFrame");
    if (typeof mainFrameFn === "function") {
      try {
        const frame = Reflect.apply(mainFrameFn, pageObj, []);
        if (isObject(frame)) this.patchFrameInstance(frame);
      } catch {
        // ignore
      }
    }
    const locatorFn = Reflect.get(pageObj, "locator");
    if (typeof locatorFn === "function") {
      try {
        const loc = Reflect.apply(locatorFn, pageObj, ["body"]);
        if (isObject(loc)) this.patchLocatorInstance(loc);
      } catch {
        // ignore
      }
    }
    const onFn = Reflect.get(pageObj, "on");
    if (typeof onFn === "function") {
      try {
        Reflect.apply(onFn, pageObj, [
          "filechooser",
          (chooser: unknown) => {
            if (isObject(chooser)) this.patchFileChooserInstance(chooser);
          },
        ]);
      } catch {
        // ignore
      }
    }

    const proto = Object.getPrototypeOf(pageObj);
    if (!isObject(proto) || proto === Object.prototype || this.patchedProtos.has(proto)) return;
    this.patchedProtos.add(proto);
    const tracer = this;

    patchProtoMethod(
      proto,
      "goto",
      (orig) =>
        async function patchedGoto(this: unknown, ...args: unknown[]) {
          const url = typeof args[0] === "string" ? args[0] : "";
          const urlFn = isObject(this) ? Reflect.get(this, "url") : undefined;
          const curUrl = typeof urlFn === "function" ? Reflect.apply(urlFn, this, []) : "";
          if (typeof curUrl === "string" && curUrl && curUrl !== "about:blank") {
            await tracer.flushCdpCoverage();
          }
          const ctx = tracer.getPageContext(this);
          if (ctx) tracer.recordContextUse(ctx, { mutated: true });
          if (url.startsWith("file://")) tracer.recordFileAsset(url);
          return orig.apply(this, args);
        },
    );

    patchProtoMethod(
      proto,
      "evaluate",
      (orig) =>
        async function patchedEval(this: unknown, ...args: unknown[]) {
          const ctx = tracer.getPageContext(this);
          if (ctx) tracer.recordContextUse(ctx);
          return orig.apply(this, args);
        },
    );

    patchProtoMethod(
      proto,
      "setInputFiles",
      (orig) =>
        async function patchedPageSetInputFiles(this: unknown, ...args: unknown[]) {
          for (const f of extractInputFilePaths(args[1])) {
            tracer.recordFileAsset(f);
          }
          return orig.apply(this, args);
        },
    );

    patchProtoMethod(
      proto,
      "close",
      (orig) =>
        async function patchedPageClose(this: unknown, ...args: unknown[]) {
          await tracer.flushCdpCoverage();
          return orig.apply(this, args);
        },
    );
  }

  private patchFrameInstance(frameObj: object): void {
    const proto = Object.getPrototypeOf(frameObj);
    if (!isObject(proto) || proto === Object.prototype || this.patchedProtos.has(proto)) return;
    this.patchedProtos.add(proto);
    const tracer = this;

    const frameCtx = (frame: unknown): object | undefined => {
      if (!isObject(frame)) return undefined;
      const pageFn = Reflect.get(frame, "page");
      if (typeof pageFn === "function") {
        try {
          return tracer.getPageContext(Reflect.apply(pageFn, frame, []));
        } catch {
          return undefined;
        }
      }
      return undefined;
    };

    const readMethods = [
      "textContent",
      "innerText",
      "innerHTML",
      "content",
      "title",
      "evaluate",
      "$eval",
      "$$eval",
      "$",
      "$$",
      "waitForSelector",
      "waitForFunction",
      "getAttribute",
      "inputValue",
      "isChecked",
      "isDisabled",
      "isEditable",
      "isEnabled",
      "isHidden",
      "isVisible",
    ];
    for (const m of readMethods) {
      patchProtoMethod(
        proto,
        m,
        (orig) =>
          async function patchedFrameRead(this: unknown, ...args: unknown[]) {
            const ctx = frameCtx(this);
            if (ctx) tracer.recordContextUse(ctx);
            return orig.apply(this, args);
          },
      );
    }

    const mutMethods = [
      "click",
      "dblclick",
      "fill",
      "type",
      "press",
      "check",
      "uncheck",
      "selectOption",
      "setContent",
      "dispatchEvent",
      "tap",
      "focus",
    ];
    for (const m of mutMethods) {
      patchProtoMethod(
        proto,
        m,
        (orig) =>
          async function patchedFrameMut(this: unknown, ...args: unknown[]) {
            const ctx = frameCtx(this);
            if (ctx) tracer.recordContextUse(ctx, { mutated: true });
            return orig.apply(this, args);
          },
      );
    }

    patchProtoMethod(
      proto,
      "setInputFiles",
      (orig) =>
        async function patchedFrameSif(this: unknown, ...args: unknown[]) {
          for (const f of extractInputFilePaths(args[1])) {
            tracer.recordFileAsset(f);
          }
          return orig.apply(this, args);
        },
    );
  }

  private patchLocatorInstance(locatorObj: object): void {
    const proto = Object.getPrototypeOf(locatorObj);
    if (!isObject(proto) || proto === Object.prototype || this.patchedProtos.has(proto)) return;
    this.patchedProtos.add(proto);
    const tracer = this;

    patchProtoMethod(
      proto,
      "setInputFiles",
      (orig) =>
        async function patchedLocSif(this: unknown, ...args: unknown[]) {
          for (const f of extractInputFilePaths(args[0])) {
            tracer.recordFileAsset(f);
          }
          return orig.apply(this, args);
        },
    );
  }

  private patchFileChooserInstance(chooserObj: object): void {
    const proto = Object.getPrototypeOf(chooserObj);
    if (!isObject(proto) || proto === Object.prototype || this.patchedProtos.has(proto)) return;
    this.patchedProtos.add(proto);
    const tracer = this;

    patchProtoMethod(
      proto,
      "setFiles",
      (orig) =>
        async function patchedFcSetFiles(this: unknown, ...args: unknown[]) {
          for (const f of extractInputFilePaths(args[0])) {
            tracer.recordFileAsset(f);
          }
          return orig.apply(this, args);
        },
    );
  }

  private patchApiRequestProto(proto: object): void {
    if (this.patchedProtos.has(proto)) return;
    this.patchedProtos.add(proto);
    const tracer = this;

    patchProtoMethod(
      proto,
      "newContext",
      (orig) =>
        async function patchedNewReqCtx(this: unknown, ...args: unknown[]) {
          const opts = isRecord(args[0]) ? args[0] : {};
          const baseURL = typeof opts["baseURL"] === "string" ? opts["baseURL"] : undefined;
          const storageStatePath =
            typeof opts["storageState"] === "string" ? opts["storageState"] : undefined;
          const ctx = await Promise.resolve(orig.apply(this, args));
          if (isObject(ctx)) {
            tracer.patchApiRequestContextInstance(ctx);
            if (baseURL) tracer.requestContextBaseUrls.set(ctx, baseURL);
            if (storageStatePath) {
              const rel = tracer.mapper.toRepoRel(storageStatePath);
              if (rel && rel !== ".") {
                const b = tracer.bucket();
                b.storageStateAssets.add(rel);
                b.assets.add(rel);
              }
            }
          }
          return ctx;
        },
    );
  }

  private patchApiRequestContextInstance(reqCtxObj: object): void {
    const proto = Object.getPrototypeOf(reqCtxObj);
    if (!isObject(proto) || proto === Object.prototype || this.patchedProtos.has(proto)) return;
    this.patchedProtos.add(proto);
    const tracer = this;

    patchProtoMethod(
      proto,
      "storageState",
      (orig) =>
        async function patchedReqStorageState(this: unknown, ...args: unknown[]) {
          const opts = isRecord(args[0]) ? args[0] : {};
          const pathArg = typeof opts["path"] === "string" ? opts["path"] : undefined;
          const res = await Promise.resolve(orig.apply(this, args));
          if (pathArg) {
            const rel = tracer.mapper.toRepoRel(pathArg);
            if (rel && rel !== ".") {
              const b = tracer.bucket();
              b.storageStateAssets.add(rel);
              b.assets.add(rel);
            }
          }
          return res;
        },
    );

    patchProtoMethod(
      proto,
      "fetch",
      (orig) =>
        async function patchedArcFetch(this: unknown, ...args: unknown[]) {
          const urlOrReq = args[0];
          const urlProp = isObject(urlOrReq) ? Reflect.get(urlOrReq, "url") : undefined;
          const rawUrl =
            typeof urlOrReq === "string"
              ? urlOrReq
              : typeof urlProp === "function"
                ? String(Reflect.apply(urlProp, urlOrReq, []))
                : undefined;
          const initObj = isObject(this) ? Reflect.get(this, "_initializer") : undefined;
          const baseUrl =
            (isObject(this) ? tracer.requestContextBaseUrls.get(this) : undefined) ??
            (isRecord(initObj) && typeof initObj["baseURL"] === "string"
              ? initObj["baseURL"]
              : undefined);
          let fullUrl = rawUrl;
          if (rawUrl && baseUrl) {
            try {
              fullUrl = new URL(rawUrl, baseUrl).href;
            } catch {
              fullUrl = rawUrl;
            }
          }
          const parsed = parseNetworkUrl(fullUrl);
          if (!parsed) return orig.apply(this, args);

          const opts = isRecord(args[1]) ? { ...args[1] } : {};
          if (!isLoopbackHost(parsed.host)) {
            tracer.markActiveUnskippable("external-socket");
            if (opts["headers"] !== undefined) {
              opts["headers"] = stripSfciHeadersFromRecord(normalizeHeaderEntries(opts["headers"]));
            }
            return orig.apply(this, [args[0], opts, ...args.slice(2)]);
          }

          const token = tracer.getActiveToken();
          if (tracer.isInternalPort(parsed.port) || parsed.pathname === SFCI_FLUSH_PATH || !token) {
            return orig.apply(this, args);
          }

          const callerMaxRedirects =
            typeof opts["maxRedirects"] === "number" ? opts["maxRedirects"] : 20;
          let remainingRedirects = callerMaxRedirects;
          let curUrl = fullUrl ?? "";
          let curOpts: Record<string, unknown> = { ...opts };

          while (true) {
            const curParsed = parseNetworkUrl(curUrl);
            if (!curParsed || !isLoopbackHost(curParsed.host)) {
              if (curParsed) tracer.markActiveUnskippable("external-socket");
              curOpts["headers"] = stripSfciHeadersFromRecord(
                normalizeHeaderEntries(curOpts["headers"]),
              );
              curOpts["maxRedirects"] = Math.max(0, remainingRedirects);
              return orig.apply(this, [curUrl, curOpts, ...args.slice(2)]);
            }

            const rid = tracer.nextReqId();
            const baseHdrs = stripSfciHeadersFromRecord(normalizeHeaderEntries(curOpts["headers"]));
            const hopOpts: Record<string, unknown> = {
              ...curOpts,
              headers: {
                ...baseHdrs,
                "X-SFCI-Test-Id": token,
                "X-SFCI-Req-Id": rid,
              },
              maxRedirects: 0,
            };
            const reqRec = tracer.recordClientRequest(
              token,
              rid,
              curParsed.host,
              curParsed.port,
              false,
            );
            let resp: unknown;
            try {
              resp = await Promise.resolve(orig.apply(this, [curUrl, hopOpts, ...args.slice(2)]));
            } finally {
              reqRec.finished = true;
              reqRec.endedAtMs = Date.now();
            }

            const statusFn = isObject(resp) ? Reflect.get(resp, "status") : undefined;
            const status =
              typeof statusFn === "function" ? Number(Reflect.apply(statusFn, resp, [])) : 0;
            const hdrsFn = isObject(resp) ? Reflect.get(resp, "headers") : undefined;
            const respHdrs =
              typeof hdrsFn === "function" ? Reflect.apply(hdrsFn, resp, []) : undefined;
            let location: string | undefined;
            if (isRecord(respHdrs)) {
              for (const [hk, hv] of Object.entries(respHdrs)) {
                if (hk.toLowerCase() === "location" && typeof hv === "string") {
                  location = hv;
                  break;
                }
              }
            }
            if (
              remainingRedirects <= 0 ||
              !location ||
              (status !== 301 &&
                status !== 302 &&
                status !== 303 &&
                status !== 307 &&
                status !== 308)
            ) {
              return resp;
            }
            remainingRedirects -= 1;
            curUrl = new URL(location, curUrl).href;
            curOpts = {
              ...curOpts,
              headers: baseHdrs,
            };
            delete curOpts["params"];
            const methodStr = String(curOpts["method"] ?? "GET").toUpperCase();
            if (status === 303 || ((status === 301 || status === 302) && methodStr === "POST")) {
              curOpts["method"] = "GET";
              delete curOpts["data"];
              delete curOpts["form"];
              delete curOpts["multipart"];
            }
          }
        },
    );
  }

  // -------------------------------------------------------------------------
  // Node fetch() / http.request() Hooks Inside Playwright Specs & globalSetup
  // -------------------------------------------------------------------------

  installNodeHttpClientHooks(cjsRequire: NodeRequire): void {
    const tracer = this;

    if (typeof globalThis.fetch === "function") {
      const origFetch = globalThis.fetch;
      globalThis.fetch = async function patchedNodeFetch(
        input: string | URL | Request,
        init?: RequestInit,
      ): Promise<Response> {
        if (tracer.inInternalHttp) return origFetch(input, init);
        const urlStr =
          typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        const parsed = parseNetworkUrl(urlStr);
        if (!parsed) return origFetch(input, init);
        if (!isLoopbackHost(parsed.host)) {
          tracer.markActiveUnskippable("external-socket");
          return origFetch(input, init);
        }
        const token = tracer.getActiveToken();
        const method = (
          init?.method ?? (input instanceof Request ? input.method : "GET")
        ).toUpperCase();
        if (
          tracer.isInternalPort(parsed.port) ||
          parsed.pathname === SFCI_FLUSH_PATH ||
          !token ||
          (token === "__suite_setup__:globalSetup" &&
            tracer.isPlaywrightWebServerReadinessProbe(method))
        ) {
          return origFetch(input, init);
        }
        const rid = tracer.nextReqId();
        const hdrs = new Headers(
          init?.headers ?? (input instanceof Request ? input.headers : undefined),
        );
        if (!hdrs.has("x-sfci-req-id")) {
          hdrs.set("X-SFCI-Test-Id", token);
          hdrs.set("X-SFCI-Req-Id", rid);
          const rec = tracer.recordClientRequest(token, rid, parsed.host, parsed.port, false);
          try {
            const resp = await origFetch(input, { ...init, headers: hdrs });
            rec.finished = true;
            rec.endedAtMs = Date.now();
            return resp;
          } catch (err) {
            const cause = isObject(err) ? Reflect.get(err, "cause") : undefined;
            const code =
              (isObject(err) ? Reflect.get(err, "code") : undefined) ??
              (isObject(cause) ? Reflect.get(cause, "code") : undefined);
            if (code === "ECONNREFUSED") {
              tracer.dropUnconnectedClientRequest(rec);
            }
            throw err;
          }
        }
        return origFetch(input, init);
      };
    }

    const mutableHttp: unknown = cjsRequire("node:http");
    const mutableHttps: unknown = cjsRequire("node:https");
    for (const [mod, defaultScheme] of [
      [mutableHttp, "http"],
      [mutableHttps, "https"],
    ] as const) {
      if (!isObject(mod)) continue;
      for (const fnName of ["request", "get"]) {
        patchMethod(mod, fnName, (orig) => (...args) => {
          if (tracer.inInternalHttp) return orig(...args);
          const first = args[0];
          let host: string | undefined;
          let port: number | undefined;
          let pathname = "/";
          if (typeof first === "string" || first instanceof URL) {
            const p = parseNetworkUrl(typeof first === "string" ? first : first.href);
            if (p) {
              host = p.host;
              port = p.port;
              pathname = p.pathname;
            }
          } else if (isRecord(first)) {
            host =
              (typeof first["hostname"] === "string" ? first["hostname"] : undefined) ??
              (typeof first["host"] === "string" ? first["host"].split(":")[0] : undefined) ??
              "127.0.0.1";
            const rawPort = first["port"];
            port =
              typeof rawPort === "number"
                ? rawPort
                : typeof rawPort === "string" && rawPort
                  ? Number(rawPort)
                  : defaultScheme === "https"
                    ? 443
                    : 80;
            pathname =
              typeof first["path"] === "string" ? (first["path"].split("?")[0] ?? "/") : "/";
          }
          if (!host || !port) return orig(...args);
          if (!isLoopbackHost(host)) {
            tracer.markActiveUnskippable("external-socket");
            return orig(...args);
          }
          const token = tracer.getActiveToken();
          const optsIdx = typeof first === "string" || first instanceof URL ? 1 : 0;
          const rawOpts = args[optsIdx];
          const method =
            fnName === "get"
              ? "GET"
              : (
                  (isRecord(rawOpts) && typeof rawOpts["method"] === "string"
                    ? rawOpts["method"]
                    : undefined) ??
                  (isRecord(first) && typeof first["method"] === "string"
                    ? first["method"]
                    : undefined) ??
                  "GET"
                ).toUpperCase();
          if (
            tracer.isInternalPort(port) ||
            pathname === SFCI_FLUSH_PATH ||
            !token ||
            (token === "__suite_setup__:globalSetup" &&
              tracer.isPlaywrightWebServerReadinessProbe(method))
          ) {
            return orig(...args);
          }
          const optsObj: Record<string, unknown> = isRecord(rawOpts) ? { ...rawOpts } : {};
          const hdrs = normalizeHeaderEntries(optsObj["headers"]);
          const hasRid = Object.keys(hdrs).some((k) => k.toLowerCase() === SFCI_REQ_ID_HEADER);
          if (!hasRid) {
            const rid = tracer.nextReqId();
            hdrs["X-SFCI-Test-Id"] = token;
            hdrs["X-SFCI-Req-Id"] = rid;
            optsObj["headers"] = hdrs;
            const rec = tracer.recordClientRequest(token, rid, host, port, false);
            const nextArgs = [...args];
            if (isRecord(rawOpts)) {
              nextArgs[optsIdx] = optsObj;
            } else {
              nextArgs.splice(optsIdx, 0, optsObj);
            }
            const req = orig(...nextArgs);
            if (isObject(req)) {
              const onceFn = Reflect.get(req, "once");
              if (typeof onceFn === "function") {
                Reflect.apply(onceFn, req, [
                  "response",
                  (res: unknown) => {
                    rec.finished = true;
                    rec.endedAtMs = Date.now();
                    if (isObject(res)) {
                      const resOnce = Reflect.get(res, "once");
                      if (typeof resOnce === "function") {
                        Reflect.apply(resOnce, res, [
                          "end",
                          () => {
                            rec.endedAtMs = Date.now();
                          },
                        ]);
                      }
                    }
                  },
                ]);
                Reflect.apply(onceFn, req, [
                  "error",
                  (err: unknown) => {
                    const code = isObject(err) ? Reflect.get(err, "code") : undefined;
                    if (code === "ECONNREFUSED") {
                      tracer.dropUnconnectedClientRequest(rec);
                    }
                  },
                ]);
              }
            }
            return req;
          }
          return orig(...args);
        });
      }
    }
  }

  serializeShard(): PlaywrightWorkerShard {
    const serializedBuckets: Record<string, SerializedBrowserBucket> = {};
    for (const [token, b] of this.buckets.entries()) {
      const scripts: Record<string, V8ExecutedFunctionEntry[]> = {};
      for (const [rawKey, entries] of b.scripts.entries()) {
        const key = sanitizeScriptKey(rawKey);
        const existing = scripts[key];
        if (existing) existing.push(...entries);
        else scripts[key] = [...entries];
      }
      const scriptSourcemaps: Record<string, string> = {};
      for (const [rawKey, rawSm] of b.scriptSourcemaps.entries()) {
        const key = sanitizeScriptKey(rawKey);
        const sm = sanitizeSourceMapRef(rawSm);
        if (sm) scriptSourcemaps[key] = sm;
      }
      const scriptHashes: Record<string, string> = {};
      for (const [rawKey, hash] of b.scriptHashes.entries()) {
        const key = sanitizeScriptKey(rawKey);
        if (hash) scriptHashes[key] = hash;
      }
      const nodeMods = [...b.nodeModules].sort();
      const webUrls = [...new Set([...b.webUrls].map(sanitizeBrowserUrl))].sort();
      serializedBuckets[token] = {
        scripts,
        scriptSourcemaps,
        ...(Object.keys(scriptHashes).length > 0 ? { scriptHashes } : {}),
        ...(nodeMods.length > 0 ? { nodeModules: nodeMods } : {}),
        ...(webUrls.length > 0 ? { webUrls } : {}),
        assets: [...b.assets].sort(),
        dirReads: [...b.dirReads].sort(),
        envKeys: [...b.envKeys].sort(),
        unskippable: b.unskippable,
        ...(b.unskippableReason !== undefined ? { unskippableReason: b.unskippableReason } : {}),
        contextsUsed: [...b.contextsUsed].sort(),
        contextMutated: [...b.contextMutated].sort(),
        contextClosed: [...b.contextClosed].sort(),
        storageStateAssets: [...b.storageStateAssets].sort(),
      };
    }
    const scriptSourcesObj: Record<string, CapturedScriptSource> = {};
    for (const [rawUrl, src] of this.scriptSources.entries()) {
      const url = sanitizeBrowserUrl(rawUrl);
      if (!scriptSourcesObj[url]) {
        const cleanMapUrl = sanitizeSourceMapRef(src.sourceMapUrl);
        scriptSourcesObj[url] = {
          code: src.code,
          ...(cleanMapUrl !== undefined ? { sourceMapUrl: cleanMapUrl } : {}),
          ...(src.sourceMapText !== undefined ? { sourceMapText: src.sourceMapText } : {}),
        };
      }
    }
    const scriptSourcesByHashObj: Record<string, CapturedScriptSource> = {};
    for (const [hash, src] of this.scriptSourcesByHash.entries()) {
      const cleanMapUrl = sanitizeSourceMapRef(src.sourceMapUrl);
      scriptSourcesByHashObj[hash] = {
        code: src.code,
        ...(cleanMapUrl !== undefined ? { sourceMapUrl: cleanMapUrl } : {}),
        ...(src.sourceMapText !== undefined ? { sourceMapText: src.sourceMapText } : {}),
      };
    }
    const moduleImportGraphObj: Record<string, string[]> = {};
    for (const [parent, children] of this.moduleImportGraph.entries()) {
      if (children.size > 0) moduleImportGraphObj[parent] = [...children].sort();
    }
    const viteDevOrigins = [...this.viteDevOrigins].sort();
    return {
      pid: process.pid,
      role: this.role,
      workerId: this.workerId,
      tests: [...this.testMetas],
      tokenMap: { ...this.tokenMap },
      buckets: serializedBuckets,
      clientRequests: [...this.clientRequests],
      scriptSources: scriptSourcesObj,
      ...(Object.keys(scriptSourcesByHashObj).length > 0
        ? { scriptSourcesByHash: scriptSourcesByHashObj }
        : {}),
      ...(Object.keys(moduleImportGraphObj).length > 0
        ? { moduleImportGraph: moduleImportGraphObj }
        : {}),
      ...(Object.keys(this.projectDependencies).length > 0
        ? { projectDependencies: this.projectDependencies }
        : {}),
      ...(Object.keys(this.projectStorageStates).length > 0
        ? { projectStorageStates: this.projectStorageStates }
        : {}),
      ...(viteDevOrigins.length > 0 ? { viteDevOrigins } : {}),
      ...(this.globalSetupPath !== undefined ? { globalSetup: this.globalSetupPath } : {}),
    };
  }

  private serializeCompactBucket(b: InternalBucket): Record<string, unknown> {
    const compactScripts: Record<
      string,
      Array<[string, Array<[number, number] | [number, number, 1]>]>
    > = {};
    for (const [rawKey, entries] of b.scripts.entries()) {
      const key = sanitizeScriptKey(rawKey);
      let list = compactScripts[key];
      if (!list) {
        list = [];
        compactScripts[key] = list;
      }
      for (const e of entries) {
        const ranges: Array<[number, number] | [number, number, 1]> = [];
        for (const r of e.ranges) {
          if (r.count > 0) {
            ranges.push(
              r.afterHole ? [r.startOffset, r.endOffset, 1] : [r.startOffset, r.endOffset],
            );
          }
        }
        if (ranges.length > 0) list.push([e.functionName, ranges]);
      }
    }
    const scriptSourcemaps: Record<string, string> = {};
    for (const [rawKey, rawSm] of b.scriptSourcemaps.entries()) {
      const key = sanitizeScriptKey(rawKey);
      const sm = sanitizeSourceMapRef(rawSm);
      if (sm) scriptSourcemaps[key] = sm;
    }
    const scriptHashes: Record<string, string> = {};
    for (const [rawKey, hash] of b.scriptHashes.entries()) {
      const key = sanitizeScriptKey(rawKey);
      if (hash) scriptHashes[key] = hash;
    }
    const nodeMods = [...b.nodeModules].sort();
    const webUrls = [...new Set([...b.webUrls].map(sanitizeBrowserUrl))].sort();
    return {
      compactScripts,
      scriptSourcemaps,
      ...(Object.keys(scriptHashes).length > 0 ? { scriptHashes } : {}),
      ...(nodeMods.length > 0 ? { nodeModules: nodeMods } : {}),
      ...(webUrls.length > 0 ? { webUrls } : {}),
      assets: [...b.assets].sort(),
      dirReads: [...b.dirReads].sort(),
      envKeys: [...b.envKeys].sort(),
      unskippable: b.unskippable,
      ...(b.unskippableReason !== undefined ? { unskippableReason: b.unskippableReason } : {}),
      contextsUsed: [...b.contextsUsed].sort(),
      contextMutated: [...b.contextMutated].sort(),
      contextClosed: [...b.contextClosed].sort(),
      storageStateAssets: [...b.storageStateAssets].sort(),
    };
  }

  /**
   * O(1) per-test crash-safe append to `pw-<role>-<pid>.ndjson`, avoiding O(N^2)
   * full-shard re-serialization across long test suites. Evicts the flushed test's
   * coverage bucket from memory only AFTER the append succeeds.
   */
  appendCompletedTestSync(shardDir: string, testToken: string): void {
    try {
      this.rawFs.mkdirSync(shardDir, { recursive: true });
      const metaIdx = this.testMetas.findIndex((m) => m.token === testToken);
      const meta = metaIdx >= 0 ? this.testMetas[metaIdx] : undefined;
      const tokMeta = this.tokenMap[testToken];
      const bucketObj = this.buckets.get(testToken);

      const flushedReqs: ClientRequestRecord[] = [];
      const keptReqs: ClientRequestRecord[] = [];
      for (const cr of this.clientRequests) {
        if (cr.testToken === testToken && cr.finished === true) flushedReqs.push(cr);
        else keptReqs.push(cr);
      }

      const record = {
        kind: "test",
        pid: process.pid,
        role: this.role,
        workerId: this.workerId,
        token: testToken,
        ...(meta !== undefined ? { meta } : {}),
        ...(tokMeta !== undefined ? { tokenMeta: tokMeta } : {}),
        ...(bucketObj !== undefined ? { bucket: this.serializeCompactBucket(bucketObj) } : {}),
        ...(flushedReqs.length > 0 ? { clientRequests: flushedReqs } : {}),
      };
      const ndjsonPath = NodePath.join(shardDir, `pw-${this.role}-${process.pid}.ndjson`);
      this.rawAppendFileSync(ndjsonPath, `${JSON.stringify(record)}\n`, "utf-8");

      // Only evict in-memory state after the NDJSON write succeeds.
      if (metaIdx >= 0) this.testMetas.splice(metaIdx, 1);
      delete this.tokenMap[testToken];
      this.buckets.delete(testToken);
      this.clientRequests.length = 0;
      this.clientRequests.push(...keptReqs);
    } catch {
      // never crash runner/worker on per-test flush; keep in-memory state for exit writeShardSync
    }
  }

  writeShardSync(shardDir: string): void {
    try {
      this.rawFs.mkdirSync(shardDir, { recursive: true });
      const outPath = NodePath.join(shardDir, `pw-${this.role}-${process.pid}.json`);
      const tmpPath = `${outPath}.tmp`;
      const shard = this.serializeShard();
      this.rawWriteFileSync(tmpPath, JSON.stringify(shard), "utf-8");
      this.rawRenameSync(tmpPath, outPath);
    } catch {
      // never crash runner/worker on exit
    }
  }
}

// ---------------------------------------------------------------------------
// Child Process NODE_OPTIONS Rewriter (Runner -> webServer Preload Swap)
// ---------------------------------------------------------------------------

function classifySpawnedProcess(
  command: string,
  args: readonly string[],
  isFork: boolean,
): "worker" | "playwright_internal" | "server_or_user" {
  const joined = `${command} ${args.join(" ")}`;
  if (
    isFork &&
    (joined.includes("workerProcessEntry") ||
      joined.includes("playwright/lib/common/process") ||
      joined.includes("playwright/lib/worker"))
  ) {
    return "worker";
  }
  if (joined.includes("workerProcessEntry") || joined.includes("playwright/lib/common/process")) {
    return "worker";
  }
  if (
    joined.includes("run-driver") ||
    joined.includes("playwright-core/cli") ||
    /(?:^|[\\/])(?:chrom(?:e|ium)|chrome-headless-shell|headless_shell|firefox|webkit|minibrowser|ffmpeg)(?:\.exe)?$/i.test(
      command,
    )
  ) {
    return "playwright_internal";
  }
  return "server_or_user";
}

function rewriteChildEnvForKind(
  baseEnv: NodeJS.ProcessEnv,
  kind: "worker" | "playwright_internal" | "server_or_user",
  pwPreloadUrl: string,
  serverPreloadUrl: string,
): NodeJS.ProcessEnv {
  const next: NodeJS.ProcessEnv = { ...baseEnv };
  const stripBoth = [pwPreloadUrl, serverPreloadUrl];
  if (kind === "worker") {
    next["NODE_OPTIONS"] = buildPreloadNodeOptions(next["NODE_OPTIONS"], pwPreloadUrl, stripBoth);
    next["SFCI_PW_ROLE"] = "worker";
    return next;
  }
  if (kind === "playwright_internal") {
    const cleaned = buildPreloadNodeOptions(next["NODE_OPTIONS"], undefined, stripBoth);
    if (cleaned) next["NODE_OPTIONS"] = cleaned;
    else delete next["NODE_OPTIONS"];
    delete next["SFCI_PW_SHARD_DIR"];
    delete next["SFCI_PW_ROLE"];
    delete next["SFCI_INTERNAL_NONCE"];
    return next;
  }
  // webServer / user backend server process: swap to node-server-preload.ts
  next["NODE_OPTIONS"] = buildPreloadNodeOptions(next["NODE_OPTIONS"], serverPreloadUrl, stripBoth);
  next["SFCI_PW_ROLE"] = "server";
  delete next["SFCI_PW_SHARD_DIR"];
  return next;
}

function toProcessEnv(raw: unknown): NodeJS.ProcessEnv {
  if (!isRecord(raw)) return { ...process.env };
  const out: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === "string") out[k] = v;
    else if (v === undefined) out[k] = undefined;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Auto-Install When Loaded via NODE_OPTIONS=--import
// ---------------------------------------------------------------------------

const shardDirEnv = process.env["SFCI_PW_SHARD_DIR"];
const traceModeEnv = process.env["SFCI_TRACE_MODE"];
const pwRoleEnv = process.env["SFCI_PW_ROLE"];
const PW_INSTALLED_KEY = Symbol.for("sfci.playwrightPreload.installed");

if (
  shardDirEnv &&
  traceModeEnv !== "off" &&
  pwRoleEnv !== "server" &&
  Reflect.get(globalThis, PW_INSTALLED_KEY) !== true
) {
  Reflect.set(globalThis, PW_INSTALLED_KEY, true);
  if (!process.env["SFCI_INTERNAL_NONCE"]) {
    process.env["SFCI_INTERNAL_NONCE"] = NodeCrypto.randomBytes(24).toString("hex");
  }

  const cjsRequire = NodeModule.createRequire(import.meta.url);
  const thisFile = NodeURL.fileURLToPath(import.meta.url);
  const thisUrl = NodeURL.pathToFileURL(thisFile).href;
  const serverPreloadFile = NodePath.resolve(
    NodePath.dirname(thisFile),
    "../e2e/node-server-preload.ts",
  );
  const serverPreloadUrl =
    process.env["SFCI_NODE_SERVER_PRELOAD_URL"] || NodeURL.pathToFileURL(serverPreloadFile).href;
  const gitRoot = NodePath.resolve(
    process.env["SFCI_GIT_ROOT"] || process.env["SFCI_REPO_ROOT"] || process.cwd(),
  );
  const collectorDir = process.env["SFCI_TRACE_COLLECTOR_DIR"];
  const isWorker =
    pwRoleEnv === "worker" ||
    process.argv.some(
      (a) => a.includes("workerProcessEntry") || a.includes("playwright/lib/common/process"),
    );
  const workerId = isWorker
    ? (process.env["TEST_WORKER_INDEX"] ?? String(process.pid))
    : `main-${process.pid}`;

  const tracer = new PlaywrightBrowserTracer({
    gitRoot,
    role: isWorker ? "worker" : "main",
    workerId,
    collectorDir,
    shardDir: shardDirEnv,
    ignoredInternalFiles: [thisFile, serverPreloadFile],
  });

  // 1. Patch child_process so Playwright webServer / spawned Node backends inherit
  //    node-server-preload.ts while workers keep playwright-preload.ts and drivers stay clean.
  const mutableCp: unknown = cjsRequire("node:child_process");
  if (isObject(mutableCp)) {
    const patchAsyncSpawn = (fnName: "spawn" | "fork" | "execFile" | "exec"): void => {
      patchMethod(
        mutableCp,
        fnName,
        (orig) =>
          (...args) => {
            const cmd = typeof args[0] === "string" ? args[0] : "";
            const argv = Array.isArray(args[1])
              ? args[1].filter((a): a is string => typeof a === "string")
              : [];
            const kind = classifySpawnedProcess(cmd, argv, fnName === "fork");
            const optsIdx = Array.isArray(args[1]) ? 2 : 1;
            const rawOpts = args[optsIdx];
            const baseEnv =
              isRecord(rawOpts) && isRecord(rawOpts["env"])
                ? toProcessEnv(rawOpts["env"])
                : process.env;
            const nextEnv = rewriteChildEnvForKind(baseEnv, kind, thisUrl, serverPreloadUrl);
            const nextArgs = [...args];
            if (isRecord(rawOpts)) {
              nextArgs[optsIdx] = { ...rawOpts, env: nextEnv };
            } else {
              nextArgs.splice(optsIdx, 0, { env: nextEnv });
            }
            return orig(...nextArgs);
          },
        (patched, origTarget) => {
          wrapCustomPromisify(patched, origTarget, (origCustom, args) => {
            const cmd = typeof args[0] === "string" ? args[0] : "";
            const argv = Array.isArray(args[1])
              ? args[1].filter((a): a is string => typeof a === "string")
              : [];
            const kind = classifySpawnedProcess(cmd, argv, fnName === "fork");
            const optsIdx = Array.isArray(args[1]) ? 2 : 1;
            const rawOpts = args[optsIdx];
            const baseEnv =
              isRecord(rawOpts) && isRecord(rawOpts["env"])
                ? toProcessEnv(rawOpts["env"])
                : process.env;
            const nextEnv = rewriteChildEnvForKind(baseEnv, kind, thisUrl, serverPreloadUrl);
            const nextArgs = [...args];
            if (isRecord(rawOpts)) {
              nextArgs[optsIdx] = { ...rawOpts, env: nextEnv };
            } else {
              nextArgs.splice(optsIdx, 0, { env: nextEnv });
            }
            return origCustom(...nextArgs);
          });
        },
      );
    };
    patchAsyncSpawn("spawn");
    patchAsyncSpawn("fork");
    patchAsyncSpawn("execFile");
    patchAsyncSpawn("exec");

    for (const syncFn of ["spawnSync", "execSync", "execFileSync"] as const) {
      patchMethod(mutableCp, syncFn, (orig) => (...args) => {
        const cmd = typeof args[0] === "string" ? args[0] : "";
        const argv = Array.isArray(args[1])
          ? args[1].filter((a): a is string => typeof a === "string")
          : [];
        const kind = classifySpawnedProcess(cmd, argv, false);
        if (kind === "server_or_user" && isWorker) {
          tracer.markActiveUnskippable("subprocess");
        }
        return orig(...args);
      });
    }
  }

  // 2. Patch Node HTTP/fetch clients inside test runner & globalSetup
  tracer.installNodeHttpClientHooks(cjsRequire);

  // 3. Patch fs and process.env in BOTH main process (globalSetup) and workers (strict secret provenance)
  const rawFs = captureRawFs();
  const rawEnv = process.env;
  const rawHmacKey = rawEnv["SFCI_HMAC_KEY"] ?? "";
  const hmacTrackedKeys = parseHmacTrackedEnvKeys(
    rawEnv["SFCI_HMAC_TRACKED_ENV_KEYS"] ?? rawEnv["SFCI_INPUT_HMAC_TRACKED_ENV_KEYS"] ?? "",
  );
  const secretProvenance = new SecretEnvProvenance(rawEnv);
  const ioMapper = createRepoPathMapper({
    gitRoot,
    rawFs,
    collectorDir,
    ignoredInternalFiles: [thisFile, serverPreloadFile],
  });
  const PW_NOISE_ENV_PREFIXES = [
    "PLAYWRIGHT_",
    "PW_",
    "PWDEBUG",
    "TEST_WORKER_INDEX",
    "TEST_PARALLEL_INDEX",
  ];
  const ioSink: NodeIoHookSink = {
    onAssetRead(rel) {
      if (ioMapper.callerIsRepoCode()) tracer.recordFileAsset(NodePath.join(gitRoot, rel));
    },
    onDirRead(rel) {
      if (ioMapper.callerIsRepoCode()) tracer.recordDirRead(rel);
    },
    onSubprocess() {
      tracer.markActiveUnskippable("subprocess");
    },
    onWorkerThread() {
      tracer.markActiveUnskippable("background-worker");
    },
    onDlopen(kind) {
      tracer.markActiveUnskippable(kind);
    },
    onEnvRead(prop, strVal) {
      if (PW_NOISE_ENV_PREFIXES.some((p) => prop.startsWith(p))) return;
      if (!ioMapper.isDirectRepoCodeCaller()) return;
      if (isSecretEnvKey(prop)) {
        const decision = secretProvenance.classifySecretRead(
          prop,
          strVal,
          rawHmacKey,
          hmacTrackedKeys,
        );
        if (decision === "hmac_tracked") tracer.recordEnvKey(prop);
        else if (decision === "unskippable") tracer.markActiveUnskippable("secret-env");
      } else {
        tracer.recordEnvKey(prop);
      }
    },
    onEnvWrite(prop, val) {
      secretProvenance.recordWrite(prop, val, ioMapper.isDirectTrackedTestOrFixtureWriter());
    },
    onEnvDelete(prop) {
      secretProvenance.recordDelete(prop);
    },
    onFullEnvRead() {
      if (ioMapper.isDirectRepoCodeCaller()) tracer.markActiveUnskippable("full-env");
    },
  };
  installNodeFsHooks(ioSink, ioMapper, cjsRequire, rawFs);
  installEnvProxy(ioSink, rawEnv);

  // Register synchronous ESM resolve hook (Node 22.15+/24) to capture static + dynamic ESM
  // imports (including tsconfig aliases and JSON imports) in specs and globalSetup.
  if (typeof NodeModule.registerHooks === "function") {
    NodeModule.registerHooks({
      resolve(specifier, context, nextResolve) {
        const resolved = nextResolve(specifier, context);
        const childRel = resolved.url ? ioMapper.toRepoRel(resolved.url) : undefined;
        if (childRel && childRel !== ".") {
          if (tracer.hasActiveTestToken()) {
            tracer.recordRuntimeImport(childRel);
          } else {
            const parentRel = context.parentURL ? ioMapper.toRepoRel(context.parentURL) : undefined;
            if (parentRel && parentRel !== "." && parentRel !== childRel) {
              tracer.recordModuleImportEdge(parentRel, childRel);
            }
          }
        }
        return resolved;
      },
    });
  }

  NodeModule.syncBuiltinESMExports();

  // 4. Intercept CJS requires of playwright-core and playwright/lib/index + globals
  const extendedTestCache = new WeakMap<object, unknown>();
  const wrapPlaywrightTestExports = (modObj: Record<string, unknown>): Record<string, unknown> => {
    const rawTest = modObj["test"];
    if (typeof rawTest !== "function" && !isObject(rawTest)) return modObj;
    const extendFn = Reflect.get(rawTest, "extend");
    if (typeof extendFn !== "function") return modObj;
    let extended = extendedTestCache.get(rawTest);
    if (!extended) {
      extended = Reflect.apply(extendFn, rawTest, [
        {
          _sfciLifecycle: [
            async (
              { playwright }: { playwright: unknown },
              use: (val: undefined) => Promise<void>,
              testInfo: Record<string, unknown>,
            ): Promise<void> => {
              tracer.patchPlaywrightCore(playwright);
              tracer.recordConfigFromTestInfo(testInfo);
              const fileAbs = typeof testInfo["file"] === "string" ? testInfo["file"] : "";
              const relFile = fileAbs
                ? NodePath.relative(gitRoot, NodePath.resolve(fileAbs)).replaceAll("\\", "/")
                : "unknown";
              const projObj = isRecord(testInfo["project"]) ? testInfo["project"] : undefined;
              const projName =
                projObj && typeof projObj["name"] === "string" ? projObj["name"] : undefined;
              const rawTitlePath = Array.isArray(testInfo["titlePath"])
                ? testInfo["titlePath"].filter((s): s is string => typeof s === "string")
                : [];
              const titleWithoutFile =
                rawTitlePath.length > 1
                  ? rawTitlePath.slice(1)
                  : typeof testInfo["title"] === "string"
                    ? [testInfo["title"]]
                    : ["<test>"];
              const canon = canonicalPlaywrightTestId(relFile, projName, titleWithoutFile);
              const wIdx =
                typeof testInfo["workerIndex"] === "number"
                  ? String(testInfo["workerIndex"])
                  : workerId;
              const started = await tracer.beginTest({
                id: canon.id,
                file: canon.file,
                name: canon.name,
                projectName: projName,
                workerId: wIdx,
              });
              try {
                await use(undefined);
              } finally {
                const status =
                  typeof testInfo["status"] === "string" ? testInfo["status"] : undefined;
                await tracer.endTest({
                  token: started.token,
                  id: canon.id,
                  file: canon.file,
                  name: canon.name,
                  projectName: projName,
                  workerId: wIdx,
                  order: started.order,
                  startedAtMs: started.startedAtMs,
                  status,
                });
                tracer.appendCompletedTestSync(shardDirEnv, started.token);
              }
            },
            { auto: "all-hooks-included", box: true, timeout: 0 },
          ],
        },
      ]);
      extendedTestCache.set(rawTest, extended);
    }
    const clone: Record<string, unknown> = {};
    for (const key of Object.keys(modObj)) {
      clone[key] = key === "test" ? extended : modObj[key];
    }
    return clone;
  };

  const moduleProto: unknown = NodeModule.Module.prototype;
  const resolveFilenameFn = Reflect.get(NodeModule.Module, "_resolveFilename");
  if (isObject(moduleProto)) {
    const wrappedExportsCache = new WeakMap<object, Record<string, unknown>>();
    patchProtoMethod(
      moduleProto,
      "require",
      (origRequire) =>
        function patchedRequire(this: unknown, id: unknown, ...rest: unknown[]) {
          if (typeof id === "string" && typeof resolveFilenameFn === "function") {
            try {
              const resolvedPath: unknown = Reflect.apply(resolveFilenameFn, NodeModule.Module, [
                id,
                this,
              ]);
              if (typeof resolvedPath === "string") {
                const childRel = ioMapper.toRepoRel(resolvedPath);
                if (childRel && childRel !== ".") {
                  if (tracer.hasActiveTestToken()) {
                    tracer.recordRuntimeImport(childRel);
                  } else {
                    const parentFile =
                      isRecord(this) && typeof this["filename"] === "string"
                        ? this["filename"]
                        : undefined;
                    const parentRel = parentFile ? ioMapper.toRepoRel(parentFile) : undefined;
                    if (parentRel && parentRel !== "." && parentRel !== childRel) {
                      tracer.recordModuleImportEdge(parentRel, childRel);
                    }
                  }
                }
              }
            } catch {
              // ignore unresolvable require probes; origRequire reports real errors
            }
          }
          const loaded = origRequire.call(this, id, ...rest);
          if (typeof id !== "string" || !isObject(loaded)) return loaded;
          const normId = id.replaceAll("\\", "/");
          if (
            normId === "playwright-core" ||
            normId.endsWith("/playwright-core") ||
            normId.endsWith("/playwright-core/index.js") ||
            normId === "playwright" ||
            normId.endsWith("/playwright/index.js")
          ) {
            tracer.patchPlaywrightCore(loaded);
            return loaded;
          }
          if (
            normId === "./globals" ||
            normId === "../globals" ||
            normId.endsWith("/playwright/lib/globals.js") ||
            normId.endsWith("/playwright/lib/globals")
          ) {
            const getInfo = Reflect.get(loaded, "currentTestInfo");
            const setInfo = Reflect.get(loaded, "setCurrentTestInfo");
            if (typeof getInfo === "function" && typeof setInfo === "function") {
              tracer.setCurrentTestInfoGetter(() => Reflect.apply(getInfo, loaded, []));
            }
            const getLoading = Reflect.get(loaded, "currentlyLoadingFileSuite");
            if (typeof getLoading === "function") {
              tracer.setLoadingFileSuiteGetter(() => Reflect.apply(getLoading, loaded, []));
            }
            return loaded;
          }
          if (
            normId === "./lib/index" ||
            normId === "./lib/index.js" ||
            normId.endsWith("/playwright/lib/index") ||
            normId.endsWith("/playwright/lib/index.js")
          ) {
            if (
              isRecord(loaded) &&
              Reflect.get(loaded, "test") !== undefined &&
              Reflect.get(loaded, "defineConfig") !== undefined
            ) {
              const cached = wrappedExportsCache.get(loaded);
              if (cached) return cached;
              const wrapped = wrapPlaywrightTestExports(loaded);
              wrappedExportsCache.set(loaded, wrapped);
              return wrapped;
            }
          }
          return loaded;
        },
    );
  }

  process.on("exit", () => {
    tracer.writeShardSync(shardDirEnv);
  });
}
