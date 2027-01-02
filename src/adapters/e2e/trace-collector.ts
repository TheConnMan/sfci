import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import type {
  BackgroundFrameSpan,
  BrowserContextSpan,
  ClientRequestRecord,
  DbEventSpan,
  ServerBootSpan,
  ServerRequestSpan,
  SocketEventSpan,
  SpanEdges,
  SuiteSetupSpan,
  TokenMap,
  TraceSpan,
} from "../../domain/e2e-merge.ts";
import { isSecretEnvKey } from "../../domain/selector.ts";
import {
  type TestRecord,
  UNSKIPPABLE_REASONS,
  type UnskippableReason,
} from "../../domain/types.ts";

/**
 * Result of loading every PID-scoped NDJSON trace file in a collector directory.
 *
 * Fail-open contract: a truncated or corrupt file never silently drops the rest of
 * the run. Complete spans are kept, and the affected servers are reported in
 * `incompleteServerIds` (or `unknownIncomplete` when no serverId could be read)
 * so callers can mark contacting tests `incomplete-server-trace`.
 */
export interface TraceCollection {
  spans: TraceSpan[];
  truncatedFiles: string[];
  corruptLines: number;
  incompleteServerIds: string[];
  unknownIncomplete: boolean;
  scrubbed: boolean;
  scrubbedServerIds: string[];
  scrubbedTestTokens: string[];
  /**
   * True when a scrubbed span's serverId or testToken was itself redacted, or
   * when a scrubbed span carries neither identity. Such payloads cannot be
   * attributed safely, so callers must fail open (`redacted-secret` on all tests).
   */
  scrubbedUnattributed: boolean;
  diagnostics: string[];
}

export interface TraceCollectorPort {
  load(dir: string): TraceCollection;
}

const URL_CRED_RE = /:\/\/[^/\s@"'\\]+:[^/\s@"'\\]+@/g;
const SPAN_KINDS = new Set([
  "server_boot",
  "suite_setup",
  "server_request",
  "browser_context",
  "db_event",
  "background_frame",
  "socket_event",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function redactHash(needle: string): string {
  return NodeCrypto.createHash("sha256").update(needle).digest("hex").slice(0, 8);
}

/**
 * Secret needles mirror the graph store scrubber: values of secret-like env keys
 * (minimum length 5), tracked env keys (minimum length 3), plus every value of
 * SFCI_HMAC_KEY, including JSON-escaped forms and trimmed lines of multi-line values. Only lengths are ever handled in
 * memory here; needles are never written to diagnostics or output.
 */
function parseTrackedEnvKeys(env: Readonly<Record<string, string | undefined>>): Set<string> {
  const raw = (
    env["SFCI_HMAC_TRACKED_ENV_KEYS"] ||
    env["SFCI_INPUT_HMAC_TRACKED_ENV_KEYS"] ||
    ""
  ).trim();
  if (!raw) return new Set();
  if (raw.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return new Set(
          parsed
            .filter((item): item is string => typeof item === "string")
            .map((s) => s.trim())
            .filter(Boolean),
        );
      }
    } catch {
      // fall through
    }
  }
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );
}

export function collectSecretNeedles(env: Readonly<Record<string, string | undefined>>): string[] {
  const map = new Map<string, true>();
  const trackedKeys = parseTrackedEnvKeys(env);
  for (const [key, value] of Object.entries(env)) {
    if (!value) continue;
    if (key === "SFCI_HMAC_TRACKED_ENV_KEYS" || key === "SFCI_INPUT_HMAC_TRACKED_ENV_KEYS") {
      continue;
    }
    const isHmac = key === "SFCI_HMAC_KEY";
    const isTracked = trackedKeys.has(key);
    if (!isHmac && !isTracked && !isSecretEnvKey(key)) continue;
    const minLen = isHmac ? 1 : isTracked ? 3 : 5;
    if (value.length < minLen) continue;
    const addVariants = (raw: string): void => {
      const jsonEsc = JSON.stringify(raw).slice(1, -1);
      for (const cand of [raw, jsonEsc]) {
        if (cand.length >= minLen) map.set(cand, true);
      }
    };
    addVariants(value);
    if (value.includes("\n") || value.includes("\r")) {
      for (const line of value.split(/\r?\n/)) {
        const stripped = line.trim();
        if (stripped.length >= 8) addVariants(stripped);
      }
    }
  }
  return [...map.keys()].sort((a, b) => b.length - a.length);
}

export function redactSecretsInText(
  text: string,
  needles: readonly string[],
): { value: string; changed: boolean } {
  let out = text;
  let changed = false;
  for (const needle of needles) {
    if (out.includes(needle)) {
      out = out.replaceAll(needle, `<redacted:${redactHash(needle)}>`);
      changed = true;
    }
  }
  URL_CRED_RE.lastIndex = 0;
  if (URL_CRED_RE.test(out)) {
    URL_CRED_RE.lastIndex = 0;
    out = out.replace(URL_CRED_RE, "://<redacted>@");
    changed = true;
  }
  URL_CRED_RE.lastIndex = 0;
  return { value: out, changed };
}

function scrubValue(
  value: unknown,
  needles: readonly string[],
): { value: unknown; changed: boolean } {
  if (typeof value === "string") return redactSecretsInText(value, needles);
  if (Array.isArray(value)) {
    let changed = false;
    const out = value.map((item) => {
      const r = scrubValue(item, needles);
      if (r.changed) changed = true;
      return r.value;
    });
    return { value: out, changed };
  }
  if (isRecord(value)) {
    let changed = false;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      const r = scrubValue(v, needles);
      if (r.changed) changed = true;
      out[k] = r.value;
    }
    return { value: out, changed };
  }
  return { value, changed: false };
}

function markSpanEdgesRedacted<T extends SpanEdges>(span: T): T {
  span.unskippable = true;
  if (span.unskippableReason === undefined) {
    span.unskippableReason = "redacted-secret";
  }
  return span;
}

function spanServerId(span: TraceSpan): string | undefined {
  switch (span.kind) {
    case "server_boot":
    case "server_request":
    case "background_frame":
      return span.serverId;
    case "db_event":
    case "socket_event":
      return span.serverId;
    default:
      return undefined;
  }
}

function spanTestToken(span: TraceSpan): string | undefined {
  switch (span.kind) {
    case "server_request":
    case "browser_context":
    case "db_event":
    case "socket_event":
      return span.testToken;
    default:
      return undefined;
  }
}

/**
 * Scrub every string in a span. Edge-carrying spans are marked
 * `unskippable: redacted-secret` because redaction proves the payload carried a
 * secret-like value; db_event/socket_event spans have no edge flag, so the
 * collection-level scrubbed server/token lists carry the taint instead.
 */
export function scrubTraceSpan(
  span: TraceSpan,
  needles: readonly string[],
): { span: TraceSpan; changed: boolean } {
  const result = scrubValue(span, needles);
  if (!result.changed) return { span, changed: false };
  const reparsed = parseTraceValue(result.value);
  if (reparsed === undefined) {
    // Scrubbing only rewrites strings, so a valid span must reparse. Treat any
    // surprise as fully redacted: drop edges and taint instead of leaking.
    return {
      span: {
        kind: "background_frame",
        serverId: "redacted",
        hasRepoCode: false,
        unskippable: true,
        unskippableReason: "redacted-secret",
      },
      changed: true,
    };
  }
  switch (reparsed.kind) {
    case "server_boot":
    case "suite_setup":
    case "server_request":
    case "browser_context":
    case "background_frame":
      return { span: markSpanEdgesRedacted(reparsed), changed: true };
    case "db_event":
    case "socket_event":
      return { span: reparsed, changed: true };
  }
}

type FieldResult<T> = { ok: true; value: T } | { ok: false };

function reqString(rec: Record<string, unknown>, key: string): FieldResult<string> {
  const v = rec[key];
  return typeof v === "string" && v.length > 0 ? { ok: true, value: v } : { ok: false };
}

function optString(rec: Record<string, unknown>, key: string): FieldResult<string | undefined> {
  const v = rec[key];
  if (v === undefined) return { ok: true, value: undefined };
  return typeof v === "string" ? { ok: true, value: v } : { ok: false };
}

function optNumber(rec: Record<string, unknown>, key: string): FieldResult<number | undefined> {
  const v = rec[key];
  if (v === undefined) return { ok: true, value: undefined };
  return typeof v === "number" && Number.isFinite(v) ? { ok: true, value: v } : { ok: false };
}

function optBool(rec: Record<string, unknown>, key: string): FieldResult<boolean | undefined> {
  const v = rec[key];
  if (v === undefined) return { ok: true, value: undefined };
  return typeof v === "boolean" ? { ok: true, value: v } : { ok: false };
}

function stringArray(rec: Record<string, unknown>, key: string): FieldResult<string[] | undefined> {
  const v = rec[key];
  if (v === undefined) return { ok: true, value: undefined };
  if (!Array.isArray(v) || !v.every((item) => typeof item === "string")) return { ok: false };
  return { ok: true, value: [...v] };
}

function parseUnskippableReason(
  rec: Record<string, unknown>,
): FieldResult<UnskippableReason | undefined> {
  const v = rec["unskippableReason"];
  if (v === undefined) return { ok: true, value: undefined };
  if (typeof v !== "string") return { ok: false };
  for (const allowed of UNSKIPPABLE_REASONS) {
    if (allowed === v) return { ok: true, value: allowed };
  }
  return { ok: false };
}

interface EdgeFields {
  edges: SpanEdges;
}

function readEdgeFields(rec: Record<string, unknown>): FieldResult<EdgeFields> {
  const modules = stringArray(rec, "modules");
  const functions = stringArray(rec, "functions");
  const assets = stringArray(rec, "assets");
  const envKeys = stringArray(rec, "envKeys");
  const dirReads = stringArray(rec, "dirReads");
  const dbReads = stringArray(rec, "dbReads");
  const dbWrites = stringArray(rec, "dbWrites");
  const mutates = stringArray(rec, "mutates");
  const unskippable = optBool(rec, "unskippable");
  const reason = parseUnskippableReason(rec);
  const parts = [
    modules,
    functions,
    assets,
    envKeys,
    dirReads,
    dbReads,
    dbWrites,
    mutates,
    unskippable,
    reason,
  ];
  if (parts.some((p) => !p.ok)) return { ok: false };
  const edges: SpanEdges = {};
  if (modules.ok && modules.value !== undefined) edges.modules = modules.value;
  if (functions.ok && functions.value !== undefined) edges.functions = functions.value;
  if (assets.ok && assets.value !== undefined) edges.assets = assets.value;
  if (envKeys.ok && envKeys.value !== undefined) edges.envKeys = envKeys.value;
  if (dirReads.ok && dirReads.value !== undefined) edges.dirReads = dirReads.value;
  if (dbReads.ok && dbReads.value !== undefined) edges.dbReads = dbReads.value;
  if (dbWrites.ok && dbWrites.value !== undefined) edges.dbWrites = dbWrites.value;
  if (mutates.ok && mutates.value !== undefined) edges.mutates = mutates.value;
  if (unskippable.ok && unskippable.value !== undefined) edges.unskippable = unskippable.value;
  if (reason.ok && reason.value !== undefined) edges.unskippableReason = reason.value;
  return { ok: true, value: { edges } };
}

/**
 * Validate one decoded JSON value as a TraceSpan and rebuild a clean object
 * holding only known fields. Unknown fields are dropped so stray payloads
 * (including secrets) cannot ride through the collector into the merger.
 * Returns undefined for malformed spans; callers fail open.
 */
export function parseTraceValue(raw: unknown): TraceSpan | undefined {
  if (!isRecord(raw)) return undefined;
  const kind = raw["kind"];
  if (typeof kind !== "string" || !SPAN_KINDS.has(kind)) return undefined;
  const edgeResult = readEdgeFields(raw);
  if (!edgeResult.ok) return undefined;
  const edges = edgeResult.value.edges;

  switch (kind) {
    case "server_boot": {
      const serverId = reqString(raw, "serverId");
      const host = optString(raw, "host");
      const port = optNumber(raw, "port");
      const startedAtMs = optNumber(raw, "startedAtMs");
      const endedAtMs = optNumber(raw, "endedAtMs");
      if (!serverId.ok || !host.ok || !port.ok || !startedAtMs.ok || !endedAtMs.ok)
        return undefined;
      let endpoints: ServerBootSpan["endpoints"];
      const rawEndpoints = raw["endpoints"];
      if (rawEndpoints !== undefined) {
        if (!Array.isArray(rawEndpoints)) return undefined;
        endpoints = [];
        for (const ep of rawEndpoints) {
          if (!isRecord(ep)) return undefined;
          const epHost = reqString(ep, "host");
          const epPort = optNumber(ep, "port");
          if (!epHost.ok || !epPort.ok || epPort.value === undefined) return undefined;
          endpoints.push({ host: epHost.value, port: epPort.value });
        }
      }
      const span: ServerBootSpan = { ...edges, kind: "server_boot", serverId: serverId.value };
      if (host.value !== undefined) span.host = host.value;
      if (port.value !== undefined) span.port = port.value;
      if (endpoints !== undefined) span.endpoints = endpoints;
      if (startedAtMs.value !== undefined) span.startedAtMs = startedAtMs.value;
      if (endedAtMs.value !== undefined) span.endedAtMs = endedAtMs.value;
      return span;
    }
    case "suite_setup": {
      const setupId = reqString(raw, "setupId");
      const dependent = stringArray(raw, "dependentTestIds");
      const storage = stringArray(raw, "storageStateAssets");
      if (!setupId.ok || !dependent.ok || !storage.ok) return undefined;
      const span: SuiteSetupSpan = { ...edges, kind: "suite_setup", setupId: setupId.value };
      if (dependent.value !== undefined) span.dependentTestIds = dependent.value;
      if (storage.value !== undefined) span.storageStateAssets = storage.value;
      return span;
    }
    case "server_request": {
      const serverId = reqString(raw, "serverId");
      const host = optString(raw, "host");
      const port = optNumber(raw, "port");
      const reqId = optString(raw, "reqId");
      const testToken = optString(raw, "testToken");
      const completed = optBool(raw, "completed");
      const isRedirect = optBool(raw, "isRedirect");
      const startedAtMs = optNumber(raw, "startedAtMs");
      const endedAtMs = optNumber(raw, "endedAtMs");
      const mutatesState = optBool(raw, "mutatesState");
      if (
        !serverId.ok ||
        !host.ok ||
        !port.ok ||
        !reqId.ok ||
        !testToken.ok ||
        !completed.ok ||
        !isRedirect.ok ||
        !startedAtMs.ok ||
        !endedAtMs.ok ||
        !mutatesState.ok
      ) {
        return undefined;
      }
      const span: ServerRequestSpan = {
        ...edges,
        kind: "server_request",
        serverId: serverId.value,
        completed: completed.value ?? false,
      };
      if (isRedirect.value !== undefined) span.isRedirect = isRedirect.value;
      if (host.value !== undefined) span.host = host.value;
      if (port.value !== undefined) span.port = port.value;
      if (reqId.value !== undefined) span.reqId = reqId.value;
      if (testToken.value !== undefined) span.testToken = testToken.value;
      if (startedAtMs.value !== undefined) span.startedAtMs = startedAtMs.value;
      if (endedAtMs.value !== undefined) span.endedAtMs = endedAtMs.value;
      if (mutatesState.value !== undefined) span.mutatesState = mutatesState.value;
      return span;
    }
    case "browser_context": {
      const contextId = reqString(raw, "contextId");
      const testToken = reqString(raw, "testToken");
      const workerId = optString(raw, "workerId");
      const order = optNumber(raw, "order");
      const mutatesState = optBool(raw, "mutatesState");
      const closedAfter = optBool(raw, "closedAfter");
      const storage = stringArray(raw, "storageStateAssets");
      if (
        !contextId.ok ||
        !testToken.ok ||
        !workerId.ok ||
        !order.ok ||
        !mutatesState.ok ||
        !closedAfter.ok ||
        !storage.ok
      ) {
        return undefined;
      }
      const span: BrowserContextSpan = {
        ...edges,
        kind: "browser_context",
        contextId: contextId.value,
        testToken: testToken.value,
      };
      if (workerId.value !== undefined) span.workerId = workerId.value;
      if (order.value !== undefined) span.order = order.value;
      if (mutatesState.value !== undefined) span.mutatesState = mutatesState.value;
      if (closedAfter.value !== undefined) span.closedAfter = closedAfter.value;
      if (storage.value !== undefined) span.storageStateAssets = storage.value;
      return span;
    }
    case "db_event": {
      const dbInstanceId = reqString(raw, "dbInstanceId");
      const operation = raw["operation"];
      if (!dbInstanceId.ok) return undefined;
      if (operation !== "read" && operation !== "write" && operation !== "reset") return undefined;
      const testToken = optString(raw, "testToken");
      const serverId = optString(raw, "serverId");
      const reqId = optString(raw, "reqId");
      const workerId = optString(raw, "workerId");
      const order = optNumber(raw, "order");
      const startedAtMs = optNumber(raw, "startedAtMs");
      const endedAtMs = optNumber(raw, "endedAtMs");
      const completedAtMs = optNumber(raw, "completedAtMs");
      const tables = stringArray(raw, "tables");
      const resetKindRaw = raw["resetKind"];
      if (
        !testToken.ok ||
        !serverId.ok ||
        !reqId.ok ||
        !workerId.ok ||
        !order.ok ||
        !startedAtMs.ok ||
        !endedAtMs.ok ||
        !completedAtMs.ok ||
        !tables.ok
      ) {
        return undefined;
      }
      if (
        resetKindRaw !== undefined &&
        resetKindRaw !== "drop_schema_cascade" &&
        resetKindRaw !== "truncate" &&
        resetKindRaw !== "fresh_schema"
      ) {
        return undefined;
      }
      const span: DbEventSpan = {
        kind: "db_event",
        dbInstanceId: dbInstanceId.value,
        operation,
      };
      if (testToken.value !== undefined) span.testToken = testToken.value;
      if (serverId.value !== undefined) span.serverId = serverId.value;
      if (reqId.value !== undefined) span.reqId = reqId.value;
      if (workerId.value !== undefined) span.workerId = workerId.value;
      if (order.value !== undefined) span.order = order.value;
      if (startedAtMs.value !== undefined) span.startedAtMs = startedAtMs.value;
      if (endedAtMs.value !== undefined) span.endedAtMs = endedAtMs.value;
      if (completedAtMs.value !== undefined) span.completedAtMs = completedAtMs.value;
      if (tables.value !== undefined) span.tables = tables.value;
      if (resetKindRaw !== undefined) span.resetKind = resetKindRaw;
      return span;
    }
    case "background_frame": {
      const serverId = reqString(raw, "serverId");
      const hasRepoCode = optBool(raw, "hasRepoCode");
      const startedAtMs = optNumber(raw, "startedAtMs");
      const endedAtMs = optNumber(raw, "endedAtMs");
      const mutatesState = optBool(raw, "mutatesState");
      if (!serverId.ok || !hasRepoCode.ok || !startedAtMs.ok || !endedAtMs.ok || !mutatesState.ok) {
        return undefined;
      }
      const span: BackgroundFrameSpan = {
        ...edges,
        kind: "background_frame",
        serverId: serverId.value,
        // Fail open: a missing flag must not let the merger silently drop a
        // background frame that may carry repo code.
        hasRepoCode: hasRepoCode.value ?? true,
      };
      if (startedAtMs.value !== undefined) span.startedAtMs = startedAtMs.value;
      if (endedAtMs.value !== undefined) span.endedAtMs = endedAtMs.value;
      if (mutatesState.value !== undefined) span.mutatesState = mutatesState.value;
      return span;
    }
    case "socket_event": {
      const host = reqString(raw, "host");
      const port = optNumber(raw, "port");
      const hooked = optBool(raw, "hookedDbDriver");
      const testToken = optString(raw, "testToken");
      const serverId = optString(raw, "serverId");
      const dbInstanceId = optString(raw, "dbInstanceId");
      if (
        !host.ok ||
        !port.ok ||
        port.value === undefined ||
        !hooked.ok ||
        hooked.value === undefined ||
        !testToken.ok ||
        !serverId.ok ||
        !dbInstanceId.ok
      ) {
        return undefined;
      }
      const span: SocketEventSpan = {
        kind: "socket_event",
        host: host.value,
        port: port.value,
        hookedDbDriver: hooked.value,
      };
      if (testToken.value !== undefined) span.testToken = testToken.value;
      if (serverId.value !== undefined) span.serverId = serverId.value;
      if (dbInstanceId.value !== undefined) span.dbInstanceId = dbInstanceId.value;
      return span;
    }
    default:
      return undefined;
  }
}

function emptyCollection(): TraceCollection {
  return {
    spans: [],
    truncatedFiles: [],
    corruptLines: 0,
    incompleteServerIds: [],
    unknownIncomplete: false,
    scrubbed: false,
    scrubbedServerIds: [],
    scrubbedTestTokens: [],
    scrubbedUnattributed: false,
    diagnostics: [],
  };
}

function sortUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort();
}

function finalizeCollection(col: TraceCollection): TraceCollection {
  col.incompleteServerIds = sortUnique(col.incompleteServerIds);
  col.scrubbedServerIds = sortUnique(col.scrubbedServerIds);
  col.scrubbedTestTokens = sortUnique(col.scrubbedTestTokens);
  col.truncatedFiles = sortUnique(col.truncatedFiles);
  return col;
}

function absorbScrubbed(col: TraceCollection, original: TraceSpan, scrubbedSpan: TraceSpan): void {
  col.scrubbed = true;
  // Only scrubbed identities may be stored: the original serverId or testToken
  // can itself contain the secret that triggered redaction.
  const serverId = spanServerId(scrubbedSpan);
  if (serverId !== undefined) col.scrubbedServerIds.push(serverId);
  const token = spanTestToken(scrubbedSpan);
  if (token !== undefined) col.scrubbedTestTokens.push(token);
  const identityRedacted = spanServerId(original) !== serverId || spanTestToken(original) !== token;
  if (identityRedacted || (serverId === undefined && token === undefined)) {
    col.scrubbedUnattributed = true;
  }
}

/**
 * Scrub a batch of in-memory TraceSpans (for example generated browser or
 * setup spans in `cli.ts finalize-e2e` and `playwright-runner.ts`) through
 * the exact same secret-redaction and taint-attribution pipeline used by
 * `NdjsonTraceCollector.load`.
 */
export function scrubTraceSpans(
  spans: readonly TraceSpan[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): {
  spans: TraceSpan[];
  scrubbed: boolean;
  scrubbedServerIds: string[];
  scrubbedTestTokens: string[];
  scrubbedUnattributed: boolean;
} {
  const col = emptyCollection();
  const needles = collectSecretNeedles(env);
  for (const span of spans) {
    const cloned = parseTraceValue(JSON.parse(JSON.stringify(span)));
    const source = cloned ?? span;
    const scrubbed = scrubTraceSpan(source, needles);
    if (scrubbed.changed) absorbScrubbed(col, source, scrubbed.span);
    col.spans.push(scrubbed.span);
  }
  const finalized = finalizeCollection(col);
  return {
    spans: finalized.spans,
    scrubbed: finalized.scrubbed,
    scrubbedServerIds: finalized.scrubbedServerIds,
    scrubbedTestTokens: finalized.scrubbedTestTokens,
    scrubbedUnattributed: finalized.scrubbedUnattributed,
  };
}

/**
 * Scrub additional in-memory spans and fold their spans and redaction taints
 * directly into an existing `TraceCollection` before `applyTraceCollectionTaints`.
 */
export function absorbAdditionalSpansIntoCollection(
  collection: TraceCollection,
  extraSpans: readonly TraceSpan[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): TraceSpan[] {
  const res = scrubTraceSpans(extraSpans, env);
  collection.spans.push(...res.spans);
  if (res.scrubbed) {
    collection.scrubbed = true;
    collection.scrubbedServerIds = sortUnique([
      ...collection.scrubbedServerIds,
      ...res.scrubbedServerIds,
    ]);
    collection.scrubbedTestTokens = sortUnique([
      ...collection.scrubbedTestTokens,
      ...res.scrubbedTestTokens,
    ]);
    if (res.scrubbedUnattributed) collection.scrubbedUnattributed = true;
  }
  return res.spans;
}

/**
 * Reads PID-scoped `*.ndjson` / `*.jsonl` TraceSpan files from a collector
 * directory (for example `12345.ndjson`, one file per instrumented server
 * process). Files are processed in name order and line order is preserved.
 *
 * A partial trailing line (file does not end with a newline and the last
 * segment is not a valid span) marks that file truncated: complete spans are
 * kept, the file's servers join `incompleteServerIds`, and callers must fail
 * open with `incomplete-server-trace` instead of trusting the partial data.
 * A corrupt complete line does the same. Never throws on bad trace data.
 */
export class NdjsonTraceCollector implements TraceCollectorPort {
  private readonly env: Readonly<Record<string, string | undefined>>;

  constructor(env: Readonly<Record<string, string | undefined>> = process.env) {
    this.env = env;
  }

  load(dir: string): TraceCollection {
    const col = emptyCollection();
    const needles = collectSecretNeedles(this.env);
    let entries: string[];
    let rootReal: string;
    try {
      const stat = NodeFS.statSync(dir);
      if (!stat.isDirectory()) {
        col.unknownIncomplete = true;
        col.diagnostics.push(`trace collector path is not a directory`);
        return finalizeCollection(col);
      }
      rootReal = NodeFS.realpathSync(dir);
      entries = NodeFS.readdirSync(dir).sort();
    } catch {
      col.unknownIncomplete = true;
      col.diagnostics.push(`trace collector directory unreadable`);
      return finalizeCollection(col);
    }

    for (const name of entries) {
      const lower = name.toLowerCase();
      if (!lower.endsWith(".ndjson") && !lower.endsWith(".jsonl")) continue;
      const full = NodePath.join(dir, name);
      let text: string;
      try {
        const real = NodeFS.realpathSync(full);
        const rel = NodePath.relative(rootReal, real);
        if (rel.startsWith("..") || NodePath.isAbsolute(rel)) {
          col.unknownIncomplete = true;
          col.diagnostics.push(`${name}: trace file escapes collector directory; skipped`);
          continue;
        }
        if (!NodeFS.statSync(real).isFile()) continue;
        text = NodeFS.readFileSync(real, "utf-8");
      } catch {
        col.unknownIncomplete = true;
        col.truncatedFiles.push(name);
        col.diagnostics.push(`${name}: trace file unreadable`);
        continue;
      }
      this.loadFileText(col, name, text, needles);
    }
    return finalizeCollection(col);
  }

  private loadFileText(
    col: TraceCollection,
    name: string,
    text: string,
    needles: readonly string[],
  ): void {
    const hadTrailingNewline = text === "" || text.endsWith("\n");
    const segments = text.split("\n");
    const fileServerIds: string[] = [];
    let fileBad = false;
    let fileTruncated = false;

    for (let i = 0; i < segments.length; i++) {
      const segmentRaw = segments[i] ?? "";
      const segment = segmentRaw.endsWith("\r") ? segmentRaw.slice(0, -1) : segmentRaw;
      const isLast = i === segments.length - 1;
      if (segment.trim() === "") continue;
      let parsed: TraceSpan | undefined;
      try {
        parsed = parseTraceValue(JSON.parse(segment));
      } catch {
        parsed = undefined;
      }
      if (parsed === undefined) {
        if (isLast && !hadTrailingNewline) {
          fileBad = true;
          fileTruncated = true;
        } else {
          fileBad = true;
          col.corruptLines += 1;
        }
        continue;
      }
      const scrubbed = scrubTraceSpan(parsed, needles);
      if (scrubbed.changed) absorbScrubbed(col, parsed, scrubbed.span);
      col.spans.push(scrubbed.span);
      const sid = spanServerId(scrubbed.span);
      if (sid !== undefined) fileServerIds.push(sid);
    }

    if (fileBad) {
      col.truncatedFiles.push(name);
      if (fileTruncated) {
        col.diagnostics.push(`${name}: partial trailing line; server trace incomplete`);
      } else {
        col.diagnostics.push(`${name}: corrupt trace line(s); server trace incomplete`);
      }
      if (fileServerIds.length > 0) {
        col.incompleteServerIds.push(...fileServerIds);
      } else {
        col.unknownIncomplete = true;
      }
    }
  }
}

export interface InMemoryTraceCollectorOptions {
  incompleteServerIds?: string[] | undefined;
  unknownIncomplete?: boolean | undefined;
  env?: Readonly<Record<string, string | undefined>> | undefined;
}

/**
 * In-memory fake: holds spans added via the constructor or `addSpan`, applies
 * the same secret scrubbing on load, and reports caller-supplied incompleteness.
 */
export class InMemoryTraceCollector implements TraceCollectorPort {
  private readonly spans: TraceSpan[];
  private readonly incompleteServerIds: string[];
  private readonly unknownIncomplete: boolean;
  private readonly env: Readonly<Record<string, string | undefined>>;

  constructor(
    initialSpans: readonly TraceSpan[] = [],
    options: InMemoryTraceCollectorOptions = {},
  ) {
    this.spans = [...initialSpans];
    this.incompleteServerIds = [...(options.incompleteServerIds ?? [])];
    this.unknownIncomplete = options.unknownIncomplete ?? false;
    this.env = options.env ?? process.env;
  }

  addSpan(span: TraceSpan): void {
    this.spans.push(span);
  }

  load(_dir: string): TraceCollection {
    const col = emptyCollection();
    const needles = collectSecretNeedles(this.env);
    for (const span of this.spans) {
      const cloned = parseTraceValue(JSON.parse(JSON.stringify(span)));
      const source = cloned ?? span;
      const scrubbed = scrubTraceSpan(source, needles);
      if (scrubbed.changed) absorbScrubbed(col, source, scrubbed.span);
      col.spans.push(scrubbed.span);
    }
    col.incompleteServerIds.push(...this.incompleteServerIds);
    col.unknownIncomplete = this.unknownIncomplete;
    return finalizeCollection(col);
  }
}

const COLLECTOR_LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"]);

function collectorEndpointKey(host: string, port: number): string {
  const lower = host.trim().toLowerCase();
  const normalized = COLLECTOR_LOOPBACK_HOSTS.has(lower) ? "loopback" : lower;
  return `${normalized}:${port}`;
}

function resolveCollectorTokenTestId(tokenMap: TokenMap, token: string): string | undefined {
  const entry = tokenMap[token];
  if (entry === undefined) return undefined;
  return typeof entry === "string" ? entry : entry.testId;
}

export function buildServerTestContacts(
  spans: readonly TraceSpan[],
  clientRequests: readonly ClientRequestRecord[],
  tokenMap: TokenMap,
): Map<string, Set<string>> {
  const contacts = new Map<string, Set<string>>();
  const endpointToServer = new Map<string, string>();
  const link = (serverId: string, testId: string): void => {
    let set = contacts.get(serverId);
    if (!set) {
      set = new Set();
      contacts.set(serverId, set);
    }
    set.add(testId);
  };
  const registerEndpoint = (serverId: string, host: string, port: number): void => {
    const key = collectorEndpointKey(host, port);
    if (!endpointToServer.has(key)) endpointToServer.set(key, serverId);
  };

  for (const span of spans) {
    if (span.kind === "server_boot") {
      if (span.host !== undefined && span.port !== undefined) {
        registerEndpoint(span.serverId, span.host, span.port);
      }
      for (const ep of span.endpoints ?? []) registerEndpoint(span.serverId, ep.host, ep.port);
    } else if (span.kind === "server_request") {
      if (span.host !== undefined && span.port !== undefined) {
        registerEndpoint(span.serverId, span.host, span.port);
      }
      if (span.testToken !== undefined) {
        const testId = resolveCollectorTokenTestId(tokenMap, span.testToken);
        if (testId !== undefined) link(span.serverId, testId);
      }
    } else if (span.kind === "db_event" || span.kind === "socket_event") {
      if (span.serverId !== undefined && span.testToken !== undefined) {
        const testId = resolveCollectorTokenTestId(tokenMap, span.testToken);
        if (testId !== undefined) link(span.serverId, testId);
      }
    }
  }

  for (const cr of clientRequests) {
    const testId = resolveCollectorTokenTestId(tokenMap, cr.testToken);
    if (testId === undefined) continue;
    const serverId = cr.serverId ?? endpointToServer.get(collectorEndpointKey(cr.host, cr.port));
    if (serverId !== undefined) link(serverId, testId);
  }
  return contacts;
}

function applyTestTaint(
  tests: TestRecord[],
  testIds: ReadonlySet<string> | undefined,
  reason: UnskippableReason,
): void {
  for (const test of tests) {
    if (testIds !== undefined && !testIds.has(test.id)) continue;
    if (!test.unskippable) {
      test.unskippable = true;
      test.unskippableReason = reason;
    } else if (test.unskippableReason === undefined) {
      test.unskippableReason = reason;
    }
  }
}

/**
 * Single canonical collector-level taint propagator shared by `cli.ts merge-e2e`
 * and `playwright-runner.ts`. Must run BEFORE `mergeDistributedTraces` so
 * incomplete-trace and secret-redaction taints propagate across DB and browser
 * context causal edges.
 */
export function applyTraceCollectionTaints(
  tests: TestRecord[],
  collection: TraceCollection,
  clientRequests: readonly ClientRequestRecord[],
  tokenMap: TokenMap,
): void {
  const contacts = buildServerTestContacts(collection.spans, clientRequests, tokenMap);
  if (collection.unknownIncomplete) {
    applyTestTaint(tests, undefined, "incomplete-server-trace");
  }
  for (const serverId of collection.incompleteServerIds) {
    const contacted = contacts.get(serverId);
    applyTestTaint(
      tests,
      contacted !== undefined && contacted.size > 0 ? contacted : undefined,
      "incomplete-server-trace",
    );
  }
  const scrubbedTestIds = new Set<string>();
  let scrubbedOrphaned = collection.scrubbedUnattributed;
  for (const token of collection.scrubbedTestTokens) {
    const testId = resolveCollectorTokenTestId(tokenMap, token);
    if (testId !== undefined) scrubbedTestIds.add(testId);
    else scrubbedOrphaned = true;
  }
  if (scrubbedTestIds.size > 0) applyTestTaint(tests, scrubbedTestIds, "redacted-secret");
  for (const serverId of collection.scrubbedServerIds) {
    const contacted = contacts.get(serverId);
    if (contacted !== undefined && contacted.size > 0) {
      applyTestTaint(tests, contacted, "redacted-secret");
    } else {
      scrubbedOrphaned = true;
    }
  }
  if (scrubbedOrphaned) {
    applyTestTaint(tests, undefined, "redacted-secret");
  }
}
