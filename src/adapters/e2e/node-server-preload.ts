/**
 * Node `--import` E2E server preload for sfci v2.
 *
 * Zero-app-edit server instrumentation emitting lock-free PID-scoped NDJSON TraceSpans
 * under `SFCI_TRACE_COLLECTOR_DIR/<pid>.ndjson`.
 *
 * Capabilities:
 * 1. Full per-request IO parity with `src/adapters/ts/node-test-preload.ts` attributed to
 *    active AsyncLocalStorage request (or `__server_boot__` before request #1, or
 *    `background_frame` for post-boot context-less repo work).
 * 2. `http`, `https`, and `http2` server patching: transparent CORS OPTIONS preflight
 *    rewriting, stripping `x-sfci-test-id`/`x-sfci-req-id` from headers + rawHeaders and
 *    `?__sfci_tid`/`?__sfci_rid` from URLs, wrapping `socket.emit` (`data`/`message`/
 *    `end`/`close`) for Node 24 WS frames, SSE ALS preservation, and synchronous
 *    `HEAD /__sfci_flush` -> `204` before SIGKILL.
 * 3. Synchronous V8 `Profiler.startPreciseCoverage` active-set overlap fan-out.
 * 4. `globalThis.setTimeout`/`setInterval`/`setImmediate` + `node:timers` +
 *    `node:timers/promises` hooking separating request-scoped timers from post-boot
 *    context-less repo mutators.
 * 5. Real SQL table extraction (`sql-parser.ts`) + `node:sqlite` (`DatabaseSync`),
 *    `better-sqlite3`, `pg`, `postgres`, and `mysql2` hooks with PostgreSQL catalog
 *    introspection (`pg_views`, `pg_trigger`, FK constraints) and `unhooked-db` fail-open
 *    for unhooked engines (Prisma Rust, MongoDB, etc.).
 * 6. Oxc AST module-mutator detection & propagation for shared Node server singletons.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeHttp from "node:http";
import * as NodeHttps from "node:https";
import * as NodeInspector from "node:inspector";
import * as NodeModule from "node:module";
import * as NodeNet from "node:net";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { parseSync } from "oxc-parser";
import type {
  BackgroundFrameSpan,
  DbEventSpan,
  ServerBootSpan,
  ServerEndpoint,
  ServerRequestSpan,
  SocketEventSpan,
  SpanEdges,
  TraceSpan,
} from "../../domain/e2e-merge.ts";
import { isSecretEnvKey } from "../../domain/selector.ts";
import type { UnskippableReason } from "../../domain/types.ts";
import ambientNoise from "../shared/ambient-env-noise.json" with { type: "json" };
import {
  getAllReadTables,
  getAllWriteTables,
  PG_FK_CONSTRAINTS_QUERY,
  PG_TRIGGERS_QUERY,
  PG_VIEWS_QUERY,
  PgCatalogMetadata,
  parseSql,
  type SqlParseResult,
  type SqlResetKind,
} from "./sql-parser.ts";

// ---------------------------------------------------------------------------
// Constants & Shared Helpers
// ---------------------------------------------------------------------------

const SFCI_TEST_ID_HEADER = "x-sfci-test-id";
const SFCI_REQ_ID_HEADER = "x-sfci-req-id";
const SFCI_HEADERS_LOWER = new Set([SFCI_TEST_ID_HEADER, SFCI_REQ_ID_HEADER]);
const SFCI_QUERY_TID = "__sfci_tid";
const SFCI_QUERY_RID = "__sfci_rid";
const SFCI_FLUSH_PATH = "/__sfci_flush";
const MIN_HMAC_KEY_BYTES = 32;

const PRELOAD_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const SFCI_ROOT = NodePath.resolve(PRELOAD_DIR, "../../..");
const SFCI_NODE_MODULES = NodePath.join(SFCI_ROOT, "node_modules").replaceAll("\\", "/");
const PRELOAD_FILE_NORM = NodeURL.fileURLToPath(import.meta.url).replaceAll("\\", "/");
const SQL_PARSER_FILE_NORM = NodePath.join(PRELOAD_DIR, "sql-parser.ts").replaceAll("\\", "/");

const IGNORED_NATIVE_ADDON_RE =
  /\/node_modules\/(?:@oxc-[^/]+|oxc-parser|oxc-transform|fsevents|esbuild|@esbuild\/[^/]+|rollup|@rollup\/[^/]+|lightningcss|@lightningcss\/[^/]+)\//;

const HOOKED_NATIVE_DB_ADDON_RE = /\/node_modules\/better-sqlite3\//;

const UNHOOKED_DB_PACKAGES = new Set([
  "@prisma/client",
  "@prisma/engines",
  "prisma",
  "pg-native",
  "libpq",
  "sqlite3",
  "sql.js",
  "mongodb",
  "mongoose",
  "mssql",
  "tedious",
  "oracledb",
  "mariadb",
  "@libsql/client",
  "duckdb",
  "cassandra-driver",
  "neo4j-driver",
]);

const UNHOOKED_DB_PATH_RE =
  /(?:\/node_modules\/(?:\.prisma\/client|@prisma\/(?:client|engines|adapter-[^/]+)|pg-native|sqlite3|mongodb|mongoose|mssql|oracledb|mariadb|@libsql\/client|duckdb)\/|libquery_engine)/;

const IGNORED_NODE_ENV_KEYS = new Set([
  "NODE_TEST_CONTEXT",
  "FORCE_COLOR",
  "NO_COLOR",
  "COLORTERM",
  "TERM",
  "WATCH_REPORT_DEPENDENCIES",
  "NODE_V8_COVERAGE",
]);

const AMBIENT_NOISE_EXACT = new Set(ambientNoise.exact);

const MUTATOR_METHOD_NAMES = new Set([
  "push",
  "pop",
  "shift",
  "unshift",
  "splice",
  "sort",
  "reverse",
  "fill",
  "copyWithin",
  "set",
  "add",
  "delete",
  "clear",
]);

const OBJECT_MUTATOR_STATICS = new Set([
  "assign",
  "defineProperty",
  "defineProperties",
  "setPrototypeOf",
]);

const REFLECT_MUTATOR_STATICS = new Set(["set", "deleteProperty", "defineProperty"]);

const SKIP_AST_KEYS = new Set([
  "start",
  "end",
  "span",
  "loc",
  "range",
  "trailingComments",
  "leadingComments",
  "comments",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isObject(value: unknown): value is object {
  return (typeof value === "object" || typeof value === "function") && value !== null;
}

function readString(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  return typeof v === "string" ? v : undefined;
}

function readNumber(obj: Record<string, unknown>, key: string): number | undefined {
  const v = obj[key];
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function isIgnoredNodeEnvKey(prop: string): boolean {
  if (prop.startsWith("SFCI_") || prop.startsWith("NAPI_RS_")) return true;
  if (isSecretEnvKey(prop)) return false;
  return IGNORED_NODE_ENV_KEYS.has(prop);
}

function isAmbientNoiseKey(key: string): boolean {
  if (key === "SFCI_HMAC_KEY") return false;
  if (key.startsWith("SFCI_TRACE_") || key.startsWith("SFCI_INPUT_")) return true;
  if (IGNORED_NODE_ENV_KEYS.has(key) || AMBIENT_NOISE_EXACT.has(key)) return true;
  if (ambientNoise.harnessPrefixes.some((p) => key.startsWith(p))) return true;
  if (ambientNoise.volatilePrefixes.some((p) => key.startsWith(p))) return true;
  return false;
}

function patchMethod(
  obj: object,
  key: string,
  wrapper: (orig: (...args: unknown[]) => unknown) => (...args: unknown[]) => unknown,
): void {
  const current: unknown = Reflect.get(obj, key);
  if (typeof current !== "function") return;
  const origFn = (...args: unknown[]): unknown => Reflect.apply(current, obj, args);
  Reflect.set(obj, key, function patched(this: unknown, ...args: unknown[]): unknown {
    return Reflect.apply(wrapper(origFn), this, args);
  });
}

function patchProtoMethod(
  proto: object,
  key: string,
  wrapper: (
    orig: (this: unknown, ...args: unknown[]) => unknown,
  ) => (this: unknown, ...args: unknown[]) => unknown,
): void {
  const current: unknown = Reflect.get(proto, key);
  if (typeof current !== "function") return;
  const origFn = function callOrig(this: unknown, ...args: unknown[]): unknown {
    return Reflect.apply(current, this, args);
  };
  Reflect.set(proto, key, wrapper(origFn));
}

function pathToString(p: unknown): string | undefined {
  if (typeof p === "string") return p;
  if (p instanceof URL) return p.href;
  if (Buffer.isBuffer(p)) return p.toString("utf-8");
  return undefined;
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return isObject(value) && typeof Reflect.get(value, "then") === "function";
}

function stripSfciQueryParams(rawUrl: string): {
  cleanUrl: string;
  tid: string | undefined;
  rid: string | undefined;
} {
  const qIdx = rawUrl.indexOf("?");
  if (qIdx === -1) return { cleanUrl: rawUrl, tid: undefined, rid: undefined };
  const qs = rawUrl.slice(qIdx + 1);
  if (!qs.includes(SFCI_QUERY_TID) && !qs.includes(SFCI_QUERY_RID)) {
    return { cleanUrl: rawUrl, tid: undefined, rid: undefined };
  }
  const pathPart = rawUrl.slice(0, qIdx);
  const hashIdx = qs.indexOf("#");
  const queryOnly = hashIdx === -1 ? qs : qs.slice(0, hashIdx);
  const hashPart = hashIdx === -1 ? "" : qs.slice(hashIdx);

  const kept: string[] = [];
  let tid: string | undefined;
  let rid: string | undefined;
  for (const seg of queryOnly.split("&")) {
    if (seg === "") continue;
    const eq = seg.indexOf("=");
    const rawKey = eq === -1 ? seg : seg.slice(0, eq);
    const rawVal = eq === -1 ? "" : seg.slice(eq + 1);
    let decodedKey = rawKey;
    let decodedVal = rawVal;
    try {
      decodedKey = decodeURIComponent(rawKey.replaceAll("+", " "));
      decodedVal = decodeURIComponent(rawVal.replaceAll("+", " "));
    } catch {
      // keep raw
    }
    if (decodedKey === SFCI_QUERY_TID) {
      tid = decodedVal;
    } else if (decodedKey === SFCI_QUERY_RID) {
      rid = decodedVal;
    } else {
      kept.push(seg);
    }
  }
  const cleanQs = kept.join("&");
  const cleanUrl = cleanQs ? `${pathPart}?${cleanQs}${hashPart}` : `${pathPart}${hashPart}`;
  return { cleanUrl, tid, rid };
}

// ---------------------------------------------------------------------------
// Secret-Env Provenance & Opt-In HMAC Tracked Env Keys (Exported)
// ---------------------------------------------------------------------------

export function parseHmacTrackedEnvKeys(raw?: string): Set<string> {
  const val = (
    raw ??
    process.env["SFCI_HMAC_TRACKED_ENV_KEYS"] ??
    process.env["SFCI_INPUT_HMAC_TRACKED_ENV_KEYS"] ??
    ""
  ).trim();
  if (!val) return new Set();
  if (val.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(val);
      if (Array.isArray(parsed)) {
        const out = new Set<string>();
        for (const item of parsed) {
          if (typeof item === "string" && item.trim()) out.add(item.trim());
        }
        return out;
      }
    } catch {
      // fall through to CSV
    }
  }
  const out = new Set<string>();
  for (const part of val.split(",")) {
    const trimmed = part.trim();
    if (trimmed) out.add(trimmed);
  }
  return out;
}

export type SecretReadDecision = "exempt" | "hmac_tracked" | "unskippable";

export class SecretEnvProvenance {
  private readonly ambientValues: string[];
  private readonly synthesized = new Map<string, string>();

  constructor(ambientEnv: Readonly<Record<string, string | undefined>>) {
    const vals = new Set<string>();
    for (const [k, v] of Object.entries(ambientEnv)) {
      if (!v) continue;
      if (isAmbientNoiseKey(k)) continue;
      vals.add(v);
    }
    this.ambientValues = [...vals].sort((a, b) => b.length - a.length);
  }

  recordWrite(key: string, value: string, fromTrackedRepoFile: boolean): void {
    if (fromTrackedRepoFile) {
      this.synthesized.set(key, value);
    } else {
      this.synthesized.delete(key);
    }
  }

  recordDelete(key: string): void {
    this.synthesized.delete(key);
  }

  private matchesOrContainsAmbient(value: string): boolean {
    if (!value) return false;
    for (const amb of this.ambientValues) {
      if (value === amb || value.includes(amb)) return true;
    }
    return false;
  }

  classifySecretRead(
    key: string,
    currentValue: string | undefined,
    hmacKey: string,
    trackedKeys: ReadonlySet<string>,
  ): SecretReadDecision {
    if (trackedKeys.has(key) && Buffer.byteLength(hmacKey, "utf-8") >= MIN_HMAC_KEY_BYTES) {
      return "hmac_tracked";
    }
    if (currentValue === undefined) {
      return "unskippable";
    }
    const synthVal = this.synthesized.get(key);
    if (synthVal === undefined || synthVal !== currentValue) {
      return "unskippable";
    }
    if (this.matchesOrContainsAmbient(currentValue)) {
      return "unskippable";
    }
    return "exempt";
  }
}

// ---------------------------------------------------------------------------
// Oxc AST Symbol Spans & Module-Mutator Detection (Exported)
// ---------------------------------------------------------------------------

interface IndexedSymbolSpan {
  name: string;
  start: number;
  end: number;
  isClassInitializer: boolean;
}

function getIdentifierName(node: unknown): string | undefined {
  if (!isRecord(node) || node["type"] !== "Identifier") return undefined;
  return readString(node, "name");
}

function getPropertyKeyName(node: unknown): string | undefined {
  if (!isRecord(node)) return undefined;
  if (node["type"] === "Identifier") return readString(node, "name");
  if (node["type"] === "Literal") {
    const v = node["value"];
    return typeof v === "string" || typeof v === "number" ? String(v) : undefined;
  }
  return undefined;
}

function isFunctionLike(node: unknown): boolean {
  if (!isRecord(node)) return false;
  const t = node["type"];
  return (
    t === "FunctionDeclaration" || t === "FunctionExpression" || t === "ArrowFunctionExpression"
  );
}

function collectPatternIdentifiers(node: unknown, out: Set<string>): void {
  if (!isRecord(node)) return;
  const t = node["type"];
  if (t === "Identifier") {
    const name = readString(node, "name");
    if (name) out.add(name);
    return;
  }
  if (t === "AssignmentPattern") {
    collectPatternIdentifiers(node["left"], out);
    return;
  }
  if (t === "RestElement") {
    collectPatternIdentifiers(node["argument"], out);
    return;
  }
  if (t === "ArrayPattern" && Array.isArray(node["elements"])) {
    for (const el of node["elements"]) collectPatternIdentifiers(el, out);
    return;
  }
  if (t === "ObjectPattern" && Array.isArray(node["properties"])) {
    for (const prop of node["properties"]) {
      if (!isRecord(prop)) continue;
      if (prop["type"] === "RestElement") {
        collectPatternIdentifiers(prop["argument"], out);
      } else {
        collectPatternIdentifiers(prop["value"], out);
      }
    }
  }
}

function rootIdentifierOfExpr(
  node: unknown,
): { kind: "id"; name: string } | { kind: "this" } | undefined {
  let cur: unknown = node;
  while (isRecord(cur)) {
    const t = cur["type"];
    if (t === "Identifier") {
      const name = readString(cur, "name");
      return name ? { kind: "id", name } : undefined;
    }
    if (t === "ThisExpression") {
      return { kind: "this" };
    }
    if (t === "MemberExpression" || t === "ChainExpression") {
      cur = t === "ChainExpression" ? cur["expression"] : cur["object"];
      continue;
    }
    if (
      t === "TSAsExpression" ||
      t === "TSNonNullExpression" ||
      t === "TSSatisfiesExpression" ||
      t === "ParenthesizedExpression"
    ) {
      cur = cur["expression"];
      continue;
    }
    break;
  }
  return undefined;
}

function collectLocalDecls(node: unknown, locals: Set<string>): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectLocalDecls(item, locals);
    return;
  }
  if (!isRecord(node)) return;
  const t = node["type"];
  // Do not descend into nested function/class bodies when collecting this function's own declarations.
  if (isFunctionLike(node) || t === "ClassDeclaration" || t === "ClassExpression") {
    const id = getIdentifierName(node["id"]);
    if (id) locals.add(id);
    return;
  }
  if (t === "VariableDeclaration" && Array.isArray(node["declarations"])) {
    for (const decl of node["declarations"]) {
      if (isRecord(decl)) collectPatternIdentifiers(decl["id"], locals);
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (SKIP_AST_KEYS.has(k)) continue;
    if (v && typeof v === "object") collectLocalDecls(v, locals);
  }
}

function parseProgramForAnalysis(relPath: string, code: string): unknown {
  let parsed = parseSync(relPath, code);
  if (parsed.errors && parsed.errors.length > 0 && !/\.[cm]?tsx?$/i.test(relPath)) {
    parsed = parseSync("module.tsx", code);
  }
  if (parsed.errors && parsed.errors.length > 0) return undefined;
  return parsed.program;
}

/**
 * Detect functions/methods in `code` that mutate module-level bindings, imported
 * singleton bindings, `globalThis`, or class instance fields (`this.*`).
 *
 * Returns a map of canonical symbol name -> Set of mutated targets (`relPath` for
 * local module/class/global singletons, plus raw import specifiers for mutated
 * imported singletons).
 */
export function findModuleMutators(relPath: string, code: string): Map<string, Set<string>> {
  const program = parseProgramForAnalysis(relPath, code);
  const mutators = new Map<string, Set<string>>();
  if (!isRecord(program) || !Array.isArray(program["body"])) return mutators;

  const moduleBindings = new Set<string>();
  const importBindings = new Map<string, string>();

  for (const rawItem of program["body"]) {
    if (!isRecord(rawItem)) continue;
    if (rawItem["type"] === "ImportDeclaration") {
      const src = isRecord(rawItem["source"]) ? readString(rawItem["source"], "value") : undefined;
      if (src && Array.isArray(rawItem["specifiers"])) {
        for (const spec of rawItem["specifiers"]) {
          if (!isRecord(spec)) continue;
          const localName = getIdentifierName(spec["local"]);
          if (localName) importBindings.set(localName, src);
        }
      }
      continue;
    }
    const decl =
      rawItem["type"] === "ExportNamedDeclaration" || rawItem["type"] === "ExportDefaultDeclaration"
        ? rawItem["declaration"]
        : rawItem;
    if (!isRecord(decl)) continue;
    if (decl["type"] === "VariableDeclaration" && Array.isArray(decl["declarations"])) {
      for (const d of decl["declarations"]) {
        if (!isRecord(d)) continue;
        const init = d["init"];
        const reqSpec =
          isRecord(init) &&
          init["type"] === "CallExpression" &&
          getIdentifierName(init["callee"]) === "require" &&
          Array.isArray(init["arguments"]) &&
          isRecord(init["arguments"][0]) &&
          init["arguments"][0]["type"] === "Literal" &&
          typeof init["arguments"][0]["value"] === "string"
            ? init["arguments"][0]["value"]
            : undefined;
        if (reqSpec) {
          const reqIds = new Set<string>();
          collectPatternIdentifiers(d["id"], reqIds);
          for (const id of reqIds) importBindings.set(id, reqSpec);
        } else {
          collectPatternIdentifiers(d["id"], moduleBindings);
        }
      }
    } else if (decl["type"] === "ClassDeclaration" || decl["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(decl["id"]);
      if (name) moduleBindings.add(name);
    }
  }

  const recordMutation = (symbol: string, target: string): void => {
    let set = mutators.get(symbol);
    if (!set) {
      set = new Set<string>();
      mutators.set(symbol, set);
    }
    set.add(target);
  };

  const resolveRootTarget = (
    root: { kind: "id"; name: string } | { kind: "this" } | undefined,
    locals: ReadonlySet<string>,
    inClassMethod: boolean,
  ): string | undefined => {
    if (!root) return undefined;
    if (root.kind === "this") {
      return inClassMethod ? relPath : undefined;
    }
    if (locals.has(root.name)) return undefined;
    if (root.name === "globalThis" || root.name === "global") return relPath;
    if (moduleBindings.has(root.name)) return relPath;
    const importedFrom = importBindings.get(root.name);
    if (importedFrom !== undefined) return importedFrom;
    return undefined;
  };

  const inspectFnBody = (
    symbol: string,
    fnNode: Record<string, unknown>,
    inClassMethod: boolean,
    inheritedLocals: ReadonlySet<string>,
  ): void => {
    const locals = new Set<string>(inheritedLocals);
    if (Array.isArray(fnNode["params"])) {
      for (const p of fnNode["params"]) collectPatternIdentifiers(p, locals);
    }
    collectLocalDecls(fnNode["body"], locals);

    const walk = (node: unknown): void => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) walk(item);
        return;
      }
      if (!isRecord(node)) return;
      const t = node["type"];

      if (t === "ClassDeclaration" || t === "ClassExpression") {
        analyzeClass(node, false);
        return;
      }
      if (t === "FunctionDeclaration") {
        const innerName = getIdentifierName(node["id"]);
        if (innerName) {
          inspectFnBody(innerName, node, false, locals);
          return;
        }
      }
      if (t === "VariableDeclarator" && isRecord(node["init"]) && isFunctionLike(node["init"])) {
        const innerName = getIdentifierName(node["id"]);
        if (innerName) {
          inspectFnBody(innerName, node["init"], false, locals);
          return;
        }
      }
      if (isFunctionLike(node) && node !== fnNode) {
        // Inline anonymous arrow/function callback inside this symbol: merge its mutations here
        const cbLocals = new Set<string>(locals);
        if (Array.isArray(node["params"])) {
          for (const p of node["params"]) collectPatternIdentifiers(p, cbLocals);
        }
        collectLocalDecls(node["body"], cbLocals);
        inspectFnBody(symbol, node, inClassMethod, cbLocals);
        return;
      }

      if (t === "AssignmentExpression") {
        const left = node["left"];
        if (isRecord(left) && left["type"] === "Identifier") {
          const target = resolveRootTarget(
            { kind: "id", name: readString(left, "name") ?? "" },
            locals,
            inClassMethod,
          );
          if (target) recordMutation(symbol, target);
        } else if (isRecord(left) && left["type"] === "MemberExpression") {
          const target = resolveRootTarget(rootIdentifierOfExpr(left), locals, inClassMethod);
          if (target) recordMutation(symbol, target);
        } else if (
          isRecord(left) &&
          (left["type"] === "ArrayPattern" || left["type"] === "ObjectPattern")
        ) {
          const ids = new Set<string>();
          collectPatternIdentifiers(left, ids);
          for (const id of ids) {
            const target = resolveRootTarget({ kind: "id", name: id }, locals, inClassMethod);
            if (target) recordMutation(symbol, target);
          }
        }
      } else if (t === "UpdateExpression") {
        const target = resolveRootTarget(
          rootIdentifierOfExpr(node["argument"]),
          locals,
          inClassMethod,
        );
        if (target) recordMutation(symbol, target);
      } else if (t === "UnaryExpression" && node["operator"] === "delete") {
        const arg = node["argument"];
        if (isRecord(arg) && arg["type"] === "MemberExpression") {
          const target = resolveRootTarget(rootIdentifierOfExpr(arg), locals, inClassMethod);
          if (target) recordMutation(symbol, target);
        }
      } else if (t === "CallExpression") {
        const callee = node["callee"];
        if (isRecord(callee) && callee["type"] === "MemberExpression") {
          const propName = getPropertyKeyName(callee["property"]);
          const obj = callee["object"];
          const objName = getIdentifierName(obj);
          if (
            objName === "Object" &&
            propName &&
            OBJECT_MUTATOR_STATICS.has(propName) &&
            Array.isArray(node["arguments"])
          ) {
            const target = resolveRootTarget(
              rootIdentifierOfExpr(node["arguments"][0]),
              locals,
              inClassMethod,
            );
            if (target) recordMutation(symbol, target);
          } else if (
            objName === "Reflect" &&
            propName &&
            REFLECT_MUTATOR_STATICS.has(propName) &&
            Array.isArray(node["arguments"])
          ) {
            const target = resolveRootTarget(
              rootIdentifierOfExpr(node["arguments"][0]),
              locals,
              inClassMethod,
            );
            if (target) recordMutation(symbol, target);
          } else if (propName && MUTATOR_METHOD_NAMES.has(propName)) {
            const target = resolveRootTarget(rootIdentifierOfExpr(obj), locals, inClassMethod);
            if (target) recordMutation(symbol, target);
          }
        }
      }

      for (const [k, v] of Object.entries(node)) {
        if (SKIP_AST_KEYS.has(k)) continue;
        if (v && typeof v === "object") walk(v);
      }
    };

    walk(fnNode["body"]);
  };

  const analyzeClass = (clsNode: Record<string, unknown>, isDefault: boolean): void => {
    const className = getIdentifierName(clsNode["id"]) ?? (isDefault ? "default" : undefined);
    const bodyNode = clsNode["body"];
    const members = isRecord(bodyNode) && Array.isArray(bodyNode["body"]) ? bodyNode["body"] : [];
    for (const member of members) {
      if (!isRecord(member)) continue;
      if (
        member["type"] === "MethodDefinition" &&
        isRecord(member["value"]) &&
        isFunctionLike(member["value"])
      ) {
        const mname = getPropertyKeyName(member["key"]);
        if (!mname) continue;
        const sym = className ? `${className}.${mname}` : mname;
        inspectFnBody(sym, member["value"], mname !== "constructor", new Set());
      }
    }
  };

  for (const rawItem of program["body"]) {
    if (!isRecord(rawItem)) continue;
    const isDefault = rawItem["type"] === "ExportDefaultDeclaration";
    const isNamed = rawItem["type"] === "ExportNamedDeclaration";
    const decl = rawItem["declaration"];
    const stmt = (isDefault || isNamed) && isRecord(decl) ? decl : rawItem;

    if (isDefault && isFunctionLike(stmt)) {
      const explicitName = getIdentifierName(stmt["id"]);
      inspectFnBody("default", stmt, false, new Set());
      if (explicitName && explicitName !== "default") {
        inspectFnBody(explicitName, stmt, false, new Set());
      }
      continue;
    }
    if (stmt["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(stmt["id"]) ?? "default";
      inspectFnBody(name, stmt, false, new Set());
      continue;
    }
    if (stmt["type"] === "ClassDeclaration" || (isDefault && stmt["type"] === "ClassExpression")) {
      analyzeClass(stmt, isDefault);
      continue;
    }
    if (stmt["type"] === "VariableDeclaration" && Array.isArray(stmt["declarations"])) {
      for (const d of stmt["declarations"]) {
        if (!isRecord(d)) continue;
        const name = getIdentifierName(d["id"]);
        if (name && isRecord(d["init"]) && isFunctionLike(d["init"])) {
          inspectFnBody(name, d["init"], false, new Set());
        }
      }
    }
  }

  return mutators;
}

function collectSymbolSpansFromProgram(program: unknown): IndexedSymbolSpan[] {
  const spans: IndexedSymbolSpan[] = [];
  const rawBody = isRecord(program) && Array.isArray(program["body"]) ? program["body"] : [];

  const pushSpan = (
    name: string,
    node: Record<string, unknown>,
    isClassInitializer = false,
  ): void => {
    const start = readNumber(node, "start");
    const end = readNumber(node, "end");
    if (start === undefined || end === undefined || end < start) return;
    spans.push({ name, start, end, isClassInitializer });
  };

  const walkNested = (node: unknown): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) walkNested(item);
      return;
    }
    if (!isRecord(node)) return;
    if (node["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(node["id"]);
      if (name) pushSpan(name, node);
    } else if (node["type"] === "FunctionExpression") {
      const innerName = getIdentifierName(node["id"]);
      if (innerName) pushSpan(innerName, node);
    } else if (
      node["type"] === "VariableDeclarator" &&
      isRecord(node["init"]) &&
      isFunctionLike(node["init"])
    ) {
      const name = getIdentifierName(node["id"]);
      if (name) pushSpan(name, node["init"]);
    } else if (node["type"] === "ClassDeclaration" || node["type"] === "ClassExpression") {
      walkClass(node, false);
      return;
    } else if (node["type"] === "MethodDefinition") {
      const mname = getPropertyKeyName(node["key"]);
      if (mname) {
        pushSpan(mname, node);
        if (isRecord(node["value"])) pushSpan(mname, node["value"]);
      }
    } else if (
      node["type"] === "Property" &&
      isRecord(node["value"]) &&
      isFunctionLike(node["value"])
    ) {
      const pname = getPropertyKeyName(node["key"]);
      if (pname) pushSpan(pname, node["value"]);
    }
    for (const [k, v] of Object.entries(node)) {
      if (SKIP_AST_KEYS.has(k)) continue;
      if (v && typeof v === "object") walkNested(v);
    }
  };

  const walkClass = (clsNode: Record<string, unknown>, isDefault: boolean): void => {
    const className = getIdentifierName(clsNode["id"]) ?? (isDefault ? "default" : undefined);
    const bodyNode = clsNode["body"];
    const classBody = isRecord(bodyNode) && Array.isArray(bodyNode["body"]) ? bodyNode["body"] : [];
    let hasConstructor = false;
    for (const member of classBody) {
      if (
        isRecord(member) &&
        member["type"] === "MethodDefinition" &&
        getPropertyKeyName(member["key"]) === "constructor"
      ) {
        hasConstructor = true;
        break;
      }
    }
    const initTarget = hasConstructor && className ? `${className}.constructor` : "<module>";
    pushSpan(initTarget, clsNode, true);
    for (const member of classBody) {
      if (!isRecord(member)) continue;
      if (member["type"] === "MethodDefinition") {
        const mname = getPropertyKeyName(member["key"]);
        if (mname) {
          const sym = className ? `${className}.${mname}` : mname;
          pushSpan(sym, member);
          if (isRecord(member["value"])) {
            pushSpan(sym, member["value"]);
            walkNested(member["value"]["body"]);
          }
          continue;
        }
      } else if (member["type"] === "PropertyDefinition" || member["type"] === "StaticBlock") {
        pushSpan(initTarget, member, true);
        continue;
      }
      walkNested(member);
    }
  };

  for (const rawItem of rawBody) {
    if (!isRecord(rawItem)) continue;
    const isDefault = rawItem["type"] === "ExportDefaultDeclaration";
    const isNamed = rawItem["type"] === "ExportNamedDeclaration";
    const decl = rawItem["declaration"];
    const stmt = (isDefault || isNamed) && isRecord(decl) ? decl : rawItem;
    if (isDefault && isFunctionLike(stmt)) {
      const explicitName = getIdentifierName(stmt["id"]);
      pushSpan(explicitName ?? "default", stmt);
      walkNested(stmt["body"]);
      continue;
    }
    if (stmt["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(stmt["id"]) ?? "default";
      pushSpan(name, stmt);
      walkNested(stmt["body"]);
      continue;
    }
    if (stmt["type"] === "ClassDeclaration" || (isDefault && stmt["type"] === "ClassExpression")) {
      walkClass(stmt, isDefault);
      continue;
    }
    walkNested(rawItem);
  }
  return spans;
}

function resolveSpanSymbol(
  spans: readonly IndexedSymbolSpan[],
  start: number,
  end: number,
  v8FunctionName: string,
): string {
  if (v8FunctionName === "<instance_members_initializer>") {
    let bestInit: IndexedSymbolSpan | undefined;
    for (const s of spans) {
      if (!s.isClassInitializer) continue;
      if (!(s.start <= end && start <= s.end)) continue;
      if (!bestInit || s.end - s.start < bestInit.end - bestInit.start) {
        bestInit = s;
      }
    }
    return bestInit ? bestInit.name : "<module>";
  }
  let best: IndexedSymbolSpan | undefined;
  for (const s of spans) {
    if (s.isClassInitializer) continue;
    if (s.start <= start && end <= s.end) {
      if (!best || s.end - s.start < best.end - best.start) {
        best = s;
      }
    }
  }
  return best ? best.name : "<module>";
}

// ---------------------------------------------------------------------------
// DB Driver Wrappers (better-sqlite3, node:sqlite, pg, postgres, mysql2)
// ---------------------------------------------------------------------------

export interface DbHookSink {
  recordDbEvent: (
    dbInstanceId: string,
    operation: "read" | "write" | "reset",
    tables: string[],
    resetKind?: SqlResetKind,
  ) => void;
  recordSocketEvent: (
    host: string,
    port: number,
    hookedDbDriver: boolean,
    dbInstanceId?: string,
  ) => void;
  runInHookedDbConnect: <T>(
    meta: { dbInstanceId: string; host: string; port: number },
    fn: () => T,
  ) => T;
  isInIntrospection: () => boolean;
  runInIntrospection: <T>(fn: () => T) => T;
}

interface TxState {
  txDepth: number;
  pendingResets: Array<{ kind: SqlResetKind; tables: string[] }>;
}

const connTxStates = new WeakMap<object, TxState>();
const pgCatalogCache = new Map<string, PgCatalogMetadata>();
const pgCatalogInFlight = new Map<string, Promise<PgCatalogMetadata>>();
const wrappedExports = new WeakSet<object>();
let sqliteMemSeq = 0;

function getTxState(conn: object): TxState {
  let state = connTxStates.get(conn);
  if (!state) {
    state = { txDepth: 0, pendingResets: [] };
    connTxStates.set(conn, state);
  }
  return state;
}

function computeSqliteDbInstanceId(
  location: unknown,
  rawExists: typeof NodeFS.existsSync = NodeFS.existsSync,
  rawRealpath: typeof NodeFS.realpathSync = NodeFS.realpathSync,
  rawStat: typeof NodeFS.statSync = NodeFS.statSync,
): string {
  const raw = pathToString(location) ?? "";
  const uriPath = raw.startsWith("file:") ? (raw.slice(5).split("?")[0] ?? "") : raw;
  if (!uriPath || uriPath === ":memory:" || uriPath.startsWith(":memory:")) {
    sqliteMemSeq += 1;
    return `sqlite:mem:${sqliteMemSeq}`;
  }
  let material = NodePath.resolve(uriPath);
  try {
    if (rawExists(uriPath)) {
      const real = rawRealpath(uriPath);
      const st = rawStat(real);
      material = `${real}:${st.dev}:${st.ino}`;
    }
  } catch {
    // keep resolved path
  }
  const digest = NodeCrypto.createHash("sha256")
    .update(material, "utf-8")
    .digest("hex")
    .slice(0, 16);
  return `sqlite:${digest}`;
}

function parsePgConnectionInfo(
  arg0: unknown,
  arg1?: unknown,
): { host: string; port: number; database: string; dbInstanceId: string } {
  let host = process.env["PGHOST"] || "127.0.0.1";
  let port = Number(process.env["PGPORT"] || "5432") || 5432;
  let database = process.env["PGDATABASE"] || "postgres";

  const applyUrl = (connStr: string): void => {
    try {
      const parsed = new URL(connStr);
      if (parsed.hostname) host = parsed.hostname;
      if (parsed.port) port = Number(parsed.port) || port;
      const dbPath = parsed.pathname.replace(/^\/+/, "");
      if (dbPath) database = dbPath;
    } catch {
      // keep defaults
    }
  };

  const applyOpts = (opts: Record<string, unknown>): void => {
    const cs = readString(opts, "connectionString");
    if (cs) applyUrl(cs);
    const h = readString(opts, "host");
    if (h) host = h;
    const p = readNumber(opts, "port") ?? Number(readString(opts, "port") ?? "");
    if (Number.isFinite(p) && p > 0) port = p;
    const db = readString(opts, "database") ?? readString(opts, "db");
    if (db) database = db;
  };

  if (typeof arg0 === "string") {
    applyUrl(arg0);
  } else if (isRecord(arg0)) {
    applyOpts(arg0);
  }
  if (isRecord(arg1)) {
    applyOpts(arg1);
  }

  const normHost =
    host === "localhost" || host === "::1" || host === "[::1]" || host === "0.0.0.0"
      ? "127.0.0.1"
      : host.toLowerCase();
  return {
    host: normHost,
    port,
    database,
    dbInstanceId: `pg:${normHost}:${port}/${database}`,
  };
}

function parseMysqlConnectionInfo(arg0: unknown): {
  host: string;
  port: number;
  database: string;
  dbInstanceId: string;
} {
  let host = "127.0.0.1";
  let port = 3306;
  let database = "mysql";

  if (typeof arg0 === "string") {
    try {
      const parsed = new URL(arg0);
      if (parsed.hostname) host = parsed.hostname;
      if (parsed.port) port = Number(parsed.port) || port;
      const dbPath = parsed.pathname.replace(/^\/+/, "");
      if (dbPath) database = dbPath;
    } catch {
      // keep defaults
    }
  } else if (isRecord(arg0)) {
    const uri = readString(arg0, "uri");
    if (uri) {
      const fromUri = parseMysqlConnectionInfo(uri);
      host = fromUri.host;
      port = fromUri.port;
      database = fromUri.database;
    }
    const h = readString(arg0, "host");
    if (h) host = h;
    const p = readNumber(arg0, "port") ?? Number(readString(arg0, "port") ?? "");
    if (Number.isFinite(p) && p > 0) port = p;
    const db = readString(arg0, "database");
    if (db) database = db;
  }

  const normHost =
    host === "localhost" || host === "::1" || host === "[::1]" || host === "0.0.0.0"
      ? "127.0.0.1"
      : host.toLowerCase();
  return {
    host: normHost,
    port,
    database,
    dbInstanceId: `mysql:${normHost}:${port}/${database}`,
  };
}

function emitParsedSqlEvents(
  conn: object,
  dbInstanceId: string,
  parsed: SqlParseResult,
  sink: DbHookSink,
  pgMeta?: PgCatalogMetadata,
): void {
  const tx = getTxState(conn);
  if (parsed.txControl === "begin") {
    tx.txDepth += 1;
    return;
  }
  if (parsed.txControl === "commit") {
    tx.txDepth = Math.max(0, tx.txDepth - 1);
    if (tx.txDepth === 0 && tx.pendingResets.length > 0) {
      const resets = tx.pendingResets.splice(0, tx.pendingResets.length);
      for (const r of resets) {
        sink.recordDbEvent(dbInstanceId, "reset", r.tables, r.kind);
      }
    }
    return;
  }
  if (parsed.txControl === "rollback") {
    tx.txDepth = Math.max(0, tx.txDepth - 1);
    if (tx.txDepth === 0) {
      tx.pendingResets.length = 0;
    }
    return;
  }

  let readTables = getAllReadTables(parsed);
  let writeTables = getAllWriteTables(parsed);

  if (pgMeta) {
    if (readTables.length > 0) {
      const exp = pgMeta.expandReads(readTables);
      readTables = exp.tables;
    }
    if (writeTables.length > 0) {
      const exp = pgMeta.expandWrites(writeTables);
      writeTables = exp.writes;
      if (exp.extraReads.length > 0) {
        const mergedReads = new Set([...readTables, ...exp.extraReads]);
        readTables = mergedReads.has("*") ? ["*"] : [...mergedReads].sort();
      }
    }
  }

  if (readTables.length > 0) {
    sink.recordDbEvent(dbInstanceId, "read", readTables);
  }
  if (writeTables.length > 0) {
    sink.recordDbEvent(dbInstanceId, "write", writeTables);
  }
  for (const rst of parsed.resets) {
    if (tx.txDepth > 0) {
      tx.pendingResets.push({ kind: rst.kind, tables: rst.tables });
    } else {
      sink.recordDbEvent(dbInstanceId, "reset", rst.tables, rst.kind);
    }
  }
}

function extractRowsFromPgResult(res: unknown): Record<string, unknown>[] {
  if (Array.isArray(res)) {
    return res.filter((r): r is Record<string, unknown> => isRecord(r));
  }
  if (isRecord(res) && Array.isArray(res["rows"])) {
    return res["rows"].filter((r): r is Record<string, unknown> => isRecord(r));
  }
  return [];
}

async function runPgIntrospection(
  dbInstanceId: string,
  execQuery: (sql: string) => Promise<unknown>,
  sink: DbHookSink,
): Promise<PgCatalogMetadata> {
  const cached = pgCatalogCache.get(dbInstanceId);
  if (cached) return cached;
  const inflight = pgCatalogInFlight.get(dbInstanceId);
  if (inflight !== undefined) return inflight;

  const promise = (async () => {
    const meta = new PgCatalogMetadata();
    try {
      const viewRows = extractRowsFromPgResult(
        await sink.runInIntrospection(() => execQuery(PG_VIEWS_QUERY)),
      );
      for (const row of viewRows) {
        const sch = readString(row, "schemaname") ?? "";
        const vname = readString(row, "viewname") ?? "";
        const def = readString(row, "definition") ?? "";
        if (vname) meta.addViewRow(sch, vname, def);
      }
    } catch {
      meta.incomplete = true;
    }
    try {
      const trigRows = extractRowsFromPgResult(
        await sink.runInIntrospection(() => execQuery(PG_TRIGGERS_QUERY)),
      );
      for (const row of trigRows) {
        const sch = readString(row, "nspname") ?? "";
        const rel = readString(row, "relname") ?? "";
        const src = readString(row, "prosrc") ?? "";
        if (rel) meta.addTriggerRow(sch, rel, src);
      }
    } catch {
      meta.incomplete = true;
    }
    try {
      const fkRows = extractRowsFromPgResult(
        await sink.runInIntrospection(() => execQuery(PG_FK_CONSTRAINTS_QUERY)),
      );
      for (const row of fkRows) {
        const cSch = readString(row, "child_schema") ?? "";
        const cTbl = readString(row, "child_table") ?? "";
        const pSch = readString(row, "parent_schema") ?? "";
        const pTbl = readString(row, "parent_table") ?? "";
        const upd = readString(row, "update_rule") ?? "";
        const del = readString(row, "delete_rule") ?? "";
        if (cTbl && pTbl) meta.addFkRow(cSch, cTbl, pSch, pTbl, upd, del);
      }
    } catch {
      meta.incomplete = true;
    }

    if (!meta.incomplete) {
      pgCatalogCache.set(dbInstanceId, meta);
    }
    return meta;
  })();

  pgCatalogInFlight.set(dbInstanceId, promise);
  try {
    return await promise;
  } finally {
    pgCatalogInFlight.delete(dbInstanceId);
  }
}

export function wrapBetterSqlite3Export(
  exported: unknown,
  sink: DbHookSink,
  rawFs?: {
    existsSync: typeof NodeFS.existsSync;
    realpathSync: typeof NodeFS.realpathSync;
    statSync: typeof NodeFS.statSync;
  },
): unknown {
  if (typeof exported !== "function") return exported;
  if (wrappedExports.has(exported)) return exported;

  const wrapInstance = (db: object, location: unknown): object => {
    const dbId = computeSqliteDbInstanceId(
      location,
      rawFs?.existsSync,
      rawFs?.realpathSync,
      rawFs?.statSync,
    );
    const wrapStmt = (stmt: unknown, sql: string): unknown => {
      if (!isObject(stmt)) return stmt;
      const parsed = parseSql(sql);
      for (const m of ["run", "get", "all", "iterate"]) {
        patchMethod(stmt, m, (orig) => (...args) => {
          emitParsedSqlEvents(db, dbId, parsed, sink);
          return orig(...args);
        });
      }
      return stmt;
    };

    patchMethod(db, "exec", (orig) => (sql, ...rest) => {
      const parsed = typeof sql === "string" ? parseSql(sql) : parseSql("UNPARSEABLE_WILDCARD");
      emitParsedSqlEvents(db, dbId, parsed, sink);
      return orig(sql, ...rest);
    });
    patchMethod(db, "prepare", (orig) => (sql, ...rest) => {
      const stmt = orig(sql, ...rest);
      return wrapStmt(stmt, typeof sql === "string" ? sql : "UNPARSEABLE_WILDCARD");
    });
    patchMethod(db, "pragma", (orig) => (sql, ...rest) => {
      if (typeof sql === "string") {
        emitParsedSqlEvents(db, dbId, parseSql(`PRAGMA ${sql}`), sink);
      }
      return orig(sql, ...rest);
    });
    patchMethod(db, "transaction", (orig) => (fn, ...rest) => {
      const txWrapper = orig(fn, ...rest);
      if (typeof txWrapper !== "function") return txWrapper;
      return new Proxy(txWrapper, {
        apply(target, thisArg, argArray) {
          emitParsedSqlEvents(db, dbId, parseSql("BEGIN"), sink);
          try {
            const res = Reflect.apply(target, thisArg, argArray);
            emitParsedSqlEvents(db, dbId, parseSql("COMMIT"), sink);
            return res;
          } catch (err) {
            emitParsedSqlEvents(db, dbId, parseSql("ROLLBACK"), sink);
            throw err;
          }
        },
      });
    });
    return db;
  };

  const proxy = new Proxy(exported, {
    construct(target, argArray, newTarget) {
      const instance: unknown = Reflect.construct(target, argArray, newTarget);
      if (isObject(instance)) {
        wrapInstance(instance, argArray[0]);
        return instance;
      }
      return {};
    },
    apply(target, thisArg, argArray) {
      const instance: unknown = Reflect.apply(target, thisArg, argArray);
      if (isObject(instance)) wrapInstance(instance, argArray[0]);
      return instance;
    },
  });
  wrappedExports.add(proxy);
  return proxy;
}

export function wrapNodeSqliteModule(
  mod: unknown,
  sink: DbHookSink,
  rawFs?: {
    existsSync: typeof NodeFS.existsSync;
    realpathSync: typeof NodeFS.realpathSync;
    statSync: typeof NodeFS.statSync;
  },
): void {
  if (!isObject(mod)) return;
  const origDbCtor: unknown = Reflect.get(mod, "DatabaseSync");
  if (typeof origDbCtor !== "function") return;
  if (wrappedExports.has(origDbCtor)) return;

  const dbIds = new WeakMap<object, string>();
  const stmtMeta = new WeakMap<object, { db: object; dbId: string; parsed: SqlParseResult }>();

  const dbProto: unknown = Reflect.get(origDbCtor, "prototype");
  if (isObject(dbProto)) {
    patchProtoMethod(
      dbProto,
      "exec",
      (orig) =>
        function patchedExec(this: unknown, sql: unknown, ...rest: unknown[]) {
          if (isObject(this)) {
            const dbId = dbIds.get(this) ?? "sqlite:unknown";
            const parsed =
              typeof sql === "string" ? parseSql(sql) : parseSql("UNPARSEABLE_WILDCARD");
            emitParsedSqlEvents(this, dbId, parsed, sink);
          }
          return orig.call(this, sql, ...rest);
        },
    );
    patchProtoMethod(
      dbProto,
      "prepare",
      (orig) =>
        function patchedPrepare(this: unknown, sql: unknown, ...rest: unknown[]) {
          const stmt = orig.call(this, sql, ...rest);
          if (isObject(this) && isObject(stmt)) {
            const dbId = dbIds.get(this) ?? "sqlite:unknown";
            const parsed =
              typeof sql === "string" ? parseSql(sql) : parseSql("UNPARSEABLE_WILDCARD");
            stmtMeta.set(stmt, { db: this, dbId, parsed });
          }
          return stmt;
        },
    );
    patchProtoMethod(
      dbProto,
      "createTagStore",
      (orig) =>
        function patchedTagStore(this: unknown, ...rest: unknown[]) {
          const store = orig.call(this, ...rest);
          if (isObject(this) && isObject(store)) {
            const dbId = dbIds.get(this) ?? "sqlite:unknown";
            for (const m of ["all", "get", "run", "iterate"]) {
              patchMethod(store, m, (origM) => (strings, ...vals) => {
                const sql = Array.isArray(strings) ? strings.join(" ? ") : "UNPARSEABLE_WILDCARD";
                emitParsedSqlEvents(this, dbId, parseSql(sql), sink);
                return origM(strings, ...vals);
              });
            }
          }
          return store;
        },
    );
  }

  const origStmtCtor: unknown = Reflect.get(mod, "StatementSync");
  const stmtProto: unknown = isObject(origStmtCtor) ? Reflect.get(origStmtCtor, "prototype") : null;
  if (isObject(stmtProto)) {
    for (const m of ["all", "get", "run", "iterate"]) {
      patchProtoMethod(
        stmtProto,
        m,
        (orig) =>
          function patchedStmtExec(this: unknown, ...args: unknown[]) {
            if (isObject(this)) {
              const meta = stmtMeta.get(this);
              if (meta) emitParsedSqlEvents(meta.db, meta.dbId, meta.parsed, sink);
            }
            return orig.apply(this, args);
          },
      );
    }
  }

  const wrappedDbCtor = new Proxy(origDbCtor, {
    construct(target, argArray, newTarget) {
      const instance: unknown = Reflect.construct(target, argArray, newTarget);
      if (isObject(instance)) {
        const dbId = computeSqliteDbInstanceId(
          argArray[0],
          rawFs?.existsSync,
          rawFs?.realpathSync,
          rawFs?.statSync,
        );
        dbIds.set(instance, dbId);
        return instance;
      }
      return {};
    },
  });
  wrappedExports.add(wrappedDbCtor);
  Reflect.set(mod, "DatabaseSync", wrappedDbCtor);
}

function extractPgSqlText(arg0: unknown): string | undefined {
  if (typeof arg0 === "string") return arg0;
  if (isRecord(arg0) && typeof arg0["text"] === "string") return arg0["text"];
  return undefined;
}

export function wrapPgExport(exported: unknown, sink: DbHookSink): unknown {
  if (!isObject(exported)) return exported;
  if (wrappedExports.has(exported)) return exported;

  const clientInfoMap = new WeakMap<
    object,
    { host: string; port: number; database: string; dbInstanceId: string }
  >();

  const getClientInfo = (
    inst: object,
  ): { host: string; port: number; database: string; dbInstanceId: string } => {
    const existing = clientInfoMap.get(inst);
    if (existing) return existing;
    const rawOpts =
      Reflect.get(inst, "connectionParameters") ?? Reflect.get(inst, "options") ?? inst;
    const parsed = parsePgConnectionInfo(rawOpts);
    clientInfoMap.set(inst, parsed);
    return parsed;
  };

  const patchQueryCarrier = (proto: object): void => {
    if (wrappedExports.has(proto)) return;
    wrappedExports.add(proto);

    patchProtoMethod(
      proto,
      "connect",
      (orig) =>
        function patchedConnect(this: unknown, ...args: unknown[]) {
          if (!isObject(this)) return orig.apply(this, args);
          const info = getClientInfo(this);
          sink.recordSocketEvent(info.host, info.port, true, info.dbInstanceId);
          const cbIdx = args.findIndex((a) => typeof a === "function");
          const callArgs = [...args];
          if (cbIdx !== -1) {
            const userCb = args[cbIdx];
            if (typeof userCb === "function") {
              callArgs[cbIdx] = (err: unknown, connected: unknown, ...rest: unknown[]) => {
                if (err) return Reflect.apply(userCb, undefined, [err, connected, ...rest]);
                const targetClient = isObject(connected) ? connected : this;
                clientInfoMap.set(targetClient, info);
                const queryFn = Reflect.get(targetClient, "query");
                if (typeof queryFn === "function") {
                  void runPgIntrospection(
                    info.dbInstanceId,
                    (q) => Promise.resolve(Reflect.apply(queryFn, targetClient, [q])),
                    sink,
                  ).finally(() => {
                    Reflect.apply(userCb, undefined, [err, connected, ...rest]);
                  });
                  return undefined;
                }
                return Reflect.apply(userCb, undefined, [err, connected, ...rest]);
              };
            }
          }
          const result = sink.runInHookedDbConnect(
            { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
            () => orig.apply(this, callArgs),
          );
          if (isThenable(result)) {
            return Promise.resolve(result).then(async (connected) => {
              const targetClient = isObject(connected) ? connected : this;
              clientInfoMap.set(targetClient, info);
              const queryFn = Reflect.get(targetClient, "query");
              if (typeof queryFn === "function") {
                await runPgIntrospection(
                  info.dbInstanceId,
                  (q) => Promise.resolve(Reflect.apply(queryFn, targetClient, [q])),
                  sink,
                );
              }
              return connected;
            });
          }
          return result;
        },
    );

    patchProtoMethod(
      proto,
      "query",
      (orig) =>
        function patchedQuery(this: unknown, ...args: unknown[]) {
          if (!isObject(this) || sink.isInIntrospection()) {
            return orig.apply(this, args);
          }
          const info = getClientInfo(this);
          const sqlText = extractPgSqlText(args[0]);
          const parsed =
            sqlText !== undefined ? parseSql(sqlText) : parseSql("UNPARSEABLE_WILDCARD");
          if (parsed.isDdl) {
            pgCatalogCache.delete(info.dbInstanceId);
          }
          const cachedMeta = pgCatalogCache.get(info.dbInstanceId);
          const hasCallback = args.some((a) => typeof a === "function");

          if (cachedMeta || hasCallback) {
            const meta = cachedMeta ?? Object.assign(new PgCatalogMetadata(), { incomplete: true });
            emitParsedSqlEvents(this, info.dbInstanceId, parsed, sink, meta);
            return sink.runInHookedDbConnect(
              { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
              () => orig.apply(this, args),
            );
          }

          // Promise-based query with uncached catalog: introspect first, then run user query.
          return sink.runInHookedDbConnect(
            { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
            () =>
              runPgIntrospection(
                info.dbInstanceId,
                (q) => Promise.resolve(orig.call(this, q)),
                sink,
              ).then((freshMeta) => {
                emitParsedSqlEvents(this, info.dbInstanceId, parsed, sink, freshMeta);
                return orig.apply(this, args);
              }),
          );
        },
    );
  };

  for (const key of ["Client", "Pool"]) {
    const ctor: unknown = Reflect.get(exported, key);
    if (typeof ctor === "function") {
      const proto: unknown = Reflect.get(ctor, "prototype");
      if (isObject(proto)) patchQueryCarrier(proto);
      const wrappedCtor = new Proxy(ctor, {
        construct(target, argArray, newTarget) {
          const inst: unknown = Reflect.construct(target, argArray, newTarget);
          if (isObject(inst)) {
            clientInfoMap.set(inst, parsePgConnectionInfo(argArray[0]));
            return inst;
          }
          return {};
        },
      });
      Reflect.set(exported, key, wrappedCtor);
    }
  }

  wrappedExports.add(exported);
  return exported;
}

const DYNAMIC_TABLE_CONTEXT_RE =
  /\b(?:from|join|into|update|table|truncate|using)\s+(?:only\s+)?$/i;

function reconstructPostgresTemplateSql(strings: readonly string[]): string {
  for (let i = 0; i < strings.length - 1; i++) {
    const seg = strings[i] ?? "";
    if (DYNAMIC_TABLE_CONTEXT_RE.test(seg)) {
      return "UNPARSEABLE_DYNAMIC_IDENT";
    }
  }
  return strings.join(" $1 ");
}

export function wrapPostgresExport(exported: unknown, sink: DbHookSink): unknown {
  if (typeof exported !== "function") return exported;
  if (wrappedExports.has(exported)) return exported;

  const wrapSqlHandle = (
    handle: object,
    info: { host: string; port: number; database: string; dbInstanceId: string },
  ): object => {
    if (wrappedExports.has(handle)) return handle;

    const runWithCatalog = (
      sqlText: string,
      exec: () => unknown,
      rawUnsafe: ((q: string) => unknown) | undefined,
    ): unknown => {
      if (sink.isInIntrospection()) return exec();
      const parsed = parseSql(sqlText);
      if (parsed.isDdl) pgCatalogCache.delete(info.dbInstanceId);
      const cached = pgCatalogCache.get(info.dbInstanceId);
      if (cached || !rawUnsafe) {
        const meta = cached ?? Object.assign(new PgCatalogMetadata(), { incomplete: true });
        emitParsedSqlEvents(handle, info.dbInstanceId, parsed, sink, meta);
        return exec();
      }
      return runPgIntrospection(info.dbInstanceId, (q) => Promise.resolve(rawUnsafe(q)), sink).then(
        (freshMeta) => {
          emitParsedSqlEvents(handle, info.dbInstanceId, parsed, sink, freshMeta);
          return exec();
        },
      );
    };

    const origUnsafeRaw: unknown = Reflect.get(handle, "unsafe");
    const rawUnsafeFn =
      typeof origUnsafeRaw === "function"
        ? (q: string) => Reflect.apply(origUnsafeRaw, handle, [q])
        : undefined;

    patchMethod(handle, "unsafe", (orig) => (query, ...rest) => {
      const sqlText = typeof query === "string" ? query : "UNPARSEABLE_WILDCARD";
      return runWithCatalog(
        sqlText,
        () =>
          sink.runInHookedDbConnect(
            { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
            () => orig(query, ...rest),
          ),
        rawUnsafeFn,
      );
    });

    patchMethod(handle, "begin", (orig) => (...args) => {
      const cbIdx = args.findIndex((a) => typeof a === "function");
      if (cbIdx === -1) return orig(...args);
      const userCb = args[cbIdx];
      if (typeof userCb !== "function") return orig(...args);
      const nextArgs = [...args];
      nextArgs[cbIdx] = async (txSql: unknown) => {
        const wrappedTx = isObject(txSql) ? wrapSqlHandle(txSql, info) : txSql;
        emitParsedSqlEvents(handle, info.dbInstanceId, parseSql("BEGIN"), sink);
        try {
          const out = await Promise.resolve(Reflect.apply(userCb, undefined, [wrappedTx]));
          emitParsedSqlEvents(handle, info.dbInstanceId, parseSql("COMMIT"), sink);
          return out;
        } catch (err) {
          emitParsedSqlEvents(handle, info.dbInstanceId, parseSql("ROLLBACK"), sink);
          throw err;
        }
      };
      return orig(...nextArgs);
    });

    patchMethod(handle, "reserve", (orig) => (...args) => {
      const res = orig(...args);
      if (isThenable(res)) {
        return Promise.resolve(res).then((reserved) =>
          isObject(reserved) ? wrapSqlHandle(reserved, info) : reserved,
        );
      }
      return res;
    });

    const proxy =
      typeof handle === "function"
        ? new Proxy(handle, {
            apply(target, thisArg, argArray) {
              const first = argArray[0];
              if (Array.isArray(first) && Array.isArray(Reflect.get(first, "raw"))) {
                const strings = first.filter((s): s is string => typeof s === "string");
                const sqlText = reconstructPostgresTemplateSql(strings);
                return runWithCatalog(
                  sqlText,
                  () =>
                    sink.runInHookedDbConnect(
                      { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                      () => Reflect.apply(target, thisArg, argArray),
                    ),
                  rawUnsafeFn,
                );
              }
              return Reflect.apply(target, thisArg, argArray);
            },
          })
        : handle;

    wrappedExports.add(proxy);
    return proxy;
  };

  const factoryProxy = new Proxy(exported, {
    apply(target, thisArg, argArray) {
      const info = parsePgConnectionInfo(argArray[0], argArray[1]);
      sink.recordSocketEvent(info.host, info.port, true, info.dbInstanceId);
      const handle = sink.runInHookedDbConnect(
        { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
        () => Reflect.apply(target, thisArg, argArray),
      );
      return isObject(handle) ? wrapSqlHandle(handle, info) : handle;
    },
  });
  wrappedExports.add(factoryProxy);
  return factoryProxy;
}

function extractMysqlSqlText(arg0: unknown): string | undefined {
  if (typeof arg0 === "string") return arg0;
  if (isRecord(arg0) && typeof arg0["sql"] === "string") return arg0["sql"];
  return undefined;
}

export function wrapMysql2Export(exported: unknown, sink: DbHookSink): unknown {
  if (!isObject(exported)) return exported;
  if (wrappedExports.has(exported)) return exported;

  const wrapConn = (
    conn: object,
    info: { host: string; port: number; database: string; dbInstanceId: string },
  ): object => {
    if (wrappedExports.has(conn)) return conn;
    for (const m of ["query", "execute"]) {
      patchMethod(conn, m, (orig) => (...args) => {
        const sqlText = extractMysqlSqlText(args[0]);
        const parsed = sqlText !== undefined ? parseSql(sqlText) : parseSql("UNPARSEABLE_WILDCARD");
        emitParsedSqlEvents(conn, info.dbInstanceId, parsed, sink);
        return sink.runInHookedDbConnect(
          { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
          () => orig(...args),
        );
      });
    }
    patchMethod(conn, "beginTransaction", (orig) => (...args) => {
      emitParsedSqlEvents(conn, info.dbInstanceId, parseSql("BEGIN"), sink);
      return orig(...args);
    });
    patchMethod(conn, "commit", (orig) => (...args) => {
      emitParsedSqlEvents(conn, info.dbInstanceId, parseSql("COMMIT"), sink);
      return orig(...args);
    });
    patchMethod(conn, "rollback", (orig) => (...args) => {
      emitParsedSqlEvents(conn, info.dbInstanceId, parseSql("ROLLBACK"), sink);
      return orig(...args);
    });
    patchMethod(conn, "getConnection", (orig) => (...args) => {
      const cbIdx = args.findIndex((a) => typeof a === "function");
      if (cbIdx !== -1) {
        const userCb = args[cbIdx];
        if (typeof userCb === "function") {
          const nextArgs = [...args];
          nextArgs[cbIdx] = (err: unknown, c: unknown, ...rest: unknown[]) => {
            const wrappedC = isObject(c) ? wrapConn(c, info) : c;
            return Reflect.apply(userCb, undefined, [err, wrappedC, ...rest]);
          };
          return orig(...nextArgs);
        }
      }
      const res = orig(...args);
      if (isThenable(res)) {
        return Promise.resolve(res).then((c) => (isObject(c) ? wrapConn(c, info) : c));
      }
      return res;
    });
    wrappedExports.add(conn);
    return conn;
  };

  for (const factoryName of ["createConnection", "createPool"]) {
    patchMethod(exported, factoryName, (orig) => (...args) => {
      const info = parseMysqlConnectionInfo(args[0]);
      sink.recordSocketEvent(info.host, info.port, true, info.dbInstanceId);
      const res = sink.runInHookedDbConnect(
        { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
        () => orig(...args),
      );
      if (isThenable(res)) {
        return Promise.resolve(res).then((c) => (isObject(c) ? wrapConn(c, info) : c));
      }
      return isObject(res) ? wrapConn(res, info) : res;
    });
  }

  wrappedExports.add(exported);
  return exported;
}

// ---------------------------------------------------------------------------
// Active Server Runtime Installation (Activated when SFCI_TRACE_COLLECTOR_DIR set)
// ---------------------------------------------------------------------------

interface EdgeBucket {
  modules: Set<string>;
  functions: Set<string>;
  assets: Set<string>;
  envKeys: Set<string>;
  dirReads: Set<string>;
  dbReads: Set<string>;
  dbWrites: Set<string>;
  mutates: Set<string>;
  mutatesState: boolean;
  unskippable: boolean;
  unskippableReason: UnskippableReason | undefined;
}

interface RequestContext extends EdgeBucket {
  reqId: string | undefined;
  testToken: string | undefined;
  host: string | undefined;
  port: number | undefined;
  urlPath: string;
  method: string;
  startedAtMs: number;
  finished: boolean;
  isWebSocket: boolean;
}

interface CachedFileMeta {
  spans: IndexedSymbolSpan[];
  mutators: Map<string, Set<string>>;
}

function createEmptyBucket(): EdgeBucket {
  return {
    modules: new Set(),
    functions: new Set(),
    assets: new Set(),
    envKeys: new Set(),
    dirReads: new Set(),
    dbReads: new Set(),
    dbWrites: new Set(),
    mutates: new Set(),
    mutatesState: false,
    unskippable: false,
    unskippableReason: undefined,
  };
}

function markBucketUnskippable(bucket: EdgeBucket, reason: UnskippableReason): void {
  bucket.unskippable = true;
  if (bucket.unskippableReason === undefined) {
    bucket.unskippableReason = reason;
  }
}

function mergeBucketInto(dest: EdgeBucket, src: EdgeBucket): void {
  for (const m of src.modules) dest.modules.add(m);
  for (const f of src.functions) dest.functions.add(f);
  for (const a of src.assets) dest.assets.add(a);
  for (const e of src.envKeys) dest.envKeys.add(e);
  for (const d of src.dirReads) dest.dirReads.add(d);
  for (const r of src.dbReads) dest.dbReads.add(r);
  for (const w of src.dbWrites) dest.dbWrites.add(w);
  for (const mu of src.mutates) dest.mutates.add(mu);
  if (src.mutatesState) dest.mutatesState = true;
  if (src.unskippable) {
    markBucketUnskippable(dest, src.unskippableReason ?? "unknown");
  }
}

function bucketToSpanEdges(bucket: EdgeBucket): SpanEdges {
  const out: SpanEdges = {};
  if (bucket.modules.size > 0) out.modules = [...bucket.modules].sort();
  if (bucket.functions.size > 0) out.functions = [...bucket.functions].sort();
  if (bucket.assets.size > 0) out.assets = [...bucket.assets].sort();
  if (bucket.envKeys.size > 0) out.envKeys = [...bucket.envKeys].sort();
  if (bucket.dirReads.size > 0) out.dirReads = [...bucket.dirReads].sort();
  if (bucket.dbReads.size > 0) out.dbReads = [...bucket.dbReads].sort();
  if (bucket.dbWrites.size > 0) out.dbWrites = [...bucket.dbWrites].sort();
  if (bucket.mutates.size > 0) out.mutates = [...bucket.mutates].sort();
  if (bucket.unskippable) {
    out.unskippable = true;
    if (bucket.unskippableReason !== undefined) {
      out.unskippableReason = bucket.unskippableReason;
    }
  }
  return out;
}

function bucketHasAnyEdges(bucket: EdgeBucket): boolean {
  return (
    bucket.modules.size > 0 ||
    bucket.functions.size > 0 ||
    bucket.assets.size > 0 ||
    bucket.envKeys.size > 0 ||
    bucket.dirReads.size > 0 ||
    bucket.dbReads.size > 0 ||
    bucket.dbWrites.size > 0 ||
    bucket.mutates.size > 0 ||
    bucket.mutatesState ||
    bucket.unskippable
  );
}

const collectorDirEnv = process.env["SFCI_TRACE_COLLECTOR_DIR"];
const traceModeEnv = process.env["SFCI_TRACE_MODE"];
const INSTALLED_KEY = Symbol.for("sfci.nodeServerPreload.installed");

if (collectorDirEnv && traceModeEnv !== "off" && Reflect.get(globalThis, INSTALLED_KEY) !== true) {
  Reflect.set(globalThis, INSTALLED_KEY, true);

  const cjsRequire = NodeModule.createRequire(import.meta.url);
  const rawEnv = process.env;
  const rawHmacKey = rawEnv["SFCI_HMAC_KEY"] ?? "";
  const hmacTrackedKeys = parseHmacTrackedEnvKeys(
    rawEnv["SFCI_HMAC_TRACKED_ENV_KEYS"] ?? rawEnv["SFCI_INPUT_HMAC_TRACKED_ENV_KEYS"] ?? "",
  );
  const secretProvenance = new SecretEnvProvenance(rawEnv);

  // Capture raw fs operations BEFORE patching node:fs so preload never self-triggers.
  const rawFs = {
    existsSync: NodeFS.existsSync,
    realpathSync: NodeFS.realpathSync,
    readdirSync: NodeFS.readdirSync,
    statSync: NodeFS.statSync,
    readFileSync: NodeFS.readFileSync,
    appendFileSync: NodeFS.appendFileSync,
    mkdirSync: NodeFS.mkdirSync,
  };

  const collectorDir = NodePath.resolve(collectorDirEnv);
  const realCollectorDir = (() => {
    try {
      rawFs.mkdirSync(collectorDir, { recursive: true });
      return rawFs.realpathSync(collectorDir);
    } catch {
      return collectorDir;
    }
  })();

  const gitRoot = NodePath.resolve(
    rawEnv["SFCI_GIT_ROOT"] || rawEnv["SFCI_REPO_ROOT"] || process.cwd(),
  );
  let realGitRoot = gitRoot;
  try {
    if (rawFs.existsSync(gitRoot)) realGitRoot = rawFs.realpathSync(gitRoot);
  } catch {
    // keep lexical root
  }
  const gitRootUrl = NodeURL.pathToFileURL(realGitRoot).href;

  const realpathOrSelf = (p: string): string => {
    try {
      if (rawFs.existsSync(p)) return rawFs.realpathSync(p);
    } catch {
      // keep lexical
    }
    return p;
  };
  const realSfciNodeModules = realpathOrSelf(SFCI_NODE_MODULES).replaceAll("\\", "/");
  const realPreloadNorm = realpathOrSelf(PRELOAD_FILE_NORM).replaceAll("\\", "/");
  const realSqlParserNorm = realpathOrSelf(SQL_PARSER_FILE_NORM).replaceAll("\\", "/");

  const pid = process.pid;
  const nonce = rawEnv["SFCI_TRACE_NONCE"] || NodeCrypto.randomBytes(8).toString("hex");
  const serverId = rawEnv["SFCI_TRACE_SERVER_ID"] || `node-${pid}-${nonce.slice(0, 8)}`;
  const ndjsonPath = NodePath.join(realCollectorDir, `${pid}.ndjson`);

  const requestAls = new AsyncLocalStorage<RequestContext>();
  const hookedDbConnectAls = new AsyncLocalStorage<{
    dbInstanceId: string;
    host: string;
    port: number;
  }>();
  const inIntrospectionAls = new AsyncLocalStorage<boolean>();
  const inBgTimerAls = new AsyncLocalStorage<boolean>();

  const bootStartedMs = Date.now();
  const bootBucket = createEmptyBucket();
  let bootEmitted = false;
  let bootDirty = false;
  let firstRequestSeen = false;
  let hasServedOrListened = false;

  const backgroundBucket = createEmptyBucket();
  let bgHasRepoCode = false;
  let bgDirty = false;
  let bgStartedMs: number | undefined;

  const activeRequests = new Set<RequestContext>();
  const endpoints = new Map<string, ServerEndpoint>();
  const moduleMutatorEdges = new Map<string, EdgeBucket>();
  const staticProvenance = new Map<string, Set<string>>();
  const fileMetaCache = new Map<string, CachedFileMeta | null>();

  let inInternalEnv = false;
  let inCoverageDrain = false;

  const writeSpan = (span: TraceSpan): void => {
    try {
      rawFs.mkdirSync(realCollectorDir, { recursive: true });
      rawFs.appendFileSync(ndjsonPath, `${JSON.stringify(span)}\n`, "utf-8");
    } catch {
      // never crash the instrumented server on trace write error
    }
  };

  const toAbsolutePath = (rawPath: string): string | undefined => {
    if (!rawPath.startsWith("file://")) return NodePath.resolve(rawPath);
    try {
      return NodePath.resolve(NodeURL.fileURLToPath(rawPath));
    } catch {
      return undefined;
    }
  };

  const isInsideCollectorDir = (abs: string): boolean => {
    return (
      abs === realCollectorDir ||
      abs === collectorDir ||
      abs.startsWith(realCollectorDir + NodePath.sep) ||
      abs.startsWith(collectorDir + NodePath.sep)
    );
  };

  const relInsideRepo = (abs: string): string | undefined => {
    if (isInsideCollectorDir(abs)) return undefined;
    const norm = abs.replaceAll("\\", "/");
    if (
      norm === PRELOAD_FILE_NORM ||
      norm === realPreloadNorm ||
      norm === SQL_PARSER_FILE_NORM ||
      norm === realSqlParserNorm
    ) {
      return undefined;
    }
    if (abs === realGitRoot || abs === gitRoot) return ".";
    let rel: string | undefined;
    if (abs.startsWith(realGitRoot + NodePath.sep)) {
      rel = abs.slice(realGitRoot.length + 1).replaceAll("\\", "/");
    } else if (abs.startsWith(gitRoot + NodePath.sep)) {
      rel = abs.slice(gitRoot.length + 1).replaceAll("\\", "/");
    }
    if (!rel) return undefined;
    if (
      rel.startsWith("node_modules/") ||
      rel.includes("/node_modules/") ||
      rel.startsWith(".git/") ||
      rel.startsWith(".sfci/")
    ) {
      return undefined;
    }
    return rel;
  };

  const toRepoRel = (rawPath: string): string | undefined => {
    const clean = rawPath.split("?")[0] ?? "";
    if (!clean) return undefined;
    const abs = toAbsolutePath(clean);
    return abs === undefined ? undefined : relInsideRepo(realpathOrSelf(abs));
  };

  const toLogicalRepoRel = (rawPath: string): string | undefined => {
    const clean = rawPath.split("?")[0] ?? "";
    if (!clean) return undefined;
    const abs = toAbsolutePath(clean);
    const rel = abs === undefined ? undefined : relInsideRepo(abs);
    return rel === "node_modules" || rel?.endsWith("/node_modules") ? undefined : rel;
  };

  const toRecordedRels = (rawPath: string): Set<string> => {
    const rels = new Set<string>();
    for (const rel of [toLogicalRepoRel(rawPath), toRepoRel(rawPath)]) {
      if (rel) rels.add(rel);
    }
    return rels;
  };

  const isIgnoredNativeAddon = (rawPath: string): boolean => {
    const norm = realpathOrSelf(NodePath.resolve(rawPath)).replaceAll("\\", "/");
    return (
      norm.startsWith(`${SFCI_NODE_MODULES}/`) ||
      norm.startsWith(`${realSfciNodeModules}/`) ||
      IGNORED_NATIVE_ADDON_RE.test(norm) ||
      HOOKED_NATIVE_DB_ADDON_RE.test(norm)
    );
  };

  const isUnhookedDbNativeAddon = (rawPath: string): boolean => {
    const norm = realpathOrSelf(NodePath.resolve(rawPath)).replaceAll("\\", "/");
    return UNHOOKED_DB_PATH_RE.test(norm);
  };

  const callerIsRepoCode = (): boolean => {
    const stack = new Error().stack ?? "";
    for (const line of stack.split("\n").slice(2, 20)) {
      if (
        line.includes("node_modules") ||
        line.includes("node-server-preload.ts") ||
        line.includes("sql-parser.ts") ||
        line.includes("node:internal")
      ) {
        continue;
      }
      if (line.includes(realGitRoot) || line.includes(gitRoot) || line.includes(gitRootUrl)) {
        return true;
      }
    }
    return false;
  };

  const currentTargetBucket = (): {
    bucket: EdgeBucket;
    mode: "request" | "boot" | "background";
    req?: RequestContext;
  } => {
    if (!inBgTimerAls.getStore()) {
      const active = requestAls.getStore();
      if (active && !active.finished) {
        return { bucket: active, mode: "request", req: active };
      }
    }
    if (!firstRequestSeen) {
      bootDirty = true;
      return { bucket: bootBucket, mode: "boot" };
    }
    bgDirty = true;
    if (bgStartedMs === undefined) bgStartedMs = Date.now();
    return { bucket: backgroundBucket, mode: "background" };
  };

  const resolveImportedRel = (fromRel: string, specifier: string): string | undefined => {
    if (!specifier.startsWith(".")) return undefined;
    const baseDir = NodePath.dirname(NodePath.join(realGitRoot, fromRel));
    const candidate = NodePath.resolve(baseDir, specifier);
    const tries = [
      candidate,
      `${candidate}.ts`,
      `${candidate}.tsx`,
      `${candidate}.mts`,
      `${candidate}.js`,
      `${candidate}.mjs`,
      `${candidate}.cjs`,
      NodePath.join(candidate, "index.ts"),
      NodePath.join(candidate, "index.js"),
      NodePath.join(candidate, "index.mjs"),
    ];
    for (const t of tries) {
      if (rawFs.existsSync(t)) {
        const rel = relInsideRepo(realpathOrSelf(t));
        if (rel && rel !== ".") return rel;
      }
    }
    return undefined;
  };

  const getCachedFileMeta = (rel: string): CachedFileMeta | null => {
    const existing = fileMetaCache.get(rel);
    if (existing !== undefined) return existing;
    try {
      const full = NodePath.join(realGitRoot, rel);
      const code = rawFs.readFileSync(full, "utf-8");
      const program = parseProgramForAnalysis(rel, code);
      if (!program) {
        fileMetaCache.set(rel, null);
        return null;
      }
      const spans = collectSymbolSpansFromProgram(program);
      const rawMutators = findModuleMutators(rel, code);
      const resolvedMutators = new Map<string, Set<string>>();
      for (const [sym, targets] of rawMutators.entries()) {
        const resolved = new Set<string>();
        for (const t of targets) {
          if (t === rel) {
            resolved.add(rel);
          } else {
            const imp = resolveImportedRel(rel, t);
            resolved.add(imp ?? rel);
          }
        }
        resolvedMutators.set(sym, resolved);
      }
      const meta: CachedFileMeta = { spans, mutators: resolvedMutators };
      fileMetaCache.set(rel, meta);
      return meta;
    } catch {
      fileMetaCache.set(rel, null);
      return null;
    }
  };

  // -------------------------------------------------------------------------
  // Synchronous V8 Profiler Coverage Engine
  // -------------------------------------------------------------------------

  let inspectorSession: NodeInspector.Session | undefined;
  let profilerBroken = false;
  try {
    const sess = new NodeInspector.Session();
    sess.connect();
    sess.post("Profiler.enable");
    sess.post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
    inspectorSession = sess;
  } catch {
    profilerBroken = true;
    markBucketUnskippable(bootBucket, "incomplete-server-trace");
    bootDirty = true;
  }

  const applyMutatorCheck = (
    bucket: EdgeBucket,
    symbol: string,
    meta: CachedFileMeta | null,
  ): void => {
    if (!meta) return;
    const targets = meta.mutators.get(symbol);
    if (!targets || targets.size === 0) return;
    bucket.mutatesState = true;
    for (const modRel of targets) {
      bucket.mutates.add(`node-mod:${modRel}`);
    }
  };

  const drainCoverageSync = (forceBgAttribution = false): void => {
    if (!inspectorSession || inCoverageDrain) return;
    inCoverageDrain = true;
    try {
      let rawResult: unknown;
      inspectorSession.post("Profiler.takePreciseCoverage", (err, res) => {
        if (err) {
          profilerBroken = true;
        } else {
          rawResult = res;
        }
      });
      if (!isRecord(rawResult) || !Array.isArray(rawResult["result"])) return;

      const deltaModules = new Set<string>();
      const deltaFuncs: Array<{ rel: string; symbol: string; meta: CachedFileMeta | null }> = [];

      for (const script of rawResult["result"]) {
        if (!isRecord(script) || typeof script["url"] !== "string") continue;
        const rel = toRepoRel(script["url"]);
        if (!rel || rel === ".") continue;
        const fns = Array.isArray(script["functions"]) ? script["functions"] : [];
        let fileTouched = false;
        let metaLoaded = false;
        let meta: CachedFileMeta | null = null;
        const ensureMeta = (): CachedFileMeta | null => {
          if (!metaLoaded) {
            metaLoaded = true;
            meta = getCachedFileMeta(rel);
          }
          return meta;
        };

        for (const fn of fns) {
          if (!isRecord(fn) || !Array.isArray(fn["ranges"])) continue;
          const ranges = fn["ranges"];
          const firstRange = ranges[0];
          const anyHit = ranges.some(
            (r) => isRecord(r) && typeof r["count"] === "number" && r["count"] > 0,
          );
          if (!anyHit) continue;
          fileTouched = true;
          const v8Name = typeof fn["functionName"] === "string" ? fn["functionName"] : "";
          const start = isRecord(firstRange) ? (readNumber(firstRange, "startOffset") ?? 0) : 0;
          const end = isRecord(firstRange) ? (readNumber(firstRange, "endOffset") ?? start) : start;

          if (v8Name === "" && start === 0) {
            continue;
          }
          const fm = ensureMeta();
          const resolved = fm ? resolveSpanSymbol(fm.spans, start, end, v8Name) : "<module>";
          if (resolved !== "<module>") {
            deltaFuncs.push({ rel, symbol: resolved, meta: fm });
          } else if (
            v8Name &&
            v8Name !== "<instance_members_initializer>" &&
            !v8Name.startsWith("(")
          ) {
            deltaFuncs.push({ rel, symbol: v8Name, meta: fm });
          }
        }
        if (fileTouched) {
          deltaModules.add(rel);
        }
      }

      if (deltaModules.size === 0 && deltaFuncs.length === 0) return;

      if (forceBgAttribution) {
        bgHasRepoCode = true;
        bgDirty = true;
        if (bgStartedMs === undefined) bgStartedMs = Date.now();
        for (const m of deltaModules) backgroundBucket.modules.add(m);
        for (const { rel, symbol, meta } of deltaFuncs) {
          backgroundBucket.functions.add(`${rel}::${symbol}`);
          backgroundBucket.modules.add(rel);
          applyMutatorCheck(backgroundBucket, symbol, meta);
        }
        return;
      }

      if (activeRequests.size > 0) {
        // Active-set overlap fan-out: attribute delta to every currently active request.
        for (const req of activeRequests) {
          for (const m of deltaModules) req.modules.add(m);
          for (const { rel, symbol, meta } of deltaFuncs) {
            req.functions.add(`${rel}::${symbol}`);
            req.modules.add(rel);
            applyMutatorCheck(req, symbol, meta);
          }
        }
      } else if (!firstRequestSeen) {
        bootDirty = true;
        for (const m of deltaModules) bootBucket.modules.add(m);
        for (const { rel, symbol, meta } of deltaFuncs) {
          bootBucket.functions.add(`${rel}::${symbol}`);
          bootBucket.modules.add(rel);
          applyMutatorCheck(bootBucket, symbol, meta);
        }
      } else {
        bgHasRepoCode = true;
        bgDirty = true;
        if (bgStartedMs === undefined) bgStartedMs = Date.now();
        for (const m of deltaModules) backgroundBucket.modules.add(m);
        for (const { rel, symbol, meta } of deltaFuncs) {
          backgroundBucket.functions.add(`${rel}::${symbol}`);
          backgroundBucket.modules.add(rel);
          applyMutatorCheck(backgroundBucket, symbol, meta);
        }
      }
    } finally {
      inCoverageDrain = false;
    }
  };

  // -------------------------------------------------------------------------
  // Span Emission & Flushing
  // -------------------------------------------------------------------------

  const registerEndpoint = (host: string | undefined, port: number | undefined): void => {
    if (!host || !port || port <= 0) return;
    const normHost =
      host === "::" || host === "0.0.0.0" || host === "::1" || host === "[::1]"
        ? "127.0.0.1"
        : host;
    endpoints.set(`${normHost}:${port}`, { host: normHost, port });
  };

  const emitBootSpanIfNeeded = (force = false): void => {
    if (!hasServedOrListened && !force) return;
    if (bootEmitted && !bootDirty) return;
    const epList = [...endpoints.values()];
    const primary = epList[0];
    const span: ServerBootSpan = {
      ...bucketToSpanEdges(bootBucket),
      kind: "server_boot",
      serverId,
      startedAtMs: bootStartedMs,
      endedAtMs: Date.now(),
      ...(primary ? { host: primary.host, port: primary.port } : {}),
      ...(epList.length > 0 ? { endpoints: epList } : {}),
    };
    writeSpan(span);
    bootEmitted = true;
    bootDirty = false;
  };

  const flushBackgroundSpan = (): void => {
    if (!bgDirty) return;
    if (
      !bgHasRepoCode &&
      !backgroundBucket.mutatesState &&
      !backgroundBucket.unskippable &&
      backgroundBucket.assets.size === 0 &&
      backgroundBucket.dbWrites.size === 0
    ) {
      bgDirty = false;
      return;
    }
    const span: BackgroundFrameSpan = {
      ...bucketToSpanEdges(backgroundBucket),
      kind: "background_frame",
      serverId,
      hasRepoCode: bgHasRepoCode,
      startedAtMs: bgStartedMs ?? Date.now(),
      endedAtMs: Date.now(),
      ...(backgroundBucket.mutatesState ? { mutatesState: true } : {}),
    };
    writeSpan(span);
    // Reset background bucket after flushing so next flush doesn't duplicate spans.
    backgroundBucket.modules.clear();
    backgroundBucket.functions.clear();
    backgroundBucket.assets.clear();
    backgroundBucket.envKeys.clear();
    backgroundBucket.dirReads.clear();
    backgroundBucket.dbReads.clear();
    backgroundBucket.dbWrites.clear();
    backgroundBucket.mutates.clear();
    backgroundBucket.mutatesState = false;
    backgroundBucket.unskippable = false;
    backgroundBucket.unskippableReason = undefined;
    bgHasRepoCode = false;
    bgDirty = false;
    bgStartedMs = undefined;
  };

  const finalizeAndEmitRequest = (req: RequestContext, completed: boolean): void => {
    if (profilerBroken) {
      markBucketUnskippable(req, "incomplete-server-trace");
    }

    // Replay RAM-cached static asset provenance for GET/HEAD requests
    if ((req.method === "GET" || req.method === "HEAD") && req.urlPath) {
      const prov = staticProvenance.get(req.urlPath);
      if (prov) {
        for (const assetRel of prov) req.assets.add(assetRel);
      }
    }

    // Propagate prior module-mutator dependencies for every module touched by this request
    const touchedMods = new Set(req.modules);
    for (const mod of touchedMods) {
      const prior = moduleMutatorEdges.get(mod);
      if (prior) mergeBucketInto(req, prior);
    }

    // Record any new module mutators executed during this request
    const mutatedMods = new Set<string>();
    for (const m of req.mutates) {
      if (m.startsWith("node-mod:")) {
        mutatedMods.add(m.slice("node-mod:".length));
      }
    }
    if (mutatedMods.size > 0) {
      req.mutatesState = true;
      const snapshot = createEmptyBucket();
      mergeBucketInto(snapshot, req);
      for (const mod of mutatedMods) {
        let bucket = moduleMutatorEdges.get(mod);
        if (!bucket) {
          bucket = createEmptyBucket();
          moduleMutatorEdges.set(mod, bucket);
        }
        mergeBucketInto(bucket, snapshot);
      }
    }

    const span: ServerRequestSpan = {
      ...bucketToSpanEdges(req),
      kind: "server_request",
      serverId,
      completed,
      startedAtMs: req.startedAtMs,
      endedAtMs: Date.now(),
      ...(req.host !== undefined ? { host: req.host } : {}),
      ...(req.port !== undefined ? { port: req.port } : {}),
      ...(req.reqId !== undefined ? { reqId: req.reqId } : {}),
      ...(req.testToken !== undefined ? { testToken: req.testToken } : {}),
      ...(req.mutatesState ? { mutatesState: true } : {}),
    };
    writeSpan(span);
  };

  const flushAllSync = (): void => {
    drainCoverageSync();
    emitBootSpanIfNeeded(hasServedOrListened);
    // Snapshot any still-open WebSocket / SSE requests so SIGKILL loses nothing.
    for (const active of activeRequests) {
      if (active.isWebSocket || bucketHasAnyEdges(active)) {
        finalizeAndEmitRequest(active, active.isWebSocket);
      }
    }
    flushBackgroundSpan();
  };

  // -------------------------------------------------------------------------
  // 1. Full Per-Request IO Parity Hooks (fs, fs/promises, env, child_process,
  //    worker_threads, dlopen, net.Socket, http/https.request, fetch, undici)
  // -------------------------------------------------------------------------

  const recordAsset = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const { bucket, req } = currentTargetBucket();
    for (const rel of toRecordedRels(s)) {
      if (rel === ".") continue;
      if (!/\.[cm]?[jt]sx?$/i.test(rel) || callerIsRepoCode()) {
        bucket.assets.add(rel);
        if (req && (req.method === "GET" || req.method === "HEAD") && req.urlPath) {
          let prov = staticProvenance.get(req.urlPath);
          if (!prov) {
            prov = new Set<string>();
            staticProvenance.set(req.urlPath, prov);
          }
          prov.add(rel);
        }
      }
    }
  };

  const recordRepoWrite = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const { bucket } = currentTargetBucket();
    for (const rel of toRecordedRels(s)) {
      if (rel === ".") continue;
      bucket.mutates.add(`fs:${rel}`);
      bucket.mutatesState = true;
    }
  };

  const recordDirRecursive = (p: unknown, opts: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const rels = toRecordedRels(s);
    if (rels.size === 0) return;
    const { bucket } = currentTargetBucket();
    for (const rel of rels) bucket.dirReads.add(rel);
    const recursive = isRecord(opts) && opts["recursive"] === true;
    if (recursive) {
      try {
        const abs = NodePath.resolve(s.startsWith("file://") ? NodeURL.fileURLToPath(s) : s);
        const stack = [abs];
        while (stack.length > 0) {
          const d = stack.pop();
          if (!d) continue;
          for (const ent of rawFs.readdirSync(d, { withFileTypes: true })) {
            if (ent.isDirectory() && ent.name !== "node_modules" && ent.name !== ".git") {
              const sub = NodePath.join(d, ent.name);
              const subRels = toRecordedRels(sub);
              for (const subRel of subRels) bucket.dirReads.add(subRel);
              if (subRels.size > 0) stack.push(sub);
            }
          }
        }
      } catch {
        // ignore recursive walk errors
      }
    }
  };

  const recordGlob = (pattern: unknown, opts: unknown): void => {
    const baseCwd =
      isRecord(opts) && opts["cwd"] !== undefined
        ? (pathToString(opts["cwd"]) ?? process.cwd())
        : process.cwd();
    const patterns = Array.isArray(pattern) ? pattern : [pattern];
    for (const pat of patterns) {
      const s = pathToString(pat);
      if (!s) continue;
      const wildcardIdx = s.search(/[*?[\]{}]/);
      const prefix = wildcardIdx === -1 ? s : s.slice(0, wildcardIdx);
      const dirCandidate = prefix ? NodePath.resolve(baseCwd, prefix) : NodePath.resolve(baseCwd);
      let targetDir = NodePath.dirname(dirCandidate);
      try {
        if (rawFs.existsSync(dirCandidate) && rawFs.statSync(dirCandidate).isDirectory()) {
          targetDir = dirCandidate;
        }
      } catch {
        // fallback to dirname
      }
      recordDirRecursive(targetDir, { recursive: true });
    }
  };

  const recordStat = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const { bucket } = currentTargetBucket();
    for (const rel of toRecordedRels(s)) {
      if (rel === "." || /\.[cm]?[jt]sx?$/i.test(rel)) continue;
      bucket.assets.add(rel);
      const parent = NodePath.dirname(rel).replaceAll("\\", "/");
      if (parent !== ".") bucket.dirReads.add(parent);
    }
  };

  const mutableFS: unknown = cjsRequire("node:fs");
  const mutableFSPromises: unknown = cjsRequire("node:fs/promises");
  const mutableChildProcess: unknown = cjsRequire("node:child_process");
  const mutableWorkerThreads: unknown = cjsRequire("node:worker_threads");

  if (isObject(mutableFS)) {
    for (const fnName of ["readFileSync", "readFile", "createReadStream", "openSync", "open"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordAsset(p);
        return orig(p, ...rest);
      });
    }
    for (const fnName of [
      "writeFileSync",
      "writeFile",
      "appendFileSync",
      "appendFile",
      "createWriteStream",
      "unlinkSync",
      "unlink",
      "rmSync",
      "rm",
      "truncateSync",
      "truncate",
    ]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordRepoWrite(p);
        return orig(p, ...rest);
      });
    }
    for (const fnName of ["renameSync", "rename", "copyFileSync", "copyFile"]) {
      patchMethod(mutableFS, fnName, (orig) => (src, dst, ...rest) => {
        recordAsset(src);
        recordRepoWrite(dst);
        return orig(src, dst, ...rest);
      });
    }
    for (const fnName of ["readdirSync", "readdir", "opendirSync", "opendir"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, opts, ...rest) => {
        recordDirRecursive(p, opts);
        return orig(p, opts, ...rest);
      });
    }
    for (const fnName of ["globSync", "glob"]) {
      patchMethod(mutableFS, fnName, (orig) => (pat, opts, ...rest) => {
        recordGlob(pat, opts);
        return orig(pat, opts, ...rest);
      });
    }
    for (const fnName of [
      "existsSync",
      "statSync",
      "lstatSync",
      "readlinkSync",
      "accessSync",
      "realpathSync",
      "stat",
      "lstat",
      "readlink",
      "access",
      "realpath",
    ]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordStat(p);
        return orig(p, ...rest);
      });
    }
  }

  if (isObject(mutableFSPromises)) {
    for (const fnName of ["readFile", "open"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, ...rest) => {
        recordAsset(p);
        return orig(p, ...rest);
      });
    }
    for (const fnName of ["writeFile", "appendFile", "unlink", "rm", "truncate"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, ...rest) => {
        recordRepoWrite(p);
        return orig(p, ...rest);
      });
    }
    for (const fnName of ["rename", "copyFile"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (src, dst, ...rest) => {
        recordAsset(src);
        recordRepoWrite(dst);
        return orig(src, dst, ...rest);
      });
    }
    for (const fnName of ["readdir", "opendir"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, opts, ...rest) => {
        recordDirRecursive(p, opts);
        return orig(p, opts, ...rest);
      });
    }
    patchMethod(mutableFSPromises, "glob", (orig) => (pat, opts, ...rest) => {
      recordGlob(pat, opts);
      return orig(pat, opts, ...rest);
    });
    for (const fnName of ["stat", "lstat", "readlink", "access", "realpath"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, ...rest) => {
        recordStat(p);
        return orig(p, ...rest);
      });
    }
  }

  if (isObject(mutableChildProcess)) {
    for (const fnName of [
      "exec",
      "execSync",
      "execFile",
      "execFileSync",
      "spawn",
      "spawnSync",
      "fork",
    ]) {
      patchMethod(mutableChildProcess, fnName, (orig) => (...args) => {
        const { bucket } = currentTargetBucket();
        markBucketUnskippable(bucket, "subprocess");
        return orig(...args);
      });
    }
  }

  if (isObject(mutableWorkerThreads)) {
    const origWorker = Reflect.get(mutableWorkerThreads, "Worker");
    if (typeof origWorker === "function") {
      const wrappedWorker = new Proxy(origWorker, {
        construct(target, args, newTarget) {
          const { bucket } = currentTargetBucket();
          markBucketUnskippable(bucket, "background-worker");
          return Reflect.construct(target, args, newTarget);
        },
      });
      Reflect.set(mutableWorkerThreads, "Worker", wrappedWorker);
    }
  }

  patchMethod(process, "dlopen", (orig) => (mod, filename, ...rest) => {
    const s = pathToString(filename);
    if (!s) {
      const { bucket } = currentTargetBucket();
      markBucketUnskippable(bucket, "unknown");
    } else if (isUnhookedDbNativeAddon(s)) {
      const { bucket } = currentTargetBucket();
      markBucketUnskippable(bucket, "unhooked-db");
    } else if (!isIgnoredNativeAddon(s)) {
      const { bucket } = currentTargetBucket();
      markBucketUnskippable(bucket, "unknown");
    }
    return orig(mod, filename, ...rest);
  });

  // Outbound socket / HTTP / HTTPS / fetch / undici hooking
  const emitSocketEvent = (
    host: string,
    port: number,
    hookedDbDriver: boolean,
    dbInstanceId?: string,
  ): void => {
    const active = requestAls.getStore();
    const testToken = active && !active.finished ? active.testToken : undefined;
    const span: SocketEventSpan = {
      kind: "socket_event",
      host,
      port,
      hookedDbDriver,
      serverId,
      ...(testToken !== undefined ? { testToken } : {}),
      ...(dbInstanceId !== undefined ? { dbInstanceId } : {}),
    };
    writeSpan(span);
  };

  const extractSocketTarget = (args: unknown[]): { host: string; port: number } | undefined => {
    const first = args[0];
    // Node internal normalized form: [{ port, host }, cb]
    const candidate = Array.isArray(first) ? first[0] : first;
    if (isRecord(candidate)) {
      const port = readNumber(candidate, "port") ?? Number(readString(candidate, "port") ?? "");
      if (Number.isFinite(port) && port > 0) {
        const host = readString(candidate, "host") ?? "127.0.0.1";
        return { host, port };
      }
      return undefined;
    }
    if (typeof candidate === "number" && Number.isFinite(candidate) && candidate > 0) {
      const host = typeof args[1] === "string" ? args[1] : "127.0.0.1";
      return { host, port: candidate };
    }
    return undefined;
  };

  const wrappedUnhookedSockets = new WeakSet<object>();

  patchProtoMethod(
    NodeNet.Socket.prototype,
    "connect",
    (orig) =>
      function patchedConnect(this: unknown, ...args: unknown[]) {
        const hookedMeta = hookedDbConnectAls.getStore();
        const target = extractSocketTarget(args);
        if (hookedMeta) {
          emitSocketEvent(
            target?.host ?? hookedMeta.host,
            target?.port ?? hookedMeta.port,
            true,
            hookedMeta.dbInstanceId,
          );
        } else {
          const { bucket } = currentTargetBucket();
          markBucketUnskippable(bucket, "external-socket");
          if (target) {
            emitSocketEvent(target.host, target.port, false);
          }
          // Catch pooled keep-alive reuse of this unhooked socket (e.g. Redis/Memcached)
          if (isObject(this) && !wrappedUnhookedSockets.has(this)) {
            wrappedUnhookedSockets.add(this);
            patchMethod(this, "write", (origWrite) => (...wArgs) => {
              const { bucket: writeBucket } = currentTargetBucket();
              markBucketUnskippable(writeBucket, "external-socket");
              return origWrite(...wArgs);
            });
          }
        }
        return orig.apply(this, args);
      },
  );

  const mutableHttp: unknown = cjsRequire("node:http");
  const mutableHttps: unknown = cjsRequire("node:https");

  for (const mod of [mutableHttp, mutableHttps]) {
    if (!isObject(mod)) continue;
    for (const fnName of ["request", "get"]) {
      patchMethod(mod, fnName, (orig) => (...args) => {
        if (!hookedDbConnectAls.getStore()) {
          const { bucket } = currentTargetBucket();
          markBucketUnskippable(bucket, "external-socket");
        }
        return orig(...args);
      });
    }
  }

  if (typeof globalThis.fetch === "function") {
    const origFetch = globalThis.fetch;
    globalThis.fetch = function patchedFetch(
      this: unknown,
      ...args: Parameters<typeof fetch>
    ): ReturnType<typeof fetch> {
      if (!hookedDbConnectAls.getStore()) {
        const { bucket } = currentTargetBucket();
        markBucketUnskippable(bucket, "external-socket");
      }
      return origFetch.apply(this, args);
    };
  }

  // process.env Proxy with strict secret-env provenance + opt-in hmac-tracked-env-keys
  const envProxy = new Proxy(rawEnv, {
    get(target, prop, receiver) {
      if (!inInternalEnv && typeof prop === "string" && !isIgnoredNodeEnvKey(prop)) {
        if (!(prop in Object.prototype)) {
          inInternalEnv = true;
          try {
            const val = Reflect.get(target, prop, target);
            const strVal = typeof val === "string" ? val : undefined;
            const { bucket } = currentTargetBucket();
            if (isSecretEnvKey(prop)) {
              const decision = secretProvenance.classifySecretRead(
                prop,
                strVal,
                rawHmacKey,
                hmacTrackedKeys,
              );
              if (decision === "hmac_tracked") {
                bucket.envKeys.add(prop);
              } else if (decision === "unskippable") {
                markBucketUnskippable(bucket, "secret-env");
              }
            } else {
              bucket.envKeys.add(prop);
            }
          } finally {
            inInternalEnv = false;
          }
        }
      }
      return Reflect.get(target, prop, receiver);
    },
    set(target, prop, value) {
      if (!inInternalEnv && typeof prop === "string") {
        inInternalEnv = true;
        try {
          secretProvenance.recordWrite(prop, String(value), callerIsRepoCode());
        } finally {
          inInternalEnv = false;
        }
      }
      return Reflect.set(target, prop, value);
    },
    deleteProperty(target, prop) {
      if (!inInternalEnv && typeof prop === "string") {
        secretProvenance.recordDelete(prop);
      }
      return Reflect.deleteProperty(target, prop);
    },
    has(target, prop) {
      if (!inInternalEnv && typeof prop === "string" && !isIgnoredNodeEnvKey(prop)) {
        if (!(prop in Object.prototype)) {
          inInternalEnv = true;
          try {
            const val = Reflect.get(target, prop, target);
            const strVal = typeof val === "string" ? val : undefined;
            const { bucket } = currentTargetBucket();
            if (isSecretEnvKey(prop)) {
              const decision = secretProvenance.classifySecretRead(
                prop,
                strVal,
                rawHmacKey,
                hmacTrackedKeys,
              );
              if (decision === "hmac_tracked") {
                bucket.envKeys.add(prop);
              } else if (decision === "unskippable") {
                markBucketUnskippable(bucket, "secret-env");
              }
            } else {
              bucket.envKeys.add(prop);
            }
          } finally {
            inInternalEnv = false;
          }
        }
      }
      return Reflect.has(target, prop);
    },
    ownKeys(target) {
      if (!inInternalEnv) {
        inInternalEnv = true;
        try {
          const { bucket } = currentTargetBucket();
          markBucketUnskippable(bucket, "full-env");
        } finally {
          inInternalEnv = false;
        }
      }
      return Reflect.ownKeys(target);
    },
  });

  Object.defineProperty(process, "env", {
    configurable: true,
    enumerable: true,
    writable: true,
    value: envProxy,
  });

  // -------------------------------------------------------------------------
  // 2. HTTP / HTTPS / HTTP2 Server Wrapping, CORS, Header/URL Stripping,
  //    WS socket.emit ALS, SSE ALS, and Synchronous HEAD /__sfci_flush
  // -------------------------------------------------------------------------

  const updateRawHeaders = (req: Record<string, unknown>, filtered: unknown[]): void => {
    const current = req["rawHeaders"];
    if (!Array.isArray(current)) return;
    if (current.length === filtered.length && current.every((val, idx) => val === filtered[idx])) {
      return;
    }
    try {
      req["rawHeaders"] = filtered;
    } catch {
      try {
        current.splice(0, current.length, ...filtered);
      } catch {
        // getter-only frozen rawHeaders (e.g. Http2ServerRequest, where headers was already mutated)
      }
    }
  };

  const stripRequestHeader = (
    req: Record<string, unknown>,
    headerLower: string,
  ): string | undefined => {
    const headers = req["headers"];
    let found: string | undefined;
    if (isRecord(headers)) {
      const rawVal = headers[headerLower];
      if (typeof rawVal === "string") {
        found = rawVal;
      } else if (Array.isArray(rawVal) && typeof rawVal[0] === "string") {
        found = rawVal[0];
      }
      delete headers[headerLower];
    }
    const rawHeaders = req["rawHeaders"];
    if (Array.isArray(rawHeaders)) {
      const filtered: unknown[] = [];
      for (let i = 0; i < rawHeaders.length; i += 2) {
        const k = rawHeaders[i];
        const v = rawHeaders[i + 1];
        if (typeof k === "string" && k.toLowerCase() === headerLower) continue;
        if (k !== undefined) filtered.push(k);
        if (v !== undefined) filtered.push(v);
      }
      updateRawHeaders(req, filtered);
    }
    return found;
  };

  const mergeAllowHeadersValue = (existing: unknown, sfciHdrs: readonly string[]): string => {
    const str = Array.isArray(existing)
      ? existing.map(String).join(", ")
      : existing !== undefined && existing !== null
        ? String(existing)
        : "";
    if (str.trim() === "*") return str;
    const present = new Set(
      str
        .split(",")
        .map((p) => p.trim().toLowerCase())
        .filter(Boolean),
    );
    const missing = sfciHdrs.filter((h) => !present.has(h.toLowerCase()));
    if (missing.length === 0) return str;
    return str ? `${str}, ${missing.join(", ")}` : missing.join(", ");
  };

  const rewriteCorsPreflightHttp = (req: Record<string, unknown>, res: object): void => {
    const headers = req["headers"];
    if (!isRecord(headers)) return;
    const rawAcrh = headers["access-control-request-headers"];
    const acrhStr =
      typeof rawAcrh === "string"
        ? rawAcrh
        : Array.isArray(rawAcrh)
          ? rawAcrh.map(String).join(", ")
          : "";
    if (!acrhStr) return;

    const sfciHdrs: string[] = [];
    const remaining: string[] = [];
    for (const part of acrhStr.split(",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      if (SFCI_HEADERS_LOWER.has(trimmed.toLowerCase())) {
        sfciHdrs.push(trimmed);
      } else {
        remaining.push(trimmed);
      }
    }
    if (sfciHdrs.length === 0) return;

    if (remaining.length > 0) {
      headers["access-control-request-headers"] = remaining.join(", ");
    } else {
      delete headers["access-control-request-headers"];
    }

    const rawHeaders = req["rawHeaders"];
    if (Array.isArray(rawHeaders)) {
      const filtered: unknown[] = [];
      for (let i = 0; i < rawHeaders.length; i += 2) {
        const k = rawHeaders[i];
        const v = rawHeaders[i + 1];
        if (typeof k === "string" && k.toLowerCase() === "access-control-request-headers") {
          if (remaining.length > 0) filtered.push(k, remaining.join(", "));
          continue;
        }
        if (k !== undefined) filtered.push(k);
        if (v !== undefined) filtered.push(v);
      }
      updateRawHeaders(req, filtered);
    }

    const getHeaderFn = Reflect.get(res, "getHeader");
    const getHdr = (name: string): unknown =>
      typeof getHeaderFn === "function" ? Reflect.apply(getHeaderFn, res, [name]) : undefined;

    const setHeaderOrig = Reflect.get(res, "setHeader");
    const setHdr = (name: string, val: unknown): unknown =>
      typeof setHeaderOrig === "function"
        ? Reflect.apply(setHeaderOrig, res, [name, val])
        : undefined;

    patchMethod(res, "setHeader", (orig) => (name, value) => {
      if (typeof name === "string" && name.toLowerCase() === "access-control-allow-headers") {
        return orig(name, mergeAllowHeadersValue(value, sfciHdrs));
      }
      return orig(name, value);
    });

    patchMethod(res, "appendHeader", (orig) => (name, value) => {
      if (typeof name === "string" && name.toLowerCase() === "access-control-allow-headers") {
        return orig(name, mergeAllowHeadersValue(value, sfciHdrs));
      }
      return orig(name, value);
    });

    patchMethod(res, "writeHead", (orig) => (statusCode, ...rest) => {
      const last = rest[rest.length - 1];
      if (isRecord(last)) {
        const hdrs: Record<string, unknown> = { ...last };
        let allowHeadersKey: string | undefined;
        let hasAllowOrigin = Boolean(getHdr("access-control-allow-origin"));
        for (const k of Object.keys(hdrs)) {
          const low = k.toLowerCase();
          if (low === "access-control-allow-headers") allowHeadersKey = k;
          if (low === "access-control-allow-origin") hasAllowOrigin = true;
        }
        if (allowHeadersKey !== undefined) {
          hdrs[allowHeadersKey] = mergeAllowHeadersValue(hdrs[allowHeadersKey], sfciHdrs);
        } else if (hasAllowOrigin) {
          hdrs["Access-Control-Allow-Headers"] = mergeAllowHeadersValue(
            getHdr("access-control-allow-headers"),
            sfciHdrs,
          );
        }
        const nextRest = [...rest];
        nextRest[nextRest.length - 1] = hdrs;
        return orig(statusCode, ...nextRest);
      }
      const existingAllow = getHdr("access-control-allow-headers");
      const hasAllowOrigin = Boolean(getHdr("access-control-allow-origin"));
      if (existingAllow !== undefined || hasAllowOrigin) {
        setHdr("Access-Control-Allow-Headers", mergeAllowHeadersValue(existingAllow, sfciHdrs));
      }
      return orig(statusCode, ...rest);
    });
  };

  const extractLocalEndpoint = (
    server: unknown,
    req: unknown,
  ): { host: string | undefined; port: number | undefined } => {
    if (isObject(server)) {
      const addrFn = Reflect.get(server, "address");
      if (typeof addrFn === "function") {
        try {
          const addr: unknown = Reflect.apply(addrFn, server, []);
          if (isRecord(addr)) {
            const p = readNumber(addr, "port");
            const h = readString(addr, "address");
            if (p && p > 0) {
              const normH = h === "::" || h === "0.0.0.0" || !h ? "127.0.0.1" : h;
              return { host: normH, port: p };
            }
          }
        } catch {
          // ignore
        }
      }
    }
    if (isRecord(req) && isRecord(req["socket"])) {
      const p = readNumber(req["socket"], "localPort");
      const h = readString(req["socket"], "localAddress");
      if (p && p > 0) {
        const normH = h === "::" || h === "0.0.0.0" || !h ? "127.0.0.1" : h;
        return { host: normH, port: p };
      }
    }
    return { host: undefined, port: undefined };
  };

  const createRequestContext = (
    server: unknown,
    req: unknown,
    testToken: string | undefined,
    reqId: string | undefined,
    method: string,
    urlPath: string,
    isWebSocket: boolean,
  ): RequestContext => {
    const ep = extractLocalEndpoint(server, req);
    registerEndpoint(ep.host, ep.port);
    return {
      ...createEmptyBucket(),
      reqId,
      testToken,
      host: ep.host,
      port: ep.port,
      urlPath: urlPath.split("?")[0] ?? "",
      method: method.toUpperCase(),
      startedAtMs: Date.now(),
      finished: false,
      isWebSocket,
    };
  };

  const wrappedWsSockets = new WeakSet<object>();
  const patchedServerProtos = new WeakSet<object>();

  const patchServerEmit = (proto: object): void => {
    if (patchedServerProtos.has(proto)) return;
    patchedServerProtos.add(proto);

    patchProtoMethod(
      proto,
      "emit",
      (origEmit) =>
        function patchedServerEmit(this: unknown, event: unknown, ...args: unknown[]) {
          if (event === "listening") {
            hasServedOrListened = true;
            const ep = extractLocalEndpoint(this, undefined);
            registerEndpoint(ep.host, ep.port);
            drainCoverageSync();
            emitBootSpanIfNeeded(true);
            return origEmit.call(this, event, ...args);
          }

          // Native HTTP/2 "stream" event (also runs before HTTP/2 compat "request")
          if (event === "stream" && isObject(args[0]) && isRecord(args[1])) {
            const stream = args[0];
            const headers = args[1];
            const method = (readString(headers, ":method") ?? "GET").toUpperCase();
            const rawPath = readString(headers, ":path") ?? "/";

            if (
              method === "HEAD" &&
              (rawPath === SFCI_FLUSH_PATH || rawPath.startsWith(`${SFCI_FLUSH_PATH}?`))
            ) {
              hasServedOrListened = true;
              flushAllSync();
              const respondFn = Reflect.get(stream, "respond");
              const endFn = Reflect.get(stream, "end");
              if (typeof respondFn === "function") {
                Reflect.apply(respondFn, stream, [{ ":status": 204 }]);
              }
              if (typeof endFn === "function") Reflect.apply(endFn, stream, []);
              return true;
            }

            if (method === "OPTIONS") {
              const rawAcrh = readString(headers, "access-control-request-headers") ?? "";
              if (rawAcrh) {
                const sfciHdrs: string[] = [];
                const otherHdrs: string[] = [];
                for (const part of rawAcrh.split(",")) {
                  const trimmed = part.trim();
                  if (!trimmed) continue;
                  if (SFCI_HEADERS_LOWER.has(trimmed.toLowerCase())) sfciHdrs.push(trimmed);
                  else otherHdrs.push(trimmed);
                }
                if (sfciHdrs.length > 0) {
                  if (otherHdrs.length > 0) {
                    headers["access-control-request-headers"] = otherHdrs.join(", ");
                  } else {
                    delete headers["access-control-request-headers"];
                  }
                  patchMethod(stream, "respond", (origResp) => (respHeaders, ...rest) => {
                    if (isRecord(respHeaders)) {
                      const next = { ...respHeaders };
                      let allowKey: string | undefined;
                      let hasOrigin = false;
                      for (const k of Object.keys(next)) {
                        const low = k.toLowerCase();
                        if (low === "access-control-allow-headers") allowKey = k;
                        if (low === "access-control-allow-origin") hasOrigin = true;
                      }
                      if (allowKey !== undefined) {
                        next[allowKey] = mergeAllowHeadersValue(next[allowKey], sfciHdrs);
                      } else if (hasOrigin) {
                        next["access-control-allow-headers"] = mergeAllowHeadersValue(
                          undefined,
                          sfciHdrs,
                        );
                      }
                      return origResp(next, ...rest);
                    }
                    return origResp(respHeaders, ...rest);
                  });
                }
              }
            }

            const hdrTid = readString(headers, SFCI_TEST_ID_HEADER);
            const hdrRid = readString(headers, SFCI_REQ_ID_HEADER);
            delete headers[SFCI_TEST_ID_HEADER];
            delete headers[SFCI_REQ_ID_HEADER];
            const stripped = stripSfciQueryParams(rawPath);
            if (stripped.cleanUrl !== rawPath) {
              headers[":path"] = stripped.cleanUrl;
            }
            const testToken = hdrTid ?? stripped.tid;
            const reqId = hdrRid ?? stripped.rid;

            hasServedOrListened = true;
            if (!firstRequestSeen) {
              drainCoverageSync();
              firstRequestSeen = true;
              emitBootSpanIfNeeded(true);
            } else {
              drainCoverageSync();
            }

            const ctx = createRequestContext(
              this,
              undefined,
              testToken,
              reqId,
              method,
              stripped.cleanUrl,
              false,
            );
            activeRequests.add(ctx);

            const finish = (): void => {
              if (ctx.finished) return;
              drainCoverageSync();
              ctx.finished = true;
              activeRequests.delete(ctx);
              finalizeAndEmitRequest(ctx, true);
            };
            const onceFn = Reflect.get(stream, "once");
            if (typeof onceFn === "function") {
              Reflect.apply(onceFn, stream, ["close", finish]);
              Reflect.apply(onceFn, stream, ["finish", finish]);
            }

            return requestAls.run(ctx, () => origEmit.call(this, event, ...args));
          }

          if (event === "request" && isRecord(args[0]) && isObject(args[1])) {
            const req = args[0];
            const res = args[1];
            const method = (readString(req, "method") ?? "GET").toUpperCase();
            const rawUrl = readString(req, "url") ?? "/";

            if (
              method === "HEAD" &&
              (rawUrl === SFCI_FLUSH_PATH || rawUrl.startsWith(`${SFCI_FLUSH_PATH}?`))
            ) {
              hasServedOrListened = true;
              flushAllSync();
              const writeHeadFn = Reflect.get(res, "writeHead");
              const endFn = Reflect.get(res, "end");
              if (typeof writeHeadFn === "function") Reflect.apply(writeHeadFn, res, [204]);
              if (typeof endFn === "function") Reflect.apply(endFn, res, []);
              return true;
            }

            if (method === "OPTIONS") {
              rewriteCorsPreflightHttp(req, res);
            }

            const hdrTid = stripRequestHeader(req, SFCI_TEST_ID_HEADER);
            const hdrRid = stripRequestHeader(req, SFCI_REQ_ID_HEADER);
            const stripped = stripSfciQueryParams(rawUrl);
            if (stripped.cleanUrl !== rawUrl) {
              req["url"] = stripped.cleanUrl;
            }

            // If HTTP/2 stream handler already opened a RequestContext on this ALS stack, reuse it.
            const existing = requestAls.getStore();
            if (existing && !existing.finished) {
              return origEmit.call(this, event, ...args);
            }

            const testToken = hdrTid ?? stripped.tid;
            const reqId = hdrRid ?? stripped.rid;

            hasServedOrListened = true;
            if (!firstRequestSeen) {
              drainCoverageSync();
              firstRequestSeen = true;
              emitBootSpanIfNeeded(true);
            } else {
              drainCoverageSync();
            }

            const ctx = createRequestContext(
              this,
              req,
              testToken,
              reqId,
              method,
              stripped.cleanUrl,
              false,
            );
            activeRequests.add(ctx);

            const finish = (): void => {
              if (ctx.finished) return;
              drainCoverageSync();
              ctx.finished = true;
              activeRequests.delete(ctx);
              finalizeAndEmitRequest(ctx, true);
            };
            const onceFn = Reflect.get(res, "once");
            if (typeof onceFn === "function") {
              Reflect.apply(onceFn, res, ["finish", finish]);
              Reflect.apply(onceFn, res, ["close", finish]);
            }

            return requestAls.run(ctx, () => origEmit.call(this, event, ...args));
          }

          if (event === "upgrade" && isRecord(args[0]) && isObject(args[1])) {
            const req = args[0];
            const socket = args[1];
            const rawUrl = readString(req, "url") ?? "/";

            const hdrTid = stripRequestHeader(req, SFCI_TEST_ID_HEADER);
            const hdrRid = stripRequestHeader(req, SFCI_REQ_ID_HEADER);
            const stripped = stripSfciQueryParams(rawUrl);
            if (stripped.cleanUrl !== rawUrl) {
              req["url"] = stripped.cleanUrl;
            }

            const testToken = hdrTid ?? stripped.tid;
            const reqId = hdrRid ?? stripped.rid;

            hasServedOrListened = true;
            if (!firstRequestSeen) {
              drainCoverageSync();
              firstRequestSeen = true;
              emitBootSpanIfNeeded(true);
            } else {
              drainCoverageSync();
            }

            const ctx = createRequestContext(
              this,
              req,
              testToken,
              reqId,
              "UPGRADE",
              stripped.cleanUrl,
              true,
            );
            activeRequests.add(ctx);

            // Wrap socket.emit (NOT socket.on alone) per Spike S3 for Node 24 WS frames
            if (!wrappedWsSockets.has(socket)) {
              wrappedWsSockets.add(socket);
              patchMethod(socket, "emit", (origSockEmit) => (ev, ...emitArgs) => {
                if (ev === "data" || ev === "message" || ev === "end" || ev === "close") {
                  if (!ctx.finished) {
                    drainCoverageSync();
                    activeRequests.add(ctx);
                    try {
                      return requestAls.run(ctx, () => origSockEmit(ev, ...emitArgs));
                    } finally {
                      drainCoverageSync();
                    }
                  }
                }
                return origSockEmit(ev, ...emitArgs);
              });
            }

            const finish = (): void => {
              if (ctx.finished) return;
              drainCoverageSync();
              ctx.finished = true;
              activeRequests.delete(ctx);
              finalizeAndEmitRequest(ctx, true);
            };
            const onceFn = Reflect.get(socket, "once");
            if (typeof onceFn === "function") {
              Reflect.apply(onceFn, socket, ["close", finish]);
            }

            return requestAls.run(ctx, () => origEmit.call(this, event, ...args));
          }

          return origEmit.call(this, event, ...args);
        },
    );
  };

  patchServerEmit(NodeHttp.Server.prototype);
  patchServerEmit(NodeHttps.Server.prototype);

  const mutableHttp2: unknown = cjsRequire("node:http2");
  if (isObject(mutableHttp2)) {
    for (const fnName of ["createServer", "createSecureServer"]) {
      patchMethod(mutableHttp2, fnName, (orig) => (...args) => {
        const srv = orig(...args);
        if (isObject(srv)) {
          const proto = Object.getPrototypeOf(srv);
          if (isObject(proto)) patchServerEmit(proto);
        }
        return srv;
      });
    }
  }

  // -------------------------------------------------------------------------
  // 4. Timers Hooking (globalThis + node:timers + node:timers/promises)
  // -------------------------------------------------------------------------

  const wrapTimerCallback = (
    cb: unknown,
    capturedStore: RequestContext | undefined,
    callerIsRepo: boolean,
  ): unknown => {
    if (typeof cb !== "function") return cb;
    return function wrappedTimerCb(this: unknown, ...cbArgs: unknown[]) {
      if (capturedStore && !capturedStore.finished) {
        return requestAls.run(capturedStore, () => Reflect.apply(cb, this, cbArgs));
      }
      if (!callerIsRepo) {
        return Reflect.apply(cb, this, cbArgs);
      }
      if (!firstRequestSeen) {
        return Reflect.apply(cb, this, cbArgs);
      }
      // Post-boot context-less repo timer: separate cleanly into background_frame
      drainCoverageSync();
      bgHasRepoCode = true;
      bgDirty = true;
      if (bgStartedMs === undefined) bgStartedMs = Date.now();
      try {
        return inBgTimerAls.run(true, () => Reflect.apply(cb, this, cbArgs));
      } finally {
        drainCoverageSync(true);
        flushBackgroundSpan();
      }
    };
  };

  for (const timerName of ["setTimeout", "setInterval", "setImmediate"]) {
    patchMethod(globalThis, timerName, (orig) => (cb, ...rest) => {
      const store = requestAls.getStore();
      const activeStore = store && !store.finished ? store : undefined;
      const callerIsRepo = activeStore ? false : callerIsRepoCode();
      return orig(wrapTimerCallback(cb, activeStore, callerIsRepo), ...rest);
    });
  }

  const mutableTimers: unknown = cjsRequire("node:timers");
  if (isObject(mutableTimers)) {
    for (const timerName of ["setTimeout", "setInterval", "setImmediate"]) {
      patchMethod(mutableTimers, timerName, (orig) => (cb, ...rest) => {
        const store = requestAls.getStore();
        const activeStore = store && !store.finished ? store : undefined;
        const callerIsRepo = activeStore ? false : callerIsRepoCode();
        return orig(wrapTimerCallback(cb, activeStore, callerIsRepo), ...rest);
      });
    }
  }

  const mutableTimersPromises: unknown = cjsRequire("node:timers/promises");
  if (isObject(mutableTimersPromises)) {
    const scheduleBgDrain = (): void => {
      bgHasRepoCode = true;
      bgDirty = true;
      if (bgStartedMs === undefined) bgStartedMs = Date.now();
      queueMicrotask(() => {
        drainCoverageSync(true);
        flushBackgroundSpan();
      });
    };

    for (const fnName of ["setTimeout", "setImmediate"]) {
      patchMethod(mutableTimersPromises, fnName, (orig) => (...args) => {
        const store = requestAls.getStore();
        const activeStore = store && !store.finished ? store : undefined;
        const callerIsRepo = activeStore ? false : callerIsRepoCode();
        const p = orig(...args);
        if (!isThenable(p)) return p;
        return Promise.resolve(p).then((val) => {
          if (callerIsRepo && firstRequestSeen && (!activeStore || activeStore.finished)) {
            scheduleBgDrain();
          }
          return val;
        });
      });
    }

    const schedulerObj: unknown = Reflect.get(mutableTimersPromises, "scheduler");
    if (isObject(schedulerObj)) {
      patchMethod(schedulerObj, "wait", (orig) => (...args) => {
        const store = requestAls.getStore();
        const activeStore = store && !store.finished ? store : undefined;
        const callerIsRepo = activeStore ? false : callerIsRepoCode();
        const p = orig(...args);
        if (!isThenable(p)) return p;
        return Promise.resolve(p).then((val) => {
          if (callerIsRepo && firstRequestSeen && (!activeStore || activeStore.finished)) {
            scheduleBgDrain();
          }
          return val;
        });
      });
    }

    patchMethod(mutableTimersPromises, "setInterval", (orig) => (...args) => {
      const store = requestAls.getStore();
      const activeStore = store && !store.finished ? store : undefined;
      const callerIsRepo = activeStore ? false : callerIsRepoCode();
      const iter = orig(...args);
      if (!isObject(iter)) return iter;
      const symAsyncIter = Symbol.asyncIterator;
      const nextOrig = Reflect.get(iter, "next");
      if (typeof nextOrig !== "function") return iter;

      return {
        async next(...nArgs: unknown[]) {
          const res = await Promise.resolve(Reflect.apply(nextOrig, iter, nArgs));
          if (callerIsRepo && firstRequestSeen && (!activeStore || activeStore.finished)) {
            drainCoverageSync(true);
            scheduleBgDrain();
          }
          return res;
        },
        return(...rArgs: unknown[]) {
          const retFn = Reflect.get(iter, "return");
          return typeof retFn === "function"
            ? Reflect.apply(retFn, iter, rArgs)
            : Promise.resolve({ value: undefined, done: true });
        },
        throw(...tArgs: unknown[]) {
          const thrFn = Reflect.get(iter, "throw");
          return typeof thrFn === "function"
            ? Reflect.apply(thrFn, iter, tArgs)
            : Promise.reject(tArgs[0]);
        },
        [symAsyncIter]() {
          return this;
        },
      };
    });
  }

  // -------------------------------------------------------------------------
  // 5. SQL Driver Hooks (node:sqlite, better-sqlite3, pg, postgres, mysql2,
  //    undici, and unhooked DB fail-open)
  // -------------------------------------------------------------------------

  const dbHookSink: DbHookSink = {
    recordDbEvent(dbInstanceId, operation, tables, resetKind) {
      const { bucket, mode, req } = currentTargetBucket();
      const activeToken = req?.testToken;
      const activeReqId = req?.reqId;
      if (operation === "read") {
        for (const t of tables) bucket.dbReads.add(`${dbInstanceId}::${t}`);
      } else if (operation === "write") {
        for (const t of tables) bucket.dbWrites.add(`${dbInstanceId}::${t}`);
        bucket.mutatesState = true;
      }
      // Boot-phase DB writes travel on the `server_boot` span (which e2e-merge places at
      // order -1 without falsely tainting tests as post-boot unattributed writes).
      if (mode === "boot") return;
      const now = Date.now();
      const span: DbEventSpan = {
        kind: "db_event",
        dbInstanceId,
        operation,
        tables,
        serverId,
        startedAtMs: now,
        endedAtMs: now,
        completedAtMs: now,
        ...(activeToken !== undefined ? { testToken: activeToken } : {}),
        ...(activeReqId !== undefined ? { reqId: activeReqId } : {}),
        ...(resetKind !== undefined ? { resetKind } : {}),
      };
      writeSpan(span);
    },
    recordSocketEvent(host, port, hookedDbDriver, dbInstanceId) {
      emitSocketEvent(host, port, hookedDbDriver, dbInstanceId);
    },
    runInHookedDbConnect(meta, fn) {
      return hookedDbConnectAls.run(meta, fn);
    },
    isInIntrospection() {
      return inIntrospectionAls.getStore() === true;
    },
    runInIntrospection(fn) {
      return inIntrospectionAls.run(true, fn);
    },
  };

  try {
    const nodeSqliteMod: unknown = cjsRequire("node:sqlite");
    wrapNodeSqliteModule(nodeSqliteMod, dbHookSink, rawFs);
  } catch {
    // node:sqlite unavailable on older Node runtimes
  }

  const wrapUndiciExport = (exported: unknown): unknown => {
    if (!isObject(exported) || wrappedExports.has(exported)) return exported;
    for (const fnName of ["request", "fetch", "stream", "pipeline", "connect"]) {
      patchMethod(exported, fnName, (orig) => (...args) => {
        if (!hookedDbConnectAls.getStore()) {
          const { bucket } = currentTargetBucket();
          markBucketUnskippable(bucket, "external-socket");
        }
        return orig(...args);
      });
    }
    const dispatcher = Reflect.get(exported, "Dispatcher");
    if (typeof dispatcher === "function") {
      const proto = Reflect.get(dispatcher, "prototype");
      if (isObject(proto)) {
        patchProtoMethod(
          proto,
          "dispatch",
          (orig) =>
            function patchedDispatch(this: unknown, ...args: unknown[]) {
              if (!hookedDbConnectAls.getStore()) {
                const { bucket } = currentTargetBucket();
                markBucketUnskippable(bucket, "external-socket");
              }
              return orig.apply(this, args);
            },
        );
      }
    }
    wrappedExports.add(exported);
    return exported;
  };

  const isUnhookedDbRequest = (reqName: string): boolean => {
    if (UNHOOKED_DB_PACKAGES.has(reqName)) return true;
    for (const pkg of UNHOOKED_DB_PACKAGES) {
      if (reqName.startsWith(`${pkg}/`)) return true;
    }
    return UNHOOKED_DB_PATH_RE.test(reqName.replaceAll("\\", "/"));
  };

  const wrapLoadedPackage = (reqName: string, loaded: unknown): unknown => {
    if (reqName === "better-sqlite3") {
      return wrapBetterSqlite3Export(loaded, dbHookSink, rawFs);
    }
    if (
      reqName === "pg" ||
      reqName === "pg/lib" ||
      reqName === "pg/lib/index.js" ||
      reqName === "pg/lib/client" ||
      reqName === "pg/lib/client.js" ||
      reqName === "pg/lib/pool" ||
      reqName === "pg/lib/pool.js"
    ) {
      return wrapPgExport(loaded, dbHookSink);
    }
    if (reqName === "postgres") {
      return wrapPostgresExport(loaded, dbHookSink);
    }
    if (reqName === "mysql2" || reqName === "mysql2/promise") {
      return wrapMysql2Export(loaded, dbHookSink);
    }
    if (reqName === "undici") {
      return wrapUndiciExport(loaded);
    }
    if (isUnhookedDbRequest(reqName)) {
      const { bucket } = currentTargetBucket();
      markBucketUnskippable(bucket, "unhooked-db");
    }
    return loaded;
  };

  // Hook CJS Module._load (covers CJS require AND ESM imports of CJS packages)
  const mutableModule: unknown = cjsRequire("node:module");
  if (isObject(mutableModule)) {
    patchMethod(mutableModule, "_load", (orig) => (request, parent, isMain) => {
      const loaded = orig(request, parent, isMain);
      if (typeof request === "string") {
        return wrapLoadedPackage(request, loaded);
      }
      return loaded;
    });
  }

  // Hook pure-ESM packages via synchronous Module.registerHooks (Node >= 22.15)
  const WRAP_POSTGRES_SYM = Symbol.for("sfci.nodePreload.wrapPostgres");
  Reflect.set(globalThis, WRAP_POSTGRES_SYM, (fn: unknown) => wrapPostgresExport(fn, dbHookSink));

  const registerHooksFn: unknown = Reflect.get(NodeModule, "registerHooks");
  if (typeof registerHooksFn === "function") {
    try {
      Reflect.apply(registerHooksFn, NodeModule, [
        {
          resolve(
            specifier: string,
            context: Record<string, unknown>,
            nextResolve: (s: string, c: Record<string, unknown>) => Record<string, unknown>,
          ) {
            if (isUnhookedDbRequest(specifier)) {
              const { bucket } = currentTargetBucket();
              markBucketUnskippable(bucket, "unhooked-db");
            }
            if (specifier === "postgres" && context["parentURL"] !== "sfci-wrap:postgres") {
              const resolved = nextResolve(specifier, context);
              const resolvedUrl = readString(resolved, "url");
              if (resolvedUrl?.endsWith(".js") && !resolvedUrl.includes("/cjs/")) {
                return {
                  url: `sfci-wrap:postgres?orig=${encodeURIComponent(resolvedUrl)}`,
                  shortCircuit: true,
                };
              }
              return resolved;
            }
            return nextResolve(specifier, context);
          },
          load(
            url: string,
            context: Record<string, unknown>,
            nextLoad: (u: string, c: Record<string, unknown>) => Record<string, unknown>,
          ) {
            if (url.startsWith("sfci-wrap:postgres?orig=")) {
              const origUrl = decodeURIComponent(url.slice("sfci-wrap:postgres?orig=".length));
              return {
                format: "module",
                shortCircuit: true,
                source: `import orig from ${JSON.stringify(origUrl)}; export default globalThis[Symbol.for("sfci.nodePreload.wrapPostgres")](orig);`,
              };
            }
            if (UNHOOKED_DB_PATH_RE.test(url)) {
              const { bucket } = currentTargetBucket();
              markBucketUnskippable(bucket, "unhooked-db");
            }
            return nextLoad(url, context);
          },
        },
      ]);
    } catch {
      // Ignore if loader hooks cannot be registered in this environment
    }
  }

  NodeModule.syncBuiltinESMExports();

  process.on("exit", () => {
    flushAllSync();
  });
}
