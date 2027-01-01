/**
 * Node `--import` E2E server preload for sfci v2.
 *
 * Thin runtime orchestrator combining:
 * - `../shared/node-io-hooks.ts` (shared fs/process/env hooks with property preservation)
 * - `./node-ast-mutators.ts` (Oxc AST mutators, static import closure, transpiled-safe V8 spans)
 * - `./node-db-hooks.ts` (CJS + ESM hooks for node:sqlite, better-sqlite3, pg, postgres, mysql2, undici)
 * - HTTP/HTTPS/HTTP2 server lifecycle, CORS OPTIONS rewrite, body/WS emitter ALS binding,
 *   synchronous V8 coverage active-set overlap fan-out, timers/promises hooks, and HEAD /__sfci_flush.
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
import {
  captureRawFs,
  createRepoPathMapper,
  extractFramePath,
  installEnvProxy,
  installNodeFsHooks,
  installProcessAndWorkerHooks,
  isAmbientNoiseKey,
  isObject,
  isRecord,
  NODE_INTERNAL_ONLY_ENV_KEYS,
  type NodeIoHookSink,
  parseHmacTrackedEnvKeys,
  patchMethod,
  patchProtoMethod,
  SecretEnvProvenance,
  wrapCustomPromisify,
} from "../shared/node-io-hooks.ts";
import type { ModuleAnalysisCache } from "./node-ast-mutators.ts";
import {
  clearDbCatalogCache,
  type DbHookSink,
  installDbAndPackageHooks,
  wrapBetterSqlite3Export,
  wrapMysql2Export,
  wrapNodeSqliteModule,
  wrapPgExport,
  wrapPostgresExport,
} from "./node-db-hooks.ts";

const lazyAstMutatorsCjsRequire = NodeModule.createRequire(import.meta.url);
type NodeAstMutatorsModule = typeof import("./node-ast-mutators.ts");
let cachedAstMutatorsMod: NodeAstMutatorsModule | undefined;
function isNodeAstMutatorsModule(value: unknown): value is NodeAstMutatorsModule {
  return (
    isRecord(value) &&
    typeof value["createModuleAnalysisCache"] === "function" &&
    typeof value["findModuleMutators"] === "function" &&
    typeof value["resolveV8FunctionSymbols"] === "function"
  );
}
function loadAstMutatorsMod(): NodeAstMutatorsModule {
  if (!cachedAstMutatorsMod) {
    const loaded: unknown = lazyAstMutatorsCjsRequire("./node-ast-mutators.ts");
    if (!isNodeAstMutatorsModule(loaded)) {
      throw new Error("Invalid node-ast-mutators module exports");
    }
    cachedAstMutatorsMod = loaded;
  }
  return cachedAstMutatorsMod;
}

export function findModuleMutators(
  ...args: Parameters<NodeAstMutatorsModule["findModuleMutators"]>
): ReturnType<NodeAstMutatorsModule["findModuleMutators"]> {
  return loadAstMutatorsMod().findModuleMutators(...args);
}

export {
  clearDbCatalogCache,
  type DbHookSink,
  parseHmacTrackedEnvKeys,
  SecretEnvProvenance,
  wrapBetterSqlite3Export,
  wrapMysql2Export,
  wrapNodeSqliteModule,
  wrapPgExport,
  wrapPostgresExport,
};

const SFCI_TEST_ID_HEADER = "x-sfci-test-id";
const SFCI_REQ_ID_HEADER = "x-sfci-req-id";
const SFCI_INTERNAL_HEADER = "x-sfci-internal";
const SFCI_HEADERS_LOWER = new Set([SFCI_TEST_ID_HEADER, SFCI_REQ_ID_HEADER]);
const SFCI_QUERY_TID = "__sfci_tid";
const SFCI_QUERY_RID = "__sfci_rid";
const SFCI_FLUSH_PATH = "/__sfci_flush";

const HTTP_BODY_EVENTS = new Set<string | symbol>(["data", "end", "readable", "close", "aborted"]);
const WS_FRAME_EVENTS = new Set<string | symbol>(["data", "message", "end", "close"]);

interface EdgeBucket {
  modules: Set<string>;
  functions: Set<string>;
  assets: Set<string>;
  envKeys: Set<string>;
  dirReads: Set<string>;
  dbReads: Set<string>;
  dbWrites: Set<string>;
  mutates: Set<string>;
  mutatedStateKeys: Set<string>;
  readStateKeys: Set<string>;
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
  isRedirect?: boolean | undefined;
  lazyInitMods: Set<string>;
}

function readString(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  return typeof v === "string" ? v : undefined;
}

function readNumber(obj: Record<string, unknown>, key: string): number | undefined {
  const v = obj[key];
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return isObject(value) && typeof Reflect.get(value, "then") === "function";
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
    mutatedStateKeys: new Set(),
    readStateKeys: new Set(),
    mutatesState: false,
    unskippable: false,
    unskippableReason: undefined,
  };
}

function markBucketUnskippable(bucket: EdgeBucket, reason: UnskippableReason): void {
  bucket.unskippable = true;
  if (bucket.unskippableReason === undefined) bucket.unskippableReason = reason;
}

function mergeBucketInto(dest: EdgeBucket, src: EdgeBucket, includeStateKeys = false): void {
  for (const m of src.modules) dest.modules.add(m);
  for (const f of src.functions) dest.functions.add(f);
  for (const a of src.assets) dest.assets.add(a);
  for (const e of src.envKeys) dest.envKeys.add(e);
  for (const d of src.dirReads) dest.dirReads.add(d);
  for (const r of src.dbReads) dest.dbReads.add(r);
  for (const w of src.dbWrites) dest.dbWrites.add(w);
  for (const mu of src.mutates) dest.mutates.add(mu);
  if (includeStateKeys) {
    for (const mk of src.mutatedStateKeys) dest.mutatedStateKeys.add(mk);
    for (const rk of src.readStateKeys) dest.readStateKeys.add(rk);
  }
  if (src.mutatesState) dest.mutatesState = true;
  if (src.unskippable) markBucketUnskippable(dest, src.unskippableReason ?? "unknown");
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
    if (bucket.unskippableReason !== undefined) out.unskippableReason = bucket.unskippableReason;
  }
  return out;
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
    let key = rawKey;
    let val = rawVal;
    try {
      key = decodeURIComponent(rawKey.replaceAll("+", " "));
      val = decodeURIComponent(rawVal.replaceAll("+", " "));
    } catch {
      // keep raw
    }
    if (key === SFCI_QUERY_TID) tid = val;
    else if (key === SFCI_QUERY_RID) rid = val;
    else kept.push(seg);
  }
  const cleanQs = kept.join("&");
  return {
    cleanUrl: cleanQs ? `${pathPart}?${cleanQs}${hashPart}` : `${pathPart}${hashPart}`,
    tid,
    rid,
  };
}

function splitCorsRequestedHeaders(rawAcrh: unknown): {
  sfciHdrs: string[];
  remaining: string[];
} {
  const acrhStr =
    typeof rawAcrh === "string"
      ? rawAcrh
      : Array.isArray(rawAcrh)
        ? rawAcrh.map(String).join(", ")
        : "";
  const sfciHdrs: string[] = [];
  const remaining: string[] = [];
  for (const part of acrhStr.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (SFCI_HEADERS_LOWER.has(trimmed.toLowerCase())) sfciHdrs.push(trimmed);
    else remaining.push(trimmed);
  }
  return { sfciHdrs, remaining };
}

function mergeAllowHeadersValue(existing: unknown, sfciHdrs: readonly string[]): string {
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
}

function rewriteHeaderMapForCors(
  headers: Record<string, unknown>,
  sfciHdrs: readonly string[],
  fallbackExistingAllow: unknown,
  fallbackHasOrigin: boolean,
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...headers };
  let allowKey: string | undefined;
  let hasOrigin = fallbackHasOrigin;
  for (const k of Object.keys(next)) {
    const low = k.toLowerCase();
    if (low === "access-control-allow-headers") allowKey = k;
    if (low === "access-control-allow-origin") hasOrigin = true;
  }
  if (allowKey !== undefined) {
    next[allowKey] = mergeAllowHeadersValue(next[allowKey], sfciHdrs);
  } else if (hasOrigin) {
    next["Access-Control-Allow-Headers"] = mergeAllowHeadersValue(fallbackExistingAllow, sfciHdrs);
  }
  return next;
}

const GLOBAL_PKG_MGR_PREFIX_RE =
  /(?:^|\/)(?:\.local\/share\/pnpm|\.cache\/node\/corepack|\.nvm|\.volta|\.fnm|\.asdf|\.mise|corepack|homebrew|usr|opt)\//;

export function isNonServerCliProcess(
  argv: readonly string[] = process.argv,
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  const rawEntry = argv[1];
  if (!rawEntry) return false;
  const absEntry = NodePath.resolve(rawEntry);
  const norm = absEntry.replaceAll("\\", "/");
  const base = NodePath.posix.basename(norm).toLowerCase();
  const inNodeModules = norm.includes("/node_modules/") || norm.includes("/.pnpm/");

  // NEVER skip a script residing inside the repository source tree outside node_modules/.pnpm
  // (for example `<repo>/apps/npm/dist/server.js` or `<repo>/tools/yarn/bin/server.js`).
  if (!inNodeModules) {
    const repoRootRaw = env["SFCI_GIT_ROOT"] || env["SFCI_REPO_ROOT"] || process.cwd();
    const repoRoot = NodePath.resolve(repoRootRaw);
    const repoNorm = repoRoot.replaceAll("\\", "/");
    if (norm === repoNorm || norm.startsWith(`${repoNorm}/`)) {
      return false;
    }
    try {
      const realRepo = NodeFS.existsSync(repoRoot)
        ? NodeFS.realpathSync(repoRoot).replaceAll("\\", "/")
        : repoNorm;
      const realEntry = NodeFS.existsSync(absEntry)
        ? NodeFS.realpathSync(absEntry).replaceAll("\\", "/")
        : norm;
      if (realEntry === realRepo || realEntry.startsWith(`${realRepo}/`)) {
        return false;
      }
    } catch {
      // keep lexical check above
    }
  }

  // Package managers and task runners never listen as application HTTP servers;
  // they spawn child commands that still inherit NODE_OPTIONS.
  const isKnownPkgMgrBin =
    base === "pnpm" ||
    base === "pnpm.cjs" ||
    base === "pnpm.mjs" ||
    base === "npm-cli.js" ||
    base === "npx-cli.js" ||
    base === "yarn.js" ||
    base === "yarnpkg" ||
    base === "corepack";
  const isPkgMgrSubdir = /(?:^|\/)(?:pnpm|npm|yarn|corepack)(?:\/bin\/|\/dist\/)/.test(norm);
  if (isKnownPkgMgrBin) {
    return true;
  }
  if (isPkgMgrSubdir && (inNodeModules || GLOBAL_PKG_MGR_PREFIX_RE.test(norm))) {
    return true;
  }
  if (!inNodeModules) return false;
  if (
    base === "tsc" ||
    base === "tsc.js" ||
    base === "tsgo" ||
    base === "tsdown" ||
    base === "esbuild" ||
    base === "rollup" ||
    base === "biome" ||
    base === "eslint" ||
    base === "prettier"
  ) {
    return true;
  }
  if ((base === "vite.js" || base === "vite") && (argv[2] === "build" || argv[2] === "optimize")) {
    return true;
  }
  return false;
}

const collectorDirEnv = process.env["SFCI_TRACE_COLLECTOR_DIR"];
const traceModeEnv = process.env["SFCI_TRACE_MODE"];
const INSTALLED_KEY = Symbol.for("sfci.nodeServerPreload.installed");

if (
  collectorDirEnv &&
  traceModeEnv !== "off" &&
  !isNonServerCliProcess() &&
  Reflect.get(globalThis, INSTALLED_KEY) !== true
) {
  Reflect.set(globalThis, INSTALLED_KEY, true);

  const cjsRequire = NodeModule.createRequire(import.meta.url);
  const rawEnv = process.env;
  const rawHmacKey = rawEnv["SFCI_HMAC_KEY"] ?? "";
  const hmacTrackedKeys = parseHmacTrackedEnvKeys(
    rawEnv["SFCI_HMAC_TRACKED_ENV_KEYS"] ?? rawEnv["SFCI_INPUT_HMAC_TRACKED_ENV_KEYS"] ?? "",
  );
  const secretProvenance = new SecretEnvProvenance(rawEnv);
  const rawFs = captureRawFs();

  const preloadDir = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
  const collectorDir = NodePath.resolve(collectorDirEnv);
  const realCollectorDir = (() => {
    try {
      rawFs.mkdirSync(collectorDir, { recursive: true });
      return rawFs.realpathSync(collectorDir);
    } catch {
      return collectorDir;
    }
  })();

  const mapper = createRepoPathMapper({
    gitRoot: rawEnv["SFCI_GIT_ROOT"] || rawEnv["SFCI_REPO_ROOT"] || process.cwd(),
    rawFs,
    collectorDir: realCollectorDir,
    allowHookedDbAddons: true,
    ignoredInternalFiles: [
      NodeURL.fileURLToPath(import.meta.url),
      NodePath.join(preloadDir, "sql-parser.ts"),
      NodePath.join(preloadDir, "node-ast-mutators.ts"),
      NodePath.join(preloadDir, "node-db-hooks.ts"),
    ],
  });
  let astCacheInstance: ModuleAnalysisCache | undefined;
  const getAstCache = (): ModuleAnalysisCache => {
    if (!astCacheInstance) {
      astCacheInstance = loadAstMutatorsMod().createModuleAnalysisCache(mapper, rawFs);
    }
    return astCacheInstance;
  };

  const pid = process.pid;
  const nonce = rawEnv["SFCI_TRACE_NONCE"] || NodeCrypto.randomBytes(8).toString("hex");
  const serverId = rawEnv["SFCI_TRACE_SERVER_ID"] || `node-${pid}-${nonce.slice(0, 8)}`;
  const ndjsonPath = NodePath.join(realCollectorDir, `${pid}.ndjson`);

  const requestAls = new AsyncLocalStorage<RequestContext | undefined>();
  const hookedDbConnectAls = new AsyncLocalStorage<
    { dbInstanceId: string; host: string; port: number } | undefined
  >();
  const inIntrospectionAls = new AsyncLocalStorage<boolean>();
  const inInternalReqAls = new AsyncLocalStorage<boolean>();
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
  const stateMutatorEdges = new Map<string, EdgeBucket>();
  const lazyModuleInitEdges = new Map<string, EdgeBucket>();
  const hookedDbEndpoints = new Map<string, string>();
  const staticProvenance = new Map<string, Set<string>>();

  const normalizeEndpointHost = (host: string): string => {
    const low = host.trim().toLowerCase();
    return low === "localhost" ||
      low === "::" ||
      low === "0.0.0.0" ||
      low === "::1" ||
      low === "[::1]"
      ? "127.0.0.1"
      : low;
  };

  const HOOKED_DB_DRIVER_STACK_RE = /[\\/]node_modules[\\/](?:pg|pg-pool|postgres|mysql2)[\\/]/;
  const isStackFromHookedDbDriver = (): boolean => {
    const stack = new Error().stack ?? "";
    return HOOKED_DB_DRIVER_STACK_RE.test(stack);
  };

  const getTransitiveStaticImportClosure = (
    rootMod: string,
    extraSeeds: ReadonlySet<string>,
  ): Set<string> => {
    const visited = new Set<string>([rootMod, ...extraSeeds]);
    const queue = [rootMod, ...extraSeeds];
    while (queue.length > 0) {
      const cur = queue.pop();
      if (!cur) continue;
      const meta = getAstCache().getModuleAst(cur);
      if (!meta) continue;
      for (const imp of meta.staticImports) {
        if (!visited.has(imp)) {
          visited.add(imp);
          queue.push(imp);
        }
      }
    }
    return visited;
  };

  let inCoverageDrain = false;
  const internalNonce = rawEnv["SFCI_INTERNAL_NONCE"] ?? "";

  const isAuthenticatedInternalRequest = (
    method: string,
    hdrInternal: string | undefined,
  ): boolean => {
    const upper = method.toUpperCase();
    if (upper !== "GET" && upper !== "HEAD") return false;
    if (!internalNonce || !hdrInternal) return false;
    const a = Buffer.from(hdrInternal, "utf-8");
    const b = Buffer.from(internalNonce, "utf-8");
    return a.length === b.length && NodeCrypto.timingSafeEqual(a, b);
  };

  const VITE_REALPATH_RE = /(?:^|\/)node_modules\/vite\//;
  const VITE_HELPER_REALPATH_RE =
    /(?:^|\/)node_modules\/(?:vite|chokidar|esbuild|postcss|rollup|tinyglobby|fast-glob|readdirp|lightningcss|fdir)\//;
  const isViteCliProcess = (() => {
    const entryScript = process.argv[1];
    if (!entryScript) return false;
    const realEntry = mapper.realpathOrSelf(NodePath.resolve(entryScript)).replaceAll("\\", "/");
    return VITE_REALPATH_RE.test(realEntry);
  })();
  // `vite preview` loads `vite.config.*` and invokes build/dev plugins' `configResolved` hooks
  // (for example route generators or CSS scanners) BEFORE creating its HTTP server. Ignore
  // that `resolveConfig` phase (covered globally by `vite.config.*` + static imports and per-test
  // by built bundle sourcemaps + manifest) while recording everything from `http.createServer`
  // onward (`configurePreviewServer` hooks and every served HTTP request).
  const isVitePreviewProcess = isViteCliProcess && process.argv[2] === "preview";
  let previewServerCreated = !isVitePreviewProcess;
  const inVitePreviewResolveConfig = (): boolean => isVitePreviewProcess && !previewServerCreated;
  const scopeRoot = NodePath.resolve(
    rawEnv["SFCI_REPO_ROOT"] || rawEnv["SFCI_GIT_ROOT"] || process.cwd(),
  );
  const realScopeRoot = mapper.realpathOrSelf(scopeRoot);
  const scopeRootUrl = NodeURL.pathToFileURL(realScopeRoot).href;
  const VITE_TEMP_STACK_RE = /[\\/]node_modules[\\/]\.vite-temp[\\/]/;
  const callerIsScopeRepoCode = (): boolean => {
    const stack = new Error().stack ?? "";
    for (const line of stack.split("\n").slice(2, 20)) {
      if (
        line.includes("node-io-hooks.ts") ||
        line.includes("node-server-preload.ts") ||
        line.includes("node:internal") ||
        line.includes("node:async_hooks")
      ) {
        continue;
      }
      if (VITE_TEMP_STACK_RE.test(line)) return true;
      if (line.includes("node_modules")) continue;
      if (line.includes(realScopeRoot) || line.includes(scopeRoot) || line.includes(scopeRootUrl)) {
        return true;
      }
    }
    return false;
  };
  const pendingPreviewResolveConfigAssets = new Set<string>();
  const pendingPreviewResolveConfigDirs = new Set<string>();
  const flushPendingPreviewResolveConfigReads = (): void => {
    if (
      pendingPreviewResolveConfigAssets.size === 0 &&
      pendingPreviewResolveConfigDirs.size === 0
    ) {
      return;
    }
    for (const a of pendingPreviewResolveConfigAssets) bootBucket.assets.add(a);
    for (const d of pendingPreviewResolveConfigDirs) bootBucket.dirReads.add(d);
    pendingPreviewResolveConfigAssets.clear();
    pendingPreviewResolveConfigDirs.clear();
    bootDirty = true;
  };

  const ESBUILD_ENV_CLONE_RE = /(?:^|\/)node_modules\/esbuild\//;
  const isEsbuildInternalEnvClone = (): boolean => {
    if (mapper.callerIsRepoCode()) return false;
    const stack = new Error().stack ?? "";
    for (const line of stack.split("\n").slice(2, 20)) {
      if (
        line.includes("node-io-hooks.ts") ||
        line.includes("node-server-preload.ts") ||
        line.includes("node:internal")
      ) {
        continue;
      }
      const framePath = extractFramePath(line);
      if (!framePath || framePath.startsWith("node:") || framePath.startsWith("internal/")) {
        continue;
      }
      const absFrame = mapper.toAbsolutePath(framePath);
      if (!absFrame) return false;
      const realFrame = mapper.realpathOrSelf(absFrame).replaceAll("\\", "/");
      return ESBUILD_ENV_CLONE_RE.test(realFrame);
    }
    return false;
  };

  const isViteDevToolingNonRepoStack = (): boolean => {
    if (mapper.callerIsRepoCode()) return false;
    const stack = new Error().stack ?? "";
    let firstChecked = false;
    let firstIsHelper = false;
    let sawRealVite = isViteCliProcess;

    for (const line of stack.split("\n").slice(2)) {
      if (
        line.includes("node-io-hooks.ts") ||
        line.includes("node-server-preload.ts") ||
        line.includes("node-test-preload.ts") ||
        line.includes("playwright-preload.ts") ||
        line.includes("node:internal")
      ) {
        continue;
      }
      const framePath = extractFramePath(line);
      if (!framePath || framePath.startsWith("node:") || framePath.startsWith("internal/")) {
        continue;
      }
      const absFrame = mapper.toAbsolutePath(framePath);
      if (!absFrame) continue;
      const realFrame = mapper.realpathOrSelf(absFrame);
      const relRepo = mapper.relInsideRepo(realFrame);
      if (relRepo !== undefined && relRepo !== ".") return false;

      const normFrame = realFrame.replaceAll("\\", "/");
      if (!firstChecked) {
        firstChecked = true;
        firstIsHelper = VITE_HELPER_REALPATH_RE.test(normFrame);
        if (!firstIsHelper) return false;
      }
      if (VITE_REALPATH_RE.test(normFrame)) {
        sawRealVite = true;
      }
    }
    return firstIsHelper && sawRealVite;
  };

  const writeSpan = (span: TraceSpan): void => {
    try {
      rawFs.mkdirSync(realCollectorDir, { recursive: true });
      rawFs.appendFileSync(ndjsonPath, `${JSON.stringify(span)}\n`, "utf-8");
    } catch {
      // never crash instrumented server
    }
  };

  const currentTargetBucket = (): {
    bucket: EdgeBucket;
    mode: "request" | "boot" | "background";
    req?: RequestContext;
  } => {
    if (!inBgTimerAls.getStore()) {
      const active = requestAls.getStore();
      if (active && !active.finished) return { bucket: active, mode: "request", req: active };
    }
    if (!firstRequestSeen) {
      bootDirty = true;
      return { bucket: bootBucket, mode: "boot" };
    }
    bgDirty = true;
    if (bgStartedMs === undefined) bgStartedMs = Date.now();
    return { bucket: backgroundBucket, mode: "background" };
  };

  // -------------------------------------------------------------------------
  // Synchronous V8 Coverage Engine (Unified Attribution + Static Import Closure)
  // -------------------------------------------------------------------------

  let inspectorSession: NodeInspector.Session | undefined;
  let profilerBroken = false;
  let repoScriptCompiled = false;
  let watchingScripts = false;
  try {
    const sess = new NodeInspector.Session();
    sess.connect();
    sess.post("Profiler.enable");
    sess.post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
    // Each drain walks every function V8 ever ran. A static server such as `vite preview`
    // holds thousands of framework functions but zero repository code, so drain only once
    // a repository script is compiled; fail safe to always draining if Debugger is unavailable.
    try {
      sess.on("Debugger.scriptParsed", ({ params }) => {
        if (repoScriptCompiled || inVitePreviewResolveConfig()) return;
        const rel = mapper.toRepoRelFromScriptUrl(params.url);
        if (rel !== undefined && rel !== ".") repoScriptCompiled = true;
      });
      sess.post("Debugger.enable");
      sess.post("Debugger.setSkipAllPauses", { skip: true });
      watchingScripts = true;
    } catch {
      repoScriptCompiled = true;
      watchingScripts = false;
    }
    inspectorSession = sess;
  } catch {
    profilerBroken = true;
    markBucketUnskippable(bootBucket, "incomplete-server-trace");
    bootDirty = true;
  }

  const attributeDeltaToBucket = (
    bucket: EdgeBucket,
    deltaModules: ReadonlySet<string>,
    deltaFuncs: readonly string[],
    deltaMutatorTargets: ReadonlySet<string>,
    deltaMutatorStateKeys: ReadonlySet<string>,
    deltaReaderStateKeys: ReadonlySet<string>,
    deltaModuleInits: ReadonlySet<string>,
    reqCtx?: RequestContext,
  ): void => {
    for (const m of deltaModules) {
      bucket.modules.add(m);
      for (const imp of getAstCache().getTransitiveTopLevelValueImports(m)) {
        bucket.modules.add(imp);
      }
      if (!deltaModuleInits.has(m)) {
        const initEdges = lazyModuleInitEdges.get(m);
        if (initEdges) mergeBucketInto(bucket, initEdges, true);
      }
    }
    for (const f of deltaFuncs) {
      bucket.functions.add(f);
      const sep = f.lastIndexOf("::");
      if (sep > 0) {
        const rel = f.slice(0, sep);
        const sym = f.slice(sep + 2);
        for (const imp of getAstCache().getReferencedValueImportsForSymbol(rel, sym)) {
          bucket.modules.add(imp);
        }
      }
    }
    for (const mk of deltaMutatorStateKeys) bucket.mutatedStateKeys.add(mk);
    for (const rk of deltaReaderStateKeys) bucket.readStateKeys.add(rk);

    // When a module initializes lazily post-boot (e.g. `await import('./lib/lz.mjs')`),
    // capture all executed modules AND functions within its static import closure (e.g.
    // `lib/rep.mjs::repDep` called at lz.mjs top-level init) so every subsequent request
    // touching `lz.mjs` replays those init edges cleanly.
    if (firstRequestSeen && deltaModuleInits.size > 0) {
      for (const initMod of deltaModuleInits) {
        const closure = getTransitiveStaticImportClosure(initMod, deltaModuleInits);
        let initBucket = lazyModuleInitEdges.get(initMod);
        if (!initBucket) {
          initBucket = createEmptyBucket();
          lazyModuleInitEdges.set(initMod, initBucket);
        }
        for (const m of deltaModules) {
          if (closure.has(m)) {
            initBucket.modules.add(m);
            for (const imp of getAstCache().getTransitiveTopLevelValueImports(m)) {
              initBucket.modules.add(imp);
            }
          }
        }
        for (const f of deltaFuncs) {
          const sep = f.lastIndexOf("::");
          const rel = sep > 0 ? f.slice(0, sep) : f;
          if (closure.has(rel)) {
            initBucket.functions.add(f);
            if (sep > 0) {
              const sym = f.slice(sep + 2);
              for (const imp of getAstCache().getReferencedValueImportsForSymbol(rel, sym)) {
                initBucket.modules.add(imp);
              }
            }
          }
        }
        for (const modRel of deltaMutatorTargets) {
          if (closure.has(modRel)) {
            initBucket.mutates.add(`node-mod:${modRel}`);
            initBucket.mutatesState = true;
          }
        }
        for (const mk of deltaMutatorStateKeys) {
          const sep = mk.lastIndexOf("::");
          const modPart = sep > 0 ? mk.slice(0, sep) : mk;
          if (closure.has(modPart) || modPart === "__global__") {
            initBucket.mutatedStateKeys.add(mk);
          }
        }
        for (const rk of deltaReaderStateKeys) {
          const sep = rk.lastIndexOf("::");
          const modPart = sep > 0 ? rk.slice(0, sep) : rk;
          if (closure.has(modPart) || modPart === "__global__") {
            initBucket.readStateKeys.add(rk);
          }
        }
        if (reqCtx) reqCtx.lazyInitMods.add(initMod);
      }
    }

    if (deltaMutatorTargets.size > 0 || deltaMutatorStateKeys.size > 0) {
      bucket.mutatesState = true;
      for (const modRel of deltaMutatorTargets) {
        bucket.mutates.add(`node-mod:${modRel}`);
      }
    }
  };

  const drainCoverageSync = (forceBgAttribution = false, suppressForInternalSync = false): void => {
    if (!inspectorSession || inCoverageDrain || !repoScriptCompiled) return;
    inCoverageDrain = true;
    try {
      if (watchingScripts) {
        watchingScripts = false;
        inspectorSession.post("Debugger.disable");
      }
      let rawResult: unknown;
      inspectorSession.post("Profiler.takePreciseCoverage", (err, res) => {
        if (err) profilerBroken = true;
        else rawResult = res;
      });
      if (!isRecord(rawResult) || !Array.isArray(rawResult["result"])) return;

      const deltaModules = new Set<string>();
      const deltaFuncs: string[] = [];
      const deltaMutatorTargets = new Set<string>();
      const deltaMutatorStateKeys = new Set<string>();
      const deltaReaderStateKeys = new Set<string>();
      const deltaModuleInits = new Set<string>();

      for (const script of rawResult["result"]) {
        if (!isRecord(script) || typeof script["url"] !== "string") continue;
        const rel = mapper.toRepoRelFromScriptUrl(script["url"]);
        if (!rel || rel === ".") continue;
        const fns = Array.isArray(script["functions"]) ? script["functions"] : [];
        let scriptLength: number | undefined;
        for (const fn of fns) {
          if (!isRecord(fn) || fn["functionName"] !== "" || !Array.isArray(fn["ranges"])) continue;
          const r0 = fn["ranges"][0];
          if (isRecord(r0) && readNumber(r0, "startOffset") === 0) {
            scriptLength = readNumber(r0, "endOffset");
            break;
          }
        }

        let fileTouched = false;
        const meta = getAstCache().getModuleAst(rel);

        for (const fn of fns) {
          if (!isRecord(fn) || !Array.isArray(fn["ranges"])) continue;
          const ranges = fn["ranges"];
          const anyHit = ranges.some(
            (r) => isRecord(r) && typeof r["count"] === "number" && r["count"] > 0,
          );
          if (!anyHit) continue;
          fileTouched = true;

          const firstRange = ranges[0];
          const v8Name = typeof fn["functionName"] === "string" ? fn["functionName"] : "";
          const start = isRecord(firstRange) ? (readNumber(firstRange, "startOffset") ?? 0) : 0;
          const end = isRecord(firstRange) ? (readNumber(firstRange, "endOffset") ?? start) : start;

          if (v8Name === "" && start === 0) {
            deltaModuleInits.add(rel);
            continue;
          }

          if (meta) {
            const syms = loadAstMutatorsMod().resolveV8FunctionSymbols(
              meta,
              start,
              end,
              v8Name,
              scriptLength,
            );
            for (const sym of syms) {
              deltaFuncs.push(`${rel}::${sym}`);
              const targets = meta.mutators.get(sym);
              if (targets) {
                for (const t of targets) deltaMutatorTargets.add(t);
              }
              const mKeys = meta.mutatorStateKeys.get(sym);
              if (mKeys) {
                for (const k of mKeys) deltaMutatorStateKeys.add(k);
              }
              const rKeys = meta.readerStateKeys.get(sym);
              if (rKeys) {
                for (const k of rKeys) deltaReaderStateKeys.add(k);
              }
            }
            // Catch anonymous top-level route/event callbacks mutating or reading module state
            const anonMut = getAstCache().getAnonymousMutatorHits(meta, start, end, scriptLength);
            for (const t of anonMut.moduleTargets) deltaMutatorTargets.add(t);
            for (const k of anonMut.stateKeys) deltaMutatorStateKeys.add(k);
            for (const rk of getAstCache().getAnonymousReaderStateKeys(
              meta,
              start,
              end,
              scriptLength,
            )) {
              deltaReaderStateKeys.add(rk);
            }
          } else if (
            v8Name &&
            v8Name !== "<instance_members_initializer>" &&
            !v8Name.startsWith("(")
          ) {
            deltaFuncs.push(`${rel}::${v8Name}`);
          }
        }

        if (fileTouched) deltaModules.add(rel);
      }

      if (deltaModules.size === 0 && deltaFuncs.length === 0) return;

      if (
        !forceBgAttribution &&
        inInternalReqAls.getStore() === true &&
        (suppressForInternalSync || activeRequests.size === 0)
      ) {
        return;
      }

      if (forceBgAttribution) {
        bgHasRepoCode = true;
        bgDirty = true;
        if (bgStartedMs === undefined) bgStartedMs = Date.now();
        attributeDeltaToBucket(
          backgroundBucket,
          deltaModules,
          deltaFuncs,
          deltaMutatorTargets,
          deltaMutatorStateKeys,
          deltaReaderStateKeys,
          deltaModuleInits,
        );
      } else if (activeRequests.size > 0) {
        for (const req of activeRequests) {
          attributeDeltaToBucket(
            req,
            deltaModules,
            deltaFuncs,
            deltaMutatorTargets,
            deltaMutatorStateKeys,
            deltaReaderStateKeys,
            deltaModuleInits,
            req,
          );
        }
      } else if (!firstRequestSeen) {
        bootDirty = true;
        attributeDeltaToBucket(
          bootBucket,
          deltaModules,
          deltaFuncs,
          deltaMutatorTargets,
          deltaMutatorStateKeys,
          deltaReaderStateKeys,
          deltaModuleInits,
        );
      } else {
        bgHasRepoCode = true;
        bgDirty = true;
        if (bgStartedMs === undefined) bgStartedMs = Date.now();
        attributeDeltaToBucket(
          backgroundBucket,
          deltaModules,
          deltaFuncs,
          deltaMutatorTargets,
          deltaMutatorStateKeys,
          deltaReaderStateKeys,
          deltaModuleInits,
        );
      }
    } finally {
      inCoverageDrain = false;
    }
  };

  // -------------------------------------------------------------------------
  // Span Emission, Mutator Propagation & Flush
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
    backgroundBucket.modules.clear();
    backgroundBucket.functions.clear();
    backgroundBucket.assets.clear();
    backgroundBucket.envKeys.clear();
    backgroundBucket.dirReads.clear();
    backgroundBucket.dbReads.clear();
    backgroundBucket.dbWrites.clear();
    backgroundBucket.mutates.clear();
    backgroundBucket.mutatedStateKeys.clear();
    backgroundBucket.readStateKeys.clear();
    backgroundBucket.mutatesState = false;
    backgroundBucket.unskippable = false;
    backgroundBucket.unskippableReason = undefined;
    bgHasRepoCode = false;
    bgDirty = false;
    bgStartedMs = undefined;
  };

  const finalizeAndEmitRequest = (req: RequestContext, completed: boolean): void => {
    if (profilerBroken) markBucketUnskippable(req, "incomplete-server-trace");

    if ((req.method === "GET" || req.method === "HEAD") && req.urlPath) {
      const prov = staticProvenance.get(req.urlPath);
      if (prov) {
        for (const assetRel of prov) req.assets.add(assetRel);
      }
    }

    // Preserve any assets/env/dirReads observed during the request that lazily initialized a module
    // so subsequent requests hitting that lazy module inherit its top-level init IO as well.
    if (req.lazyInitMods.size > 0) {
      for (const initMod of req.lazyInitMods) {
        const initBucket = lazyModuleInitEdges.get(initMod);
        if (!initBucket) continue;
        for (const a of req.assets) initBucket.assets.add(a);
        for (const e of req.envKeys) initBucket.envKeys.add(e);
        for (const d of req.dirReads) initBucket.dirReads.add(d);
        if (req.unskippable) {
          markBucketUnskippable(initBucket, req.unskippableReason ?? "unknown");
        }
      }
    }

    // Expand top-level value imports and replay lazy-init closures (modules, functions, IO)
    // to a fixed point so every user of a lazily imported module inherits its init edges.
    const replayedLazy = new Set<string>(req.lazyInitMods);
    let expandedLazy = true;
    while (expandedLazy) {
      expandedLazy = false;
      for (const mod of [...req.modules]) {
        for (const imp of getAstCache().getTransitiveTopLevelValueImports(mod)) {
          if (!req.modules.has(imp)) {
            req.modules.add(imp);
            expandedLazy = true;
          }
        }
        if (!replayedLazy.has(mod)) {
          const initEdges = lazyModuleInitEdges.get(mod);
          if (initEdges) {
            replayedLazy.add(mod);
            mergeBucketInto(req, initEdges, true);
            expandedLazy = true;
          }
        }
      }
    }

    // Propagate prior mutator edges ONLY for state bindings actually read or mutated by this
    // request (per-binding `<rel>::<binding>` keys), preventing single-file mutator smearing
    // onto unrelated routes in the same module.
    const relevantStateKeys = new Set<string>([...req.readStateKeys, ...req.mutatedStateKeys]);
    if (relevantStateKeys.size > 0 && stateMutatorEdges.size > 0) {
      const matchedMutatorBuckets = new Set<EdgeBucket>();
      for (const key of relevantStateKeys) {
        const exact = stateMutatorEdges.get(key);
        if (exact) matchedMutatorBuckets.add(exact);
        const sep = key.lastIndexOf("::");
        if (sep > 0) {
          const modPrefix = key.slice(0, sep);
          const binding = key.slice(sep + 2);
          if (binding === "*") {
            for (const [mk, bucket] of stateMutatorEdges.entries()) {
              if (mk.startsWith(`${modPrefix}::`)) matchedMutatorBuckets.add(bucket);
            }
          } else {
            const wild = stateMutatorEdges.get(`${modPrefix}::*`);
            if (wild) matchedMutatorBuckets.add(wild);
          }
        }
      }
      for (const prior of matchedMutatorBuckets) {
        mergeBucketInto(req, prior, false);
      }
    }

    if (req.mutatedStateKeys.size > 0) {
      req.mutatesState = true;
      const snapshot = createEmptyBucket();
      mergeBucketInto(snapshot, req, false);
      for (const key of req.mutatedStateKeys) {
        let bucket = stateMutatorEdges.get(key);
        if (!bucket) {
          bucket = createEmptyBucket();
          stateMutatorEdges.set(key, bucket);
        }
        mergeBucketInto(bucket, snapshot, false);
      }
    }

    const span: ServerRequestSpan = {
      ...bucketToSpanEdges(req),
      kind: "server_request",
      serverId,
      completed,
      ...(req.isRedirect ? { isRedirect: true } : {}),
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

  /**
   * Flush spans synchronously.
   * On `HEAD /__sfci_flush` (`isProcessExit === false`), never emit `completed: false`
   * for other tests' still-in-flight HTTP requests (they will emit `completed: true`
   * when they finish, or be caught as unmatched by `mergeDistributedTraces` on SIGKILL).
   */
  const flushAllSync = (isProcessExit: boolean): void => {
    drainCoverageSync();
    emitBootSpanIfNeeded(hasServedOrListened);
    for (const active of activeRequests) {
      if (active.isWebSocket) {
        finalizeAndEmitRequest(active, true);
      } else if (isProcessExit) {
        finalizeAndEmitRequest(active, false);
      }
    }
    flushBackgroundSpan();
  };

  // -------------------------------------------------------------------------
  // 1. Shared Node IO, Process, Env & Socket Hooks
  // -------------------------------------------------------------------------

  const ioSink: NodeIoHookSink = {
    onAssetRead(rel) {
      if (inInternalReqAls.getStore() === true) return;
      const { bucket, mode, req } = currentTargetBucket();
      // During `vite preview`'s pre-server `resolveConfig`:
      // 1. Skip reads whose stack has ZERO repo/config frames (third-party node_modules plugins).
      // 2. Buffer reads from sibling monorepo workspace build plugins (outside `scopeRoot`,
      //    e.g. `@tanstack/router-plugin` in a workspace monorepo scanning `src/routes/**`)
      //    and flush them into `server_boot` ONLY if repo/config code registers preview
      //    middleware (`configurePreviewServer`).
      // 3. Always record reads originating from `scopeRoot` or `vite.config.*` immediately.
      if (inVitePreviewResolveConfig()) {
        if (!mapper.callerIsRepoCode()) return;
        if (!callerIsScopeRepoCode()) {
          pendingPreviewResolveConfigAssets.add(rel);
          return;
        }
      }
      if (mode !== "request" && isViteDevToolingNonRepoStack()) return;
      bucket.assets.add(rel);
      if (req && (req.method === "GET" || req.method === "HEAD") && req.urlPath) {
        let prov = staticProvenance.get(req.urlPath);
        if (!prov) {
          prov = new Set<string>();
          staticProvenance.set(req.urlPath, prov);
        }
        prov.add(rel);
      }
    },
    onRepoWrite(rel) {
      if (inInternalReqAls.getStore() === true) return;
      const { bucket } = currentTargetBucket();
      bucket.mutates.add(`fs:${rel}`);
      bucket.mutatesState = true;
    },
    onDirRead(rel) {
      if (inInternalReqAls.getStore() === true) return;
      const { bucket, mode } = currentTargetBucket();
      if (inVitePreviewResolveConfig()) {
        if (!mapper.callerIsRepoCode()) return;
        if (!callerIsScopeRepoCode()) {
          pendingPreviewResolveConfigDirs.add(rel);
          return;
        }
      }
      if (mode !== "request" && isViteDevToolingNonRepoStack()) return;
      bucket.dirReads.add(rel);
    },
    onSubprocess() {
      if (inInternalReqAls.getStore() === true) return;
      markBucketUnskippable(currentTargetBucket().bucket, "subprocess");
    },
    onWorkerThread() {
      if (inInternalReqAls.getStore() === true) return;
      markBucketUnskippable(currentTargetBucket().bucket, "background-worker");
    },
    onDlopen(kind) {
      if (inInternalReqAls.getStore() === true) return;
      markBucketUnskippable(currentTargetBucket().bucket, kind);
    },
    isRequestContextActive() {
      const active = requestAls.getStore();
      return active !== undefined && !active.finished;
    },
    onEnvRead(prop, strVal) {
      if (inInternalReqAls.getStore() === true) return;
      const isDirectRepo = mapper.isDirectRepoCodeCaller();
      if (NODE_INTERNAL_ONLY_ENV_KEYS.has(prop) && !isDirectRepo) return;
      if (isSecretEnvKey(prop)) {
        if (!isDirectRepo) return;
        const { bucket } = currentTargetBucket();
        const decision = secretProvenance.classifySecretRead(
          prop,
          strVal,
          rawHmacKey,
          hmacTrackedKeys,
        );
        if (decision === "hmac_tracked") bucket.envKeys.add(prop);
        else if (decision === "unskippable") markBucketUnskippable(bucket, "secret-env");
      } else {
        // Ignore volatile CI/harness env vars when read only by non-repo tooling
        // (for example esbuild cloning `{ ...process.env }` during Vite daemon spawn),
        // while NEVER suppressing `VITE_*`, app env vars, or direct repo env reads.
        if (
          !isDirectRepo &&
          !prop.startsWith("VITE_") &&
          (isEsbuildInternalEnvClone() ||
            isAmbientNoiseKey(prop) ||
            prop.startsWith("PLAYWRIGHT_") ||
            prop.startsWith("PW_") ||
            prop === "PWDEBUG" ||
            prop === "TEST_WORKER_INDEX" ||
            prop === "TEST_PARALLEL_INDEX")
        ) {
          return;
        }
        currentTargetBucket().bucket.envKeys.add(prop);
      }
    },
    onEnvWrite(prop, val) {
      if (inInternalReqAls.getStore() === true) return;
      secretProvenance.recordWrite(prop, val, mapper.isDirectTrackedTestOrFixtureWriter());
    },
    onEnvDelete(prop) {
      if (inInternalReqAls.getStore() === true) return;
      secretProvenance.recordDelete(prop);
    },
    onFullEnvRead() {
      if (inInternalReqAls.getStore() === true) return;
      if (!mapper.isDirectRepoCodeCaller()) return;
      markBucketUnskippable(currentTargetBucket().bucket, "full-env");
    },
  };

  installNodeFsHooks(ioSink, mapper, cjsRequire, rawFs);
  installProcessAndWorkerHooks(ioSink, mapper, cjsRequire, rawFs);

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
    const candidate = Array.isArray(first) ? first[0] : first;
    if (isRecord(candidate)) {
      const port = readNumber(candidate, "port") ?? Number(readString(candidate, "port") ?? "");
      if (Number.isFinite(port) && port > 0) {
        return { host: readString(candidate, "host") ?? "127.0.0.1", port };
      }
      return undefined;
    }
    if (typeof candidate === "number" && Number.isFinite(candidate) && candidate > 0) {
      return { host: typeof args[1] === "string" ? args[1] : "127.0.0.1", port: candidate };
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
        const registeredDbId =
          !hookedMeta && target && isStackFromHookedDbDriver()
            ? hookedDbEndpoints.get(`${normalizeEndpointHost(target.host)}:${target.port}`)
            : undefined;
        if (hookedMeta) {
          emitSocketEvent(
            target?.host ?? hookedMeta.host,
            target?.port ?? hookedMeta.port,
            true,
            hookedMeta.dbInstanceId,
          );
        } else if (registeredDbId && target) {
          emitSocketEvent(target.host, target.port, true, registeredDbId);
        } else {
          markBucketUnskippable(currentTargetBucket().bucket, "external-socket");
          if (target) emitSocketEvent(target.host, target.port, false);
          if (isObject(this) && !wrappedUnhookedSockets.has(this)) {
            wrappedUnhookedSockets.add(this);
            patchMethod(this, "write", (origWrite) => (...wArgs) => {
              markBucketUnskippable(currentTargetBucket().bucket, "external-socket");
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
          markBucketUnskippable(currentTargetBucket().bucket, "external-socket");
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
        markBucketUnskippable(currentTargetBucket().bucket, "external-socket");
      }
      return origFetch.apply(this, args);
    };
  }

  installEnvProxy(ioSink, rawEnv);

  // -------------------------------------------------------------------------
  // 2. Unified HTTP / HTTPS / HTTP2 Request, Body, WS & CORS Lifecycle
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
        // getter-only rawHeaders (Http2ServerRequest)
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
      if (typeof rawVal === "string") found = rawVal;
      else if (Array.isArray(rawVal) && typeof rawVal[0] === "string") found = rawVal[0];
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

  const rewriteCorsPreflightHttp = (req: Record<string, unknown>, res: object): void => {
    const headers = req["headers"];
    if (!isRecord(headers)) return;
    const { sfciHdrs, remaining } = splitCorsRequestedHeaders(
      headers["access-control-request-headers"],
    );
    if (sfciHdrs.length === 0) return;

    if (remaining.length > 0) headers["access-control-request-headers"] = remaining.join(", ");
    else delete headers["access-control-request-headers"];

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

    for (const fnName of ["setHeader", "appendHeader"]) {
      patchMethod(res, fnName, (orig) => (name, value) => {
        if (typeof name === "string" && name.toLowerCase() === "access-control-allow-headers") {
          return orig(name, mergeAllowHeadersValue(value, sfciHdrs));
        }
        return orig(name, value);
      });
    }

    patchMethod(res, "writeHead", (orig) => (statusCode, ...rest) => {
      const last = rest[rest.length - 1];
      const existingAllow = getHdr("access-control-allow-headers");
      const hasOrigin = Boolean(getHdr("access-control-allow-origin"));
      if (isRecord(last)) {
        const nextRest = [...rest];
        nextRest[nextRest.length - 1] = rewriteHeaderMapForCors(
          last,
          sfciHdrs,
          existingAllow,
          hasOrigin,
        );
        return orig(statusCode, ...nextRest);
      }
      if (existingAllow !== undefined || hasOrigin) {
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
              return { host: h === "::" || h === "0.0.0.0" || !h ? "127.0.0.1" : h, port: p };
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
        return { host: h === "::" || h === "0.0.0.0" || !h ? "127.0.0.1" : h, port: p };
      }
    }
    return { host: undefined, port: undefined };
  };

  const boundEmitters = new WeakSet<object>();

  const bindEmitterToRequest = (
    emitter: object,
    ctx: RequestContext,
    events: ReadonlySet<string | symbol>,
  ): void => {
    if (boundEmitters.has(emitter)) return;
    boundEmitters.add(emitter);
    patchMethod(emitter, "emit", (origEmit) => (ev, ...emitArgs) => {
      if ((typeof ev === "string" || typeof ev === "symbol") && events.has(ev) && !ctx.finished) {
        drainCoverageSync();
        activeRequests.add(ctx);
        try {
          return requestAls.run(ctx, () => origEmit(ev, ...emitArgs));
        } finally {
          drainCoverageSync();
        }
      }
      return origEmit(ev, ...emitArgs);
    });
  };

  /** Single unified request lifecycle helper for HTTP, HTTPS, HTTP/2 stream, and WS upgrade. */
  const runInRequestLifecycle = (params: {
    server: unknown;
    reqObj: unknown;
    completionTarget: object;
    completionEvents: readonly string[];
    bodyEmitter: object;
    bodyEvents: ReadonlySet<string | symbol>;
    testToken: string | undefined;
    reqId: string | undefined;
    method: string;
    cleanUrl: string;
    isWebSocket: boolean;
    dispatch: () => unknown;
  }): unknown => {
    hasServedOrListened = true;
    if (!firstRequestSeen) {
      drainCoverageSync();
      firstRequestSeen = true;
      emitBootSpanIfNeeded(true);
    } else {
      drainCoverageSync();
    }

    const ep = extractLocalEndpoint(params.server, params.reqObj);
    registerEndpoint(ep.host, ep.port);
    const ctx: RequestContext = {
      ...createEmptyBucket(),
      reqId: params.reqId,
      testToken: params.testToken,
      host: ep.host,
      port: ep.port,
      urlPath: params.cleanUrl.split("?")[0] ?? "",
      method: params.method.toUpperCase(),
      startedAtMs: Date.now(),
      finished: false,
      isWebSocket: params.isWebSocket,
      lazyInitMods: new Set(),
    };
    activeRequests.add(ctx);

    bindEmitterToRequest(params.bodyEmitter, ctx, params.bodyEvents);

    const computeCompleted = (): boolean => {
      if (params.isWebSocket) return true;
      if (!isRecord(params.completionTarget)) return false;
      if (params.completionTarget["writableFinished"] !== true) return false;
      if (params.completionTarget["aborted"] === true) return false;
      const rstCode = params.completionTarget["rstCode"];
      if (typeof rstCode === "number" && rstCode !== 0) return false;
      return true;
    };

    const finish = (): void => {
      if (ctx.finished) return;
      const statusRaw = isRecord(params.completionTarget)
        ? params.completionTarget["statusCode"]
        : undefined;
      const sentHeaders = isRecord(params.completionTarget)
        ? params.completionTarget["sentHeaders"]
        : undefined;
      const h2Status = isRecord(sentHeaders) ? Number(sentHeaders[":status"]) : undefined;
      const statusCode =
        typeof statusRaw === "number"
          ? statusRaw
          : typeof h2Status === "number" && Number.isFinite(h2Status)
            ? h2Status
            : undefined;
      if (statusCode !== undefined && statusCode >= 300 && statusCode < 400) {
        ctx.isRedirect = true;
      }
      const completed = computeCompleted();
      drainCoverageSync();
      ctx.finished = true;
      activeRequests.delete(ctx);
      finalizeAndEmitRequest(ctx, completed);
    };
    const onceFn = Reflect.get(params.completionTarget, "once");
    if (typeof onceFn === "function") {
      for (const ev of params.completionEvents) {
        Reflect.apply(onceFn, params.completionTarget, [ev, finish]);
      }
    }

    return requestAls.run(ctx, params.dispatch);
  };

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
              flushAllSync(false);
              const respondFn = Reflect.get(stream, "respond");
              const endFn = Reflect.get(stream, "end");
              if (typeof respondFn === "function")
                Reflect.apply(respondFn, stream, [{ ":status": 204 }]);
              if (typeof endFn === "function") Reflect.apply(endFn, stream, []);
              return true;
            }

            if (method === "OPTIONS") {
              const { sfciHdrs, remaining } = splitCorsRequestedHeaders(
                headers["access-control-request-headers"],
              );
              if (sfciHdrs.length > 0) {
                if (remaining.length > 0)
                  headers["access-control-request-headers"] = remaining.join(", ");
                else delete headers["access-control-request-headers"];
                patchMethod(stream, "respond", (origResp) => (respHeaders, ...rest) => {
                  if (isRecord(respHeaders)) {
                    return origResp(
                      rewriteHeaderMapForCors(respHeaders, sfciHdrs, undefined, false),
                      ...rest,
                    );
                  }
                  return origResp(respHeaders, ...rest);
                });
              }
            }

            const hdrInternal = readString(headers, SFCI_INTERNAL_HEADER);
            delete headers[SFCI_INTERNAL_HEADER];
            if (isAuthenticatedInternalRequest(method, hdrInternal)) {
              drainCoverageSync();
              let internalCleaned = false;
              const cleanup = (): void => {
                if (internalCleaned) return;
                internalCleaned = true;
                inInternalReqAls.run(true, () => drainCoverageSync(false, false));
              };
              const onceFn = Reflect.get(stream, "once");
              if (typeof onceFn === "function") {
                Reflect.apply(onceFn, stream, ["finish", cleanup]);
                Reflect.apply(onceFn, stream, ["close", cleanup]);
              }
              return inInternalReqAls.run(true, () =>
                requestAls.run(undefined, () => {
                  try {
                    return origEmit.call(this, event, ...args);
                  } finally {
                    drainCoverageSync(false, true);
                  }
                }),
              );
            }

            const hdrTid = readString(headers, SFCI_TEST_ID_HEADER);
            const hdrRid = readString(headers, SFCI_REQ_ID_HEADER);
            delete headers[SFCI_TEST_ID_HEADER];
            delete headers[SFCI_REQ_ID_HEADER];
            const stripped = stripSfciQueryParams(rawPath);
            if (stripped.cleanUrl !== rawPath) headers[":path"] = stripped.cleanUrl;

            return runInRequestLifecycle({
              server: this,
              reqObj: undefined,
              completionTarget: stream,
              completionEvents: ["close", "finish"],
              bodyEmitter: stream,
              bodyEvents: HTTP_BODY_EVENTS,
              testToken: hdrTid ?? stripped.tid,
              reqId: hdrRid ?? stripped.rid,
              method,
              cleanUrl: stripped.cleanUrl,
              isWebSocket: false,
              dispatch: () => origEmit.call(this, event, ...args),
            });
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
              flushAllSync(false);
              const writeHeadFn = Reflect.get(res, "writeHead");
              const endFn = Reflect.get(res, "end");
              if (typeof writeHeadFn === "function") Reflect.apply(writeHeadFn, res, [204]);
              if (typeof endFn === "function") Reflect.apply(endFn, res, []);
              return true;
            }

            const hdrInternal = stripRequestHeader(req, SFCI_INTERNAL_HEADER);
            if (isAuthenticatedInternalRequest(method, hdrInternal)) {
              drainCoverageSync();
              let internalCleaned = false;
              const cleanup = (): void => {
                if (internalCleaned) return;
                internalCleaned = true;
                inInternalReqAls.run(true, () => drainCoverageSync(false, false));
              };
              const onceFn = Reflect.get(res, "once");
              if (typeof onceFn === "function") {
                Reflect.apply(onceFn, res, ["finish", cleanup]);
                Reflect.apply(onceFn, res, ["close", cleanup]);
              }
              return inInternalReqAls.run(true, () =>
                requestAls.run(undefined, () => {
                  try {
                    return origEmit.call(this, event, ...args);
                  } finally {
                    drainCoverageSync(false, true);
                  }
                }),
              );
            }

            if (method === "OPTIONS") rewriteCorsPreflightHttp(req, res);

            const hdrTid = stripRequestHeader(req, SFCI_TEST_ID_HEADER);
            const hdrRid = stripRequestHeader(req, SFCI_REQ_ID_HEADER);
            const stripped = stripSfciQueryParams(rawUrl);
            if (stripped.cleanUrl !== rawUrl) req["url"] = stripped.cleanUrl;

            // Reuse active HTTP/2 stream RequestContext when compat `request` fires inside it.
            const existing = requestAls.getStore();
            if (existing && !existing.finished) {
              bindEmitterToRequest(req, existing, HTTP_BODY_EVENTS);
              return origEmit.call(this, event, ...args);
            }

            return runInRequestLifecycle({
              server: this,
              reqObj: req,
              completionTarget: res,
              completionEvents: ["finish", "close"],
              bodyEmitter: req,
              bodyEvents: HTTP_BODY_EVENTS,
              testToken: hdrTid ?? stripped.tid,
              reqId: hdrRid ?? stripped.rid,
              method,
              cleanUrl: stripped.cleanUrl,
              isWebSocket: false,
              dispatch: () => origEmit.call(this, event, ...args),
            });
          }

          if (event === "upgrade" && isRecord(args[0]) && isObject(args[1])) {
            const req = args[0];
            const socket = args[1];
            const rawUrl = readString(req, "url") ?? "/";
            const hdrTid = stripRequestHeader(req, SFCI_TEST_ID_HEADER);
            const hdrRid = stripRequestHeader(req, SFCI_REQ_ID_HEADER);
            const stripped = stripSfciQueryParams(rawUrl);
            if (stripped.cleanUrl !== rawUrl) req["url"] = stripped.cleanUrl;

            return runInRequestLifecycle({
              server: this,
              reqObj: req,
              completionTarget: socket,
              completionEvents: ["close"],
              bodyEmitter: socket,
              bodyEvents: WS_FRAME_EVENTS,
              testToken: hdrTid ?? stripped.tid,
              reqId: hdrRid ?? stripped.rid,
              method: "UPGRADE",
              cleanUrl: stripped.cleanUrl,
              isWebSocket: true,
              dispatch: () => origEmit.call(this, event, ...args),
            });
          }

          return origEmit.call(this, event, ...args);
        },
    );
  };

  const onPreviewHttpServerCreated = (args: readonly unknown[]): void => {
    if (!isVitePreviewProcess || previewServerCreated) return;
    previewServerCreated = true;
    if (inspectorSession) {
      try {
        inspectorSession.post("Profiler.takePreciseCoverage");
      } catch {
        // ignore
      }
    }
    for (const arg of args) {
      if (isObject(arg) && typeof Reflect.get(arg, "use") === "function") {
        patchMethod(arg, "use", (origUse) => (...uArgs) => {
          if (mapper.callerIsRepoCode()) {
            repoScriptCompiled = true;
            flushPendingPreviewResolveConfigReads();
          }
          return origUse(...uArgs);
        });
      }
    }
  };

  for (const mod of [mutableHttp, mutableHttps]) {
    if (!isObject(mod)) continue;
    patchMethod(mod, "createServer", (orig) => (...args) => {
      onPreviewHttpServerCreated(args);
      return orig(...args);
    });
  }

  patchServerEmit(NodeHttp.Server.prototype);
  patchServerEmit(NodeHttps.Server.prototype);

  const mutableHttp2: unknown = cjsRequire("node:http2");
  if (isObject(mutableHttp2)) {
    for (const fnName of ["createServer", "createSecureServer"]) {
      patchMethod(mutableHttp2, fnName, (orig) => (...args) => {
        onPreviewHttpServerCreated(args);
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
  // 3. Timers Hooking (globalThis + node:timers + node:timers/promises)
  // -------------------------------------------------------------------------

  const scheduleBgDrain = (): void => {
    bgHasRepoCode = true;
    bgDirty = true;
    if (bgStartedMs === undefined) bgStartedMs = Date.now();
    queueMicrotask(() => {
      drainCoverageSync(true);
      flushBackgroundSpan();
    });
  };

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
      if (!callerIsRepo || !firstRequestSeen) {
        return Reflect.apply(cb, this, cbArgs);
      }
      // Post-boot context-less OR post-response late repo timer: isolate into background_frame
      drainCoverageSync();
      bgHasRepoCode = true;
      bgDirty = true;
      if (bgStartedMs === undefined) bgStartedMs = Date.now();
      try {
        return inBgTimerAls.run(true, () =>
          requestAls.run(undefined, () => Reflect.apply(cb, this, cbArgs)),
        );
      } finally {
        drainCoverageSync(true);
        flushBackgroundSpan();
      }
    };
  };

  const patchTimerContainer = (container: object): void => {
    for (const timerName of ["setTimeout", "setInterval", "setImmediate"]) {
      patchMethod(
        container,
        timerName,
        (orig) =>
          (cb, ...rest) => {
            const store = requestAls.getStore();
            const activeStore = store && !store.finished ? store : undefined;
            // Always inspect caller even when scheduled inside a request so late post-response
            // callbacks still drain cleanly into background_frame.
            const callerIsRepo = mapper.callerIsRepoCode();
            return orig(wrapTimerCallback(cb, activeStore, callerIsRepo), ...rest);
          },
        (patched, origTarget) => {
          wrapCustomPromisify(patched, origTarget, (origCustom, args) => {
            const store = requestAls.getStore();
            const activeStore = store && !store.finished ? store : undefined;
            const callerIsRepo = mapper.callerIsRepoCode();
            const p = origCustom(...args);
            if (!isThenable(p)) return p;
            return Promise.resolve(p).then((val) => {
              if (callerIsRepo && firstRequestSeen && (!activeStore || activeStore.finished)) {
                scheduleBgDrain();
              }
              return val;
            });
          });
        },
      );
    }
  };

  patchTimerContainer(globalThis);
  const mutableTimers: unknown = cjsRequire("node:timers");
  if (isObject(mutableTimers)) patchTimerContainer(mutableTimers);

  const mutableTimersPromises: unknown = cjsRequire("node:timers/promises");
  if (isObject(mutableTimersPromises)) {
    const wrapPromiseTimer = (target: object, fnName: string): void => {
      patchMethod(target, fnName, (orig) => (...args) => {
        const store = requestAls.getStore();
        const activeStore = store && !store.finished ? store : undefined;
        const callerIsRepo = mapper.callerIsRepoCode();
        const p = orig(...args);
        if (!isThenable(p)) return p;
        return Promise.resolve(p).then((val) => {
          if (callerIsRepo && firstRequestSeen && (!activeStore || activeStore.finished)) {
            scheduleBgDrain();
          }
          return val;
        });
      });
    };

    wrapPromiseTimer(mutableTimersPromises, "setTimeout");
    wrapPromiseTimer(mutableTimersPromises, "setImmediate");
    const schedulerObj: unknown = Reflect.get(mutableTimersPromises, "scheduler");
    if (isObject(schedulerObj)) wrapPromiseTimer(schedulerObj, "wait");

    patchMethod(mutableTimersPromises, "setInterval", (orig) => (...args) => {
      const store = requestAls.getStore();
      const activeStore = store && !store.finished ? store : undefined;
      const callerIsRepo = mapper.callerIsRepoCode();
      const iter = orig(...args);
      if (!isObject(iter)) return iter;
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
        [Symbol.asyncIterator]() {
          return this;
        },
      };
    });
  }

  // -------------------------------------------------------------------------
  // 4. SQL & Package Hooks (CJS + ESM)
  // -------------------------------------------------------------------------

  const dbHookSink: DbHookSink = {
    recordDbEvent(dbInstanceId, operation, tables, resetKind) {
      const { bucket, mode, req } = currentTargetBucket();
      // Boot SQL (e.g. CREATE TABLE / schema init before request #1) is already covered by
      // server_boot's module/function/asset edges merged into every test contacting this server.
      // Never place boot dbReads/dbWrites (especially DDL '*') on server_boot, or merge's
      // Step 3 + Step 8 would copy them onto every contacted test and smear unrelated tables.
      if (mode === "boot") return;
      if (operation === "read") {
        for (const t of tables) bucket.dbReads.add(`${dbInstanceId}::${t}`);
      } else if (operation === "write") {
        for (const t of tables) bucket.dbWrites.add(`${dbInstanceId}::${t}`);
        bucket.mutatesState = true;
      } else if (operation === "reset") {
        // Clear any prior writes in the same bucket covered by this reset barrier so
        // server_request.dbWrites (emitted at sr.endedAtMs) never defeats the barrier.
        if (tables.includes("*")) {
          for (const w of [...bucket.dbWrites]) {
            if (w.startsWith(`${dbInstanceId}::`)) bucket.dbWrites.delete(w);
          }
        } else {
          for (const t of tables) bucket.dbWrites.delete(`${dbInstanceId}::${t}`);
        }
      }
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
        ...(req?.testToken !== undefined ? { testToken: req.testToken } : {}),
        ...(req?.reqId !== undefined ? { reqId: req.reqId } : {}),
        ...(resetKind !== undefined ? { resetKind } : {}),
      };
      writeSpan(span);
    },
    recordSocketEvent: emitSocketEvent,
    registerHookedDbEndpoint(host, port, dbInstanceId) {
      if (host && port > 0) {
        hookedDbEndpoints.set(`${normalizeEndpointHost(host)}:${port}`, dbInstanceId);
      }
    },
    runInHookedDbConnect(meta, fn) {
      return hookedDbConnectAls.run(meta, fn);
    },
    runOutsideHookedDbConnect(fn) {
      return hookedDbConnectAls.run(undefined, fn);
    },
    isInIntrospection() {
      return inIntrospectionAls.getStore() === true;
    },
    runInIntrospection(fn) {
      return inIntrospectionAls.run(true, fn);
    },
    onUnhookedDb() {
      markBucketUnskippable(currentTargetBucket().bucket, "unhooked-db");
    },
    onExternalSocket() {
      if (!hookedDbConnectAls.getStore()) {
        markBucketUnskippable(currentTargetBucket().bucket, "external-socket");
      }
    },
  };

  installDbAndPackageHooks(dbHookSink, cjsRequire, rawFs, rawEnv);
  NodeModule.syncBuiltinESMExports();

  process.on("exit", () => {
    flushAllSync(true);
  });
}
