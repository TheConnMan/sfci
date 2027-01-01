/**
 * Shared Node IO, filesystem, process, and environment hook primitives used by
 * both `src/adapters/ts/node-test-preload.ts` and `src/adapters/e2e/node-server-preload.ts`.
 *
 * Preserves own properties (including `util.promisify.custom` and `.native`) when
 * patching built-in functions, rejects non-file URL schemes (`node:*`, `internal/*`)
 * during repo path mapping, and enforces strict tracked test/fixture provenance for
 * secret-matching environment variable writes.
 */
import * as NodeChildProcess from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import * as NodeUtil from "node:util";
import { isSecretEnvKey } from "../../domain/selector.ts";
import ambientNoise from "./ambient-env-noise.json" with { type: "json" };

export const SFCI_ROOT = NodePath.resolve(
  NodePath.dirname(NodeURL.fileURLToPath(import.meta.url)),
  "../../..",
);
export const SFCI_NODE_MODULES = NodePath.join(SFCI_ROOT, "node_modules").replaceAll("\\", "/");
const MIN_HMAC_KEY_BYTES = 32;

const IGNORED_NATIVE_ADDON_RE =
  /\/node_modules\/(?:@oxc-[^/]+|oxc-parser|oxc-transform|fsevents|esbuild|@esbuild\/[^/]+|rollup|@rollup\/[^/]+|rolldown|@rolldown\/[^/]+|lightningcss(?:-[^/]+)?|@lightningcss\/[^/]+|@tailwindcss\/oxide(?:-[^/]+)?|@swc\/[^/]+|@parcel\/watcher(?:-[^/]+)?)\//;

const HOOKED_NATIVE_DB_ADDON_RE = /\/node_modules\/better-sqlite3\//;

export const UNHOOKED_DB_PATH_RE =
  /(?:\/node_modules\/(?:\.prisma\/client|@prisma\/(?:client|engines|adapter-[^/]+)|pg-native|sqlite3|mongodb|mongoose|mssql|oracledb|mariadb|@libsql\/client|duckdb)\/|libquery_engine)/;

const IGNORED_NODE_ENV_KEYS = new Set([
  "NODE_TEST_CONTEXT",
  "NODE_COMPILE_CACHE",
  "NODE_COMPILE_CACHE_PORTABLE",
  "UV_USE_IO_URING",
  "FORCE_COLOR",
  "NO_COLOR",
  "COLORTERM",
  "TERM",
  "WATCH_REPORT_DEPENDENCIES",
  "NODE_V8_COVERAGE",
]);

/**
 * Node runtime env keys whose internal non-repo reads (by Node/Playwright)
 * are ignored in `onEnvRead`, while direct repo reads MUST still be recorded
 * in `envKeys` and ambient values MUST remain in `SecretEnvProvenance`.
 */
export const NODE_INTERNAL_ONLY_ENV_KEYS = new Set(["NODE_OPTIONS", "NODE_CLUSTER_SCHED_POLICY"]);

const AMBIENT_NOISE_EXACT = new Set(ambientNoise.exact);

const TEST_OR_FIXTURE_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|fixtures?|__fixtures__|e2e|spec)\/|\.(?:test|spec|fixture)\.[cm]?[jt]sx?$/i;

const NON_FILE_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]+:/;
// Vite 6+ compiles `vite.config.*` to `node_modules/.vite-temp/<config>.<hash>.mjs` before importing it.
// Frames inside `.vite-temp/` are repository config code, NEVER third-party `node_modules/` packages.
const VITE_CONFIG_TEMP_FRAME_RE = /[\\/]node_modules[\\/]\.vite-temp[\\/]/;

export interface RawFsSnapshot {
  existsSync: typeof NodeFS.existsSync;
  realpathSync: typeof NodeFS.realpathSync;
  readdirSync: typeof NodeFS.readdirSync;
  statSync: typeof NodeFS.statSync;
  readFileSync: typeof NodeFS.readFileSync;
  appendFileSync: typeof NodeFS.appendFileSync;
  mkdirSync: typeof NodeFS.mkdirSync;
}

export function captureRawFs(): RawFsSnapshot {
  return {
    existsSync: NodeFS.existsSync,
    realpathSync: NodeFS.realpathSync,
    readdirSync: NodeFS.readdirSync,
    statSync: NodeFS.statSync,
    readFileSync: NodeFS.readFileSync,
    appendFileSync: NodeFS.appendFileSync,
    mkdirSync: NodeFS.mkdirSync,
  };
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isObject(value: unknown): value is object {
  return (typeof value === "object" || typeof value === "function") && value !== null;
}

export function pathToString(p: unknown): string | undefined {
  if (typeof p === "string") return p;
  if (p instanceof URL) return p.href;
  if (Buffer.isBuffer(p)) return p.toString("utf-8");
  return undefined;
}

export function isIgnoredNodeEnvKey(prop: string): boolean {
  if (prop.startsWith("SFCI_") || prop.startsWith("NAPI_RS_")) return true;
  if (isSecretEnvKey(prop)) return false;
  return IGNORED_NODE_ENV_KEYS.has(prop);
}

export function isAmbientNoiseKey(key: string): boolean {
  if (key === "SFCI_HMAC_KEY") return false;
  if (key.startsWith("SFCI_TRACE_") || key.startsWith("SFCI_INPUT_")) return true;
  if (IGNORED_NODE_ENV_KEYS.has(key) || AMBIENT_NOISE_EXACT.has(key)) return true;
  if (ambientNoise.harnessPrefixes.some((p) => key.startsWith(p))) return true;
  if (isSecretEnvKey(key)) return false;
  if (ambientNoise.volatilePrefixes.some((p) => key.startsWith(p))) return true;
  return false;
}

/**
 * Copy all own property descriptors (including Symbol properties like
 * `util.promisify.custom` and string properties like `.native`) from `source`
 * onto `target` so patched Node built-ins keep their full API surface.
 */
export function copyOwnProps(target: object, source: object): void {
  for (const propKey of Reflect.ownKeys(source)) {
    if (propKey === "length" || propKey === "name" || propKey === "prototype") continue;
    const desc = Object.getOwnPropertyDescriptor(source, propKey);
    if (!desc) continue;
    // Always keep copied properties configurable on our fresh wrapper function so
    // follow-up hooks like `wrapCustomPromisify` (on exec/execFile/setTimeout) and
    // `.native` wrappers can redefine them instead of silently failing.
    const nextDesc: PropertyDescriptor =
      "value" in desc
        ? { ...desc, configurable: true, writable: true }
        : { ...desc, configurable: true };
    try {
      Object.defineProperty(target, propKey, nextDesc);
    } catch {
      // ignore non-configurable properties on target
    }
  }
}

export function patchMethod(
  obj: object,
  key: string,
  wrapper: (orig: (...args: unknown[]) => unknown) => (...args: unknown[]) => unknown,
  onPatched?: (patched: object, origTarget: object) => void,
): void {
  const current: unknown = Reflect.get(obj, key);
  if (typeof current !== "function") return;
  const origFn = (...args: unknown[]): unknown => Reflect.apply(current, obj, args);
  const wrapped = wrapper(origFn);
  const patched = function patchedMethod(this: unknown, ...args: unknown[]): unknown {
    return Reflect.apply(wrapped, this, args);
  };
  copyOwnProps(patched, current);
  if (onPatched) onPatched(patched, current);
  Reflect.set(obj, key, patched);
}

export function patchProtoMethod(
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
  const patched = wrapper(origFn);
  copyOwnProps(patched, current);
  Reflect.set(proto, key, patched);
}

/**
 * Wrap `fn[util.promisify.custom]` on a patched built-in (e.g. `exec`, `execFile`,
 * `setTimeout`) so `util.promisify(fn)` keeps its exact Node return shape while
 * also invoking `onInvoke`.
 */
export function wrapCustomPromisify(
  patched: object,
  origTarget: object,
  onInvoke: (origCustom: (...args: unknown[]) => unknown, args: unknown[]) => unknown,
): void {
  const customSym = NodeUtil.promisify.custom;
  const origCustom: unknown = Reflect.get(origTarget, customSym);
  if (typeof origCustom !== "function") return;
  const origFn = (...args: unknown[]): unknown => Reflect.apply(origCustom, origTarget, args);
  try {
    Object.defineProperty(patched, customSym, {
      configurable: true,
      writable: true,
      enumerable: false,
      value: function patchedPromisifyCustom(...args: unknown[]): unknown {
        return onInvoke(origFn, args);
      },
    });
  } catch {
    // ignore if non-configurable
  }
}

// ---------------------------------------------------------------------------
// Repo Path Mapper & Strict Tracked-Fixture Stack Provenance
// ---------------------------------------------------------------------------

export interface RepoPathMapperOptions {
  gitRoot: string;
  rawFs: RawFsSnapshot;
  collectorDir?: string | undefined;
  ignoredInternalFiles?: readonly string[] | undefined;
  allowHookedDbAddons?: boolean | undefined;
}

export interface RepoPathMapper {
  readonly gitRoot: string;
  readonly realGitRoot: string;
  readonly gitRootUrl: string;
  realpathOrSelf: (p: string) => string;
  toAbsolutePath: (rawPath: string) => string | undefined;
  relInsideRepo: (abs: string) => string | undefined;
  toRepoRel: (rawPath: string) => string | undefined;
  toRepoRelFromScriptUrl: (scriptUrl: string) => string | undefined;
  toLogicalRepoRel: (rawPath: string) => string | undefined;
  toRecordedRels: (rawPath: string) => Set<string>;
  isIgnoredNativeAddon: (rawPath: string) => boolean;
  isUnhookedDbNativeAddon: (rawPath: string) => boolean;
  callerIsRepoCode: (extraSkipFragments?: readonly string[]) => boolean;
  isDirectRepoCodeCaller: (extraSkipFragments?: readonly string[]) => boolean;
  isDirectTrackedTestOrFixtureWriter: (extraSkipFragments?: readonly string[]) => boolean;
}

export function extractFramePath(line: string): string | undefined {
  const trimmed = line.trim();
  const evalMatch = /\(eval at [^(]*\((.+?):\d+:\d+\)/.exec(trimmed);
  if (evalMatch?.[1]) return evalMatch[1];
  const parenMatch = /\((.+?):\d+:\d+\)$/.exec(trimmed);
  if (parenMatch?.[1]) return parenMatch[1];
  const bareMatch = /^at\s+(.+?):\d+:\d+$/.exec(trimmed);
  if (bareMatch?.[1]) return bareMatch[1];
  return undefined;
}

export function createRepoPathMapper(options: RepoPathMapperOptions): RepoPathMapper {
  const { rawFs } = options;
  const rawExecFileSync = NodeChildProcess.execFileSync;
  const gitRoot = NodePath.resolve(options.gitRoot);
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

  const collectorDir = options.collectorDir ? NodePath.resolve(options.collectorDir) : undefined;
  const realCollectorDir = collectorDir ? realpathOrSelf(collectorDir) : undefined;
  const realSfciNodeModules = realpathOrSelf(SFCI_NODE_MODULES).replaceAll("\\", "/");

  const ignoredFileSet = new Set<string>();
  const thisFile = NodeURL.fileURLToPath(import.meta.url).replaceAll("\\", "/");
  ignoredFileSet.add(thisFile);
  ignoredFileSet.add(realpathOrSelf(thisFile).replaceAll("\\", "/"));
  for (const f of options.ignoredInternalFiles ?? []) {
    const norm = f.replaceAll("\\", "/");
    ignoredFileSet.add(norm);
    ignoredFileSet.add(realpathOrSelf(norm).replaceAll("\\", "/"));
  }

  let trackedFilesLoaded = false;
  let trackedFilesSet: Set<string> | undefined;
  const isTrackedInGit = (rel: string): boolean => {
    if (!trackedFilesLoaded) {
      trackedFilesLoaded = true;
      if (rawFs.existsSync(NodePath.join(realGitRoot, ".git"))) {
        try {
          const out = rawExecFileSync("git", ["-C", realGitRoot, "ls-files", "-z"], {
            encoding: "utf-8",
            stdio: ["ignore", "pipe", "ignore"],
          });
          trackedFilesSet = new Set(out.split("\0").filter((s) => s.length > 0));
        } catch {
          trackedFilesSet = undefined;
        }
      }
    }
    if (trackedFilesSet === undefined) return true;
    return trackedFilesSet.has(rel);
  };

  const toAbsolutePath = (rawPath: string): string | undefined => {
    if (!rawPath) return undefined;
    if (rawPath.startsWith("file://")) {
      try {
        return NodePath.resolve(NodeURL.fileURLToPath(rawPath));
      } catch {
        return undefined;
      }
    }
    // Never treat Node builtin or virtual URL schemes (node:*, internal/*, data:*, virtual:*)
    // as repo-relative filesystem paths.
    if (NON_FILE_SCHEME_RE.test(rawPath) || rawPath.startsWith("internal/")) {
      return undefined;
    }
    return NodePath.resolve(rawPath);
  };

  const isInsideCollectorDir = (abs: string): boolean => {
    if (!collectorDir || !realCollectorDir) return false;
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
    if (ignoredFileSet.has(norm)) return undefined;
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

  const toRepoRelFromScriptUrl = (scriptUrl: string): string | undefined => {
    const clean = scriptUrl.split("?")[0] ?? "";
    if (!clean) return undefined;
    // V8 scripts for real files on disk are always `file://` URLs or absolute filesystem paths.
    if (!clean.startsWith("file://") && !NodePath.isAbsolute(clean)) {
      return undefined;
    }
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
    if (
      norm.startsWith(`${SFCI_NODE_MODULES}/`) ||
      norm.startsWith(`${realSfciNodeModules}/`) ||
      IGNORED_NATIVE_ADDON_RE.test(norm)
    ) {
      return true;
    }
    return options.allowHookedDbAddons === true && HOOKED_NATIVE_DB_ADDON_RE.test(norm);
  };

  const isUnhookedDbNativeAddon = (rawPath: string): boolean => {
    const norm = realpathOrSelf(NodePath.resolve(rawPath)).replaceAll("\\", "/");
    return UNHOOKED_DB_PATH_RE.test(norm);
  };

  const isSfciPreloadFrame = (line: string, extra?: readonly string[]): boolean => {
    if (
      line.includes("node-io-hooks.ts") ||
      line.includes("node-server-preload.ts") ||
      line.includes("node-test-preload.ts") ||
      line.includes("playwright-preload.ts") ||
      line.includes("node-db-hooks.ts") ||
      line.includes("node-ast-mutators.ts") ||
      line.includes("sql-parser.ts")
    ) {
      return true;
    }
    for (const ignored of ignoredFileSet) {
      if (line.includes(ignored)) return true;
    }
    if (extra) {
      for (const frag of extra) {
        if (line.includes(frag)) return true;
      }
    }
    return false;
  };

  const isInternalPreloadFrame = (line: string, extra?: readonly string[]): boolean => {
    if (line.includes("node:internal") || line.includes("node:async_hooks")) {
      return true;
    }
    return isSfciPreloadFrame(line, extra);
  };

  const callerIsRepoCode = (extraSkipFragments?: readonly string[]): boolean => {
    const stack = new Error().stack ?? "";
    for (const line of stack.split("\n").slice(2, 20)) {
      if (isInternalPreloadFrame(line, extraSkipFragments)) {
        continue;
      }
      if (VITE_CONFIG_TEMP_FRAME_RE.test(line)) {
        return true;
      }
      if (line.includes("node_modules")) {
        continue;
      }
      if (line.includes(realGitRoot) || line.includes(gitRoot) || line.includes(gitRootUrl)) {
        return true;
      }
    }
    return false;
  };

  /**
   * Direct-caller check matching Python `_direct_caller_is_repo_code`: inspects
   * the first non-internal stack frame outside sfci preload/hooks, returning
   * `false` if that direct caller is in `node_modules`, `node:` internals, or
   * outside the repository, and `true` if it resolves to a repository file
   * (or a Vite-compiled repo config in `node_modules/.vite-temp/`).
   */
  const isDirectRepoCodeCaller = (extraSkipFragments?: readonly string[]): boolean => {
    const stack = new Error().stack ?? "";
    for (const line of stack.split("\n").slice(2, 25)) {
      if (isSfciPreloadFrame(line, extraSkipFragments)) continue;
      if (
        /^\s*at\s+(?:(?:Object|Reflect|JSON|Function)\.[A-Za-z0-9_$]+|new\s+Promise)\s+\(<anonymous>\)$/.test(
          line,
        )
      ) {
        continue;
      }
      if (VITE_CONFIG_TEMP_FRAME_RE.test(line)) return true;
      if (line.includes("node_modules")) return false;
      const framePath = extractFramePath(line);
      if (!framePath) return false;
      if (framePath === "node:internal/util" || framePath === "internal/util") {
        continue;
      }
      if (framePath.startsWith("node:") || framePath.startsWith("internal/")) {
        return false;
      }
      const rel = toRepoRel(framePath);
      return rel !== undefined && rel !== ".";
    }
    return false;
  };

  /**
   * Strict provenance check for secret-matching env writes: ONLY inspect the
   * direct user frame that performed the write (never walk past node_modules
   * like dotenv up to a repo caller) and require it to be a tracked test or
   * fixture file inside the repository.
   */
  const isDirectTrackedTestOrFixtureWriter = (extraSkipFragments?: readonly string[]): boolean => {
    const stack = new Error().stack ?? "";
    for (const line of stack.split("\n").slice(2, 20)) {
      if (isInternalPreloadFrame(line, extraSkipFragments)) continue;
      if (line.includes("node_modules")) return false;
      const framePath = extractFramePath(line);
      if (!framePath) return false;
      const rel = toRepoRel(framePath);
      if (!rel || rel === ".") return false;
      if (!TEST_OR_FIXTURE_PATH_RE.test(rel)) return false;
      return isTrackedInGit(rel);
    }
    return false;
  };

  return {
    gitRoot,
    realGitRoot,
    gitRootUrl,
    realpathOrSelf,
    toAbsolutePath,
    relInsideRepo,
    toRepoRel,
    toRepoRelFromScriptUrl,
    toLogicalRepoRel,
    toRecordedRels,
    isIgnoredNativeAddon,
    isUnhookedDbNativeAddon,
    callerIsRepoCode,
    isDirectRepoCodeCaller,
    isDirectTrackedTestOrFixtureWriter,
  };
}

// ---------------------------------------------------------------------------
// Secret-Env Provenance & Opt-In HMAC Tracked Keys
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

  recordWrite(key: string, value: string, fromTrackedTestOrFixture: boolean): void {
    if (fromTrackedTestOrFixture) {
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
// Shared FS, Process, Worker, Dlopen, and Env Hook Installers
// ---------------------------------------------------------------------------

export interface NodeIoHookSink {
  onAssetRead: (rel: string) => void;
  onRepoWrite?: ((rel: string) => void) | undefined;
  onDirRead: (rel: string) => void;
  onSubprocess: () => void;
  onWorkerThread: () => void;
  onDlopen: (kind: "unhooked-db" | "unknown") => void;
  onEnvRead: (key: string, currentValue: string | undefined) => void;
  onEnvWrite?: ((key: string, value: string) => void) | undefined;
  onEnvDelete?: ((key: string) => void) | undefined;
  onFullEnvRead: () => void;
  isRequestContextActive?: (() => boolean) | undefined;
}

export function installNodeFsHooks(
  sink: NodeIoHookSink,
  mapper: RepoPathMapper,
  cjsRequire: NodeRequire,
  rawFs: RawFsSnapshot,
): void {
  const recordAsset = (p: unknown, servedByStream = false): void => {
    const s = pathToString(p);
    if (!s) return;
    for (const rel of mapper.toRecordedRels(s)) {
      if (rel === ".") continue;
      if (!/\.[cm]?[jt]sx?$/i.test(rel) || servedByStream || mapper.callerIsRepoCode()) {
        sink.onAssetRead(rel);
      }
    }
  };

  const recordRepoWrite = (p: unknown): void => {
    if (!sink.onRepoWrite) return;
    const s = pathToString(p);
    if (!s) return;
    for (const rel of mapper.toRecordedRels(s)) {
      if (rel === ".") continue;
      sink.onRepoWrite(rel);
    }
  };

  const recordDirRecursive = (p: unknown, opts: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const rels = mapper.toRecordedRels(s);
    if (rels.size === 0) return;
    for (const rel of rels) sink.onDirRead(rel);
    const recursive = isRecord(opts) && opts["recursive"] === true;
    if (recursive) {
      try {
        const abs = mapper.toAbsolutePath(s);
        if (!abs) return;
        const stack = [abs];
        while (stack.length > 0) {
          const d = stack.pop();
          if (!d) continue;
          for (const ent of rawFs.readdirSync(d, { withFileTypes: true })) {
            if (ent.isDirectory() && ent.name !== "node_modules" && ent.name !== ".git") {
              const sub = NodePath.join(d, ent.name);
              const subRels = mapper.toRecordedRels(sub);
              for (const subRel of subRels) sink.onDirRead(subRel);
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
    const abs = mapper.toAbsolutePath(s);
    let isDir = false;
    let exists = false;
    if (abs) {
      try {
        isDir = rawFs.statSync(abs).isDirectory();
        exists = true;
      } catch {
        // non-existent path; treat as file stat probe
      }
    }
    for (const rel of mapper.toRecordedRels(s)) {
      if (rel === ".") continue;
      if (/\.[cm]?[jt]sx?$/i.test(rel) && !mapper.isDirectRepoCodeCaller()) continue;
      if (!isDir) sink.onAssetRead(rel);
      const parent = NodePath.dirname(rel).replaceAll("\\", "/");
      if ((!exists || isDir) && parent !== ".") sink.onDirRead(parent);
    }
  };

  const mutableFS: unknown = cjsRequire("node:fs");
  const mutableFSPromises: unknown = cjsRequire("node:fs/promises");

  if (isObject(mutableFS)) {
    for (const fnName of ["readFileSync", "readFile", "createReadStream", "openSync", "open"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        // Module loaders never stream, so a script streamed during a request is a static file
        // served by `sirv`, `send`, or similar even with no repo frame on the stack.
        recordAsset(p, fnName === "createReadStream" && sink.isRequestContextActive?.() === true);
        return orig(p, ...rest);
      });
    }
    if (sink.onRepoWrite) {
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
      patchMethod(
        mutableFS,
        fnName,
        (orig) =>
          (p, ...rest) => {
            recordStat(p);
            return orig(p, ...rest);
          },
        (patched, origTarget) => {
          const origNative: unknown = Reflect.get(origTarget, "native");
          if (typeof origNative === "function") {
            Reflect.set(patched, "native", function patchedNative(p: unknown, ...rest: unknown[]) {
              recordStat(p);
              return Reflect.apply(origNative, origTarget, [p, ...rest]);
            });
          }
        },
      );
    }
  }

  if (isObject(mutableFSPromises)) {
    for (const fnName of ["readFile", "open"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, ...rest) => {
        recordAsset(p);
        return orig(p, ...rest);
      });
    }
    if (sink.onRepoWrite) {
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
}

const ESBUILD_REAL_BINARY_RE =
  /(?:^|\/)node_modules\/(?:@esbuild\/[^/]+\/|esbuild\/)(?:.+\/)?esbuild(?:\.exe)?$/;
const ESBUILD_CALLER_RE = /(?:^|\/)node_modules\/esbuild\//;
const VITE_PKG_REALPATH_RE = /(?:^|\/)node_modules\/vite\//;

/**
 * Only exempt Vite's long-lived `esbuild --service=...` transform daemon
 * startup when:
 * (a) NO repo frame is anywhere on the call stack AND no active request/app ALS
 *     context is running,
 * (b) the executable's resolved realpath exists inside `node_modules/`
 *     (`esbuild` / `@esbuild/*`) outside repo source, AND
 * (c) spawn args include `--service=`.
 * Never exempts repo-initiated `esbuild.build()` calls or spoofed paths.
 */
function isViteEsbuildServiceSpawn(
  fnName: string,
  args: readonly unknown[],
  mapper: RepoPathMapper,
  sink: NodeIoHookSink,
  rawFs: RawFsSnapshot,
): boolean {
  if (fnName !== "spawn" && fnName !== "execFile") return false;
  if (sink.isRequestContextActive?.() === true) return false;
  const cmd = typeof args[0] === "string" ? args[0] : "";
  if (!cmd) return false;
  const argv = Array.isArray(args[1]) ? args[1] : [];
  const hasServiceFlag = argv.some((a) => typeof a === "string" && a.startsWith("--service="));
  if (!hasServiceFlag) return false;

  const cmdAbs = NodePath.resolve(cmd);
  if (!rawFs.existsSync(cmdAbs)) return false;
  const realCmd = mapper.realpathOrSelf(cmdAbs).replaceAll("\\", "/");
  if (!ESBUILD_REAL_BINARY_RE.test(realCmd)) return false;
  if (mapper.toRepoRel(realCmd) !== undefined) return false;

  const stack = new Error().stack ?? "";
  let firstUserFrameChecked = false;
  let firstFrameIsEsbuild = false;
  let sawViteFrame = false;

  for (const line of stack.split("\n").slice(2)) {
    if (
      line.includes("node-io-hooks.ts") ||
      line.includes("node-server-preload.ts") ||
      line.includes("node-test-preload.ts") ||
      line.includes("playwright-preload.ts") ||
      line.includes("node:internal") ||
      line.includes("node:child_process")
    ) {
      continue;
    }
    const framePath = extractFramePath(line);
    if (!framePath) continue;
    if (framePath.startsWith("node:") || framePath.startsWith("internal/")) continue;
    const absFrame = mapper.toAbsolutePath(framePath);
    if (!absFrame) continue;
    const realFrame = mapper.realpathOrSelf(absFrame);
    // (a) Any repo or Vite config frame anywhere on the call stack disqualifies the exemption!
    if (VITE_CONFIG_TEMP_FRAME_RE.test(absFrame) || VITE_CONFIG_TEMP_FRAME_RE.test(realFrame)) {
      return false;
    }
    const relRepo = mapper.relInsideRepo(realFrame);
    if (relRepo !== undefined && relRepo !== ".") return false;

    const normFrame = realFrame.replaceAll("\\", "/");
    if (!firstUserFrameChecked) {
      firstUserFrameChecked = true;
      firstFrameIsEsbuild = ESBUILD_CALLER_RE.test(normFrame);
      if (!firstFrameIsEsbuild) return false;
    }
    if (VITE_PKG_REALPATH_RE.test(normFrame)) {
      sawViteFrame = true;
    }
  }

  if (!firstFrameIsEsbuild) return false;
  if (sawViteFrame) return true;
  const entryScript = process.argv[1];
  if (entryScript) {
    const realEntry = mapper.realpathOrSelf(NodePath.resolve(entryScript)).replaceAll("\\", "/");
    if (VITE_PKG_REALPATH_RE.test(realEntry)) return true;
  }
  return false;
}

export function installProcessAndWorkerHooks(
  sink: NodeIoHookSink,
  mapper: RepoPathMapper,
  cjsRequire: NodeRequire,
  rawFs: RawFsSnapshot = captureRawFs(),
): void {
  const mutableChildProcess: unknown = cjsRequire("node:child_process");
  const mutableWorkerThreads: unknown = cjsRequire("node:worker_threads");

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
      patchMethod(
        mutableChildProcess,
        fnName,
        (orig) =>
          (...args) => {
            if (!isViteEsbuildServiceSpawn(fnName, args, mapper, sink, rawFs)) {
              sink.onSubprocess();
            }
            return orig(...args);
          },
        (patched, origTarget) => {
          wrapCustomPromisify(patched, origTarget, (origCustom, args) => {
            if (!isViteEsbuildServiceSpawn(fnName, args, mapper, sink, rawFs)) {
              sink.onSubprocess();
            }
            return origCustom(...args);
          });
        },
      );
    }
  }

  if (isObject(mutableWorkerThreads)) {
    const origWorker: unknown = Reflect.get(mutableWorkerThreads, "Worker");
    if (typeof origWorker === "function") {
      const wrappedWorker = new Proxy(origWorker, {
        construct(target, args, newTarget) {
          sink.onWorkerThread();
          const inst: unknown = Reflect.construct(target, args, newTarget);
          return isObject(inst) ? inst : {};
        },
      });
      Reflect.set(mutableWorkerThreads, "Worker", wrappedWorker);
    }
  }

  patchMethod(process, "dlopen", (orig) => (mod, filename, ...rest) => {
    const s = pathToString(filename);
    if (!s) {
      sink.onDlopen("unknown");
    } else if (mapper.isUnhookedDbNativeAddon(s)) {
      sink.onDlopen("unhooked-db");
    } else if (!mapper.isIgnoredNativeAddon(s)) {
      sink.onDlopen("unknown");
    }
    return orig(mod, filename, ...rest);
  });
}

export function installEnvProxy(sink: NodeIoHookSink, rawEnv: NodeJS.ProcessEnv): void {
  let inInternalEnv = false;

  const handleEnvRead = (target: NodeJS.ProcessEnv, prop: string | symbol): void => {
    if (inInternalEnv || typeof prop !== "string" || isIgnoredNodeEnvKey(prop)) return;
    if (prop in Object.prototype) return;
    inInternalEnv = true;
    try {
      const val = Reflect.get(target, prop, target);
      sink.onEnvRead(prop, typeof val === "string" ? val : undefined);
    } finally {
      inInternalEnv = false;
    }
  };

  const envProxy = new Proxy(rawEnv, {
    get(target, prop, receiver) {
      handleEnvRead(target, prop);
      return Reflect.get(target, prop, receiver);
    },
    has(target, prop) {
      handleEnvRead(target, prop);
      return Reflect.has(target, prop);
    },
    set(target, prop, value) {
      if (!inInternalEnv && typeof prop === "string" && sink.onEnvWrite) {
        inInternalEnv = true;
        try {
          sink.onEnvWrite(prop, String(value));
        } finally {
          inInternalEnv = false;
        }
      }
      return Reflect.set(target, prop, value);
    },
    deleteProperty(target, prop) {
      if (!inInternalEnv && typeof prop === "string" && sink.onEnvDelete) {
        sink.onEnvDelete(prop);
      }
      return Reflect.deleteProperty(target, prop);
    },
    ownKeys(target) {
      if (!inInternalEnv) {
        inInternalEnv = true;
        try {
          sink.onFullEnvRead();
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
}
