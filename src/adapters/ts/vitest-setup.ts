/**
 * Vitest setupFile hook using V8 Profiler.startPreciseCoverage + Node IO/env/process/net hooks.
 *
 * Activated immediately at setup load (before test module evaluation) when SFCI_VITEST_SHARD_DIR
 * is set. Patches node:fs, node:fs/promises, node:child_process, node:net + syncBuiltinESMExports(),
 * walks full describe() ancestor chains, merges between-test / nested beforeAll coverage, and
 * records static transitive JS/TS imports into modules.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeInspector from "node:inspector/promises";
import * as NodeModule from "node:module";
import * as NodeNet from "node:net";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach } from "vitest";
import { isSecretEnvKey } from "../../domain/selector.ts";
import { ENV_KEYS_SENTINEL } from "../shared/crypto.ts";

const cjsRequire = NodeModule.createRequire(import.meta.url);
const SFCI_ROOT = NodePath.resolve(
  NodePath.dirname(NodeURL.fileURLToPath(import.meta.url)),
  "../../..",
);
const SFCI_NODE_MODULES = NodePath.join(SFCI_ROOT, "node_modules").replaceAll("\\", "/");
// Toolchain addons, matched as exact package directories inside node_modules (including pnpm's
// node_modules/.pnpm/<id>/node_modules/<pkg>/ layout), never as substrings of a repo path.
const IGNORED_NATIVE_ADDON_RE =
  /\/node_modules\/(?:@oxc-[^/]+|oxc-parser|oxc-transform|fsevents|esbuild|@esbuild\/[^/]+|rollup|@rollup\/[^/]+|lightningcss|@lightningcss\/[^/]+)\//;

interface RawFsOps {
  existsSync: typeof NodeFS.existsSync;
  statSync: typeof NodeFS.statSync;
  readFileSync: typeof NodeFS.readFileSync;
  realpathSync: typeof NodeFS.realpathSync;
}

interface ActiveTestState {
  taskKey: string;
  fileRel: string;
  startMs: number;
  modules: Set<string>;
  funcs: Set<string>;
  assets: Set<string>;
  dirs: Set<string>;
  env: Set<string>;
  unskippable: boolean;
}

interface RecordedShardTest {
  id: string;
  file: string;
  name: string;
  durationMs: number;
  modules: string[];
  functions: string[];
  assets: string[];
  envKeys: string[];
  dirReads: string[];
  unskippable: boolean;
  skipped?: boolean | undefined;
}

interface SuiteLike {
  name?: string | undefined;
  suite?: SuiteLike | undefined;
}

interface HookContext {
  task: {
    id?: string | undefined;
    name: string;
    suite?: SuiteLike | undefined;
    file?: { filepath: string; name: string } | undefined;
    result?: { state?: string | undefined } | undefined;
  };
}

/**
 * Process-wide recorder, installed once per worker. With `isolate: false` Vitest re-executes this
 * setup file for every test file in the same worker, and each execution binds hooks to it.
 */
interface VitestRuntime {
  enterFile: () => Promise<void>;
  beginTest: (ctx: HookContext) => Promise<void>;
  endTest: (ctx: HookContext) => Promise<void>;
  finishFile: () => Promise<void>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isVitestRuntime(value: unknown): value is VitestRuntime {
  return (
    isRecord(value) &&
    typeof value["enterFile"] === "function" &&
    typeof value["beginTest"] === "function" &&
    typeof value["endTest"] === "function" &&
    typeof value["finishFile"] === "function"
  );
}

function buildFullTestName(task: { name: string; suite?: SuiteLike | undefined }): string {
  const parts: string[] = [];
  let cur: SuiteLike | undefined = task.suite;
  while (cur) {
    if (cur.name) parts.unshift(cur.name);
    cur = cur.suite;
  }
  parts.push(task.name);
  return parts.join(" > ");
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

const JS_TS_EXTS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const IMPORT_RE =
  /(?:import|export)\s+(?:[^"'()]*?\s+from\s+)?["']([^"']+)["']|require\s*\(\s*["']([^"']+)["']\s*\)/g;

function stripJsonComments(text: string): string {
  let out = "";
  let inStr = false;
  let quote = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? "";
    const next = text[i + 1];
    if (inStr) {
      out += ch;
      if (ch === "\\" && next !== undefined) {
        out += next;
        i++;
      } else if (ch === quote) {
        inStr = false;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = true;
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i++;
      continue;
    }
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, "$1");
}

interface TsPathRule {
  pattern: string;
  targets: string[];
  baseDir: string;
}

interface LoadedTsPaths {
  baseUrlDir?: string | undefined;
  rules: TsPathRule[];
}

function resolveTsExtendsPath(fromFile: string, ext: string, fsOps: RawFsOps): string | undefined {
  const dir = NodePath.dirname(fromFile);
  if (ext.startsWith(".") || NodePath.isAbsolute(ext)) {
    const base = NodePath.resolve(dir, ext);
    if (fsOps.existsSync(base) && fsOps.statSync(base).isFile()) return base;
    if (fsOps.existsSync(`${base}.json`)) return `${base}.json`;
    const nested = NodePath.join(base, "tsconfig.json");
    if (fsOps.existsSync(nested)) return nested;
    return undefined;
  }
  let cur = dir;
  while (true) {
    const nm = NodePath.join(cur, "node_modules", ext);
    if (fsOps.existsSync(nm) && fsOps.statSync(nm).isFile()) return nm;
    if (fsOps.existsSync(`${nm}.json`)) return `${nm}.json`;
    const pkgTsconfig = NodePath.join(nm, "tsconfig.json");
    if (fsOps.existsSync(pkgTsconfig)) return pkgTsconfig;
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return undefined;
}

function loadTsPathsFromFile(filePath: string, seen: Set<string>, fsOps: RawFsOps): LoadedTsPaths {
  const abs = NodePath.resolve(filePath);
  if (seen.has(abs) || !fsOps.existsSync(abs)) return { rules: [] };
  seen.add(abs);
  try {
    const parsed: unknown = JSON.parse(stripJsonComments(fsOps.readFileSync(abs, "utf-8")));
    if (!isRecord(parsed)) return { rules: [] };
    let baseUrlDir: string | undefined;
    const rules: TsPathRule[] = [];
    const ext = parsed["extends"];
    const extList = typeof ext === "string" ? [ext] : Array.isArray(ext) ? ext : [];
    for (const item of extList) {
      if (typeof item !== "string") continue;
      const parentPath = resolveTsExtendsPath(abs, item, fsOps);
      if (!parentPath) continue;
      const parentLoaded = loadTsPathsFromFile(parentPath, seen, fsOps);
      if (parentLoaded.baseUrlDir) baseUrlDir = parentLoaded.baseUrlDir;
      rules.push(...parentLoaded.rules);
    }
    const co = parsed["compilerOptions"];
    if (isRecord(co)) {
      const cfgDir = NodePath.dirname(abs);
      if (typeof co["baseUrl"] === "string") {
        baseUrlDir = NodePath.resolve(cfgDir, co["baseUrl"]);
      }
      const pathsObj = co["paths"];
      if (isRecord(pathsObj)) {
        const ruleBase = baseUrlDir ?? cfgDir;
        const ownRules: TsPathRule[] = [];
        for (const [pattern, rawTargets] of Object.entries(pathsObj)) {
          if (!Array.isArray(rawTargets)) continue;
          const targets = rawTargets.filter((t): t is string => typeof t === "string");
          if (targets.length > 0) {
            ownRules.push({ pattern, targets, baseDir: ruleBase });
          }
        }
        // Child tsconfig paths take precedence over inherited paths
        rules.unshift(...ownRules);
      }
    }
    return { baseUrlDir, rules };
  } catch {
    return { rules: [] };
  }
}

function extractConditionalTargets(entry: unknown): string[] {
  if (typeof entry === "string") return [entry];
  if (Array.isArray(entry)) {
    const out: string[] = [];
    for (const item of entry) out.push(...extractConditionalTargets(item));
    return out;
  }
  if (isRecord(entry)) {
    const out: string[] = [];
    for (const key of ["import", "default", "node", "require", "types"]) {
      if (Object.hasOwn(entry, key)) {
        out.push(...extractConditionalTargets(entry[key]));
      }
    }
    for (const [key, val] of Object.entries(entry)) {
      if (!["import", "default", "node", "require", "types"].includes(key)) {
        out.push(...extractConditionalTargets(val));
      }
    }
    return out;
  }
  return [];
}

function computeStaticTransitiveImports(
  realGitRoot: string,
  startRel: string,
  fsOps: RawFsOps,
): { modules: Set<string>; assets: Set<string> } {
  const visited = new Set<string>();
  const assets = new Set<string>();
  const queue = [startRel];
  const tsconfigCache = new Map<string, LoadedTsPaths>();
  const pkgJsonCache = new Map<string, Record<string, unknown> | null>();

  const toCleanRel = (absFile: string): string | undefined => {
    let resolved = absFile;
    try {
      resolved = fsOps.realpathSync(absFile);
    } catch {
      // keep lexical path
    }
    const rel = NodePath.relative(realGitRoot, resolved).replaceAll("\\", "/");
    if (
      !rel ||
      rel.startsWith("..") ||
      rel.startsWith("node_modules/") ||
      rel.includes("/node_modules/") ||
      rel.startsWith(".git/") ||
      rel.startsWith(".sfci/")
    ) {
      return undefined;
    }
    return rel;
  };

  const tryFileCandidate = (rawTarget: string): string | undefined => {
    const candidates: string[] = [rawTarget];
    if (/\.[cm]?js$/i.test(rawTarget)) {
      candidates.push(rawTarget.replace(/\.js$/i, ".ts"), rawTarget.replace(/\.js$/i, ".tsx"));
      candidates.push(rawTarget.replace(/\.mjs$/i, ".mts"), rawTarget.replace(/\.cjs$/i, ".cts"));
    }
    for (const ext of JS_TS_EXTS) {
      candidates.push(`${rawTarget}${ext}`);
      candidates.push(NodePath.join(rawTarget, `index${ext}`));
    }
    for (const c of candidates) {
      if (fsOps.existsSync(c) && fsOps.statSync(c).isFile()) {
        const rel = toCleanRel(c);
        if (rel) return rel;
      }
    }
    return undefined;
  };

  const readPkgJson = (dir: string): Record<string, unknown> | null => {
    if (pkgJsonCache.has(dir)) return pkgJsonCache.get(dir) ?? null;
    const p = NodePath.join(dir, "package.json");
    if (!fsOps.existsSync(p) || !fsOps.statSync(p).isFile()) {
      pkgJsonCache.set(dir, null);
      return null;
    }
    try {
      const parsed: unknown = JSON.parse(fsOps.readFileSync(p, "utf-8"));
      const rec = isRecord(parsed) ? parsed : null;
      pkgJsonCache.set(dir, rec);
      return rec;
    } catch {
      pkgJsonCache.set(dir, null);
      return null;
    }
  };

  const findNearestTsPaths = (startDir: string): LoadedTsPaths => {
    let cur = startDir;
    while (true) {
      const cfg = NodePath.join(cur, "tsconfig.json");
      if (fsOps.existsSync(cfg) && fsOps.statSync(cfg).isFile()) {
        let cached = tsconfigCache.get(cfg);
        if (!cached) {
          cached = loadTsPathsFromFile(cfg, new Set(), fsOps);
          tsconfigCache.set(cfg, cached);
        }
        return cached;
      }
      if (cur === realGitRoot) break;
      const parent = NodePath.dirname(cur);
      if (parent === cur || !parent.startsWith(realGitRoot)) break;
      cur = parent;
    }
    return { rules: [] };
  };

  const resolvePackageImports = (baseDir: string, spec: string): string | undefined => {
    let cur = baseDir;
    while (true) {
      const pkg = readPkgJson(cur);
      if (pkg && isRecord(pkg["imports"])) {
        const importsMap = pkg["imports"];
        for (const [pattern, rawTarget] of Object.entries(importsMap)) {
          const starIdx = pattern.indexOf("*");
          let matched: string | undefined;
          if (starIdx === -1) {
            if (pattern === spec) matched = "";
          } else {
            const prefix = pattern.slice(0, starIdx);
            const suffix = pattern.slice(starIdx + 1);
            if (
              spec.startsWith(prefix) &&
              spec.endsWith(suffix) &&
              spec.length >= prefix.length + suffix.length
            ) {
              matched = spec.slice(prefix.length, spec.length - suffix.length);
            }
          }
          if (matched === undefined) continue;
          for (const target of extractConditionalTargets(rawTarget)) {
            if (!target.startsWith(".")) continue;
            const subst = starIdx === -1 ? target : target.replace("*", matched);
            const found = tryFileCandidate(NodePath.resolve(cur, subst));
            if (found) return found;
          }
        }
        return undefined;
      }
      if (cur === realGitRoot) break;
      const parent = NodePath.dirname(cur);
      if (parent === cur || !parent.startsWith(realGitRoot)) break;
      cur = parent;
    }
    return undefined;
  };

  const resolveTsAlias = (baseDir: string, spec: string): string | undefined => {
    const loaded = findNearestTsPaths(baseDir);
    for (const rule of loaded.rules) {
      const starIdx = rule.pattern.indexOf("*");
      let matched: string | undefined;
      if (starIdx === -1) {
        if (rule.pattern === spec) matched = "";
      } else {
        const prefix = rule.pattern.slice(0, starIdx);
        const suffix = rule.pattern.slice(starIdx + 1);
        if (
          spec.startsWith(prefix) &&
          spec.endsWith(suffix) &&
          spec.length >= prefix.length + suffix.length
        ) {
          matched = spec.slice(prefix.length, spec.length - suffix.length);
        }
      }
      if (matched === undefined) continue;
      for (const target of rule.targets) {
        const subst = starIdx === -1 ? target : target.replace("*", matched);
        const found = tryFileCandidate(NodePath.resolve(rule.baseDir, subst));
        if (found) return found;
      }
    }
    if (loaded.baseUrlDir) {
      const found = tryFileCandidate(NodePath.resolve(loaded.baseUrlDir, spec));
      if (found) return found;
    }
    return undefined;
  };

  const resolveWorkspacePackage = (baseDir: string, spec: string): string | undefined => {
    const parts = spec.split("/");
    let pkgName: string;
    let subpath: string;
    if (spec.startsWith("@")) {
      if (parts.length < 2) return undefined;
      pkgName = `${parts[0]}/${parts[1]}`;
      subpath = parts.slice(2).join("/");
    } else {
      pkgName = parts[0] ?? "";
      subpath = parts.slice(1).join("/");
    }
    if (!pkgName) return undefined;
    let cur = baseDir;
    while (true) {
      const nmPkg = NodePath.join(cur, "node_modules", pkgName);
      if (fsOps.existsSync(nmPkg)) {
        try {
          const realPkg = fsOps.realpathSync(nmPkg);
          const relPkg = NodePath.relative(realGitRoot, realPkg).replaceAll("\\", "/");
          if (
            relPkg &&
            !relPkg.startsWith("..") &&
            !relPkg.startsWith("node_modules/") &&
            !relPkg.includes("/node_modules/")
          ) {
            if (subpath) {
              const direct = tryFileCandidate(NodePath.join(realPkg, subpath));
              if (direct) return direct;
            }
            const pkgJson = readPkgJson(realPkg);
            if (pkgJson) {
              const exportsField = pkgJson["exports"];
              const exportKey = subpath ? `./${subpath}` : ".";
              if (isRecord(exportsField) && Object.hasOwn(exportsField, exportKey)) {
                for (const target of extractConditionalTargets(exportsField[exportKey])) {
                  const found = tryFileCandidate(NodePath.resolve(realPkg, target));
                  if (found) return found;
                }
              } else if (!subpath && typeof exportsField === "string") {
                const found = tryFileCandidate(NodePath.resolve(realPkg, exportsField));
                if (found) return found;
              }
              if (!subpath) {
                for (const field of ["module", "main"]) {
                  const entry = pkgJson[field];
                  if (typeof entry === "string") {
                    const found = tryFileCandidate(NodePath.resolve(realPkg, entry));
                    if (found) return found;
                  }
                }
              }
            }
            if (!subpath) {
              const idx = tryFileCandidate(NodePath.join(realPkg, "index"));
              if (idx) return idx;
            }
          }
        } catch {
          // ignore realpath errors
        }
        return undefined;
      }
      if (cur === realGitRoot) break;
      const parent = NodePath.dirname(cur);
      if (parent === cur || !parent.startsWith(realGitRoot)) break;
      cur = parent;
    }
    return undefined;
  };

  const resolveSpec = (fromRel: string, spec: string): string | undefined => {
    const baseDir = NodePath.dirname(NodePath.join(realGitRoot, fromRel));
    if (spec.startsWith(".")) {
      return tryFileCandidate(NodePath.resolve(baseDir, spec));
    }
    if (spec.startsWith("#")) {
      return resolvePackageImports(baseDir, spec);
    }
    if (spec.startsWith("node:")) return undefined;
    return resolveTsAlias(baseDir, spec) ?? resolveWorkspacePackage(baseDir, spec);
  };

  while (queue.length > 0) {
    const rel = queue.pop();
    if (!rel || visited.has(rel)) continue;
    if (!/\.[cm]?[jt]sx?$/i.test(rel)) {
      assets.add(rel);
      continue;
    }
    visited.add(rel);
    const full = NodePath.join(realGitRoot, rel);
    if (!fsOps.existsSync(full) || !fsOps.statSync(full).isFile()) continue;
    let src = "";
    try {
      src = fsOps.readFileSync(full, "utf-8");
    } catch {
      continue;
    }
    for (const m of src.matchAll(IMPORT_RE)) {
      const spec = m[1] ?? m[2];
      if (!spec) continue;
      const target = resolveSpec(rel, spec);
      if (target && !visited.has(target)) queue.push(target);
    }
  }

  visited.delete(startRel);
  return { modules: visited, assets };
}

const IGNORED_VITEST_ENV_KEYS = new Set([
  "FORCE_COLOR",
  "NO_COLOR",
  "COLORTERM",
  "TERM",
  "DEBUG",
  "NODE_V8_COVERAGE",
  "NODE_CLUSTER_SCHED_POLICY",
  "WATCH_REPORT_DEPENDENCIES",
  "VITEST",
  "VITEST_WORKER_ID",
  "VITEST_POOL_ID",
  "SFCI_HMAC_KEY",
  "SFCI_GIT_ROOT",
  "SFCI_REPO_ROOT",
  "SFCI_VITEST_SHARD_DIR",
  "SFCI_DISABLE_STRACE",
  "SFCI_DEFAULT_BRANCH",
]);

function isIgnoredEnvProp(prop: string): boolean {
  return (
    IGNORED_VITEST_ENV_KEYS.has(prop) ||
    prop.startsWith("SFCI_INPUT_") ||
    prop.startsWith("SFCI_VITEST_") ||
    prop.startsWith("VITEST_")
  );
}

interface SelectSpec {
  selectedIds: Set<string>;
  fullFiles: Set<string>;
}

const selectSpecPath = process.env["SFCI_VITEST_SELECT_FILE"];
const matchedOutDir = process.env["SFCI_VITEST_MATCHED_DIR"];

function loadSelectSpec(readFn: typeof NodeFS.readFileSync): SelectSpec | undefined {
  if (!selectSpecPath) return undefined;
  try {
    const raw: unknown = JSON.parse(readFn(selectSpecPath, "utf-8"));
    if (!isRecord(raw)) return undefined;
    const selRaw = Array.isArray(raw["selectedIds"]) ? raw["selectedIds"] : [];
    const fullRaw = Array.isArray(raw["fullFiles"]) ? raw["fullFiles"] : [];
    return {
      selectedIds: new Set(selRaw.filter((v): v is string => typeof v === "string")),
      fullFiles: new Set(fullRaw.filter((v): v is string => typeof v === "string")),
    };
  } catch {
    return undefined;
  }
}

const activeSelectSpec = loadSelectSpec(NodeFS.readFileSync);

function isSelectedByFilter(testFileRel: string, id: string): boolean {
  if (!activeSelectSpec) return true;
  if (activeSelectSpec.fullFiles.has(testFileRel)) return true;
  return activeSelectSpec.selectedIds.has(id);
}

function toSelectRepoRel(rawPath: string, realRoot: string): string | undefined {
  let abs = NodePath.resolve(rawPath);
  try {
    if (NodeFS.existsSync(abs)) abs = NodeFS.realpathSync(abs);
  } catch {
    // keep lexical path
  }
  const rel = NodePath.relative(realRoot, abs).replaceAll("\\", "/");
  if (!rel || rel.startsWith("..") || NodePath.isAbsolute(rel)) return undefined;
  return rel;
}

function registerSelectFilterHook(): void {
  if (!activeSelectSpec) return;
  let realRoot = gitRoot;
  try {
    if (NodeFS.existsSync(gitRoot)) realRoot = NodeFS.realpathSync(gitRoot);
  } catch {
    // keep lexical gitRoot
  }
  const origWriteFileSync = NodeFS.writeFileSync;
  const origMkdirSync = NodeFS.mkdirSync;

  // Vitest 4/5 parses `beforeAll`'s first parameter as a destructured fixture object and passes
  // the internal Suite task as the 2nd argument, whereas Vitest 3 passes the Suite as the 1st
  // argument. Using `function ({}, secondArg)` satisfies Vitest 4/5's fixture parser while keeping
  // `arguments[0]` accessible on Vitest 3.
  const applySelectFilter = (suiteArg: unknown): void => {
    if (!isRecord(suiteArg)) return;
    const rawTasks = suiteArg["tasks"];
    if (!Array.isArray(rawTasks)) return;

    const suiteFile = isRecord(suiteArg["file"]) ? suiteArg["file"] : undefined;
    const suiteFilePath =
      typeof suiteArg["filepath"] === "string"
        ? suiteArg["filepath"]
        : typeof suiteFile?.["filepath"] === "string"
          ? suiteFile["filepath"]
          : undefined;
    const defaultFileRel = suiteFilePath ? toSelectRepoRel(suiteFilePath, realRoot) : undefined;

    const matchedRun: string[] = [];
    const matchedPreSkipped: string[] = [];

    const walkTasks = (tasks: readonly unknown[]): void => {
      for (const task of tasks) {
        if (!isRecord(task)) continue;
        const type = task["type"];
        if (type === "suite" && Array.isArray(task["tasks"])) {
          walkTasks(task["tasks"]);
          continue;
        }
        if (type !== "test") continue;
        const taskFile = isRecord(task["file"]) ? task["file"] : undefined;
        const taskFilePath =
          typeof taskFile?.["filepath"] === "string" ? taskFile["filepath"] : suiteFilePath;
        const fileRel =
          (taskFilePath ? toSelectRepoRel(taskFilePath, realRoot) : undefined) ??
          defaultFileRel ??
          "";
        const taskName = typeof task["name"] === "string" ? task["name"] : "";
        const taskSuite = isRecord(task["suite"]) ? task["suite"] : undefined;
        const suiteParts: string[] = [];
        let cur: Record<string, unknown> | undefined = taskSuite;
        while (cur) {
          if (typeof cur["name"] === "string" && cur["name"].length > 0) {
            suiteParts.unshift(cur["name"]);
          }
          cur = isRecord(cur["suite"]) ? cur["suite"] : undefined;
        }
        suiteParts.push(taskName);
        const fullName = suiteParts.join(" > ");
        const id = `${fileRel}::${fullName}`;
        const mode = typeof task["mode"] === "string" ? task["mode"] : "run";

        if (activeSelectSpec.fullFiles.has(fileRel)) {
          if (mode === "run") matchedRun.push(id);
          else matchedPreSkipped.push(id);
          continue;
        }

        if (activeSelectSpec.selectedIds.has(id)) {
          if (mode === "run") matchedRun.push(id);
          else matchedPreSkipped.push(id);
        } else if (mode === "run") {
          Reflect.set(task, "mode", "skip");
        }
      }
    };

    walkTasks(rawTasks);

    if (matchedOutDir) {
      try {
        origMkdirSync(matchedOutDir, { recursive: true });
        const outPath = NodePath.join(
          matchedOutDir,
          `matched-${process.pid}-${NodeCrypto.randomBytes(4).toString("hex")}.json`,
        );
        origWriteFileSync(
          outPath,
          JSON.stringify({
            fileRel: defaultFileRel ?? "",
            matchedRun,
            matchedPreSkipped,
          }),
          "utf-8",
        );
      } catch {
        // ignore matched write error; runner will fail open on missing verification
      }
    }
  };

  // Vitest 3 passes the Suite task as the 1st argument; Vitest 4/5 inspects `fn.toString()` for an
  // object-destructured 1st parameter and passes the Suite task as the 2nd argument.
  const compatHook = (firstArg: unknown, secondArg?: unknown): void => {
    const suiteArg =
      isRecord(secondArg) && Array.isArray(secondArg["tasks"]) ? secondArg : firstArg;
    applySelectFilter(suiteArg);
  };
  Object.defineProperty(compatHook, "toString", { value: () => "({}, suiteArg) => {}" });
  beforeAll(compatHook);
}

const SFCI_VITEST_RUNTIME_KEY = Symbol.for("sfci.vitest.runtime");
const shardDir = process.env["SFCI_VITEST_SHARD_DIR"];
const gitRoot = NodePath.resolve(
  process.env["SFCI_GIT_ROOT"] || process.env["SFCI_REPO_ROOT"] || process.cwd(),
);

function installVitestRuntime(shardDir: string): VitestRuntime {
  const origExistsSync = NodeFS.existsSync;
  const origStatSync = NodeFS.statSync;
  const origReadFileSync = NodeFS.readFileSync;
  const origRealpathSync = NodeFS.realpathSync;
  const origReaddirSync = NodeFS.readdirSync;
  const rawFsOps: RawFsOps = {
    existsSync: origExistsSync,
    statSync: origStatSync,
    readFileSync: origReadFileSync,
    realpathSync: origRealpathSync,
  };

  let realGitRoot = gitRoot;
  try {
    if (origExistsSync(gitRoot)) realGitRoot = origRealpathSync(gitRoot);
  } catch {
    // keep lexical gitRoot
  }

  let nonIsolatedMode = process.env["SFCI_VITEST_ISOLATE"] === "false";
  const configMetaPath = NodePath.join(shardDir, "config-meta.json");
  if (!nonIsolatedMode && origExistsSync(configMetaPath)) {
    try {
      const metaRaw: unknown = JSON.parse(origReadFileSync(configMetaPath, "utf-8"));
      if (
        isRecord(metaRaw) &&
        (metaRaw["isolate"] === false || metaRaw["hasNonIsolatedProject"] === true)
      ) {
        nonIsolatedMode = true;
      }
    } catch {
      // ignore malformed config meta
    }
  }

  const session = new NodeInspector.Session();
  // Records of the current test file (one shard file per batch)
  let recorded: RecordedShardTest[] = [];
  const transitiveCache = new Map<string, { modules: Set<string>; assets: Set<string> }>();

  // Track file-lifecycle (import-time, user setupFiles, beforeAll, afterAll) vs active tests
  const activeTests = new Map<string, ActiveTestState>();
  const testContextStorage = new AsyncLocalStorage<ActiveTestState>();

  const fileLifecycleModules = new Set<string>();
  const fileLifecycleFuncs = new Set<string>();
  const fileLifecycleAssets = new Set<string>();
  const fileLifecycleDirs = new Set<string>();
  const fileLifecycleEnv = new Set<string>();
  let fileLifecycleUnskippable = false;
  let lastTestFileRel = "";

  // Everything finished tests touched in this worker. A non-isolated worker shares its module
  // cache and globals across files, so later files inherit it.
  const accum = {
    modules: new Set<string>(),
    funcs: new Set<string>(),
    assets: new Set<string>(),
    dirs: new Set<string>(),
    env: new Set<string>(),
    unskippable: false,
  };

  const getTargetStates = (): ActiveTestState[] => {
    if (activeTests.size === 0) return [];
    if (activeTests.size === 1) {
      const store = testContextStorage.getStore();
      if (store && activeTests.has(store.taskKey)) return [store];
      return [...activeTests.values()];
    }
    // Concurrent overlap: attribute to EVERY overlapping active test
    return [...activeTests.values()];
  };

  const markUnskippable = (): void => {
    const targets = getTargetStates();
    if (targets.length === 0) {
      fileLifecycleUnskippable = true;
    } else {
      for (const s of targets) s.unskippable = true;
    }
  };

  const addAsset = (rel: string): void => {
    const targets = getTargetStates();
    if (targets.length === 0) {
      fileLifecycleAssets.add(rel);
    } else {
      for (const s of targets) s.assets.add(rel);
    }
  };

  const addDir = (rel: string): void => {
    const targets = getTargetStates();
    if (targets.length === 0) {
      fileLifecycleDirs.add(rel);
    } else {
      for (const s of targets) s.dirs.add(rel);
    }
  };

  const addEnv = (key: string): void => {
    const targets = getTargetStates();
    if (targets.length === 0) {
      fileLifecycleEnv.add(key);
    } else {
      for (const s of targets) s.env.add(key);
    }
  };

  const realpathOrSelf = (p: string): string => {
    try {
      if (origExistsSync(p)) return origRealpathSync(p);
    } catch {
      // keep lexical path
    }
    return p;
  };
  const realSfciNodeModules = realpathOrSelf(SFCI_NODE_MODULES).replaceAll("\\", "/");

  const isIgnoredNativeAddon = (rawPath: string): boolean => {
    // Judge the real file, so a workspace package linked into node_modules is never exempt
    const norm = realpathOrSelf(NodePath.resolve(rawPath)).replaceAll("\\", "/");
    return (
      norm.startsWith(`${SFCI_NODE_MODULES}/`) ||
      norm.startsWith(`${realSfciNodeModules}/`) ||
      IGNORED_NATIVE_ADDON_RE.test(norm)
    );
  };

  const toAbsolutePath = (rawPath: string): string | undefined => {
    if (!rawPath.startsWith("file://")) return NodePath.resolve(rawPath);
    try {
      return NodePath.resolve(NodeURL.fileURLToPath(rawPath));
    } catch {
      return undefined;
    }
  };

  const relInsideRepo = (abs: string): string | undefined => {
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

  /** Repo path with symlinks resolved, so linked workspace packages map to their sources. */
  const toRepoRel = (rawPath: string): string | undefined => {
    const abs = toAbsolutePath(rawPath);
    return abs === undefined ? undefined : relInsideRepo(realpathOrSelf(abs));
  };

  /** Repo path exactly as the test named it, so replacing a symlink itself is seen. */
  const toLogicalRepoRel = (rawPath: string): string | undefined => {
    const abs = toAbsolutePath(rawPath);
    const rel = abs === undefined ? undefined : relInsideRepo(abs);
    // A linked install directory is not a repo asset
    return rel === "node_modules" || rel?.endsWith("/node_modules") ? undefined : rel;
  };

  const toRecordedRels = (rawPath: string): Set<string> => {
    const rels = new Set<string>();
    for (const rel of [toLogicalRepoRel(rawPath), toRepoRel(rawPath)]) {
      if (rel) rels.add(rel);
    }
    return rels;
  };

  const pathToString = (p: unknown): string | undefined => {
    if (typeof p === "string") return p;
    if (p instanceof URL) return p.href;
    if (Buffer.isBuffer(p)) return p.toString("utf-8");
    return undefined;
  };

  const gitRootUrl = NodeURL.pathToFileURL(realGitRoot).href;

  const callerIsRepoCode = (): boolean => {
    const stack = new Error().stack ?? "";
    for (const line of stack.split("\n").slice(2, 16)) {
      if (
        line.includes("node_modules") ||
        line.includes("vitest-setup.ts") ||
        line.includes("node:internal")
      ) {
        continue;
      }
      if (line.includes(gitRoot) || line.includes(gitRootUrl)) {
        return true;
      }
    }
    return false;
  };

  const extractFramePath = (line: string): string | undefined => {
    const trimmed = line.trim();
    const evalMatch = /\(eval at [^(]*\((.+?):\d+:\d+\)/.exec(trimmed);
    if (evalMatch?.[1]) return evalMatch[1];
    const parenMatch = /\((.+?):\d+:\d+\)$/.exec(trimmed);
    if (parenMatch?.[1]) return parenMatch[1];
    const bareMatch = /^at\s+(.+?):\d+:\d+$/.exec(trimmed);
    if (bareMatch?.[1]) return bareMatch[1];
    return undefined;
  };

  const isDirectRepoCodeCaller = (): boolean => {
    const stack = new Error().stack ?? "";
    for (const line of stack.split("\n").slice(2, 25)) {
      if (line.includes("vitest-setup.ts")) continue;
      if (
        /^\s*at\s+(?:(?:Object|Reflect|JSON|Function)\.[A-Za-z0-9_$]+|new\s+Promise)\s+\(<anonymous>\)$/.test(
          line,
        )
      ) {
        continue;
      }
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

  const recordAsset = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    for (const rel of toRecordedRels(s)) {
      if (rel === ".") continue;
      if (!/\.[cm]?[jt]sx?$/i.test(rel) || callerIsRepoCode()) addAsset(rel);
    }
  };

  const recordDirRecursive = (p: unknown, opts: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const rels = toRecordedRels(s);
    if (rels.size === 0) return;
    for (const rel of rels) addDir(rel);
    const recursive = isRecord(opts) && opts["recursive"] === true;
    if (recursive) {
      try {
        const abs = NodePath.resolve(s.startsWith("file://") ? NodeURL.fileURLToPath(s) : s);
        const stack = [abs];
        while (stack.length > 0) {
          const d = stack.pop();
          if (!d) continue;
          for (const ent of origReaddirSync(d, { withFileTypes: true })) {
            if (ent.isDirectory() && ent.name !== "node_modules" && ent.name !== ".git") {
              const sub = NodePath.join(d, ent.name);
              const subRels = toRecordedRels(sub);
              for (const subRel of subRels) addDir(subRel);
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
      const targetDir =
        origExistsSync(dirCandidate) && origStatSync(dirCandidate).isDirectory()
          ? dirCandidate
          : NodePath.dirname(dirCandidate);
      recordDirRecursive(targetDir, { recursive: true });
    }
  };

  const recordStatOrExists = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    for (const rel of toRecordedRels(s)) {
      if (rel === ".") continue;
      if (/\.[cm]?[jt]sx?$/i.test(rel) && !isDirectRepoCodeCaller()) continue;
      addAsset(rel);
      const parent = NodePath.dirname(rel).replaceAll("\\", "/");
      if (parent !== ".") addDir(parent);
    }
  };

  const mutableFS: unknown = cjsRequire("node:fs");
  const mutableFSPromises: unknown = cjsRequire("node:fs/promises");
  const mutableChildProcess: unknown = cjsRequire("node:child_process");
  const mutableWorkerThreads: unknown = cjsRequire("node:worker_threads");

  if (isRecord(mutableFS)) {
    for (const fnName of ["readFileSync", "readFile", "createReadStream", "openSync", "open"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordAsset(p);
        return orig(p, ...rest);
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
        recordStatOrExists(p);
        return orig(p, ...rest);
      });
    }
  }

  if (isRecord(mutableFSPromises)) {
    for (const fnName of ["readFile", "open"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, ...rest) => {
        recordAsset(p);
        return orig(p, ...rest);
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
        recordStatOrExists(p);
        return orig(p, ...rest);
      });
    }
  }

  if (isRecord(mutableChildProcess)) {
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
        markUnskippable();
        return orig(...args);
      });
    }
  }

  if (isRecord(mutableWorkerThreads)) {
    const origWorker = Reflect.get(mutableWorkerThreads, "Worker");
    if (typeof origWorker === "function") {
      const wrappedWorker = new Proxy(origWorker, {
        construct(target, args, newTarget) {
          markUnskippable();
          return Reflect.construct(target, args, newTarget);
        },
      });
      Reflect.set(mutableWorkerThreads, "Worker", wrappedWorker);
    }
  }

  patchProtoMethod(
    NodeNet.Socket.prototype,
    "connect",
    (orig) =>
      function patchedConnect(this: unknown, ...args: unknown[]) {
        markUnskippable();
        return orig.apply(this, args);
      },
  );

  patchMethod(process, "dlopen", (orig) => (mod, filename, ...rest) => {
    const s = pathToString(filename);
    if (!s || !isIgnoredNativeAddon(s)) {
      markUnskippable();
    }
    return orig(mod, filename, ...rest);
  });

  NodeModule.syncBuiltinESMExports();

  // Track process.env reads via a Proxy installed as a writable data descriptor
  const rawEnv = process.env;
  const envProxy = new Proxy(rawEnv, {
    get(target, prop, receiver) {
      if (typeof prop === "string" && !isIgnoredEnvProp(prop)) {
        if (isSecretEnvKey(prop)) {
          markUnskippable();
        } else {
          addEnv(prop);
        }
      }
      return Reflect.get(target, prop, receiver);
    },
    set(target, prop, value) {
      return Reflect.set(target, prop, value);
    },
    deleteProperty(target, prop) {
      return Reflect.deleteProperty(target, prop);
    },
    has(target, prop) {
      if (typeof prop === "string" && !isIgnoredEnvProp(prop)) {
        if (isSecretEnvKey(prop)) markUnskippable();
        else addEnv(prop);
      }
      return Reflect.has(target, prop);
    },
    ownKeys(target) {
      if (activeTests.size > 0 || callerIsRepoCode()) {
        addEnv(ENV_KEYS_SENTINEL);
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

  let profilerReady: Promise<void> | undefined;
  const startProfiler = (): Promise<void> => {
    profilerReady ??= (async () => {
      session.connect();
      await session.post("Profiler.enable");
      await session.post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
    })();
    return profilerReady;
  };

  const extractCoverage = async (
    testFileRel: string,
  ): Promise<{ modules: Set<string>; funcs: Set<string> }> => {
    const raw: unknown = await session.post("Profiler.takePreciseCoverage");
    const modules = new Set<string>();
    const funcs = new Set<string>();
    if (!isRecord(raw) || !Array.isArray(raw["result"])) return { modules, funcs };

    for (const script of raw["result"]) {
      if (!isRecord(script) || typeof script["url"] !== "string" || !script["url"]) continue;
      const cleanUrl = script["url"].split("?")[0] ?? "";
      const rel = toRepoRel(cleanUrl);
      if (!rel || rel === testFileRel || !/\.[cm]?[jt]sx?$/i.test(rel)) continue;
      const fns = Array.isArray(script["functions"]) ? script["functions"] : [];
      let scriptEnd = 0;
      const firstFn = fns[0];
      if (isRecord(firstFn) && Array.isArray(firstFn["ranges"])) {
        for (const r of firstFn["ranges"]) {
          if (isRecord(r) && typeof r["endOffset"] === "number" && r["endOffset"] > scriptEnd) {
            scriptEnd = r["endOffset"];
          }
        }
      }
      let touched = false;
      for (let idx = 0; idx < fns.length; idx++) {
        const fn = fns[idx];
        if (!isRecord(fn) || !Array.isArray(fn["ranges"])) continue;
        const executed = fn["ranges"].some(
          (r) => isRecord(r) && typeof r["count"] === "number" && r["count"] > 0,
        );
        if (!executed) continue;
        touched = true;
        const fnName = typeof fn["functionName"] === "string" ? fn["functionName"] : "";
        if (fnName) {
          funcs.add(`${rel}::${fnName}`);
        } else if (idx > 0) {
          // Skip Vite SSR's outer module factory wrapper (covers nearly the entire script)
          const r0 = fn["ranges"][0];
          const start =
            isRecord(r0) && typeof r0["startOffset"] === "number" ? r0["startOffset"] : 0;
          const end = isRecord(r0) && typeof r0["endOffset"] === "number" ? r0["endOffset"] : 0;
          const isModuleWrapper =
            idx === 1 && scriptEnd > 0 && start < 200 && end >= scriptEnd - 200;
          if (!isModuleWrapper) {
            // Non-top-level anonymous function (e.g. [Symbol()]() class method) -> unmapped sentinel
            funcs.add(`${rel}::<anonymous>`);
          }
        }
      }
      if (touched) modules.add(rel);
    }
    return { modules, funcs };
  };

  const getTaskKey = (
    task: { id?: string | undefined; name: string; suite?: SuiteLike | undefined },
    testFileRel: string,
  ): string => {
    if (typeof task.id === "string" && task.id.length > 0) return task.id;
    return `${testFileRel}::${buildFullTestName(task)}`;
  };

  const beginTest = async (ctx: HookContext): Promise<void> => {
    const testFileRel = ctx.task.file?.filepath
      ? (toRepoRel(ctx.task.file.filepath) ?? ctx.task.file.name)
      : "";
    if (testFileRel) lastTestFileRel = testFileRel;
    const taskKey = getTaskKey(ctx.task, testFileRel);
    // Setup can be registered twice for one file (e.g. a project with `extends: true`)
    if (activeTests.has(taskKey)) return;

    const cov = await extractCoverage(testFileRel);
    const state: ActiveTestState = {
      taskKey,
      fileRel: testFileRel,
      startMs: performance.now(),
      modules: new Set<string>(),
      funcs: new Set<string>(),
      assets: new Set<string>(),
      dirs: new Set<string>(),
      env: new Set<string>(),
      unskippable: false,
    };

    if (activeTests.size === 0) {
      // Capture import-time OR between-test (e.g. nested describe beforeAll) coverage
      for (const m of cov.modules) fileLifecycleModules.add(m);
      for (const f of cov.funcs) fileLifecycleFuncs.add(f);
    } else {
      // Concurrent overlap: attribute taken coverage delta to all active tests + starting test
      for (const active of activeTests.values()) {
        for (const m of cov.modules) active.modules.add(m);
        for (const f of cov.funcs) active.funcs.add(f);
      }
      for (const m of cov.modules) state.modules.add(m);
      for (const f of cov.funcs) state.funcs.add(f);
    }

    activeTests.set(taskKey, state);
    testContextStorage.enterWith(state);
  };

  const endTest = async (ctx: HookContext): Promise<void> => {
    const testFileRel = ctx.task.file?.filepath
      ? (toRepoRel(ctx.task.file.filepath) ?? ctx.task.file.name)
      : "";
    if (testFileRel) lastTestFileRel = testFileRel;
    const taskKey = getTaskKey(ctx.task, testFileRel);
    const activeState = activeTests.get(taskKey);
    // Already finished by a duplicate hook. Keyed on activity, not on recorded IDs, so every
    // `repeats` iteration still contributes its own dependencies.
    if (!activeState) return;
    const cov = await extractCoverage(testFileRel);

    if (activeTests.size > 1) {
      // Concurrent overlap: attribute coverage delta to EVERY active test (including finishing one)
      for (const active of activeTests.values()) {
        for (const m of cov.modules) active.modules.add(m);
        for (const f of cov.funcs) active.funcs.add(f);
      }
    } else {
      for (const m of cov.modules) activeState.modules.add(m);
      for (const f of cov.funcs) activeState.funcs.add(f);
    }

    activeTests.delete(taskKey);
    const durationMs = Math.round((performance.now() - activeState.startMs) * 100) / 100;

    // Record passed and explicitly skipped tests; never record failed tests
    // and never overwrite edges for tests that sfci itself skipped in select mode.
    const state = ctx.task.result?.state;
    if (state !== "pass" && state !== "skip") return;

    const fullName = buildFullTestName(ctx.task);
    const id = `${testFileRel}::${fullName}`;
    if (activeSelectSpec && !isSelectedByFilter(testFileRel, id)) return;
    if (activeSelectSpec && state !== "pass") return;

    let staticDeps = transitiveCache.get(testFileRel);
    if (!staticDeps) {
      staticDeps = computeStaticTransitiveImports(realGitRoot, testFileRel, rawFsOps);
      transitiveCache.set(testFileRel, staticDeps);
    }

    const modules = new Set([...staticDeps.modules, ...activeState.modules]);
    modules.delete(testFileRel);
    const assets = new Set([...staticDeps.assets, ...activeState.assets]);

    for (const m of modules) accum.modules.add(m);
    for (const f of activeState.funcs) accum.funcs.add(f);
    for (const a of assets) accum.assets.add(a);
    for (const d of activeState.dirs) accum.dirs.add(d);
    for (const e of activeState.env) accum.env.add(e);
    if (activeState.unskippable) accum.unskippable = true;

    recorded.push({
      id,
      file: testFileRel,
      name: fullName,
      durationMs,
      modules: [...modules].sort(),
      functions: [...activeState.funcs].sort(),
      assets: [...assets].sort(),
      envKeys: [...activeState.env].sort(),
      dirReads: [...activeState.dirs].sort(),
      unskippable: activeState.unskippable,
      ...(state === "skip" ? { skipped: true } : {}),
    });
  };

  let shardFilePath: string | undefined;

  const flushShard = (): void => {
    if (recorded.length === 0) return;
    const shared = nonIsolatedMode ? accum : undefined;
    for (const rec of recorded) {
      const modSet = new Set([
        ...rec.modules,
        ...fileLifecycleModules,
        ...(shared ? shared.modules : []),
      ]);
      modSet.delete(rec.file);
      rec.modules = [...modSet].sort();
      rec.functions = [
        ...new Set([...rec.functions, ...fileLifecycleFuncs, ...(shared ? shared.funcs : [])]),
      ].sort();
      rec.assets = [
        ...new Set([...rec.assets, ...fileLifecycleAssets, ...(shared ? shared.assets : [])]),
      ].sort();
      rec.envKeys = [
        ...new Set([...rec.envKeys, ...fileLifecycleEnv, ...(shared ? shared.env : [])]),
      ].sort();
      rec.dirReads = [
        ...new Set([...rec.dirReads, ...fileLifecycleDirs, ...(shared ? shared.dirs : [])]),
      ].sort();
      rec.unskippable =
        rec.unskippable || fileLifecycleUnskippable || (shared ? shared.unskippable : false);
    }
    NodeFS.mkdirSync(shardDir, { recursive: true });
    if (!shardFilePath) {
      shardFilePath = NodePath.join(
        shardDir,
        `shard-${process.pid}-${NodeCrypto.randomBytes(4).toString("hex")}.json`,
      );
    }
    NodeFS.writeFileSync(shardFilePath, JSON.stringify(recorded, null, 2), "utf-8");
  };

  let profilerStopped = false;
  let fileFinished = false;

  const enterFile = async (): Promise<void> => {
    if (fileFinished) {
      // A second test file in the same worker proves the worker is not isolated, even when only a
      // pool-level option said so. Close the previous file's batch, late IO included.
      nonIsolatedMode = true;
      flushShard();
      recorded = [];
      shardFilePath = undefined;
      fileFinished = false;
    }
    if (profilerStopped) {
      profilerStopped = false;
      profilerReady = undefined;
    }
    await startProfiler();
  };

  const finishFile = async (): Promise<void> => {
    if (fileFinished) return;
    fileFinished = true;
    activeTests.clear();
    try {
      const tailCov = await extractCoverage(lastTestFileRel);
      for (const m of tailCov.modules) fileLifecycleModules.add(m);
      for (const f of tailCov.funcs) fileLifecycleFuncs.add(f);
      if (!nonIsolatedMode) {
        profilerStopped = true;
        await session.post("Profiler.stopPreciseCoverage");
        await session.post("Profiler.disable");
        session.disconnect();
      }
    } catch {
      // ignore disconnect errors
    }
    flushShard();
  };

  process.on("exit", () => {
    try {
      flushShard();
    } catch {
      // ignore late flush errors on worker exit
    }
  });

  return { enterFile, beginTest, endTest, finishFile };
}

if (activeSelectSpec) {
  registerSelectFilterHook();
}

if (shardDir) {
  const installed: unknown = Reflect.get(globalThis, SFCI_VITEST_RUNTIME_KEY);
  const runtime = isVitestRuntime(installed) ? installed : installVitestRuntime(shardDir);
  Reflect.set(globalThis, SFCI_VITEST_RUNTIME_KEY, runtime);

  // Start V8 precise coverage before the test module is evaluated
  await runtime.enterFile();

  // Vitest collects hooks per test file, so register them on every execution of this setup file
  beforeEach((ctx) => runtime.beginTest(ctx));
  afterEach((ctx) => runtime.endTest(ctx));
  afterAll(() => runtime.finishFile());
}
