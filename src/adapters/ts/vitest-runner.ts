import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { mergeIncrementalGraph, propagateMergedSiblingEdges } from "../../domain/incremental.ts";
import { propagateNonStatelessSiblingEdges } from "../../domain/selector.ts";
import type {
  DependencyGraph,
  DiscoveredTest,
  FileHashes,
  SelectionReason,
  TestFileBodyHashes,
  TestRecord,
} from "../../domain/types.ts";
import {
  collectGlobalFileHashes,
  generateEnvHmacKey,
  hashDirListing,
  hashRawFile,
  hmacEnvValue,
  hmacKeyFingerprint,
  resolveEnvValueForHmac,
} from "../shared/crypto.ts";
import { JsonGraphStore } from "../store/json-store.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";
import { OxcAstHasher } from "./oxc-hasher.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const VITEST_SETUP = NodePath.join(THIS_DIR, "vitest-setup.ts");
const SFCI_ROOT = NodePath.resolve(THIS_DIR, "../../..");

const JS_GLOBAL_FILES = [
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "tsconfig.json",
  "vitest.config.ts",
  "vitest.config.mts",
  "vitest.config.js",
  "vitest.config.mjs",
  "vite.config.ts",
  "vite.config.mts",
  "vite.config.js",
  "vite.config.mjs",
];

const VITEST_TEST_FILE_RE = /\.(?:test|spec)\.[cm]?[jt]sx?$/i;
const SKIP_WALK_DIRS = new Set([
  "node_modules",
  ".git",
  ".sfci",
  ".next",
  ".turbo",
  ".venv",
  "venv",
]);
const ROOT_ONLY_SKIP_DIRS = new Set(["dist", "build", "coverage"]);

export interface VitestCommand {
  bin: string;
  prefix: string[];
}

export interface VitestRunResult {
  exitCode: number;
  executedCount: number;
  skippedCount: number;
  totalCount: number;
  failedCount: number;
  /** Freshly traced passing test records when executed with tracing enabled. */
  tracedRecords?: TestRecord[] | undefined;
  /** True when per-test filtering missed a selected test and failed open to whole files. */
  fellBackToFiles?: boolean | undefined;
}

export class VitestTestFailureError extends Error {
  readonly exitCode: number;
  readonly totalCount: number;
  readonly failedCount: number;

  constructor(message: string, exitCode: number, totalCount: number, failedCount: number) {
    super(message);
    this.name = "VitestTestFailureError";
    this.exitCode = exitCode;
    this.totalCount = totalCount;
    this.failedCount = failedCount;
  }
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

function resolveTsExtendsPath(fromFile: string, ext: string): string | undefined {
  const dir = NodePath.dirname(fromFile);
  if (ext.startsWith(".") || NodePath.isAbsolute(ext)) {
    const base = NodePath.resolve(dir, ext);
    if (NodeFS.existsSync(base) && NodeFS.statSync(base).isFile()) return base;
    if (NodeFS.existsSync(`${base}.json`)) return `${base}.json`;
    const nested = NodePath.join(base, "tsconfig.json");
    if (NodeFS.existsSync(nested)) return nested;
    return undefined;
  }
  let cur = dir;
  while (true) {
    const nm = NodePath.join(cur, "node_modules", ext);
    if (NodeFS.existsSync(nm) && NodeFS.statSync(nm).isFile()) return nm;
    if (NodeFS.existsSync(`${nm}.json`)) return `${nm}.json`;
    const pkgTsconfig = NodePath.join(nm, "tsconfig.json");
    if (NodeFS.existsSync(pkgTsconfig)) return pkgTsconfig;
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return undefined;
}

function loadTsPathsFromFile(filePath: string, seen: Set<string>): LoadedTsPaths {
  const abs = NodePath.resolve(filePath);
  if (seen.has(abs) || !NodeFS.existsSync(abs)) return { rules: [] };
  seen.add(abs);
  try {
    const parsed: unknown = JSON.parse(stripJsonComments(NodeFS.readFileSync(abs, "utf-8")));
    if (!isRecord(parsed)) return { rules: [] };
    let baseUrlDir: string | undefined;
    const rules: TsPathRule[] = [];
    const ext = parsed["extends"];
    const extList = typeof ext === "string" ? [ext] : Array.isArray(ext) ? ext : [];
    for (const item of extList) {
      if (typeof item !== "string") continue;
      const parentPath = resolveTsExtendsPath(abs, item);
      if (!parentPath) continue;
      const parentLoaded = loadTsPathsFromFile(parentPath, seen);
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

function computeStaticTransitiveJsClosure(gitRoot: string, startRel: string): Set<string> {
  const visited = new Set<string>();
  const queue = [startRel];
  let realGitRoot = NodePath.resolve(gitRoot);
  try {
    if (NodeFS.existsSync(realGitRoot)) realGitRoot = NodeFS.realpathSync(realGitRoot);
  } catch {
    // keep lexical gitRoot
  }

  const tsconfigCache = new Map<string, LoadedTsPaths>();
  const pkgJsonCache = new Map<string, Record<string, unknown> | null>();

  const toCleanRel = (absFile: string): string | undefined => {
    let resolved = absFile;
    try {
      resolved = NodeFS.realpathSync(absFile);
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
      if (NodeFS.existsSync(c) && NodeFS.statSync(c).isFile()) {
        const rel = toCleanRel(c);
        if (rel) return rel;
      }
    }
    return undefined;
  };

  const readPkgJson = (dir: string): Record<string, unknown> | null => {
    if (pkgJsonCache.has(dir)) return pkgJsonCache.get(dir) ?? null;
    const p = NodePath.join(dir, "package.json");
    if (!NodeFS.existsSync(p) || !NodeFS.statSync(p).isFile()) {
      pkgJsonCache.set(dir, null);
      return null;
    }
    try {
      const parsed: unknown = JSON.parse(NodeFS.readFileSync(p, "utf-8"));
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
      if (NodeFS.existsSync(cfg) && NodeFS.statSync(cfg).isFile()) {
        let cached = tsconfigCache.get(cfg);
        if (!cached) {
          cached = loadTsPathsFromFile(cfg, new Set());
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
      if (NodeFS.existsSync(nmPkg)) {
        try {
          const realPkg = NodeFS.realpathSync(nmPkg);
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
    visited.add(rel);
    if (!/\.[cm]?[jt]sx?$/i.test(rel)) continue;
    const full = NodePath.join(realGitRoot, rel);
    if (!NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) continue;
    let src = "";
    try {
      src = NodeFS.readFileSync(full, "utf-8");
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

  return visited;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseShardTests(raw: unknown): TestRecord[] {
  if (!Array.isArray(raw)) return [];
  const out: TestRecord[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    const id = item["id"];
    const file = item["file"];
    const name = item["name"];
    const durationMs = item["durationMs"];
    const modules = item["modules"];
    const functions = item["functions"];
    const assets = item["assets"];
    const envKeys = item["envKeys"];
    const dirReads = item["dirReads"];
    const unskippable = item["unskippable"];
    if (
      typeof id === "string" &&
      typeof file === "string" &&
      typeof name === "string" &&
      typeof durationMs === "number" &&
      Array.isArray(modules) &&
      Array.isArray(functions) &&
      Array.isArray(assets) &&
      Array.isArray(envKeys) &&
      Array.isArray(dirReads) &&
      typeof unskippable === "boolean"
    ) {
      out.push({
        id,
        file,
        name,
        durationMs,
        modules: modules.filter((v): v is string => typeof v === "string"),
        functions: functions.filter((v): v is string => typeof v === "string"),
        assets: assets.filter((v): v is string => typeof v === "string"),
        envKeys: envKeys.filter((v): v is string => typeof v === "string"),
        dirReads: dirReads.filter((v): v is string => typeof v === "string"),
        unskippable,
        ...(item["skipped"] === true ? { skipped: true } : {}),
      });
    }
  }
  return out;
}

export function resolveVitestCommand(scopeRoot: string): VitestCommand {
  let cur = NodePath.resolve(scopeRoot);
  while (true) {
    const vitestBin = NodePath.join(cur, "node_modules/.bin/vitest");
    if (NodeFS.existsSync(vitestBin)) return { bin: vitestBin, prefix: [] };
    const vpBin = NodePath.join(cur, "node_modules/.bin/vp");
    if (NodeFS.existsSync(vpBin)) return { bin: vpBin, prefix: ["test"] };
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  const sfciBin = NodePath.join(SFCI_ROOT, "node_modules/.bin/vitest");
  if (NodeFS.existsSync(sfciBin)) return { bin: sfciBin, prefix: [] };
  return { bin: "vitest", prefix: [] };
}

function findVitestConfig(absScope: string, explicitConfig?: string): string | undefined {
  if (explicitConfig) return NodePath.resolve(absScope, explicitConfig);
  const candidates = [
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.js",
    "vitest.config.mjs",
    "vite.config.ts",
    "vite.config.mts",
    "vite.config.js",
    "vite.config.mjs",
  ];
  // Check scopeRoot first, then walk up to gitRoot
  let cur = absScope;
  while (true) {
    for (const f of candidates) {
      const full = NodePath.join(cur, f);
      if (NodeFS.existsSync(full)) return full;
    }
    if (NodeFS.existsSync(NodePath.join(cur, ".git"))) break;
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return undefined;
}

export function computeVitestConfigFingerprint(scopeRoot: string, explicitConfig?: string): string {
  const absScope = NodePath.resolve(scopeRoot);
  const resolved = findVitestConfig(absScope, explicitConfig);
  if (!resolved) return explicitConfig ? `missing:${explicitConfig}` : "default";
  const rel = NodePath.relative(absScope, resolved).replaceAll("\\", "/");
  return `${rel}:${hashRawFile(resolved)}`;
}

function extractRequestedVitestProjects(extraArgs: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < extraArgs.length; i++) {
    const arg = extraArgs[i] ?? "";
    if (arg === "--project" && i + 1 < extraArgs.length) {
      const val = extraArgs[i + 1];
      if (val) out.push(val);
      i++;
    } else if (arg.startsWith("--project=")) {
      const val = arg.slice("--project=".length);
      if (val) out.push(val);
    }
  }
  return out;
}

function writeWrapperConfig(
  shardDir: string,
  absScope: string,
  explicitConfig?: string,
  extraVitestArgs: readonly string[] = [],
): string {
  const existing = findVitestConfig(absScope, explicitConfig);
  const configDir = existing ? NodePath.dirname(existing) : absScope;
  const requestedProjects = extractRequestedVitestProjects(extraVitestArgs);

  const wrapperPath = NodePath.join(shardDir, "sfci.vitest.config.mjs");
  const metaPath = NodePath.join(shardDir, "config-meta.json");
  const lines = [
    `import NodeFS from "node:fs";`,
    `import NodePath from "node:path";`,
    `import NodeURL from "node:url";`,
    `import { createRequire } from "node:module";`,
    `const configDir = ${JSON.stringify(configDir)};`,
    `const absScope = ${JSON.stringify(absScope)};`,
    `const existingConfig = ${JSON.stringify(existing ?? null)};`,
    `const sfciRoot = ${JSON.stringify(SFCI_ROOT)};`,
    `const metaPath = ${JSON.stringify(metaPath)};`,
    `const requestedProjects = ${JSON.stringify(requestedProjects)};`,
    `async function loadUserConfig(env) {`,
    `  if (!existingConfig) return {};`,
    `  for (const base of [configDir, absScope, sfciRoot]) {`,
    `    try {`,
    `      const req = createRequire(NodePath.join(base, "package.json"));`,
    `      const vitePath = req.resolve("vite");`,
    `      const viteMod = await import(NodeURL.pathToFileURL(vitePath).href);`,
    `      if (typeof viteMod.loadConfigFromFile === "function") {`,
    `        const loaded = await viteMod.loadConfigFromFile(env ?? { command: "serve", mode: "test" }, existingConfig, configDir);`,
    `        if (loaded && loaded.config) return loaded.config;`,
    `      }`,
    `      break;`,
    `    } catch {}`,
    `  }`,
    `  const mod = await import(NodeURL.pathToFileURL(existingConfig).href);`,
    `  const base = typeof mod === "function" ? await mod(env) : (mod?.default ?? mod ?? {});`,
    `  return typeof base === "function" ? await base(env) : (base ?? {});`,
    `}`,
    `export default async function sfciVitestConfig(env) {`,
    `  const resolved = await loadUserConfig(env);`,
    `  const testObj = resolved?.test ?? {};`,
    `  const vitestSetup = ${JSON.stringify(VITEST_SETUP)};`,
    `  const normalizeSetupFiles = (prevSetup, baseDir) => {`,
    `    const rawList = Array.isArray(prevSetup) ? [...prevSetup] : prevSetup ? [prevSetup] : [];`,
    `    const list = rawList.map((f) => (typeof f === "string" && !NodePath.isAbsolute(f) ? NodePath.resolve(baseDir, f) : f));`,
    `    if (!list.includes(vitestSetup)) list.unshift(vitestSetup);`,
    `    return list;`,
    `  };`,
    `  const effectiveIsolate = testObj.isolate ?? true;`,
    `  let hasNonIsolatedProject = effectiveIsolate === false;`,
    `  let hasExternalProjects = false;`,
    `  const inlineProjectNames = new Set();`,
    `  const patchProjectList = (rawProjects) => {`,
    `    if (!Array.isArray(rawProjects)) return rawProjects;`,
    `    const patched = [];`,
    `    for (const proj of rawProjects) {`,
    `      if (typeof proj === "string") {`,
    `        if (requestedProjects.length === 0) hasExternalProjects = true;`,
    `        patched.push(proj);`,
    `        continue;`,
    `      }`,
    `      if (proj && typeof proj === "object" && !Array.isArray(proj)) {`,
    `        const projDir = typeof proj.root === "string" ? NodePath.resolve(configDir, proj.root) : configDir;`,
    `        const projTest = proj.test && typeof proj.test === "object" ? proj.test : {};`,
    `        if (typeof projTest.name === "string" && projTest.name) inlineProjectNames.add(projTest.name);`,
    `        const projIsolate = projTest.isolate ?? effectiveIsolate;`,
    `        if (projIsolate === false) hasNonIsolatedProject = true;`,
    `        const projSetupFiles = proj.extends === true ? (Array.isArray(projTest.setupFiles) ? [...projTest.setupFiles] : projTest.setupFiles ? [projTest.setupFiles] : []).map((f) => (typeof f === "string" && !NodePath.isAbsolute(f) ? NodePath.resolve(projDir, f) : f)) : normalizeSetupFiles(projTest.setupFiles, projDir);`,
    `        patched.push({`,
    `          ...proj,`,
    `          test: {`,
    `            ...projTest,`,
    `            isolate: projIsolate,`,
    `            setupFiles: projSetupFiles,`,
    `          },`,
    `        });`,
    `        continue;`,
    `      }`,
    `      patched.push(proj);`,
    `    }`,
    `    if (requestedProjects.length > 0 && rawProjects.some((p) => typeof p === "string")) {`,
    `      const allRequestedInline = requestedProjects.every((name) => inlineProjectNames.has(name));`,
    `      if (!allRequestedInline) hasExternalProjects = true;`,
    `    }`,
    `    return patched;`,
    `  };`,
    `  const setupList = normalizeSetupFiles(testObj.setupFiles, configDir);`,
    `  const patchedProjects = patchProjectList(testObj.projects);`,
    `  const patchedWorkspace = patchProjectList(testObj.workspace);`,
    `  const rawGlobalSetup = testObj.globalSetup;`,
    `  const globalSetupList = (Array.isArray(rawGlobalSetup) ? rawGlobalSetup : rawGlobalSetup ? [rawGlobalSetup] : [])`,
    `    .filter((f) => typeof f === "string")`,
    `    .map((f) => (NodePath.isAbsolute(f) ? f : NodePath.resolve(configDir, f)));`,
    `  const resolvedTestDir = typeof testObj.dir === "string" ? NodePath.resolve(configDir, testObj.dir) : absScope;`,
    `  const sequenceHooks = testObj.sequence && typeof testObj.sequence.hooks === "string" ? testObj.sequence.hooks : null;`,
    `  try {`,
    `    NodeFS.writeFileSync(metaPath, JSON.stringify({ globalSetup: globalSetupList, existingConfig, sequenceHooks, resolvedTestDir, isolate: effectiveIsolate, hasNonIsolatedProject, hasExternalProjects }), "utf-8");`,
    `  } catch {}`,
    `  const nextTest = { ...testObj, isolate: effectiveIsolate, dir: resolvedTestDir, setupFiles: setupList, coverage: { ...(testObj.coverage && typeof testObj.coverage === "object" ? testObj.coverage : {}), enabled: false } };`,
    `  if (patchedProjects !== undefined) nextTest.projects = patchedProjects;`,
    `  if (patchedWorkspace !== undefined) nextTest.workspace = patchedWorkspace;`,
    `  return { ...resolved, root: resolved?.root ?? absScope, test: nextTest };`,
    `}`,
  ];
  NodeFS.writeFileSync(wrapperPath, `${lines.join("\n")}\n`, "utf-8");
  return wrapperPath;
}

function listVitestFilesViaCli(
  absScope: string,
  absGit: string,
  explicitConfig?: string,
  extraVitestArgs: readonly string[] = [],
): string[] | undefined {
  const vitestCmd = resolveVitestCommand(absScope);
  const args = [...vitestCmd.prefix, "list", "--filesOnly", "--json"];
  if (explicitConfig) {
    args.push("--config", NodePath.resolve(absScope, explicitConfig));
  }
  if (extraVitestArgs.length > 0) {
    args.push(...extraVitestArgs);
  }
  const proc = spawnSync(vitestCmd.bin, args, {
    cwd: absScope,
    encoding: "utf-8",
    maxBuffer: 16 * 1024 * 1024,
    timeout: 20_000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (proc.status !== 0 || !proc.stdout) return undefined;
  const text = proc.stdout.trim();
  const jsonStart = text.indexOf("[");
  const jsonEnd = text.lastIndexOf("]");
  if (jsonStart === -1 || jsonEnd === -1 || jsonEnd < jsonStart) return undefined;
  try {
    const parsed: unknown = JSON.parse(text.slice(jsonStart, jsonEnd + 1));
    if (!Array.isArray(parsed)) return undefined;
    const out: string[] = [];
    for (const item of parsed) {
      const rawFile =
        typeof item === "string"
          ? item
          : isRecord(item) && typeof item["file"] === "string"
            ? item["file"]
            : undefined;
      if (!rawFile) continue;
      const absFile = NodePath.isAbsolute(rawFile) ? rawFile : NodePath.resolve(absScope, rawFile);
      const rel = NodePath.relative(absGit, absFile).replaceAll("\\", "/");
      if (!rel.startsWith("..")) out.push(rel);
    }
    return [...new Set(out)].sort();
  } catch {
    return undefined;
  }
}

export function discoverVitestTestFiles(
  scopeRoot: string,
  gitRoot: string,
  explicitConfig?: string,
  extraVitestArgs: readonly string[] = [],
): string[] {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const fromCli = listVitestFilesViaCli(absScope, absGit, explicitConfig, extraVitestArgs);
  if (fromCli !== undefined) return fromCli;

  const out: string[] = [];
  const walk = (dir: string, isRoot: boolean) => {
    if (!NodeFS.existsSync(dir)) return;
    for (const ent of NodeFS.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_WALK_DIRS.has(ent.name)) continue;
      if (isRoot && ROOT_ONLY_SKIP_DIRS.has(ent.name)) continue;
      const full = NodePath.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full, false);
      } else if (VITEST_TEST_FILE_RE.test(ent.name)) {
        const rel = NodePath.relative(absGit, full).replaceAll("\\", "/");
        if (!rel.startsWith("..")) out.push(rel);
      }
    }
  };
  walk(absScope, true);
  return out.sort();
}

/**
 * Reconcile Vitest tests using Vitest's own resolved config (`vitest list --filesOnly --json`
 * with disk-walk fallback) while preserving every recorded test whose file still exists on disk.
 *
 * We intentionally do NOT replace recorded `graph.tests` with `vitest list --json`: Vitest 5
 * emits unexpanded `it.each` format templates (`%s`) and escaped quotes that do not match runtime
 * task names, which would drop real recorded tests. Newly added or renamed tests in an existing
 * test file always change `testFileBodies.skeleton` (or fall back to whole-file hashing), which
 * selects the entire file and runs it unfiltered in `runVitestSelectedTests`.
 */
export function reconcileVitestTests(
  scopeRoot: string,
  gitRoot: string,
  graph: DependencyGraph | undefined,
  explicitConfig?: string,
  extraVitestArgs: readonly string[] = [],
): DiscoveredTest[] {
  const absGit = NodePath.resolve(gitRoot);
  const diskFiles = discoverVitestTestFiles(scopeRoot, gitRoot, explicitConfig, extraVitestArgs);
  if (!graph) {
    return diskFiles.map((f) => ({ id: `${f}::<file>`, file: f, name: f }));
  }

  const out: DiscoveredTest[] = [];
  const seenFiles = new Set<string>();
  const seenIds = new Set<string>();

  for (const t of graph.tests) {
    if (!NodeFS.existsSync(NodePath.join(absGit, t.file))) continue;
    seenFiles.add(t.file);
    if (!seenIds.has(t.id)) {
      seenIds.add(t.id);
      out.push({ id: t.id, file: t.file, name: t.name });
    }
  }

  for (const f of diskFiles) {
    if (!seenFiles.has(f)) {
      out.push({ id: `${f}::<new-file>`, file: f, name: f });
    }
  }

  return out;
}

export async function recordVitestGraph(
  scopeRoot: string,
  graphPath: string,
  explicitConfig?: string,
  extraVitestArgs: readonly string[] = [],
): Promise<DependencyGraph> {
  const absScope = NodePath.resolve(scopeRoot);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(absScope) ?? absScope;
  const scopeRel = NodePath.relative(gitRoot, absScope).replaceAll("\\", "/") || ".";

  const shardDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-vitest-shards-"));
  const vitestCmd = resolveVitestCommand(absScope);
  const wrapperConfig = writeWrapperConfig(shardDir, absScope, explicitConfig, extraVitestArgs);
  const jsonReportPath = NodePath.join(shardDir, "vitest-report.json");

  try {
    const proc = spawnSync(
      vitestCmd.bin,
      [
        ...vitestCmd.prefix,
        "run",
        "--config",
        wrapperConfig,
        "--reporter=default",
        "--reporter=json",
        `--outputFile=${jsonReportPath}`,
        ...extraVitestArgs,
      ],
      {
        cwd: absScope,
        stdio: "inherit",
        env: {
          ...process.env,
          SFCI_VITEST_SHARD_DIR: shardDir,
          SFCI_REPO_ROOT: absScope,
          SFCI_GIT_ROOT: gitRoot,
        },
      },
    );
    if (proc.status !== 0) {
      if (NodeFS.existsSync(jsonReportPath)) {
        try {
          const rep: unknown = JSON.parse(NodeFS.readFileSync(jsonReportPath, "utf-8"));
          if (isRecord(rep)) {
            const total = typeof rep["numTotalTests"] === "number" ? rep["numTotalTests"] : 0;
            const failed = typeof rep["numFailedTests"] === "number" ? rep["numFailedTests"] : 0;
            const failedSuites =
              typeof rep["numFailedTestSuites"] === "number" ? rep["numFailedTestSuites"] : 0;
            if (failed > 0 || failedSuites > 0) {
              throw new VitestTestFailureError(
                `Vitest tests failed (${failed} failed tests, ${failedSuites} failed suites)`,
                proc.status ?? 1,
                total,
                failed,
              );
            }
          }
        } catch (err) {
          if (err instanceof VitestTestFailureError) throw err;
        }
      }
      throw new Error(`Vitest recording run exited with code ${proc.status ?? 1}`);
    }

    let configMetaGlobalSetup: string[] = [];
    let configMetaExisting: string | undefined;
    let sequenceHooksList = false;
    let hasExternalProjects = false;
    const metaPath = NodePath.join(shardDir, "config-meta.json");
    if (NodeFS.existsSync(metaPath)) {
      try {
        const metaRaw: unknown = JSON.parse(NodeFS.readFileSync(metaPath, "utf-8"));
        if (isRecord(metaRaw)) {
          if (Array.isArray(metaRaw["globalSetup"])) {
            configMetaGlobalSetup = metaRaw["globalSetup"].filter(
              (v): v is string => typeof v === "string",
            );
          }
          if (typeof metaRaw["existingConfig"] === "string") {
            configMetaExisting = metaRaw["existingConfig"];
          }
          if (metaRaw["sequenceHooks"] === "list") {
            sequenceHooksList = true;
          }
          if (metaRaw["hasExternalProjects"] === true) {
            hasExternalProjects = true;
          }
        }
      } catch {
        // ignore malformed config meta
      }
    }

    const tests: TestRecord[] = [];
    for (const entry of NodeFS.readdirSync(shardDir)) {
      if (!entry.startsWith("shard-") || !entry.endsWith(".json")) continue;
      const parsed: unknown = JSON.parse(
        NodeFS.readFileSync(NodePath.join(shardDir, entry), "utf-8"),
      );
      tests.push(...parseShardTests(parsed));
    }
    if (sequenceHooksList || hasExternalProjects) {
      for (const t of tests) {
        t.unskippable = true;
      }
    }

    const refSources = new Set<string>();
    const refAssets = new Set<string>();
    const refDirs = new Set<string>();
    const refEnv = new Set<string>();
    const refTestFiles = new Set<string>();

    for (const t of tests) {
      refTestFiles.add(t.file);
      for (const m of t.modules) refSources.add(m);
      for (const a of t.assets) refAssets.add(a);
      for (const d of t.dirReads) refDirs.add(d);
      for (const e of t.envKeys) refEnv.add(e);
    }

    const hasher = new OxcAstHasher(absScope);
    const fileHashes: DependencyGraph["fileHashes"] = {};
    const movedToAssets = new Set<string>();
    for (const rel of [...refSources].sort()) {
      const full = NodePath.join(gitRoot, rel);
      if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        if (hasher.canHash(rel)) {
          fileHashes[rel] = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
        } else {
          refAssets.add(rel);
          movedToAssets.add(rel);
        }
      }
    }

    // Reconcile per-test module/function references against real on-disk hashed files so
    // Vite/OXC virtual runtime modules (e.g. ^@@oxc-project+runtime@...) never break integrity.
    for (const t of tests) {
      const cleanModules: string[] = [];
      const extraAssets = new Set(t.assets);
      for (const m of t.modules) {
        if (Object.hasOwn(fileHashes, m)) {
          cleanModules.push(m);
        } else if (movedToAssets.has(m)) {
          extraAssets.add(m);
        }
      }
      t.modules = cleanModules;
      t.assets = [...extraAssets].sort();
      t.functions = t.functions.filter((fnKey) => {
        const sep = fnKey.indexOf("::");
        const fileRel = sep === -1 ? fnKey : fnKey.slice(0, sep);
        return Object.hasOwn(fileHashes, fileRel);
      });
    }

    const assetHashes: Record<string, string> = {};
    for (const rel of [...refAssets].sort()) {
      assetHashes[rel] = hashRawFile(NodePath.join(gitRoot, rel));
    }

    const dirHashes: Record<string, string> = {};
    for (const rel of [...refDirs].sort()) {
      dirHashes[rel] = hashDirListing(NodePath.join(gitRoot, rel));
    }

    // Propagate edges from earlier tests touching any non-stateless module / asset / env / dir
    // into later sibling tests in the same file BEFORE sorting by ID (preserves execution order).
    propagateNonStatelessSiblingEdges(tests, fileHashes, assetHashes, dirHashes);
    tests.sort((a, b) => a.id.localeCompare(b.id));

    const testFileHashes: Record<string, string> = {};
    const testFileBodies: Record<string, TestFileBodyHashes> = {};
    for (const rel of [...refTestFiles].sort()) {
      const full = NodePath.join(gitRoot, rel);
      testFileHashes[rel] = hashRawFile(full);
      if (hasher.canHash(rel) && NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        try {
          const bodies = await hasher.hashTestFile(rel, NodeFS.readFileSync(full, "utf-8"));
          if (bodies) testFileBodies[rel] = bodies;
        } catch {
          // Parse failure or unsupported syntax: fail open to whole-file hashing
        }
      }
    }

    const envHmacKey = process.env["SFCI_HMAC_KEY"] || generateEnvHmacKey();
    const envSnapshot: Record<string, string | null> = {};
    for (const k of [...refEnv].sort()) {
      envSnapshot[k] = hmacEnvValue(envHmacKey, resolveEnvValueForHmac(k));
    }
    const keyFingerprint = refEnv.size > 0 ? hmacKeyFingerprint(envHmacKey) : "";

    const globalHashes: Record<string, string> = {
      ...collectGlobalFileHashes(gitRoot, absScope, JS_GLOBAL_FILES),
      "config:vitest": computeVitestConfigFingerprint(absScope, explicitConfig),
      ...(extraVitestArgs.length > 0
        ? { "config:vitest-args": extraVitestArgs.join(" ").trim() }
        : {}),
      "runtime:node": process.version,
      "runtime:os": process.platform,
      "runtime:arch": process.arch,
    };

    // Hash transitive import closures of test.globalSetup and resolved Vitest config into globalHashes
    const globalClosureSeeds: string[] = [...configMetaGlobalSetup];
    if (configMetaExisting) globalClosureSeeds.push(configMetaExisting);
    for (const absEntry of globalClosureSeeds) {
      const relEntry = NodePath.relative(gitRoot, absEntry).replaceAll("\\", "/");
      if (!relEntry || relEntry.startsWith("..")) continue;
      for (const depRel of computeStaticTransitiveJsClosure(gitRoot, relEntry)) {
        globalHashes[depRel] = hashRawFile(NodePath.join(gitRoot, depRel));
      }
    }

    const graph: DependencyGraph = {
      version: 3,
      language: "ts",
      baseCommit: vcs.getHeadCommit(gitRoot) ?? "NO_GIT_HEAD",
      hmacKeyFingerprint: keyFingerprint,
      meta: {
        scope: scopeRel,
        os: process.platform,
        arch: process.arch,
        runtimeVersion: `node-${process.version}`,
        adapterVersion: "0.7.0",
      },
      globalHashes,
      envSnapshot,
      dirHashes,
      fileHashes,
      assetHashes,
      testFileHashes,
      ...(Object.keys(testFileBodies).length > 0 ? { testFileBodies } : {}),
      tests,
    };

    const store = new JsonGraphStore();
    store.save(NodePath.resolve(graphPath), graph);
    return graph;
  } finally {
    NodeFS.rmSync(shardDir, { recursive: true, force: true });
  }
}

/**
 * Execute whole selected Vitest test files WITHOUT `-t` (never silently skips describe() blocks).
 * Enforces the executed-count invariant via Vitest's JSON reporter output file.
 */
export function runVitestFiles(
  scopeRoot: string,
  gitRoot: string,
  files?: string[],
  explicitConfig?: string,
  extraVitestArgs: readonly string[] = [],
): VitestRunResult {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const vitestCmd = resolveVitestCommand(absScope);
  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-vitest-run-"));
  const jsonOut = NodePath.join(tmpDir, "report.json");

  try {
    const args = [
      ...vitestCmd.prefix,
      "run",
      "--reporter=default",
      "--reporter=json",
      `--outputFile=${jsonOut}`,
    ];
    if (explicitConfig) {
      args.push("--config", NodePath.resolve(absScope, explicitConfig));
    }
    if (files && files.length > 0) {
      // Forward only flag arguments (e.g. --project main, --coverage.enabled=false) alongside explicit files
      for (let i = 0; i < extraVitestArgs.length; i++) {
        const a = extraVitestArgs[i] ?? "";
        if (a.startsWith("-")) {
          args.push(a);
          if (
            !a.includes("=") &&
            i + 1 < extraVitestArgs.length &&
            !(extraVitestArgs[i + 1] ?? "").startsWith("-")
          ) {
            args.push(extraVitestArgs[i + 1] ?? "");
            i++;
          }
        }
      }
      // Convert gitRoot-relative paths to scopeRoot-relative paths for Vitest CLI
      const scopeFiles = files.map((f) =>
        NodePath.relative(absScope, NodePath.join(absGit, f)).replaceAll("\\", "/"),
      );
      args.push(...scopeFiles);
    } else {
      if (extraVitestArgs.length > 0) {
        args.push(...extraVitestArgs);
      }
      // On full runs in a monorepo subpackage whose config lives in a parent directory,
      // pass --dir matching scopeRoot so sibling packages are not accidentally run.
      const existing = findVitestConfig(absScope, explicitConfig);
      if (existing && NodePath.dirname(existing) !== absScope) {
        args.push("--dir", absScope);
      }
    }

    const proc = spawnSync(vitestCmd.bin, args, {
      cwd: absScope,
      stdio: "inherit",
    });

    let totalCount = 0;
    let passedCount = 0;
    let failedCount = 0;
    let skippedCount = 0;
    if (NodeFS.existsSync(jsonOut)) {
      const exportPath = process.env["SFCI_VITEST_JSON_OUT"];
      if (exportPath) {
        NodeFS.mkdirSync(NodePath.dirname(exportPath), { recursive: true });
        NodeFS.copyFileSync(jsonOut, exportPath);
      }
      try {
        const report: unknown = JSON.parse(NodeFS.readFileSync(jsonOut, "utf-8"));
        if (isRecord(report)) {
          totalCount = typeof report["numTotalTests"] === "number" ? report["numTotalTests"] : 0;
          passedCount = typeof report["numPassedTests"] === "number" ? report["numPassedTests"] : 0;
          failedCount = typeof report["numFailedTests"] === "number" ? report["numFailedTests"] : 0;
          const pending =
            typeof report["numPendingTests"] === "number" ? report["numPendingTests"] : 0;
          const todo = typeof report["numTodoTests"] === "number" ? report["numTodoTests"] : 0;
          skippedCount = pending + todo;
        }
      } catch {
        // ignore JSON parse failure; exitCode governs
      }
    }

    return {
      exitCode: proc.status ?? 1,
      executedCount: passedCount + failedCount,
      skippedCount,
      totalCount,
      failedCount,
    };
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function collectVitestTracedShards(
  shardDir: string,
  gitRoot: string,
  absScope: string,
): TestRecord[] {
  let sequenceHooksList = false;
  let hasExternalProjects = false;
  const metaPath = NodePath.join(shardDir, "config-meta.json");
  if (NodeFS.existsSync(metaPath)) {
    try {
      const metaRaw: unknown = JSON.parse(NodeFS.readFileSync(metaPath, "utf-8"));
      if (isRecord(metaRaw)) {
        if (metaRaw["sequenceHooks"] === "list") sequenceHooksList = true;
        if (metaRaw["hasExternalProjects"] === true) hasExternalProjects = true;
      }
    } catch {
      // ignore malformed config meta
    }
  }
  const hasher = new OxcAstHasher(absScope);
  const tests: TestRecord[] = [];
  for (const entry of NodeFS.readdirSync(shardDir)) {
    if (!entry.startsWith("shard-") || !entry.endsWith(".json")) continue;
    try {
      const parsed: unknown = JSON.parse(
        NodeFS.readFileSync(NodePath.join(shardDir, entry), "utf-8"),
      );
      tests.push(...parseShardTests(parsed));
    } catch {
      // ignore unreadable shard
    }
  }
  for (const t of tests) {
    if (sequenceHooksList || hasExternalProjects) t.unskippable = true;
    const cleanModules: string[] = [];
    const extraAssets = new Set(t.assets);
    const validSourceFiles = new Set<string>();
    for (const m of t.modules) {
      const full = NodePath.join(gitRoot, m);
      if (!NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) continue;
      if (hasher.canHash(m)) {
        cleanModules.push(m);
        validSourceFiles.add(m);
      } else {
        extraAssets.add(m);
      }
    }
    t.modules = cleanModules;
    t.assets = [...extraAssets].sort();
    t.functions = t.functions.filter((fnKey) => {
      const sep = fnKey.indexOf("::");
      const fileRel = sep === -1 ? fnKey : fnKey.slice(0, sep);
      if (validSourceFiles.has(fileRel)) return true;
      const full = NodePath.join(gitRoot, fileRel);
      return hasher.canHash(fileRel) && NodeFS.existsSync(full) && NodeFS.statSync(full).isFile();
    });
  }
  const tracedFileHashes: Record<string, FileHashes> = {};
  const tracedAssetHashes: Record<string, string> = {};
  const tracedDirHashes: Record<string, string> = {};
  for (const t of tests) {
    for (const m of t.modules) {
      if (Object.hasOwn(tracedFileHashes, m) || !hasher.canHash(m)) continue;
      const full = NodePath.join(gitRoot, m);
      if (!NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) continue;
      try {
        tracedFileHashes[m] = hasher.hashSourceSync(m, NodeFS.readFileSync(full, "utf-8"));
      } catch {
        // fail closed (omitted => non-stateless)
      }
    }
    for (const a of t.assets) {
      if (!Object.hasOwn(tracedAssetHashes, a)) {
        tracedAssetHashes[a] = hashRawFile(NodePath.join(gitRoot, a));
      }
    }
    for (const d of t.dirReads) {
      if (!Object.hasOwn(tracedDirHashes, d)) {
        tracedDirHashes[d] = hashDirListing(NodePath.join(gitRoot, d));
      }
    }
  }
  propagateNonStatelessSiblingEdges(tests, tracedFileHashes, tracedAssetHashes, tracedDirHashes);
  return tests.sort((a, b) => a.id.localeCompare(b.id));
}

function parseVitestJsonReport(
  jsonOut: string,
  absGit: string,
  absScope: string,
): {
  totalCount: number;
  passedCount: number;
  failedCount: number;
  skippedCount: number;
  executedIds: Set<string>;
} {
  let totalCount = 0;
  let passedCount = 0;
  let failedCount = 0;
  let skippedCount = 0;
  const executedIds = new Set<string>();
  if (!NodeFS.existsSync(jsonOut)) {
    return { totalCount, passedCount, failedCount, skippedCount, executedIds };
  }
  const exportPath = process.env["SFCI_VITEST_JSON_OUT"];
  if (exportPath) {
    NodeFS.mkdirSync(NodePath.dirname(exportPath), { recursive: true });
    NodeFS.copyFileSync(jsonOut, exportPath);
  }
  try {
    const report: unknown = JSON.parse(NodeFS.readFileSync(jsonOut, "utf-8"));
    if (isRecord(report)) {
      totalCount = typeof report["numTotalTests"] === "number" ? report["numTotalTests"] : 0;
      passedCount = typeof report["numPassedTests"] === "number" ? report["numPassedTests"] : 0;
      failedCount = typeof report["numFailedTests"] === "number" ? report["numFailedTests"] : 0;
      const pending = typeof report["numPendingTests"] === "number" ? report["numPendingTests"] : 0;
      const todo = typeof report["numTodoTests"] === "number" ? report["numTodoTests"] : 0;
      skippedCount = pending + todo;
      if (Array.isArray(report["testResults"])) {
        for (const suite of report["testResults"]) {
          if (!isRecord(suite) || typeof suite["name"] !== "string") continue;
          const absFile = NodePath.isAbsolute(suite["name"])
            ? suite["name"]
            : NodePath.resolve(absScope, suite["name"]);
          let realFile = absFile;
          try {
            if (NodeFS.existsSync(absFile)) realFile = NodeFS.realpathSync(absFile);
          } catch {
            // keep lexical
          }
          let realGit = absGit;
          try {
            if (NodeFS.existsSync(absGit)) realGit = NodeFS.realpathSync(absGit);
          } catch {
            // keep lexical
          }
          const rel = NodePath.relative(realGit, realFile).replaceAll("\\", "/");
          const assertions = Array.isArray(suite["assertionResults"])
            ? suite["assertionResults"]
            : [];
          for (const assertion of assertions) {
            if (!isRecord(assertion)) continue;
            const status = typeof assertion["status"] === "string" ? assertion["status"] : "";
            if (status !== "passed" && status !== "failed" && status !== "fail") continue;
            const ancestors = Array.isArray(assertion["ancestorTitles"])
              ? assertion["ancestorTitles"].filter((s): s is string => typeof s === "string")
              : [];
            const title = typeof assertion["title"] === "string" ? assertion["title"] : "";
            const fullName =
              ancestors.length > 0
                ? [...ancestors, title].join(" > ")
                : typeof assertion["fullName"] === "string" && assertion["fullName"].length > 0
                  ? assertion["fullName"].trim()
                  : title;
            if (rel && fullName) executedIds.add(`${rel}::${fullName}`);
          }
        }
      }
    }
  } catch {
    // ignore JSON parse failure; exitCode governs
  }
  return { totalCount, passedCount, failedCount, skippedCount, executedIds };
}

/**
 * Execute only the exact selected Vitest tests using `vitest-setup.ts`'s `beforeAll` task-mode
 * filter (works with `describe()`, `it.each()`, and arbitrary regex characters), with optional
 * V8/IO tracing enabled so passing results can populate the content-addressed result cache.
 *
 * Soundness invariant: verifies every selected test ID was matched in `beforeAll` AND either
 * executed (`passed`/`failed` in the JSON report) or was already marked `skip`/`todo` in source.
 * If ANY selected test ID was missed, fails open to running the affected files unfiltered.
 */
export function runVitestSelectedTests(
  scopeRoot: string,
  gitRoot: string,
  selected: readonly SelectionReason[],
  allDiscovered: readonly DiscoveredTest[],
  explicitConfig?: string,
  extraVitestArgs: readonly string[] = [],
  options: { trace?: boolean | undefined } = {},
): VitestRunResult {
  if (selected.length === 0) {
    return { exitCode: 0, executedCount: 0, skippedCount: 0, totalCount: 0, failedCount: 0 };
  }

  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const selectedFiles = [...new Set(selected.map((s) => s.file))].sort();
  const discoveredByFile = new Map<string, number>();
  for (const d of allDiscovered) {
    discoveredByFile.set(d.file, (discoveredByFile.get(d.file) ?? 0) + 1);
  }

  const selectedIdsByFile = new Map<string, Set<string>>();
  const fullFiles = new Set<string>();
  for (const s of selected) {
    if (s.testId.endsWith("::<new-file>") || s.testId.endsWith("::<file>")) {
      fullFiles.add(s.file);
      continue;
    }
    const set = selectedIdsByFile.get(s.file) ?? new Set<string>();
    set.add(s.testId);
    selectedIdsByFile.set(s.file, set);
  }
  for (const [f, set] of selectedIdsByFile.entries()) {
    const totalInFile = discoveredByFile.get(f) ?? 0;
    if (totalInFile > 0 && set.size >= totalInFile) {
      fullFiles.add(f);
    }
  }

  // If every affected file needs all its tests and tracing is off, run whole files directly.
  const allFull = selectedFiles.every((f) => fullFiles.has(f));
  if (allFull && !options.trace) {
    return runVitestFiles(scopeRoot, gitRoot, selectedFiles, explicitConfig, extraVitestArgs);
  }

  const selectedIds: string[] = [];
  for (const [f, set] of selectedIdsByFile.entries()) {
    if (!fullFiles.has(f)) {
      for (const id of set) selectedIds.push(id);
    }
  }

  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-vitest-sel-"));
  const selectFile = NodePath.join(tmpDir, "select.json");
  const matchedDir = NodePath.join(tmpDir, "matched");
  const jsonOut = NodePath.join(tmpDir, "report.json");
  const vitestCmd = resolveVitestCommand(absScope);
  const wrapperConfig = writeWrapperConfig(tmpDir, absScope, explicitConfig, extraVitestArgs);

  try {
    NodeFS.writeFileSync(
      selectFile,
      JSON.stringify({
        selectedIds,
        fullFiles: [...fullFiles].sort(),
      }),
      "utf-8",
    );

    const args = [
      ...vitestCmd.prefix,
      "run",
      "--config",
      wrapperConfig,
      "--reporter=default",
      "--reporter=json",
      `--outputFile=${jsonOut}`,
    ];
    for (let i = 0; i < extraVitestArgs.length; i++) {
      const a = extraVitestArgs[i] ?? "";
      if (a.startsWith("-")) {
        args.push(a);
        if (
          !a.includes("=") &&
          i + 1 < extraVitestArgs.length &&
          !(extraVitestArgs[i + 1] ?? "").startsWith("-")
        ) {
          args.push(extraVitestArgs[i + 1] ?? "");
          i++;
        }
      }
    }
    const scopeFiles = selectedFiles.map((f) =>
      NodePath.relative(absScope, NodePath.join(absGit, f)).replaceAll("\\", "/"),
    );
    args.push(...scopeFiles);

    const env: NodeJS.ProcessEnv = {
      ...process.env,
      SFCI_REPO_ROOT: absScope,
      SFCI_GIT_ROOT: absGit,
      SFCI_VITEST_SELECT_FILE: selectFile,
      SFCI_VITEST_MATCHED_DIR: matchedDir,
    };
    if (options.trace) {
      env["SFCI_VITEST_SHARD_DIR"] = tmpDir;
    }

    const proc = spawnSync(vitestCmd.bin, args, {
      cwd: absScope,
      stdio: "inherit",
      env,
    });

    const parsed = parseVitestJsonReport(jsonOut, absGit, absScope);
    const matchedRun = new Set<string>();
    const matchedPreSkipped = new Set<string>();
    if (NodeFS.existsSync(matchedDir)) {
      for (const entry of NodeFS.readdirSync(matchedDir)) {
        if (!entry.endsWith(".json")) continue;
        try {
          const m: unknown = JSON.parse(
            NodeFS.readFileSync(NodePath.join(matchedDir, entry), "utf-8"),
          );
          if (!isRecord(m)) continue;
          if (Array.isArray(m["matchedRun"])) {
            for (const id of m["matchedRun"]) {
              if (typeof id === "string") matchedRun.add(id);
            }
          }
          if (Array.isArray(m["matchedPreSkipped"])) {
            for (const id of m["matchedPreSkipped"]) {
              if (typeof id === "string") matchedPreSkipped.add(id);
            }
          }
        } catch {
          // ignore unreadable match file
        }
      }
    }

    // Verify zero silent skips on passing runs: every filtered selected test ID must have been
    // matched in beforeAll AND executed (or already marked skip/todo in source).
    const exitCode = proc.status ?? 1;
    let missingSelection = false;
    if (exitCode === 0 && selectedIds.length > 0) {
      for (const id of selectedIds) {
        const ran = matchedRun.has(id) && parsed.executedIds.has(id);
        const preSkipped = matchedPreSkipped.has(id);
        if (!ran && !preSkipped) {
          missingSelection = true;
          break;
        }
      }
    }
    if (
      exitCode === 0 &&
      parsed.passedCount + parsed.failedCount === 0 &&
      matchedPreSkipped.size < selected.length
    ) {
      missingSelection = true;
    }

    if (missingSelection) {
      process.stderr.write(
        "sfci: per-test Vitest selection missed a selected test ID; failing open to whole affected files.\n",
      );
      const fallback = runVitestFiles(
        scopeRoot,
        gitRoot,
        selectedFiles,
        explicitConfig,
        extraVitestArgs,
      );
      return { ...fallback, fellBackToFiles: true };
    }

    const tracedRecords =
      options.trace && exitCode === 0
        ? collectVitestTracedShards(tmpDir, absGit, absScope)
        : undefined;

    return {
      exitCode,
      executedCount: parsed.passedCount + parsed.failedCount,
      skippedCount: parsed.skippedCount,
      totalCount: parsed.totalCount,
      failedCount: parsed.failedCount,
      tracedRecords,
    };
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Bring a warm Vitest dependency graph up to HEAD incrementally by tracing only affected tests.
 * Returns undefined on any uncertainty so the caller falls back to full `recordVitestGraph`.
 */
export async function recordVitestIncremental(
  scopeRoot: string,
  gitRoot: string,
  graphPath: string,
  prior: DependencyGraph,
  selected: readonly SelectionReason[],
  discovered: readonly DiscoveredTest[],
  explicitConfig?: string,
  extraVitestArgs: readonly string[] = [],
): Promise<
  { exitCode: number; graphSaved: boolean; totalTests: number; selectedTests: number } | undefined
> {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const vcs = new GitVcsAdapter();
  const hasher = new OxcAstHasher(absScope);

  let subsetGraph: DependencyGraph | undefined;
  if (selected.length > 0) {
    const res = runVitestSelectedTests(
      absScope,
      absGit,
      selected,
      discovered,
      explicitConfig,
      extraVitestArgs,
      { trace: true },
    );
    if (res.exitCode !== 0) {
      return {
        exitCode: res.exitCode,
        graphSaved: false,
        totalTests: discovered.length,
        selectedTests: selected.length,
      };
    }
    if (res.fellBackToFiles || !res.tracedRecords) {
      return undefined;
    }
    const traced = res.tracedRecords;
    const refAssets = new Set<string>();
    const refDirs = new Set<string>();
    const refEnv = new Set<string>();
    const refTestFiles = new Set<string>();
    for (const t of traced) {
      refTestFiles.add(t.file);
      for (const a of t.assets) refAssets.add(a);
      for (const d of t.dirReads) refDirs.add(d);
      for (const e of t.envKeys) refEnv.add(e);
    }
    const assetHashes: Record<string, string> = {};
    for (const rel of [...refAssets].sort())
      assetHashes[rel] = hashRawFile(NodePath.join(absGit, rel));
    const dirHashes: Record<string, string> = {};
    for (const rel of [...refDirs].sort())
      dirHashes[rel] = hashDirListing(NodePath.join(absGit, rel));
    const testFileHashes: Record<string, string> = {};
    const testFileBodies: Record<string, TestFileBodyHashes> = {};
    for (const rel of [...refTestFiles].sort()) {
      const full = NodePath.join(absGit, rel);
      testFileHashes[rel] = hashRawFile(full);
      if (hasher.canHash(rel) && NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        try {
          const b = await hasher.hashTestFile(rel, NodeFS.readFileSync(full, "utf-8"));
          if (b) testFileBodies[rel] = b;
        } catch {
          // ignore
        }
      }
    }
    const envHmacKey = process.env["SFCI_HMAC_KEY"] || generateEnvHmacKey();
    const envSnapshot: Record<string, string | null> = {};
    for (const k of [...refEnv].sort()) {
      envSnapshot[k] = hmacEnvValue(envHmacKey, resolveEnvValueForHmac(k));
    }
    subsetGraph = {
      version: 3,
      language: "ts",
      baseCommit: vcs.getHeadCommit(absGit) ?? "NO_GIT_HEAD",
      hmacKeyFingerprint: refEnv.size > 0 ? hmacKeyFingerprint(envHmacKey) : "",
      meta: prior.meta,
      globalHashes: prior.globalHashes,
      envSnapshot,
      dirHashes,
      fileHashes: {},
      assetHashes,
      testFileHashes,
      ...(Object.keys(testFileBodies).length > 0 ? { testFileBodies } : {}),
      tests: traced,
    };
  }

  try {
    const merged = await mergeIncrementalGraph({
      prior,
      subset: subsetGraph,
      discoveredIds: discovered.map((d) => d.id),
      selectedIds: selected.map((s) => s.testId),
      headCommit: vcs.getHeadCommit(absGit) ?? "NO_GIT_HEAD",
      siblingPropagation: false,
      hashSourceFile: async (rel) => {
        const full = NodePath.join(absGit, rel);
        if (!hasher.canHash(rel) || !NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) {
          return undefined;
        }
        try {
          return await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
        } catch {
          return undefined;
        }
      },
      hashTestFileBodies: async (rel) => {
        const full = NodePath.join(absGit, rel);
        if (!hasher.canHash(rel) || !NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) {
          return undefined;
        }
        try {
          return await hasher.hashTestFile(rel, NodeFS.readFileSync(full, "utf-8"));
        } catch {
          return undefined;
        }
      },
    });
    propagateMergedSiblingEdges(merged);
    new JsonGraphStore().save(NodePath.resolve(graphPath), merged);
    return {
      exitCode: 0,
      graphSaved: NodeFS.existsSync(graphPath),
      totalTests: discovered.length,
      selectedTests: selected.length,
    };
  } catch {
    return undefined;
  }
}
