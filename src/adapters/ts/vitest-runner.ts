import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import type { DependencyGraph, DiscoveredTest, TestRecord } from "../../domain/types.ts";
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

function computeStaticTransitiveJsClosure(gitRoot: string, startRel: string): Set<string> {
  const visited = new Set<string>();
  const queue = [startRel];

  const resolveRel = (fromRel: string, spec: string): string | undefined => {
    if (!spec.startsWith(".")) return undefined;
    const baseDir = NodePath.dirname(NodePath.join(gitRoot, fromRel));
    const rawTarget = NodePath.resolve(baseDir, spec);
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
        const rel = NodePath.relative(gitRoot, c).replaceAll("\\", "/");
        if (
          !rel.startsWith("..") &&
          !rel.startsWith("node_modules/") &&
          !rel.includes("/node_modules/")
        ) {
          return rel;
        }
      }
    }
    return undefined;
  };

  while (queue.length > 0) {
    const rel = queue.pop();
    if (!rel || visited.has(rel)) continue;
    visited.add(rel);
    if (!/\.[cm]?[jt]sx?$/i.test(rel)) continue;
    const full = NodePath.join(gitRoot, rel);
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
      const target = resolveRel(rel, spec);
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

function writeWrapperConfig(shardDir: string, absScope: string, explicitConfig?: string): string {
  const existing = findVitestConfig(absScope, explicitConfig);
  const configDir = existing ? NodePath.dirname(existing) : absScope;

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
    `  const prevSetup = testObj.setupFiles;`,
    `  const rawList = Array.isArray(prevSetup) ? [...prevSetup] : prevSetup ? [prevSetup] : [];`,
    `  const setupList = rawList.map((f) => (typeof f === "string" && !NodePath.isAbsolute(f) ? NodePath.resolve(configDir, f) : f));`,
    `  setupList.unshift(${JSON.stringify(VITEST_SETUP)});`,
    `  const rawGlobalSetup = testObj.globalSetup;`,
    `  const globalSetupList = (Array.isArray(rawGlobalSetup) ? rawGlobalSetup : rawGlobalSetup ? [rawGlobalSetup] : [])`,
    `    .filter((f) => typeof f === "string")`,
    `    .map((f) => (NodePath.isAbsolute(f) ? f : NodePath.resolve(configDir, f)));`,
    `  const resolvedTestDir = typeof testObj.dir === "string" ? NodePath.resolve(configDir, testObj.dir) : absScope;`,
    `  const sequenceHooks = testObj.sequence && typeof testObj.sequence.hooks === "string" ? testObj.sequence.hooks : null;`,
    `  try {`,
    `    NodeFS.writeFileSync(metaPath, JSON.stringify({ globalSetup: globalSetupList, existingConfig, sequenceHooks, resolvedTestDir }), "utf-8");`,
    `  } catch {}`,
    `  return { ...resolved, root: resolved?.root ?? absScope, test: { ...testObj, isolate: true, dir: resolvedTestDir, setupFiles: setupList } };`,
    `}`,
  ];
  NodeFS.writeFileSync(wrapperPath, `${lines.join("\n")}\n`, "utf-8");
  return wrapperPath;
}

function listVitestFilesViaCli(
  absScope: string,
  absGit: string,
  explicitConfig?: string,
): string[] | undefined {
  const vitestCmd = resolveVitestCommand(absScope);
  const args = [...vitestCmd.prefix, "list", "--filesOnly", "--json"];
  if (explicitConfig) {
    args.push("--config", NodePath.resolve(absScope, explicitConfig));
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
): string[] {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const fromCli = listVitestFilesViaCli(absScope, absGit, explicitConfig);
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
 * Reconcile Vitest tests using Vitest's own resolved config (`vitest list --filesOnly --json`)
 * while never dropping a recorded test file that still exists on disk.
 */
export function reconcileVitestTests(
  scopeRoot: string,
  gitRoot: string,
  graph: DependencyGraph | undefined,
  explicitConfig?: string,
): DiscoveredTest[] {
  const absGit = NodePath.resolve(gitRoot);
  const diskFiles = discoverVitestTestFiles(scopeRoot, gitRoot, explicitConfig);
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
): Promise<DependencyGraph> {
  const absScope = NodePath.resolve(scopeRoot);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(absScope) ?? absScope;
  const scopeRel = NodePath.relative(gitRoot, absScope).replaceAll("\\", "/") || ".";

  const shardDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-vitest-shards-"));
  const vitestCmd = resolveVitestCommand(absScope);
  const wrapperConfig = writeWrapperConfig(shardDir, absScope, explicitConfig);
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
    if (sequenceHooksList) {
      for (const t of tests) {
        t.unskippable = true;
      }
    }
    tests.sort((a, b) => a.id.localeCompare(b.id));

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

    const testFileHashes: Record<string, string> = {};
    for (const rel of [...refTestFiles].sort()) {
      testFileHashes[rel] = hashRawFile(NodePath.join(gitRoot, rel));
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
      version: 2,
      language: "ts",
      baseCommit: vcs.getHeadCommit(gitRoot) ?? "NO_GIT_HEAD",
      hmacKeyFingerprint: keyFingerprint,
      meta: {
        scope: scopeRel,
        os: process.platform,
        arch: process.arch,
        runtimeVersion: `node-${process.version}`,
        adapterVersion: "0.4.0",
      },
      globalHashes,
      envSnapshot,
      dirHashes,
      fileHashes,
      assetHashes,
      testFileHashes,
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
      // Convert gitRoot-relative paths to scopeRoot-relative paths for Vitest CLI
      const scopeFiles = files.map((f) =>
        NodePath.relative(absScope, NodePath.join(absGit, f)).replaceAll("\\", "/"),
      );
      args.push(...scopeFiles);
    } else {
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
