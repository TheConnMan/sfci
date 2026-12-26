import { execFileSync, spawnSync } from "node:child_process";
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
  "dist",
  "build",
  "coverage",
  ".next",
  ".turbo",
  ".venv",
  "venv",
]);

export interface VitestCommand {
  bin: string;
  prefix: string[];
}

export interface VitestRunResult {
  exitCode: number;
  executedCount: number;
  totalCount: number;
  failedCount: number;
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

function writeWrapperConfig(shardDir: string, absScope: string, explicitConfig?: string): string {
  const existing = findVitestConfig(absScope, explicitConfig);
  const configDir = existing ? NodePath.dirname(existing) : absScope;

  const wrapperPath = NodePath.join(shardDir, "sfci.vitest.config.mjs");
  const lines = [
    `import NodePath from "node:path";`,
    existing
      ? `import userCfgMod from ${JSON.stringify(NodeURL.pathToFileURL(existing).href)};`
      : `const userCfgMod = {};`,
    `const configDir = ${JSON.stringify(configDir)};`,
    `const absScope = ${JSON.stringify(absScope)};`,
    `export default async function sfciVitestConfig(env) {`,
    `  const base = typeof userCfgMod === "function" ? await userCfgMod(env) : (userCfgMod?.default ?? userCfgMod ?? {});`,
    `  const resolved = typeof base === "function" ? await base(env) : base;`,
    `  const testObj = resolved?.test ?? {};`,
    `  const prevSetup = testObj.setupFiles;`,
    `  const rawList = Array.isArray(prevSetup) ? [...prevSetup] : prevSetup ? [prevSetup] : [];`,
    `  const setupList = rawList.map((f) => (typeof f === "string" && !NodePath.isAbsolute(f) ? NodePath.resolve(configDir, f) : f));`,
    `  setupList.push(${JSON.stringify(VITEST_SETUP)});`,
    `  return { ...resolved, root: resolved?.root ?? absScope, test: { ...testObj, dir: absScope, setupFiles: setupList } };`,
    `}`,
  ];
  NodeFS.writeFileSync(wrapperPath, `${lines.join("\n")}\n`, "utf-8");
  return wrapperPath;
}

export function discoverVitestTestFiles(scopeRoot: string, gitRoot: string): string[] {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const out: string[] = [];
  const walk = (dir: string) => {
    if (!NodeFS.existsSync(dir)) return;
    for (const ent of NodeFS.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_WALK_DIRS.has(ent.name)) continue;
      const full = NodePath.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (VITEST_TEST_FILE_RE.test(ent.name)) {
        const rel = NodePath.relative(absGit, full).replaceAll("\\", "/");
        if (!rel.startsWith("..")) out.push(rel);
      }
    }
  };
  walk(absScope);
  return out.sort();
}

/**
 * Fast git+filesystem reconciliation for Vitest selection (zero `vitest list --json` overhead).
 * Keeps recorded tests for still-existing files, drops deleted files, and adds synthetic
 * entries for brand-new test files so they always run.
 */
export function reconcileVitestTests(
  scopeRoot: string,
  gitRoot: string,
  graph: DependencyGraph | undefined,
): DiscoveredTest[] {
  const diskFiles = discoverVitestTestFiles(scopeRoot, gitRoot);
  const diskSet = new Set(diskFiles);
  if (!graph) {
    return diskFiles.map((f) => ({ id: `${f}::<file>`, file: f, name: f }));
  }

  const out: DiscoveredTest[] = [];
  const seenFiles = new Set<string>();
  const seenIds = new Set<string>();

  for (const t of graph.tests) {
    if (!diskSet.has(t.file)) continue;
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

  try {
    execFileSync(vitestCmd.bin, [...vitestCmd.prefix, "run", "--config", wrapperConfig], {
      cwd: absScope,
      stdio: "pipe",
      env: {
        ...process.env,
        SFCI_VITEST_SHARD_DIR: shardDir,
        SFCI_REPO_ROOT: absScope,
        SFCI_GIT_ROOT: gitRoot,
      },
    });

    const tests: TestRecord[] = [];
    for (const entry of NodeFS.readdirSync(shardDir)) {
      if (!entry.endsWith(".json")) continue;
      const parsed: unknown = JSON.parse(
        NodeFS.readFileSync(NodePath.join(shardDir, entry), "utf-8"),
      );
      tests.push(...parseShardTests(parsed));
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
    for (const rel of [...refSources].sort()) {
      const full = NodePath.join(gitRoot, rel);
      if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        if (hasher.canHash(rel)) {
          fileHashes[rel] = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
        } else {
          refAssets.add(rel);
        }
      }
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
      envSnapshot[k] = hmacEnvValue(envHmacKey, process.env[k]);
    }
    const keyFingerprint = refEnv.size > 0 ? hmacKeyFingerprint(envHmacKey) : "";

    const globalHashes: Record<string, string> = {
      ...collectGlobalFileHashes(gitRoot, absScope, JS_GLOBAL_FILES),
      "runtime:node": process.version,
      "runtime:os": process.platform,
      "runtime:arch": process.arch,
    };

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
        adapterVersion: "0.3.0",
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
    }

    const proc = spawnSync(vitestCmd.bin, args, {
      cwd: absScope,
      stdio: "inherit",
    });

    let totalCount = 0;
    let passedCount = 0;
    let failedCount = 0;
    if (NodeFS.existsSync(jsonOut)) {
      try {
        const report: unknown = JSON.parse(NodeFS.readFileSync(jsonOut, "utf-8"));
        if (isRecord(report)) {
          totalCount = typeof report["numTotalTests"] === "number" ? report["numTotalTests"] : 0;
          passedCount = typeof report["numPassedTests"] === "number" ? report["numPassedTests"] : 0;
          failedCount = typeof report["numFailedTests"] === "number" ? report["numFailedTests"] : 0;
        }
      } catch {
        // ignore JSON parse failure; exitCode governs
      }
    }

    return {
      exitCode: proc.status ?? 1,
      executedCount: passedCount + failedCount,
      totalCount,
      failedCount,
    };
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}
