import { execFileSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import type { DependencyGraph, DiscoveredTest, TestRecord } from "../../domain/types.ts";
import {
  generateEnvHmacKey,
  hashDirListing,
  hashRawFile,
  hmacEnvValue,
} from "../shared/crypto.ts";
import { JsonGraphStore } from "../store/json-store.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";
import { OxcAstHasher } from "./oxc-hasher.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const VITEST_SETUP = NodePath.join(THIS_DIR, "vitest-setup.ts");
const SFCI_ROOT = NodePath.resolve(THIS_DIR, "../../..");

export interface VitestCommand {
  bin: string;
  prefix: string[];
}

export function resolveVitestCommand(repoRoot: string): VitestCommand {
  let cur = NodePath.resolve(repoRoot);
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

function writeWrapperConfig(
  shardDir: string,
  absRoot: string,
  explicitConfig?: string,
): string {
  const existingCandidates = [
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.js",
    "vitest.config.mjs",
    "vite.config.ts",
    "vite.config.mts",
    "vite.config.js",
    "vite.config.mjs",
  ];
  const existing = explicitConfig
    ? NodePath.resolve(absRoot, explicitConfig)
    : existingCandidates
        .map((f) => NodePath.join(absRoot, f))
        .find((p) => NodeFS.existsSync(p));
  const configDir = existing ? NodePath.dirname(existing) : absRoot;

  const wrapperPath = NodePath.join(shardDir, "sfci.vitest.config.mjs");
  const lines = [
    `import NodePath from "node:path";`,
    existing
      ? `import userCfgMod from ${JSON.stringify(NodeURL.pathToFileURL(existing).href)};`
      : `const userCfgMod = {};`,
    `const configDir = ${JSON.stringify(configDir)};`,
    `const absRoot = ${JSON.stringify(absRoot)};`,
    `const base = typeof userCfgMod === "function" ? await userCfgMod({ mode: "test", command: "serve" }) : (userCfgMod.default ?? userCfgMod ?? {});`,
    `const resolved = typeof base === "function" ? await base({ mode: "test", command: "serve" }) : base;`,
    `const prevSetup = resolved?.test?.setupFiles;`,
    `const rawList = Array.isArray(prevSetup) ? [...prevSetup] : prevSetup ? [prevSetup] : [];`,
    `const setupList = rawList.map((f) => (typeof f === "string" && !NodePath.isAbsolute(f) ? NodePath.resolve(configDir, f) : f));`,
    `setupList.push(${JSON.stringify(VITEST_SETUP)});`,
    `export default { ...resolved, root: resolved?.root ?? absRoot, test: { ...(resolved?.test ?? {}), dir: absRoot, setupFiles: setupList } };`,
  ];
  NodeFS.writeFileSync(wrapperPath, `${lines.join("\n")}\n`, "utf-8");
  return wrapperPath;
}

export async function recordVitestGraph(
  repoRoot: string,
  graphPath: string,
  explicitConfig?: string,
): Promise<DependencyGraph> {
  const absRoot = NodePath.resolve(repoRoot);
  const shardDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-vitest-shards-"));
  const vitestCmd = resolveVitestCommand(absRoot);
  const wrapperConfig = writeWrapperConfig(shardDir, absRoot, explicitConfig);

  try {
    execFileSync(
      vitestCmd.bin,
      [...vitestCmd.prefix, "run", "--config", wrapperConfig],
      {
        cwd: absRoot,
        stdio: "pipe",
        env: {
          ...process.env,
          SFCI_VITEST_SHARD_DIR: shardDir,
          SFCI_REPO_ROOT: absRoot,
        },
      },
    );

    const tests: TestRecord[] = [];
    for (const entry of NodeFS.readdirSync(shardDir)) {
      if (!entry.endsWith(".json")) continue;
      const chunk = JSON.parse(
        NodeFS.readFileSync(NodePath.join(shardDir, entry), "utf-8"),
      ) as TestRecord[];
      tests.push(...chunk);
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

    const hasher = new OxcAstHasher(absRoot);
    const fileHashes: DependencyGraph["fileHashes"] = {};
    for (const rel of [...refSources].sort()) {
      const full = NodePath.join(absRoot, rel);
      if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        fileHashes[rel] = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
      }
    }

    const assetHashes: Record<string, string> = {};
    for (const rel of [...refAssets].sort()) {
      assetHashes[rel] = hashRawFile(NodePath.join(absRoot, rel));
    }

    const dirHashes: Record<string, string> = {};
    for (const rel of [...refDirs].sort()) {
      dirHashes[rel] = hashDirListing(NodePath.join(absRoot, rel));
    }

    const testFileHashes: Record<string, string> = {};
    for (const rel of [...refTestFiles].sort()) {
      testFileHashes[rel] = hashRawFile(NodePath.join(absRoot, rel));
    }

    const envHmacKey = process.env.SFCI_HMAC_KEY || generateEnvHmacKey();
    const envSnapshot: Record<string, string | null> = {};
    for (const k of [...refEnv].sort()) {
      envSnapshot[k] = hmacEnvValue(envHmacKey, process.env[k]);
    }

    const globalHashes: Record<string, string> = {};
    for (const cfg of [
      "package.json",
      "package-lock.json",
      "pnpm-lock.yaml",
      "yarn.lock",
      "tsconfig.json",
    ]) {
      const full = NodePath.join(absRoot, cfg);
      if (NodeFS.existsSync(full)) {
        globalHashes[cfg] = hashRawFile(full);
      }
    }

    const vcs = new GitVcsAdapter();
    const graph: DependencyGraph = {
      version: 2,
      language: "ts",
      baseCommit: vcs.getHeadCommit(absRoot) ?? "NO_GIT_HEAD",
      envHmacKey,
      meta: {
        os: process.platform,
        arch: process.arch,
        runtimeVersion: `node-${process.version}`,
        adapterVersion: "0.2.0",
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

export function discoverVitestTests(repoRoot: string): DiscoveredTest[] {
  const absRoot = NodePath.resolve(repoRoot);
  const vitestCmd = resolveVitestCommand(absRoot);
  const out = execFileSync(vitestCmd.bin, [...vitestCmd.prefix, "list", "--json"], {
    cwd: absRoot,
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  const parsed = JSON.parse(out) as Array<{ file: string; name: string }>;
  return parsed.map((entry) => {
    const rel = NodePath.isAbsolute(entry.file)
      ? NodePath.relative(absRoot, entry.file).replaceAll("\\", "/")
      : entry.file.replaceAll("\\", "/");
    return {
      id: `${rel}::${entry.name}`,
      file: rel,
      name: entry.name,
    };
  });
}
