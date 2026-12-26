#!/usr/bin/env node
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { selectAffectedTests } from "./domain/selector.ts";
import type {
  AstHasherPort,
  DependencyGraph,
  DiscoveredTest,
  FileHashes,
  WorkspaceSnapshot,
} from "./domain/types.ts";
import { PythonAstHasher } from "./adapters/python/py-hasher-port.ts";
import { hashDirListing, hashRawFile, hmacEnvValue } from "./adapters/shared/crypto.ts";
import { JsonGraphStore } from "./adapters/store/json-store.ts";
import { OxcAstHasher } from "./adapters/ts/oxc-hasher.ts";
import { discoverVitestTests, recordVitestGraph } from "./adapters/ts/vitest-runner.ts";
import { GitVcsAdapter } from "./adapters/vcs/git-vcs.ts";

class CompositeAstHasher implements AstHasherPort {
  private readonly hashers: AstHasherPort[];
  constructor(hashers: AstHasherPort[]) {
    this.hashers = hashers;
  }
  canHash(relPath: string): boolean {
    return this.hashers.some((h) => h.canHash(relPath));
  }
  async hashSource(relPath: string, code: string): Promise<FileHashes> {
    const match = this.hashers.find((h) => h.canHash(relPath));
    if (!match) throw new Error(`No AST hasher registered for ${relPath}`);
    return match.hashSource(relPath, code);
  }
}

function parseFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function buildSnapshot(
  graph: DependencyGraph,
  repoRoot: string,
  discoveredTests?: DiscoveredTest[],
): WorkspaceSnapshot {
  const vcs = new GitVcsAdapter();
  const baseCommitValid = vcs.isCommitReachable(repoRoot, graph.baseCommit);
  const changedFiles = baseCommitValid ? vcs.getChangedFilesSince(repoRoot, graph.baseCommit) : [];

  const globalHashes: Record<string, string> = {};
  for (const key of Object.keys(graph.globalHashes)) {
    if (key.startsWith("runtime:")) {
      // Preserve runtime key comparison when graph records it
      globalHashes[key] = graph.globalHashes[key]!;
      continue;
    }
    globalHashes[key] = hashRawFile(NodePath.join(repoRoot, key));
  }

  const hmacKey = process.env.SFCI_HMAC_KEY || graph.envHmacKey;
  const currentEnv: Record<string, string | null> = {};
  for (const key of Object.keys(graph.envSnapshot)) {
    currentEnv[key] = hmacEnvValue(hmacKey, process.env[key]);
  }

  const currentDirHashes: Record<string, string> = {};
  for (const dir of Object.keys(graph.dirHashes)) {
    currentDirHashes[dir] = hashDirListing(NodePath.join(repoRoot, dir));
  }

  return {
    baseCommitValid,
    baseCommitError: baseCommitValid
      ? undefined
      : `baseCommit ${graph.baseCommit} is stale, unreachable, or not an ancestor of HEAD`,
    changedFiles,
    globalHashes,
    currentEnv,
    currentDirHashes,
    discoveredTests,
    readText: (relPath: string) => {
      const full = NodePath.join(repoRoot, relPath);
      if (!NodeFS.existsSync(full)) return undefined;
      try {
        if (!NodeFS.statSync(full).isFile()) return undefined;
        return NodeFS.readFileSync(full, "utf-8");
      } catch {
        return undefined;
      }
    },
    hashRawFile: (relPath: string) => hashRawFile(NodePath.join(repoRoot, relPath)),
  };
}

async function cmdSelect(args: string[]): Promise<number> {
  const graphPath = parseFlag(args, "--graph");
  const repoRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const discoveredPath = parseFlag(args, "--discovered");
  const alwaysRunRaw = parseFlag(args, "--always-run");

  if (!graphPath) {
    process.stderr.write("Usage: sfci select --graph <path> [--repo <dir>] [--discovered <json>]\n");
    return 2;
  }

  const store = new JsonGraphStore();
  const graph = store.load(NodePath.resolve(graphPath));
  if (!graph) {
    process.stderr.write(`Graph file not found: ${graphPath}\n`);
    return 2;
  }

  let discoveredTests: DiscoveredTest[] | undefined;
  if (discoveredPath) {
    const raw = NodeFS.readFileSync(NodePath.resolve(discoveredPath), "utf-8");
    discoveredTests = JSON.parse(raw) as DiscoveredTest[];
  }

  const snapshot = buildSnapshot(graph, repoRoot, discoveredTests);
  const hasher = new CompositeAstHasher([new PythonAstHasher(), new OxcAstHasher(repoRoot)]);
  const alwaysRunPrefixes = alwaysRunRaw ? alwaysRunRaw.split(",").filter(Boolean) : undefined;

  const plan = await selectAffectedTests(graph, snapshot, hasher, { alwaysRunPrefixes });
  process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
  return 0;
}

async function cmdHash(args: string[]): Promise<number> {
  const repoRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const files = args.filter((a, i) => !a.startsWith("--") && args[i - 1] !== "--repo");
  if (files.length === 0) {
    process.stderr.write("Usage: sfci hash [--repo <dir>] <file...>\n");
    return 2;
  }
  const hasher = new CompositeAstHasher([new PythonAstHasher(), new OxcAstHasher(repoRoot)]);
  const out: Record<string, FileHashes> = {};
  for (const rel of files) {
    const full = NodePath.resolve(repoRoot, rel);
    const code = NodeFS.readFileSync(full, "utf-8");
    out[rel] = await hasher.hashSource(rel, code);
  }
  process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
  return 0;
}

async function cmdRecordVitest(args: string[]): Promise<number> {
  const repoRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const graphPath = NodePath.resolve(
    parseFlag(args, "--graph") ?? NodePath.join(repoRoot, ".sfci/graph.json"),
  );
  const graph = await recordVitestGraph(repoRoot, graphPath);
  process.stdout.write(
    `${JSON.stringify({ recorded: graph.tests.length, graphPath, baseCommit: graph.baseCommit }, null, 2)}\n`,
  );
  return 0;
}

async function cmdDiscoverVitest(args: string[]): Promise<number> {
  const repoRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const tests = discoverVitestTests(repoRoot);
  process.stdout.write(`${JSON.stringify(tests, null, 2)}\n`);
  return 0;
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  let code = 0;
  if (cmd === "select") {
    code = await cmdSelect(rest);
  } else if (cmd === "hash") {
    code = await cmdHash(rest);
  } else if (cmd === "record-vitest") {
    code = await cmdRecordVitest(rest);
  } else if (cmd === "discover-vitest") {
    code = await cmdDiscoverVitest(rest);
  } else {
    process.stderr.write("Usage: sfci <select|hash|record-vitest|discover-vitest> [options]\n");
    code = 2;
  }
  process.exitCode = code;
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exitCode = 1;
});
