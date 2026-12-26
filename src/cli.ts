#!/usr/bin/env node
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { selectAffectedTests } from "./domain/selector.ts";
import type { DiscoveredTest, FileHashes } from "./domain/types.ts";
import { buildWorkspaceSnapshot, CompositeAstHasher } from "./adapters/shared/runtime.ts";
import { JsonGraphStore } from "./adapters/store/json-store.ts";
import { discoverVitestTests, recordVitestGraph } from "./adapters/ts/vitest-runner.ts";

function parseFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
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

  const graph = new JsonGraphStore().load(NodePath.resolve(graphPath));
  if (!graph) {
    process.stderr.write(`Graph file not found: ${graphPath}\n`);
    return 2;
  }

  const discoveredTests = discoveredPath
    ? (JSON.parse(NodeFS.readFileSync(NodePath.resolve(discoveredPath), "utf-8")) as DiscoveredTest[])
    : undefined;

  const snapshot = buildWorkspaceSnapshot(graph, repoRoot, discoveredTests);
  const hasher = new CompositeAstHasher(repoRoot);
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
  const hasher = new CompositeAstHasher(repoRoot);
  const out: Record<string, FileHashes> = {};
  for (const rel of files) {
    const full = NodePath.resolve(repoRoot, rel);
    out[rel] = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
  }
  process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
  return 0;
}

async function cmdRecordVitest(args: string[]): Promise<number> {
  const repoRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const graphPath = NodePath.resolve(
    parseFlag(args, "--graph") ?? NodePath.join(repoRoot, ".sfci/graph.json"),
  );
  const configPath = parseFlag(args, "--config");
  const graph = await recordVitestGraph(repoRoot, graphPath, configPath);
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
