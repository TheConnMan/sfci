#!/usr/bin/env node
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { PythonAstHasher } from "./adapters/python/py-hasher-port.ts";
import { discoverRustTests, recordRustGraph } from "./adapters/rust/cargo-runner.ts";
import {
  buildWorkspaceSnapshot,
  CompositeAstHasher,
  validateGraphProvenance,
} from "./adapters/shared/runtime.ts";
import { JsonGraphStore } from "./adapters/store/json-store.ts";
import { reconcileVitestTests, recordVitestGraph } from "./adapters/ts/vitest-runner.ts";
import { GitVcsAdapter } from "./adapters/vcs/git-vcs.ts";
import { selectAffectedTests } from "./domain/selector.ts";
import type { DiscoveredTest, FileHashes } from "./domain/types.ts";
import { runLintCli } from "./lint-entry.ts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function parseDiscoveredTests(raw: unknown): DiscoveredTest[] {
  if (!Array.isArray(raw)) throw new Error("Invalid discovered tests JSON: expected array");
  const out: DiscoveredTest[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    const id = item["id"];
    const file = item["file"];
    const name = item["name"];
    if (typeof id === "string" && typeof file === "string" && typeof name === "string") {
      out.push({ id, file, name });
    }
  }
  return out;
}

async function cmdSelect(args: string[]): Promise<number> {
  const graphPath = parseFlag(args, "--graph");
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const discoveredPath = parseFlag(args, "--discovered");
  const alwaysRunRaw = parseFlag(args, "--always-run");

  if (!graphPath) {
    process.stderr.write(
      "Usage: sfci select --graph <path> [--repo <dir>] [--discovered <json>]\n",
    );
    return 2;
  }

  const graph = new JsonGraphStore().load(NodePath.resolve(graphPath));
  if (!graph) {
    process.stderr.write(`Graph file not found: ${graphPath}\n`);
    return 2;
  }

  const discoveredTests = discoveredPath
    ? parseDiscoveredTests(
        JSON.parse(NodeFS.readFileSync(NodePath.resolve(discoveredPath), "utf-8")),
      )
    : undefined;

  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const scopeRel = NodePath.relative(gitRoot, scopeRoot).replaceAll("\\", "/") || ".";
  const provErr = validateGraphProvenance(graph, undefined, scopeRel);
  if (provErr) {
    const targets = (discoveredTests ?? graph.tests).map((t) => ({
      testId: t.id,
      file: t.file,
      name: t.name,
      why: provErr,
    }));
    process.stdout.write(
      `${JSON.stringify(
        {
          runAll: true,
          runAllReason: provErr,
          changedSymbols: [],
          selected: targets,
          skippedCount: 0,
          totalCount: targets.length,
          fileLevelWouldRunCount: targets.length,
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }

  const snapshot = buildWorkspaceSnapshot(graph, scopeRoot, discoveredTests);

  // Batch-hash all changed known .py source files and test files in single python3 invocations
  const changedPyFiles = snapshot.changedFiles.filter(
    (rel) => rel.endsWith(".py") && Object.hasOwn(graph.fileHashes, rel),
  );
  const pyBatch =
    changedPyFiles.length > 0 ? PythonAstHasher.batchHashFiles(gitRoot, changedPyFiles) : undefined;
  const changedPyTestFiles = snapshot.changedFiles.filter(
    (rel) =>
      rel.endsWith(".py") &&
      graph.testFileBodies !== undefined &&
      Object.hasOwn(graph.testFileBodies, rel),
  );
  const pyBodiesBatch =
    changedPyTestFiles.length > 0
      ? PythonAstHasher.batchHashTestFiles(gitRoot, changedPyTestFiles)
      : undefined;

  const hasher = new CompositeAstHasher(scopeRoot, pyBatch, pyBodiesBatch);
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
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const graphPath = NodePath.resolve(
    parseFlag(args, "--graph") ?? NodePath.join(scopeRoot, ".sfci/graph.json"),
  );
  const configPath = parseFlag(args, "--config");
  const graph = await recordVitestGraph(scopeRoot, graphPath, configPath);
  process.stdout.write(
    `${JSON.stringify({ recorded: graph.tests.length, graphPath, baseCommit: graph.baseCommit }, null, 2)}\n`,
  );
  return 0;
}

async function cmdDiscoverVitest(args: string[]): Promise<number> {
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const graphPath = parseFlag(args, "--graph");
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const graph = graphPath ? new JsonGraphStore().load(NodePath.resolve(graphPath)) : undefined;
  const tests = reconcileVitestTests(scopeRoot, gitRoot, graph);
  process.stdout.write(`${JSON.stringify(tests, null, 2)}\n`);
  return 0;
}

async function cmdRecordRust(args: string[]): Promise<number> {
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const graphPath = NodePath.resolve(
    parseFlag(args, "--graph") ?? NodePath.join(scopeRoot, ".sfci/graph.json"),
  );
  const graph = await recordRustGraph(scopeRoot, graphPath);
  process.stdout.write(
    `${JSON.stringify({ recorded: graph.tests.length, graphPath, baseCommit: graph.baseCommit }, null, 2)}\n`,
  );
  return 0;
}

async function cmdDiscoverRust(args: string[]): Promise<number> {
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const tests = discoverRustTests(scopeRoot, gitRoot);
  process.stdout.write(`${JSON.stringify(tests, null, 2)}\n`);
  return 0;
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  let code = 0;
  if (cmd === "select") {
    code = await cmdSelect(rest);
  } else if (cmd === "lint") {
    code = await runLintCli(rest);
  } else if (cmd === "hash") {
    code = await cmdHash(rest);
  } else if (cmd === "record-vitest") {
    code = await cmdRecordVitest(rest);
  } else if (cmd === "discover-vitest") {
    code = await cmdDiscoverVitest(rest);
  } else if (cmd === "record-rust") {
    code = await cmdRecordRust(rest);
  } else if (cmd === "discover-rust") {
    code = await cmdDiscoverRust(rest);
  } else {
    process.stderr.write(
      "Usage: sfci <select|lint|hash|record-vitest|discover-vitest|record-rust|discover-rust> [options]\n",
    );
    code = 2;
  }
  process.exitCode = code;
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
  process.exitCode = 1;
});
