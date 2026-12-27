#!/usr/bin/env node
/**
 * Standalone selective lint and exported-signature typecheck entrypoint.
 * Kept separate from src/cli.ts and src/action-entry.ts so merge onto main stays additive.
 *
 * Usage:
 *   node src/lint-entry.ts [--tool auto|biome|eslint|ruff|prettier|tsc] [--base <ref>] [--scope <dir>]
 */
import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import {
  isLintableFile,
  isLintConfigFile,
  type LintTool,
  lintModeForTool,
} from "./domain/lint-selector.ts";

function parseFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function parseLintTool(raw: string | undefined): LintTool | "auto" {
  const norm = (raw ?? "auto").toLowerCase();
  if (
    norm === "auto" ||
    norm === "biome" ||
    norm === "eslint" ||
    norm === "ruff" ||
    norm === "prettier" ||
    norm === "tsc" ||
    norm === "rustfmt" ||
    norm === "clippy"
  ) {
    return norm;
  }
  throw new Error(`unknown lint tool: ${raw}`);
}

function gitOut(cwd: string, args: string[]): string | undefined {
  const proc = spawnSync("git", args, {
    cwd,
    encoding: "utf-8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (proc.status !== 0) return undefined;
  return proc.stdout;
}

function cheapChangedFiles(
  cwd: string,
  base: string,
): { root: string; files: string[] } | undefined {
  const root = gitOut(cwd, ["rev-parse", "--show-toplevel"])?.trim();
  if (!root) return undefined;
  const sha = gitOut(root, ["rev-parse", "--verify", `${base}^{commit}`])?.trim();
  if (!sha) return undefined;
  const diff = gitOut(root, [
    "-c",
    "core.quotePath=false",
    "diff",
    "--name-only",
    "-z",
    "--no-renames",
    sha,
  ]);
  const untracked = gitOut(root, [
    "-c",
    "core.quotePath=false",
    "ls-files",
    "--others",
    "--exclude-standard",
    "-z",
  ]);
  if (diff === undefined || untracked === undefined) return undefined;
  const changed = new Set<string>();
  for (const entry of `${diff}${untracked}`.split("\0")) {
    const norm = entry.replaceAll("\\", "/");
    if (norm) changed.add(norm);
  }
  return { root, files: [...changed] };
}

function canSkipWithoutRunner(scope: string, tool: LintTool | "auto", base: string): boolean {
  if (tool === "tsc" || tool === "auto") return false;
  if (lintModeForTool(tool) !== "single-file") return false;
  const changed = cheapChangedFiles(scope, base);
  if (!changed) return false;
  if (changed.files.some((file) => isLintConfigFile(file))) return false;
  return !changed.files.some(
    (file) => isLintableFile(file, tool) && NodeFS.existsSync(NodePath.join(changed.root, file)),
  );
}

export async function runLintCli(args: string[]): Promise<number> {
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(
      "Usage: sfci lint [--tool auto|biome|eslint|ruff|prettier|tsc|rustfmt|clippy] [--base <ref>] [--scope <dir>]\n",
    );
    return 0;
  }

  const tool = parseLintTool(parseFlag(args, "--tool") ?? "auto");
  const base = parseFlag(args, "--base") ?? "HEAD";
  const scope = NodePath.resolve(parseFlag(args, "--scope") ?? process.cwd());

  if (canSkipWithoutRunner(scope, tool, base)) {
    process.stdout.write("sfci lint: 0 files to lint (skipped 100%)\n");
    return 0;
  }

  const { runSelectiveLint } = await import("./adapters/lint/lint-runner.ts");
  const result = await runSelectiveLint({
    cwd: scope,
    tool,
    base,
    scope: ".",
  });
  process.stdout.write(result.stdout);
  return result.exitCode;
}

if (
  process.argv[1] &&
  NodeURL.pathToFileURL(NodePath.resolve(process.argv[1])).href === import.meta.url
) {
  runLintCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
      process.exitCode = 1;
    });
}
