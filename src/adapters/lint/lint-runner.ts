import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import {
  isLintableFile,
  isLintConfigFile,
  type LintSelectionPlan,
  type LintTool,
  lintModeForTool,
  type SignatureSnapshot,
  selectAffectedLintFiles,
} from "../../domain/lint-selector.ts";
import { loadCargoWorkspace } from "../rust/cargo-runner.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const SFCI_ROOT = NodePath.resolve(THIS_DIR, "../../..");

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
  "__pycache__",
  ".pytest_cache",
  "target",
]);

const RESOLVE_EXTENSIONS = [
  "",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".d.ts",
];

export interface LintCommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface LintCommandRunner {
  run(tool: LintTool, files: string[], cwd: string, runAll: boolean): LintCommandResult;
}

export interface SelectiveLintOptions {
  cwd: string;
  tool: LintTool | "auto";
  base?: string | undefined;
  scope?: string | undefined;
  runner?: LintCommandRunner | undefined;
}

export interface SelectiveLintResult {
  exitCode: number;
  plan: LintSelectionPlan;
  tool: LintTool;
  wallMs: number;
  stdout: string;
}

function toPosix(p: string): string {
  return p.replaceAll("\\", "/");
}

function walkFiles(root: string): string[] {
  const out: string[] = [];
  const visit = (dir: string): void => {
    let entries: NodeFS.Dirent[];
    try {
      entries = NodeFS.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (SKIP_WALK_DIRS.has(entry.name)) continue;
      const full = NodePath.join(dir, entry.name);
      if (entry.isDirectory()) visit(full);
      else if (entry.isFile() || entry.isSymbolicLink()) out.push(full);
    }
  };
  visit(root);
  return out;
}

function relFrom(root: string, abs: string): string {
  return toPosix(NodePath.relative(root, abs));
}

function readText(abs: string): string | undefined {
  try {
    if (!NodeFS.existsSync(abs) || !NodeFS.statSync(abs).isFile()) return undefined;
    return NodeFS.readFileSync(abs, "utf-8");
  } catch {
    return undefined;
  }
}

function gitShow(repoRoot: string, commit: string, relPath: string): string | undefined {
  const proc = spawnSync("git", ["-c", "core.quotePath=false", "show", `${commit}:${relPath}`], {
    cwd: repoRoot,
    encoding: "utf-8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (proc.status !== 0) return undefined;
  return proc.stdout;
}

function resolveCommit(repoRoot: string, ref: string): string | undefined {
  const proc = spawnSync("git", ["rev-parse", "--verify", `${ref}^{commit}`], {
    cwd: repoRoot,
    encoding: "utf-8",
  });
  if (proc.status !== 0) return undefined;
  const sha = proc.stdout.trim();
  return sha.length > 0 ? sha : undefined;
}

function rootHas(roots: string[], name: string): boolean {
  return roots.some((root) => NodeFS.existsSync(NodePath.join(root, name)));
}

function rootHasPrefix(roots: string[], prefix: string): boolean {
  for (const root of roots) {
    let names: string[] = [];
    try {
      names = NodeFS.readdirSync(root);
    } catch {
      continue;
    }
    if (names.some((n) => n === prefix || n.startsWith(prefix))) return true;
  }
  return false;
}

function detectTools(scopeRoot: string, gitRoot: string): LintTool[] {
  const roots = scopeRoot === gitRoot ? [scopeRoot] : [scopeRoot, gitRoot];
  const found: LintTool[] = [];
  if (rootHas(roots, "biome.json") || rootHas(roots, "biome.jsonc")) found.push("biome");
  if (
    rootHasPrefix(roots, "eslint.config") ||
    rootHas(roots, ".eslintrc") ||
    rootHas(roots, ".eslintrc.js") ||
    rootHas(roots, ".eslintrc.cjs") ||
    rootHas(roots, ".eslintrc.json")
  ) {
    found.push("eslint");
  }
  if (rootHas(roots, "ruff.toml") || rootHas(roots, ".ruff.toml")) {
    found.push("ruff");
  } else if (rootHas(roots, "pyproject.toml")) {
    const text =
      readText(NodePath.join(scopeRoot, "pyproject.toml")) ??
      readText(NodePath.join(gitRoot, "pyproject.toml")) ??
      "";
    if (text.includes("ruff")) found.push("ruff");
  }
  if (
    rootHasPrefix(roots, ".prettierrc") ||
    rootHas(roots, "prettier.config.js") ||
    rootHas(roots, "prettier.config.cjs") ||
    rootHas(roots, "prettier.config.mjs")
  ) {
    found.push("prettier");
  }
  if (rootHas(roots, "tsconfig.json")) found.push("tsc");
  if (rootHas(roots, "Cargo.toml")) {
    found.push("rustfmt");
    found.push("clippy");
  }
  if (found.length === 0) {
    if (rootHas(roots, "pyproject.toml") || walkFiles(scopeRoot).some((f) => f.endsWith(".py"))) {
      found.push("ruff");
    } else {
      found.push("biome");
    }
  }
  return found;
}

function resolveBin(cwd: string, gitRoot: string, names: string[]): string | undefined {
  const dirs = [
    NodePath.join(cwd, "node_modules", ".bin"),
    NodePath.join(gitRoot, "node_modules", ".bin"),
    NodePath.join(SFCI_ROOT, "node_modules", ".bin"),
  ];
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = NodePath.join(dir, name);
      if (NodeFS.existsSync(candidate)) return candidate;
    }
  }
  for (const name of names) {
    const proc = spawnSync("which", [name], { encoding: "utf-8" });
    if (proc.status === 0 && proc.stdout.trim()) return proc.stdout.trim();
  }
  return undefined;
}

function spawnTool(command: string, args: string[], cwd: string): LintCommandResult {
  const proc = spawnSync(command, args, {
    cwd,
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  });
  return {
    exitCode: proc.status ?? 1,
    stdout: proc.stdout ?? "",
    stderr: proc.stderr ?? "",
  };
}

function findTsconfig(scopeRoot: string, gitRoot: string): string | undefined {
  const candidates = [
    NodePath.join(scopeRoot, "tsconfig.json"),
    NodePath.join(gitRoot, "tsconfig.json"),
  ];
  for (const c of candidates) {
    if (NodeFS.existsSync(c)) return c;
  }
  return undefined;
}

function resolveImportPath(
  fromRel: string,
  spec: string,
  existing: Set<string>,
): string | undefined {
  if (!spec.startsWith(".")) return undefined;
  const fromDir = NodePath.posix.dirname(fromRel);
  const joined = NodePath.posix.normalize(NodePath.posix.join(fromDir, spec));
  const stripped = joined.replace(/\.(?:[cm]?js)$/i, "");
  const candidates = new Set<string>();
  for (const ext of RESOLVE_EXTENSIONS) {
    candidates.add(`${joined}${ext}`);
    candidates.add(`${stripped}${ext}`);
    candidates.add(`${joined}/index${ext === "" ? ".ts" : ext}`);
    candidates.add(`${stripped}/index${ext === "" ? ".ts" : ext}`);
  }
  for (const c of candidates) {
    const norm = toPosix(c);
    if (existing.has(norm)) return norm;
  }
  return undefined;
}

function hasCycle(graph: Map<string, string[]>): boolean {
  const visiting = new Set<string>();
  const visited = new Set<string>();
  const visit = (node: string): boolean => {
    if (visiting.has(node)) return true;
    if (visited.has(node)) return false;
    visiting.add(node);
    for (const next of graph.get(node) ?? []) {
      if (visit(next)) return true;
    }
    visiting.delete(node);
    visited.add(node);
    return false;
  };
  for (const node of graph.keys()) {
    if (visit(node)) return true;
  }
  return false;
}

function runTsc(cwd: string, gitRoot: string, files: string[], runAll: boolean): LintCommandResult {
  const bin = resolveBin(cwd, gitRoot, ["tsc", "tsgo"]);
  if (!bin) return { exitCode: 2, stdout: "", stderr: "tsc binary not found\n" };
  const tsconfig = findTsconfig(cwd, gitRoot);
  if (runAll) {
    const args = tsconfig
      ? ["--noEmit", "--pretty", "false", "-p", tsconfig]
      : ["--noEmit", "--pretty", "false"];
    return spawnTool(bin, args, cwd);
  }
  if (files.length === 0) return { exitCode: 0, stdout: "", stderr: "" };

  const absFiles = files.map((f) => NodePath.resolve(gitRoot, f));
  const tmpName = `.sfci-tsconfig-${process.pid}-${Math.random().toString(36).slice(2, 8)}.json`;
  const tmpConfig = NodePath.join(cwd, tmpName);
  try {
    const config: Record<string, unknown> = tsconfig
      ? {
          extends: toPosix(NodePath.relative(cwd, tsconfig)).startsWith(".")
            ? toPosix(NodePath.relative(cwd, tsconfig))
            : `./${toPosix(NodePath.relative(cwd, tsconfig))}`,
          compilerOptions: {
            noEmit: true,
          },
          include: [],
          exclude: [],
          files: absFiles,
        }
      : {
          compilerOptions: {
            noEmit: true,
            strict: true,
            skipLibCheck: true,
            module: "NodeNext",
            moduleResolution: "NodeNext",
            target: "ES2023",
            allowImportingTsExtensions: true,
          },
          include: [],
          exclude: [],
          files: absFiles,
        };
    NodeFS.writeFileSync(tmpConfig, `${JSON.stringify(config, null, 2)}\n`);
    return spawnTool(bin, ["--noEmit", "--pretty", "false", "-p", tmpConfig], cwd);
  } finally {
    NodeFS.rmSync(tmpConfig, { force: true });
  }
}

export class DefaultLintCommandRunner implements LintCommandRunner {
  run(tool: LintTool, files: string[], cwd: string, runAll: boolean): LintCommandResult {
    const gitRoot = new GitVcsAdapter().getRepoRoot(cwd) ?? cwd;
    const relFiles = files.map((f) => {
      const rel = toPosix(NodePath.relative(cwd, NodePath.resolve(gitRoot, f)));
      return rel || ".";
    });
    if (tool === "biome") {
      const bin = resolveBin(cwd, gitRoot, ["biome"]);
      if (!bin) return { exitCode: 2, stdout: "", stderr: "biome binary not found\n" };
      return spawnTool(bin, runAll ? ["check"] : ["check", ...relFiles], cwd);
    }
    if (tool === "eslint") {
      const bin = resolveBin(cwd, gitRoot, ["eslint"]);
      if (!bin) return { exitCode: 2, stdout: "", stderr: "eslint binary not found\n" };
      return spawnTool(bin, runAll ? ["."] : relFiles, cwd);
    }
    if (tool === "ruff") {
      const bin = resolveBin(cwd, gitRoot, ["ruff"]);
      if (!bin) return { exitCode: 2, stdout: "", stderr: "ruff binary not found\n" };
      return spawnTool(bin, runAll ? ["check", "."] : ["check", ...relFiles], cwd);
    }
    if (tool === "prettier") {
      const bin = resolveBin(cwd, gitRoot, ["prettier"]);
      if (!bin) return { exitCode: 2, stdout: "", stderr: "prettier binary not found\n" };
      return spawnTool(bin, runAll ? ["--check", "."] : ["--check", ...relFiles], cwd);
    }
    if (tool === "rustfmt") {
      return runRustfmt(cwd, gitRoot, relFiles, runAll);
    }
    if (tool === "clippy") {
      return runClippy(cwd, gitRoot, files, runAll);
    }
    return runTsc(cwd, gitRoot, files, runAll);
  }
}

function runRustfmt(
  cwd: string,
  gitRoot: string,
  relFiles: string[],
  runAll: boolean,
): LintCommandResult {
  const hasCargo =
    NodeFS.existsSync(NodePath.join(cwd, "Cargo.toml")) ||
    NodeFS.existsSync(NodePath.join(gitRoot, "Cargo.toml"));
  if (runAll && hasCargo) {
    const cargoBin = resolveBin(cwd, gitRoot, ["cargo"]);
    if (!cargoBin) return { exitCode: 2, stdout: "", stderr: "cargo binary not found\n" };
    return spawnTool(cargoBin, ["fmt", "--all", "--", "--check"], cwd);
  }
  const rustfmtBin = resolveBin(cwd, gitRoot, ["rustfmt"]);
  if (!rustfmtBin) return { exitCode: 2, stdout: "", stderr: "rustfmt binary not found\n" };
  let edition = "2021";
  if (hasCargo) {
    try {
      const ws = loadCargoWorkspace(cwd, gitRoot);
      const firstEdition = ws.packages[0]?.edition;
      if (firstEdition) edition = firstEdition;
    } catch {
      // fall back to default edition
    }
  }
  return spawnTool(rustfmtBin, ["--edition", edition, "--check", ...relFiles], cwd);
}

function runClippy(
  cwd: string,
  gitRoot: string,
  files: string[],
  runAll: boolean,
): LintCommandResult {
  const cargoBin = resolveBin(cwd, gitRoot, ["cargo"]);
  if (!cargoBin) return { exitCode: 2, stdout: "", stderr: "cargo binary not found\n" };
  if (runAll) {
    return spawnTool(
      cargoBin,
      ["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
      cwd,
    );
  }
  try {
    const ws = loadCargoWorkspace(cwd, gitRoot);
    const affectedCrates = new Set<string>();
    let failOpen = false;
    for (const rel of files) {
      const owner = ws.packages.find((pkg) => pkg.allRsFiles.includes(rel));
      if (!owner || owner.isProcMacro) {
        failOpen = true;
        break;
      }
      const dependents = ws.transitiveDependents.get(owner.name) ?? new Set([owner.name]);
      for (const dep of dependents) affectedCrates.add(dep);
    }
    if (failOpen || affectedCrates.size === 0) {
      return spawnTool(
        cargoBin,
        ["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
        cwd,
      );
    }
    const pkgFlags: string[] = [];
    for (const crate of [...affectedCrates].sort()) {
      pkgFlags.push("-p", crate);
    }
    return spawnTool(
      cargoBin,
      ["clippy", ...pkgFlags, "--all-targets", "--", "-D", "warnings"],
      cwd,
    );
  } catch {
    return spawnTool(
      cargoBin,
      ["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
      cwd,
    );
  }
}

function formatPlanLine(tool: LintTool, plan: LintSelectionPlan): string {
  if (!plan.runAll && plan.files.length === 0) {
    return "sfci lint: 0 files to lint (skipped 100%)";
  }
  const skipPct =
    plan.totalCount === 0 ? 0 : Math.round((plan.skippedCount / plan.totalCount) * 1000) / 10;
  if (plan.runAll) {
    return `sfci lint: tool=${tool} runAll=true reason=${plan.runAllReason ?? "fail-open"} files=${plan.selectedCount}/${plan.totalCount} skipped=0.0%`;
  }
  return `sfci lint: tool=${tool} runAll=false files=${plan.selectedCount}/${plan.totalCount} skipped=${skipPct.toFixed(1)}%`;
}

function expandWithDependencies(
  selected: string[],
  importers: Record<string, string[]>,
  allLintableFiles: string[],
): string[] {
  const existing = new Set(allLintableFiles);
  const importsOf = new Map<string, string[]>();
  for (const [target, importerList] of Object.entries(importers)) {
    for (const importer of importerList) {
      const list = importsOf.get(importer);
      if (list) list.push(target);
      else importsOf.set(importer, [target]);
    }
  }
  const out = new Set(selected);
  const stack = [...selected];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) continue;
    for (const dep of importsOf.get(current) ?? []) {
      if (!existing.has(dep) || out.has(dep)) continue;
      out.add(dep);
      stack.push(dep);
    }
  }
  return [...out].sort();
}

function snapshotChanged(snap: SignatureSnapshot | undefined): boolean {
  if (!snap) return true;
  if (snap.parseError) return true;
  if (snap.current === undefined || snap.previous === undefined) return true;
  return snap.current !== snap.previous;
}

async function hashChangedSignatures(
  gitRoot: string,
  baseCommit: string,
  changedFiles: string[],
  tool: LintTool,
): Promise<Record<string, SignatureSnapshot>> {
  const api = await import("../ts/signature-hasher.ts");
  const signatures: Record<string, SignatureSnapshot> = {};
  for (const file of changedFiles) {
    if (!isLintableFile(file, tool) || !api.canHashSignature(file)) continue;
    const snap: SignatureSnapshot = {};
    const currentCode = readText(NodePath.join(gitRoot, file));
    if (currentCode !== undefined) {
      try {
        snap.current = api.hashExportedSignature(file, currentCode);
      } catch {
        snap.parseError = true;
      }
    }
    const previousCode = gitShow(gitRoot, baseCommit, file);
    if (previousCode !== undefined) {
      try {
        snap.previous = api.hashExportedSignature(file, previousCode);
      } catch {
        snap.parseError = true;
      }
    }
    signatures[file] = snap;
  }
  return signatures;
}

async function buildImportGraph(
  lintableAbs: string[],
  gitRoot: string,
): Promise<{
  importers: Record<string, string[]>;
  importGraphUnresolvable: boolean;
  importGraphUnresolvableReason?: string;
}> {
  const api = await import("../ts/signature-hasher.ts");
  const existing = new Set(lintableAbs.map((abs) => relFrom(gitRoot, abs)));
  const importers: Record<string, string[]> = {};
  const barrelGraph = new Map<string, string[]>();
  let importGraphUnresolvable = false;
  let importGraphUnresolvableReason: string | undefined;

  const addImporter = (target: string, importer: string): void => {
    const list = importers[target];
    if (list) {
      if (!list.includes(importer)) list.push(importer);
    } else {
      importers[target] = [importer];
    }
  };

  for (const abs of lintableAbs) {
    const rel = relFrom(gitRoot, abs);
    if (!api.canHashSignature(rel)) continue;
    const code = readText(abs);
    if (code === undefined) continue;
    const info = api.collectModuleImports(rel, code);
    if (info.parseError) {
      importGraphUnresolvable = true;
      importGraphUnresolvableReason = `parse error in ${rel}`;
      continue;
    }
    if (info.unresolvedDynamicImport) {
      importGraphUnresolvable = true;
      importGraphUnresolvableReason = `unresolved dynamic import in ${rel}`;
    }
    const barrelTargets: string[] = [];
    for (const spec of info.specifiers) {
      if (!spec.startsWith(".")) continue;
      const resolved = resolveImportPath(rel, spec, existing);
      if (!resolved) continue;
      addImporter(resolved, rel);
      if (info.reexportAll.includes(spec)) barrelTargets.push(resolved);
    }
    barrelGraph.set(rel, barrelTargets);
  }

  if (!importGraphUnresolvable && hasCycle(barrelGraph)) {
    importGraphUnresolvable = true;
    importGraphUnresolvableReason = "barrel re-export cycle";
  }

  return importGraphUnresolvableReason
    ? { importers, importGraphUnresolvable, importGraphUnresolvableReason }
    : { importers, importGraphUnresolvable };
}

async function runOneTool(
  options: SelectiveLintOptions,
  tool: LintTool,
): Promise<SelectiveLintResult> {
  const t0 = performance.now();
  const cwd = NodePath.resolve(options.cwd);
  const scopeRoot = NodePath.resolve(cwd, options.scope ?? ".");
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const mode = lintModeForTool(tool);
  const runner = options.runner ?? new DefaultLintCommandRunner();

  let vcsDiffFailed = false;
  let changedFiles: string[] = [];
  const baseCommit = resolveCommit(gitRoot, options.base ?? "HEAD");
  if (!baseCommit) {
    vcsDiffFailed = true;
  } else {
    try {
      changedFiles = vcs.getChangedFilesSince(gitRoot, baseCommit);
    } catch {
      vcsDiffFailed = true;
      changedFiles = [];
    }
  }

  // Fast skip: markdown-only (or other non-lintable) edits never need a repo walk.
  if (
    mode === "single-file" &&
    !vcsDiffFailed &&
    !changedFiles.some((file) => isLintConfigFile(file)) &&
    !changedFiles.some(
      (file) => isLintableFile(file, tool) && NodeFS.existsSync(NodePath.join(gitRoot, file)),
    )
  ) {
    const plan: LintSelectionPlan = {
      runAll: false,
      files: [],
      skippedCount: 0,
      totalCount: 0,
      selectedCount: 0,
    };
    return {
      exitCode: 0,
      plan,
      tool,
      wallMs: performance.now() - t0,
      stdout: "sfci lint: 0 files to lint (skipped 100%)\n",
    };
  }

  const allAbs = walkFiles(scopeRoot).filter((abs) => isLintableFile(relFrom(gitRoot, abs), tool));
  const allLintableFiles = allAbs.map((abs) => relFrom(gitRoot, abs)).sort();

  let signatures: Record<string, SignatureSnapshot> = {};
  let importers: Record<string, string[]> = {};
  let importGraphUnresolvable = false;
  let importGraphUnresolvableReason: string | undefined;

  try {
    if (mode === "type-aware" && baseCommit && !vcsDiffFailed) {
      signatures = await hashChangedSignatures(gitRoot, baseCommit, changedFiles, tool);
      const needsGraph = changedFiles.some(
        (file) => isLintableFile(file, tool) && snapshotChanged(signatures[file]),
      );
      if (needsGraph) {
        const built = await buildImportGraph(allAbs, gitRoot);
        importers = built.importers;
        importGraphUnresolvable = built.importGraphUnresolvable;
        importGraphUnresolvableReason = built.importGraphUnresolvableReason;
      }
    }
  } catch (err) {
    importGraphUnresolvable = true;
    importGraphUnresolvableReason = err instanceof Error ? err.message : String(err);
  }

  const plan = selectAffectedLintFiles({
    tool,
    mode,
    changedFiles,
    allLintableFiles,
    vcsDiffFailed,
    signatures,
    importers,
    importGraphUnresolvable,
    importGraphUnresolvableReason,
  });

  let stdout = `${formatPlanLine(tool, plan)}\n`;
  if (plan.files.length > 0) stdout += `sfci lint: selected ${plan.files.join(" ")}\n`;

  if (plan.files.length === 0) {
    return { exitCode: 0, plan, tool, wallMs: performance.now() - t0, stdout };
  }

  let filesToRun = plan.files;
  if (mode === "type-aware" && !plan.runAll) {
    filesToRun = expandWithDependencies(plan.files, importers, allLintableFiles);
  }

  const result = runner.run(tool, filesToRun, scopeRoot, plan.runAll);
  stdout += result.stdout;
  if (result.stderr) stdout += result.stderr;
  return {
    exitCode: result.exitCode,
    plan,
    tool,
    wallMs: performance.now() - t0,
    stdout,
  };
}

function failOpenPlan(files: string[], reason: string): LintSelectionPlan {
  return {
    runAll: true,
    runAllReason: reason,
    files,
    skippedCount: 0,
    totalCount: files.length,
    selectedCount: files.length,
  };
}

export async function runSelectiveLint(
  options: SelectiveLintOptions,
): Promise<SelectiveLintResult> {
  const cwd = NodePath.resolve(options.cwd);
  const scopeRoot = NodePath.resolve(cwd, options.scope ?? ".");
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const tools: LintTool[] =
    options.tool === "auto" ? detectTools(scopeRoot, gitRoot) : [options.tool];

  let last: SelectiveLintResult | undefined;
  let combinedOut = "";
  let exitCode = 0;
  const t0 = performance.now();

  for (const tool of tools) {
    try {
      const result = await runOneTool({ ...options, tool }, tool);
      combinedOut += result.stdout;
      if (result.exitCode !== 0) exitCode = result.exitCode;
      last = result;
    } catch (err) {
      const files = walkFiles(scopeRoot)
        .map((abs) => relFrom(gitRoot, abs))
        .filter((rel) => isLintableFile(rel, tool))
        .sort();
      const plan = failOpenPlan(files, err instanceof Error ? err.message : String(err));
      const runner = options.runner ?? new DefaultLintCommandRunner();
      const ran =
        files.length === 0
          ? { exitCode: 0, stdout: "", stderr: "" }
          : runner.run(tool, files, scopeRoot, true);
      combinedOut += `${formatPlanLine(tool, plan)}\n${ran.stdout}${ran.stderr}`;
      if (ran.exitCode !== 0) exitCode = ran.exitCode;
      last = {
        exitCode: ran.exitCode,
        plan,
        tool,
        wallMs: performance.now() - t0,
        stdout: combinedOut,
      };
    }
  }

  if (!last) {
    return {
      exitCode: 0,
      plan: { runAll: false, files: [], skippedCount: 0, totalCount: 0, selectedCount: 0 },
      tool: "biome",
      wallMs: performance.now() - t0,
      stdout: "sfci lint: 0 files to lint (skipped 100%)\n",
    };
  }

  return { ...last, exitCode, wallMs: performance.now() - t0, stdout: combinedOut };
}

export function parseLintTool(raw: string | undefined): LintTool | "auto" {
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
