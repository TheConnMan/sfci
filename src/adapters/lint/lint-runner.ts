import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import {
  isLintableFile,
  isLintConfigFile,
  type LintMode,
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
  ".json",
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

interface PathMapping {
  pattern: string;
  substitutions: string[];
  baseDirAbs: string;
}

interface TsconfigResolution {
  baseUrlDirAbs: string | undefined;
  paths: PathMapping[];
  parseFailed?: boolean;
}

interface PackageImportMapping {
  pattern: string;
  targets: string[];
  baseDirAbs: string;
}

interface ImportResolutionContext {
  gitRoot: string;
  tsconfig: TsconfigResolution;
  packageImports: PackageImportMapping[];
  workspacePackages: Map<string, string>;
  existing: Set<string>;
  packageImportsByDir?: Map<string, PackageImportMapping[]>;
}

type SpecResolution =
  | { kind: "resolved"; rel: string }
  | { kind: "external" }
  | { kind: "unresolvable"; reason: string };

function isRecordValue(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stripJsoncComments(text: string): string {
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
  return out;
}

function stripTrailingCommas(text: string): string {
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
    if (ch === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j] ?? "")) j++;
      const after = text[j];
      if (after !== "}" && after !== "]") out += ch;
      continue;
    }
    out += ch;
  }
  return out;
}

function parseJsonc(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return JSON.parse(stripTrailingCommas(stripJsoncComments(text)));
  }
}

function readJsonRecord(abs: string): Record<string, unknown> | undefined {
  const text = readText(abs);
  if (text === undefined) return undefined;
  try {
    const parsed: unknown = parseJsonc(text);
    return isRecordValue(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function readJsonRecordChecked(abs: string): {
  record: Record<string, unknown> | undefined;
  exists: boolean;
  parseFailed: boolean;
} {
  const text = readText(abs);
  if (text === undefined) return { record: undefined, exists: false, parseFailed: false };
  try {
    const parsed: unknown = parseJsonc(text);
    if (!isRecordValue(parsed)) return { record: undefined, exists: true, parseFailed: true };
    return { record: parsed, exists: true, parseFailed: false };
  } catch {
    return { record: undefined, exists: true, parseFailed: true };
  }
}

function stringArrayValue(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string") out.push(item);
  }
  return out;
}

function collectStringLeaves(value: unknown, out: string[]): void {
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStringLeaves(item, out);
    return;
  }
  if (isRecordValue(value)) {
    for (const item of Object.values(value)) collectStringLeaves(item, out);
  }
}

function resolveExtendsTarget(fromDir: string, spec: string): string | undefined {
  if (spec.startsWith(".") || NodePath.isAbsolute(spec)) {
    const base = NodePath.isAbsolute(spec) ? spec : NodePath.resolve(fromDir, spec);
    if (NodeFS.existsSync(base) && NodeFS.statSync(base).isFile()) return base;
    const withJson = `${base}.json`;
    if (NodeFS.existsSync(withJson)) return withJson;
    return undefined;
  }
  let dir = fromDir;
  for (;;) {
    const candidate = NodePath.join(dir, "node_modules", spec);
    if (NodeFS.existsSync(candidate) && NodeFS.statSync(candidate).isDirectory()) {
      const index = NodePath.join(candidate, "tsconfig.json");
      return NodeFS.existsSync(index) ? index : undefined;
    }
    if (NodeFS.existsSync(`${candidate}.json`)) return `${candidate}.json`;
    const parent = NodePath.dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

function loadTsconfigResolution(configAbs: string): TsconfigResolution {
  const ordered: { dir: string; json: Record<string, unknown> }[] = [];
  const seen = new Set<string>();
  let parseFailed = false;
  const visit = (abs: string): void => {
    const norm = NodePath.resolve(abs);
    if (seen.has(norm)) return;
    seen.add(norm);
    const checked = readJsonRecordChecked(norm);
    if (checked.parseFailed) parseFailed = true;
    const json = checked.record;
    if (!json) return;
    const dir = NodePath.dirname(norm);
    for (const parentSpec of stringArrayValue(json["extends"])) {
      const parentAbs = resolveExtendsTarget(dir, parentSpec);
      if (parentAbs) visit(parentAbs);
    }
    ordered.push({ dir, json });
  };
  visit(configAbs);
  let baseUrlDirAbs: string | undefined;
  let pathsRecord: Record<string, unknown> | undefined;
  let pathsOriginDir: string | undefined;
  for (const entry of ordered) {
    const options = entry.json["compilerOptions"];
    if (!isRecordValue(options)) continue;
    const baseUrl = options["baseUrl"];
    if (typeof baseUrl === "string") {
      baseUrlDirAbs = NodePath.resolve(entry.dir, baseUrl);
    }
    const paths = options["paths"];
    if (isRecordValue(paths)) {
      pathsRecord = paths;
      pathsOriginDir = entry.dir;
    }
  }
  const paths: PathMapping[] = [];
  if (pathsRecord) {
    const baseDirAbs = baseUrlDirAbs ?? pathsOriginDir ?? NodePath.dirname(configAbs);
    for (const [pattern, value] of Object.entries(pathsRecord)) {
      const substitutions = stringArrayValue(value);
      if (substitutions.length > 0) paths.push({ pattern, substitutions, baseDirAbs });
    }
  }
  return parseFailed ? { baseUrlDirAbs, paths, parseFailed } : { baseUrlDirAbs, paths };
}

function loadPackageImports(roots: string[]): PackageImportMapping[] {
  const out: PackageImportMapping[] = [];
  const seenFiles = new Set<string>();
  for (const root of roots) {
    const pkgAbs = NodePath.join(root, "package.json");
    const norm = NodePath.resolve(pkgAbs);
    if (seenFiles.has(norm)) continue;
    seenFiles.add(norm);
    const pkg = readJsonRecord(pkgAbs);
    if (!pkg) continue;
    const imports = pkg["imports"];
    if (!isRecordValue(imports)) continue;
    for (const [pattern, value] of Object.entries(imports)) {
      const targets: string[] = [];
      collectStringLeaves(value, targets);
      if (targets.length > 0) out.push({ pattern, targets, baseDirAbs: root });
    }
  }
  return out;
}

function expandWorkspaceGlob(root: string, pattern: string): string[] {
  const parts = pattern.split("/").filter((part) => part.length > 0 && part !== ".");
  const out: string[] = [];
  const walk = (dir: string, index: number): void => {
    if (index === parts.length) {
      try {
        if (NodeFS.statSync(dir).isDirectory()) out.push(dir);
      } catch {
        return;
      }
      return;
    }
    const part = parts[index];
    if (part === undefined) return;
    if (part === "**") {
      walk(dir, index + 1);
      let entries: NodeFS.Dirent[] = [];
      try {
        entries = NodeFS.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (entry.isDirectory()) walk(NodePath.join(dir, entry.name), index);
      }
      return;
    }
    if (part.includes("*")) {
      const regex = new RegExp(
        `^${part
          .split("*")
          .map((chunk) => chunk.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
          .join(".*")}$`,
      );
      let entries: NodeFS.Dirent[] = [];
      try {
        entries = NodeFS.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (entry.isDirectory() && regex.test(entry.name)) {
          walk(NodePath.join(dir, entry.name), index + 1);
        }
      }
      return;
    }
    walk(NodePath.join(dir, part), index + 1);
  };
  walk(root, 0);
  return out;
}

function workspacePatternsFromPnpm(root: string): string[] {
  const text = readText(NodePath.join(root, "pnpm-workspace.yaml"));
  if (text === undefined) return [];
  const patterns: string[] = [];
  let inPackages = false;
  for (const line of text.split("\n")) {
    if (/^packages\s*:/.test(line)) {
      inPackages = true;
      continue;
    }
    if (inPackages) {
      const item = line.match(/^\s*-\s*['"]?([^'"\n#]+?)['"]?\s*$/);
      if (item?.[1]) {
        patterns.push(item[1].trim());
        continue;
      }
      if (line.trim().length > 0 && !/^\s/.test(line)) break;
    }
  }
  return patterns;
}

function isInsideDir(root: string, target: string): boolean {
  const rel = NodePath.relative(root, target);
  return rel === "" || (!rel.startsWith("..") && !NodePath.isAbsolute(rel));
}

function discoverWorkspacePackages(scopeRoot: string, gitRoot: string): Map<string, string> {
  const packages = new Map<string, string>();
  const roots = scopeRoot === gitRoot ? [gitRoot] : [scopeRoot, gitRoot];
  const registerDir = (absDir: string): void => {
    const pkg = readJsonRecord(NodePath.join(absDir, "package.json"));
    const name = pkg?.["name"];
    if (typeof name === "string" && name.length > 0 && !packages.has(name)) {
      packages.set(name, absDir);
    }
  };
  for (const root of roots) {
    const patterns: string[] = [];
    const pkg = readJsonRecord(NodePath.join(root, "package.json"));
    const workspaces = pkg?.["workspaces"];
    if (Array.isArray(workspaces)) {
      for (const item of workspaces) {
        if (typeof item === "string") patterns.push(item);
      }
    } else if (isRecordValue(workspaces)) {
      patterns.push(...stringArrayValue(workspaces["packages"]));
    }
    patterns.push(...workspacePatternsFromPnpm(root));
    for (const pattern of patterns) {
      if (pattern.startsWith("!")) continue;
      for (const dir of expandWorkspaceGlob(root, pattern)) registerDir(dir);
    }
  }
  for (const root of roots) {
    const modulesDir = NodePath.join(root, "node_modules");
    let entries: NodeFS.Dirent[] = [];
    try {
      entries = NodeFS.readdirSync(modulesDir, { withFileTypes: true });
    } catch {
      continue;
    }
    const scanEntry = (entryAbs: string, fallbackName: string): void => {
      let stat: NodeFS.Stats;
      try {
        stat = NodeFS.lstatSync(entryAbs);
      } catch {
        return;
      }
      if (!stat.isSymbolicLink()) return;
      let real: string;
      try {
        real = NodeFS.realpathSync(entryAbs);
      } catch {
        return;
      }
      const realNorm = NodePath.resolve(real);
      if (!isInsideDir(NodePath.resolve(gitRoot), realNorm)) return;
      const relToGit = toPosix(NodePath.relative(gitRoot, realNorm));
      if (relToGit === "node_modules" || relToGit.startsWith("node_modules/")) return;
      const pkg = readJsonRecord(NodePath.join(realNorm, "package.json"));
      const name = pkg?.["name"];
      const pkgName = typeof name === "string" && name.length > 0 ? name : fallbackName;
      if (!packages.has(pkgName)) packages.set(pkgName, realNorm);
    };
    for (const entry of entries) {
      const entryAbs = NodePath.join(modulesDir, entry.name);
      if (entry.name.startsWith("@")) {
        let scoped: NodeFS.Dirent[] = [];
        try {
          scoped = NodeFS.readdirSync(entryAbs, { withFileTypes: true });
        } catch {
          continue;
        }
        for (const sub of scoped) {
          scanEntry(NodePath.join(entryAbs, sub.name), `${entry.name}/${sub.name}`);
        }
      } else {
        scanEntry(entryAbs, entry.name);
      }
    }
  }
  return packages;
}

function candidatePathsForBase(baseRel: string): string[] {
  const joined = toPosix(baseRel);
  const stripped = joined.replace(/\.(?:[cm]?js)$/i, "");
  const strippedTs = joined.replace(/\.(?:d\.ts|[cm]?[jt]sx?)$/i, "");
  const candidates = new Set<string>();
  for (const ext of RESOLVE_EXTENSIONS) {
    candidates.add(`${joined}${ext}`);
    candidates.add(`${stripped}${ext}`);
    candidates.add(`${strippedTs}${ext}`);
    candidates.add(`${joined}/index${ext === "" ? ".ts" : ext}`);
    candidates.add(`${stripped}/index${ext === "" ? ".ts" : ext}`);
    candidates.add(`${strippedTs}/index${ext === "" ? ".ts" : ext}`);
  }
  return [...candidates];
}

function findInExisting(baseRel: string, existing: Set<string>): string | undefined {
  for (const candidate of candidatePathsForBase(baseRel)) {
    const norm = toPosix(candidate);
    if (existing.has(norm)) return norm;
  }
  return undefined;
}

function findOnDisk(gitRoot: string, baseRel: string): string | undefined {
  for (const candidate of candidatePathsForBase(baseRel)) {
    const norm = toPosix(candidate);
    try {
      if (NodeFS.statSync(NodePath.join(gitRoot, norm)).isFile()) return norm;
    } catch {
      // try next candidate
    }
  }
  return undefined;
}

function matchWildcardPattern(pattern: string, spec: string): string | undefined {
  const star = pattern.indexOf("*");
  if (star === -1) return spec === pattern ? "" : undefined;
  const prefix = pattern.slice(0, star);
  const suffix = pattern.slice(star + 1);
  if (spec.length < prefix.length + suffix.length) return undefined;
  if (!spec.startsWith(prefix) || !spec.endsWith(suffix)) return undefined;
  return spec.slice(prefix.length, spec.length - suffix.length);
}

function resolveAbsBase(absBase: string, ctx: ImportResolutionContext): SpecResolution | undefined {
  const rel = toPosix(NodePath.relative(ctx.gitRoot, absBase));
  const inExisting = findInExisting(rel, ctx.existing);
  if (inExisting) return { kind: "resolved", rel: inExisting };
  const onDisk = findOnDisk(ctx.gitRoot, rel);
  if (onDisk && !onDisk.startsWith("../")) return { kind: "resolved", rel: onDisk };
  if (onDisk) return { kind: "external" };
  return undefined;
}

function exportsTargetsFor(pkg: Record<string, unknown>, subpath: string): string[] {
  const exportsField = pkg["exports"];
  const targets: string[] = [];
  if (subpath === "") {
    collectStringLeaves(exportsField, targets);
    return targets;
  }
  if (isRecordValue(exportsField)) {
    const key = `./${subpath}`;
    const exact = exportsField[key];
    if (exact !== undefined) collectStringLeaves(exact, targets);
    for (const [pattern, value] of Object.entries(exportsField)) {
      const matched = matchWildcardPattern(pattern, key);
      if (matched !== undefined) {
        const leaves: string[] = [];
        collectStringLeaves(value, leaves);
        for (const leaf of leaves) targets.push(leaf.replace("*", matched));
      }
    }
  }
  return targets;
}

function resolveWorkspaceSpecifier(
  spec: string,
  pkgName: string,
  pkgDirAbs: string,
  ctx: ImportResolutionContext,
): SpecResolution {
  const subpath = spec === pkgName ? "" : spec.slice(pkgName.length + 1);
  const bases: string[] = [];
  const pkg = readJsonRecord(NodePath.join(pkgDirAbs, "package.json")) ?? {};
  for (const target of exportsTargetsFor(pkg, subpath)) {
    if (target.startsWith(".")) bases.push(NodePath.resolve(pkgDirAbs, target));
  }
  if (subpath) {
    bases.push(NodePath.resolve(pkgDirAbs, subpath));
  } else {
    for (const field of ["types", "main", "module"]) {
      const value = pkg[field];
      if (typeof value === "string") bases.push(NodePath.resolve(pkgDirAbs, value));
    }
    bases.push(NodePath.join(pkgDirAbs, "index"));
  }
  for (const base of bases) {
    const resolved = resolveAbsBase(base, ctx);
    if (resolved) return resolved;
  }
  return {
    kind: "unresolvable",
    reason: `unresolved workspace import "${spec}"`,
  };
}

function packageImportsForDir(
  dirAbs: string,
  cache: Map<string, PackageImportMapping[]>,
): PackageImportMapping[] {
  const norm = NodePath.resolve(dirAbs);
  const cached = cache.get(norm);
  if (cached) return cached;
  const pkg = readJsonRecord(NodePath.join(norm, "package.json"));
  const imports = pkg?.["imports"];
  const mappings: PackageImportMapping[] = [];
  if (isRecordValue(imports)) {
    for (const [pattern, value] of Object.entries(imports)) {
      const targets: string[] = [];
      collectStringLeaves(value, targets);
      if (targets.length > 0) mappings.push({ pattern, targets, baseDirAbs: norm });
    }
  }
  cache.set(norm, mappings);
  return mappings;
}

function nearestPackageImports(
  fromRel: string,
  ctx: ImportResolutionContext,
): PackageImportMapping[] {
  const cache = ctx.packageImportsByDir ?? new Map<string, PackageImportMapping[]>();
  ctx.packageImportsByDir = cache;
  const gitRootNorm = NodePath.resolve(ctx.gitRoot);
  let dir = NodePath.dirname(NodePath.resolve(ctx.gitRoot, fromRel));
  for (;;) {
    const mappings = packageImportsForDir(dir, cache);
    if (mappings.length > 0) return mappings;
    if (NodePath.resolve(dir) === gitRootNorm) break;
    const parent = NodePath.dirname(dir);
    if (parent === dir) break;
    dir = parent;
    if (!isInsideDir(gitRootNorm, NodePath.resolve(dir)) && NodePath.resolve(dir) !== gitRootNorm) {
      break;
    }
  }
  return ctx.packageImports;
}

function resolveSpecifier(
  fromRel: string,
  spec: string,
  ctx: ImportResolutionContext,
): SpecResolution {
  if (
    spec.startsWith("node:") ||
    spec.startsWith("data:") ||
    spec.startsWith("http://") ||
    spec.startsWith("https://") ||
    spec.startsWith("file:")
  ) {
    return { kind: "external" };
  }
  if (spec.startsWith(".")) {
    const fromDir = NodePath.posix.dirname(fromRel);
    const joined = NodePath.posix.normalize(NodePath.posix.join(fromDir, spec));
    const inExisting = findInExisting(joined, ctx.existing);
    if (inExisting) return { kind: "resolved", rel: inExisting };
    const onDisk = findOnDisk(ctx.gitRoot, joined);
    if (onDisk && !onDisk.startsWith("../")) return { kind: "resolved", rel: onDisk };
    if (onDisk) return { kind: "external" };
    return {
      kind: "unresolvable",
      reason: `unresolved relative import "${spec}" in ${fromRel}`,
    };
  }
  if (spec.startsWith("#")) {
    let best: { mapping: PackageImportMapping; matched: string } | undefined;
    for (const mapping of nearestPackageImports(fromRel, ctx)) {
      const matched = matchWildcardPattern(mapping.pattern, spec);
      if (matched === undefined) continue;
      if (!best || mapping.pattern.length > best.mapping.pattern.length) {
        best = { mapping, matched };
      }
    }
    if (best) {
      for (const target of best.mapping.targets) {
        const substituted = target.replace("*", best.matched);
        if (!substituted.startsWith(".")) continue;
        const resolved = resolveAbsBase(
          NodePath.resolve(best.mapping.baseDirAbs, substituted),
          ctx,
        );
        if (resolved) return resolved;
      }
    }
    return {
      kind: "unresolvable",
      reason: `unresolved internal import "${spec}" in ${fromRel}`,
    };
  }
  if (spec.startsWith("/")) {
    const rel = spec.replace(/^\//, "");
    const inExisting = findInExisting(rel, ctx.existing);
    if (inExisting) return { kind: "resolved", rel: inExisting };
    return {
      kind: "unresolvable",
      reason: `unresolved absolute import "${spec}" in ${fromRel}`,
    };
  }
  const pathMappings = ctx.tsconfig.paths
    .map((mapping) => ({ mapping, matched: matchWildcardPattern(mapping.pattern, spec) }))
    .filter((entry) => entry.matched !== undefined)
    .sort((a, b) => b.mapping.pattern.length - a.mapping.pattern.length);
  for (const { mapping, matched } of pathMappings) {
    for (const substitution of mapping.substitutions) {
      const substituted = substitution.replace("*", matched ?? "");
      const resolved = resolveAbsBase(NodePath.resolve(mapping.baseDirAbs, substituted), ctx);
      if (resolved) return resolved;
    }
    return {
      kind: "unresolvable",
      reason: `unresolved path-alias import "${spec}" in ${fromRel}`,
    };
  }
  let workspaceName: string | undefined;
  for (const name of ctx.workspacePackages.keys()) {
    if (spec === name || spec.startsWith(`${name}/`)) {
      if (!workspaceName || name.length > workspaceName.length) workspaceName = name;
    }
  }
  if (workspaceName) {
    const pkgDir = ctx.workspacePackages.get(workspaceName);
    if (pkgDir) return resolveWorkspaceSpecifier(spec, workspaceName, pkgDir, ctx);
  }
  if (ctx.tsconfig.baseUrlDirAbs) {
    const resolved = resolveAbsBase(NodePath.resolve(ctx.tsconfig.baseUrlDirAbs, spec), ctx);
    if (resolved) return resolved;
  }
  return { kind: "external" };
}

function jsonHasCrossFileKey(value: unknown): boolean {
  if (Array.isArray(value)) return value.some((item) => jsonHasCrossFileKey(item));
  if (!isRecordValue(value)) return false;
  for (const [key, item] of Object.entries(value)) {
    if (key === "noImportCycles" || key === "domains" || key === "project") return true;
    if (jsonHasCrossFileKey(item)) return true;
  }
  return false;
}

function resolveLocalConfigFile(fromDir: string, spec: string): string | undefined {
  const base = NodePath.isAbsolute(spec) ? spec : NodePath.resolve(fromDir, spec);
  const candidates = [
    base,
    `${base}.json`,
    `${base}.jsonc`,
    `${base}.js`,
    `${base}.mjs`,
    `${base}.cjs`,
    `${base}.ts`,
  ];
  for (const candidate of candidates) {
    try {
      if (NodeFS.existsSync(candidate) && NodeFS.statSync(candidate).isFile()) return candidate;
    } catch {
      // try next candidate
    }
  }
  return undefined;
}

function biomeHasCrossFileRules(scopeRoot: string, gitRoot: string): boolean {
  const roots = scopeRoot === gitRoot ? [scopeRoot] : [scopeRoot, gitRoot];
  const visited = new Set<string>();
  let found = false;
  const visit = (abs: string): void => {
    if (found) return;
    const norm = NodePath.resolve(abs);
    if (visited.has(norm)) return;
    visited.add(norm);
    const text = readText(norm);
    if (text !== undefined) {
      if (
        text.includes("noImportCycles") ||
        /["']domains["']\s*:/.test(text) ||
        /["']project["']\s*:/.test(text)
      ) {
        found = true;
        return;
      }
    }
    const checked = readJsonRecordChecked(norm);
    const record = checked.record;
    if (!record) {
      if (checked.parseFailed) found = true;
      return;
    }
    if (jsonHasCrossFileKey(record)) {
      found = true;
      return;
    }
    const dir = NodePath.dirname(norm);
    for (const spec of stringArrayValue(record["extends"])) {
      if (spec.startsWith(".") || NodePath.isAbsolute(spec)) {
        const target = resolveLocalConfigFile(dir, spec);
        if (!target) {
          found = true;
          return;
        }
        visit(target);
        if (found) return;
      } else {
        found = true;
        return;
      }
    }
  };
  for (const root of roots) {
    for (const name of ["biome.json", "biome.jsonc"]) {
      const abs = NodePath.join(root, name);
      if (NodeFS.existsSync(abs)) visit(abs);
    }
  }
  return found;
}

function eslintTextHasCrossFileRules(text: string): boolean {
  const suspiciousTokens = [
    "typescript-eslint",
    "tseslint",
    "eslint-config-",
    "@typescript-eslint",
    "eslint-plugin-import",
    "import-x",
    "import/no-cycle",
    "import/named",
    "plugin:import/",
    "plugin:@typescript-eslint",
    "projectService",
  ];
  for (const token of suspiciousTokens) {
    if (text.includes(token)) return true;
  }
  if (/["']import["']\s*:/.test(text)) return true;
  if (/parserOptions[\s\S]{0,400}?(?:["']?project["']?\s*:|projectService)/.test(text)) return true;
  const extendsValues = extractEslintExtends(text);
  for (const value of extendsValues) {
    if (value.startsWith(".") || value.startsWith("/")) continue;
    if (value.startsWith("eslint:")) continue;
    return true;
  }
  return false;
}

function extractEslintExtends(text: string): string[] {
  const out: string[] = [];
  const re = /extends\s*:\s*(\[[^\]]*\]|["'][^"']+["'])/g;
  let match = re.exec(text);
  while (match !== null) {
    const chunk = match[1] ?? "";
    const strings = chunk.match(/["'][^"']+["']/g) ?? [];
    for (const quoted of strings) out.push(quoted.slice(1, -1));
    match = re.exec(text);
  }
  return out;
}

function extractLocalConfigRefs(text: string): string[] {
  const out: string[] = [];
  const fromRe = /(?:from\s+|import\s*\(?\s*|require\(\s*)["'](\.[^"']+)["']/g;
  let match = fromRe.exec(text);
  while (match !== null) {
    if (match[1]) out.push(match[1]);
    match = fromRe.exec(text);
  }
  for (const value of extractEslintExtends(text)) {
    if (value.startsWith(".")) out.push(value);
  }
  return out;
}

function eslintHasCrossFileRules(scopeRoot: string, gitRoot: string): boolean {
  const roots = scopeRoot === gitRoot ? [scopeRoot] : [scopeRoot, gitRoot];
  const visited = new Set<string>();
  const queue: string[] = [];
  for (const root of roots) {
    let names: string[] = [];
    try {
      names = NodeFS.readdirSync(root);
    } catch {
      continue;
    }
    for (const name of names) {
      if (name.startsWith("eslint.config.") || name.startsWith(".eslintrc")) {
        queue.push(NodePath.join(root, name));
      }
    }
  }
  while (queue.length > 0) {
    const abs = queue.pop();
    if (abs === undefined) break;
    const norm = NodePath.resolve(abs);
    if (visited.has(norm)) continue;
    visited.add(norm);
    const text = readText(norm);
    if (text === undefined) continue;
    if (eslintTextHasCrossFileRules(text)) return true;
    const dir = NodePath.dirname(norm);
    for (const ref of extractLocalConfigRefs(text)) {
      const target = resolveLocalConfigFile(dir, ref);
      if (target && !visited.has(NodePath.resolve(target))) queue.push(target);
    }
  }
  return false;
}

function effectiveLintMode(tool: LintTool, scopeRoot: string, gitRoot: string): LintMode {
  const base = lintModeForTool(tool);
  if (base === "type-aware") return base;
  if (tool === "eslint" && eslintHasCrossFileRules(scopeRoot, gitRoot)) return "type-aware";
  if (tool === "biome" && biomeHasCrossFileRules(scopeRoot, gitRoot)) return "type-aware";
  return base;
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
  const ambientAbs = walkFiles(gitRoot)
    .filter((abs) => abs.toLowerCase().endsWith(".d.ts"))
    .filter((abs) => !absFiles.includes(abs));
  absFiles.push(...ambientAbs);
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
      const spec = ws.packageByName.get(crate)?.pkgSpec ?? crate;
      pkgFlags.push("-p", spec);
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
    const ambientNow = currentCode !== undefined && api.hasAmbientDeclaration(file, currentCode);
    const ambientBefore =
      previousCode !== undefined && api.hasAmbientDeclaration(file, previousCode);
    if (ambientNow || ambientBefore) snap.hasAmbientDeclaration = true;
    signatures[file] = snap;
  }
  return signatures;
}

async function buildImportGraph(
  lintableAbs: string[],
  gitRoot: string,
  scopeRoot: string,
): Promise<{
  importers: Record<string, string[]>;
  importGraphUnresolvable: boolean;
  importGraphUnresolvableReason?: string;
}> {
  const api = await import("../ts/signature-hasher.ts");
  const existing = new Set(lintableAbs.map((abs) => relFrom(gitRoot, abs)));
  const tsconfigAbs = findTsconfig(scopeRoot, gitRoot);
  const tsconfigResolution = tsconfigAbs
    ? loadTsconfigResolution(tsconfigAbs)
    : { baseUrlDirAbs: undefined, paths: [] };
  const resolutionCtx: ImportResolutionContext = {
    gitRoot,
    tsconfig: tsconfigResolution,
    packageImports: loadPackageImports(scopeRoot === gitRoot ? [gitRoot] : [scopeRoot, gitRoot]),
    workspacePackages: discoverWorkspacePackages(scopeRoot, gitRoot),
    existing,
    packageImportsByDir: new Map(),
  };
  const importers: Record<string, string[]> = {};
  const barrelGraph = new Map<string, string[]>();
  let importGraphUnresolvable = false;
  let importGraphUnresolvableReason: string | undefined;
  if (tsconfigAbs && tsconfigResolution.parseFailed) {
    importGraphUnresolvable = true;
    importGraphUnresolvableReason = `unparsable tsconfig: ${relFrom(gitRoot, tsconfigAbs)}`;
  }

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
      const resolution = resolveSpecifier(rel, spec, resolutionCtx);
      if (resolution.kind === "resolved") {
        addImporter(resolution.rel, rel);
        if (info.reexportAll.includes(spec)) barrelTargets.push(resolution.rel);
      } else if (resolution.kind === "unresolvable") {
        if (!importGraphUnresolvable) {
          importGraphUnresolvableReason = resolution.reason;
        }
        importGraphUnresolvable = true;
      }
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
  const mode = effectiveLintMode(tool, scopeRoot, gitRoot);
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
      const hasChangedJson =
        tool === "tsc" &&
        changedFiles.some(
          (file) => file.toLowerCase().endsWith(".json") && !isLintConfigFile(file),
        );
      const needsGraph =
        hasChangedJson ||
        changedFiles.some(
          (file) => isLintableFile(file, tool) && snapshotChanged(signatures[file]),
        );
      if (needsGraph) {
        const built = await buildImportGraph(allAbs, gitRoot, scopeRoot);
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
