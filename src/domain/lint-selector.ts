/**
 * Pure fail-open lint and typecheck file selector.
 * Single-file tools re-check only changed lintable files unless config or VCS fails.
 * Type-aware tools propagate along the import graph when an exported signature changes.
 */

export type LintTool = "biome" | "eslint" | "ruff" | "prettier" | "tsc" | "rustfmt" | "clippy";
export type LintMode = "single-file" | "type-aware";

export interface SignatureSnapshot {
  current?: string | undefined;
  previous?: string | undefined;
  parseError?: boolean | undefined;
  hasAmbientDeclaration?: boolean | undefined;
}

export interface LintSelectionInput {
  tool: LintTool;
  mode: LintMode;
  changedFiles: readonly string[];
  /** Currently existing lintable files for this tool. Deleted paths must be omitted. */
  allLintableFiles: readonly string[];
  vcsDiffFailed: boolean;
  signatures: Readonly<Record<string, SignatureSnapshot>>;
  /** Reverse import graph: file -> files that directly import it. */
  importers: Readonly<Record<string, readonly string[]>>;
  importGraphUnresolvable: boolean;
  importGraphUnresolvableReason?: string | undefined;
}

export interface LintSelectionPlan {
  runAll: boolean;
  runAllReason?: string | undefined;
  files: string[];
  skippedCount: number;
  totalCount: number;
  selectedCount: number;
}

const LOCKFILE_BASENAMES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lock",
  "bun.lockb",
  "poetry.lock",
  "uv.lock",
  "pipfile.lock",
  "pdm.lock",
  "cargo.lock",
]);

const BIOME_EXTENSIONS = [
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".mts",
  ".cts",
  ".json",
  ".jsonc",
  ".css",
] as const;

const ESLINT_EXTENSIONS = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"] as const;

const RUFF_EXTENSIONS = [".py", ".pyi"] as const;

const PRETTIER_EXTENSIONS = [
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".mts",
  ".cts",
  ".json",
  ".jsonc",
  ".css",
  ".scss",
  ".md",
  ".yml",
  ".yaml",
  ".html",
  ".graphql",
  ".gql",
] as const;

const TSC_EXTENSIONS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".d.ts"] as const;

const RUST_EXTENSIONS = [".rs"] as const;

export function basenameOf(relPath: string): string {
  const norm = relPath.replaceAll("\\", "/");
  const idx = norm.lastIndexOf("/");
  return idx === -1 ? norm : norm.slice(idx + 1);
}

export function lintModeForTool(tool: LintTool): LintMode {
  return tool === "tsc" ? "type-aware" : "single-file";
}

export function extensionsForTool(tool: LintTool): readonly string[] {
  if (tool === "biome") return BIOME_EXTENSIONS;
  if (tool === "eslint") return ESLINT_EXTENSIONS;
  if (tool === "ruff") return RUFF_EXTENSIONS;
  if (tool === "prettier") return PRETTIER_EXTENSIONS;
  if (tool === "rustfmt" || tool === "clippy") return RUST_EXTENSIONS;
  return TSC_EXTENSIONS;
}

export function isLintableFile(relPath: string, tool: LintTool): boolean {
  const lower = relPath.replaceAll("\\", "/").toLowerCase();
  if (tool === "tsc" && lower.endsWith(".d.ts")) return true;
  return extensionsForTool(tool).some((ext) => lower.endsWith(ext));
}

export function isLintConfigFile(relPath: string): boolean {
  const base = basenameOf(relPath).toLowerCase();
  if (base === "biome.json" || base === "biome.jsonc") return true;
  if (base === ".editorconfig") return true;
  if (base === "package.json") return true;
  if (base === "pyproject.toml") return true;
  if (base === "ruff.toml" || base === ".ruff.toml") return true;
  if (
    base === "cargo.toml" ||
    base === "rustfmt.toml" ||
    base === ".rustfmt.toml" ||
    base === "clippy.toml" ||
    base === ".clippy.toml" ||
    base === "rust-toolchain.toml" ||
    base === "rust-toolchain" ||
    base === "build.rs"
  ) {
    return true;
  }
  if (base.startsWith(".eslintrc")) return true;
  if (base.startsWith("eslint.config.")) return true;
  if (base.startsWith(".prettierrc")) return true;
  if (base.startsWith("prettier.config.")) return true;
  if (base.startsWith("tsconfig") && base.endsWith(".json")) return true;
  return LOCKFILE_BASENAMES.has(base);
}

function existingSet(files: readonly string[]): Set<string> {
  return new Set(files.map((f) => f.replaceAll("\\", "/")));
}

function sortedUnique(files: Iterable<string>): string[] {
  return [...new Set(files)].sort();
}

function runAllPlan(allLintableFiles: readonly string[], reason: string): LintSelectionPlan {
  const files = sortedUnique(allLintableFiles);
  return {
    runAll: true,
    runAllReason: reason,
    files,
    skippedCount: 0,
    totalCount: files.length,
    selectedCount: files.length,
  };
}

function selectivePlan(
  selected: readonly string[],
  allLintableFiles: readonly string[],
): LintSelectionPlan {
  const existing = existingSet(allLintableFiles);
  const files = sortedUnique(selected.filter((f) => existing.has(f)));
  const totalCount = existing.size;
  return {
    runAll: false,
    files,
    skippedCount: Math.max(0, totalCount - files.length),
    totalCount,
    selectedCount: files.length,
  };
}

function signatureChanged(
  path: string,
  signatures: Readonly<Record<string, SignatureSnapshot>>,
): boolean {
  if (!Object.hasOwn(signatures, path)) return true;
  const snap = signatures[path];
  if (!snap) return true;
  if (snap.parseError) return true;
  if (snap.current === undefined || snap.previous === undefined) return true;
  return snap.current !== snap.previous;
}

function collectTransitiveImporters(
  seeds: readonly string[],
  importers: Readonly<Record<string, readonly string[]>>,
): Set<string> {
  const seen = new Set<string>();
  const stack = [...seeds];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) continue;
    const direct = Object.hasOwn(importers, current) ? importers[current] : undefined;
    if (!direct) continue;
    for (const importer of direct) {
      if (seen.has(importer)) continue;
      seen.add(importer);
      stack.push(importer);
    }
  }
  return seen;
}

/**
 * Select lintable files to re-check. Never returns deleted paths.
 * Fails open (runAll) on VCS errors, config/lockfile changes, or an unresolvable import graph.
 */
export function selectAffectedLintFiles(input: LintSelectionInput): LintSelectionPlan {
  const allLintableFiles = sortedUnique(input.allLintableFiles.map((f) => f.replaceAll("\\", "/")));

  if (input.vcsDiffFailed) {
    return runAllPlan(allLintableFiles, "vcs diff failed");
  }

  const changed = input.changedFiles.map((f) => f.replaceAll("\\", "/"));
  for (const file of changed) {
    if (isLintConfigFile(file)) {
      return runAllPlan(allLintableFiles, `config changed: ${file}`);
    }
  }

  if (input.mode === "type-aware" && input.tool === "tsc") {
    for (const file of changed) {
      if (file.toLowerCase().endsWith(".d.ts")) {
        return runAllPlan(allLintableFiles, `ambient declaration changed: ${file}`);
      }
    }
  }

  if (input.mode === "type-aware") {
    for (const file of changed) {
      const snap = Object.hasOwn(input.signatures, file) ? input.signatures[file] : undefined;
      if (snap?.hasAmbientDeclaration) {
        return runAllPlan(allLintableFiles, `ambient declaration changed: ${file}`);
      }
    }
  }

  if (input.mode === "type-aware" && input.importGraphUnresolvable) {
    return runAllPlan(
      allLintableFiles,
      input.importGraphUnresolvableReason ?? "unresolvable import graph",
    );
  }

  const existing = existingSet(allLintableFiles);
  const changedLintable = changed.filter((f) => isLintableFile(f, input.tool));

  if (input.mode === "single-file") {
    return selectivePlan(
      changedLintable.filter((f) => existing.has(f)),
      allLintableFiles,
    );
  }

  const selected = new Set<string>();
  for (const file of changedLintable) {
    if (existing.has(file)) selected.add(file);
    if (!signatureChanged(file, input.signatures)) continue;
    for (const importer of collectTransitiveImporters([file], input.importers)) {
      if (existing.has(importer) && isLintableFile(importer, input.tool)) {
        selected.add(importer);
      }
    }
  }

  for (const file of changed) {
    if (!file.toLowerCase().endsWith(".json")) continue;
    if (isLintConfigFile(file)) continue;
    for (const importer of collectTransitiveImporters([file], input.importers)) {
      if (existing.has(importer) && isLintableFile(importer, input.tool)) {
        selected.add(importer);
      }
    }
  }

  return selectivePlan([...selected], allLintableFiles);
}
