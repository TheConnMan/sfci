import { execFileSync, spawn, spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { isSecretEnvKey } from "../../domain/selector.ts";
import type {
  DependencyGraph,
  DiscoveredTest,
  FileHashes,
  TestRecord,
} from "../../domain/types.ts";
import {
  collectGlobalFileHashes,
  generateEnvHmacKey,
  hashDirListing,
  hashRawFile,
  hmacEnvValue,
  hmacKeyFingerprint,
  resolveCurrentRuntimeValue,
} from "../shared/crypto.ts";
import { JsonGraphStore } from "../store/json-store.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";
import { extractRustStaticSignals, RustAstHasher } from "./rust-hasher.ts";

const RUST_ADAPTER_VERSION = "0.5.0";

const RUST_ROOT_GLOBAL_FILES = [
  "Cargo.toml",
  "Cargo.lock",
  "build.rs",
  ".cargo/config.toml",
  ".cargo/config",
  "rust-toolchain.toml",
  "rust-toolchain",
];

const SKIP_WALK_DIRS = new Set(["target", ".git", ".sfci", "node_modules", ".venv", "venv"]);

const STRACE_SYSCALL_SPEC =
  "openat,open,stat,lstat,newfstatat,statx,readlink,readlinkat,getdents,getdents64,chdir,fchdir,connect,execve";

export type RustTargetKind = "lib" | "bin" | "test" | "doc";

export interface RustTestTarget {
  id: string;
  kind: RustTargetKind;
  pkgName: string;
  pkgId: string;
  pkgDirAbs: string;
  pkgDirRel: string;
  manifestRel: string;
  targetName: string;
  /** Recorded file field for TestRecord (manifestRel for lib/bin/doc so // comment edits skip cleanly; srcRel for tests/*.rs). */
  file: string;
  srcRel: string;
}

export interface RustWorkspacePackage {
  id: string;
  name: string;
  version: string;
  pkgSpec: string;
  edition: string;
  manifestAbs: string;
  manifestRel: string;
  dirAbs: string;
  dirRel: string;
  isProcMacro: boolean;
  buildScriptRel?: string | undefined;
  workspaceDeps: string[];
  targets: RustTestTarget[];
  sourceFiles: string[];
  allRsFiles: string[];
}

export interface RustWorkspaceInfo {
  workspaceRootAbs: string;
  packages: RustWorkspacePackage[];
  packageByName: Map<string, RustWorkspacePackage>;
  /** pkgName -> transitive workspace dependency names (including pkgName itself). */
  transitiveDeps: Map<string, Set<string>>;
  /** pkgName -> transitive workspace dependent names (including pkgName itself). */
  transitiveDependents: Map<string, Set<string>>;
}

export class RustTestFailureError extends Error {
  readonly exitCode: number;
  readonly totalCount: number;

  constructor(message: string, exitCode: number, totalCount = 0) {
    super(message);
    this.name = "RustTestFailureError";
    this.exitCode = exitCode;
    this.totalCount = totalCount;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toPosix(p: string): string {
  return p.replaceAll("\\", "/");
}

function relInside(rootAbs: string, targetAbs: string): string | undefined {
  const realRoot = NodePath.resolve(rootAbs);
  const realTarget = NodePath.resolve(targetAbs);
  const rel = toPosix(NodePath.relative(realRoot, realTarget));
  if (!rel || rel === "." || rel.startsWith("..") || NodePath.isAbsolute(rel)) return undefined;
  return rel;
}

function walkRsFiles(dirAbs: string, excludedSubdirs: Set<string>): string[] {
  const out: string[] = [];
  const visit = (cur: string): void => {
    let entries: NodeFS.Dirent[];
    try {
      entries = NodeFS.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (SKIP_WALK_DIRS.has(ent.name)) continue;
      const full = NodePath.join(cur, ent.name);
      if (ent.isDirectory()) {
        if (excludedSubdirs.has(NodePath.resolve(full))) continue;
        visit(full);
      } else if (ent.isFile() && ent.name.endsWith(".rs")) {
        out.push(full);
      }
    }
  };
  visit(dirAbs);
  return out.sort();
}

/**
 * Load Cargo workspace metadata (`cargo metadata --format-version=1 --no-deps`)
 * and build the workspace crate dependency graph, target list, and `.rs` file index.
 */
export function loadCargoWorkspace(scopeRoot: string, gitRoot: string): RustWorkspaceInfo {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const out = execFileSync("cargo", ["metadata", "--format-version=1", "--no-deps"], {
    cwd: absScope,
    encoding: "utf-8",
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const parsed: unknown = JSON.parse(out);
  if (!isRecord(parsed)) {
    throw new Error("cargo metadata returned invalid JSON");
  }
  const workspaceRootAbs =
    typeof parsed["workspace_root"] === "string"
      ? NodePath.resolve(parsed["workspace_root"])
      : absScope;
  const memberIds = new Set<string>(
    Array.isArray(parsed["workspace_members"])
      ? parsed["workspace_members"].filter((x): x is string => typeof x === "string")
      : [],
  );
  const rawPackages = Array.isArray(parsed["packages"]) ? parsed["packages"] : [];

  const workspacePkgRaw: Record<string, unknown>[] = [];
  const workspacePkgNames = new Set<string>();
  const allMemberDirs = new Set<string>();

  for (const item of rawPackages) {
    if (!isRecord(item)) continue;
    const id = typeof item["id"] === "string" ? item["id"] : "";
    const name = typeof item["name"] === "string" ? item["name"] : "";
    const manifestPath = typeof item["manifest_path"] === "string" ? item["manifest_path"] : "";
    if (!id || !name || !manifestPath) continue;
    if (memberIds.size > 0 && !memberIds.has(id)) continue;
    workspacePkgRaw.push(item);
    workspacePkgNames.add(name);
    allMemberDirs.add(NodePath.resolve(NodePath.dirname(manifestPath)));
  }

  const packages: RustWorkspacePackage[] = [];
  const packageByName = new Map<string, RustWorkspacePackage>();

  for (const item of workspacePkgRaw) {
    const id = String(item["id"]);
    const name = String(item["name"]);
    const version = typeof item["version"] === "string" ? item["version"] : "";
    const pkgSpec = version ? `${name}@${version}` : name;
    const edition = typeof item["edition"] === "string" ? item["edition"] : "2021";
    const manifestAbs = NodePath.resolve(String(item["manifest_path"]));
    const manifestRel = relInside(absGit, manifestAbs) ?? toPosix(NodePath.basename(manifestAbs));
    const dirAbs = NodePath.dirname(manifestAbs);
    const dirRel = toPosix(NodePath.relative(absGit, dirAbs)) || ".";

    const rawTargets = Array.isArray(item["targets"]) ? item["targets"] : [];
    let isProcMacro = false;
    let buildScriptRel: string | undefined;
    const targets: RustTestTarget[] = [];
    const integrationSrcRels = new Set<string>();

    for (const t of rawTargets) {
      if (!isRecord(t)) continue;
      const kinds = Array.isArray(t["kind"])
        ? t["kind"].filter((k): k is string => typeof k === "string")
        : [];
      const targetName = typeof t["name"] === "string" ? t["name"] : name;
      const srcPath = typeof t["src_path"] === "string" ? NodePath.resolve(t["src_path"]) : "";
      const srcRel = srcPath ? (relInside(absGit, srcPath) ?? toPosix(srcPath)) : manifestRel;

      if (kinds.includes("proc-macro")) {
        isProcMacro = true;
        continue;
      }
      if (kinds.includes("custom-build")) {
        buildScriptRel = srcRel;
        continue;
      }

      const isLib =
        kinds.includes("lib") ||
        kinds.includes("rlib") ||
        kinds.includes("dylib") ||
        kinds.includes("cdylib") ||
        kinds.includes("staticlib");
      if (isLib) {
        if (t["test"] !== false) {
          targets.push({
            id: `${name}::lib`,
            kind: "lib",
            pkgName: name,
            pkgId: id,
            pkgDirAbs: dirAbs,
            pkgDirRel: dirRel,
            manifestRel,
            targetName,
            file: manifestRel,
            srcRel,
          });
        }
        if (t["doctest"] !== false) {
          targets.push({
            id: `${name}::doc`,
            kind: "doc",
            pkgName: name,
            pkgId: id,
            pkgDirAbs: dirAbs,
            pkgDirRel: dirRel,
            manifestRel,
            targetName,
            file: manifestRel,
            srcRel,
          });
        }
        continue;
      }

      if (kinds.includes("bin") && t["test"] !== false) {
        targets.push({
          id: `${name}::bin::${targetName}`,
          kind: "bin",
          pkgName: name,
          pkgId: id,
          pkgDirAbs: dirAbs,
          pkgDirRel: dirRel,
          manifestRel,
          targetName,
          file: manifestRel,
          srcRel,
        });
        continue;
      }

      if (kinds.includes("test") && t["test"] !== false) {
        integrationSrcRels.add(srcRel);
        targets.push({
          id: `${name}::test::${targetName}`,
          kind: "test",
          pkgName: name,
          pkgId: id,
          pkgDirAbs: dirAbs,
          pkgDirRel: dirRel,
          manifestRel,
          targetName,
          file: srcRel,
          srcRel,
        });
      }
    }

    if (!buildScriptRel) {
      const defaultBuildRs = NodePath.join(dirAbs, "build.rs");
      if (NodeFS.existsSync(defaultBuildRs)) {
        buildScriptRel = relInside(absGit, defaultBuildRs);
      }
    }

    const rawDeps = Array.isArray(item["dependencies"]) ? item["dependencies"] : [];
    const workspaceDeps = new Set<string>();
    for (const d of rawDeps) {
      if (!isRecord(d)) continue;
      const depName = typeof d["name"] === "string" ? d["name"] : "";
      if (depName && workspacePkgNames.has(depName) && depName !== name) {
        workspaceDeps.add(depName);
      }
    }

    const excludedSubdirs = new Set<string>();
    for (const otherDir of allMemberDirs) {
      if (otherDir !== dirAbs) excludedSubdirs.add(otherDir);
    }

    const allRsAbs = walkRsFiles(dirAbs, excludedSubdirs);
    const allRsFiles = allRsAbs
      .map((abs) => relInside(absGit, abs))
      .filter((r): r is string => r !== undefined);

    const sourceFiles = allRsFiles.filter((rel) => {
      if (rel === buildScriptRel) return false;
      if (integrationSrcRels.has(rel)) return false;
      // Exclude files inside tests/ directory from library sourceFiles
      const relToPkg = dirRel === "." ? rel : rel.slice(dirRel.length + 1);
      if (relToPkg.startsWith("tests/")) return false;
      return true;
    });

    const pkg: RustWorkspacePackage = {
      id,
      name,
      version,
      pkgSpec,
      edition,
      manifestAbs,
      manifestRel,
      dirAbs,
      dirRel,
      isProcMacro,
      buildScriptRel,
      workspaceDeps: [...workspaceDeps].sort(),
      targets: targets.sort((a, b) => a.id.localeCompare(b.id)),
      sourceFiles,
      allRsFiles,
    };
    packages.push(pkg);
    packageByName.set(name, pkg);
  }

  // Compute transitive workspace deps and reverse dependents
  const transitiveDeps = new Map<string, Set<string>>();
  const transitiveDependents = new Map<string, Set<string>>();
  for (const pkg of packages) {
    transitiveDependents.set(pkg.name, new Set([pkg.name]));
  }

  for (const pkg of packages) {
    const seen = new Set<string>([pkg.name]);
    const stack = [...pkg.workspaceDeps];
    while (stack.length > 0) {
      const cur = stack.pop();
      if (!cur || seen.has(cur)) continue;
      seen.add(cur);
      const depPkg = packageByName.get(cur);
      if (depPkg) {
        for (const next of depPkg.workspaceDeps) {
          if (!seen.has(next)) stack.push(next);
        }
      }
    }
    transitiveDeps.set(pkg.name, seen);
    for (const dep of seen) {
      transitiveDependents.get(dep)?.add(pkg.name);
    }
  }

  return {
    workspaceRootAbs,
    packages: packages.sort((a, b) => a.name.localeCompare(b.name)),
    packageByName,
    transitiveDeps,
    transitiveDependents,
  };
}

export function discoverRustTests(scopeRoot: string, gitRoot?: string): DiscoveredTest[] {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot ?? scopeRoot);
  const ws = loadCargoWorkspace(absScope, absGit);
  const out: DiscoveredTest[] = [];
  for (const pkg of ws.packages) {
    if (pkg.isProcMacro) continue;
    for (const t of pkg.targets) {
      out.push({ id: t.id, file: t.file, name: t.id });
    }
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

function isStraceUsable(): boolean {
  if (process.platform !== "linux" || process.env["SFCI_DISABLE_STRACE"] === "1") return false;
  const probe = spawnSync("strace", ["-e", "trace=none", "--", "true"], {
    stdio: "ignore",
    timeout: 5000,
  });
  return probe.status === 0;
}

function isStraceSeccompUsable(): boolean {
  if (process.platform !== "linux" || process.env["SFCI_DISABLE_STRACE"] === "1") return false;
  const probe = spawnSync("strace", ["-f", "--seccomp-bpf", "-e", "trace=none", "--", "true"], {
    stdio: "ignore",
    timeout: 5000,
  });
  return probe.status === 0;
}

interface StraceSignals {
  assets: Set<string>;
  dirReads: Set<string>;
  unskippable: boolean;
}

function unescapeStracePath(raw: string): string {
  return raw.replace(/\\"/g, '"').replace(/\\\\/g, "\\");
}

function parseStraceLog(
  logPath: string,
  gitRoot: string,
  initialCwd: string,
  binaryPath: string,
  knownCodeOrManifestFiles: Set<string>,
): StraceSignals {
  const assets = new Set<string>();
  const dirReads = new Set<string>();
  let unskippable = false;

  if (!NodeFS.existsSync(logPath)) return { assets, dirReads, unskippable };
  const text = NodeFS.readFileSync(logPath, "utf-8");
  const absGit = NodePath.resolve(gitRoot);
  const realGit = NodeFS.existsSync(absGit) ? NodeFS.realpathSync(absGit) : absGit;
  const pidCwd = new Map<string, string>();
  const realBin = NodeFS.existsSync(binaryPath)
    ? NodeFS.realpathSync(binaryPath)
    : NodePath.resolve(binaryPath);
  let seenSelfExec = false;

  const classifyPath = (rawPath: string, pid: string, isDirHint: boolean): void => {
    if (!rawPath || rawPath.startsWith("/proc/") || rawPath.startsWith("/sys/")) return;
    const baseCwd = pidCwd.get(pid) ?? initialCwd;
    const abs = NodePath.isAbsolute(rawPath)
      ? NodePath.resolve(rawPath)
      : NodePath.resolve(baseCwd, rawPath);
    const rel = relInside(absGit, abs) ?? relInside(realGit, abs);
    if (!rel) return;
    const firstSeg = rel.split("/")[0] ?? "";
    if (
      firstSeg === "target" ||
      firstSeg === ".git" ||
      firstSeg === ".sfci" ||
      firstSeg === "node_modules"
    ) {
      return;
    }
    if (knownCodeOrManifestFiles.has(rel)) return;

    let st: NodeFS.Stats | undefined;
    try {
      st = NodeFS.statSync(abs);
    } catch {
      st = undefined;
    }
    if (st?.isDirectory() || isDirHint) {
      if (rel !== "." && rel !== "") dirReads.add(rel);
      return;
    }
    if (st?.isFile()) {
      assets.add(rel);
    }
  };

  for (const line of text.split("\n")) {
    const pidMatch = /^(\d+)\s+([a-z0-9_]+)\((.*)$/.exec(line);
    if (!pidMatch) continue;
    const pid = pidMatch[1] ?? "";
    const syscall = pidMatch[2] ?? "";
    const rest = pidMatch[3] ?? "";

    if (syscall === "chdir") {
      const m = /^"((?:[^"\\]|\\.)*)"/.exec(rest);
      if (m?.[1] && !rest.includes("= -1 ")) {
        const next = unescapeStracePath(m[1]);
        const cur = pidCwd.get(pid) ?? initialCwd;
        pidCwd.set(pid, NodePath.isAbsolute(next) ? next : NodePath.resolve(cur, next));
      }
      continue;
    }

    if (syscall === "connect") {
      if (rest.includes("AF_INET") || rest.includes("AF_INET6")) {
        unskippable = true;
      }
      continue;
    }

    if (syscall === "execve") {
      const m = /^"((?:[^"\\]|\\.)*)"/.exec(rest);
      const execPath = m?.[1] ? unescapeStracePath(m[1]) : "";
      let resolvedExec = execPath;
      try {
        if (execPath) resolvedExec = NodeFS.realpathSync(execPath);
      } catch {
        // ignore
      }
      if (!seenSelfExec && (resolvedExec === realBin || execPath === binaryPath)) {
        seenSelfExec = true;
      } else {
        unskippable = true;
      }
      continue;
    }

    if (
      syscall === "openat" ||
      syscall === "newfstatat" ||
      syscall === "statx" ||
      syscall === "readlinkat"
    ) {
      const m = /^[^,]+,\s*"((?:[^"\\]|\\.)*)"/.exec(rest);
      if (m?.[1]) {
        classifyPath(unescapeStracePath(m[1]), pid, rest.includes("O_DIRECTORY"));
      }
      continue;
    }

    if (syscall === "open" || syscall === "stat" || syscall === "lstat" || syscall === "readlink") {
      const m = /^"((?:[^"\\]|\\.)*)"/.exec(rest);
      if (m?.[1]) {
        classifyPath(unescapeStracePath(m[1]), pid, rest.includes("O_DIRECTORY"));
      }
    }
  }

  return { assets, dirReads, unskippable };
}

function parseCargoTestCounts(output: string): {
  passed: number;
  failed: number;
  ignored: number;
} {
  let passed = 0;
  let failed = 0;
  let ignored = 0;
  const re = /test result:\s+\w+\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;/g;
  for (const m of output.matchAll(re)) {
    passed += Number(m[1] ?? "0");
    failed += Number(m[2] ?? "0");
    ignored += Number(m[3] ?? "0");
  }
  return { passed, failed, ignored };
}

interface CompiledArtifactMap {
  /** target.id -> executable path */
  executables: Map<string, string>;
}

function compileRustTestBinaries(
  scopeRoot: string,
  ws: RustWorkspaceInfo,
  extraCargoArgs: string[],
): CompiledArtifactMap {
  const proc = spawnSync(
    "cargo",
    ["test", "--workspace", "--no-run", "--message-format=json", ...extraCargoArgs],
    {
      cwd: scopeRoot,
      encoding: "utf-8",
      maxBuffer: 128 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  if (proc.status !== 0) {
    throw new RustTestFailureError(
      `cargo test --workspace --no-run failed:\n${proc.stderr ?? ""}\n${proc.stdout ?? ""}`,
      proc.status ?? 1,
    );
  }

  const executables = new Map<string, string>();
  const pkgById = new Map<string, RustWorkspacePackage>();
  for (const pkg of ws.packages) pkgById.set(pkg.id, pkg);

  for (const line of (proc.stdout ?? "").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    let obj: unknown;
    try {
      obj = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (!isRecord(obj) || obj["reason"] !== "compiler-artifact") continue;
    const executable = typeof obj["executable"] === "string" ? obj["executable"] : "";
    const pkgId = typeof obj["package_id"] === "string" ? obj["package_id"] : "";
    const target = isRecord(obj["target"]) ? obj["target"] : undefined;
    if (!executable || !pkgId || !target) continue;
    const pkg = pkgById.get(pkgId);
    if (!pkg || pkg.isProcMacro) continue;

    const kinds = Array.isArray(target["kind"])
      ? target["kind"].filter((k): k is string => typeof k === "string")
      : [];
    const targetName = typeof target["name"] === "string" ? target["name"] : "";

    if (
      kinds.includes("lib") ||
      kinds.includes("rlib") ||
      kinds.includes("dylib") ||
      kinds.includes("cdylib") ||
      kinds.includes("staticlib")
    ) {
      executables.set(`${pkg.name}::lib`, executable);
    } else if (kinds.includes("bin") && targetName) {
      executables.set(`${pkg.name}::bin::${targetName}`, executable);
    } else if (kinds.includes("test") && targetName) {
      executables.set(`${pkg.name}::test::${targetName}`, executable);
    }
  }

  return { executables };
}

function collectRustGlobalHashes(
  gitRoot: string,
  scopeRoot: string,
  ws: RustWorkspaceInfo,
): Record<string, string> {
  const out = collectGlobalFileHashes(gitRoot, scopeRoot, RUST_ROOT_GLOBAL_FILES);

  for (const pkg of ws.packages) {
    out[pkg.manifestRel] = hashRawFile(pkg.manifestAbs);
    if (pkg.buildScriptRel) {
      out[pkg.buildScriptRel] = hashRawFile(NodePath.join(gitRoot, pkg.buildScriptRel));
    }
    // Any edit inside a proc-macro crate fails open to the full workspace
    if (pkg.isProcMacro) {
      for (const rsRel of pkg.allRsFiles) {
        out[rsRel] = hashRawFile(NodePath.join(gitRoot, rsRel));
      }
    }
  }

  out["runtime:rustc"] = resolveCurrentRuntimeValue("runtime:rustc");
  out["runtime:cargo"] = resolveCurrentRuntimeValue("runtime:cargo");
  out["runtime:os"] = process.platform;
  out["runtime:arch"] = process.arch;
  out["config:cargo"] = resolveCurrentRuntimeValue("config:cargo");
  return out;
}

/**
 * Record a v2 DependencyGraph for a single-crate or workspace Rust repository.
 * Compiles test binaries once, runs each target under Linux `strace` (when available)
 * plus static `include_str!`/`include_bytes!`/`std::env::var` analysis, and hashes all
 * workspace `.rs` files with `RustAstHasher`.
 */
export async function recordRustGraph(
  scopeRoot: string,
  graphPath: string,
  extraCargoArgs: string[] = [],
): Promise<DependencyGraph> {
  const absScope = NodePath.resolve(scopeRoot);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(absScope) ?? absScope;
  const scopeRel = toPosix(NodePath.relative(gitRoot, absScope)) || ".";

  const ws = loadCargoWorkspace(absScope, gitRoot);
  const hasher = new RustAstHasher();
  const straceEnabled = isStraceUsable();

  // Hash all non-proc-macro workspace .rs files and extract static signals
  const fileHashes: Record<string, FileHashes> = {};
  const staticSignalsByFile = new Map<string, ReturnType<typeof extractRustStaticSignals>>();
  const knownCodeOrManifest = new Set<string>();

  for (const pkg of ws.packages) {
    knownCodeOrManifest.add(pkg.manifestRel);
    if (pkg.buildScriptRel) knownCodeOrManifest.add(pkg.buildScriptRel);
    if (pkg.isProcMacro) continue;
    for (const rel of pkg.allRsFiles) {
      knownCodeOrManifest.add(rel);
      const abs = NodePath.join(gitRoot, rel);
      const code = NodeFS.readFileSync(abs, "utf-8");
      fileHashes[rel] = await hasher.hashSource(rel, code);
      staticSignalsByFile.set(rel, extractRustStaticSignals(rel, code));
    }
  }

  // Compile all workspace test binaries once
  const { executables } = compileRustTestBinaries(absScope, ws, extraCargoArgs);

  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-rust-rec-"));
  const tests: TestRecord[] = [];
  const refAssets = new Set<string>();
  const refDirs = new Set<string>();
  const refEnvKeys = new Set<string>();
  const refTestFiles = new Set<string>();

  try {
    for (const pkg of ws.packages) {
      if (pkg.isProcMacro) continue;
      const depPkgNames = ws.transitiveDeps.get(pkg.name) ?? new Set([pkg.name]);

      // Collect all source files across this crate and its transitive workspace dependencies
      const crateModules = new Set<string>();
      const crateFunctions = new Set<string>();
      const crateAssets = new Set<string>();
      const crateEnvKeys = new Set<string>();
      let crateUnskippable = false;

      const absorbFileStatic = (rel: string) => {
        crateModules.add(rel);
        const fh = fileHashes[rel];
        if (fh) {
          for (const fnName of Object.keys(fh.functions)) {
            crateFunctions.add(`${rel}::${fnName}`);
          }
        }
        const sig = staticSignalsByFile.get(rel);
        if (!sig) return;
        if (sig.hasDynamicEnv || sig.hasDynamicInclude) {
          crateUnskippable = true;
        }
        const fileDirAbs = NodePath.dirname(NodePath.join(gitRoot, rel));
        for (const inc of sig.includePaths) {
          const targetAbs = NodePath.resolve(fileDirAbs, inc);
          const targetRel = relInside(gitRoot, targetAbs);
          if (targetRel && NodeFS.existsSync(targetAbs)) {
            crateAssets.add(targetRel);
          } else {
            crateUnskippable = true;
          }
        }
        for (const key of sig.envKeys) {
          if (isSecretEnvKey(key)) {
            crateUnskippable = true;
          } else {
            crateEnvKeys.add(key);
          }
        }
      };

      for (const depName of depPkgNames) {
        const depPkg = ws.packageByName.get(depName);
        if (!depPkg || depPkg.isProcMacro) continue;
        for (const srcRel of depPkg.sourceFiles) {
          absorbFileStatic(srcRel);
        }
      }

      for (const target of pkg.targets) {
        const targetModules = new Set(crateModules);
        const targetFunctions = new Set(crateFunctions);
        const targetAssets = new Set(crateAssets);
        const targetDirs = new Set<string>();
        const targetEnvKeys = new Set(crateEnvKeys);
        let targetUnskippable = crateUnskippable;

        if (target.kind === "test") {
          // Also absorb static signals from the integration test file itself
          const sig = staticSignalsByFile.get(target.srcRel);
          if (sig) {
            if (sig.hasDynamicEnv || sig.hasDynamicInclude) targetUnskippable = true;
            const fileDirAbs = NodePath.dirname(NodePath.join(gitRoot, target.srcRel));
            for (const inc of sig.includePaths) {
              const targetAbs = NodePath.resolve(fileDirAbs, inc);
              const targetRel = relInside(gitRoot, targetAbs);
              if (targetRel && NodeFS.existsSync(targetAbs)) targetAssets.add(targetRel);
              else targetUnskippable = true;
            }
            for (const key of sig.envKeys) {
              if (isSecretEnvKey(key)) targetUnskippable = true;
              else targetEnvKeys.add(key);
            }
          }
        }

        const t0 = performance.now();
        if (target.kind === "doc") {
          const proc = spawnSync("cargo", ["test", "--doc", "-p", pkg.pkgSpec, ...extraCargoArgs], {
            cwd: absScope,
            encoding: "utf-8",
            maxBuffer: 64 * 1024 * 1024,
            stdio: ["ignore", "pipe", "pipe"],
          });
          if (proc.status !== 0) {
            throw new RustTestFailureError(
              `cargo test --doc -p ${pkg.name} failed:\n${proc.stdout ?? ""}\n${proc.stderr ?? ""}`,
              proc.status ?? 1,
            );
          }
        } else {
          const bin = executables.get(target.id);
          if (!bin) continue;
          const testEnv = {
            ...process.env,
            CARGO_MANIFEST_DIR: pkg.dirAbs,
            CARGO_PKG_NAME: pkg.name,
          };

          let proc: ReturnType<typeof spawnSync>;
          const traceLog = NodePath.join(
            tmpDir,
            `${target.id.replace(/[^a-zA-Z0-9_-]/g, "_")}.strace`,
          );

          if (straceEnabled) {
            const straceArgs = ["-f"];
            if (isStraceSeccompUsable()) straceArgs.push("--seccomp-bpf");
            straceArgs.push(
              "-e",
              `trace=${STRACE_SYSCALL_SPEC}`,
              "-s",
              "256",
              "-o",
              traceLog,
              "--",
              bin,
              "--nocapture",
            );
            proc = spawnSync("strace", straceArgs, {
              cwd: pkg.dirAbs,
              env: testEnv,
              encoding: "utf-8",
              maxBuffer: 64 * 1024 * 1024,
            });
          } else {
            proc = spawnSync(bin, ["--nocapture"], {
              cwd: pkg.dirAbs,
              env: testEnv,
              encoding: "utf-8",
              maxBuffer: 64 * 1024 * 1024,
            });
          }

          if (proc.status !== 0) {
            throw new RustTestFailureError(
              `Rust test target ${target.id} failed:\n${proc.stdout ?? ""}\n${proc.stderr ?? ""}`,
              proc.status ?? 1,
            );
          }

          if (straceEnabled) {
            const dyn = parseStraceLog(traceLog, gitRoot, pkg.dirAbs, bin, knownCodeOrManifest);
            for (const a of dyn.assets) targetAssets.add(a);
            for (const d of dyn.dirReads) targetDirs.add(d);
            if (dyn.unskippable) targetUnskippable = true;
          }
        }

        const durationMs = Math.round((performance.now() - t0) * 100) / 100;
        refTestFiles.add(target.file);
        for (const a of targetAssets) refAssets.add(a);
        for (const d of targetDirs) refDirs.add(d);
        for (const k of targetEnvKeys) refEnvKeys.add(k);

        tests.push({
          id: target.id,
          file: target.file,
          name: target.id,
          durationMs,
          modules: [...targetModules].sort(),
          functions: [...targetFunctions].sort(),
          assets: [...targetAssets].sort(),
          envKeys: [...targetEnvKeys].sort(),
          dirReads: [...targetDirs].sort(),
          unskippable: targetUnskippable,
        });
      }
    }
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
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

  const hmacKey = process.env["SFCI_HMAC_KEY"] || generateEnvHmacKey();
  const envSnapshot: Record<string, string | null> = {};
  for (const key of [...refEnvKeys].sort()) {
    envSnapshot[key] = hmacEnvValue(hmacKey, process.env[key]);
  }

  const graph: DependencyGraph = {
    version: 2,
    language: "rust",
    baseCommit: vcs.getHeadCommit(gitRoot) ?? "",
    hmacKeyFingerprint: hmacKeyFingerprint(hmacKey),
    meta: {
      scope: scopeRel,
      os: process.platform,
      arch: process.arch,
      runtimeVersion: resolveCurrentRuntimeValue("runtime:rustc"),
      adapterVersion: RUST_ADAPTER_VERSION,
    },
    globalHashes: collectRustGlobalHashes(gitRoot, absScope, ws),
    envSnapshot,
    dirHashes,
    fileHashes,
    assetHashes,
    testFileHashes,
    tests: tests.sort((a, b) => a.id.localeCompare(b.id)),
  };

  new JsonGraphStore().save(graphPath, graph);
  return graph;
}

export interface RustRunResult {
  exitCode: number;
  executedCount: number;
  ignoredCount: number;
  output: string;
}

function useNextestRunner(): boolean {
  const runner = (process.env["SFCI_INPUT_CARGO_RUNNER"] ?? "").toLowerCase();
  return runner === "nextest" || runner === "cargo-nextest";
}

function runCargoCommand(
  scopeRoot: string,
  args: string[],
): { exitCode: number; output: string; passed: number; failed: number; ignored: number } {
  const proc = spawnSync("cargo", args, {
    cwd: scopeRoot,
    encoding: "utf-8",
    maxBuffer: 128 * 1024 * 1024,
  });
  const stdout = proc.stdout ?? "";
  const stderr = proc.stderr ?? "";
  if (stdout) process.stdout.write(stdout);
  if (stderr) process.stderr.write(stderr);
  const combined = `${stdout}\n${stderr}`;
  const counts = parseCargoTestCounts(combined);
  return {
    exitCode: proc.status ?? 1,
    output: combined,
    passed: counts.passed,
    failed: counts.failed,
    ignored: counts.ignored,
  };
}

/**
 * Run the full Cargo workspace suite for merge-queue audit, collecting stdout and
 * stderr chunks in arrival order so `Running unittests ...` lines stay next to the
 * test results they introduce.
 */
export function runCargoWorkspaceForAudit(
  scopeRoot: string,
  gitRoot: string,
  extraCargoArgs: string[] = [],
): Promise<RustRunResult> {
  const cwd = NodeFS.existsSync(scopeRoot)
    ? NodePath.resolve(scopeRoot)
    : NodePath.resolve(gitRoot);
  return new Promise((resolve) => {
    const child = spawn("cargo", ["test", "--workspace", "--no-fail-fast", ...extraCargoArgs], {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const chunks: string[] = [];
    let settled = false;
    const finish = (exitCode: number): void => {
      if (settled) return;
      settled = true;
      const output = chunks.join("");
      const counts = parseCargoTestCounts(output);
      resolve({
        exitCode,
        executedCount: counts.passed + counts.failed,
        ignoredCount: counts.ignored,
        output,
      });
    };
    const onChunk = (chunk: string | Buffer): void => {
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf-8");
      chunks.push(text);
    };
    child.stdout?.setEncoding("utf-8");
    child.stderr?.setEncoding("utf-8");
    child.stdout?.on("data", (chunk: string | Buffer) => {
      process.stdout.write(chunk);
      onChunk(chunk);
    });
    child.stderr?.on("data", (chunk: string | Buffer) => {
      process.stderr.write(chunk);
      onChunk(chunk);
    });
    child.on("error", () => finish(1));
    child.on("close", (code) => finish(code ?? 1));
  });
}

/**
 * Execute either the full Cargo workspace test suite (when selectedTargetIds is undefined)
 * or only the selected Rust test targets (`<pkg>::lib`, `<pkg>::doc`, `<pkg>::bin::<name>`,
 * `<pkg>::test::<name>`).
 */
export function runSelectedRustTargets(
  scopeRoot: string,
  selectedTargetIds: string[] | undefined,
  extraCargoArgs: string[] = [],
): RustRunResult {
  const absScope = NodePath.resolve(scopeRoot);
  const nextest = useNextestRunner();

  if (selectedTargetIds === undefined) {
    if (nextest) {
      const nRes = runCargoCommand(absScope, ["nextest", "run", "--workspace", ...extraCargoArgs]);
      const dRes = runCargoCommand(absScope, ["test", "--workspace", "--doc", ...extraCargoArgs]);
      return {
        exitCode: nRes.exitCode !== 0 ? nRes.exitCode : dRes.exitCode,
        executedCount: nRes.passed + nRes.failed + dRes.passed + dRes.failed,
        ignoredCount: nRes.ignored + dRes.ignored,
        output: `${nRes.output}\n${dRes.output}`,
      };
    }
    const res = runCargoCommand(absScope, ["test", "--workspace", ...extraCargoArgs]);
    return {
      exitCode: res.exitCode,
      executedCount: res.passed + res.failed,
      ignoredCount: res.ignored,
      output: res.output,
    };
  }

  if (selectedTargetIds.length === 0) {
    return { exitCode: 0, executedCount: 0, ignoredCount: 0, output: "" };
  }

  // Group selected targets by package and batch full-package / doc-only runs into single
  // parallel `cargo test -p ...` invocations instead of N sequential cargo startups.
  const byPkg = new Map<string, { lib: boolean; doc: boolean; bins: string[]; tests: string[] }>();
  for (const id of selectedTargetIds) {
    const parts = id.split("::");
    const pkg = parts[0];
    const kind = parts[1];
    const name = parts.slice(2).join("::");
    if (!pkg || !kind) continue;
    let entry = byPkg.get(pkg);
    if (!entry) {
      entry = { lib: false, doc: false, bins: [], tests: [] };
      byPkg.set(pkg, entry);
    }
    if (kind === "lib") entry.lib = true;
    else if (kind === "doc") entry.doc = true;
    else if (kind === "bin" && name) entry.bins.push(name);
    else if (kind === "test" && name) entry.tests.push(name);
  }

  let totalTargetsByPkg: Map<string, Set<string>> | undefined;
  const pkgSpecByName = new Map<string, string>();
  try {
    const ws = loadCargoWorkspace(absScope, absScope);
    totalTargetsByPkg = new Map();
    for (const p of ws.packages) {
      totalTargetsByPkg.set(p.name, new Set(p.targets.map((t) => t.id)));
      pkgSpecByName.set(p.name, p.pkgSpec);
    }
  } catch {
    totalTargetsByPkg = undefined;
  }
  const specOf = (pkg: string): string => pkgSpecByName.get(pkg) ?? pkg;

  const selectedSet = new Set(selectedTargetIds);
  const fullPkgs: string[] = [];
  const docOnlyPkgs: string[] = [];
  const partialPkgs: Array<
    [string, { lib: boolean; doc: boolean; bins: string[]; tests: string[] }]
  > = [];

  for (const [pkg, sel] of [...byPkg.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const pkgAll = totalTargetsByPkg?.get(pkg);
    if (pkgAll && pkgAll.size > 0 && [...pkgAll].every((tid) => selectedSet.has(tid))) {
      fullPkgs.push(pkg);
    } else {
      partialPkgs.push([pkg, sel]);
      if (sel.doc) docOnlyPkgs.push(pkg);
    }
  }

  let exitCode = 0;
  let executedCount = 0;
  let ignoredCount = 0;
  const outputs: string[] = [];

  const absorb = (res: {
    exitCode: number;
    output: string;
    passed: number;
    failed: number;
    ignored: number;
  }) => {
    outputs.push(res.output);
    executedCount += res.passed + res.failed;
    ignoredCount += res.ignored;
    if (res.exitCode !== 0 && exitCode === 0) exitCode = res.exitCode;
  };

  if (fullPkgs.length > 0) {
    const pkgFlags = fullPkgs.flatMap((p) => ["-p", specOf(p)]);
    if (nextest) {
      absorb(runCargoCommand(absScope, ["nextest", "run", ...pkgFlags, ...extraCargoArgs]));
      const docPkgs = fullPkgs.filter((p) => totalTargetsByPkg?.get(p)?.has(`${p}::doc`) === true);
      if (docPkgs.length > 0) {
        const docFlags = docPkgs.flatMap((p) => ["-p", specOf(p)]);
        absorb(runCargoCommand(absScope, ["test", "--doc", ...docFlags, ...extraCargoArgs]));
      }
    } else {
      absorb(runCargoCommand(absScope, ["test", ...pkgFlags, ...extraCargoArgs]));
    }
  }

  for (const [pkg, sel] of partialPkgs) {
    const nonDocFlags: string[] = [];
    if (sel.lib) nonDocFlags.push("--lib");
    for (const b of sel.bins.sort()) nonDocFlags.push("--bin", b);
    for (const t of sel.tests.sort()) nonDocFlags.push("--test", t);

    if (nonDocFlags.length > 0) {
      const cmdArgs = nextest
        ? ["nextest", "run", "-p", specOf(pkg), ...nonDocFlags, ...extraCargoArgs]
        : ["test", "-p", specOf(pkg), ...nonDocFlags, ...extraCargoArgs];
      absorb(runCargoCommand(absScope, cmdArgs));
    }
  }

  if (docOnlyPkgs.length > 0) {
    const docFlags = docOnlyPkgs.flatMap((p) => ["-p", specOf(p)]);
    absorb(runCargoCommand(absScope, ["test", "--doc", ...docFlags, ...extraCargoArgs]));
  }

  return {
    exitCode,
    executedCount,
    ignoredCount,
    output: outputs.join("\n"),
  };
}
