import { execFileSync, spawn, spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { mergeIncrementalGraph, propagateMergedSiblingEdges } from "../../domain/incremental.ts";
import { isSecretEnvKey, propagateNonStatelessSiblingEdges } from "../../domain/selector.ts";
import type {
  DependencyGraph,
  DiscoveredTest,
  FileHashes,
  SelectionReason,
  TestFileBodyHashes,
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
import {
  loadBinaryCoverageIndex,
  mapExecutedFunctionsToEdges,
  parseExecutedRustFunctions,
} from "./llvm-profraw.ts";
import { extractRustStaticSignals, RustAstHasher } from "./rust-hasher.ts";

const RUST_ADAPTER_VERSION = "0.7.0";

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
  /** Non-root `.rs` files under `tests/` (e.g. `tests/common/mod.rs`, `tests/it/sub.rs`). */
  integrationSupportFiles: string[];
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
    const pkgSpec = id.startsWith("path+file://") ? id : version ? `${name}@${version}` : name;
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

    const integrationSupportFiles = allRsFiles.filter((rel) => {
      if (integrationSrcRels.has(rel)) return false;
      const relToPkg = dirRel === "." ? rel : rel.slice(dirRel.length + 1);
      return relToPkg.startsWith("tests/");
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
      integrationSupportFiles,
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

export interface ParsedRustTestId {
  pkg: string;
  kind: RustTargetKind;
  targetName?: string | undefined;
  testPath?: string | undefined;
  targetId: string;
}

/**
 * Parse either a target-level Rust ID (`pkg::lib`, `pkg::doc`, `pkg::bin::b`, `pkg::test::t`)
 * or a per-test Rust ID (`pkg::lib::mod::test_a`, `pkg::bin::b::test_a`, `pkg::test::t::test_a`).
 */
export function parseRustTestId(id: string): ParsedRustTestId | undefined {
  const parts = id.split("::");
  const pkg = parts[0];
  const kind = parts[1];
  if (!pkg || !kind) return undefined;
  if (kind === "lib") {
    const testPath = parts.length > 2 ? parts.slice(2).join("::") : undefined;
    return { pkg, kind: "lib", testPath, targetId: `${pkg}::lib` };
  }
  if (kind === "doc") {
    return { pkg, kind: "doc", targetId: `${pkg}::doc` };
  }
  if ((kind === "bin" || kind === "test") && parts[2]) {
    const targetName = parts[2];
    const testPath = parts.length > 3 ? parts.slice(3).join("::") : undefined;
    return { pkg, kind, targetName, testPath, targetId: `${pkg}::${kind}::${targetName}` };
  }
  return undefined;
}

/**
 * Reconcile Rust tests against a cached per-test or target-level dependency graph.
 *
 * When a crate's `.rs` files changed their module skeleton (meaning a new `#[test]` or macro
 * test could have been added, renamed, or deleted), emits the target-level sentinel so the
 * whole target runs unfiltered; when only function bodies changed, keeps individual `#[test]`
 * IDs so `--exact` runs only the affected tests.
 */
function collectWorkspaceCrateNames(ws: RustWorkspaceInfo): Set<string> {
  const names = new Set<string>();
  for (const pkg of ws.packages) {
    if (pkg.isProcMacro) continue;
    names.add(pkg.name.replaceAll("-", "_"));
    for (const t of pkg.targets) {
      if (t.kind === "lib") {
        names.add(t.targetName.replaceAll("-", "_"));
      }
    }
  }
  return names;
}

export async function reconcileRustTests(
  scopeRoot: string,
  gitRoot: string,
  graph: DependencyGraph | undefined,
): Promise<DiscoveredTest[]> {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const ws = loadCargoWorkspace(absScope, absGit);
  if (!graph) return discoverRustTests(absScope, absGit);

  const liveTargets = new Map<string, RustTestTarget>();
  for (const pkg of ws.packages) {
    if (pkg.isProcMacro) continue;
    for (const t of pkg.targets) liveTargets.set(t.id, t);
  }

  // Group recorded graph tests by their owning Rust target ID
  const recordedByTarget = new Map<string, TestRecord[]>();
  for (const rec of graph.tests) {
    const parsed = parseRustTestId(rec.id);
    if (!parsed || !liveTargets.has(parsed.targetId)) continue;
    const list = recordedByTarget.get(parsed.targetId) ?? [];
    list.push(rec);
    recordedByTarget.set(parsed.targetId, list);
  }

  // Detect any package/target whose own `.rs` files changed their module skeleton or integration
  // test skeleton (so newly added, renamed, or macro-generated `#[test]` functions always run).
  const hasher = new RustAstHasher({
    repoRoot: absScope,
    workspaceCrateNames: collectWorkspaceCrateNames(ws),
  });
  const vcs = new GitVcsAdapter();
  let changedFiles = new Set<string>();
  if (vcs.isCommitReachable(absGit, graph.baseCommit)) {
    try {
      changedFiles = new Set(vcs.getChangedFilesSince(absGit, graph.baseCommit));
    } catch {
      // fail open: selector will runAll anyway
    }
  }

  const skeletonChangedTargets = new Set<string>();
  for (const pkg of ws.packages) {
    if (pkg.isProcMacro) continue;
    let pkgSourceSkeletonChanged = false;
    for (const srcRel of pkg.sourceFiles) {
      if (!changedFiles.has(srcRel)) continue;
      const prev = graph.fileHashes[srcRel];
      const full = NodePath.join(absGit, srcRel);
      if (!prev || !NodeFS.existsSync(full)) {
        pkgSourceSkeletonChanged = true;
        break;
      }
      try {
        const cur = await hasher.hashSource(srcRel, NodeFS.readFileSync(full, "utf-8"));
        if (cur.module !== prev.module) {
          pkgSourceSkeletonChanged = true;
          break;
        }
      } catch {
        pkgSourceSkeletonChanged = true;
        break;
      }
    }

    // Also detect any changed/added integration test submodule under `tests/` (e.g.
    // `tests/common/mod.rs` or `tests/it/foo.rs`) whose module skeleton changed, so newly added
    // `#[test]` functions inside integration submodules are always discovered and executed.
    let pkgIntegrationSupportSkeletonChanged = false;
    for (const supRel of pkg.integrationSupportFiles) {
      if (!changedFiles.has(supRel)) continue;
      const prev = graph.fileHashes[supRel];
      const full = NodePath.join(absGit, supRel);
      if (!prev || !NodeFS.existsSync(full)) {
        pkgIntegrationSupportSkeletonChanged = true;
        break;
      }
      try {
        const cur = await hasher.hashSource(supRel, NodeFS.readFileSync(full, "utf-8"));
        if (cur.module !== prev.module) {
          pkgIntegrationSupportSkeletonChanged = true;
          break;
        }
      } catch {
        pkgIntegrationSupportSkeletonChanged = true;
        break;
      }
    }

    for (const t of pkg.targets) {
      if (t.kind === "lib" || t.kind === "bin") {
        if (pkgSourceSkeletonChanged) skeletonChangedTargets.add(t.id);
      } else if (t.kind === "test") {
        if (pkgIntegrationSupportSkeletonChanged) {
          skeletonChangedTargets.add(t.id);
          continue;
        }
        if (!changedFiles.has(t.srcRel)) continue;
        const prevBodies = graph.testFileBodies?.[t.srcRel];
        const full = NodePath.join(absGit, t.srcRel);
        if (!prevBodies || !NodeFS.existsSync(full)) {
          skeletonChangedTargets.add(t.id);
        } else {
          try {
            const curBodies = await hasher.hashTestFile(
              t.srcRel,
              NodeFS.readFileSync(full, "utf-8"),
            );
            if (!curBodies || curBodies.skeleton !== prevBodies.skeleton) {
              skeletonChangedTargets.add(t.id);
            }
          } catch {
            skeletonChangedTargets.add(t.id);
          }
        }
      }
    }
  }

  const out: DiscoveredTest[] = [];
  const seenIds = new Set<string>();
  for (const [targetId, target] of [...liveTargets.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
    const recs = recordedByTarget.get(targetId);
    if (!recs || recs.length === 0) {
      out.push({ id: target.id, file: target.file, name: target.id });
      seenIds.add(target.id);
      continue;
    }
    if (skeletonChangedTargets.has(targetId)) {
      // Emit target-level sentinel (not in graph when per-test recorded) so the entire target
      // runs unfiltered and catches any newly added or renamed `#[test]` functions.
      out.push({ id: target.id, file: target.file, name: target.id });
      seenIds.add(target.id);
      continue;
    }
    for (const rec of recs) {
      if (!seenIds.has(rec.id)) {
        seenIds.add(rec.id);
        out.push({ id: rec.id, file: rec.file, name: rec.name });
      }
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
  /** True when compiled with `-C instrument-coverage`. */
  instrumented: boolean;
}

function compileRustTestBinaries(
  scopeRoot: string,
  ws: RustWorkspaceInfo,
  extraCargoArgs: string[],
  instrumentCoverage = false,
  tmpProfileDir?: string,
): CompiledArtifactMap {
  const env: NodeJS.ProcessEnv = { ...process.env };
  const cargoArgs = ["test", "--workspace", "--no-run", "--message-format=json"];

  if (instrumentCoverage) {
    // Preserve `.cargo/config.toml` `build.rustflags`, `CARGO_ENCODED_RUSTFLAGS`, and `RUSTFLAGS`:
    // setting `RUSTFLAGS` in env overrides `.cargo/config.toml` `build.rustflags`, whereas
    // `--config 'build.rustflags=["-Cinstrument-coverage"]'` appends to config rustflags cleanly.
    const encoded = process.env["CARGO_ENCODED_RUSTFLAGS"];
    const plainFlags = (process.env["RUSTFLAGS"] ?? "").trim();
    if (encoded !== undefined && encoded.length > 0) {
      env["CARGO_ENCODED_RUSTFLAGS"] = `${encoded}\x1f-Cinstrument-coverage`;
    } else if (plainFlags.length > 0) {
      env["RUSTFLAGS"] = `${plainFlags} -C instrument-coverage`;
    } else {
      cargoArgs.push("--config", 'build.rustflags=["-Cinstrument-coverage"]');
    }
    // Isolate coverage-instrumented artifacts under target/sfci-cov so normal `cargo test`
    // build caches are never invalidated or polluted, and keep build-script/proc-macro profraws out of the repo.
    if (!process.env["CARGO_TARGET_DIR"]) {
      env["CARGO_TARGET_DIR"] = NodePath.join(ws.workspaceRootAbs, "target", "sfci-cov");
    }
    if (tmpProfileDir) {
      env["LLVM_PROFILE_FILE"] = NodePath.join(tmpProfileDir, "build_%p_%m.profraw");
    }
  }
  cargoArgs.push(...extraCargoArgs);

  const proc = spawnSync("cargo", cargoArgs, {
    cwd: scopeRoot,
    env,
    encoding: "utf-8",
    maxBuffer: 128 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (proc.status !== 0) {
    if (instrumentCoverage) {
      // Fail open: if -C instrument-coverage fails on an unusual toolchain/target, retry plain.
      process.stderr.write(
        "sfci: -C instrument-coverage compilation failed; retrying plain cargo test --no-run.\n",
      );
      return compileRustTestBinaries(scopeRoot, ws, extraCargoArgs, false);
    }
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

  return { executables, instrumented: instrumentCoverage };
}

function listBinaryTests(binaryPath: string, cwd: string, env: NodeJS.ProcessEnv): string[] {
  const tmpProf = NodePath.join(
    NodeOS.tmpdir(),
    `sfci-rust-list-${process.pid}-${Date.now()}.profraw`,
  );
  try {
    const proc = spawnSync(binaryPath, ["--list", "--format=terse"], {
      cwd,
      env: { ...env, LLVM_PROFILE_FILE: tmpProf },
      encoding: "utf-8",
      maxBuffer: 32 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (proc.status !== 0) return [];
    const names: string[] = [];
    for (const line of (proc.stdout ?? "").split(/\r?\n/)) {
      const m = /^(.+):\s+test$/.exec(line.trim());
      if (m?.[1]) names.push(m[1]);
    }
    return names;
  } finally {
    NodeFS.rmSync(tmpProf, { force: true });
  }
}

function spawnAsync(
  cmd: string,
  args: string[],
  opts: { cwd: string; env: NodeJS.ProcessEnv },
): Promise<{ status: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, {
      cwd: opts.cwd,
      env: opts.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const outChunks: string[] = [];
    const errChunks: string[] = [];
    child.stdout?.setEncoding("utf-8");
    child.stderr?.setEncoding("utf-8");
    child.stdout?.on("data", (c: string) => outChunks.push(c));
    child.stderr?.on("data", (c: string) => errChunks.push(c));
    child.on("error", (err) =>
      resolve({
        status: 1,
        stdout: outChunks.join(""),
        stderr: `${errChunks.join("")}\n${err.message}`,
      }),
    );
    child.on("close", (code) =>
      resolve({ status: code ?? 1, stdout: outChunks.join(""), stderr: errChunks.join("") }),
    );
  });
}

async function runWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIdx = 0;
  const runWorker = async (): Promise<void> => {
    while (nextIdx < items.length) {
      const idx = nextIdx;
      nextIdx++;
      const item = items[idx];
      if (item !== undefined) {
        results[idx] = await worker(item, idx);
      }
    }
  };
  const workers = Array.from({ length: Math.min(Math.max(1, limit), items.length) }, () =>
    runWorker(),
  );
  await Promise.all(workers);
  return results;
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
 * Compiles test binaries once with `-C instrument-coverage` (falling back cleanly to plain
 * crate-level tracing if coverage is unavailable), maps per-`#[test]` executed functions via
 * pure-TS `.profraw` + `__llvm_covmap`/`__llvm_covfun` parsing, traces dynamic IO/net/exec
 * via Linux `strace`, and hashes all workspace `.rs` files with `RustAstHasher`.
 */
export async function recordRustGraph(
  scopeRoot: string,
  graphPath: string,
  extraCargoArgs: string[] = [],
  filterIds?: ReadonlySet<string>,
): Promise<DependencyGraph> {
  const absScope = NodePath.resolve(scopeRoot);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(absScope) ?? absScope;
  const scopeRel = toPosix(NodePath.relative(gitRoot, absScope)) || ".";

  const ws = loadCargoWorkspace(absScope, gitRoot);
  const hasher = new RustAstHasher({
    repoRoot: absScope,
    workspaceCrateNames: collectWorkspaceCrateNames(ws),
  });
  const straceEnabled = isStraceUsable();
  const seccompEnabled = straceEnabled && isStraceSeccompUsable();
  const coverageRequested = process.env["SFCI_DISABLE_RUST_COVERAGE"] !== "1";

  // Hash all non-proc-macro workspace .rs files and extract static signals
  const fileHashes: Record<string, FileHashes> = {};
  const testFileBodies: Record<string, TestFileBodyHashes> = {};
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
    for (const t of pkg.targets) {
      if (t.kind === "test") {
        const abs = NodePath.join(gitRoot, t.srcRel);
        if (NodeFS.existsSync(abs)) {
          try {
            const bodies = await hasher.hashTestFile(t.srcRel, NodeFS.readFileSync(abs, "utf-8"));
            if (bodies) testFileBodies[t.srcRel] = bodies;
          } catch {
            // fail open to whole-file hashing
          }
        }
      }
    }
  }

  // Propagate non-statelessness transitively across workspace crate dependencies so calling a
  // workspace crate with stateful modules never counts as stateless.
  for (const pkg of ws.packages) {
    if (pkg.isProcMacro) continue;
    const depNames = ws.transitiveDeps.get(pkg.name) ?? new Set([pkg.name]);
    let depHasNonStateless = false;
    for (const depName of depNames) {
      const depPkg = ws.packageByName.get(depName);
      if (!depPkg) continue;
      if (depPkg.isProcMacro) {
        depHasNonStateless = true;
        break;
      }
      for (const srcRel of depPkg.sourceFiles) {
        if (fileHashes[srcRel]?.stateless !== true) {
          depHasNonStateless = true;
          break;
        }
      }
      if (depHasNonStateless) break;
    }
    if (depHasNonStateless) {
      for (const srcRel of pkg.sourceFiles) {
        const fh = fileHashes[srcRel];
        if (fh && fh.stateless === true) {
          fileHashes[srcRel] = { ...fh, stateless: false };
        }
      }
    }
  }

  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-rust-rec-"));
  const tests: TestRecord[] = [];
  const testsByTarget: TestRecord[][] = [];
  const failures: string[] = [];
  const refAssets = new Set<string>();
  const refDirs = new Set<string>();
  const refEnvKeys = new Set<string>();
  const refTestFiles = new Set<string>();
  const concurrency = Math.min(Math.max(1, NodeOS.cpus().length), 8);

  const targetMatchesFilter = (targetId: string): boolean => {
    if (!filterIds) return true;
    if (filterIds.has(targetId)) return true;
    const prefix = `${targetId}::`;
    for (const id of filterIds) {
      if (id.startsWith(prefix)) return true;
    }
    return false;
  };

  try {
    // Compile all workspace test binaries once (with -C instrument-coverage when enabled)
    const { executables, instrumented } = compileRustTestBinaries(
      absScope,
      ws,
      extraCargoArgs,
      coverageRequested,
      tmpDir,
    );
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
        if (!targetMatchesFilter(target.id)) continue;

        const targetModules = new Set(crateModules);
        const targetFunctions = new Set(crateFunctions);
        const targetAssets = new Set(crateAssets);
        const targetEnvKeys = new Set(crateEnvKeys);
        let targetUnskippable = crateUnskippable;

        if (target.kind === "test") {
          // Include all non-root integration support submodules (`tests/common/mod.rs`,
          // `tests/it/sub.rs`) so edits to constants, helpers, or macros in shared test modules
          // always invalidate integration tests in this package.
          for (const supRel of pkg.integrationSupportFiles) {
            targetModules.add(supRel);
            const supFh = fileHashes[supRel];
            if (supFh) {
              for (const fnName of Object.keys(supFh.functions)) {
                targetFunctions.add(`${supRel}::${fnName}`);
              }
            }
            const supSig = staticSignalsByFile.get(supRel);
            if (supSig) {
              if (supSig.hasDynamicEnv || supSig.hasDynamicInclude) targetUnskippable = true;
              const supDirAbs = NodePath.dirname(NodePath.join(gitRoot, supRel));
              for (const inc of supSig.includePaths) {
                const targetAbs = NodePath.resolve(supDirAbs, inc);
                const targetRel = relInside(gitRoot, targetAbs);
                if (targetRel && NodeFS.existsSync(targetAbs)) targetAssets.add(targetRel);
                else targetUnskippable = true;
              }
              for (const key of supSig.envKeys) {
                if (isSecretEnvKey(key)) targetUnskippable = true;
                else targetEnvKeys.add(key);
              }
            }
          }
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

        if (target.kind === "doc") {
          const t0 = performance.now();
          const proc = spawnSync("cargo", ["test", "--doc", "-p", pkg.pkgSpec, ...extraCargoArgs], {
            cwd: absScope,
            env: {
              ...process.env,
              LLVM_PROFILE_FILE: NodePath.join(tmpDir, `doc_${pkg.name}_%p.profraw`),
            },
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
          const durationMs = Math.round((performance.now() - t0) * 100) / 100;
          refTestFiles.add(target.file);
          for (const a of targetAssets) refAssets.add(a);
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
            dirReads: [],
            unskippable: targetUnskippable,
          });
          continue;
        }

        const bin = executables.get(target.id);
        if (!bin) continue;
        const testEnv: NodeJS.ProcessEnv = {
          ...process.env,
          CARGO_MANIFEST_DIR: pkg.dirAbs,
          CARGO_PKG_NAME: pkg.name,
          LLVM_PROFILE_FILE: NodePath.join(
            tmpDir,
            `${target.id.replace(/[^a-zA-Z0-9_-]/g, "_")}_fallback.profraw`,
          ),
        };

        const covIndex = instrumented ? loadBinaryCoverageIndex(bin, gitRoot) : undefined;
        const allTestNames = covIndex ? listBinaryTests(bin, pkg.dirAbs, testEnv) : [];
        const selectedTestNames =
          filterIds && !filterIds.has(target.id)
            ? allTestNames.filter((name) => filterIds.has(`${target.id}::${name}`))
            : allTestNames;

        if (covIndex && selectedTestNames.length > 0) {
          // Fast-path whole-binary strace probe: if the whole binary produces zero dynamic IO,
          // dir reads, sockets, or child execve, every test in it is proven pure-compute and
          // per-test strace overhead is skipped cleanly (100% monotonic & sound).
          let needPerTestStrace = false;
          if (straceEnabled) {
            const probeTrace = NodePath.join(
              tmpDir,
              `${target.id.replace(/[^a-zA-Z0-9_-]/g, "_")}_probe.strace`,
            );
            const probeProf = NodePath.join(
              tmpDir,
              `${target.id.replace(/[^a-zA-Z0-9_-]/g, "_")}_probe.profraw`,
            );
            const probeArgs = ["-f"];
            if (seccompEnabled) probeArgs.push("--seccomp-bpf");
            probeArgs.push(
              "-e",
              `trace=${STRACE_SYSCALL_SPEC}`,
              "-s",
              "256",
              "-o",
              probeTrace,
              "--",
              bin,
              ...(filterIds && !filterIds.has(target.id) ? ["--exact", ...selectedTestNames] : []),
            );
            const probe = spawnSync("strace", probeArgs, {
              cwd: pkg.dirAbs,
              env: { ...testEnv, LLVM_PROFILE_FILE: probeProf },
              encoding: "utf-8",
              maxBuffer: 64 * 1024 * 1024,
            });
            NodeFS.rmSync(probeProf, { force: true });
            if (probe.status !== 0) {
              failures.push(
                `Rust test target ${target.id} failed:\n${probe.stdout ?? ""}\n${probe.stderr ?? ""}`,
              );
              continue;
            }
            const probeDyn = parseStraceLog(
              probeTrace,
              gitRoot,
              pkg.dirAbs,
              bin,
              knownCodeOrManifest,
            );
            needPerTestStrace =
              probeDyn.assets.size > 0 || probeDyn.dirReads.size > 0 || probeDyn.unskippable;
          } else if (filterIds && selectedTestNames.length > 1) {
            // Even when strace is disabled, verify selected sibling tests pass together in one
            // binary process (honoring RUST_TEST_THREADS) so shared static state failures are caught.
            const combined = spawnSync(
              bin,
              filterIds.has(target.id) ? [] : ["--exact", ...selectedTestNames],
              {
                cwd: pkg.dirAbs,
                env: testEnv,
                encoding: "utf-8",
                maxBuffer: 64 * 1024 * 1024,
              },
            );
            if (combined.status !== 0) {
              failures.push(
                `Rust test target ${target.id} failed:\n${combined.stdout ?? ""}\n${combined.stderr ?? ""}`,
              );
              continue;
            }
          }

          const targetSafe = target.id.replace(/[^a-zA-Z0-9_-]/g, "_");
          const perTestRecords = await runWithConcurrency(
            selectedTestNames,
            concurrency,
            async (testName, idx): Promise<TestRecord | undefined> => {
              // Include `%p` in `LLVM_PROFILE_FILE` inside a per-test directory so child processes
              // spawned by the test never overwrite the parent test's `.profraw` file.
              const profDir = NodePath.join(tmpDir, `${targetSafe}_${idx}_prof`);
              NodeFS.mkdirSync(profDir, { recursive: true });
              const profPattern = NodePath.join(profDir, "p_%p.profraw");
              const stracePath = NodePath.join(tmpDir, `${targetSafe}_${idx}.strace`);
              const runEnv: NodeJS.ProcessEnv = { ...testEnv, LLVM_PROFILE_FILE: profPattern };

              const t0 = performance.now();
              let res: { status: number; stdout: string; stderr: string };
              if (needPerTestStrace) {
                const sArgs = ["-f"];
                if (seccompEnabled) sArgs.push("--seccomp-bpf");
                sArgs.push(
                  "-e",
                  `trace=${STRACE_SYSCALL_SPEC}`,
                  "-s",
                  "256",
                  "-o",
                  stracePath,
                  "--",
                  bin,
                  testName,
                  "--exact",
                  "--nocapture",
                );
                res = await spawnAsync("strace", sArgs, { cwd: pkg.dirAbs, env: runEnv });
              } else {
                res = await spawnAsync(bin, [testName, "--exact", "--nocapture"], {
                  cwd: pkg.dirAbs,
                  env: runEnv,
                });
              }
              const durationMs = Math.round((performance.now() - t0) * 100) / 100;
              if (res.status !== 0) {
                NodeFS.rmSync(profDir, { recursive: true, force: true });
                failures.push(
                  `Rust test ${target.id}::${testName} failed:\n${res.stdout}\n${res.stderr}`,
                );
                return undefined;
              }

              // Parse and union all `.profraw` files produced by this test (and any child processes).
              // If >1 profile exists, a child process ran; mark unskippable and keep full crate edges.
              let profFiles: string[] = [];
              try {
                profFiles = NodeFS.readdirSync(profDir)
                  .filter((f) => f.endsWith(".profraw"))
                  .map((f) => NodePath.join(profDir, f));
              } catch {
                profFiles = [];
              }
              const spawnedChildProfile = profFiles.length > 1;
              let parseFailed = profFiles.length === 0;
              const executedFns: ReturnType<typeof parseExecutedRustFunctions> = [];
              for (const pf of profFiles) {
                const parsed = parseExecutedRustFunctions(pf, covIndex);
                if (!parsed) {
                  parseFailed = true;
                  break;
                }
                executedFns.push(...parsed);
              }
              NodeFS.rmSync(profDir, { recursive: true, force: true });

              const isIgnoredTest = res.stdout.includes("1 ignored");
              const mods = new Set(targetModules);
              let fns: Set<string>;
              if (parseFailed || spawnedChildProfile) {
                fns = new Set(targetFunctions);
              } else if (executedFns.length > 0) {
                const mapped = mapExecutedFunctionsToEdges(executedFns, fileHashes);
                for (const m of mapped.modules) mods.add(m);
                fns = mapped.functions;
                if (target.kind === "test") {
                  mods.delete(target.srcRel);
                }
              } else if (isIgnoredTest) {
                fns = new Set<string>();
              } else {
                fns = new Set(targetFunctions);
              }

              const assets = new Set(targetAssets);
              const dirs = new Set<string>();
              let unskippable = targetUnskippable || spawnedChildProfile;

              if (needPerTestStrace) {
                const dyn = parseStraceLog(
                  stracePath,
                  gitRoot,
                  pkg.dirAbs,
                  bin,
                  knownCodeOrManifest,
                );
                NodeFS.rmSync(stracePath, { force: true });
                for (const a of dyn.assets) assets.add(a);
                for (const d of dyn.dirReads) dirs.add(d);
                if (dyn.unskippable) unskippable = true;
              }

              return {
                id: `${target.id}::${testName}`,
                file: target.file,
                name: testName,
                durationMs,
                modules: [...mods].sort(),
                functions: [...fns].sort(),
                assets: [...assets].sort(),
                envKeys: [...targetEnvKeys].sort(),
                dirReads: [...dirs].sort(),
                unskippable,
                ...(isIgnoredTest ? { skipped: true } : {}),
              };
            },
          );

          const targetTests: TestRecord[] = [];
          refTestFiles.add(target.file);
          for (const rec of perTestRecords) {
            if (!rec) continue;
            for (const a of rec.assets) refAssets.add(a);
            for (const d of rec.dirReads) refDirs.add(d);
            for (const k of rec.envKeys) refEnvKeys.add(k);
            targetTests.push(rec);
            tests.push(rec);
          }
          if (targetTests.length > 1) {
            testsByTarget.push(targetTests);
          }
          continue;
        }

        // Conservative target-level fallback (0 listed tests, non-ELF/Mach-O, or coverage disabled)
        const targetDirs = new Set<string>();
        const t0 = performance.now();
        let proc: ReturnType<typeof spawnSync>;
        const traceLog = NodePath.join(
          tmpDir,
          `${target.id.replace(/[^a-zA-Z0-9_-]/g, "_")}.strace`,
        );

        if (straceEnabled) {
          const straceArgs = ["-f"];
          if (seccompEnabled) straceArgs.push("--seccomp-bpf");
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
          failures.push(
            `Rust test target ${target.id} failed:\n${proc.stdout ?? ""}\n${proc.stderr ?? ""}`,
          );
          continue;
        }

        if (straceEnabled) {
          const dyn = parseStraceLog(traceLog, gitRoot, pkg.dirAbs, bin, knownCodeOrManifest);
          for (const a of dyn.assets) targetAssets.add(a);
          for (const d of dyn.dirReads) targetDirs.add(d);
          if (dyn.unskippable) targetUnskippable = true;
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

  if (failures.length > 0) {
    throw new RustTestFailureError(failures.join("\n"), 101);
  }

  const assetHashes: Record<string, string> = {};
  for (const rel of [...refAssets].sort()) {
    assetHashes[rel] = hashRawFile(NodePath.join(gitRoot, rel));
  }
  const dirHashes: Record<string, string> = {};
  for (const rel of [...refDirs].sort()) {
    dirHashes[rel] = hashDirListing(NodePath.join(gitRoot, rel));
  }
  for (const targetTests of testsByTarget) {
    propagateNonStatelessSiblingEdges(targetTests, fileHashes, assetHashes, dirHashes, {
      bidirectional: true,
    });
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
    version: 3,
    language: "rust",
    baseCommit: vcs.getHeadCommit(gitRoot) ?? "",
    hmacKeyFingerprint: refEnvKeys.size > 0 ? hmacKeyFingerprint(hmacKey) : "",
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
    ...(Object.keys(testFileBodies).length > 0 ? { testFileBodies } : {}),
    tests: tests.sort((a, b) => a.id.localeCompare(b.id)),
  };

  if (graphPath) {
    new JsonGraphStore().save(graphPath, graph);
  }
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
  allDiscovered?: readonly DiscoveredTest[],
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

  // Group selected IDs by (pkg, targetId) preserving whether full target or specific `--exact`
  // test names were requested.
  interface TargetSel {
    pkg: string;
    kind: RustTargetKind;
    targetName?: string | undefined;
    fullTarget: boolean;
    testNames: Set<string>;
  }
  const byTarget = new Map<string, TargetSel>();
  for (const id of selectedTargetIds) {
    const parsed = parseRustTestId(id);
    if (!parsed) continue;
    let entry = byTarget.get(parsed.targetId);
    if (!entry) {
      entry = {
        pkg: parsed.pkg,
        kind: parsed.kind,
        targetName: parsed.targetName,
        fullTarget: false,
        testNames: new Set(),
      };
      byTarget.set(parsed.targetId, entry);
    }
    if (parsed.testPath) {
      entry.testNames.add(parsed.testPath);
    } else {
      entry.fullTarget = true;
    }
  }

  // Promote any target whose entire discovered test set is selected (or >400 tests) to
  // `fullTarget` so Cargo runs the target in a single pass instead of chunked `--exact` runs.
  if (allDiscovered && allDiscovered.length > 0) {
    const discoveredPerTarget = new Map<string, number>();
    for (const d of allDiscovered) {
      const p = parseRustTestId(d.id);
      if (p?.testPath) {
        discoveredPerTarget.set(p.targetId, (discoveredPerTarget.get(p.targetId) ?? 0) + 1);
      }
    }
    for (const [tid, sel] of byTarget.entries()) {
      if (sel.fullTarget) continue;
      const totalInTarget = discoveredPerTarget.get(tid) ?? 0;
      if (totalInTarget > 0 && sel.testNames.size >= totalInTarget) {
        sel.fullTarget = true;
      }
    }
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

  const fullTargetsByPkg = new Map<string, Set<string>>();
  for (const [tid, sel] of byTarget.entries()) {
    if (sel.fullTarget) {
      const s = fullTargetsByPkg.get(sel.pkg) ?? new Set<string>();
      s.add(tid);
      fullTargetsByPkg.set(sel.pkg, s);
    }
  }

  const fullPkgs: string[] = [];
  const fullPkgSet = new Set<string>();
  for (const [pkg, selSet] of [...fullTargetsByPkg.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
    const pkgAll = totalTargetsByPkg?.get(pkg);
    if (pkgAll && pkgAll.size > 0 && [...pkgAll].every((tid) => selSet.has(tid))) {
      fullPkgs.push(pkg);
      fullPkgSet.add(pkg);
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

  const docOnlyPkgs: string[] = [];
  const fullNonDocByPkg = new Map<string, { lib: boolean; bins: string[]; tests: string[] }>();
  const filteredTargets: TargetSel[] = [];

  for (const [, sel] of [...byTarget.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (fullPkgSet.has(sel.pkg)) continue;
    if (sel.kind === "doc") {
      docOnlyPkgs.push(sel.pkg);
      continue;
    }
    if (sel.fullTarget || sel.testNames.size === 0) {
      const entry = fullNonDocByPkg.get(sel.pkg) ?? { lib: false, bins: [], tests: [] };
      if (sel.kind === "lib") entry.lib = true;
      else if (sel.kind === "bin" && sel.targetName) entry.bins.push(sel.targetName);
      else if (sel.kind === "test" && sel.targetName) entry.tests.push(sel.targetName);
      fullNonDocByPkg.set(sel.pkg, entry);
    } else {
      filteredTargets.push(sel);
    }
  }

  for (const [pkg, sel] of [...fullNonDocByPkg.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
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

  // Execute per-test filtered Rust targets with `--exact` and executed-count verification
  const CHUNK_SIZE = 400;
  for (const sel of filteredTargets) {
    const targetFlags =
      sel.kind === "lib"
        ? ["--lib"]
        : sel.kind === "bin" && sel.targetName
          ? ["--bin", sel.targetName]
          : sel.kind === "test" && sel.targetName
            ? ["--test", sel.targetName]
            : [];
    if (targetFlags.length === 0) continue;

    const names = [...sel.testNames].sort();
    let targetRan = 0;
    let targetFailed = false;

    for (let i = 0; i < names.length; i += CHUNK_SIZE) {
      const chunk = names.slice(i, i + CHUNK_SIZE);
      const cmdArgs = nextest
        ? [
            "nextest",
            "run",
            "-p",
            specOf(sel.pkg),
            ...targetFlags,
            ...extraCargoArgs,
            "-E",
            chunk.map((n) => `test(=${n})`).join(" | "),
          ]
        : [
            "test",
            "-p",
            specOf(sel.pkg),
            ...targetFlags,
            ...extraCargoArgs,
            "--",
            "--exact",
            ...chunk,
          ];
      const res = runCargoCommand(absScope, cmdArgs);
      absorb(res);
      targetRan += res.passed + res.failed + res.ignored;
      if (res.exitCode !== 0) {
        targetFailed = true;
        // Stop immediately on compile error (0 tests ran) instead of repeating across chunks
        if (res.passed + res.failed + res.ignored === 0) break;
      }
    }

    // Executed-count invariant: if `--exact` matched fewer tests than selected on a passing run,
    // fail open to the full target unfiltered so no renamed/macro test is silently skipped.
    if (!targetFailed && targetRan < names.length) {
      process.stderr.write(
        `sfci: Rust --exact ran ${targetRan}/${names.length} selected tests for ${sel.pkg} (${targetFlags.join(" ")}); failing open to full target.\n`,
      );
      const fallbackArgs = nextest
        ? ["nextest", "run", "-p", specOf(sel.pkg), ...targetFlags, ...extraCargoArgs]
        : ["test", "-p", specOf(sel.pkg), ...targetFlags, ...extraCargoArgs];
      absorb(runCargoCommand(absScope, fallbackArgs));
    }
  }

  if (docOnlyPkgs.length > 0) {
    const docFlags = [...new Set(docOnlyPkgs)].sort().flatMap((p) => ["-p", specOf(p)]);
    absorb(runCargoCommand(absScope, ["test", "--doc", ...docFlags, ...extraCargoArgs]));
  }

  return {
    exitCode,
    executedCount,
    ignoredCount,
    output: outputs.join("\n"),
  };
}

/**
 * Bring a warm Rust dependency graph up to HEAD incrementally by tracing only affected tests.
 */
export async function recordRustIncremental(
  scopeRoot: string,
  gitRoot: string,
  graphPath: string,
  prior: DependencyGraph,
  selected: readonly SelectionReason[],
  discovered: readonly DiscoveredTest[],
  extraCargoArgs: string[] = [],
): Promise<
  { exitCode: number; graphSaved: boolean; totalTests: number; selectedTests: number } | undefined
> {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const vcs = new GitVcsAdapter();
  const hasher = new RustAstHasher(absScope);

  let subsetGraph: DependencyGraph | undefined;
  if (selected.length > 0) {
    const filterIds = new Set(selected.map((s) => s.testId));
    try {
      subsetGraph = await recordRustGraph(absScope, "", extraCargoArgs, filterIds);
    } catch (err) {
      if (err instanceof RustTestFailureError) {
        process.stderr.write(`${err.message}\n`);
        return {
          exitCode: err.exitCode,
          graphSaved: false,
          totalTests: discovered.length,
          selectedTests: selected.length,
        };
      }
      return undefined;
    }
  }

  // Ensure discoveredIds reflects any newly traced per-test IDs when a target expanded,
  // and drop any prior per-test records belonging to a target-level selected ID.
  const expandedSelectedIds = new Set(selected.map((s) => s.testId));
  for (const s of selected) {
    const parsed = parseRustTestId(s.testId);
    if (parsed && !parsed.testPath) {
      const prefix = `${parsed.targetId}::`;
      for (const prev of prior.tests) {
        if (prev.id === parsed.targetId || prev.id.startsWith(prefix)) {
          expandedSelectedIds.add(prev.id);
        }
      }
    }
  }
  const allDiscoveredIds = new Set(discovered.map((d) => d.id));
  if (subsetGraph) {
    for (const t of subsetGraph.tests) allDiscoveredIds.add(t.id);
  }

  try {
    const merged = await mergeIncrementalGraph({
      prior,
      subset: subsetGraph,
      discoveredIds: [...allDiscoveredIds].sort(),
      selectedIds: [...expandedSelectedIds].sort(),
      headCommit: vcs.getHeadCommit(absGit) ?? "",
      siblingPropagation: false,
      hashSourceFile: async (rel) => {
        const full = NodePath.join(absGit, rel);
        if (!hasher.canHash(rel) || !NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) {
          return undefined;
        }
        try {
          return await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
        } catch {
          return undefined;
        }
      },
      hashTestFileBodies: async (rel) => {
        const full = NodePath.join(absGit, rel);
        if (!hasher.canHash(rel) || !NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) {
          return undefined;
        }
        try {
          return await hasher.hashTestFile(rel, NodeFS.readFileSync(full, "utf-8"));
        } catch {
          return undefined;
        }
      },
    });
    propagateMergedSiblingEdges(merged, {
      groupKey: (test) => parseRustTestId(test.id)?.targetId ?? test.file,
      bidirectional: true,
    });
    new JsonGraphStore().save(NodePath.resolve(graphPath), merged);
    return {
      exitCode: 0,
      graphSaved: NodeFS.existsSync(graphPath),
      totalTests: merged.tests.length,
      selectedTests: selected.length,
    };
  } catch {
    return undefined;
  }
}
