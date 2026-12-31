import { execFileSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import type { VcsPort } from "../../domain/types.ts";

const HEX_SHA_RE = /^[0-9a-f]{7,40}$/i;
const GIT_MAX_BUFFER = 64 * 1024 * 1024;

function runGit(
  cwd: string,
  args: string[],
  timeoutMs?: number,
): { ok: boolean; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync("git", args, {
      cwd,
      encoding: "utf-8",
      maxBuffer: GIT_MAX_BUFFER,
      stdio: ["ignore", "pipe", "pipe"],
      timeout: timeoutMs,
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
    });
    return { ok: true, stdout, stderr: "" };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, stdout: "", stderr: msg };
  }
}

function commitObjectExists(repoRoot: string, commit: string): boolean {
  return runGit(repoRoot, ["cat-file", "-e", `${commit}^{commit}`]).ok;
}

function originRemoteExists(repoRoot: string): boolean {
  return runGit(repoRoot, ["remote", "get-url", "origin"]).ok;
}

/**
 * Best-effort fetch of a missing commit from origin. Failures are ignored so
 * callers can fail open when the object is still unreachable.
 *
 * Never pass `--depth` or `--filter` here: those flags mutate a full clone into
 * a shallow or partial clone and can hide the shared history `merge-base` needs.
 */
function tryFetchCommit(repoRoot: string, commit: string): void {
  if (process.env["SFCI_NO_GIT_FETCH"] === "1") return;
  if (!originRemoteExists(repoRoot)) return;
  runGit(repoRoot, ["fetch", "--no-tags", "origin", commit], 15_000);
}

function isIgnoredTransientPath(p: string): boolean {
  return (
    p.includes("/__pycache__/") ||
    p.startsWith("__pycache__/") ||
    p.startsWith(".sfci/") ||
    p.includes("/.sfci/") ||
    p.startsWith(".pytest_cache/") ||
    p.includes("/.pytest_cache/") ||
    p.startsWith(".vitest/") ||
    p.includes("/.vitest/") ||
    p.startsWith(".vitest-cache/") ||
    p.includes("/.vitest-cache/")
  );
}

function isInsideUntrackedVenv(
  gitRoot: string,
  rel: string,
  venvCache: Map<string, boolean>,
): boolean {
  const parts = rel.split("/");
  for (let i = 1; i < parts.length; i++) {
    const dirRel = parts.slice(0, i).join("/");
    const cached = venvCache.get(dirRel);
    if (cached !== undefined) {
      if (cached) return true;
      continue;
    }
    const hasPyvenv = NodeFS.existsSync(NodePath.join(gitRoot, dirRel, "pyvenv.cfg"));
    venvCache.set(dirRel, hasPyvenv);
    if (hasPyvenv) return true;
  }
  return false;
}

function isIgnoredUntrackedPath(
  gitRoot: string,
  p: string,
  venvCache: Map<string, boolean>,
): boolean {
  return (
    isIgnoredTransientPath(p) ||
    p.startsWith("node_modules/") ||
    p.includes("/node_modules/") ||
    isInsideUntrackedVenv(gitRoot, p, venvCache)
  );
}

export class GitVcsAdapter implements VcsPort {
  getRepoRoot(cwd: string): string | undefined {
    const res = runGit(cwd, ["rev-parse", "--show-toplevel"]);
    const trimmed = res.stdout.trim();
    return res.ok && trimmed.length > 0 ? trimmed : undefined;
  }

  getHeadCommit(repoRoot: string): string | undefined {
    const res = runGit(repoRoot, ["rev-parse", "HEAD"]);
    const trimmed = res.stdout.trim();
    return res.ok && HEX_SHA_RE.test(trimmed) ? trimmed : undefined;
  }

  isCommitReachable(repoRoot: string, commit: string): boolean {
    if (!commit || !HEX_SHA_RE.test(commit)) return false;
    if (!commitObjectExists(repoRoot, commit)) {
      tryFetchCommit(repoRoot, commit);
      if (!commitObjectExists(repoRoot, commit)) return false;
    }
    // Shared history is enough: git diff <baseCommit> compares that exact tree to
    // the working tree, so files changed on either diverged side are included.
    const mergeBase = runGit(repoRoot, ["merge-base", commit, "HEAD"]);
    return mergeBase.ok && mergeBase.stdout.trim().length > 0;
  }

  getChangedFilesSince(repoRoot: string, baseCommit: string): string[] {
    const gitRoot = this.getRepoRoot(repoRoot) ?? repoRoot;
    const changed = new Set<string>();

    const diff = runGit(gitRoot, [
      "-c",
      "core.quotePath=false",
      "diff",
      "--name-only",
      "-z",
      "--no-renames",
      baseCommit,
    ]);
    if (!diff.ok) {
      throw new Error(`git diff failed for baseCommit ${baseCommit}: ${diff.stderr}`);
    }
    for (const entry of diff.stdout.split("\0")) {
      const norm = entry.replaceAll("\\", "/");
      if (norm && !isIgnoredTransientPath(norm)) changed.add(norm);
    }

    const untracked = runGit(gitRoot, [
      "-c",
      "core.quotePath=false",
      "ls-files",
      "--others",
      "--exclude-standard",
      "-z",
    ]);
    if (!untracked.ok) {
      throw new Error(`git ls-files failed in ${gitRoot}: ${untracked.stderr}`);
    }
    const venvCache = new Map<string, boolean>();
    for (const entry of untracked.stdout.split("\0")) {
      const norm = entry.replaceAll("\\", "/");
      if (norm && !isIgnoredUntrackedPath(gitRoot, norm, venvCache)) changed.add(norm);
    }

    return [...changed].sort();
  }

  /**
   * Returns files strictly added or deleted since baseCommit (never modified existing files).
   */
  getAddedOrDeletedFilesSince(repoRoot: string, baseCommit: string): string[] {
    const gitRoot = this.getRepoRoot(repoRoot) ?? repoRoot;
    const result = new Set<string>();

    const diff = runGit(gitRoot, [
      "-c",
      "core.quotePath=false",
      "diff",
      "--name-status",
      "-z",
      "--no-renames",
      baseCommit,
    ]);
    if (!diff.ok) {
      throw new Error(`git diff --name-status failed for baseCommit ${baseCommit}: ${diff.stderr}`);
    }
    const tokens = diff.stdout.split("\0");
    for (let i = 0; i + 1 < tokens.length; i += 2) {
      const status = tokens[i] ?? "";
      const rel = (tokens[i + 1] ?? "").replaceAll("\\", "/");
      if (!rel || isIgnoredTransientPath(rel)) continue;
      if (status === "A" || status === "D") {
        result.add(rel);
      }
    }

    const untracked = runGit(gitRoot, [
      "-c",
      "core.quotePath=false",
      "ls-files",
      "--others",
      "--exclude-standard",
      "-z",
    ]);
    if (!untracked.ok) {
      throw new Error(`git ls-files failed in ${gitRoot}: ${untracked.stderr}`);
    }
    const venvCache = new Map<string, boolean>();
    for (const entry of untracked.stdout.split("\0")) {
      const norm = entry.replaceAll("\\", "/");
      if (norm && !isIgnoredUntrackedPath(gitRoot, norm, venvCache)) result.add(norm);
    }

    return [...result].sort();
  }

  /**
   * Returns files proven via `git diff --raw --no-renames` to be content-only modifications
   * (`status === "M"`) of existing regular files with identical mode (`100644` or `100755`).
   * Excludes symlinks (`120000`), typechanges (`T`), mode changes (`chmod +x`), additions,
   * deletions, renames, submodules, and untracked files.
   */
  getPlainModifiedRegularFilesSince(repoRoot: string, baseCommit: string): string[] {
    const gitRoot = this.getRepoRoot(repoRoot) ?? repoRoot;
    const diff = runGit(gitRoot, [
      "-c",
      "core.quotePath=false",
      "diff",
      "--raw",
      "-z",
      "--no-renames",
      baseCommit,
    ]);
    if (!diff.ok) {
      throw new Error(`git diff --raw failed for baseCommit ${baseCommit}: ${diff.stderr}`);
    }
    const result = new Set<string>();
    const tokens = diff.stdout.split("\0");
    for (let i = 0; i + 1 < tokens.length; i += 2) {
      const meta = tokens[i] ?? "";
      const rel = (tokens[i + 1] ?? "").replaceAll("\\", "/");
      if (!meta || !rel || isIgnoredTransientPath(rel)) continue;
      const m = /^:(\d{6}) (\d{6}) [0-9a-f]+ [0-9a-f]+ (\S+)$/.exec(meta);
      if (!m) continue;
      const oldMode = m[1];
      const newMode = m[2];
      const status = m[3];
      if (status === "M" && oldMode === newMode && (oldMode === "100644" || oldMode === "100755")) {
        result.add(rel);
      }
    }
    return [...result].sort();
  }

  /** Returns the set of all git-tracked repo-relative file paths. */
  getTrackedFiles(repoRoot: string): Set<string> {
    const gitRoot = this.getRepoRoot(repoRoot) ?? repoRoot;
    const res = runGit(gitRoot, ["-c", "core.quotePath=false", "ls-files", "-z"]);
    const out = new Set<string>();
    if (res.ok) {
      for (const entry of res.stdout.split("\0")) {
        const norm = entry.replaceAll("\\", "/");
        if (norm) out.add(norm);
      }
    }
    return out;
  }

  /** Returns true if any git-tracked file has uncommitted modifications relative to HEAD. */
  hasDirtyTrackedFiles(repoRoot: string): boolean {
    const gitRoot = this.getRepoRoot(repoRoot) ?? repoRoot;
    const res = runGit(gitRoot, ["status", "--porcelain", "--untracked-files=no"]);
    if (!res.ok) return true;
    return res.stdout.trim().length > 0;
  }
}
