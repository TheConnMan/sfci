import { execFileSync } from "node:child_process";
import type { VcsPort } from "../../domain/types.ts";

const HEX_SHA_RE = /^[0-9a-f]{7,40}$/i;
const GIT_MAX_BUFFER = 64 * 1024 * 1024;

function runGit(cwd: string, args: string[]): { ok: boolean; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync("git", args, {
      cwd,
      encoding: "utf-8",
      maxBuffer: GIT_MAX_BUFFER,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { ok: true, stdout, stderr: "" };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, stdout: "", stderr: msg };
  }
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
    p.includes("/.vitest-cache/") ||
    p.startsWith(".venv/") ||
    p.startsWith("venv/") ||
    p.startsWith("node_modules/") ||
    p.includes("/node_modules/")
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
    const exists = runGit(repoRoot, ["cat-file", "-e", `${commit}^{commit}`]);
    if (!exists.ok) return false;
    const ancestor = runGit(repoRoot, ["merge-base", "--is-ancestor", commit, "HEAD"]);
    return ancestor.ok;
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
      if (norm) changed.add(norm);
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
    for (const entry of untracked.stdout.split("\0")) {
      const norm = entry.replaceAll("\\", "/");
      if (norm) changed.add(norm);
    }

    return [...changed].filter((p) => !isIgnoredTransientPath(p)).sort();
  }
}
