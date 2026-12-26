import { execFileSync } from "node:child_process";
import type { VcsPort } from "../../domain/types.ts";

const HEX_SHA_RE = /^[0-9a-f]{7,40}$/i;

function runGit(repoRoot: string, args: string[]): { ok: boolean; stdout: string } {
  try {
    const stdout = execFileSync("git", args, {
      cwd: repoRoot,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { ok: true, stdout: stdout.trim() };
  } catch {
    return { ok: false, stdout: "" };
  }
}

export class GitVcsAdapter implements VcsPort {
  getHeadCommit(repoRoot: string): string | undefined {
    const res = runGit(repoRoot, ["rev-parse", "HEAD"]);
    return res.ok && HEX_SHA_RE.test(res.stdout) ? res.stdout : undefined;
  }

  isCommitReachable(repoRoot: string, commit: string): boolean {
    if (!commit || !HEX_SHA_RE.test(commit)) return false;
    const exists = runGit(repoRoot, ["cat-file", "-e", `${commit}^{commit}`]);
    if (!exists.ok) return false;
    const ancestor = runGit(repoRoot, ["merge-base", "--is-ancestor", commit, "HEAD"]);
    return ancestor.ok;
  }

  getChangedFilesSince(repoRoot: string, baseCommit: string): string[] {
    const changed = new Set<string>();

    const diff = runGit(repoRoot, ["diff", "--name-only", "--relative", baseCommit]);
    if (diff.ok && diff.stdout) {
      for (const line of diff.stdout.split(/\r?\n/)) {
        const trimmed = line.trim().replaceAll("\\", "/");
        if (trimmed) changed.add(trimmed);
      }
    }

    const untracked = runGit(repoRoot, ["ls-files", "--others", "--exclude-standard"]);
    if (untracked.ok && untracked.stdout) {
      for (const line of untracked.stdout.split(/\r?\n/)) {
        const trimmed = line.trim().replaceAll("\\", "/");
        if (trimmed) changed.add(trimmed);
      }
    }

    return [...changed]
      .filter(
        (p) =>
          !p.includes("/__pycache__/") &&
          !p.startsWith("__pycache__/") &&
          !p.startsWith(".sfci/") &&
          !p.startsWith(".pytest_cache/") &&
          !p.startsWith(".vitest/") &&
          !p.startsWith(".vitest-cache/") &&
          !p.startsWith(".venv/") &&
          !p.startsWith("venv/") &&
          !p.startsWith("node_modules/") &&
          !p.includes("/node_modules/"),
      )
      .sort();
  }
}
