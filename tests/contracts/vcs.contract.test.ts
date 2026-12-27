import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { GitVcsAdapter } from "../../src/adapters/vcs/git-vcs.ts";

describe("VcsPort contract: GitVcsAdapter", () => {
  it("resolves git root from subdirectory, tracks non-ASCII filenames, and throws on invalid baseCommit", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-vcs-"));
    try {
      const vcs = new GitVcsAdapter();
      execFileSync("git", ["init", "-q"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "ci@example.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "ci"], { cwd: dir });

      NodeFS.mkdirSync(NodePath.join(dir, "apps/web"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "packages/shared"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "packages/shared/lib.ts"), "export const x = 1;\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: dir });

      const head = vcs.getHeadCommit(dir);
      assert.ok(head);
      assert.equal(vcs.getRepoRoot(NodePath.join(dir, "apps/web")), NodeFS.realpathSync(dir));
      assert.equal(vcs.isCommitReachable(dir, head), true);
      assert.equal(vcs.isCommitReachable(dir, "deadbeef00000000"), false);

      // Edit cross-package file + add non-ASCII filename
      NodeFS.writeFileSync(NodePath.join(dir, "packages/shared/lib.ts"), "export const x = 2;\n");
      NodeFS.writeFileSync(NodePath.join(dir, "apps/web/café.mjs"), "export const y = 1;\n");

      const changed = vcs.getChangedFilesSince(NodePath.join(dir, "apps/web"), head);
      assert.deepEqual(changed, ["apps/web/café.mjs", "packages/shared/lib.ts"]);

      // Non-zero git exit must throw instead of silently returning []
      assert.throws(() =>
        vcs.getChangedFilesSince(dir, "0000000000000000000000000000000000000000"),
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("treats a diverged main commit as reachable and diffs files from both sides", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-vcs-diverged-"));
    try {
      const vcs = new GitVcsAdapter();
      execFileSync("git", ["init", "-q", "-b", "main"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "ci@example.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "ci"], { cwd: dir });

      NodeFS.writeFileSync(NodePath.join(dir, "main.txt"), "main-v1\n");
      NodeFS.writeFileSync(NodePath.join(dir, "pr.txt"), "pr-v1\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: dir });

      execFileSync("git", ["checkout", "-q", "-b", "pr"], { cwd: dir });
      NodeFS.writeFileSync(NodePath.join(dir, "pr.txt"), "pr-v2\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "pr edit"], { cwd: dir });

      execFileSync("git", ["checkout", "-q", "main"], { cwd: dir });
      NodeFS.writeFileSync(NodePath.join(dir, "main.txt"), "main-v2\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "main edit"], { cwd: dir });
      const mainAhead = vcs.getHeadCommit(dir);
      assert.ok(mainAhead);

      execFileSync("git", ["checkout", "-q", "pr"], { cwd: dir });
      assert.equal(vcs.isCommitReachable(dir, mainAhead), true);
      const changed = vcs.getChangedFilesSince(dir, mainAhead);
      assert.deepEqual(changed, ["main.txt", "pr.txt"]);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects an unrelated orphan-branch commit", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-vcs-orphan-"));
    try {
      const vcs = new GitVcsAdapter();
      execFileSync("git", ["init", "-q"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "ci@example.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "ci"], { cwd: dir });

      NodeFS.writeFileSync(NodePath.join(dir, "root.txt"), "root\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: dir });
      const original = vcs.getHeadCommit(dir);
      assert.ok(original);

      execFileSync("git", ["checkout", "-q", "--orphan", "orphan"], { cwd: dir });
      NodeFS.writeFileSync(NodePath.join(dir, "orphan.txt"), "orphan\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "orphan"], { cwd: dir });

      assert.equal(vcs.isCommitReachable(dir, original), false);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("fetches a missing origin commit without making a full clone shallow or partial", () => {
    const origin = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-vcs-origin-"));
    const clone = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-vcs-clone-"));
    const prevNoFetch = process.env["SFCI_NO_GIT_FETCH"];
    delete process.env["SFCI_NO_GIT_FETCH"];
    try {
      const vcs = new GitVcsAdapter();
      execFileSync("git", ["init", "-q", "-b", "main"], { cwd: origin });
      execFileSync("git", ["config", "user.email", "ci@example.com"], { cwd: origin });
      execFileSync("git", ["config", "user.name", "ci"], { cwd: origin });
      NodeFS.writeFileSync(NodePath.join(origin, "a.txt"), "a\n");
      execFileSync("git", ["add", "."], { cwd: origin });
      execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: origin });

      execFileSync("git", ["clone", "-q", origin, clone]);
      NodeFS.writeFileSync(NodePath.join(origin, "b.txt"), "b\n");
      execFileSync("git", ["add", "."], { cwd: origin });
      execFileSync("git", ["commit", "-q", "-m", "second"], { cwd: origin });
      const missing = execFileSync("git", ["rev-parse", "HEAD"], {
        cwd: origin,
        encoding: "utf-8",
      }).trim();

      assert.equal(vcs.isCommitReachable(clone, missing), true);

      let partialFilter = "";
      try {
        partialFilter = execFileSync(
          "git",
          ["config", "--get", "remote.origin.partialclonefilter"],
          {
            cwd: clone,
            encoding: "utf-8",
          },
        ).trim();
      } catch {
        partialFilter = "";
      }
      assert.equal(partialFilter, "");

      const shallow = execFileSync("git", ["rev-parse", "--is-shallow-repository"], {
        cwd: clone,
        encoding: "utf-8",
      }).trim();
      assert.equal(shallow, "false");
    } finally {
      if (prevNoFetch === undefined) {
        delete process.env["SFCI_NO_GIT_FETCH"];
      } else {
        process.env["SFCI_NO_GIT_FETCH"] = prevNoFetch;
      }
      NodeFS.rmSync(origin, { recursive: true, force: true });
      NodeFS.rmSync(clone, { recursive: true, force: true });
    }
  });

  it("returns false for a missing or nonexistent SHA", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-vcs-missing-"));
    const prevNoFetch = process.env["SFCI_NO_GIT_FETCH"];
    process.env["SFCI_NO_GIT_FETCH"] = "1";
    try {
      const vcs = new GitVcsAdapter();
      execFileSync("git", ["init", "-q"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "ci@example.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "ci"], { cwd: dir });
      NodeFS.writeFileSync(NodePath.join(dir, "a.txt"), "a\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: dir });

      assert.equal(vcs.isCommitReachable(dir, "deadbeef00000000"), false);
      assert.equal(vcs.isCommitReachable(dir, "0000000000000000000000000000000000000000"), false);
      assert.equal(vcs.isCommitReachable(dir, "not-a-sha"), false);
    } finally {
      if (prevNoFetch === undefined) {
        delete process.env["SFCI_NO_GIT_FETCH"];
      } else {
        process.env["SFCI_NO_GIT_FETCH"] = prevNoFetch;
      }
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});
