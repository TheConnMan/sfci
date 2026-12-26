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
});
