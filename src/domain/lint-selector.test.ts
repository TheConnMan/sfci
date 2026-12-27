import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  isLintableFile,
  isLintConfigFile,
  type LintSelectionInput,
  type LintTool,
  lintModeForTool,
  selectAffectedLintFiles,
} from "./lint-selector.ts";

function baseInput(overrides: Partial<LintSelectionInput> = {}): LintSelectionInput {
  return {
    tool: "biome",
    mode: "single-file",
    changedFiles: [],
    allLintableFiles: ["src/a.ts", "src/b.ts", "src/c.ts"],
    vcsDiffFailed: false,
    signatures: {},
    importers: {},
    importGraphUnresolvable: false,
    ...overrides,
  };
}

describe("selectAffectedLintFiles soundness invariants", () => {
  it("runs a single-file linter only on the changed lintable file", () => {
    const plan = selectAffectedLintFiles(baseInput({ changedFiles: ["src/a.ts"] }));
    assert.equal(plan.runAll, false);
    assert.deepEqual(plan.files, ["src/a.ts"]);
    assert.equal(plan.selectedCount, 1);
    assert.equal(plan.skippedCount, 2);
  });

  it("returns zero files when only a markdown file changed", () => {
    const plan = selectAffectedLintFiles(baseInput({ changedFiles: ["README.md"] }));
    assert.equal(plan.runAll, false);
    assert.deepEqual(plan.files, []);
    assert.equal(plan.selectedCount, 0);
  });

  it("fails open when a linter or project config file changes", () => {
    const configs = [
      "biome.json",
      "biome.jsonc",
      ".eslintrc.json",
      "eslint.config.js",
      "ruff.toml",
      ".ruff.toml",
      "pyproject.toml",
      ".prettierrc",
      "prettier.config.mjs",
      "tsconfig.json",
      "tsconfig.build.json",
      "package.json",
      "package-lock.json",
      "pnpm-lock.yaml",
      ".editorconfig",
    ];
    for (const file of configs) {
      const plan = selectAffectedLintFiles(baseInput({ changedFiles: [file] }));
      assert.equal(plan.runAll, true, `Expected fail-open for ${file}`);
      assert.deepEqual(plan.files, ["src/a.ts", "src/b.ts", "src/c.ts"]);
      assert.match(plan.runAllReason ?? "", /config changed/);
    }
  });

  it("fails open when the VCS diff fails", () => {
    const plan = selectAffectedLintFiles(baseInput({ vcsDiffFailed: true, changedFiles: [] }));
    assert.equal(plan.runAll, true);
    assert.match(plan.runAllReason ?? "", /vcs diff failed/);
    assert.equal(plan.files.length, 3);
  });

  it("never passes deleted files to the linter", () => {
    const plan = selectAffectedLintFiles(
      baseInput({
        changedFiles: ["src/gone.ts", "src/a.ts"],
        allLintableFiles: ["src/a.ts", "src/b.ts"],
      }),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(plan.files, ["src/a.ts"]);
  });

  it("selects untracked new files and non-ASCII filenames", () => {
    const plan = selectAffectedLintFiles(
      baseInput({
        changedFiles: ["src/café.ts", "src/new.ts"],
        allLintableFiles: ["src/a.ts", "src/café.ts", "src/new.ts"],
      }),
    );
    assert.deepEqual(plan.files, ["src/café.ts", "src/new.ts"]);
  });

  it("ignores changed files that do not match the tool extensions", () => {
    const plan = selectAffectedLintFiles(
      baseInput({
        tool: "ruff",
        changedFiles: ["src/a.ts", "pkg/mod.py"],
        allLintableFiles: ["pkg/mod.py", "pkg/other.py"],
      }),
    );
    assert.deepEqual(plan.files, ["pkg/mod.py"]);
  });

  it("re-checks only the changed file when a type-aware signature is unchanged", () => {
    const plan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["src/a.ts"],
        signatures: {
          "src/a.ts": { current: "sig_v1", previous: "sig_v1" },
        },
        importers: { "src/a.ts": ["src/b.ts"] },
      }),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(plan.files, ["src/a.ts"]);
  });

  it("propagates transitively when an exported signature hash changes", () => {
    const plan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["src/a.ts"],
        allLintableFiles: ["src/a.ts", "src/b.ts", "src/c.ts", "src/d.ts"],
        signatures: {
          "src/a.ts": { current: "sig_v2", previous: "sig_v1" },
        },
        importers: {
          "src/a.ts": ["src/b.ts"],
          "src/b.ts": ["src/c.ts"],
        },
      }),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(plan.files, ["src/a.ts", "src/b.ts", "src/c.ts"]);
  });

  it("propagates to importers on parse error or a missing previous signature", () => {
    const parsePlan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["src/a.ts"],
        signatures: { "src/a.ts": { parseError: true, current: "x" } },
        importers: { "src/a.ts": ["src/b.ts"] },
      }),
    );
    assert.deepEqual(parsePlan.files, ["src/a.ts", "src/b.ts"]);

    const newFilePlan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["src/new.ts"],
        allLintableFiles: ["src/a.ts", "src/b.ts", "src/new.ts"],
        signatures: { "src/new.ts": { current: "sig_new" } },
        importers: { "src/new.ts": ["src/b.ts"] },
      }),
    );
    assert.deepEqual(newFilePlan.files, ["src/b.ts", "src/new.ts"]);
  });

  it("propagates from a deleted file to remaining importers without listing the deleted path", () => {
    const plan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["src/a.ts"],
        allLintableFiles: ["src/b.ts", "src/c.ts"],
        signatures: { "src/a.ts": { previous: "sig_v1" } },
        importers: { "src/a.ts": ["src/b.ts"] },
      }),
    );
    assert.deepEqual(plan.files, ["src/b.ts"]);
  });

  it("fails open for type-aware mode on config changes and unresolvable graphs", () => {
    const configPlan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["tsconfig.json"],
      }),
    );
    assert.equal(configPlan.runAll, true);

    const graphPlan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["src/a.ts"],
        importGraphUnresolvable: true,
        importGraphUnresolvableReason: "dynamic import cycle",
      }),
    );
    assert.equal(graphPlan.runAll, true);
    assert.match(graphPlan.runAllReason ?? "", /dynamic import cycle/);
  });

  it("fails open for type-aware tsc when a declaration file changes", () => {
    const plan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["src/global.d.ts"],
        allLintableFiles: ["src/a.ts", "src/global.d.ts"],
      }),
    );
    assert.equal(plan.runAll, true);
    assert.equal(plan.runAllReason, "ambient declaration changed: src/global.d.ts");
    assert.deepEqual(plan.files, ["src/a.ts", "src/global.d.ts"]);
  });

  it("fails open when a snapshot marks an ambient declaration", () => {
    const plan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["src/a.ts"],
        signatures: {
          "src/a.ts": { current: "sig_v2", previous: "sig_v1", hasAmbientDeclaration: true },
        },
        importers: { "src/a.ts": ["src/b.ts"] },
      }),
    );
    assert.equal(plan.runAll, true);
    assert.equal(plan.runAllReason, "ambient declaration changed: src/a.ts");
  });

  it("propagates a changed imported json file to transitive TS importers in type-aware mode", () => {
    const plan = selectAffectedLintFiles(
      baseInput({
        tool: "tsc",
        mode: "type-aware",
        changedFiles: ["src/data.json"],
        allLintableFiles: ["src/app.ts", "src/main.ts", "src/other.ts"],
        signatures: {},
        importers: {
          "src/data.json": ["src/app.ts"],
          "src/app.ts": ["src/main.ts"],
        },
      }),
    );
    assert.equal(plan.runAll, false);
    assert.deepEqual(plan.files, ["src/app.ts", "src/main.ts"]);
  });

  it("classifies tools, extensions, and config basenames", () => {
    assert.equal(lintModeForTool("tsc"), "type-aware");
    assert.equal(lintModeForTool("biome"), "single-file");
    const tools: LintTool[] = ["biome", "eslint", "ruff", "prettier", "tsc"];
    for (const tool of tools) {
      assert.equal(isLintableFile("README.md", tool), tool === "prettier");
    }
    assert.equal(isLintableFile("src/a.ts", "biome"), true);
    assert.equal(isLintableFile("pkg/mod.py", "ruff"), true);
    assert.equal(isLintableFile("src/a.d.ts", "tsc"), true);
    assert.equal(isLintConfigFile("packages/app/biome.json"), true);
    assert.equal(isLintConfigFile("src/a.ts"), false);
  });
});
