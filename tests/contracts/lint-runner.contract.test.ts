import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import * as NodeURL from "node:url";
import { type LintCommandRunner, runSelectiveLint } from "../../src/adapters/lint/lint-runner.ts";
import type { LintTool } from "../../src/domain/lint-selector.ts";

const SFCI_ROOT = NodePath.resolve(
  NodePath.dirname(NodeURL.fileURLToPath(import.meta.url)),
  "../..",
);
const LINT_ENTRY = NodePath.join(SFCI_ROOT, "src/lint-entry.ts");

function git(cwd: string, args: string[]): void {
  execFileSync("git", args, { cwd, stdio: "ignore" });
}

function initRepo(dir: string): void {
  git(dir, ["init", "-q"]);
  git(dir, ["config", "user.email", "ci@example.com"]);
  git(dir, ["config", "user.name", "ci"]);
}

function commitAll(dir: string, message: string): void {
  git(dir, ["add", "."]);
  git(dir, ["commit", "-q", "-m", message]);
}

function write(dir: string, rel: string, contents: string): void {
  const full = NodePath.join(dir, rel);
  NodeFS.mkdirSync(NodePath.dirname(full), { recursive: true });
  NodeFS.writeFileSync(full, contents);
}

function runCli(
  cwd: string,
  args: string[],
): { status: number; stdout: string; stderr: string; wallMs: number } {
  const t0 = performance.now();
  const proc = spawnSync(process.execPath, [LINT_ENTRY, ...args], {
    cwd,
    encoding: "utf-8",
    env: {
      ...process.env,
      PATH: `${NodePath.join(SFCI_ROOT, "node_modules", ".bin")}:${process.env["PATH"] ?? ""}`,
    },
  });
  return {
    status: proc.status ?? 1,
    stdout: proc.stdout ?? "",
    stderr: proc.stderr ?? "",
    wallMs: performance.now() - t0,
  };
}

class RecordingRunner implements LintCommandRunner {
  readonly calls: { tool: string; files: string[]; runAll: boolean }[] = [];
  private readonly inner: LintCommandRunner | undefined;
  constructor(inner?: LintCommandRunner) {
    this.inner = inner;
  }
  run(tool: LintTool, files: string[], cwd: string, runAll: boolean) {
    this.calls.push({ tool, files: [...files], runAll });
    if (this.inner) return this.inner.run(tool, files, cwd, runAll);
    return { exitCode: 0, stdout: "", stderr: "" };
  }
}

describe("lint-runner contract", () => {
  it("runs Biome on one edited TS file and catches a real lint error", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-biome-"));
    try {
      initRepo(dir);
      write(
        dir,
        "biome.json",
        `${JSON.stringify({ linter: { rules: { correctness: { noUnusedVariables: "error" } } } }, null, 2)}\n`,
      );
      write(dir, "src/ok.ts", "export const n = 1;\n");
      write(dir, "src/other.ts", "export const m = 2;\n");
      commitAll(dir, "init");
      write(dir, "src/ok.ts", "export const n = 1;\nconst unused = 2;\n");

      const cli = runCli(dir, ["--tool", "biome", "--base", "HEAD"]);
      assert.notEqual(cli.status, 0, cli.stdout + cli.stderr);
      assert.match(cli.stdout, /runAll=false/);
      assert.match(cli.stdout, /src\/ok\.ts/);
      assert.doesNotMatch(cli.stdout, /src\/other\.ts/);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("skips Biome cleanly when only a markdown file changed", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-md-"));
    try {
      initRepo(dir);
      write(dir, "biome.json", `${JSON.stringify({ linter: { enabled: true } }, null, 2)}\n`);
      write(dir, "src/ok.ts", "export const n = 1;\n");
      write(dir, "README.md", "hello\n");
      commitAll(dir, "init");
      write(dir, "README.md", "hello world\n");

      const cli = runCli(dir, ["--tool", "biome", "--base", "HEAD"]);
      assert.equal(cli.status, 0, cli.stdout + cli.stderr);
      assert.match(cli.stdout, /sfci lint: 0 files to lint \(skipped 100%\)/);
      assert.ok(cli.wallMs < 500, `expected skip under 500ms, got ${cli.wallMs.toFixed(1)}ms`);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("fails open to runAll when biome.json changes", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-cfg-"));
    try {
      initRepo(dir);
      write(dir, "biome.json", `${JSON.stringify({ linter: { enabled: true } }, null, 2)}\n`);
      write(dir, "src/a.ts", "export const a = 1;\n");
      write(dir, "src/b.ts", "export const b = 2;\n");
      commitAll(dir, "init");
      write(
        dir,
        "biome.json",
        `${JSON.stringify({ linter: { enabled: true, rules: { recommended: true } } }, null, 2)}\n`,
      );

      const result = await runSelectiveLint({ cwd: dir, tool: "biome", base: "HEAD" });
      assert.equal(result.plan.runAll, true);
      assert.match(result.plan.runAllReason ?? "", /config changed: biome\.json/);
      assert.ok(result.plan.files.includes("src/a.ts"));
      assert.ok(result.plan.files.includes("src/b.ts"));
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not invalidate importers on body-only edits, but does on exported signature edits", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-sig-"));
    try {
      initRepo(dir);
      write(
        dir,
        "tsconfig.json",
        `${JSON.stringify(
          {
            compilerOptions: {
              strict: true,
              noEmit: true,
              module: "NodeNext",
              moduleResolution: "NodeNext",
              target: "ES2023",
              allowImportingTsExtensions: true,
            },
            include: ["src/**/*.ts"],
          },
          null,
          2,
        )}\n`,
      );
      write(dir, "src/a.ts", `export function value(): string {\n  return "ok";\n}\n`);
      write(
        dir,
        "src/b.ts",
        `import { value } from "./a.ts";\nexport function use(): string {\n  const v: string = value();\n  const broken: string = 1;\n  return v;\n}\n`,
      );
      commitAll(dir, "init");

      write(dir, "src/a.ts", `export function value(): string {\n  return "ok2";\n}\n`);
      const bodyRecorder = new RecordingRunner();
      const bodyPlan = await runSelectiveLint({
        cwd: dir,
        tool: "tsc",
        base: "HEAD",
        runner: bodyRecorder,
      });
      assert.equal(bodyPlan.plan.runAll, false);
      assert.deepEqual(bodyPlan.plan.files, ["src/a.ts"]);
      assert.equal(bodyRecorder.calls.length, 1);
      assert.ok(bodyRecorder.calls[0]?.files.includes("src/a.ts"));
      assert.equal(bodyRecorder.calls[0]?.files.includes("src/b.ts"), false);

      const bodyCli = runCli(dir, ["--tool", "tsc", "--base", "HEAD"]);
      assert.equal(bodyCli.status, 0, bodyCli.stdout + bodyCli.stderr);
      assert.match(bodyCli.stdout, /src\/a\.ts/);
      assert.doesNotMatch(bodyCli.stdout, /src\/b\.ts/);

      write(dir, "src/a.ts", `export function value(): number {\n  return 1;\n}\n`);
      const cli = runCli(dir, ["--tool", "tsc", "--base", "HEAD"]);
      assert.notEqual(cli.status, 0, cli.stdout + cli.stderr);
      assert.match(cli.stdout, /src\/a\.ts/);
      assert.match(cli.stdout, /src\/b\.ts/);
      assert.match(cli.stdout, /TS2322/);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runs ruff on only the edited Python file and fails open on pyproject.toml", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-ruff-"));
    try {
      initRepo(dir);
      write(dir, "pyproject.toml", "[tool.ruff]\nline-length = 100\n");
      write(dir, "pkg/a.py", "def add(a, b):\n    return a + b\n");
      write(dir, "pkg/b.py", "def mul(a, b):\n    return a * b\n");
      commitAll(dir, "init");
      write(dir, "pkg/a.py", "import os\n\ndef add(a, b):\n    return a + b\n");

      const recorder = new RecordingRunner();
      const selected = await runSelectiveLint({
        cwd: dir,
        tool: "ruff",
        base: "HEAD",
        runner: recorder,
      });
      assert.equal(selected.plan.runAll, false);
      assert.deepEqual(selected.plan.files, ["pkg/a.py"]);
      assert.deepEqual(recorder.calls[0]?.files, ["pkg/a.py"]);

      const ruff = spawnSync("ruff", ["--version"], { encoding: "utf-8" });
      if (ruff.status === 0) {
        const cli = runCli(dir, ["--tool", "ruff", "--base", "HEAD"]);
        assert.notEqual(cli.status, 0, cli.stdout + cli.stderr);
        assert.match(cli.stdout, /pkg\/a\.py/);
        assert.doesNotMatch(cli.stdout, /pkg\/b\.py/);
      }

      write(dir, "pyproject.toml", "[tool.ruff]\nline-length = 80\n");
      const open = await runSelectiveLint({
        cwd: dir,
        tool: "ruff",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(open.plan.runAll, true);
      assert.match(open.plan.runAllReason ?? "", /pyproject\.toml/);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("handles monorepo --scope subpackage without double-joining paths in tsc", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-mono-"));
    try {
      initRepo(dir);
      write(
        dir,
        "packages/shared/tsconfig.json",
        `${JSON.stringify({ compilerOptions: { strict: true, noEmit: true } }, null, 2)}\n`,
      );
      write(
        dir,
        "packages/shared/src/a.ts",
        "export function add(x: number): number { return x + 1; }\n",
      );
      write(dir, "packages/shared/src/b.ts", "export const untouched: number = 42;\n");
      commitAll(dir, "init");

      write(
        dir,
        "packages/shared/src/a.ts",
        "export function add(x: number): number { return x + 2; }\n",
      );
      const scopeDir = NodePath.join(dir, "packages/shared");
      const ok = await runSelectiveLint({ cwd: scopeDir, tool: "tsc", base: "HEAD" });
      assert.equal(ok.exitCode, 0, JSON.stringify(ok));
      assert.equal(ok.plan.runAll, false);
      assert.deepEqual(ok.plan.files, ["packages/shared/src/a.ts"]);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runs rustfmt and clippy selectively on changed Rust files and fails open on Cargo.toml/rustfmt.toml", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-rust-"));
    try {
      initRepo(dir);
      write(
        dir,
        "Cargo.toml",
        '[package]\nname = "demo_lint"\nversion = "0.1.0"\nedition = "2021"\n',
      );
      write(
        dir,
        "src/lib.rs",
        "pub mod other;\npub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
      );
      write(dir, "src/other.rs", "pub fn mul(a: i32, b: i32) -> i32 {\n    a * b\n}\n");
      commitAll(dir, "init");

      // Unformatted edit in src/lib.rs
      write(dir, "src/lib.rs", "pub mod other;\npub fn add(a:i32,b:i32)->i32{a+b}\n");

      const rustfmtCheck = spawnSync("rustfmt", ["--version"], { encoding: "utf-8" });
      if (rustfmtCheck.status === 0) {
        const fmtCli = runCli(dir, ["--tool", "rustfmt", "--base", "HEAD"]);
        assert.notEqual(fmtCli.status, 0, fmtCli.stdout + fmtCli.stderr);
        assert.match(fmtCli.stdout, /runAll=false/);
        assert.match(fmtCli.stdout, /src\/lib\.rs/);
        assert.doesNotMatch(fmtCli.stdout, /src\/other\.rs/);
      }

      // Config change fails open for both rustfmt and clippy
      write(dir, "rustfmt.toml", "max_width = 100\n");
      const fmtOpen = await runSelectiveLint({
        cwd: dir,
        tool: "rustfmt",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(fmtOpen.plan.runAll, true);
      assert.match(fmtOpen.plan.runAllReason ?? "", /rustfmt\.toml/);

      const clippyOpen = await runSelectiveLint({
        cwd: dir,
        tool: "clippy",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(clippyOpen.plan.runAll, true);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("propagates through tsconfig paths aliases loaded via extends and ignores third party imports", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-paths-"));
    try {
      initRepo(dir);
      write(
        dir,
        "tsconfig.base.json",
        `${JSON.stringify(
          {
            compilerOptions: {
              strict: true,
              noEmit: true,
              module: "NodeNext",
              moduleResolution: "NodeNext",
              target: "ES2023",
              allowImportingTsExtensions: true,
              baseUrl: ".",
              paths: { "@/*": ["src/*"] },
            },
          },
          null,
          2,
        )}\n`,
      );
      write(
        dir,
        "tsconfig.json",
        `${JSON.stringify({ extends: "./tsconfig.base.json", include: ["src/**/*.ts"] }, null, 2)}\n`,
      );
      write(dir, "src/a.ts", 'export function value(): string { return "ok"; }\n');
      write(
        dir,
        "src/b.ts",
        'import { value } from "@/a.ts";\nimport { readFileSync } from "node:fs";\nexport const v: string = value();\nexport const p = readFileSync;\n',
      );
      commitAll(dir, "init");
      write(dir, "src/a.ts", "export function value(): number { return 1; }\n");

      const result = await runSelectiveLint({
        cwd: dir,
        tool: "tsc",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(result.plan.runAll, false, JSON.stringify(result.plan));
      assert.ok(result.plan.files.includes("src/a.ts"));
      assert.ok(result.plan.files.includes("src/b.ts"));
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("fails open on unresolved path aliases and unresolved relative imports", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-unres-"));
    try {
      initRepo(dir);
      write(
        dir,
        "tsconfig.json",
        `${JSON.stringify(
          {
            compilerOptions: {
              strict: true,
              baseUrl: ".",
              paths: { "@/*": ["src/*"] },
            },
            include: ["src/**/*.ts"],
          },
          null,
          2,
        )}\n`,
      );
      write(dir, "src/a.ts", 'export function value(): string { return "ok"; }\n');
      write(
        dir,
        "src/b.ts",
        'import { value } from "@/a.ts";\nexport const v: string = value();\n',
      );
      commitAll(dir, "init");
      write(dir, "src/b.ts", 'import { x } from "@/missing.ts";\nexport const z = x;\n');
      write(dir, "src/a.ts", "export function value(): number { return 1; }\n");

      const aliasResult = await runSelectiveLint({
        cwd: dir,
        tool: "tsc",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(aliasResult.plan.runAll, true);
      assert.match(aliasResult.plan.runAllReason ?? "", /unresolved path-alias/);

      write(dir, "src/b.ts", 'import { x } from "./missing.ts";\nexport const z = x;\n');
      const relativeResult = await runSelectiveLint({
        cwd: dir,
        tool: "tsc",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(relativeResult.plan.runAll, true);
      assert.match(relativeResult.plan.runAllReason ?? "", /unresolved relative import/);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("propagates through package imports and workspace packages", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-ws-"));
    try {
      initRepo(dir);
      write(
        dir,
        "tsconfig.json",
        `${JSON.stringify({ compilerOptions: { strict: true }, include: ["src/**/*.ts", "packages/**/*.ts"] }, null, 2)}\n`,
      );
      write(
        dir,
        "package.json",
        `${JSON.stringify(
          {
            name: "root",
            workspaces: ["packages/*"],
            imports: { "#internal/*": "./src/internal/*.ts" },
          },
          null,
          2,
        )}\n`,
      );
      write(
        dir,
        "packages/shared/package.json",
        `${JSON.stringify({ name: "@scope/shared", main: "src/a.ts" }, null, 2)}\n`,
      );
      write(
        dir,
        "packages/shared/src/a.ts",
        'export function sharedValue(): string { return "ok"; }\n',
      );
      write(dir, "src/internal/dep.ts", 'export function depValue(): string { return "ok"; }\n');
      write(
        dir,
        "src/b.ts",
        'import { sharedValue } from "@scope/shared";\nimport { depValue } from "#internal/dep.ts";\nexport const a: string = sharedValue();\nexport const b: string = depValue();\n',
      );
      commitAll(dir, "init");

      write(
        dir,
        "packages/shared/src/a.ts",
        "export function sharedValue(): number { return 1; }\n",
      );
      const sharedResult = await runSelectiveLint({
        cwd: dir,
        tool: "tsc",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(sharedResult.plan.runAll, false, JSON.stringify(sharedResult.plan));
      assert.ok(sharedResult.plan.files.includes("src/b.ts"));
      assert.ok(sharedResult.plan.files.includes("packages/shared/src/a.ts"));

      write(
        dir,
        "packages/shared/src/a.ts",
        'export function sharedValue(): string { return "ok"; }\n',
      );
      write(dir, "src/internal/dep.ts", "export function depValue(): number { return 1; }\n");
      const depResult = await runSelectiveLint({
        cwd: dir,
        tool: "tsc",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(depResult.plan.runAll, false, JSON.stringify(depResult.plan));
      assert.ok(depResult.plan.files.includes("src/b.ts"));
      assert.ok(depResult.plan.files.includes("src/internal/dep.ts"));
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("fails open when an ambient declaration file changes", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-ambient-"));
    try {
      initRepo(dir);
      write(
        dir,
        "tsconfig.json",
        `${JSON.stringify({ compilerOptions: { strict: true }, include: ["src/**/*.ts"] }, null, 2)}\n`,
      );
      write(dir, "src/a.ts", "export const n: number = 1;\n");
      write(
        dir,
        "src/global.d.ts",
        "declare global { interface Window { title: string } }\nexport {};\n",
      );
      commitAll(dir, "init");
      write(
        dir,
        "src/global.d.ts",
        "declare global { interface Window { title: number } }\nexport {};\n",
      );

      const result = await runSelectiveLint({
        cwd: dir,
        tool: "tsc",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(result.plan.runAll, true);
      assert.equal(result.plan.runAllReason, "ambient declaration changed: src/global.d.ts");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps ambient globals visible during selective tsc runs", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-ambient-tsc-"));
    try {
      initRepo(dir);
      write(
        dir,
        "tsconfig.json",
        `${JSON.stringify(
          {
            compilerOptions: {
              strict: true,
              noEmit: true,
              module: "NodeNext",
              moduleResolution: "NodeNext",
              target: "ES2023",
              allowImportingTsExtensions: true,
            },
            include: ["src/**/*.ts"],
          },
          null,
          2,
        )}\n`,
      );
      write(dir, "src/global.d.ts", "declare global { const appName: string; }\nexport {};\n");
      write(dir, "src/a.ts", "export function getName(): string { return appName; }\n");
      write(dir, "src/b.ts", "export const broken: string = 1;\n");
      commitAll(dir, "init");
      write(dir, "src/a.ts", 'export function getName(): string { return appName + "!"; }\n');

      const cli = runCli(dir, ["--tool", "tsc", "--base", "HEAD"]);
      assert.equal(cli.status, 0, cli.stdout + cli.stderr);
      assert.match(cli.stdout, /src\/a\.ts/);
      assert.doesNotMatch(cli.stdout, /src\/b\.ts/);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("uses type-aware mode for eslint and biome when cross-file rules are configured", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-lint-xfile-"));
    try {
      initRepo(dir);
      write(
        dir,
        "eslint.config.mjs",
        'export default [{ rules: { "import/no-cycle": "error" } }];\n',
      );
      write(
        dir,
        "biome.json",
        `${JSON.stringify({ linter: { rules: { correctness: { noImportCycles: "error" } } } }, null, 2)}\n`,
      );
      write(dir, "src/a.ts", 'export function value(): string { return "ok"; }\n');
      write(
        dir,
        "src/b.ts",
        'import { value } from "./a.ts";\nexport const v: string = value();\n',
      );
      commitAll(dir, "init");
      write(dir, "src/a.ts", "export function value(): number { return 1; }\n");

      const eslintResult = await runSelectiveLint({
        cwd: dir,
        tool: "eslint",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(eslintResult.plan.runAll, false, JSON.stringify(eslintResult.plan));
      assert.ok(eslintResult.plan.files.includes("src/a.ts"));
      assert.ok(eslintResult.plan.files.includes("src/b.ts"));

      const biomeResult = await runSelectiveLint({
        cwd: dir,
        tool: "biome",
        base: "HEAD",
        runner: new RecordingRunner(),
      });
      assert.equal(biomeResult.plan.runAll, false, JSON.stringify(biomeResult.plan));
      assert.ok(biomeResult.plan.files.includes("src/a.ts"));
      assert.ok(biomeResult.plan.files.includes("src/b.ts"));
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});
