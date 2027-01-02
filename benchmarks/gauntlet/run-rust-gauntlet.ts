#!/usr/bin/env node
/**
 * sfci End-to-End Adversarial Battle-Test Gauntlet (Rust + Cargo Workspace) - 33 cases.
 *
 * Drives EVERY case through the REAL `src/action-entry.ts` pipeline on a multi-crate
 * Cargo workspace (`core_lib`, `app` depending on `core_lib`, independent `cli`, and
 * `macros` proc-macro crate), verifying:
 * - Ground truth actually fails on every bug case (0 vacuous passes)
 * - 0 false negatives (0 misses)
 * - Precision floor (comment-only edits and unrelated crate edits skip unaffected crates)
 * - Secret hygiene (secret env values and SFCI_HMAC_KEY never appear in graph.json)
 */
import { execFileSync, spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const SFCI_ROOT = NodePath.resolve(THIS_DIR, "../..");
const ACTION_ENTRY = NodePath.join(SFCI_ROOT, "src/action-entry.ts");
const GAUNTLET_HMAC_KEY = "sfci-rust-gauntlet-hmac-key-never-leak";
const GAUNTLET_SECRET_VAL = "super-secret-rust-token-never-leak-98765";

interface ActionRunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  outputs: Record<string, string>;
}

interface RustGauntletCase {
  name: string;
  expectFail: boolean;
  expectRunAll?: boolean;
  minSkipPct?: number;
  extraEnv?: Record<string, string>;
  verify?: (res: ActionRunResult) => string | undefined;
  mutate: (root: string) => void;
}

function write(root: string, rel: string, content: string): void {
  const full = NodePath.join(root, rel);
  NodeFS.mkdirSync(NodePath.dirname(full), { recursive: true });
  NodeFS.writeFileSync(full, content, "utf-8");
}

function git(root: string, args: string[]): void {
  execFileSync("git", args, { cwd: root, stdio: "ignore" });
}

function createRustWorkspace(root: string, includeSecretTest: boolean): void {
  write(
    root,
    "Cargo.toml",
    [
      "[workspace]",
      'members = ["crates/macros", "crates/core_lib", "crates/app", "crates/cli"]',
      'resolver = "2"',
      "",
    ].join("\n"),
  );

  write(root, ".gitignore", "target/\n.sfci/\n");
  write(root, "README.md", "# Rust Gauntlet Workspace\n");
  write(root, "data/embedded.txt", "embedded-ok\n");
  write(root, "data/runtime.txt", "runtime-ok\n");

  // 1. Proc-macro crate
  write(
    root,
    "crates/macros/Cargo.toml",
    [
      "[package]",
      'name = "macros"',
      'version = "0.1.0"',
      'edition = "2021"',
      "",
      "[lib]",
      "proc-macro = true",
      "",
    ].join("\n"),
  );
  write(
    root,
    "crates/macros/src/lib.rs",
    [
      "use proc_macro::TokenStream;",
      "",
      "#[proc_macro]",
      "pub fn answer(_input: TokenStream) -> TokenStream {",
      '    "42".parse().unwrap()',
      "}",
      "",
    ].join("\n"),
  );

  // 2. Core library crate (depends on macros)
  write(
    root,
    "crates/core_lib/Cargo.toml",
    [
      "[package]",
      'name = "core_lib"',
      'version = "0.1.0"',
      'edition = "2021"',
      "",
      "[dependencies]",
      'macros = { path = "../macros" }',
      "",
    ].join("\n"),
  );
  write(
    root,
    "crates/core_lib/src/lib.rs",
    [
      "pub const BASE_OFFSET: i32 = 10;",
      "pub static SCALE: i32 = 2;",
      "",
      "#[derive(Debug, Clone, PartialEq)]",
      "pub struct Item {",
      "    pub value: i32,",
      "}",
      "",
      "macro_rules! bump {",
      "    ($x:expr) => {",
      "        $x + 1",
      "    };",
      "}",
      "",
      'const EMBEDDED: &str = include_str!("../../../data/embedded.txt");',
      "",
      "pub fn compute(x: i32) -> i32 {",
      "    bump!(x) * SCALE + BASE_OFFSET",
      "}",
      "",
      "/// Adds two integers.",
      "///",
      "/// ```",
      "/// assert_eq!(core_lib::doc_add(2, 3), 5);",
      "/// ```",
      "pub fn doc_add(a: i32, b: i32) -> i32 {",
      "    a + b",
      "}",
      "",
      "pub fn macro_answer() -> i32 {",
      "    macros::answer!()",
      "}",
      "",
      "pub fn embedded_val() -> &'static str {",
      "    EMBEDDED.trim()",
      "}",
      "",
      "pub fn runtime_asset_val() -> String {",
      '    std::fs::read_to_string("../../data/runtime.txt")',
      "        .unwrap()",
      "        .trim()",
      "        .to_string()",
      "}",
      "",
      "pub fn env_mode() -> String {",
      '    std::env::var("SFCI_RUST_MODE").unwrap_or_else(|_| "prod".to_string())',
      "}",
      "",
      "#[cfg(test)]",
      "mod tests {",
      "    use super::*;",
      "",
      "    #[test]",
      "    fn test_compute_and_item() {",
      "        assert_eq!(compute(5), 22);",
      "        assert_eq!(Item { value: 1 }, Item { value: 1 });",
      "    }",
      "",
      "    #[test]",
      "    fn test_macro_and_assets_and_env() {",
      "        assert_eq!(macro_answer(), 42);",
      '        assert_eq!(embedded_val(), "embedded-ok");',
      '        assert_eq!(runtime_asset_val(), "runtime-ok");',
      '        assert_eq!(env_mode(), "prod");',
      "    }",
      "}",
      "",
    ].join("\n"),
  );

  // 3. App crate (depends on core_lib)
  write(
    root,
    "crates/app/Cargo.toml",
    [
      "[package]",
      'name = "app"',
      'version = "0.1.0"',
      'edition = "2021"',
      "",
      "[dependencies]",
      'core_lib = { path = "../core_lib" }',
      "",
    ].join("\n"),
  );
  write(
    root,
    "crates/app/src/lib.rs",
    [
      "pub fn run_app(x: i32) -> i32 {",
      "    core_lib::compute(x) + core_lib::macro_answer()",
      "}",
      "",
      "#[cfg(test)]",
      "mod tests {",
      "    use super::*;",
      "",
      "    #[test]",
      "    fn test_app_unit() {",
      "        assert_eq!(run_app(5), 64);",
      "    }",
      "}",
      "",
    ].join("\n"),
  );
  write(
    root,
    "crates/app/tests/app_int.rs",
    [
      "#[test]",
      "fn test_app_integration() {",
      "    assert_eq!(app::run_app(5), 64);",
      "}",
      "",
    ].join("\n"),
  );

  // 4. Independent CLI crate (does NOT depend on core_lib or app)
  write(
    root,
    "crates/cli/Cargo.toml",
    [
      "[package]",
      'name = "cli"',
      'version = "0.1.0"',
      'edition = "2021"',
      "",
    ].join("\n"),
  );
  write(
    root,
    "crates/cli/src/lib.rs",
    [
      "pub fn format_label(name: &str) -> String {",
      '    format!("cli:{name}")',
      "}",
      "",
      "#[cfg(test)]",
      "mod tests {",
      "    use super::*;",
      "",
      "    #[test]",
      "    fn test_cli_unit() {",
      '        assert_eq!(format_label("ok"), "cli:ok");',
      "    }",
      "}",
      "",
    ].join("\n"),
  );
  write(
    root,
    "crates/cli/tests/cli_int.rs",
    [
      "#[test]",
      "fn test_cli_integration() {",
      '    assert_eq!(cli::format_label("run"), "cli:run");',
      "}",
      "",
    ].join("\n"),
  );

  if (includeSecretTest) {
    write(
      root,
      "crates/cli/tests/secret_env.rs",
      [
        "#[test]",
        "fn test_secret_env_is_unskippable() {",
        '    let val = std::env::var("SFCI_API_SECRET").unwrap_or_default();',
        "    assert!(!val.is_empty());",
        "}",
        "",
      ].join("\n"),
    );
  }

  execFileSync("cargo", ["generate-lockfile"], { cwd: root, stdio: "ignore" });
  git(root, ["init", "-q"]);
  git(root, ["config", "user.email", "gauntlet@example.com"]);
  git(root, ["config", "user.name", "gauntlet"]);
  git(root, ["add", "."]);
  git(root, ["commit", "-q", "-m", "initial rust workspace"]);
}

function runAction(
  root: string,
  mode: "record" | "select",
  extraEnv: Record<string, string> = {},
): ActionRunResult {
  const outFile = NodePath.join(
    NodeOS.tmpdir(),
    `sfci-rust-out-${process.pid}-${Math.random().toString(36).slice(2, 8)}`,
  );
  NodeFS.writeFileSync(outFile, "", "utf-8");
  try {
    const proc = spawnSync(process.execPath, [ACTION_ENTRY], {
      cwd: root,
      encoding: "utf-8",
      env: {
        ...process.env,
        SFCI_INPUT_MODE: mode,
        SFCI_INPUT_LANGUAGE: "auto",
        SFCI_INPUT_SCOPE: ".",
        SFCI_INPUT_GRAPH_PATH: ".sfci/graph.json",
        SFCI_HMAC_KEY: GAUNTLET_HMAC_KEY,
        SFCI_RUST_MODE: "prod",
        SFCI_API_SECRET: GAUNTLET_SECRET_VAL,
        GITHUB_EVENT_NAME: mode === "record" ? "push" : "pull_request",
        GITHUB_REF: mode === "record" ? "refs/heads/main" : "refs/pull/1/merge",
        GITHUB_OUTPUT: outFile,
        ...extraEnv,
      },
      maxBuffer: 128 * 1024 * 1024,
    });

    const outputs: Record<string, string> = {};
    for (const line of NodeFS.readFileSync(outFile, "utf-8").split("\n")) {
      const idx = line.indexOf("=");
      if (idx > 0) outputs[line.slice(0, idx)] = line.slice(idx + 1);
    }

    return {
      exitCode: proc.status ?? 1,
      stdout: proc.stdout ?? "",
      stderr: proc.stderr ?? "",
      outputs,
    };
  } finally {
    NodeFS.rmSync(outFile, { force: true });
  }
}

function resetRepo(root: string, graphBackup: string): void {
  git(root, ["checkout", "--", "."]);
  git(root, ["clean", "-fd", "-e", "target", "-e", ".sfci"]);
  NodeFS.mkdirSync(NodePath.join(root, ".sfci"), { recursive: true });
  NodeFS.writeFileSync(NodePath.join(root, ".sfci/graph.json"), graphBackup, "utf-8");
}

function runGroundTruthCargo(
  root: string,
  extraEnv: Record<string, string> = {},
): { exitCode: number; output: string } {
  const proc = spawnSync("cargo", ["test", "--workspace"], {
    cwd: root,
    encoding: "utf-8",
    env: {
      ...process.env,
      SFCI_RUST_MODE: "prod",
      SFCI_API_SECRET: GAUNTLET_SECRET_VAL,
      ...extraEnv,
    },
    maxBuffer: 128 * 1024 * 1024,
  });
  return { exitCode: proc.status ?? 1, output: `${proc.stdout ?? ""}\n${proc.stderr ?? ""}` };
}

function parseCargoFailed(output: string): string[] {
  const failed: string[] = [];
  for (const m of output.matchAll(/^test\s+(.+?)\s+\.\.\.\s+FAILED$/gm)) {
    failed.push(m[1].trim());
  }
  if (failed.length === 0 && (output.includes("error[E") || output.includes("could not compile"))) {
    failed.push("<compile-error>");
  }
  return [...new Set(failed)].sort();
}

function main(): void {
  const tmpRoot = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-rust-gauntlet-"));
  const zeroRoot = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-rust-zero-"));
  try {
    createRustWorkspace(tmpRoot, true);

    process.stdout.write("Recording baseline Rust workspace dependency graph...\n");
    const rec = runAction(tmpRoot, "record");
    if (rec.exitCode !== 0) {
      throw new Error(`Baseline record failed:\n${rec.stdout}\n${rec.stderr}`);
    }
    if (rec.outputs["language"] !== "rust") {
      throw new Error(`Expected language=auto to detect rust, got ${rec.outputs["language"]}`);
    }

    const graphPath = NodePath.join(tmpRoot, ".sfci/graph.json");
    const graphBackup = NodeFS.readFileSync(graphPath, "utf-8");

    // Verify secret hygiene right away
    if (graphBackup.includes(GAUNTLET_HMAC_KEY)) {
      throw new Error("SECRET LEAK: SFCI_HMAC_KEY found in graph.json");
    }
    if (graphBackup.includes(GAUNTLET_SECRET_VAL)) {
      throw new Error("SECRET LEAK: SFCI_API_SECRET value found in graph.json");
    }
    const parsedGraph = JSON.parse(graphBackup) as {
      tests: Array<{ id: string; unskippable: boolean; envKeys: string[] }>;
    };
    const secretRecs = parsedGraph.tests.filter(
      (t) => t.id === "cli::test::secret_env" || t.id.startsWith("cli::test::secret_env::"),
    );
    if (secretRecs.length === 0 || secretRecs.some((t) => !t.unskippable)) {
      throw new Error("Expected cli::test::secret_env to be marked unskippable=true");
    }
    if (secretRecs.some((t) => t.envKeys.includes("SFCI_API_SECRET"))) {
      throw new Error("Expected SFCI_API_SECRET to be excluded from envKeys");
    }

    const cases: RustGauntletCase[] = [
      {
        name: "01_comment_only_edit_skips_workspace",
        expectFail: false,
        expectRunAll: false,
        minSkipPct: 80,
        mutate: (r) => {
          const p = NodePath.join(r, "crates/core_lib/src/lib.rs");
          NodeFS.writeFileSync(p, `// harmless normal comment\n${NodeFS.readFileSync(p, "utf-8")}`);
        },
        verify: (res) => {
          if (res.stdout.includes("core_lib::lib") || res.stdout.includes("app::lib")) {
            return "expected comment-only edit in core_lib to skip core_lib and app";
          }
          return undefined;
        },
      },
      {
        name: "02_core_fn_bug_runs_core_and_app_skips_cli",
        expectFail: true,
        expectRunAll: false,
        mutate: (r) => {
          const p = NodePath.join(r, "crates/core_lib/src/lib.rs");
          const s = NodeFS.readFileSync(p, "utf-8");
          NodeFS.writeFileSync(p, s.replace("bump!(x) * SCALE + BASE_OFFSET", "bump!(x) * SCALE + 999"));
        },
        verify: (res) => {
          if (res.stdout.includes("cli::lib") || res.stdout.includes("cli::test::cli_int")) {
            return "expected core_lib bug to skip unrelated cli crate";
          }
          if (Number(res.outputs["skipped-tests"] ?? "0") < 2) {
            return `expected at least 2 skipped targets (cli), got ${res.outputs["skipped-tests"]}`;
          }
          return undefined;
        },
      },
      {
        name: "03_cli_fn_bug_runs_only_cli_skips_core_and_app",
        expectFail: true,
        expectRunAll: false,
        minSkipPct: 50,
        mutate: (r) => {
          const p = NodePath.join(r, "crates/cli/src/lib.rs");
          const s = NodeFS.readFileSync(p, "utf-8");
          NodeFS.writeFileSync(p, s.replace('format!("cli:{name}")', 'format!("broken:{name}")'));
        },
        verify: (res) => {
          if (res.stdout.includes("core_lib::") || res.stdout.includes("app::")) {
            return "expected cli bug to skip core_lib and app";
          }
          return undefined;
        },
      },
      {
        name: "04_doctest_comment_bug_caught",
        expectFail: true,
        expectRunAll: false,
        mutate: (r) => {
          const p = NodePath.join(r, "crates/core_lib/src/lib.rs");
          const s = NodeFS.readFileSync(p, "utf-8");
          NodeFS.writeFileSync(
            p,
            s.replace(
              "/// assert_eq!(core_lib::doc_add(2, 3), 5);",
              "/// assert_eq!(core_lib::doc_add(2, 3), 999);",
            ),
          );
        },
      },
      {
        name: "05_const_static_skeleton_mutation_caught",
        expectFail: true,
        expectRunAll: false,
        mutate: (r) => {
          const p = NodePath.join(r, "crates/core_lib/src/lib.rs");
          const s = NodeFS.readFileSync(p, "utf-8");
          NodeFS.writeFileSync(p, s.replace("pub const BASE_OFFSET: i32 = 10;", "pub const BASE_OFFSET: i32 = 99;"));
        },
      },
      {
        name: "06_derive_and_macro_rules_mutation_caught",
        expectFail: true,
        expectRunAll: false,
        mutate: (r) => {
          const p = NodePath.join(r, "crates/core_lib/src/lib.rs");
          const s = NodeFS.readFileSync(p, "utf-8");
          NodeFS.writeFileSync(p, s.replace("$x + 1", "$x + 5"));
        },
      },
      {
        name: "07_include_str_asset_mutation_caught",
        expectFail: true,
        expectRunAll: false,
        mutate: (r) => {
          write(r, "data/embedded.txt", "embedded-broken\n");
        },
      },
      {
        name: "08_runtime_fs_asset_mutation_caught",
        expectFail: true,
        expectRunAll: false,
        mutate: (r) => {
          write(r, "data/runtime.txt", "runtime-broken\n");
        },
      },
      {
        name: "09_runtime_env_mutation_caught",
        expectFail: true,
        expectRunAll: false,
        extraEnv: { SFCI_RUST_MODE: "staging-broken" },
        mutate: () => {
          // Pure env change, no file edit
        },
      },
      {
        name: "10_cargo_toml_edit_fails_open",
        expectFail: false,
        expectRunAll: true,
        mutate: (r) => {
          const p = NodePath.join(r, "Cargo.toml");
          NodeFS.writeFileSync(p, `${NodeFS.readFileSync(p, "utf-8")}# comment\n`);
        },
      },
      {
        name: "11_build_rs_added_fails_open",
        expectFail: false,
        expectRunAll: true,
        mutate: (r) => {
          write(r, "crates/core_lib/build.rs", "fn main() {}\n");
        },
      },
      {
        name: "12_new_integration_test_runs_automatically",
        expectFail: true,
        expectRunAll: false,
        mutate: (r) => {
          write(
            r,
            "crates/cli/tests/new_test.rs",
            "#[test]\nfn test_brand_new_failure() {\n    assert_eq!(1, 2);\n}\n",
          );
        },
      },
      {
        name: "13_unrecognized_sql_file_fails_open",
        expectFail: false,
        expectRunAll: true,
        mutate: (r) => {
          write(r, "migrations/001.sql", "SELECT 1;\n");
        },
      },
      {
        name: "14_corrupt_cache_fails_open",
        expectFail: false,
        expectRunAll: true,
        mutate: (r) => {
          write(r, ".sfci/graph.json", '{"version":2}');
        },
      },
      {
        name: "15_syntax_error_fails_open",
        expectFail: true,
        mutate: (r) => {
          write(r, "crates/cli/src/lib.rs", "pub fn broken( { 1 }\n");
        },
      },
      {
        name: "16_proc_macro_crate_edit_fails_open",
        expectFail: true,
        expectRunAll: true,
        mutate: (r) => {
          const p = NodePath.join(r, "crates/macros/src/lib.rs");
          const s = NodeFS.readFileSync(p, "utf-8");
          NodeFS.writeFileSync(p, s.replace('"42"', '"99"'));
        },
      },
    ];

    let passed = 0;
    let misses = 0;
    let vacuous = 0;
    let precisionFailures = 0;

    for (const c of cases) {
      resetRepo(tmpRoot, graphBackup);
      c.mutate(tmpRoot);

      // Verify ground truth actually fails for every expectFail case (no vacuous passes!)
      let gtFailed: string[] = [];
      if (c.expectFail) {
        const gt = runGroundTruthCargo(tmpRoot, c.extraEnv);
        gtFailed = parseCargoFailed(gt.output);
        if (gt.exitCode === 0 || gtFailed.length === 0) {
          vacuous++;
          process.stderr.write(
            `FAIL [VACUOUS] ${c.name}: ground truth cargo test passed or produced no FAILED test IDs (exit=${gt.exitCode})!\n`,
          );
          continue;
        }
      }

      const res = runAction(tmpRoot, "select", c.extraEnv);
      const actualFail = res.exitCode !== 0;
      const actualRunAll = res.outputs["run-all"] === "true";
      const actualSkipPct = Number(res.outputs["skip-pct"] ?? "0");

      if (c.expectFail && !actualFail) {
        misses++;
        process.stderr.write(`FAIL [MISS] ${c.name}: sfci exited 0 on a failing mutation!\n`);
        continue;
      }
      if (c.expectFail) {
        const selFailed = parseCargoFailed(`${res.stdout}\n${res.stderr}`);
        const missing = gtFailed.filter((id) => !selFailed.includes(id));
        if (missing.length > 0) {
          misses++;
          process.stderr.write(
            `FAIL [MISS] ${c.name}: sfci did not reproduce every ground-truth failing test ID (gt_failed=${JSON.stringify(gtFailed)}, sel_failed=${JSON.stringify(selFailed)}, missing=${JSON.stringify(missing)})\n`,
          );
          continue;
        }
      }
      if (!c.expectFail && actualFail) {
        precisionFailures++;
        process.stderr.write(
          `FAIL [UNEXPECTED_FAIL] ${c.name}: exit=${res.exitCode}\n${res.stdout}\n${res.stderr}\n`,
        );
        continue;
      }
      if (c.expectRunAll !== undefined && actualRunAll !== c.expectRunAll) {
        precisionFailures++;
        process.stderr.write(
          `FAIL [RUN_ALL] ${c.name}: expected runAll=${c.expectRunAll}, got ${actualRunAll}\n${res.stdout}\n`,
        );
        continue;
      }
      if (c.minSkipPct !== undefined && actualSkipPct < c.minSkipPct) {
        precisionFailures++;
        process.stderr.write(
          `FAIL [PRECISION] ${c.name}: expected skip-pct >= ${c.minSkipPct}%, got ${actualSkipPct}%\n`,
        );
        continue;
      }
      if (c.verify) {
        const err = c.verify(res);
        if (err) {
          precisionFailures++;
          process.stderr.write(`FAIL [VERIFY] ${c.name}: ${err}\n`);
          continue;
        }
      }

      passed++;
      process.stdout.write(
        `PASS ${c.name} (fail=${actualFail}, runAll=${actualRunAll}, skip=${actualSkipPct.toFixed(1)}%)\n`,
      );
    }

    // 17. Zero-selected docs-only edit in clean workspace (no unskippable tests): exits 0 without running cargo
    createRustWorkspace(zeroRoot, false);
    const zeroRec = runAction(zeroRoot, "record");
    if (zeroRec.exitCode !== 0) {
      throw new Error(`Zero-selected baseline record failed:\n${zeroRec.stdout}\n${zeroRec.stderr}`);
    }
    write(zeroRoot, "README.md", "# Updated documentation only\n");
    const zeroSel = runAction(zeroRoot, "select");
    const zeroOk =
      zeroSel.exitCode === 0 &&
      zeroSel.outputs["run-all"] === "false" &&
      zeroSel.outputs["selected-tests"] === "0" &&
      zeroSel.outputs["skip-pct"] === "100.0" &&
      !zeroSel.stdout.includes("Running unittests");
    if (!zeroOk) {
      precisionFailures++;
      process.stderr.write(
        `FAIL [ZERO_SELECTED] 17_docs_only_zero_selected: outputs=${JSON.stringify(zeroSel.outputs)}\n${zeroSel.stdout}\n`,
      );
    } else {
      passed++;
      process.stdout.write(
        `PASS 17_docs_only_zero_selected (fail=false, runAll=false, skip=100.0%)\n`,
      );
    }

    // 18-22: Single-crate LLVM function tracing, const fn, test-body hashing, new unit test,
    // and content-addressed closureDigest result cache reuse + new-edge invalidation.
    const fnRoot = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-rust-fn-gauntlet-"));
    let extraTotal = 0;
    try {
      const setupSingleCrate = (): void => {
        write(
          fnRoot,
          "Cargo.toml",
          `[package]\nname = "single_crate"\nversion = "0.1.0"\nedition = "2021"\n`,
        );
        write(
          fnRoot,
          "src/lib.rs",
          [
            "pub const fn magic_size() -> usize { 4 }",
            "pub const MAGIC_ARR_LEN: usize = magic_size();",
            "pub fn alpha(x: i32) -> i32 { x + 1 }",
            "pub fn beta(x: i32) -> i32 { x * 2 }",
            "pub fn gamma(x: i32) -> i32 { x + 10 }",
            "#[cfg(test)]",
            "mod tests {",
            "    use super::*;",
            "    #[test] fn test_alpha() { assert_eq!(alpha(2), 3); }",
            "    #[test] fn test_beta() { assert_eq!(beta(3), 6); }",
            "    #[test] fn test_magic() { let arr = [0u8; MAGIC_ARR_LEN]; assert_eq!(arr.len(), 4); }",
            "}",
            "",
          ].join("\n"),
        );
        write(
          fnRoot,
          "tests/multi.rs",
          [
            "#[test] fn int_one() { assert_eq!(single_crate::alpha(5), 6); }",
            "#[test] fn int_two() { assert_eq!(single_crate::beta(5), 10); }",
            "",
          ].join("\n"),
        );
        write(fnRoot, ".gitignore", "target/\n.sfci/\n");
        execFileSync("cargo", ["generate-lockfile"], { cwd: fnRoot, stdio: "ignore" });
        execFileSync("git", ["init", "-q"], { cwd: fnRoot });
        execFileSync("git", ["config", "user.email", "gauntlet@sfci.local"], { cwd: fnRoot });
        execFileSync("git", ["config", "user.name", "sfci"], { cwd: fnRoot });
        execFileSync("git", ["add", "."], { cwd: fnRoot });
        execFileSync("git", ["commit", "-q", "-m", "baseline"], { cwd: fnRoot });
      };

      setupSingleCrate();
      const fnRec = runAction(fnRoot, "record");
      if (fnRec.exitCode !== 0) {
        throw new Error(`Single-crate Rust record failed:\n${fnRec.stdout}\n${fnRec.stderr}`);
      }
      const fnGraphBackup = NodeFS.readFileSync(NodePath.join(fnRoot, ".sfci/graph.json"), "utf-8");
      const resetFnRepo = (clearResultCache = true): void => {
        execFileSync("git", ["checkout", "--", "."], { cwd: fnRoot });
        execFileSync("git", ["clean", "-fd", "-e", "target", "-e", ".sfci"], { cwd: fnRoot });
        NodeFS.writeFileSync(NodePath.join(fnRoot, ".sfci/graph.json"), fnGraphBackup, "utf-8");
        if (clearResultCache) {
          NodeFS.rmSync(NodePath.join(fnRoot, ".sfci/results.sqlite"), { force: true });
        }
      };

      // Case 18: Same-crate function isolation via -C instrument-coverage
      extraTotal++;
      resetFnRepo();
      const libPath = NodePath.join(fnRoot, "src/lib.rs");
      NodeFS.writeFileSync(
        libPath,
        NodeFS.readFileSync(libPath, "utf-8").replace("x * 2", "x * 99"),
        "utf-8",
      );
      const gt18 = runGroundTruthCargo(fnRoot);
      const sel18 = runAction(fnRoot, "select");
      const sel18Failed = parseCargoFailed(`${sel18.stdout}\n${sel18.stderr}`);
      const ok18 =
        gt18.exitCode !== 0 &&
        sel18.exitCode !== 0 &&
        sel18Failed.includes("tests::test_beta") &&
        sel18Failed.includes("int_two") &&
        !sel18.stdout.includes("test_alpha") &&
        !sel18.stdout.includes("int_one") &&
        Number(sel18.outputs["skipped-tests"] ?? "0") >= 3;
      if (ok18) {
        passed++;
        process.stdout.write(
          `PASS 18_same_crate_fn_isolation_via_llvm_coverage (sel=${sel18.outputs["selected-tests"]}/${sel18.outputs["total-tests"]}, skip=${sel18.outputs["skip-pct"]}%)\n`,
        );
      } else {
        misses++;
        process.stderr.write(
          `FAIL 18_same_crate_fn_isolation_via_llvm_coverage: outputs=${JSON.stringify(sel18.outputs)}\n${sel18.stdout}\n`,
        );
      }

      // Case 19: const fn body edit (compile-time evaluated, 0 runtime counters) caught
      extraTotal++;
      resetFnRepo();
      NodeFS.writeFileSync(
        libPath,
        NodeFS.readFileSync(libPath, "utf-8").replace("magic_size() -> usize { 4 }", "magic_size() -> usize { 8 }"),
        "utf-8",
      );
      const gt19 = runGroundTruthCargo(fnRoot);
      const sel19 = runAction(fnRoot, "select");
      const ok19 =
        gt19.exitCode !== 0 &&
        sel19.exitCode !== 0 &&
        parseCargoFailed(`${sel19.stdout}\n${sel19.stderr}`).includes("tests::test_magic");
      if (ok19) {
        passed++;
        process.stdout.write(`PASS 19_const_fn_body_edit_caught (fail=true)\n`);
      } else {
        misses++;
        process.stderr.write(`FAIL 19_const_fn_body_edit_caught:\n${sel19.stdout}\n`);
      }

      // Case 20: Integration test-body edit skips sibling #[test] in same tests/multi.rs file
      extraTotal++;
      resetFnRepo();
      const multiPath = NodePath.join(fnRoot, "tests/multi.rs");
      NodeFS.writeFileSync(
        multiPath,
        NodeFS.readFileSync(multiPath, "utf-8").replace("alpha(5), 6", "alpha(5), 999"),
        "utf-8",
      );
      const gt20 = runGroundTruthCargo(fnRoot);
      const sel20 = runAction(fnRoot, "select");
      const ok20 =
        gt20.exitCode !== 0 &&
        sel20.exitCode !== 0 &&
        parseCargoFailed(`${sel20.stdout}\n${sel20.stderr}`).includes("int_one") &&
        !sel20.stdout.includes("int_two") &&
        sel20.outputs["selected-tests"] === "1";
      if (ok20) {
        passed++;
        process.stdout.write(
          `PASS 20_integration_test_body_edit_skips_sibling_test (sel=${sel20.outputs["selected-tests"]}/${sel20.outputs["total-tests"]})\n`,
        );
      } else {
        precisionFailures++;
        process.stderr.write(
          `FAIL 20_integration_test_body_edit_skips_sibling_test: outputs=${JSON.stringify(sel20.outputs)}\n${sel20.stdout}\n`,
        );
      }

      // Case 21: New failing #[test] added inside existing src/lib.rs runs and is caught
      extraTotal++;
      resetFnRepo();
      NodeFS.writeFileSync(
        libPath,
        NodeFS.readFileSync(libPath, "utf-8").replace(
          "#[test] fn test_beta()",
          "#[test] fn test_brand_new_unit() { assert_eq!(1, 2); }\n    #[test] fn test_beta()",
        ),
        "utf-8",
      );
      const gt21 = runGroundTruthCargo(fnRoot);
      const sel21 = runAction(fnRoot, "select");
      const ok21 =
        gt21.exitCode !== 0 &&
        sel21.exitCode !== 0 &&
        parseCargoFailed(`${sel21.stdout}\n${sel21.stderr}`).includes("tests::test_brand_new_unit");
      if (ok21) {
        passed++;
        process.stdout.write(`PASS 21_new_unit_test_in_existing_lib_caught (fail=true)\n`);
      } else {
        misses++;
        process.stderr.write(`FAIL 21_new_unit_test_in_existing_lib_caught:\n${sel21.stdout}\n`);
      }

      // Case 22: Content-addressed closureDigest result cache hits on repeat push & misses on new edge
      extraTotal++;
      resetFnRepo();
      // Passing edit to alpha() that adds a new runtime edge to gamma()
      NodeFS.writeFileSync(
        libPath,
        NodeFS.readFileSync(libPath, "utf-8").replace("x + 1", "gamma(x) - 9"),
        "utf-8",
      );
      const push1 = runAction(fnRoot, "select");
      // Repeat push (unrelated doc change): test_alpha & int_one should be content-addressed cache hits!
      write(fnRoot, "README.md", "# repeat push\n");
      const push2 = runAction(fnRoot, "select");
      // Now break gamma() (the NEW runtime edge added in push1!) -> MUST miss cache and fail!
      NodeFS.writeFileSync(
        libPath,
        NodeFS.readFileSync(libPath, "utf-8").replace("x + 10", "x + 999"),
        "utf-8",
      );
      const push3 = runAction(fnRoot, "select");
      const push3Failed = parseCargoFailed(`${push3.stdout}\n${push3.stderr}`);
      const ok22 =
        push1.exitCode === 0 &&
        Number(push1.outputs["selected-tests"] ?? "0") >= 2 &&
        push2.exitCode === 0 &&
        push2.outputs["selected-tests"] === "0" &&
        Number(push2.outputs["cache-hit-tests"] ?? "0") >= 2 &&
        push3.exitCode !== 0 &&
        push3Failed.includes("tests::test_alpha") &&
        push3Failed.includes("int_one");
      if (ok22) {
        passed++;
        process.stdout.write(
          `PASS 22_rust_result_cache_reuses_closure_and_misses_on_new_edge (push2_hits=${push2.outputs["cache-hit-tests"]})\n`,
        );
      } else {
        misses++;
        process.stderr.write(
          `FAIL 22_rust_result_cache_reuses_closure_and_misses_on_new_edge:\npush1=${JSON.stringify(push1.outputs)}\npush2=${JSON.stringify(push2.outputs)}\npush3=${JSON.stringify(push3.outputs)}\n${push3.stdout}\n`,
        );
      }
    } finally {
      NodeFS.rmSync(fnRoot, { recursive: true, force: true });
    }

    // 23-26: Adversarial soundness regressions for Rust generics, .cargo/config.toml rustflags,
    // integration submodules (tests/common/mod.rs + new #[test]), #[ignore] cache exclusion, and
    // child process .profraw isolation when strace is disabled.
    const advRoot = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-rust-adv-gauntlet-"));
    try {
      // Case 23: Generic function apply(helper) and apply(|| 1) attributes to `apply` (not `helper`)
      extraTotal++;
      const c23 = NodePath.join(advRoot, "c23_generic");
      write(
        c23,
        "Cargo.toml",
        `[package]\nname = "gen_crate"\nversion = "0.1.0"\nedition = "2021"\n`,
      );
      write(
        c23,
        "src/lib.rs",
        [
          "pub fn helper() -> i32 { 1 }",
          "pub fn apply<F: Fn() -> i32>(f: F) -> i32 { f() + 1 }",
          "#[cfg(test)]",
          "mod tests {",
          "    use super::*;",
          "    #[test] fn fn_ptr_case() { assert_eq!(apply(helper), 2); }",
          "    #[test] fn closure_case() { assert_eq!(apply(|| 1), 2); }",
          "}",
          "",
        ].join("\n"),
      );
      write(c23, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c23, stdio: "ignore" });
      execFileSync("git", ["init", "-q"], { cwd: c23 });
      execFileSync("git", ["config", "user.email", "gauntlet@sfci.local"], { cwd: c23 });
      execFileSync("git", ["config", "user.name", "sfci"], { cwd: c23 });
      execFileSync("git", ["add", "."], { cwd: c23 });
      execFileSync("git", ["commit", "-q", "-m", "baseline"], { cwd: c23 });
      const rec23 = runAction(c23, "record");
      NodeFS.writeFileSync(
        NodePath.join(c23, "src/lib.rs"),
        NodeFS.readFileSync(NodePath.join(c23, "src/lib.rs"), "utf-8").replace(
          "{ f() + 1 }",
          "{ f() + 99 }",
        ),
      );
      const gt23 = runGroundTruthCargo(c23);
      const sel23 = runAction(c23, "select");
      const sel23Failed = parseCargoFailed(`${sel23.stdout}\n${sel23.stderr}`);
      const ok23 =
        rec23.exitCode === 0 &&
        gt23.exitCode !== 0 &&
        sel23.exitCode !== 0 &&
        sel23Failed.includes("tests::fn_ptr_case") &&
        sel23Failed.includes("tests::closure_case");
      if (ok23) {
        passed++;
        process.stdout.write(`PASS 23_rust_generic_v0_attribution_caught (fail=true)\n`);
      } else {
        misses++;
        process.stderr.write(
          `FAIL 23_rust_generic_v0_attribution_caught: sel=${JSON.stringify(sel23.outputs)} failed=${JSON.stringify(sel23Failed)}\n${sel23.stdout}\n`,
        );
      }

      // Case 24: .cargo/config.toml build.rustflags (--cfg strict) preserved under instrumented select
      extraTotal++;
      const c24 = NodePath.join(advRoot, "c24_rustflags");
      write(
        c24,
        "Cargo.toml",
        `[package]\nname = "cfg_crate"\nversion = "0.1.0"\nedition = "2021"\n`,
      );
      write(c24, ".cargo/config.toml", `[build]\nrustflags = ["--cfg", "strict"]\n`);
      write(
        c24,
        "src/lib.rs",
        [
          "pub fn check_val() -> i32 {",
          "    #[cfg(strict)] { return 1; }",
          "    #[cfg(not(strict))] { return 2; }",
          "}",
          "#[cfg(test)]",
          "mod tests {",
          "    use super::*;",
          "    #[test] fn needs_strict() { assert_eq!(check_val(), 1); }",
          "}",
          "",
        ].join("\n"),
      );
      write(c24, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c24, stdio: "ignore" });
      execFileSync("git", ["init", "-q"], { cwd: c24 });
      execFileSync("git", ["config", "user.email", "gauntlet@sfci.local"], { cwd: c24 });
      execFileSync("git", ["config", "user.name", "sfci"], { cwd: c24 });
      execFileSync("git", ["add", "."], { cwd: c24 });
      execFileSync("git", ["commit", "-q", "-m", "baseline"], { cwd: c24 });
      const rec24 = runAction(c24, "record");
      NodeFS.writeFileSync(
        NodePath.join(c24, "src/lib.rs"),
        NodeFS.readFileSync(NodePath.join(c24, "src/lib.rs"), "utf-8").replace(
          "#[cfg(strict)] { return 1; }",
          "#[cfg(strict)] { return 99; }",
        ),
      );
      const gt24 = runGroundTruthCargo(c24);
      const sel24 = runAction(c24, "select");
      const ok24 = rec24.exitCode === 0 && gt24.exitCode !== 0 && sel24.exitCode !== 0;
      if (ok24) {
        passed++;
        process.stdout.write(`PASS 24_cargo_config_rustflags_preserved (fail=true)\n`);
      } else {
        misses++;
        process.stderr.write(
          `FAIL 24_cargo_config_rustflags_preserved: rec=${rec24.exitCode} gt=${gt24.exitCode} sel=${sel24.exitCode}\n${sel24.stdout}\n`,
        );
      }

      // Case 25: Integration submodule tests/common/mod.rs pub const edit AND new #[test] caught
      extraTotal++;
      const c25 = NodePath.join(advRoot, "c25_int_submod");
      write(
        c25,
        "Cargo.toml",
        `[package]\nname = "sub_crate"\nversion = "0.1.0"\nedition = "2021"\n`,
      );
      write(c25, "src/lib.rs", "pub fn id(x: i32) -> i32 { x }\n");
      write(c25, "tests/common/mod.rs", "pub const EXPECTED: i32 = 7;\n");
      write(
        c25,
        "tests/api.rs",
        "mod common;\n#[test] fn uses_const() { assert_eq!(sub_crate::id(7), common::EXPECTED); }\n",
      );
      write(c25, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c25, stdio: "ignore" });
      execFileSync("git", ["init", "-q"], { cwd: c25 });
      execFileSync("git", ["config", "user.email", "gauntlet@sfci.local"], { cwd: c25 });
      execFileSync("git", ["config", "user.name", "sfci"], { cwd: c25 });
      execFileSync("git", ["add", "."], { cwd: c25 });
      execFileSync("git", ["commit", "-q", "-m", "baseline"], { cwd: c25 });
      const rec25 = runAction(c25, "record");
      // 25a: mutate pub const EXPECTED in tests/common/mod.rs
      write(c25, "tests/common/mod.rs", "pub const EXPECTED: i32 = 99;\n");
      const gt25a = runGroundTruthCargo(c25);
      const sel25a = runAction(c25, "select");
      // 25b: restore const and add a new failing #[test] inside tests/common/mod.rs
      write(
        c25,
        "tests/common/mod.rs",
        "pub const EXPECTED: i32 = 7;\n#[test] fn added_in_submod() { assert_eq!(1, 2); }\n",
      );
      const gt25b = runGroundTruthCargo(c25);
      const sel25b = runAction(c25, "select");
      const ok25 =
        rec25.exitCode === 0 &&
        gt25a.exitCode !== 0 &&
        sel25a.exitCode !== 0 &&
        gt25b.exitCode !== 0 &&
        sel25b.exitCode !== 0 &&
        parseCargoFailed(`${sel25b.stdout}\n${sel25b.stderr}`).includes("common::added_in_submod");
      if (ok25) {
        passed++;
        process.stdout.write(`PASS 25_integration_submodule_const_and_new_test_caught (fail=true)\n`);
      } else {
        misses++;
        process.stderr.write(
          `FAIL 25_integration_submodule_const_and_new_test_caught: a=(${gt25a.exitCode},${sel25a.exitCode}) b=(${gt25b.exitCode},${sel25b.exitCode})\n${sel25b.stdout}\n`,
        );
      }

      // Case 26: #[ignore] test is never admitted to passing result cache, AND child process
      // under SFCI_DISABLE_STRACE=1 never overwrites parent .profraw edges
      extraTotal++;
      const c26 = NodePath.join(advRoot, "c26_ignore_and_child");
      write(
        c26,
        "Cargo.toml",
        `[package]\nname = "child_crate"\nversion = "0.1.0"\nedition = "2021"\n`,
      );
      write(
        c26,
        "src/lib.rs",
        [
          "pub fn other() -> i32 { 10 }",
          "pub fn msg() -> &'static str { \"ok\" }",
          "#[cfg(test)]",
          "mod tests {",
          "    use super::*;",
          "    #[ignore] #[test] fn deferred() { panic!(\"must never be cached passing\"); }",
          "}",
          "",
        ].join("\n"),
      );
      write(
        c26,
        "src/main.rs",
        "fn main() { println!(\"{}\", child_crate::msg()); }\n",
      );
      write(
        c26,
        "tests/cli.rs",
        [
          "use std::process::Command;",
          "#[test] fn runs_cli_and_other() {",
          "    assert_eq!(child_crate::other(), 10);",
          "    let out = Command::new(env!(\"CARGO_BIN_EXE_child_crate\")).output().unwrap();",
          "    assert!(String::from_utf8_lossy(&out.stdout).contains(\"ok\"));",
          "}",
          "",
        ].join("\n"),
      );
      write(c26, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c26, stdio: "ignore" });
      execFileSync("git", ["init", "-q"], { cwd: c26 });
      execFileSync("git", ["config", "user.email", "gauntlet@sfci.local"], { cwd: c26 });
      execFileSync("git", ["config", "user.name", "sfci"], { cwd: c26 });
      execFileSync("git", ["add", "."], { cwd: c26 });
      execFileSync("git", ["commit", "-q", "-m", "baseline"], { cwd: c26 });
      const rec26 = runAction(c26, "record", { SFCI_DISABLE_STRACE: "1" });
      // Verify #[ignore] test was NOT stored in results.sqlite as passing
      const graph26 = JSON.parse(
        NodeFS.readFileSync(NodePath.join(c26, ".sfci/graph.json"), "utf-8"),
      );
      const ignoredRec = (graph26.tests ?? []).find(
        (t: { id?: string; skipped?: boolean }) => t.id === "child_crate::lib::tests::deferred",
      );
      // Break other() -> runs_cli_and_other MUST still be caught even with SFCI_DISABLE_STRACE=1!
      NodeFS.writeFileSync(
        NodePath.join(c26, "src/lib.rs"),
        NodeFS.readFileSync(NodePath.join(c26, "src/lib.rs"), "utf-8").replace(
          "pub fn other() -> i32 { 10 }",
          "pub fn other() -> i32 { 99 }",
        ),
      );
      const gt26 = runGroundTruthCargo(c26);
      const sel26 = runAction(c26, "select", { SFCI_DISABLE_STRACE: "1" });
      const ok26 =
        rec26.exitCode === 0 &&
        ignoredRec?.skipped === true &&
        gt26.exitCode !== 0 &&
        sel26.exitCode !== 0 &&
        parseCargoFailed(`${sel26.stdout}\n${sel26.stderr}`).includes("runs_cli_and_other");
      if (ok26) {
        passed++;
        process.stdout.write(`PASS 26_ignore_not_cached_and_child_profraw_isolated (fail=true)\n`);
      } else {
        misses++;
        process.stderr.write(
          `FAIL 26_ignore_not_cached_and_child_profraw_isolated: ignoredRec=${JSON.stringify(ignoredRec)} gt=${gt26.exitCode} sel=${sel26.exitCode}\n${sel26.stdout}\n`,
        );
      }

      // Case 27: Rust static AtomicUsize in src/lib.rs fails closed (stateless: false) so
      // result-cache binds full test file hash and catches failing sibling under RUST_TEST_THREADS=1,
      // AND structural bypass catches newly added failing #[test] in tests/state.rs
      extraTotal++;
      const c27 = NodePath.join(advRoot, "c27_static_atomic_cache");
      write(
        c27,
        "Cargo.toml",
        `[package]\nname = "rs_state"\nversion = "0.1.0"\nedition = "2021"\n`,
      );
      write(
        c27,
        "src/lib.rs",
        [
          "use std::sync::atomic::{AtomicUsize, Ordering};",
          "static S: AtomicUsize = AtomicUsize::new(0);",
          "pub fn put(v: usize) { S.store(v, Ordering::SeqCst); }",
          "pub fn get() -> usize { S.load(Ordering::SeqCst) }",
          "",
        ].join("\n"),
      );
      const stateTestV0 = [
        "#[test] fn a() { rs_state::put(0); assert_eq!(rs_state::get(), 0); }",
        "#[test] fn b() { assert_eq!(rs_state::get(), 0); }",
        "",
      ].join("\n");
      write(c27, "tests/state.rs", stateTestV0);
      write(c27, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c27, stdio: "ignore" });
      execFileSync("git", ["init", "-q"], { cwd: c27 });
      execFileSync("git", ["config", "user.email", "gauntlet@sfci.local"], { cwd: c27 });
      execFileSync("git", ["config", "user.name", "sfci"], { cwd: c27 });
      execFileSync("git", ["add", "."], { cwd: c27 });
      execFileSync("git", ["commit", "-q", "-m", "baseline"], { cwd: c27 });

      const env27 = { RUST_TEST_THREADS: "1" };
      const rec27 = runAction(c27, "record", env27);
      // 27a: Edit sibling test a -> breaks b under RUST_TEST_THREADS=1 with result-cache ENABLED
      write(
        c27,
        "tests/state.rs",
        [
          "#[test] fn a() { rs_state::put(1); assert_eq!(rs_state::get(), 1); }",
          "#[test] fn b() { assert_eq!(rs_state::get(), 0); }",
          "",
        ].join("\n"),
      );
      const gt27a = runGroundTruthCargo(c27, env27);
      const sel27a = runAction(c27, "select", env27);
      const sel27aFailed = parseCargoFailed(`${sel27a.stdout}\n${sel27a.stderr}`);
      // 27b: Restore and append a brand-new failing #[test] fn c() -> must execute and fail (0 cache hits)
      write(
        c27,
        "tests/state.rs",
        `${stateTestV0}#[test] fn c() { assert_eq!(rs_state::get(), 999); }\n`,
      );
      const gt27b = runGroundTruthCargo(c27, env27);
      const sel27b = runAction(c27, "select", env27);
      const sel27bFailed = parseCargoFailed(`${sel27b.stdout}\n${sel27b.stderr}`);
      const ok27 =
        rec27.exitCode === 0 &&
        gt27a.exitCode !== 0 &&
        sel27a.exitCode !== 0 &&
        sel27aFailed.includes("b") &&
        sel27a.outputs["cache-hit-tests"] === "0" &&
        gt27b.exitCode !== 0 &&
        sel27b.exitCode !== 0 &&
        sel27bFailed.includes("c") &&
        sel27b.outputs["cache-hit-tests"] === "0";
      if (ok27) {
        passed++;
        process.stdout.write(
          `PASS 27_rust_static_atomic_cache_sibling_and_new_test_caught (fail=true)\n`,
        );
      } else {
        misses++;
        process.stderr.write(
          `FAIL 27_rust_static_atomic_cache_sibling_and_new_test_caught: a=(gt=${gt27a.exitCode},sel=${sel27a.exitCode},out=${JSON.stringify(sel27a.outputs)}) b=(gt=${gt27b.exitCode},sel=${sel27b.exitCode},out=${JSON.stringify(sel27b.outputs)})\n${sel27a.stdout}\n${sel27b.stdout}\n`,
        );
      }

      // Case 28: Rust non-stateless source edit (`put(v)` `v*0 -> v`) propagates sibling edges
      // bidirectionally so `b()` runs and fails (both direct edit with cache off/on AND revert-cycle
      // with result cache on under RUST_TEST_THREADS=1).
      extraTotal++;
      const c28 = NodePath.join(advRoot, "c28_sibling_prop");
      write(
        c28,
        "Cargo.toml",
        `[package]\nname = "rs_prop"\nversion = "0.1.0"\nedition = "2021"\n`,
      );
      const lib28V0 = [
        "use std::sync::atomic::{AtomicUsize, Ordering};",
        "static S: AtomicUsize = AtomicUsize::new(0);",
        "pub fn put(v: usize) { S.store(v * 0, Ordering::SeqCst); }",
        "pub fn get() -> usize { S.load(Ordering::SeqCst) }",
        "",
      ].join("\n");
      const test28V0 = [
        "#[test] fn a() { rs_prop::put(1); }",
        "#[test] fn b() { assert_eq!(rs_prop::get(), 0); }",
        "",
      ].join("\n");
      write(c28, "src/lib.rs", lib28V0);
      write(c28, "tests/t.rs", test28V0);
      write(c28, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c28, stdio: "ignore" });
      git(c28, ["init", "-q"]);
      git(c28, ["config", "user.email", "gauntlet@sfci.local"]);
      git(c28, ["config", "user.name", "sfci"]);
      git(c28, ["add", "."]);
      git(c28, ["commit", "-q", "-m", "v0"]);

      const env28 = { RUST_TEST_THREADS: "1" };
      const rec28V0 = runAction(c28, "record", env28);
      // 28a: Direct source edit `v * 0` -> `v` (cache off AND cache on)
      write(c28, "src/lib.rs", lib28V0.replace("v * 0", "v"));
      const gt28a = runGroundTruthCargo(c28, env28);
      const sel28aOff = runAction(c28, "select", {
        ...env28,
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      const sel28aOn = runAction(c28, "select", env28);
      const sel28aOffFailed = parseCargoFailed(`${sel28aOff.stdout}\n${sel28aOff.stderr}`);
      const sel28aOnFailed = parseCargoFailed(`${sel28aOn.stdout}\n${sel28aOn.stderr}`);

      // 28b: Revert-cycle with result cache ON:
      // commit v1 (put stores v, a calls put(0) -> passes, seeds result cache),
      // commit v2 (put stores v*0, a calls put(1) -> passes, updates graph),
      // revert ONLY src/lib.rs back to v1 (put stores v) while keeping tests/t.rs at v2 (put(1))!
      write(c28, "src/lib.rs", lib28V0.replace("v * 0", "v"));
      write(c28, "tests/t.rs", test28V0.replace("put(1)", "put(0)"));
      git(c28, ["add", "-A"]);
      git(c28, ["commit", "-q", "-m", "v1"]);
      const rec28V1 = runAction(c28, "record", env28);
      write(c28, "src/lib.rs", lib28V0);
      write(c28, "tests/t.rs", test28V0);
      git(c28, ["add", "-A"]);
      git(c28, ["commit", "-q", "-m", "v2"]);
      const rec28V2 = runAction(c28, "record", env28);
      write(c28, "src/lib.rs", lib28V0.replace("v * 0", "v"));
      const gt28b = runGroundTruthCargo(c28, env28);
      const sel28bOn = runAction(c28, "select", env28);
      const sel28bOnFailed = parseCargoFailed(`${sel28bOn.stdout}\n${sel28bOn.stderr}`);

      const ok28 =
        rec28V0.exitCode === 0 &&
        gt28a.exitCode !== 0 &&
        sel28aOff.exitCode !== 0 &&
        sel28aOffFailed.includes("b") &&
        sel28aOn.exitCode !== 0 &&
        sel28aOnFailed.includes("b") &&
        rec28V1.exitCode === 0 &&
        rec28V2.exitCode === 0 &&
        gt28b.exitCode !== 0 &&
        sel28bOn.exitCode !== 0 &&
        sel28bOnFailed.includes("b");
      if (ok28) {
        passed++;
        process.stdout.write(
          `PASS 28_rust_non_stateless_sibling_propagation_direct_and_revert (fail=true)\n`,
        );
      } else {
        misses++;
        process.stderr.write(
          `FAIL 28_rust_non_stateless_sibling_propagation_direct_and_revert: a=(gt=${gt28a.exitCode},off=${sel28aOff.exitCode}/${JSON.stringify(sel28aOffFailed)},on=${sel28aOn.exitCode}/${JSON.stringify(sel28aOnFailed)}) b=(rec1=${rec28V1.exitCode},rec2=${rec28V2.exitCode},gt=${gt28b.exitCode},on=${sel28bOn.exitCode}/${JSON.stringify(sel28bOnFailed)})\n`,
        );
      }

      // Case 29: External dependency crate called by full path (`colored::control::set_override`)
      // WITHOUT `use` fails closed in BOTH `src/lib.rs` (non-stateless + sibling propagation) AND
      // directly inside `tests/t.rs` (bails out of testFileBodies) under RUST_TEST_THREADS=1.
      extraTotal++;
      const extColored = NodePath.join(advRoot, "ext_colored");
      write(
        extColored,
        "Cargo.toml",
        `[package]\nname = "colored"\nversion = "0.1.0"\nedition = "2021"\n`,
      );
      write(
        extColored,
        "src/lib.rs",
        [
          "pub mod control {",
          "    use std::sync::atomic::{AtomicBool, Ordering};",
          "    static OVERRIDE: AtomicBool = AtomicBool::new(false);",
          "    pub fn set_override(v: bool) { OVERRIDE.store(v, Ordering::SeqCst); }",
          "    pub fn should_colorize() -> bool { OVERRIDE.load(Ordering::SeqCst) }",
          "    pub fn swap(v: bool) -> i32 {",
          "        OVERRIDE.store(v, Ordering::SeqCst);",
          "        if OVERRIDE.load(Ordering::SeqCst) { 0 } else { 1 }",
          "    }",
          "    pub fn peek() -> i32 {",
          "        if OVERRIDE.load(Ordering::SeqCst) { 1 } else { 0 }",
          "    }",
          "    pub fn assert_not_colorized() {",
          '        assert!(!OVERRIDE.load(Ordering::SeqCst), "colored override leaked");',
          "    }",
          "}",
          "",
        ].join("\n"),
      );

      // 29a: Full-path external crate call inside src/lib.rs (no `use`)
      const c29Lib = NodePath.join(advRoot, "c29_ext_lib");
      write(
        c29Lib,
        "Cargo.toml",
        [
          "[package]",
          'name = "rs_ext_lib"',
          'version = "0.1.0"',
          'edition = "2021"',
          "[dependencies]",
          `colored = { path = ${JSON.stringify(extColored)} }`,
          "",
        ].join("\n"),
      );
      const lib29aV0 = [
        "pub fn put(v: bool) { colored::control::set_override(v && false); }",
        "pub fn get() -> bool { colored::control::should_colorize() }",
        "",
      ].join("\n");
      write(c29Lib, "src/lib.rs", lib29aV0);
      write(
        c29Lib,
        "tests/t.rs",
        "#[test] fn a() { rs_ext_lib::put(true); }\n#[test] fn b() { assert!(!rs_ext_lib::get()); }\n",
      );
      write(c29Lib, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c29Lib, stdio: "ignore" });
      git(c29Lib, ["init", "-q"]);
      git(c29Lib, ["config", "user.email", "gauntlet@sfci.local"]);
      git(c29Lib, ["config", "user.name", "sfci"]);
      git(c29Lib, ["add", "."]);
      git(c29Lib, ["commit", "-q", "-m", "v0"]);
      const rec29a = runAction(c29Lib, "record", env28);
      write(c29Lib, "src/lib.rs", lib29aV0.replace("v && false", "v"));
      const gt29a = runGroundTruthCargo(c29Lib, env28);
      const sel29aOff = runAction(c29Lib, "select", {
        ...env28,
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      const sel29aOn = runAction(c29Lib, "select", env28);
      const sel29aFailed = parseCargoFailed(`${sel29aOn.stdout}\n${sel29aOn.stderr}`);

      // 29b: Full-path external crate call directly inside tests/t.rs (no `use`)
      const c29Test = NodePath.join(advRoot, "c29_ext_test");
      write(
        c29Test,
        "Cargo.toml",
        [
          "[package]",
          'name = "rs_ext_test"',
          'version = "0.1.0"',
          'edition = "2021"',
          "[dependencies]",
          `colored = { path = ${JSON.stringify(extColored)} }`,
          "",
        ].join("\n"),
      );
      write(c29Test, "src/lib.rs", "pub fn noop() -> bool { false }\n");
      const test29bV0 = [
        "#[test] fn a() { colored::control::set_override(rs_ext_test::noop()); }",
        "#[test] fn b() { assert!(!colored::control::should_colorize()); }",
        "",
      ].join("\n");
      write(c29Test, "tests/t.rs", test29bV0);
      write(c29Test, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c29Test, stdio: "ignore" });
      git(c29Test, ["init", "-q"]);
      git(c29Test, ["config", "user.email", "gauntlet@sfci.local"]);
      git(c29Test, ["config", "user.name", "sfci"]);
      git(c29Test, ["add", "."]);
      git(c29Test, ["commit", "-q", "-m", "v0"]);
      const rec29b = runAction(c29Test, "record", env28);
      write(
        c29Test,
        "tests/t.rs",
        test29bV0.replace("rs_ext_test::noop()", "true"),
      );
      const gt29b = runGroundTruthCargo(c29Test, env28);
      const sel29bOff = runAction(c29Test, "select", {
        ...env28,
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      const sel29bOn = runAction(c29Test, "select", env28);
      const sel29bFailed = parseCargoFailed(`${sel29bOn.stdout}\n${sel29bOn.stderr}`);

      const ok29 =
        rec29a.exitCode === 0 &&
        gt29a.exitCode !== 0 &&
        sel29aOff.exitCode !== 0 &&
        sel29aOn.exitCode !== 0 &&
        sel29aFailed.includes("b") &&
        rec29b.exitCode === 0 &&
        gt29b.exitCode !== 0 &&
        sel29bOff.exitCode !== 0 &&
        sel29bOn.exitCode !== 0 &&
        sel29bFailed.includes("b");
      if (ok29) {
        passed++;
        process.stdout.write(
          `PASS 29_rust_external_crate_full_path_lib_and_test_caught (fail=true)\n`,
        );
      } else {
        misses++;
        process.stderr.write(
          `FAIL 29_rust_external_crate_full_path_lib_and_test_caught: lib=(rec=${rec29a.exitCode},gt=${gt29a.exitCode},off=${sel29aOff.exitCode},on=${sel29aOn.exitCode},failed=${JSON.stringify(sel29aFailed)}) test=(rec=${rec29b.exitCode},gt=${gt29b.exitCode},off=${sel29bOff.exitCode},on=${sel29bOn.exitCode},failed=${JSON.stringify(sel29bFailed)})\n`,
        );
      }

      // Case 30: 3-step incremental record probe.
      // v0 pure module; commit v1 makes get() call ext crate function (records b only -> merged
      // graph must re-propagate sibling edges across full merged graph); commit v2 makes put()
      // set the override. Editing put() must select b and exit 101 (cache off AND on).
      extraTotal++;
      const c30 = NodePath.join(advRoot, "c30_incremental_sibling");
      write(
        c30,
        "Cargo.toml",
        [
          "[package]",
          'name = "rs_ext_inc"',
          'version = "0.1.0"',
          'edition = "2021"',
          "[dependencies]",
          `colored = { path = ${JSON.stringify(extColored)} }`,
          "",
        ].join("\n"),
      );
      const lib30V0 = [
        "pub fn put(v: bool) { let _ = v; }",
        "pub fn get() -> bool { false }",
        "",
      ].join("\n");
      const lib30V1 = [
        "pub fn put(v: bool) { let _ = v; }",
        "pub fn get() -> bool { colored::control::should_colorize() }",
        "",
      ].join("\n");
      const lib30V2 = [
        "pub fn put(v: bool) { colored::control::set_override(v); }",
        "pub fn get() -> bool { colored::control::should_colorize() }",
        "",
      ].join("\n");
      write(c30, "src/lib.rs", lib30V0);
      write(
        c30,
        "tests/t.rs",
        "#[test] fn a() { rs_ext_inc::put(true); }\n#[test] fn b() { assert!(!rs_ext_inc::get()); }\n",
      );
      write(c30, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c30, stdio: "ignore" });
      git(c30, ["init", "-q"]);
      git(c30, ["config", "user.email", "gauntlet@sfci.local"]);
      git(c30, ["config", "user.name", "sfci"]);
      git(c30, ["add", "."]);
      git(c30, ["commit", "-q", "-m", "v0"]);
      const rec30V0 = runAction(c30, "record", env28);
      write(c30, "src/lib.rs", lib30V1);
      git(c30, ["add", "-A"]);
      git(c30, ["commit", "-q", "-m", "v1"]);
      const rec30V1 = runAction(c30, "record", env28);
      write(c30, "src/lib.rs", lib30V2);
      git(c30, ["add", "-A"]);
      git(c30, ["commit", "-q", "-m", "v2"]);
      const gt30 = runGroundTruthCargo(c30, env28);
      NodeFS.rmSync(NodePath.join(c30, ".sfci/results.sqlite"), { force: true });
      const sel30Off = runAction(c30, "select", {
        ...env28,
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.rmSync(NodePath.join(c30, ".sfci/results.sqlite"), { force: true });
      const sel30On = runAction(c30, "select", env28);
      const sel30OffFailed = parseCargoFailed(`${sel30Off.stdout}\n${sel30Off.stderr}`);
      const sel30OnFailed = parseCargoFailed(`${sel30On.stdout}\n${sel30On.stderr}`);
      const ok30 =
        rec30V0.exitCode === 0 &&
        rec30V1.exitCode === 0 &&
        rec30V1.outputs["run-all"] === "false" &&
        gt30.exitCode !== 0 &&
        sel30Off.exitCode !== 0 &&
        sel30OffFailed.includes("b") &&
        sel30On.exitCode !== 0 &&
        sel30OnFailed.includes("b");
      if (ok30) {
        passed++;
        process.stdout.write(
          `PASS 30_rust_incremental_record_repropagates_siblings (fail=true, off=${sel30Off.exitCode}, on=${sel30On.exitCode})\n`,
        );
      } else {
        misses++;
        process.stderr.write(
          `FAIL 30_rust_incremental_record_repropagates_siblings: v0=${rec30V0.exitCode},v1=${rec30V1.exitCode}/runAll=${rec30V1.outputs["run-all"]},gt=${gt30.exitCode},off=${sel30Off.exitCode}/${JSON.stringify(sel30OffFailed)},on=${sel30On.exitCode}/${JSON.stringify(sel30OnFailed)}\n`,
        );
      }

      // Case 31: Comparison before leading `::` in src/lib.rs (`2 > ::colored::...`) must fail
      // closed, propagate sibling edges, and catch b when put() changes.
      extraTotal++;
      const c31 = NodePath.join(advRoot, "c31_cmp_lib");
      write(
        c31,
        "Cargo.toml",
        [
          "[package]",
          'name = "rs_ext_cmp"',
          'version = "0.1.0"',
          'edition = "2021"',
          "[dependencies]",
          `colored = { path = ${JSON.stringify(extColored)} }`,
          "",
        ].join("\n"),
      );
      const lib31V0 = [
        "pub fn put(v: bool) { let _ = 2 > ::colored::control::swap(v && false); }",
        "pub fn get() -> bool { 1 > ::colored::control::peek() }",
        "",
      ].join("\n");
      write(c31, "src/lib.rs", lib31V0);
      write(
        c31,
        "tests/t.rs",
        "#[test] fn a() { rs_ext_cmp::put(true); }\n#[test] fn b() { assert!(rs_ext_cmp::get()); }\n",
      );
      write(c31, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c31, stdio: "ignore" });
      git(c31, ["init", "-q"]);
      git(c31, ["config", "user.email", "gauntlet@sfci.local"]);
      git(c31, ["config", "user.name", "sfci"]);
      git(c31, ["add", "."]);
      git(c31, ["commit", "-q", "-m", "v0"]);
      const rec31 = runAction(c31, "record", env28);
      write(c31, "src/lib.rs", lib31V0.replace("v && false", "v"));
      const gt31 = runGroundTruthCargo(c31, env28);
      NodeFS.rmSync(NodePath.join(c31, ".sfci/results.sqlite"), { force: true });
      const sel31Off = runAction(c31, "select", {
        ...env28,
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.rmSync(NodePath.join(c31, ".sfci/results.sqlite"), { force: true });
      const sel31On = runAction(c31, "select", env28);
      const sel31OffFailed = parseCargoFailed(`${sel31Off.stdout}\n${sel31Off.stderr}`);
      const sel31OnFailed = parseCargoFailed(`${sel31On.stdout}\n${sel31On.stderr}`);
      const ok31 =
        rec31.exitCode === 0 &&
        gt31.exitCode !== 0 &&
        sel31Off.exitCode !== 0 &&
        sel31OffFailed.includes("b") &&
        sel31On.exitCode !== 0 &&
        sel31OnFailed.includes("b");
      if (ok31) {
        passed++;
        process.stdout.write(
          `PASS 31_rust_comparison_before_leading_colon_lib_caught (fail=true)\n`,
        );
      } else {
        misses++;
        process.stderr.write(
          `FAIL 31_rust_comparison_before_leading_colon_lib_caught: rec=${rec31.exitCode},gt=${gt31.exitCode},off=${sel31Off.exitCode}/${JSON.stringify(sel31OffFailed)},on=${sel31On.exitCode}/${JSON.stringify(sel31OnFailed)}\n`,
        );
      }

      // Case 32: Comparison before leading `::` directly in tests/t.rs must bail out of test-body
      // isolation and catch b when sibling test a changes the external state.
      extraTotal++;
      const c32 = NodePath.join(advRoot, "c32_cmp_test");
      write(
        c32,
        "Cargo.toml",
        [
          "[package]",
          'name = "rs_ext_cmp_test"',
          'version = "0.1.0"',
          'edition = "2021"',
          "[dependencies]",
          `colored = { path = ${JSON.stringify(extColored)} }`,
          "",
        ].join("\n"),
      );
      write(c32, "src/lib.rs", "pub fn noop() -> bool { false }\n");
      const test32V0 = [
        "#[test] fn a() { let _ = 1 > ::colored::control::swap(false); }",
        "#[test] fn b() { assert!(1 > ::colored::control::peek()); }",
        "",
      ].join("\n");
      write(c32, "tests/t.rs", test32V0);
      write(c32, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c32, stdio: "ignore" });
      git(c32, ["init", "-q"]);
      git(c32, ["config", "user.email", "gauntlet@sfci.local"]);
      git(c32, ["config", "user.name", "sfci"]);
      git(c32, ["add", "."]);
      git(c32, ["commit", "-q", "-m", "v0"]);
      const rec32 = runAction(c32, "record", env28);
      write(c32, "tests/t.rs", test32V0.replace("swap(false)", "swap(true)"));
      const gt32 = runGroundTruthCargo(c32, env28);
      NodeFS.rmSync(NodePath.join(c32, ".sfci/results.sqlite"), { force: true });
      const sel32Off = runAction(c32, "select", {
        ...env28,
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.rmSync(NodePath.join(c32, ".sfci/results.sqlite"), { force: true });
      const sel32On = runAction(c32, "select", env28);
      const sel32OffFailed = parseCargoFailed(`${sel32Off.stdout}\n${sel32Off.stderr}`);
      const sel32OnFailed = parseCargoFailed(`${sel32On.stdout}\n${sel32On.stderr}`);
      const ok32 =
        rec32.exitCode === 0 &&
        gt32.exitCode !== 0 &&
        sel32Off.exitCode !== 0 &&
        sel32OffFailed.includes("b") &&
        sel32On.exitCode !== 0 &&
        sel32OnFailed.includes("b");
      if (ok32) {
        passed++;
        process.stdout.write(
          `PASS 32_rust_comparison_before_leading_colon_test_caught (fail=true)\n`,
        );
      } else {
        misses++;
        process.stderr.write(
          `FAIL 32_rust_comparison_before_leading_colon_test_caught: rec=${rec32.exitCode},gt=${gt32.exitCode},off=${sel32Off.exitCode}/${JSON.stringify(sel32OffFailed)},on=${sel32On.exitCode}/${JSON.stringify(sel32OnFailed)}\n`,
        );
      }

      // Case 33: Attribute before leading `::` (`#[allow(...)] ::colored::...`) in tests/t.rs must
      // bail out of test-body isolation and catch b when sibling test a changes external state.
      extraTotal++;
      const c33 = NodePath.join(advRoot, "c33_attr_test");
      write(
        c33,
        "Cargo.toml",
        [
          "[package]",
          'name = "rs_ext_attr_test"',
          'version = "0.1.0"',
          'edition = "2021"',
          "[dependencies]",
          `colored = { path = ${JSON.stringify(extColored)} }`,
          "",
        ].join("\n"),
      );
      write(c33, "src/lib.rs", "pub fn noop() -> bool { false }\n");
      const test33V0 = [
        "#[test] fn a() { #[allow(unused_must_use)] ::colored::control::set_override(false); }",
        "#[test] fn b() { #[allow(unused_must_use)] ::colored::control::assert_not_colorized(); }",
        "",
      ].join("\n");
      write(c33, "tests/t.rs", test33V0);
      write(c33, ".gitignore", "target/\n.sfci/\n");
      execFileSync("cargo", ["generate-lockfile"], { cwd: c33, stdio: "ignore" });
      git(c33, ["init", "-q"]);
      git(c33, ["config", "user.email", "gauntlet@sfci.local"]);
      git(c33, ["config", "user.name", "sfci"]);
      git(c33, ["add", "."]);
      git(c33, ["commit", "-q", "-m", "v0"]);
      const rec33 = runAction(c33, "record", env28);
      write(c33, "tests/t.rs", test33V0.replace("set_override(false)", "set_override(true)"));
      const gt33 = runGroundTruthCargo(c33, env28);
      NodeFS.rmSync(NodePath.join(c33, ".sfci/results.sqlite"), { force: true });
      const sel33Off = runAction(c33, "select", {
        ...env28,
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.rmSync(NodePath.join(c33, ".sfci/results.sqlite"), { force: true });
      const sel33On = runAction(c33, "select", env28);
      const sel33OffFailed = parseCargoFailed(`${sel33Off.stdout}\n${sel33Off.stderr}`);
      const sel33OnFailed = parseCargoFailed(`${sel33On.stdout}\n${sel33On.stderr}`);
      const ok33 =
        rec33.exitCode === 0 &&
        gt33.exitCode !== 0 &&
        sel33Off.exitCode !== 0 &&
        sel33OffFailed.includes("b") &&
        sel33On.exitCode !== 0 &&
        sel33OnFailed.includes("b");
      if (ok33) {
        passed++;
        process.stdout.write(
          `PASS 33_rust_attribute_before_leading_colon_test_caught (fail=true)\n`,
        );
      } else {
        misses++;
        process.stderr.write(
          `FAIL 33_rust_attribute_before_leading_colon_test_caught: rec=${rec33.exitCode},gt=${gt33.exitCode},off=${sel33Off.exitCode}/${JSON.stringify(sel33OffFailed)},on=${sel33On.exitCode}/${JSON.stringify(sel33OnFailed)}\n`,
        );
      }
    } finally {
      NodeFS.rmSync(advRoot, { recursive: true, force: true });
    }

    const total = cases.length + 1 + extraTotal;
    process.stdout.write(
      `\nRust Gauntlet Summary: ${passed}/${total} passed, ${misses} misses, ${vacuous} vacuous, ${precisionFailures} precision failures.\n`,
    );
    if (misses > 0 || vacuous > 0 || precisionFailures > 0 || passed !== total) {
      process.exitCode = 1;
    }
  } finally {
    NodeFS.rmSync(tmpRoot, { recursive: true, force: true });
    NodeFS.rmSync(zeroRoot, { recursive: true, force: true });
  }
}

main();
