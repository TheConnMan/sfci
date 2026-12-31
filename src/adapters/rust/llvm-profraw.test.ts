import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import {
  extractRustSymbolSegments,
  loadBinaryCoverageIndex,
  mapExecutedFunctionsToEdges,
  parseExecutedRustFunctions,
} from "./llvm-profraw.ts";
import { RustAstHasher } from "./rust-hasher.ts";

describe("Rust LLVM -C instrument-coverage pure-TS reader", () => {
  it("parses ELF __llvm_covmap/__llvm_covfun and .profraw to isolate per-test executed functions", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-profraw-test-"));
    try {
      const mathPath = NodePath.join(dir, "math_mod.rs");
      const libPath = NodePath.join(dir, "lib.rs");
      const binPath = NodePath.join(dir, "unit_bin");
      const profAdd = NodePath.join(dir, "add.profraw");
      const profMul = NodePath.join(dir, "mul.profraw");

      const mathSrc = [
        "pub fn add(a: i32, b: i32) -> i32 { a + b }",
        "pub fn mul(a: i32, b: i32) -> i32 { a * b }",
      ].join("\n");
      const libSrc = [
        "mod math_mod;",
        "#[test] fn test_add() { assert_eq!(math_mod::add(2, 3), 5); }",
        "#[test] fn test_mul() { assert_eq!(math_mod::mul(2, 3), 6); }",
      ].join("\n");
      NodeFS.writeFileSync(mathPath, mathSrc, "utf-8");
      NodeFS.writeFileSync(libPath, libSrc, "utf-8");

      const compile = spawnSync(
        "rustc",
        ["--test", "-C", "instrument-coverage", libPath, "-o", binPath],
        { cwd: dir, encoding: "utf-8" },
      );
      assert.equal(compile.status, 0, compile.stderr);

      const index = loadBinaryCoverageIndex(binPath, dir);
      assert.ok(index, "expected BinaryCoverageIndex from instrumented ELF");

      const runAdd = spawnSync(binPath, ["test_add", "--exact"], {
        cwd: dir,
        env: { ...process.env, LLVM_PROFILE_FILE: profAdd },
        encoding: "utf-8",
      });
      assert.equal(runAdd.status, 0, runAdd.stderr);

      const runMul = spawnSync(binPath, ["test_mul", "--exact"], {
        cwd: dir,
        env: { ...process.env, LLVM_PROFILE_FILE: profMul },
        encoding: "utf-8",
      });
      assert.equal(runMul.status, 0, runMul.stderr);

      const hasher = new RustAstHasher();
      const fileHashes = {
        "math_mod.rs": await hasher.hashSource("math_mod.rs", mathSrc),
        "lib.rs": await hasher.hashSource("lib.rs", libSrc),
      };

      const execAdd = parseExecutedRustFunctions(profAdd, index);
      assert.ok(execAdd && execAdd.length > 0);
      const edgesAdd = mapExecutedFunctionsToEdges(execAdd, fileHashes);
      assert.ok(edgesAdd.functions.has("math_mod.rs::add"), [...edgesAdd.functions].join(", "));
      assert.ok(!edgesAdd.functions.has("math_mod.rs::mul"), [...edgesAdd.functions].join(", "));
      assert.ok(edgesAdd.functions.has("lib.rs::test_add"));
      assert.ok(!edgesAdd.functions.has("lib.rs::test_mul"));

      const execMul = parseExecutedRustFunctions(profMul, index);
      assert.ok(execMul && execMul.length > 0);
      const edgesMul = mapExecutedFunctionsToEdges(execMul, fileHashes);
      assert.ok(edgesMul.functions.has("math_mod.rs::mul"));
      assert.ok(!edgesMul.functions.has("math_mod.rs::add"));
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("extracts Rust v0 and legacy mangled symbol segments and detects const fn in module skeleton", async () => {
    const v0 = extractRustSymbolSegments("_RNvNtCs9iLEuQrSxnw_1t8math_mod3add");
    assert.ok(v0.segments.includes("math_mod") && v0.segments.includes("add"));

    const legacy = extractRustSymbolSegments("_ZN4core4math3add17h0123456789abcdefE");
    assert.deepEqual(legacy.segments, ["core", "math", "add"]);

    const hasher = new RustAstHasher();
    const c1 = await hasher.hashSource("src/lib.rs", "pub const fn magic() -> usize { 4 }\n");
    const c2 = await hasher.hashSource("src/lib.rs", "pub const fn magic() -> usize { 8 }\n");
    assert.notEqual(
      c1.module,
      c2.module,
      "const fn body edits must invalidate module skeleton for compile-time evaluation soundness",
    );

    const t1 = await hasher.hashTestFile(
      "tests/int.rs",
      "fn helper() -> i32 { 1 }\n#[test] fn a() { assert_eq!(helper(), 1); }\n#[test] fn b() { assert_eq!(helper(), 1); }\n",
    );
    const t2 = await hasher.hashTestFile(
      "tests/int.rs",
      "fn helper() -> i32 { 1 }\n#[test] fn a() { assert_eq!(helper(), 2); }\n#[test] fn b() { assert_eq!(helper(), 1); }\n",
    );
    assert.ok(t1 && t2);
    assert.equal(t1.skeleton, t2.skeleton);
    assert.notEqual(t1.bodies["a"], t2.bodies["a"]);
    assert.equal(t1.bodies["b"], t2.bodies["b"]);
  });
});
