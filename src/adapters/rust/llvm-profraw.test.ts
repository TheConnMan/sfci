import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as NodeCrypto from "node:crypto";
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

    // Generic Rust v0 instantiation `I <path> <generic-args> E` must attribute to `apply`, NOT `helper`
    const genSym = extractRustSymbolSegments("_RINvCs1234_7mycrate5applyFNvB2_6helperE");
    assert.deepEqual(genSym.segments, ["mycrate", "apply"]);
    assert.ok(!genSym.segments.includes("helper"));

    // Rust stateless & test-body fail-closed checks on static, Atomic*, locks, unsafe, and std IO/state
    assert.equal(
      (await hasher.hashSource("src/pure.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"))
        .stateless,
      true,
    );
    for (const [label, src] of [
      [
        "static_atomic",
        "use std::sync::atomic::{AtomicUsize, Ordering};\nstatic S: AtomicUsize = AtomicUsize::new(0);\npub fn get() -> usize { S.load(Ordering::SeqCst) }\n",
      ],
      ["unsafe_block", "pub fn f() { unsafe {} }\n"],
      ["thread_local", "thread_local! { static X: usize = 0; }\n"],
      [
        "once_lock",
        "use std::sync::OnceLock;\npub fn f() -> &'static OnceLock<usize> { todo!() }\n",
      ],
      ["lazy_lock", "use std::sync::LazyLock;\npub fn f() { let _ = LazyLock::new(|| 1); }\n"],
      ["mutex", "use std::sync::Mutex;\npub fn f() { let _ = Mutex::new(1); }\n"],
      ["rwlock", "use std::sync::RwLock;\npub fn f() { let _ = RwLock::new(1); }\n"],
      ["std_env", 'pub fn f() { let _ = std::env::var("X"); }\n'],
      ["std_time", "pub fn f() { let _ = std::time::SystemTime::now(); }\n"],
      ["external_crate", "use rand::Rng;\npub fn f() {}\n"],
    ] as const) {
      assert.equal(
        (await hasher.hashSource(`src/${label}.rs`, src)).stateless,
        false,
        `expected ${label} to be stateless: false`,
      );
    }
    assert.equal(
      await hasher.hashTestFile(
        "tests/env_mut.rs",
        '#[test] fn a() { std::env::set_var("K", "1"); }\n#[test] fn b() { assert_eq!(std::env::var("K").unwrap(), "1"); }\n',
      ),
      undefined,
    );
  });

  it("parses synthetic LLVM raw profile v9 (112-byte header) cleanly", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-profraw-v9-"));
    try {
      const nameStr = "_RNvCs1234_7mycrate3foo";
      const nameBuf = Buffer.from(nameStr, "utf-8");
      const nameRef = NodeCrypto.createHash("md5").update(nameBuf).digest().readBigUInt64LE(0);

      // Build minimal valid v9 .profraw: 112-byte header + 64-byte Data + 8-byte Counter + Names
      const namesPayload = Buffer.concat([Buffer.from([nameBuf.length, 0]), nameBuf]);
      const buf = Buffer.alloc(112 + 64 + 8 + namesPayload.length);
      buf.writeBigUInt64LE(0xff6c70726f667281n, 0); // Magic
      buf.writeBigUInt64LE(9n, 8); // Version 9
      buf.writeBigUInt64LE(0n, 16); // BinaryIdsSize
      buf.writeBigUInt64LE(1n, 24); // NumData
      buf.writeBigUInt64LE(0n, 32); // PaddingBeforeCounters
      buf.writeBigUInt64LE(1n, 40); // NumCounters
      buf.writeBigUInt64LE(0n, 48); // PaddingAfterCounters
      buf.writeBigUInt64LE(0n, 56); // NumBitmapBytes
      buf.writeBigUInt64LE(0n, 64); // PaddingAfterBitmapBytes
      buf.writeBigUInt64LE(BigInt(namesPayload.length), 72); // NamesSize
      buf.writeBigInt64LE(0n, 80); // CountersDelta
      // Data record at offset 112 (64 bytes, NumCounters at +48)
      buf.writeBigUInt64LE(nameRef, 112);
      buf.writeBigInt64LE(0n, 112 + 16); // CounterPtr
      buf.writeUInt32LE(1, 112 + 48); // NumCounters = 1
      // Counter[0] at offset 176
      buf.writeBigUInt64LE(5n, 176);
      // Names at offset 184
      namesPayload.copy(buf, 184);

      const v9Path = NodePath.join(dir, "v9.profraw");
      NodeFS.writeFileSync(v9Path, buf);
      const res = parseExecutedRustFunctions(v9Path, {
        filesByNameRef: new Map([[nameRef, ["src/lib.rs"]]]),
      });
      assert.ok(res && res.length === 1);
      assert.equal(res[0]?.mangledName, nameStr);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});
