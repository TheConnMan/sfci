import assert from "node:assert/strict";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import {
  discoverWorkspaceRustCrateNames,
  extractRustStaticSignals,
  RustAstHasher,
} from "./rust-hasher.ts";

describe("RustAstHasher soundness", () => {
  const hasher = new RustAstHasher();

  it("ignores normal // and nested /* /* */ */ comments but preserves /// and //! doc comments", async () => {
    const base = [
      "pub const K: i32 = 2;",
      "pub fn add(a: i32, b: i32) -> i32 { a + b }",
      "pub fn mul(a: i32, b: i32) -> i32 { a * b }",
    ].join("\n");

    const normalComments = [
      "// regular comment",
      "//// four-slash regular comment",
      "/* nested /* block */ comment */",
      "pub const K: i32 = 2;",
      "pub fn add(a: i32, b: i32) -> i32 { /* inline */ a + b }",
      "pub fn mul(a: i32, b: i32) -> i32 { a * b }",
    ].join("\n");

    const hBase = await hasher.hashSource("src/lib.rs", base);
    const hNorm = await hasher.hashSource("src/lib.rs", normalComments);
    assert.deepEqual(hNorm, hBase);

    const outerDoc = [
      "/// ```",
      "/// assert_eq!(add(1, 2), 3);",
      "/// ```",
      "pub const K: i32 = 2;",
      "pub fn add(a: i32, b: i32) -> i32 { a + b }",
      "pub fn mul(a: i32, b: i32) -> i32 { a * b }",
    ].join("\n");

    const hDoc = await hasher.hashSource("src/lib.rs", outerDoc);
    assert.notEqual(hDoc.module, hBase.module);
    assert.notEqual(hDoc.full, hBase.full);

    const innerDoc = `//! Module doc\n${base}`;
    const hInnerDoc = await hasher.hashSource("src/lib.rs", innerDoc);
    assert.notEqual(hInnerDoc.module, hBase.module);
  });

  it("isolates function body edits from module skeleton and sibling functions", async () => {
    const base = [
      "pub struct Calc;",
      "impl Calc {",
      "  pub fn add(a: i32, b: i32) -> i32 { a + b }",
      "  pub fn mul(a: i32, b: i32) -> i32 { a * b }",
      "}",
    ].join("\n");

    const edited = [
      "pub struct Calc;",
      "impl Calc {",
      "  pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }",
      "  pub fn mul(a: i32, b: i32) -> i32 { a * b }",
      "}",
    ].join("\n");

    const hBase = await hasher.hashSource("src/calc.rs", base);
    const hEdit = await hasher.hashSource("src/calc.rs", edited);
    assert.equal(hEdit.module, hBase.module);
    assert.notEqual(hEdit.full, hBase.full);
    assert.notEqual(hEdit.functions["add"], hBase.functions["add"]);
    assert.notEqual(hEdit.functions["Calc::add"], hBase.functions["Calc::add"]);
    assert.equal(hEdit.functions["mul"], hBase.functions["mul"]);
    assert.equal(hEdit.functions["Calc::mul"], hBase.functions["Calc::mul"]);
  });

  it("captures const, static, derive, cfg, macro_rules!, generics/lifetimes, and unsafe mutations in module skeleton", async () => {
    const base = [
      "#[derive(Debug, Clone)]",
      "pub struct Item<'a> { pub name: &'a str }",
      "pub const FACTOR: i32 = 10;",
      "pub static LIMIT: usize = 5;",
      "macro_rules! double { ($x:expr) => { $x * 2 }; }",
      "pub fn compute<'a>(x: &'a Item<'a>) -> usize { unsafe { LIMIT } + x.name.len() }",
    ].join("\n");

    const hBase = await hasher.hashSource("src/lib.rs", base);

    const constMut = base.replace("FACTOR: i32 = 10", "FACTOR: i32 = 20");
    assert.notEqual((await hasher.hashSource("src/lib.rs", constMut)).module, hBase.module);

    const staticMut = base.replace("LIMIT: usize = 5", "LIMIT: usize = 6");
    assert.notEqual((await hasher.hashSource("src/lib.rs", staticMut)).module, hBase.module);

    const deriveMut = base.replace("#[derive(Debug, Clone)]", "#[derive(Debug, Clone, PartialEq)]");
    assert.notEqual((await hasher.hashSource("src/lib.rs", deriveMut)).module, hBase.module);

    const macroMut = base.replace("$x * 2", "$x * 3");
    assert.notEqual((await hasher.hashSource("src/lib.rs", macroMut)).module, hBase.module);

    const visMut = base.replace("pub fn compute", "fn compute");
    assert.notEqual((await hasher.hashSource("src/lib.rs", visMut)).module, hBase.module);
  });

  it("handles raw strings, byte strings, char literals, and lifetimes cleanly", async () => {
    const code = [
      "pub fn tricky<'a>(s: &'a str) -> (&'a str, char, &'static str) {",
      '  let raw = r#"// not a comment { [ ("#;',
      "  let ch = '\\'';",
      '  let _bytes = b"hello";',
      "  (s, ch, raw)",
      "}",
    ].join("\n");
    const h = await hasher.hashSource("src/tricky.rs", code);
    assert.ok(h.functions["tricky"]);
  });

  it("handles macro_rules! definitions containing fn $ident metavariables", async () => {
    const code = [
      "macro_rules! def_bench {",
      "  ($fname:ident) => (",
      "    pub fn $fname() -> usize { 42 }",
      "  );",
      "}",
      "pub fn helper() -> usize { 1 }",
    ].join("\n");
    const h = await hasher.hashSource("benches/buf.rs", code);
    assert.ok(h.functions["helper"]);
    const mutated = code.replace("42", "99");
    assert.notEqual((await hasher.hashSource("benches/buf.rs", mutated)).module, h.module);
  });

  it("throws on syntax/parse errors so the selector fails open", async () => {
    await assert.rejects(() => hasher.hashSource("src/bad.rs", "pub fn broken( { 1 }"));
    await assert.rejects(() => hasher.hashSource("src/bad.rs", "pub fn unclosed() { let x = 1;"));
    await assert.rejects(() =>
      hasher.hashSource("src/bad.rs", 'pub const S: &str = "unterminated;'),
    );
    await assert.rejects(() =>
      hasher.hashSource("src/bad.rs", "pub fn empty_assign() { let x = ; }"),
    );
  });

  it("extracts include_str!, include_bytes!, env!, and std::env::var static signals", () => {
    const code = [
      'const DATA: &str = include_str!("../data/rates.json");',
      'const BIN: &[u8] = include_bytes!("blob.bin");',
      'pub fn mode() -> String { std::env::var("APP_MODE").unwrap_or_default() }',
      'pub fn ver() -> &\'static str { option_env!("BUILD_VER").unwrap_or("0") }',
    ].join("\n");
    const sig = extractRustStaticSignals("src/lib.rs", code);
    assert.deepEqual(sig.includePaths, ["../data/rates.json", "blob.bin"]);
    assert.deepEqual(sig.envKeys, ["APP_MODE", "BUILD_VER"]);
    assert.equal(sig.hasDynamicEnv, false);
    assert.equal(sig.hasDynamicInclude, false);

    const dynCode = "pub fn all() { let _ = std::env::vars(); }";
    assert.equal(extractRustStaticSignals("src/dyn.rs", dynCode).hasDynamicEnv, true);
  });

  it("enforces strict :: path-root allowlist on both library and test files", async () => {
    const tmp = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-rust-ws-crates-"));
    try {
      NodeFS.writeFileSync(
        NodePath.join(tmp, "Cargo.toml"),
        ["[workspace]", 'members = ["crates/*"]', ""].join("\n"),
      );
      NodeFS.mkdirSync(NodePath.join(tmp, "crates/my-core"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(tmp, "crates/my-core/Cargo.toml"),
        [
          "[package]",
          'name = "my-core"',
          'version = "0.1.0"',
          'edition = "2021"',
          "[dependencies]",
          'colored = "2"',
          "",
        ].join("\n"),
      );
      NodeFS.mkdirSync(NodePath.join(tmp, "crates/my-macros"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(tmp, "crates/my-macros/Cargo.toml"),
        [
          "[package]",
          'name = "my-macros"',
          'version = "0.1.0"',
          "[lib]",
          "proc-macro = true",
          "",
        ].join("\n"),
      );

      const wsCrates = discoverWorkspaceRustCrateNames(tmp);
      assert.equal(wsCrates.has("my_core"), true);
      assert.equal(wsCrates.has("colored"), false);
      assert.equal(wsCrates.has("my_macros"), false);

      const wsHasher = new RustAstHasher(tmp);

      // External crate full paths WITHOUT `use` fail closed in BOTH hashSource and hashTestFile
      for (const [label, src] of [
        ["colored_lib_full_path", "pub fn put(v: bool) { colored::control::set_override(v); }\n"],
        [
          "colored_lib_leading_colon",
          "pub fn put(v: bool) { ::colored::control::set_override(v); }\n",
        ],
        [
          "colored_fn_shadow_attempt",
          "fn colored() {}\npub fn put(v: bool) { colored::control::set_override(v); }\n",
        ],
        [
          "colored_struct_leading_colon_attempt",
          "struct colored;\npub fn put(v: bool) { ::colored::control::set_override(v); }\n",
        ],
        [
          "colored_attr_before_leading_colon",
          "pub fn put(v: bool) { #[allow(unused_must_use)] ::colored::control::set_override(v); }\n",
        ],
        [
          "colored_comparison_before_leading_colon",
          "pub fn put(v: bool) { let _ = 2 > ::colored::control::swap(v && false); }\n",
        ],
        [
          "colored_paren_before_leading_colon",
          "pub fn put(v: bool) { (v)::colored::control::set_override(v); }\n",
        ],
        [
          "colored_whitespace_after_generic_close",
          "pub fn f() { let _ = Vec::<u8> ::colored::control::swap(false); }\n",
        ],
        [
          "use_grouped_std_env",
          'use std::{collections::HashMap, env::var};\npub fn f() { let _ = (HashMap::<i32, i32>::new(), var("X")); }\n',
        ],
        ["core_cell", "pub fn f() { let _ = core::cell::Cell::new(0); }\n"],
        ["alloc_rc", "pub fn f() { let _ = alloc::rc::Rc::new(0); }\n"],
        ["std_io", "pub fn f() { let _ = std::io::stdout(); }\n"],
        ["std_fs", 'pub fn f() { let _ = std::fs::read("a"); }\n'],
        ["std_net", "pub fn f() { let _ = std::net::Ipv4Addr::LOCALHOST; }\n"],
        ["std_process", "pub fn f() { let _ = std::process::id(); }\n"],
        ["std_thread", "pub fn f() { let _ = std::thread::current(); }\n"],
        ["std_ffi", 'pub fn f() { let _ = std::ffi::OsStr::new("a"); }\n'],
        ["std_os", "pub fn f() { let _ = std::os::raw::c_int::MAX; }\n"],
        ["std_path", 'pub fn f() { let _ = std::path::Path::new("a"); }\n'],
        ["std_ptr", "pub fn f() { let _ = std::ptr::null::<u8>(); }\n"],
        ["proc_macro_crate_path", "pub fn f() -> i32 { my_macros::answer!() }\n"],
      ] as const) {
        assert.equal(
          (await wsHasher.hashSource(`src/${label}.rs`, src)).stateless,
          false,
          `expected ${label} to be stateless: false`,
        );
      }

      // Test files MUST pass the same strict path-root allowlist (no isTestFile exemption!)
      assert.equal(
        await wsHasher.hashTestFile(
          "tests/t.rs",
          "#[test] fn a() { colored::control::set_override(true); }\n#[test] fn b() { assert!(!colored::control::SHOULD_COLORIZE.should_colorize()); }\n",
        ),
        undefined,
      );
      assert.equal(
        await wsHasher.hashTestFile(
          "tests/t_lead.rs",
          "#[test] fn a() { ::colored::control::set_override(true); }\n#[test] fn b() { assert_eq!(1, 1); }\n",
        ),
        undefined,
      );
      assert.equal(
        await wsHasher.hashTestFile(
          "tests/t_attr_lead.rs",
          "#[test] fn a() { #[allow(unused_must_use)] ::colored::control::set_override(false); }\n#[test] fn b() { assert_eq!(1, 1); }\n",
        ),
        undefined,
      );
      assert.equal(
        await wsHasher.hashTestFile(
          "tests/t_cmp_lead.rs",
          "#[test] fn a() { assert!(2 > ::colored::control::swap(false)); }\n#[test] fn b() { assert_eq!(1, 1); }\n",
        ),
        undefined,
      );
      assert.equal(
        (
          await wsHasher.hashSource(
            "tests/t.rs",
            "#[test] fn a() { colored::control::set_override(true); }\n",
          )
        ).stateless,
        false,
      );

      // Pure allowed roots: crate/self/super/Self, local types/mods/generics, prelude types,
      // pure std/core/alloc submodules, turbofish, comments/strings, and workspace crates!
      assert.equal(
        (
          await wsHasher.hashSource(
            "src/pure_allowed.rs",
            [
              "// colored::control::set_override(true) in comment is ignored",
              "use std::cmp::Ordering;",
              "use std::collections::{BTreeMap, HashMap};",
              "mod inner { pub fn one() -> i32 { 1 } }",
              "pub enum Mode { Fast, Slow }",
              "pub struct Calc;",
              "impl Calc { pub fn make() -> Self { Self } }",
              "pub fn pure_fn<T: std::default::Default>(s: &str) -> Result<usize, std::num::ParseIntError> {",
              '  let _msg = "colored::control::set_override(true)";',
              "  let _t = T::default();",
              "  let _ord = 1i32.cmp(&2) == Ordering::Less;",
              "  let _m = BTreeMap::<u32, String>::new();",
              "  let _h = HashMap::<usize, bool>::new();",
              "  let _v = Vec::<u8>::new();",
              '  let _o = Option::Some(String::from("ok"));',
              "  let _sz = std::mem::size_of::<u64>() + core::iter::once(1usize).count();",
              "  let _ = (Mode::Fast, Calc::make(), inner::one(), self::inner::one(), u32::MAX);",
              "  let n = s.parse::<usize>()?;",
              "  Result::Ok(n + _sz)",
              "}",
            ].join("\n"),
          )
        ).stateless,
        true,
      );

      // Generic/qualified `>::` continuations stay stateless: true
      assert.equal(
        (
          await wsHasher.hashSource(
            "src/pure_generics.rs",
            [
              "pub trait Tag { fn tag() -> u8; }",
              "pub struct Marker;",
              "impl Tag for Marker { fn tag() -> u8 { 7 } }",
              "pub fn f() -> u8 {",
              "  let _v = Vec::<u8>::new();",
              "  let _nested = Vec::<Vec<u8>>::new();",
              "  let _cmp = 2 > 1;",
              "  <Marker as Tag>::tag()",
              "}",
              "",
            ].join("\n"),
          )
        ).stateless,
        true,
      );

      // Workspace-local crate calls inside tests/ remain body-isolated when pure
      const pureWsTest = await wsHasher.hashTestFile(
        "tests/ws_pure.rs",
        [
          "#[test] fn int_one() { assert_eq!(my_core::alpha(5), 6); }",
          "#[test] fn int_two() { assert_eq!(my_core::beta(5), 10); }",
        ].join("\n"),
      );
      assert.ok(pureWsTest && Object.keys(pureWsTest.bodies).length === 2);
    } finally {
      NodeFS.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
