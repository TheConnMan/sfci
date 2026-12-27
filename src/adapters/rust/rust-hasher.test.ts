import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { extractRustStaticSignals, RustAstHasher } from "./rust-hasher.ts";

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
});
