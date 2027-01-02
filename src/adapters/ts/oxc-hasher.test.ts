import assert from "node:assert/strict";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { OxcAstHasher, utf8ToUtf16Offset, utf16ToUtf8Offset } from "./oxc-hasher.ts";

function makeTempRepo(tsconfig?: Record<string, unknown>): string {
  const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-oxc-test-"));
  if (tsconfig) {
    NodeFS.writeFileSync(NodePath.join(dir, "tsconfig.json"), JSON.stringify(tsconfig, null, 2));
  }
  return dir;
}

describe("OxcAstHasher post-transform JS soundness", () => {
  it("keeps hashes identical on comments and pure type edits", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const a = `
      interface User { id: string; }
      export function greet(u: User): string {
        return "hi " + u.id;
      }
    `;
    const b = `
      // added comment
      interface User { id: string; role?: string; }
      export type Alias = User;
      export function greet(u: Alias): string {
        /* inline */
        return "hi " + u.id;
      }
    `;
    const ha = await hasher.hashSource("src/a.ts", a);
    const hb = await hasher.hashSource("src/a.ts", b);
    assert.deepEqual(ha, hb);
  });

  it("distinguishes optional chaining a?.b?.c from a.b.c", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource(
      "src/opt.ts",
      "export function f(a: { b?: { c?: number } } | null) { return a?.b?.c; }",
    );
    const hb = await hasher.hashSource(
      "src/opt.ts",
      "export function f(a: { b: { c: number } }) { return a.b.c; }",
    );
    assert.notEqual(ha.functions["f"], hb.functions["f"]);
  });

  it("distinguishes export default from named export", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource("src/exp.ts", "export function calc() { return 1; }");
    const hb = await hasher.hashSource(
      "src/exp.ts",
      "export default function calc() { return 1; }",
    );
    assert.notEqual(ha.module, hb.module);
  });

  it("distinguishes let vs const vs var in module skeleton", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource("src/v.ts", "export let count = 1;");
    const hb = await hasher.hashSource("src/v.ts", "export const count = 1;");
    assert.notEqual(ha.module, hb.module);
  });

  it("preserves TemplateElement.value.raw for String.raw and tagged templates", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource(
      "src/raw.ts",
      "export function f() { return String.raw`\\n`; }",
    );
    const hb = await hasher.hashSource(
      "src/raw.ts",
      "export function f() { return String.raw`\\u000a`; }",
    );
    assert.notEqual(ha.functions["f"], hb.functions["f"]);
  });

  it("follows tsconfig.json extends chains", async () => {
    const repo = makeTempRepo();
    NodeFS.writeFileSync(
      NodePath.join(repo, "tsconfig.base.json"),
      JSON.stringify({
        compilerOptions: { experimentalDecorators: true, emitDecoratorMetadata: true },
      }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repo, "tsconfig.json"),
      JSON.stringify({ extends: "./tsconfig.base.json", compilerOptions: {} }),
    );
    const hasher = new OxcAstHasher(repo);
    const a =
      "function dec(_t: object, _k?: string) {} export class B { @dec field: string = 'a'; }";
    const b = "function dec(_t: object, _k?: string) {} export class B { @dec field: number = 1; }";
    const ha = await hasher.hashSource("src/dec.ts", a);
    const hb = await hasher.hashSource("src/dec.ts", b);
    assert.notEqual(ha.module, hb.module);
  });

  it("captures runtime namespace body edits in <module> skeleton", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource("src/ns.ts", "export namespace Foo { export const x = 1; }");
    const hb = await hasher.hashSource("src/ns.ts", "export namespace Foo { export const x = 2; }");
    assert.notEqual(ha.module, hb.module);
  });

  it("distinguishes declare class field from runtime class field when useDefineForClassFields is true", async () => {
    const repo = makeTempRepo({ compilerOptions: { useDefineForClassFields: true } });
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource(
      "src/cls.ts",
      "export class A { declare x: number; y = 1; }",
    );
    const hb = await hasher.hashSource("src/cls.ts", "export class A { x: number; y = 1; }");
    assert.notEqual(ha.module, hb.module);
  });

  it("throws on syntax/parse errors so the selector fails open", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    await assert.rejects(() =>
      hasher.hashSource("src/bad.ts", "export function broken( { return 1;"),
    );
  });

  it("emits a 'default' key in functions for anonymous export default arrow and function expressions", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);

    const arrowA = "export default () => 1;";
    const arrowB = "export default () => 2;";
    const hArrowA = await hasher.hashSource("src/arrow.ts", arrowA);
    const hArrowB = await hasher.hashSource("src/arrow.ts", arrowB);
    assert.ok(hArrowA.functions["default"]);
    assert.notEqual(hArrowA.functions["default"], hArrowB.functions["default"]);
    assert.equal(hArrowA.module, hArrowB.module);

    const fnA = "export default function() { return 'a'; }";
    const fnB = "export default function() { return 'b'; }";
    const hFnA = await hasher.hashSource("src/fn.ts", fnA);
    const hFnB = await hasher.hashSource("src/fn.ts", fnB);
    assert.ok(hFnA.functions["default"]);
    assert.notEqual(hFnA.functions["default"], hFnB.functions["default"]);
    assert.equal(hFnA.module, hFnB.module);
  });

  it("resolves UTF-16 spans accurately across multi-byte UTF-8 and surrogate pairs", () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const code = `const banner = "😀héllo 世界";\nexport function targetFn() { return 42; }\nexport default () => 99;\n`;

    const fnStart = code.indexOf("function targetFn");
    const fnEnd = code.indexOf("42; }") + "42; }".length;
    assert.equal(hasher.resolveSymbolAtRange(code, fnStart, fnEnd), "targetFn");

    const defStart = code.indexOf("() => 99");
    const defEnd = defStart + "() => 99".length;
    assert.equal(hasher.resolveSymbolAtRange(code, defStart, defEnd), "default");

    // Verify UTF-16 <-> UTF-8 offset round-trip across emoji (2 UTF-16 units = 4 UTF-8 bytes)
    const utf8Start = utf16ToUtf8Offset(code, fnStart);
    assert.ok(utf8Start > fnStart);
    assert.equal(utf8ToUtf16Offset(code, utf8Start), fnStart);
  });

  it("maps V8 <instance_members_initializer> spans to class constructor or <module>", () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);

    const withCtor = `export class Service {\n  count = 1;\n  constructor() { this.count = 2; }\n}\n`;
    const fieldStart = withCtor.indexOf("count = 1");
    const fieldEnd = fieldStart + "count = 1".length;
    assert.equal(
      hasher.resolveSymbolAtRange(
        withCtor,
        fieldStart,
        fieldEnd,
        "service.js",
        "<instance_members_initializer>",
      ),
      "Service.constructor",
    );
    assert.equal(
      hasher.resolveSymbolAtRange(withCtor, fieldStart, fieldEnd),
      "Service.constructor",
    );

    const withoutCtor = `export class Config {\n  retries = 3;\n}\n`;
    const cfgStart = withoutCtor.indexOf("retries = 3");
    const cfgEnd = cfgStart + "retries = 3".length;
    assert.equal(
      hasher.resolveSymbolAtRange(
        withoutCtor,
        cfgStart,
        cfgEnd,
        "config.js",
        "<instance_members_initializer>",
      ),
      "<module>",
    );
  });

  it("bails out of test-body isolation on exported mutable consts and non-local mutations inside tests or helpers", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    assert.equal(
      await hasher.hashTestFile(
        "a.test.ts",
        'export const S: number[] = [];\nit("a", () => { S.push(1); });\nit("b", () => {});\n',
      ),
      undefined,
    );
    assert.equal(
      await hasher.hashTestFile(
        "b.test.ts",
        'function f() {}\nit("a", () => { f.x = 1; });\nit("b", () => {});\n',
      ),
      undefined,
    );
    assert.equal(
      await hasher.hashTestFile(
        "c.test.ts",
        'function bump() { (globalThis as Record<string, unknown>).S = {}; }\nit("a", () => { bump(); });\nit("b", () => {});\n',
      ),
      undefined,
    );
    const clean = await hasher.hashTestFile(
      "clean.test.ts",
      'import { it, expect } from "vitest";\nit("a", () => { const local = { x: 1 }; local.x = 2; expect(local.x).toBe(2); });\nit("b", () => expect(1).toBe(1));\n',
    );
    assert.ok(clean && Object.keys(clean.bodies).length === 2);
  });

  it("proves pure modules stateless and fails closed on mutable bindings, IO imports, or global mutations", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    assert.equal(
      (
        await hasher.hashSource(
          "pure.ts",
          "export const K = 2;\nexport function add(a: number, b: number) { return a + b + K; }\n",
        )
      ).stateless,
      true,
    );
    assert.equal(
      (
        await hasher.hashSource(
          "letmod.ts",
          "let x = 0;\nexport function put(v: number) { x = v; }\nexport function get() { return x; }\n",
        )
      ).stateless,
      false,
    );
    assert.equal(
      (
        await hasher.hashSource(
          "objmod.ts",
          "const box = { v: 0 };\nexport function set(v: number) { box.v = v; }\n",
        )
      ).stateless,
      false,
    );
    assert.equal(
      (
        await hasher.hashSource(
          "fsmod.ts",
          'import fs from "node:fs";\nexport function read() { return fs.readFileSync("a.json", "utf-8"); }\n',
        )
      ).stateless,
      false,
    );
    assert.equal(
      (
        await hasher.hashSource(
          "globmod.ts",
          "export function bump() { (globalThis as Record<string, number>).x = 1; }\n",
        )
      ).stateless,
      false,
    );

    // Alias, nested container, reassigned local, parameter, and default-param bypasses MUST fail closed
    assert.equal(
      (
        await hasher.hashSource(
          "alias.ts",
          "function box() {}\nexport function put(v: number) { const b: Record<string, unknown> = box as unknown as Record<string, unknown>; b.v = v; }\nexport function get() { return (box as unknown as Record<string, unknown>).v; }\n",
        )
      ).stateless,
      false,
    );
    assert.equal(
      (
        await hasher.hashSource(
          "defparam.ts",
          "function box() {}\nexport function put(v: number, b: Record<string, unknown> = box as unknown as Record<string, unknown>) { b.v = v; }\n",
        )
      ).stateless,
      false,
    );
    assert.equal(
      (
        await hasher.hashSource(
          "mutdef.ts",
          "export function put(v: number, arr: number[] = []) { arr.push(v); return arr; }\n",
        )
      ).stateless,
      false,
    );
    assert.equal(
      (
        await hasher.hashSource(
          "parammut.ts",
          "export function put(v: number, arr: number[]) { arr.push(v); }\n",
        )
      ).stateless,
      false,
    );
    assert.equal(
      (
        await hasher.hashSource(
          "nestedalias.ts",
          "function box() {}\nexport function put(v: number) { const tmp: Record<string, unknown> = {}; tmp.b = box; (tmp.b as Record<string, unknown>).v = v; }\n",
        )
      ).stateless,
      false,
    );
    assert.equal(
      (
        await hasher.hashSource(
          "reassign.ts",
          "function box() {}\nexport function put(v: number) { let b: Record<string, unknown> = {}; b = box as unknown as Record<string, unknown>; b.v = v; }\n",
        )
      ).stateless,
      false,
    );

    // Pure calc with primitive defaults and fresh literal local container stays stateless: true
    assert.equal(
      (
        await hasher.hashSource(
          "pure_calc.ts",
          "export function calc(a: number, b = 2, label = 'ok') { const items: number[] = []; items.push(a + b); return label + items.length; }\n",
        )
      ).stateless,
      true,
    );
  });

  it("enforces fail-closed import and global allowlists for body-isolated test files", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);

    // Vitest vi import (including alias/namespace) and global vi usage must bail out
    assert.equal(
      await hasher.hashTestFile(
        "vi.test.ts",
        'import { expect, it, vi } from "vitest";\nit("a", () => { vi.setSystemTime(1000); expect(Date.now()).toBe(1000); });\nit("b", () => { expect(Date.now()).toBe(1000); });\n',
      ),
      undefined,
    );
    assert.equal(
      await hasher.hashTestFile(
        "vi_alias.test.ts",
        'import { expect, it, vi as timers } from "vitest";\nit("a", () => { timers.setSystemTime(1000); });\nit("b", () => { expect(Date.now()).toBe(1000); });\n',
      ),
      undefined,
    );
    assert.equal(
      await hasher.hashTestFile(
        "vi_global.test.ts",
        'it("a", () => { vi.setSystemTime(1000); });\nit("b", () => { expect(Date.now()).toBe(1000); });\n',
      ),
      undefined,
    );
    // node:test mock import and TestContext parameter must bail out
    assert.equal(
      await hasher.hashTestFile(
        "mock.test.mjs",
        'import { mock, test } from "node:test";\ntest("a", () => { mock.timers.enable(); });\ntest("b", () => {});\n',
      ),
      undefined,
    );
    assert.equal(
      await hasher.hashTestFile(
        "ctx.test.mjs",
        'import { test } from "node:test";\ntest("a", (t) => { t.mock.timers.enable(); });\ntest("b", () => {});\n',
      ),
      undefined,
    );
    // Non-allowlisted package imports, process, Reflect, Object.defineProperty, dynamic import(), prototype mutation
    assert.equal(
      await hasher.hashTestFile(
        "ext.test.ts",
        'import { expect, it } from "vitest";\nimport path from "node:path";\nit("a", () => expect(path.sep).toBe("/"));\n',
      ),
      undefined,
    );
    assert.equal(
      await hasher.hashTestFile(
        "proc.test.ts",
        'import { expect, it } from "vitest";\nit("a", () => expect(process.platform).toBeTruthy());\n',
      ),
      undefined,
    );
    assert.equal(
      await hasher.hashTestFile(
        "dyn.test.ts",
        'import { it } from "vitest";\nit("a", async () => { await import("./calc.ts"); });\n',
      ),
      undefined,
    );
    assert.equal(
      await hasher.hashTestFile(
        "proto.test.ts",
        'import { it } from "vitest";\nit("a", () => { Object.defineProperty(Date, "now", { value: () => 1 }); });\n',
      ),
      undefined,
    );

    // Pure relative import + vitest/node:test/node:assert stays body-isolated
    const cleanVitest = await hasher.hashTestFile(
      "calc.test.ts",
      'import { describe, expect, it } from "vitest";\nimport { add } from "./calc.ts";\ndescribe("calc", () => {\n  it("a", () => expect(add(1, 2)).toBe(3));\n  it("b", () => expect(add(2, 3)).toBe(5));\n});\n',
    );
    assert.ok(cleanVitest && Object.keys(cleanVitest.bodies).length === 2);

    const cleanNode = await hasher.hashTestFile(
      "ops.test.mjs",
      'import assert from "node:assert/strict";\nimport { describe, it } from "node:test";\nimport { add } from "./ops.mjs";\ndescribe("ops", () => {\n  it("a", () => assert.equal(add(1, 2), 3));\n  it("b", () => assert.equal(add(2, 3), 5));\n});\n',
    );
    assert.ok(cleanNode && Object.keys(cleanNode.bodies).length === 2);
  });

  it("enforces strict fail-closed free-identifier, for-of/for-in LHS, and expect static allowlists", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);

    // All 4 module-level bypasses + non-allowlisted globals MUST fail closed (stateless: false)
    const unsafeModules: Array<[string, string]> = [
      [
        "destructured_object_assign.js",
        "function box() {}\nexport function put(v) { const { assign } = Object; assign(box, { v }); }\nexport function get() { return box.v; }\n",
      ],
      [
        "destructured_constructor_assign.js",
        "function box() {}\nexport function put(v) { const { assign } = ({}).constructor; assign(box, { v }); }\nexport function get() { return box.v; }\n",
      ],
      [
        "define_getter.js",
        'function box() {}\nexport function put(v) { box.__defineGetter__("v", () => v); }\nexport function get() { return box.v; }\n',
      ],
      [
        "define_setter.js",
        'function box() {}\nexport function put(v) { box.__defineSetter__("v", () => v); }\nexport function get() { return box.v; }\n',
      ],
      ["direct_object_assign.js", "export function merge(a) { return Object.assign({}, a); }\n"],
      ["bare_object_escape.js", "export function grab() { const o = Object; return o; }\n"],
      ["bare_array_escape.js", "export function grab() { const a = Array; return a; }\n"],
      [
        "for_of_member.js",
        "function box() {}\nexport function put(v) { for (box.v of [v]) {} }\nexport function get() { return box.v; }\n",
      ],
      [
        "for_in_member.js",
        "function box() {}\nexport function put(obj) { for (box.v in obj) {} }\n",
      ],
      [
        "for_of_destructure_member.js",
        "function box() {}\nexport function put(v) { for ([box.v] of [[v]]) {} }\n",
      ],
      [
        "for_of_obj_destructure_member.js",
        "function box() {}\nexport function put(v) { for ({ a: box.v } of [{ a: v }]) {} }\n",
      ],
      [
        "history_pushstate.js",
        'export function put(v) { history.pushState(null, "", "/p" + v); }\nexport function get() { return location.pathname; }\n',
      ],
      [
        "performance_mark.js",
        'export function put(v) { performance.mark("m" + v); }\nexport function get() { return performance.getEntriesByName("m1").length; }\n',
      ],
      ["math_random.js", "export function r() { return Math.random(); }\n"],
      [
        "destructured_math_random.js",
        "export function r() { const { random } = Math; return random(); }\n",
      ],
      ["date_now.js", "export function now() { return Date.now(); }\n"],
      ["console_log.js", "export function log(x) { console.log(x); return x; }\n"],
      ["crypto_uuid.js", "export function id() { return crypto.randomUUID(); }\n"],
      ["buffer_from.js", 'export function b() { return Buffer.from("x"); }\n'],
      ["regexp_static.js", "export function last() { return RegExp.$1; }\n"],
      [
        "error_capture_stack.js",
        "function box() {}\nexport function mark() { Error.captureStackTrace(box); }\n",
      ],
    ];
    for (const [name, src] of unsafeModules) {
      assert.equal(
        (await hasher.hashSource(name, src)).stateless,
        false,
        `expected ${name} to fail closed (stateless: false)`,
      );
    }

    // Pure builtins + direct Array/Object read-only static calls + local for-of stay stateless: true
    assert.equal(
      (
        await hasher.hashSource(
          "pure_builtins.js",
          [
            "export const LIMIT = 10;",
            "export function pureCalc(obj, items) {",
            "  const keys = Object.keys(obj);",
            "  const vals = Object.values(obj);",
            "  const entries = Object.entries(obj);",
            "  const rebuilt = Object.fromEntries(entries);",
            '  const has = Object.hasOwn(rebuilt, "a");',
            "  const same = Object.is(NaN, NaN);",
            "  const arr = Array.isArray(items) ? Array.from(items) : Array.of(1);",
            "  const blank = new Array(2);",
            "  let total = Math.floor(Math.PI) + Number(String(Boolean(has))) + parseInt('3', 10) + parseFloat('1.5');",
            "  let cur = 0;",
            "  for (const x of arr) { total += x; }",
            "  for (cur of [1, 2]) { total += cur; }",
            "  const re = new RegExp('a');",
            "  const m = new Map(); m.set('k', total);",
            "  const s = new Set(); s.add(keys.length + vals.length + blank.length);",
            "  if (isNaN(total) || !isFinite(total)) throw new RangeError(encodeURIComponent('bad'));",
            "  return JSON.stringify({ same, ok: re.test('a'), m: m.get('k'), s: s.size, limit: LIMIT });",
            "}",
          ].join("\n"),
        )
      ).stateless,
      true,
    );

    // expect.extend and other mutating/bare expect usages MUST bail out of testFileBodies
    const unsafeTests: Array<[string, string]> = [
      [
        "expect_extend.test.ts",
        'import { expect, it } from "vitest";\nit("a", () => { expect.extend({ toBeOk(v: number) { return { pass: v === 1, message: () => "" }; } }); });\nit("b", () => { expect(1).toBe(1); });\n',
      ],
      [
        "expect_extend_global.test.ts",
        'it("a", () => { expect.extend({ toBeOk(v: number) { return { pass: v === 1, message: () => "" }; } }); });\nit("b", () => { expect(1).toBe(1); });\n',
      ],
      [
        "expect_extend_alias.test.ts",
        'import { expect as exp, it } from "vitest";\nit("a", () => { exp.extend({}); });\nit("b", () => { exp(1).toBe(1); });\n',
      ],
      [
        "expect_snapshot_serializer.test.ts",
        'import { expect, it } from "vitest";\nit("a", () => { expect.addSnapshotSerializer({ test: () => false, serialize: () => "" }); });\n',
      ],
      [
        "expect_equality_testers.test.ts",
        'import { expect, it } from "vitest";\nit("a", () => { expect.addEqualityTesters([]); });\n',
      ],
      [
        "expect_set_state.test.ts",
        'import { expect, it } from "vitest";\nit("a", () => { expect.setState({ a: 1 }); });\n',
      ],
      [
        "expect_bare_escape.test.ts",
        'import { expect, it } from "vitest";\nfunction f(e: unknown) { return e; }\nit("a", () => { f(expect); });\n',
      ],
      [
        "expect_destructured.test.ts",
        'import { expect, it } from "vitest";\nit("a", () => { const { extend } = expect; extend({}); });\n',
      ],
      [
        "test_body_history.test.ts",
        'import { expect, it } from "vitest";\nit("a", () => { history.pushState(null, "", "/p1"); expect(location.pathname).toBe("/p1"); });\n',
      ],
      [
        "test_body_performance.test.ts",
        'import { expect, it } from "vitest";\nit("a", () => { performance.mark("m1"); expect(performance.getEntriesByName("m1").length).toBe(1); });\n',
      ],
    ];
    for (const [name, src] of unsafeTests) {
      assert.equal(
        await hasher.hashTestFile(name, src),
        undefined,
        `expected ${name} to bail out of testFileBodies`,
      );
    }

    // Pure read-only expect asymmetric matchers stay body-isolated
    const pureMatchers = await hasher.hashTestFile(
      "matchers.test.ts",
      [
        'import { expect, it } from "vitest";',
        'it("a", () => {',
        "  expect.assertions(1);",
        "  expect({ n: 1, s: 'hello', arr: [1, 2], r: /x/ }).toEqual(",
        "    expect.objectContaining({",
        "      n: expect.closeTo(1.0),",
        "      s: expect.stringContaining('ell'),",
        "      arr: expect.arrayContaining([expect.any(Number)]),",
        "      r: expect.any(RegExp),",
        "      extra: expect.not.arrayContaining([9]),",
        "    }),",
        "  );",
        "});",
        'it("b", () => { expect.hasAssertions(); expect("abc").toEqual(expect.stringMatching(/a/)); expect(1).toEqual(expect.anything()); });',
        "",
      ].join("\n"),
    );
    assert.ok(pureMatchers && Object.keys(pureMatchers.bodies).length === 2);
  });
});
