import assert from "node:assert/strict";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { OxcAstHasher } from "./oxc-hasher.ts";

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
});
