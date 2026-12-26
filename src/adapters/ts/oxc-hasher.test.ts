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
    const ha = await hasher.hashSource("src/opt.ts", "export function f(a: any) { return a?.b?.c; }");
    const hb = await hasher.hashSource("src/opt.ts", "export function f(a: any) { return a.b.c; }");
    assert.notEqual(ha.functions.f, hb.functions.f);
  });

  it("captures runtime namespace body edits in <module> skeleton", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource("src/ns.ts", "export namespace Foo { export const x = 1; }");
    const hb = await hasher.hashSource("src/ns.ts", "export namespace Foo { export const x = 2; }");
    assert.notEqual(ha.module, hb.module);
  });

  it("captures import = require() and export = edits", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource("src/cjs.ts", 'import a = require("./a"); export = a;');
    const hb = await hasher.hashSource("src/cjs.ts", 'import a = require("./b"); export = a;');
    assert.notEqual(ha.module, hb.module);
  });

  it("distinguishes declare class field from runtime class field when useDefineForClassFields is true", async () => {
    const repo = makeTempRepo({ compilerOptions: { useDefineForClassFields: true } });
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource("src/cls.ts", "export class A { declare x: number; y = 1; }");
    const hb = await hasher.hashSource("src/cls.ts", "export class A { x: number; y = 1; }");
    assert.notEqual(ha.module, hb.module);
  });

  it("captures decorator and emitDecoratorMetadata type changes", async () => {
    const repo = makeTempRepo({
      compilerOptions: { experimentalDecorators: true, emitDecoratorMetadata: true },
    });
    const hasher = new OxcAstHasher(repo);
    const a = "function dec(t: any, k?: any) {} export class B { @dec field: string = 'a'; }";
    const b = "function dec(t: any, k?: any) {} export class B { @dec field: number = 1 as any; }";
    const ha = await hasher.hashSource("src/dec.ts", a);
    const hb = await hasher.hashSource("src/dec.ts", b);
    assert.notEqual(ha.module, hb.module);
  });

  it("captures const enum value edits", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    const ha = await hasher.hashSource("src/enum.ts", "export const enum Mode { A = 1, B = 2 }");
    const hb = await hasher.hashSource("src/enum.ts", "export const enum Mode { A = 9, B = 2 }");
    assert.notEqual(ha.module, hb.module);
  });

  it("throws on syntax/parse errors so the selector fails open", async () => {
    const repo = makeTempRepo();
    const hasher = new OxcAstHasher(repo);
    await assert.rejects(() => hasher.hashSource("src/bad.ts", "export function broken( { return 1;"));
  });
});
