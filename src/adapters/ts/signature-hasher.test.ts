import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  canHashSignature,
  collectModuleImports,
  hasAmbientDeclaration,
  hashExportedSignature,
} from "./signature-hasher.ts";

describe("hashExportedSignature surface hashing", () => {
  it("recognizes TS/JS extensions", () => {
    assert.equal(canHashSignature("src/a.ts"), true);
    assert.equal(canHashSignature("src/a.tsx"), true);
    assert.equal(canHashSignature("src/a.mjs"), true);
    assert.equal(canHashSignature("README.md"), false);
  });

  it("keeps the hash identical when only comments or internal function bodies change", () => {
    const base = `
      export function greet(name: string): string {
        return "hi " + name;
      }
      export const add = (a: number, b: number): number => a + b;
      export class Box {
        value: number;
        constructor(v: number) { this.value = v; }
        get(): number { return this.value; }
      }
    `;
    const bodyOnly = `
      // file comment
      export function greet(name: string): string {
        /* inner */
        return "hello " + name;
      }
      export const add = (a: number, b: number): number => a + b + 0;
      export class Box {
        value: number;
        constructor(v: number) { this.value = v; }
        get(): number { return this.value + 0; }
      }
    `;
    assert.equal(
      hashExportedSignature("src/a.ts", base),
      hashExportedSignature("src/a.ts", bodyOnly),
    );
  });

  it("changes the hash when an exported return type, parameter type, or export list changes", () => {
    const base = `export function greet(name: string): string { return name; }\n`;
    const ret = `export function greet(name: string): number { return 1; }\n`;
    const param = `export function greet(name: number): string { return String(name); }\n`;
    const renamed = `export function hello(name: string): string { return name; }\n`;
    const h = hashExportedSignature("src/a.ts", base);
    assert.notEqual(h, hashExportedSignature("src/a.ts", ret));
    assert.notEqual(h, hashExportedSignature("src/a.ts", param));
    assert.notEqual(h, hashExportedSignature("src/a.ts", renamed));
  });

  it("changes the hash when exported interface, enum, or class members change", () => {
    const ifaceA = `export interface User { id: string }\n`;
    const ifaceB = `export interface User { id: number }\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", ifaceA),
      hashExportedSignature("src/t.ts", ifaceB),
    );

    const enumA = `export enum Role { A, B }\n`;
    const enumB = `export enum Role { A, B, C }\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", enumA),
      hashExportedSignature("src/t.ts", enumB),
    );

    const classA = `export class Box { value: number; get(): number { return this.value; } }\n`;
    const classB = `export class Box { value: string; get(): number { return 1; } }\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", classA),
      hashExportedSignature("src/t.ts", classB),
    );
  });

  it("includes non-exported type aliases that can leak through exported signatures", () => {
    const a = `type Id = string; export function read(): Id { return "x"; }\n`;
    const b = `type Id = number; export function read(): Id { return 1; }\n`;
    assert.notEqual(hashExportedSignature("src/t.ts", a), hashExportedSignature("src/t.ts", b));
  });

  it("changes the hash when an inferred return type body changes", () => {
    const a = `export function foo() { return 1; }\n`;
    const b = `export function foo() { return "oops"; }\n`;
    assert.notEqual(hashExportedSignature("src/t.ts", a), hashExportedSignature("src/t.ts", b));

    const arrowA = `export const f = () => 1;\n`;
    const arrowB = `export const f = () => "oops";\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", arrowA),
      hashExportedSignature("src/t.ts", arrowB),
    );

    const methodA = `export class C { m() { return 1; } }\n`;
    const methodB = `export class C { m() { return "oops"; } }\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", methodA),
      hashExportedSignature("src/t.ts", methodB),
    );
  });

  it("keeps the hash identical for explicit return types on arrows and declarators", () => {
    const a = `export const f = (): number => 1;\n`;
    const b = `export const f = (): number => 2;\n`;
    assert.equal(hashExportedSignature("src/t.ts", a), hashExportedSignature("src/t.ts", b));

    const typedA = `export const f: () => number = () => 1;\n`;
    const typedB = `export const f: () => number = () => 2;\n`;
    assert.equal(
      hashExportedSignature("src/t.ts", typedA),
      hashExportedSignature("src/t.ts", typedB),
    );
  });

  it("changes the hash when an exported const calls an unannotated local helper whose body changes", () => {
    const a = `function helper() { return 1; }\nexport const cfg = helper();\n`;
    const b = `function helper() { return "oops"; }\nexport const cfg = helper();\n`;
    assert.notEqual(hashExportedSignature("src/t.ts", a), hashExportedSignature("src/t.ts", b));

    const typedA = `function helper(): number { return 1; }\nexport const cfg = helper();\n`;
    const typedB = `function helper(): number { return 2; }\nexport const cfg = helper();\n`;
    assert.equal(
      hashExportedSignature("src/t.ts", typedA),
      hashExportedSignature("src/t.ts", typedB),
    );
  });

  it("keeps untyped class property initializers in the signature but strips typed ones", () => {
    const a = `export class C { p = () => 1; }\n`;
    const b = `export class C { p = () => 2; }\n`;
    assert.notEqual(hashExportedSignature("src/t.ts", a), hashExportedSignature("src/t.ts", b));

    const typedA = `export class C { p: () => number = () => 1; }\n`;
    const typedB = `export class C { p: () => number = () => 2; }\n`;
    assert.equal(
      hashExportedSignature("src/t.ts", typedA),
      hashExportedSignature("src/t.ts", typedB),
    );
  });

  it("changes the hash when a constructor assigns an inferred or explicitly typed property", () => {
    const inferredA = `export class Foo { x; constructor() { this.x = 1; } }\n`;
    const inferredB = `export class Foo { x; constructor() { this.x = "str"; } }\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", inferredA),
      hashExportedSignature("src/t.ts", inferredB),
    );

    const typedA = `export class Foo { x: number; constructor() { this.x = 1; } }\n`;
    const typedB = `export class Foo { x: number; constructor() { this.x = 2; } }\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", typedA),
      hashExportedSignature("src/t.ts", typedB),
    );
  });

  it("keeps constructor bodies strippable only without this assignments or parameter properties", () => {
    const strippableA = `export class Foo { x: number; constructor(v: number) { console.log(v); } }\n`;
    const strippableB = `export class Foo { x: number; constructor(v: number) { console.log(v + 0); } }\n`;
    assert.equal(
      hashExportedSignature("src/t.ts", strippableA),
      hashExportedSignature("src/t.ts", strippableB),
    );

    const paramPropA = `export class Foo { constructor(private x: number) {} }\n`;
    const paramPropB = `export class Foo { constructor(private x: number) { void 0; } }\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", paramPropA),
      hashExportedSignature("src/t.ts", paramPropB),
    );
  });

  it("changes the hash when private declarations referenced by exported types change", () => {
    const objA = `const obj = { x: 1 };\nexport type X = typeof obj.x;\n`;
    const objB = `const obj = { x: "str" };\nexport type X = typeof obj.x;\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", objA),
      hashExportedSignature("src/t.ts", objB),
    );

    const fnA = `function privateFn() { return 1; }\nexport type R = ReturnType<typeof privateFn>;\n`;
    const fnB = `function privateFn() { return "oops"; }\nexport type R = ReturnType<typeof privateFn>;\n`;
    assert.notEqual(hashExportedSignature("src/t.ts", fnA), hashExportedSignature("src/t.ts", fnB));

    const schemaA = `const Schema = { a: 1 };\nexport type T = z.infer<typeof Schema>;\n`;
    const schemaB = `const Schema = { a: "str" };\nexport type T = z.infer<typeof Schema>;\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", schemaA),
      hashExportedSignature("src/t.ts", schemaB),
    );
  });

  it("changes the hash when a private default factory referenced by an exported parameter changes", () => {
    const a = `function makeDefault(): number { return 1; }\nexport function f(x = makeDefault()): number { return x; }\n`;
    const b = `function makeDefault(): string { return "oops"; }\nexport function f(x = makeDefault()): number { return x; }\n`;
    assert.notEqual(hashExportedSignature("src/t.ts", a), hashExportedSignature("src/t.ts", b));

    const unannotatedA = `function makeValue() { return 1; }\nexport function g(x = makeValue()): unknown { return x; }\n`;
    const unannotatedB = `function makeValue() { return "oops"; }\nexport function g(x = makeValue()): unknown { return x; }\n`;
    assert.notEqual(
      hashExportedSignature("src/t.ts", unannotatedA),
      hashExportedSignature("src/t.ts", unannotatedB),
    );
  });

  it("detects declare global and declare module augmentations", () => {
    assert.equal(
      hasAmbientDeclaration(
        "src/g.d.ts",
        `declare global { interface Window { x: string } }\nexport {};\n`,
      ),
      true,
    );
    assert.equal(
      hasAmbientDeclaration("src/m.d.ts", `declare module "foo" { export function a(): void; }\n`),
      true,
    );
    assert.equal(hasAmbientDeclaration("src/a.ts", `export const n = 1;\n`), false);
    assert.equal(
      hasAmbientDeclaration("src/a.ts", `declare namespace Foo { export const x: number; }\n`),
      false,
    );
  });

  it("throws on parse errors so callers fail open", () => {
    assert.throws(() => hashExportedSignature("src/bad.ts", "export function broken( { return 1;"));
  });

  it("collects static imports, re-exports, and flags unresolved dynamic imports", () => {
    const info = collectModuleImports(
      "src/a.ts",
      `
        import { x } from "./dep.ts";
        export * from "./barrel.ts";
        export { x };
      `,
    );
    assert.equal(info.parseError, false);
    assert.deepEqual(info.specifiers, ["./barrel.ts", "./dep.ts"]);
    assert.deepEqual(info.reexportAll, ["./barrel.ts"]);
    assert.equal(info.unresolvedDynamicImport, false);

    const dyn = collectModuleImports(
      "src/d.ts",
      `export async function load(p: string) { return import(p); }\n`,
    );
    assert.equal(dyn.hasDynamicImport, true);
    assert.equal(dyn.unresolvedDynamicImport, true);
  });
});
