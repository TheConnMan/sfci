import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  canHashSignature,
  collectModuleImports,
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
