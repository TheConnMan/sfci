import assert from "node:assert/strict";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { PythonAstHasher } from "../../src/adapters/python/py-hasher-port.ts";
import { OxcAstHasher } from "../../src/adapters/ts/oxc-hasher.ts";
import type { AstHasherPort } from "../../src/domain/types.ts";

interface HasherCase {
  label: string;
  create: (dir: string) => AstHasherPort;
  file: string;
  baseCode: string;
  commentOnlyCode: string;
  fnEditCode: string;
  fnName: string;
  brokenCode: string;
}

const CASES: HasherCase[] = [
  {
    label: "OxcAstHasher (TS)",
    create: (dir) => new OxcAstHasher(dir),
    file: "src/calc.ts",
    baseCode:
      "export const K = 2;\nexport function add(a: number, b: number) { return a + b; }\nexport function mul(a: number, b: number) { return a * b; }\n",
    commentOnlyCode:
      "// comment\nexport const K = 2;\nexport function add(a: number, b: number) { return a + b; }\nexport function mul(a: number, b: number) { return a * b; }\n",
    fnEditCode:
      "export const K = 2;\nexport function add(a: number, b: number) { return a + b + 1; }\nexport function mul(a: number, b: number) { return a * b; }\n",
    fnName: "add",
    brokenCode: "export function broken( { return 1;",
  },
  {
    label: "PythonAstHasher (Python)",
    create: () => new PythonAstHasher(),
    file: "app/calc.py",
    baseCode: "K = 2\ndef add(a, b):\n    return a + b\ndef mul(a, b):\n    return a * b\n",
    commentOnlyCode:
      "# comment\nK = 2\ndef add(a, b):\n    return a + b\ndef mul(a, b):\n    return a * b\n",
    fnEditCode: "K = 2\ndef add(a, b):\n    return a + b + 1\ndef mul(a, b):\n    return a * b\n",
    fnName: "add",
    brokenCode: "def broken(:\n    return 1\n",
  },
];

for (const c of CASES) {
  describe(`AstHasherPort contract: ${c.label}`, () => {
    it("recognizes its file extension, ignores comments, isolates function edits, and throws on parse errors", async () => {
      const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-hasher-"));
      try {
        const hasher = c.create(dir);
        assert.equal(hasher.canHash(c.file), true);
        assert.equal(hasher.canHash("README.md"), false);

        const hBase = await hasher.hashSource(c.file, c.baseCode);
        const hComment = await hasher.hashSource(c.file, c.commentOnlyCode);
        assert.deepEqual(hBase, hComment);

        const hEdit = await hasher.hashSource(c.file, c.fnEditCode);
        assert.equal(hEdit.module, hBase.module);
        assert.notEqual(hEdit.full, hBase.full);
        assert.notEqual(hEdit.functions[c.fnName], hBase.functions[c.fnName]);
        assert.equal(hEdit.functions["mul"], hBase.functions["mul"]);

        await assert.rejects(() => hasher.hashSource(c.file, c.brokenCode));
      } finally {
        NodeFS.rmSync(dir, { recursive: true, force: true });
      }
    });
  });
}
