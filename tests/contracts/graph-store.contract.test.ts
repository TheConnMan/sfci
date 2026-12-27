import assert from "node:assert/strict";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { JsonGraphStore } from "../../src/adapters/store/json-store.ts";
import type { DependencyGraph } from "../../src/domain/types.ts";

function validGraph(): DependencyGraph {
  return {
    version: 2,
    language: "ts",
    baseCommit: "0123456789abcdef0123456789abcdef01234567",
    hmacKeyFingerprint: "abcdef0123456789",
    meta: {
      scope: ".",
      os: "linux",
      arch: "x64",
      runtimeVersion: "node-v24.0.0",
      adapterVersion: "0.3.0",
    },
    globalHashes: { "package.json": "abc123" },
    envSnapshot: { MODE: "hmac_val", UNSET: null },
    dirHashes: {},
    fileHashes: {
      "src/a.ts": { module: "m1", full: "f1", functions: { fn: "h1" } },
    },
    assetHashes: {},
    testFileHashes: { "src/a.test.ts": "t1" },
    tests: [
      {
        id: "src/a.test.ts::works",
        file: "src/a.test.ts",
        name: "works",
        durationMs: 1.5,
        modules: ["src/a.ts"],
        functions: ["src/a.ts::fn"],
        assets: [],
        envKeys: ["MODE", "UNSET"],
        dirReads: [],
        unskippable: false,
      },
    ],
  };
}

describe("GraphStorePort contract: JsonGraphStore", () => {
  it("round-trips valid graphs, returns undefined on missing file, and rejects corrupt or secret-leaking graphs", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-store-"));
    try {
      const store = new JsonGraphStore();
      const graphPath = NodePath.join(dir, ".sfci/graph.json");

      assert.equal(store.load(graphPath), undefined);

      const g = validGraph();
      store.save(graphPath, g);
      const loaded = store.load(graphPath);
      assert.deepEqual(loaded, g);

      // Reject incomplete version-only JSON
      NodeFS.writeFileSync(graphPath, JSON.stringify({ version: 2 }), "utf-8");
      assert.throws(() => store.load(graphPath));

      // Reject legacy plaintext envHmacKey field
      const leaky = { ...g, envHmacKey: "plaintext-secret-key" };
      NodeFS.writeFileSync(graphPath, JSON.stringify(leaky), "utf-8");
      assert.throws(() => store.load(graphPath), /envHmacKey/);

      // Reject invalid JSON
      NodeFS.writeFileSync(graphPath, "{broken", "utf-8");
      assert.throws(() => store.load(graphPath));

      // Reject out-of-bounds stringTable index
      store.save(graphPath, g);
      const rawSaved = JSON.parse(NodeFS.readFileSync(graphPath, "utf-8"));
      assert.ok(Array.isArray(rawSaved.stringTable));
      rawSaved.tests[0].functions = [999999];
      NodeFS.writeFileSync(graphPath, JSON.stringify(rawSaved), "utf-8");
      assert.throws(() => store.load(graphPath));
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});
