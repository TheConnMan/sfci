import assert from "node:assert/strict";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { JsonGraphStore } from "../../src/adapters/store/json-store.ts";
import type { DependencyGraph } from "../../src/domain/types.ts";

function validGraph(): DependencyGraph {
  return {
    version: 3,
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

      // Reject v2 schema (zero dual-schema compatibility) and incomplete version-only JSON
      NodeFS.writeFileSync(graphPath, JSON.stringify({ ...g, version: 2 }), "utf-8");
      assert.throws(() => store.load(graphPath), /Unsupported sfci graph version/);

      NodeFS.writeFileSync(graphPath, JSON.stringify({ version: 3 }), "utf-8");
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

  it("redacts a short HMAC key but leaves other short secret-like values alone", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-store-key-"));
    const saved = { ...process.env };
    try {
      process.env["SFCI_HMAC_KEY"] = "zQ7";
      process.env["MY_TOKEN"] = "wor";
      const store = new JsonGraphStore();
      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      const base = validGraph();
      store.save(graphPath, {
        ...base,
        tests: base.tests.map((t) => ({ ...t, id: `${t.id} zQ7`, name: "works zQ7" })),
      });
      const raw = NodeFS.readFileSync(graphPath, "utf-8");
      assert.ok(!raw.includes("zQ7") && raw.includes("works <redacted:"));
      assert.equal(store.load(graphPath)?.tests[0]?.unskippable, true);
    } finally {
      for (const key of ["SFCI_HMAC_KEY", "MY_TOKEN"]) {
        if (saved[key] === undefined) delete process.env[key];
        else process.env[key] = saved[key];
      }
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("saves graphs cleanly with 4-char API_KEY=test while scrubbing 5-char secret tokens", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-store-floor-"));
    const prevApiKey = process.env["API_KEY"];
    try {
      const store = new JsonGraphStore();
      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      const base = validGraph();

      // 4-char placeholder API_KEY=test MUST NOT match "test" in src/a.test.ts or prevent graph save
      process.env["API_KEY"] = "test";
      store.save(graphPath, base);
      assert.equal(NodeFS.existsSync(graphPath), true);
      const loaded = store.load(graphPath);
      assert.deepEqual(loaded, base);
      assert.equal(loaded?.tests[0]?.unskippable, false);

      // 5-char synthetic secret token MUST be scrubbed and mark the matching test unskippable
      process.env["API_KEY"] = "s3cr5";
      store.save(graphPath, {
        ...base,
        tests: base.tests.map((t) => ({ ...t, id: `${t.id}[s3cr5]`, name: "works[s3cr5]" })),
      });
      assert.equal(NodeFS.existsSync(graphPath), true);
      const raw = NodeFS.readFileSync(graphPath, "utf-8");
      assert.ok(!raw.includes("s3cr5"));
      assert.equal(store.load(graphPath)?.tests[0]?.unskippable, true);
    } finally {
      if (prevApiKey === undefined) delete process.env["API_KEY"];
      else process.env["API_KEY"] = prevApiKey;
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects function references that do not resolve to a hashed source file", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-store-fn-"));
    try {
      const store = new JsonGraphStore();
      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      const base = validGraph();
      const g: DependencyGraph = {
        ...base,
        assetHashes: { "data/rates.json": "asset1" },
        tests: base.tests.map((t) => ({ ...t, assets: ["data/rates.json"] })),
      };
      store.save(graphPath, g);
      assert.deepEqual(store.load(graphPath), g);

      // An in-range interned index that points a function entry at an asset string
      const raw = JSON.parse(NodeFS.readFileSync(graphPath, "utf-8"));
      const assetIdx = raw.stringTable.indexOf("data/rates.json");
      assert.ok(assetIdx >= 0);
      raw.tests[0].functions = [assetIdx];
      NodeFS.writeFileSync(graphPath, JSON.stringify(raw), "utf-8");
      assert.throws(() => store.load(graphPath), /Graph integrity error: function/);

      const withFunction = (fn: string): DependencyGraph => ({
        ...g,
        tests: g.tests.map((t) => ({ ...t, functions: [fn] })),
      });
      for (const bad of ["src/a.ts", "src/a.ts::", "::fn", "src/missing.ts::fn"]) {
        assert.throws(
          () => store.save(graphPath, withFunction(bad)),
          /Graph integrity error: function/,
          bad,
        );
      }

      // Rust symbols carry their own `::` path segments and must stay loadable
      const rust = withFunction("src/a.ts::Calc::add");
      store.save(graphPath, rust);
      assert.deepEqual(store.load(graphPath), rust);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("interns dbReads, dbWrites, and mutates in stringTable and preserves meta.e2eMode and unskippableReason", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-store-v3-"));
    try {
      const store = new JsonGraphStore();
      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      const base = validGraph();
      const firstTest = base.tests[0];
      assert.ok(firstTest);
      const e2eGraph: DependencyGraph = {
        ...base,
        meta: { ...base.meta, e2eMode: true },
        tests: [
          {
            ...firstTest,
            dbReads: ["pg:127.0.0.1:5432/app::users"],
            dbWrites: ["pg:127.0.0.1:5432/app::sessions"],
            mutates: ["cache:session-store"],
            unskippable: true,
            unskippableReason: "incomplete-server-trace",
          },
        ],
      };

      store.save(graphPath, e2eGraph);
      const raw = JSON.parse(NodeFS.readFileSync(graphPath, "utf-8"));
      assert.equal(raw.version, 3);
      assert.equal(raw.meta.e2eMode, true);
      assert.ok(Array.isArray(raw.stringTable));
      assert.ok(raw.stringTable.includes("pg:127.0.0.1:5432/app::users"));
      assert.ok(raw.stringTable.includes("pg:127.0.0.1:5432/app::sessions"));
      assert.ok(raw.stringTable.includes("cache:session-store"));
      assert.equal(typeof raw.tests[0].dbReads[0], "number");
      assert.equal(typeof raw.tests[0].dbWrites[0], "number");
      assert.equal(typeof raw.tests[0].mutates[0], "number");

      const loaded = store.load(graphPath);
      assert.deepEqual(loaded, e2eGraph);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scrubs secrets and URL credentials inside dbReads/dbWrites/mutates including dbInstanceId", () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-store-scrub-"));
    const saved = process.env["DATABASE_PASSWORD"];
    try {
      process.env["DATABASE_PASSWORD"] = "super_secret_db_pass_99";
      const store = new JsonGraphStore();
      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      const base = validGraph();
      const firstTest = base.tests[0];
      assert.ok(firstTest);
      const dirty: DependencyGraph = {
        ...base,
        tests: [
          {
            ...firstTest,
            dbReads: ["postgres://admin:super_secret_db_pass_99@127.0.0.1:5432/app::users"],
            dbWrites: ["pg:super_secret_db_pass_99::orders"],
            mutates: ["token:super_secret_db_pass_99"],
          },
        ],
      };

      store.save(graphPath, dirty);
      const raw = NodeFS.readFileSync(graphPath, "utf-8");
      assert.ok(!raw.includes("super_secret_db_pass_99"));
      assert.ok(!raw.includes("admin:"));
      const loaded = store.load(graphPath);
      assert.equal(loaded?.tests[0]?.unskippable, true);
    } finally {
      if (saved === undefined) delete process.env["DATABASE_PASSWORD"];
      else process.env["DATABASE_PASSWORD"] = saved;
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});
