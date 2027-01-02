import assert from "node:assert/strict";
import * as NodeFS from "node:fs";
import * as NodeHttp from "node:http";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { CompositeResultCache } from "../../src/adapters/cache/composite-result-cache.ts";
import { HttpResultCache } from "../../src/adapters/cache/http-result-cache.ts";
import { SqliteResultCache } from "../../src/adapters/cache/sqlite-result-cache.ts";
import type { ResultCacheEntry } from "../../src/domain/types.ts";

function makeEntry(overrides: Partial<ResultCacheEntry> = {}): ResultCacheEntry {
  return {
    closureDigest: "a".repeat(64),
    language: "ts",
    scope: ".",
    testId: "src/math.test.ts::adds",
    file: "src/math.test.ts",
    name: "adds",
    record: {
      id: "src/math.test.ts::adds",
      file: "src/math.test.ts",
      name: "adds",
      durationMs: 2.5,
      modules: ["src/math.ts"],
      functions: ["src/math.ts::add"],
      assets: [],
      envKeys: [],
      dirReads: [],
      unskippable: false,
    },
    hmacKeyFingerprint: "",
    meta: {
      scope: ".",
      os: "linux",
      arch: "x64",
      runtimeVersion: "node-v24.0.0",
      adapterVersion: "0.7.0",
    },
    passedAt: "2026-12-31T17:00:00.000Z",
    durationMs: 2.5,
    ...overrides,
  };
}

describe("ResultCachePort contract: SqliteResultCache", () => {
  it("round-trips passing entries, enforces LRU caps, ignores unskippable entries, and fails open on corruption", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-rc-"));
    try {
      const dbPath = NodePath.join(dir, ".sfci/results.sqlite");
      const cache = new SqliteResultCache(dbPath, { maxPerTest: 2, maxTotalRows: 10 });

      const empty = await cache.lookup("ts", ".", ["src/math.test.ts::adds"]);
      assert.equal(empty.size, 0);

      const e1 = makeEntry({ closureDigest: "1".repeat(64) });
      const e2 = makeEntry({ closureDigest: "2".repeat(64) });
      const unskippable = makeEntry({
        testId: "src/net.test.ts::calls_api",
        closureDigest: "9".repeat(64),
        record: { ...e1.record, id: "src/net.test.ts::calls_api", unskippable: true },
      });

      await cache.store([e1, e2, unskippable]);

      const found = await cache.lookup("ts", ".", [
        "src/math.test.ts::adds",
        "src/net.test.ts::calls_api",
      ]);
      assert.equal(found.get("src/math.test.ts::adds")?.length, 2);
      assert.equal(found.has("src/net.test.ts::calls_api"), false);

      // Corrupt the SQLite file and verify lookup fails open cleanly
      NodeFS.writeFileSync(dbPath, "not-a-valid-sqlite-database", "utf-8");
      const corrupted = await cache.lookup("ts", ".", ["src/math.test.ts::adds"]);
      assert.equal(corrupted.size, 0);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses to persist entries containing secret-like env values", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-rc-sec-"));
    const prevSecret = process.env["API_SECRET_TOKEN"];
    try {
      process.env["API_SECRET_TOKEN"] = "super-secret-value-987654";
      const dbPath = NodePath.join(dir, ".sfci/results.sqlite");
      const cache = new SqliteResultCache(dbPath);
      const leaky = makeEntry({
        testId: "src/auth.test.ts::handles super-secret-value-987654",
        name: "handles super-secret-value-987654",
        record: {
          ...makeEntry().record,
          id: "src/auth.test.ts::handles super-secret-value-987654",
          name: "handles super-secret-value-987654",
        },
      });
      await cache.store([leaky]);
      const found = await cache.lookup("ts", ".", [leaky.testId]);
      assert.equal(found.size, 0);
    } finally {
      if (prevSecret === undefined) delete process.env["API_SECRET_TOKEN"];
      else process.env["API_SECRET_TOKEN"] = prevSecret;
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects records with dbReads, dbWrites, mutates, skipped, or e2eMode and scrubs 5-char secrets", async () => {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-rc-guard-"));
    const prevSecret = process.env["API_SECRET_TOKEN"];
    const prevTracked = process.env["SFCI_HMAC_TRACKED_ENV_KEYS"];
    const prevCustom = process.env["CUSTOM_KEY"];
    try {
      process.env["API_SECRET_TOKEN"] = "s3cr5";
      process.env["SFCI_HMAC_TRACKED_ENV_KEYS"] = "CUSTOM_KEY";
      process.env["CUSTOM_KEY"] = "tk9x1";
      const dbPath = NodePath.join(dir, ".sfci/results.sqlite");
      const cache = new SqliteResultCache(dbPath);
      const base = makeEntry();
      const badEntries: ResultCacheEntry[] = [
        makeEntry({
          testId: "src/db.test.ts::reads",
          file: "src/db.test.ts",
          name: "reads",
          closureDigest: "3".repeat(64),
          record: {
            ...base.record,
            id: "src/db.test.ts::reads",
            file: "src/db.test.ts",
            name: "reads",
            dbReads: ["pg::users"],
          },
        }),
        makeEntry({
          testId: "src/db.test.ts::writes",
          file: "src/db.test.ts",
          name: "writes",
          closureDigest: "4".repeat(64),
          record: {
            ...base.record,
            id: "src/db.test.ts::writes",
            file: "src/db.test.ts",
            name: "writes",
            dbWrites: ["pg::orders"],
          },
        }),
        makeEntry({
          testId: "src/db.test.ts::mut",
          file: "src/db.test.ts",
          name: "mut",
          closureDigest: "5".repeat(64),
          record: {
            ...base.record,
            id: "src/db.test.ts::mut",
            file: "src/db.test.ts",
            name: "mut",
            mutates: ["cache::global"],
          },
        }),
        makeEntry({
          testId: "src/e2e.test.ts::e2e",
          file: "src/e2e.test.ts",
          name: "e2e",
          closureDigest: "6".repeat(64),
          meta: { ...base.meta, e2eMode: true },
          record: {
            ...base.record,
            id: "src/e2e.test.ts::e2e",
            file: "src/e2e.test.ts",
            name: "e2e",
          },
        }),
        makeEntry({
          testId: "src/auth.test.ts::short[s3cr5]",
          file: "src/auth.test.ts",
          name: "short[s3cr5]",
          closureDigest: "7".repeat(64),
          record: {
            ...base.record,
            id: "src/auth.test.ts::short[s3cr5]",
            file: "src/auth.test.ts",
            name: "short[s3cr5]",
          },
        }),
        makeEntry({
          testId: "src/auth.test.ts::tracked[tk9x1]",
          file: "src/auth.test.ts",
          name: "tracked[tk9x1]",
          closureDigest: "8".repeat(64),
          record: {
            ...base.record,
            id: "src/auth.test.ts::tracked[tk9x1]",
            file: "src/auth.test.ts",
            name: "tracked[tk9x1]",
          },
        }),
      ];
      await cache.store(badEntries);
      const found = await cache.lookup(
        "ts",
        ".",
        badEntries.map((e) => e.testId),
      );
      assert.equal(found.size, 0, `unexpectedly cached entries: ${[...found.keys()].join(", ")}`);

      // 4-char API_KEY=test placeholder MUST NOT block caching ordinary *.test.ts entries
      process.env["API_KEY"] = "test";
      try {
        const cleanEntry = makeEntry({ closureDigest: "a".repeat(64) });
        await cache.store([cleanEntry]);
        const cleanFound = await cache.lookup("ts", ".", [cleanEntry.testId]);
        assert.equal(cleanFound.get(cleanEntry.testId)?.length, 1);
      } finally {
        delete process.env["API_KEY"];
      }
    } finally {
      if (prevSecret === undefined) delete process.env["API_SECRET_TOKEN"];
      else process.env["API_SECRET_TOKEN"] = prevSecret;
      if (prevTracked === undefined) delete process.env["SFCI_HMAC_TRACKED_ENV_KEYS"];
      else process.env["SFCI_HMAC_TRACKED_ENV_KEYS"] = prevTracked;
      if (prevCustom === undefined) delete process.env["CUSTOM_KEY"];
      else process.env["CUSTOM_KEY"] = prevCustom;
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("ResultCachePort contract: HttpResultCache + CompositeResultCache", () => {
  it("verifies HMAC signatures, rejects tampered remote entries, and backfills L1 on L2 hits", async () => {
    const stored = new Map<
      string,
      Array<{ entry: Record<string, unknown>; sig?: string | undefined }>
    >();
    let tamperNext = false;

    const server = NodeHttp.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
        if (req.url === "/v1/store") {
          for (const item of body.entries ?? []) {
            const key = `${item.entry.language}:${item.entry.scope}:${item.entry.testId}`;
            const list = stored.get(key) ?? [];
            list.push({ entry: item.entry, sig: item.sig });
            stored.set(key, list);
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (req.url === "/v1/lookup") {
          const out: Array<{ entry: Record<string, unknown>; sig?: string | undefined }> = [];
          for (const tid of body.testIds ?? []) {
            const key = `${body.language}:${body.scope}:${tid}`;
            for (const item of stored.get(key) ?? []) {
              if (tamperNext) {
                out.push({
                  entry: { ...item.entry, closureDigest: "f".repeat(64) },
                  sig: item.sig,
                });
              } else {
                out.push(item);
              }
            }
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ entries: out }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-contract-rc-http-"));
    try {
      const hmacKey = "test-remote-cache-hmac-key";
      const remote = new HttpResultCache({ baseUrl, token: "tok", hmacKey });
      const entry = makeEntry({ closureDigest: "c".repeat(64) });
      await remote.store([entry]);

      // Valid HMAC signature passes verification
      const ok = await remote.lookup("ts", ".", [entry.testId]);
      assert.equal(ok.get(entry.testId)?.[0]?.closureDigest, entry.closureDigest);

      // Tampered payload fails HMAC verification and is rejected
      tamperNext = true;
      const rejected = await remote.lookup("ts", ".", [entry.testId]);
      assert.equal(rejected.size, 0);
      tamperNext = false;

      // CompositeResultCache fetches from L2 and backfills L1 SQLite
      const l1Path = NodePath.join(dir, ".sfci/results.sqlite");
      const l1 = new SqliteResultCache(l1Path);
      const composite = new CompositeResultCache(l1, remote);
      const hit = await composite.lookup("ts", ".", [entry.testId]);
      assert.equal(hit.get(entry.testId)?.length, 1);

      const backfilled = await l1.lookup("ts", ".", [entry.testId]);
      assert.equal(backfilled.get(entry.testId)?.length, 1);

      // Remote cache without hmacKey refuses lookups and writes
      const unsignedRemote = new HttpResultCache({ baseUrl, token: "tok" });
      assert.equal((await unsignedRemote.lookup("ts", ".", [entry.testId])).size, 0);

      // Read-only remote cache (PR mode) refuses writes while allowing verified lookups
      const roRemote = new HttpResultCache({ baseUrl, token: "tok", hmacKey, allowWrites: false });
      const roEntry = makeEntry({
        testId: "src/ro.test.ts::ro",
        file: "src/ro.test.ts",
        name: "ro",
        closureDigest: "d".repeat(64),
        record: {
          ...makeEntry().record,
          id: "src/ro.test.ts::ro",
          file: "src/ro.test.ts",
          name: "ro",
        },
      });
      await roRemote.store([roEntry]);
      assert.equal((await roRemote.lookup("ts", ".", [roEntry.testId])).size, 0);
    } finally {
      server.close();
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("never transmits secret-bearing test IDs on remote HTTP lookup", async () => {
    const seenLookupIds: string[] = [];
    const server = NodeHttp.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
        if (req.url === "/v1/lookup") {
          for (const id of body.testIds ?? []) seenLookupIds.push(String(id));
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ entries: [] }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");
    const baseUrl = `http://127.0.0.1:${addr.port}`;
    const prevSecret = process.env["API_SECRET_TOKEN"];
    try {
      process.env["API_SECRET_TOKEN"] = "top-secret-lookup-token-xyz";
      const remote = new HttpResultCache({ baseUrl, hmacKey: "hmac-key" });
      await remote.lookup("python", ".", [
        "test_auth.py::test_ok",
        "test_auth.py::test_param[top-secret-lookup-token-xyz]",
      ]);
      assert.deepEqual(seenLookupIds, ["test_auth.py::test_ok"]);
    } finally {
      if (prevSecret === undefined) delete process.env["API_SECRET_TOKEN"];
      else process.env["API_SECRET_TOKEN"] = prevSecret;
      server.close();
    }
  });
});
