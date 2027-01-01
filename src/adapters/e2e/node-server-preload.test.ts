import * as assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeHttp from "node:http";
import * as NodeHttp2 from "node:http2";
import * as NodeNet from "node:net";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import * as NodeURL from "node:url";
import {
  type ClientRequestRecord,
  mergeDistributedTraces,
  type ServerRequestSpan,
} from "../../domain/e2e-merge.ts";
import type { TestRecord } from "../../domain/types.ts";
import {
  findModuleMutators,
  parseHmacTrackedEnvKeys,
  SecretEnvProvenance,
  wrapBetterSqlite3Export,
  wrapMysql2Export,
  wrapPgExport,
  wrapPostgresExport,
} from "./node-server-preload.ts";
import {
  getAllReadTables,
  getAllWriteTables,
  PG_FK_CONSTRAINTS_QUERY,
  PG_TRIGGERS_QUERY,
  PG_VIEWS_QUERY,
  PgCatalogMetadata,
  parseSql,
} from "./sql-parser.ts";
import { NdjsonTraceCollector } from "./trace-collector.ts";

const PRELOAD_PATH = NodePath.resolve(
  NodePath.dirname(NodeURL.fileURLToPath(import.meta.url)),
  "node-server-preload.ts",
);

function makeTempDir(prefix: string): string {
  return NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), prefix));
}

function makeBaseTestRecord(id: string, name: string): TestRecord {
  return {
    id,
    file: "e2e.spec.ts",
    name,
    durationMs: 10,
    modules: [],
    functions: [],
    assets: [],
    envKeys: [],
    dirReads: [],
    unskippable: false,
  };
}

interface HttpResult {
  status: number;
  headers: NodeHttp.IncomingHttpHeaders;
  body: string;
}

function httpRequest(
  port: number,
  options: {
    method?: string | undefined;
    path: string;
    headers?: Record<string, string> | undefined;
    body?: string | undefined;
  },
): Promise<HttpResult> {
  return new Promise((resolve, reject) => {
    const req = NodeHttp.request(
      {
        host: "127.0.0.1",
        port,
        method: options.method ?? "GET",
        path: options.path,
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf-8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

interface SpawnedServer {
  proc: ChildProcess;
  port: number;
  stderr: () => string;
  killAndWait: (sig?: NodeJS.Signals) => Promise<void>;
}

async function startPreloadedServer(
  repoDir: string,
  serverRelPath: string,
  collectorDir: string,
  extraEnv: Record<string, string> = {},
): Promise<SpawnedServer> {
  const existingNodeOpts = process.env["NODE_OPTIONS"] ?? "";
  const importFlag = `--import ${NodeURL.pathToFileURL(PRELOAD_PATH).href}`;
  const nodeOptions = existingNodeOpts ? `${existingNodeOpts} ${importFlag}` : importFlag;

  const proc = spawn(process.execPath, [NodePath.join(repoDir, serverRelPath)], {
    cwd: repoDir,
    env: {
      ...process.env,
      ...extraEnv,
      NODE_OPTIONS: nodeOptions,
      SFCI_GIT_ROOT: repoDir,
      SFCI_TRACE_COLLECTOR_DIR: collectorDir,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stdoutBuf = "";
  let stderrBuf = "";
  proc.stderr?.on("data", (d: Buffer) => {
    stderrBuf += d.toString("utf-8");
  });

  const port = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => {
      proc.kill("SIGKILL");
      reject(new Error(`Server failed to start within 10s. stderr:\n${stderrBuf}`));
    }, 10_000);
    proc.stdout?.on("data", (d: Buffer) => {
      stdoutBuf += d.toString("utf-8");
      const m = /READY:(\d+)/.exec(stdoutBuf);
      if (m?.[1]) {
        clearTimeout(timer);
        resolve(Number(m[1]));
      }
    });
    proc.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Server exited early (${String(code)}). stderr:\n${stderrBuf}`));
    });
  });

  return {
    proc,
    port,
    stderr: () => stderrBuf,
    killAndWait: async (sig = "SIGKILL") => {
      if (proc.exitCode !== null || proc.signalCode !== null) return;
      const exitPromise = new Promise<void>((res) => proc.once("exit", () => res()));
      proc.kill(sig);
      await exitPromise;
    },
  };
}

// ============================================================================
// 1. Pure SQL Parser & PG Catalog Metadata Tests
// ============================================================================

describe("sql-parser: table extraction, wildcards, resets, and PG catalog expansion", () => {
  it("extracts tables from SELECT, JOIN, CTEs, subqueries, UNION, and IS DISTINCT FROM", () => {
    const r1 = parseSql(`
      -- line comment
      /* nested /* block */ comment */
      WITH active_users AS (
        SELECT id, org_id FROM "public"."Users" WHERE deleted_at IS DISTINCT FROM NULL
      )
      SELECT u.id, o.name, count(*) AS cnt
      FROM active_users u
      LEFT JOIN analytics.orgs o ON o.id = u.org_id
      WHERE EXISTS (SELECT 1 FROM \`permissions\` p WHERE p.user_id = u.id)
      UNION ALL
      SELECT id, name, 0 FROM legacy_users
    `);
    assert.equal(r1.wildcardRead, false);
    assert.equal(r1.wildcardWrite, false);
    assert.deepEqual(getAllReadTables(r1), [
      "analytics.orgs",
      "legacy_users",
      "permissions",
      "users",
    ]);
    assert.deepEqual(getAllWriteTables(r1), []);

    // Recursive CTE must not emit the self-referenced CTE name as a base table
    const rec = parseSql(`
      WITH RECURSIVE tree(id, parent_id) AS (
        SELECT id, parent_id FROM categories WHERE parent_id IS NULL
        UNION ALL
        SELECT c.id, c.parent_id FROM categories c JOIN tree t ON c.parent_id = t.id
      )
      SELECT id FROM tree
    `);
    assert.equal(rec.wildcardRead, false);
    assert.deepEqual(getAllReadTables(rec), ["categories"]);
  });

  it("extracts reads and writes from INSERT, REPLACE, UPDATE, multi-table UPDATE, DELETE, MERGE, and data-modifying CTEs", () => {
    const ins = parseSql("INSERT INTO public.orders (user_id) SELECT id FROM customers");
    assert.deepEqual(getAllWriteTables(ins), ["orders"]);
    assert.deepEqual(getAllReadTables(ins), ["customers"]);

    const rep = parseSql("REPLACE INTO `sessions` (id, token) VALUES (?, ?)");
    assert.deepEqual(getAllWriteTables(rep), ["sessions"]);

    const upd = parseSql("UPDATE items i SET qty = s.qty FROM stock s WHERE i.id = s.item_id");
    assert.deepEqual(getAllWriteTables(upd), ["items"]);
    assert.deepEqual(getAllReadTables(upd), ["items", "stock"]);

    const mysqlUpd = parseSql("UPDATE t1 INNER JOIN t2 ON t1.id = t2.id SET t1.v = t2.v");
    assert.deepEqual(getAllWriteTables(mysqlUpd), ["t1", "t2"]);
    assert.deepEqual(getAllReadTables(mysqlUpd), ["t1", "t2"]);

    const del = parseSql("DELETE FROM audit_logs WHERE created_at < $1");
    assert.deepEqual(getAllWriteTables(del), ["audit_logs"]);
    assert.deepEqual(getAllReadTables(del), ["audit_logs"]);

    const cteWrite = parseSql(
      "WITH inserted AS (INSERT INTO invoices (amt) VALUES ($1) RETURNING id) SELECT id FROM inserted",
    );
    assert.deepEqual(getAllWriteTables(cteWrite), ["invoices"]);
    assert.deepEqual(getAllReadTables(cteWrite), []);

    const merge = parseSql(
      "MERGE INTO targets t USING staging s ON t.id = s.id WHEN MATCHED THEN UPDATE SET v = s.v",
    );
    assert.deepEqual(getAllWriteTables(merge), ["targets"]);
    assert.deepEqual(getAllReadTables(merge), ["staging", "targets"]);
  });

  it("fails open with wildcard '*' on DDL, CALL, DO, UDFs, unparseable SQL, and MySQL conditional comments", () => {
    const cases = [
      "CREATE TABLE foo (id INT)",
      "ALTER TABLE users ADD COLUMN bio TEXT",
      "DROP TABLE users",
      "CALL rebuild_cache()",
      "DO $$ BEGIN PERFORM 1; END $$",
      "SELECT my_custom_udf(id) FROM users",
      "SELECT * FROM my_tvf(1)",
      "SELECT /* unterminated",
      "SELECT 'unterminated",
      "SELECT /*!50000 1 */ FROM users",
      "EXECUTE prepared_stmt(1)",
    ];
    for (const sql of cases) {
      const res = parseSql(sql);
      assert.equal(res.wildcardRead, true, `expected wildcardRead for: ${sql}`);
      assert.equal(res.wildcardWrite, true, `expected wildcardWrite for: ${sql}`);
      assert.deepEqual(getAllReadTables(res), ["*"]);
      assert.deepEqual(getAllWriteTables(res), ["*"]);
    }
    assert.equal(parseSql("CREATE TABLE foo (id INT)").isDdl, true);
    assert.equal(parseSql("ALTER TABLE users ADD COLUMN x INT").isDdl, true);
  });

  it("emits properly scoped TRUNCATE and DROP SCHEMA CASCADE reset barriers and transaction control", () => {
    const trunc = parseSql("TRUNCATE TABLE public.orders, items RESTART IDENTITY");
    assert.equal(trunc.wildcardWrite, false);
    assert.deepEqual(trunc.resets, [{ kind: "truncate", tables: ["items", "orders"] }]);

    const truncCascade = parseSql("TRUNCATE users CASCADE");
    assert.equal(truncCascade.wildcardWrite, true);
    assert.deepEqual(truncCascade.resets, [{ kind: "truncate", tables: ["users"] }]);

    const dropPublic = parseSql("DROP SCHEMA IF EXISTS public CASCADE");
    assert.equal(dropPublic.isDdl, true);
    assert.equal(dropPublic.wildcardWrite, true);
    assert.deepEqual(dropPublic.resets, [{ kind: "drop_schema_cascade", tables: ["*"] }]);

    const dropScratch = parseSql("DROP SCHEMA IF EXISTS scratch CASCADE");
    assert.equal(dropScratch.resets.length, 0);

    assert.equal(parseSql("BEGIN").txControl, "begin");
    assert.equal(parseSql("START TRANSACTION").txControl, "begin");
    assert.equal(parseSql("COMMIT").txControl, "commit");
    assert.equal(parseSql("ROLLBACK").txControl, "rollback");
    assert.equal(parseSql("ROLLBACK TO SAVEPOINT sp1").txControl, undefined);
  });

  it("expands PG views, triggers, and FK cascades/parents and fails open when incomplete", () => {
    const meta = new PgCatalogMetadata();
    meta.addViewRow(
      "public",
      "active_orders",
      "SELECT o.id FROM orders o JOIN users u ON u.id = o.user_id",
    );
    meta.addTriggerRow(
      "public",
      "invoices",
      "BEGIN INSERT INTO audit_log VALUES (NEW.id); RETURN NEW; END;",
    );
    meta.addFkRow("public", "order_items", "public", "orders", "NO ACTION", "CASCADE");

    assert.deepEqual(meta.expandReads(["active_orders"]), {
      tables: ["active_orders", "orders", "users"],
      wildcard: false,
    });
    assert.deepEqual(meta.expandWrites(["orders"]), {
      writes: ["order_items", "orders"],
      extraReads: ["orders"],
      wildcard: false,
    });
    assert.deepEqual(meta.expandWrites(["order_items"]), {
      writes: ["order_items"],
      extraReads: ["orders"],
      wildcard: false,
    });
    assert.equal(meta.expandWrites(["invoices"]).wildcard, true);

    meta.incomplete = true;
    assert.equal(meta.expandReads(["users"]).wildcard, true);
    assert.equal(meta.expandWrites(["users"]).wildcard, true);
  });
});

// ============================================================================
// 2. Oxc AST Module-Mutator & Secret Env Provenance Unit Tests
// ============================================================================

describe("node-server-preload pure helpers: Oxc module mutators & secret-env provenance", () => {
  it("detects module-level singleton mutations and imported singleton mutations without false positives", () => {
    const code = `
      import { sharedMap } from "./state.ts";
      let counter = 0;
      const cache = new Map();
      const items = [];
      const cfg = { mode: "a" };

      export function bumpCounter() { counter += 1; }
      export function setCache(k, v) { cache.set(k, v); }
      export function pushItem(x) { items.push(x); }
      export function setMode(m) { cfg.mode = m; }
      export function mutateImported(k, v) { sharedMap.set(k, v); }
      export function pureRead(k) {
        let local = 0;
        local++;
        const arr = [];
        arr.push(1);
        return [counter, cache.get(k), items.length, cfg.mode, local, arr.length];
      }
      export class Store {
        records = new Map();
        constructor() { this.records = new Map(); }
        add(k, v) { this.records.set(k, v); }
        read(k) { return this.records.get(k); }
      }
    `;
    const mutators = findModuleMutators("src/routes.ts", code);
    assert.ok(mutators.has("bumpCounter"), "expected bumpCounter to be a mutator");
    assert.ok(mutators.has("setCache"), "expected setCache to be a mutator");
    assert.ok(mutators.has("pushItem"), "expected pushItem to be a mutator");
    assert.ok(mutators.has("setMode"), "expected setMode to be a mutator");
    assert.ok(mutators.has("mutateImported"), "expected mutateImported to be a mutator");
    assert.ok(mutators.get("mutateImported")?.has("./state.ts"));
    assert.ok(mutators.has("Store.add"), "expected Store.add to be a mutator");

    assert.equal(mutators.has("pureRead"), false, "pureRead must not be flagged as mutator");
    assert.equal(mutators.has("Store.read"), false, "Store.read must not be flagged as mutator");
    assert.equal(
      mutators.has("Store.constructor"),
      false,
      "constructor must not be flagged as mutator",
    );
  });

  it("enforces strict secret-env provenance and >=32-byte hmac-tracked-env-keys", () => {
    const prov = new SecretEnvProvenance({
      STRIPE_API_KEY: "sk_live_ambient_secret_999",
      SFCI_HMAC_KEY: "0123456789abcdef0123456789abcdef",
      PATH: "/usr/bin",
    });

    // Ambient secret read -> unskippable
    assert.equal(
      prov.classifySecretRead("STRIPE_API_KEY", "sk_live_ambient_secret_999", "", new Set()),
      "unskippable",
    );

    // Synthesized in tracked repo file with clean value -> exempt
    prov.recordWrite("TEST_AUTH_TOKEN", "local-fixture-token-123", true);
    assert.equal(
      prov.classifySecretRead("TEST_AUTH_TOKEN", "local-fixture-token-123", "", new Set()),
      "exempt",
    );

    // Synthesized value that embeds an ambient secret -> unskippable!
    prov.recordWrite("WRAPPED_TOKEN", "prefix-sk_live_ambient_secret_999-suffix", true);
    assert.equal(
      prov.classifySecretRead(
        "WRAPPED_TOKEN",
        "prefix-sk_live_ambient_secret_999-suffix",
        "",
        new Set(),
      ),
      "unskippable",
    );

    // Synthesized from untracked/non-repo caller -> unskippable
    prov.recordWrite("UNTRACKED_SECRET", "abc12345", false);
    assert.equal(
      prov.classifySecretRead("UNTRACKED_SECRET", "abc12345", "", new Set()),
      "unskippable",
    );

    // Opt-in hmac-tracked-env-keys requires >= 32-byte SFCI_HMAC_KEY
    const tracked = parseHmacTrackedEnvKeys("STRIPE_API_KEY, JWT_SECRET");
    assert.equal(tracked.has("STRIPE_API_KEY"), true);
    assert.equal(tracked.has("JWT_SECRET"), true);
    assert.equal(
      prov.classifySecretRead("STRIPE_API_KEY", "sk_live_ambient_secret_999", "too-short", tracked),
      "unskippable",
    );
    assert.equal(
      prov.classifySecretRead(
        "STRIPE_API_KEY",
        "sk_live_ambient_secret_999",
        "0123456789abcdef0123456789abcdef",
        tracked,
      ),
      "hmac_tracked",
    );
  });
});

// ============================================================================
// 3. DB Driver Wrapper Unit Tests (better-sqlite3, pg, postgres, mysql2)
// ============================================================================

describe("node-server-preload DB driver wrappers", () => {
  it("wraps better-sqlite3 exec, prepare, and transaction commit/rollback", () => {
    const events: Array<{
      dbId: string;
      op: string;
      tables: string[];
      resetKind?: string | undefined;
    }> = [];
    const sink = {
      recordDbEvent: (
        dbId: string,
        op: "read" | "write" | "reset",
        tables: string[],
        resetKind?: "drop_schema_cascade" | "truncate" | "fresh_schema",
      ) => {
        events.push({ dbId, op, tables, resetKind });
      },
      recordSocketEvent: () => {},
      runInHookedDbConnect: <T>(
        _meta: { dbInstanceId: string; host: string; port: number },
        fn: () => T,
      ) => fn(),
      isInIntrospection: () => false,
      runInIntrospection: <T>(fn: () => T) => fn(),
    };

    class FakeStmt {
      sql: string;
      constructor(sql: string) {
        this.sql = sql;
      }
      run(): { changes: number } {
        return { changes: 1 };
      }
      all(): unknown[] {
        return [];
      }
      get(): unknown {
        return undefined;
      }
    }
    class FakeBetterSqlite {
      filename: string;
      constructor(filename: string) {
        this.filename = filename;
      }
      exec(_sql: string): this {
        return this;
      }
      prepare(sql: string): FakeStmt {
        return new FakeStmt(sql);
      }
      transaction<T extends (...args: unknown[]) => unknown>(fn: T): T {
        return fn;
      }
    }

    const Wrapped = wrapBetterSqlite3Export(FakeBetterSqlite, sink) as typeof FakeBetterSqlite;
    const db = new Wrapped(":memory:");
    db.exec("INSERT INTO notes (body) VALUES ('hi')");
    const stmt = db.prepare("SELECT * FROM notes WHERE id = ?");
    stmt.all();
    stmt.get();

    const tx = db.transaction(() => {
      db.exec("TRUNCATE TABLE notes");
    });
    tx();

    const reads = events.filter((e) => e.op === "read");
    const writes = events.filter((e) => e.op === "write");
    const resets = events.filter((e) => e.op === "reset");
    assert.equal(reads.length, 2);
    assert.deepEqual(reads[0]?.tables, ["notes"]);
    assert.ok(writes.some((w) => w.tables.includes("notes")));
    assert.equal(resets.length, 1);
    assert.deepEqual(resets[0]?.tables, ["notes"]);
    assert.equal(resets[0]?.resetKind, "truncate");
  });

  it("wraps pg Client with PG catalog view/trigger/FK introspection and DDL invalidation", async () => {
    const events: Array<{
      dbId: string;
      op: string;
      tables: string[];
      resetKind?: string | undefined;
    }> = [];
    const sockets: Array<{ host: string; port: number; hooked: boolean }> = [];
    let inIntrospection = false;
    const sink = {
      recordDbEvent: (
        dbId: string,
        op: "read" | "write" | "reset",
        tables: string[],
        resetKind?: "drop_schema_cascade" | "truncate" | "fresh_schema",
      ) => {
        events.push({ dbId, op, tables, resetKind });
      },
      recordSocketEvent: (host: string, port: number, hooked: boolean) => {
        sockets.push({ host, port, hooked });
      },
      runInHookedDbConnect: <T>(
        _meta: { dbInstanceId: string; host: string; port: number },
        fn: () => T,
      ) => fn(),
      isInIntrospection: () => inIntrospection,
      runInIntrospection: <T>(fn: () => T) => {
        const prev = inIntrospection;
        inIntrospection = true;
        try {
          return fn();
        } finally {
          inIntrospection = prev;
        }
      },
    };

    let introspectCount = 0;
    class FakePgClient {
      host: string;
      port: number;
      database: string;
      constructor(cfg: { host?: string; port?: number; database?: string } = {}) {
        this.host = cfg.host ?? "127.0.0.1";
        this.port = cfg.port ?? 5432;
        this.database = cfg.database ?? "appdb";
      }
      async connect(): Promise<void> {}
      async query(
        sqlOrCfg: string | { text: string },
      ): Promise<{ rows: Record<string, unknown>[] }> {
        const sql = typeof sqlOrCfg === "string" ? sqlOrCfg : sqlOrCfg.text;
        if (sql === PG_VIEWS_QUERY) {
          introspectCount += 1;
          return {
            rows: [
              { schemaname: "public", viewname: "v_users", definition: "SELECT id FROM users" },
            ],
          };
        }
        if (sql === PG_TRIGGERS_QUERY) {
          return {
            rows: [{ nspname: "public", relname: "orders", prosrc: "BEGIN RETURN NEW; END;" }],
          };
        }
        if (sql === PG_FK_CONSTRAINTS_QUERY) {
          return {
            rows: [
              {
                child_schema: "public",
                child_table: "line_items",
                parent_schema: "public",
                parent_table: "orders",
                update_rule: "NO ACTION",
                delete_rule: "CASCADE",
              },
            ],
          };
        }
        return { rows: [] };
      }
    }

    const wrappedPg = wrapPgExport({ Client: FakePgClient }, sink) as {
      Client: typeof FakePgClient;
    };
    const client = new wrappedPg.Client({ host: "127.0.0.1", port: 5432, database: "test_pg" });
    await client.connect();
    await client.query("SELECT * FROM v_users");
    await client.query("DELETE FROM orders WHERE id = $1");
    await client.query("ALTER TABLE users ADD COLUMN age INT");
    await client.query("SELECT * FROM v_users");

    assert.equal(introspectCount, 2, "DDL must invalidate cached PG catalog metadata");
    assert.ok(sockets.some((s) => s.host === "127.0.0.1" && s.port === 5432 && s.hooked));
    const viewRead = events.find((e) => e.op === "read" && e.tables.includes("v_users"));
    assert.deepEqual(viewRead?.tables, ["users", "v_users"]);
    const triggerWrite = events.find((e) => e.op === "write" && e.tables.includes("*"));
    assert.ok(triggerWrite, "trigger on orders must expand write to wildcard '*'");
  });

  it("wraps postgres tagged templates and mysql2 connections cleanly", async () => {
    const events: Array<{
      dbId: string;
      op: string;
      tables: string[];
      resetKind?: string | undefined;
    }> = [];
    let inIntrospection = false;
    const sink = {
      recordDbEvent: (
        dbId: string,
        op: "read" | "write" | "reset",
        tables: string[],
        resetKind?: "drop_schema_cascade" | "truncate" | "fresh_schema",
      ) => {
        events.push({ dbId, op, tables, resetKind });
      },
      recordSocketEvent: () => {},
      runInHookedDbConnect: <T>(
        _meta: { dbInstanceId: string; host: string; port: number },
        fn: () => T,
      ) => fn(),
      isInIntrospection: () => inIntrospection,
      runInIntrospection: <T>(fn: () => T) => {
        const prev = inIntrospection;
        inIntrospection = true;
        try {
          return fn();
        } finally {
          inIntrospection = prev;
        }
      },
    };

    // Fake porsager/postgres
    const fakePostgresFactory = (_url?: string) => {
      const sqlTag = async (_strings: TemplateStringsArray, ..._vals: unknown[]) => [];
      sqlTag.unsafe = async (query: string) => {
        if (
          query === PG_VIEWS_QUERY ||
          query === PG_TRIGGERS_QUERY ||
          query === PG_FK_CONSTRAINTS_QUERY
        ) {
          return [];
        }
        return [];
      };
      sqlTag.begin = async (fn: (tx: typeof sqlTag) => Promise<unknown>) => fn(sqlTag);
      return sqlTag;
    };
    const wrappedPostgres = wrapPostgresExport(
      fakePostgresFactory,
      sink,
    ) as typeof fakePostgresFactory;
    const sql = wrappedPostgres("postgres://user:pass@127.0.0.1:5432/mydb");
    await sql`SELECT id FROM accounts WHERE id = ${42}`;
    await sql.begin(async (tx) => {
      await tx.unsafe("INSERT INTO ledger (amount) VALUES (10)");
    });

    assert.ok(
      events.some(
        (e) =>
          e.dbId === "pg:127.0.0.1:5432/mydb" && e.op === "read" && e.tables.includes("accounts"),
      ),
    );
    assert.ok(
      events.some(
        (e) =>
          e.dbId === "pg:127.0.0.1:5432/mydb" && e.op === "write" && e.tables.includes("ledger"),
      ),
    );
    assert.ok(
      !events.some((e) => e.dbId.includes("pass")),
      "credentials must never appear in dbInstanceId",
    );

    // Fake mysql2/promise
    const fakeMysql2 = {
      createConnection: async (_cfg: { host?: string; port?: number; database?: string }) => ({
        query: async (_q: string, _params?: unknown[]) => [[], []],
        execute: async (_q: string, _params?: unknown[]) => [[], []],
        beginTransaction: async () => {},
        commit: async () => {},
        rollback: async () => {},
      }),
    };
    const wrappedMysql2 = wrapMysql2Export(fakeMysql2, sink) as typeof fakeMysql2;
    const mconn = await wrappedMysql2.createConnection({
      host: "127.0.0.1",
      port: 3306,
      database: "shop",
    });
    await mconn.execute("SELECT * FROM `products` WHERE id = ?", [1]);
    await mconn.query("CALL refresh_totals()");

    assert.ok(
      events.some(
        (e) =>
          e.dbId === "mysql:127.0.0.1:3306/shop" &&
          e.op === "read" &&
          e.tables.includes("products"),
      ),
    );
    assert.ok(
      events.some(
        (e) => e.dbId === "mysql:127.0.0.1:3306/shop" && e.op === "write" && e.tables.includes("*"),
      ),
    );

    // Dynamic table interpolation in postgres tagged template fails open to '*'
    const dynTbl = "dynamic_table";
    await sql`SELECT * FROM ${dynTbl}`;
    assert.ok(
      events.some(
        (e) => e.dbId === "pg:127.0.0.1:5432/mydb" && e.op === "read" && e.tables.includes("*"),
      ),
      "dynamic table interpolation must fail open with wildcard '*'",
    );
  });

  it("fails open with wildcard '*' when PG catalog introspection errors", async () => {
    const events: Array<{ dbId: string; op: string; tables: string[] }> = [];
    let inIntrospection = false;
    const sink = {
      recordDbEvent: (dbId: string, op: "read" | "write" | "reset", tables: string[]) => {
        events.push({ dbId, op, tables });
      },
      recordSocketEvent: () => {},
      runInHookedDbConnect: <T>(
        _meta: { dbInstanceId: string; host: string; port: number },
        fn: () => T,
      ) => fn(),
      isInIntrospection: () => inIntrospection,
      runInIntrospection: <T>(fn: () => T) => {
        const prev = inIntrospection;
        inIntrospection = true;
        try {
          return fn();
        } finally {
          inIntrospection = prev;
        }
      },
    };
    class FailingCatalogPgClient {
      async connect(): Promise<void> {}
      async query(sql: string): Promise<{ rows: unknown[] }> {
        if (sql.includes("pg_views") || sql.includes("pg_trigger")) {
          throw new Error("permission denied");
        }
        return { rows: [] };
      }
    }
    const wrapped = wrapPgExport({ Client: FailingCatalogPgClient }, sink) as {
      Client: typeof FailingCatalogPgClient;
    };
    const client = new wrapped.Client();
    await client.connect();
    await client.query("SELECT * FROM users");
    assert.ok(events.some((e) => e.op === "read" && e.tables.includes("*")));
  });
});

// ============================================================================
// 4. Real Zero-App-Edit NODE_OPTIONS=--import Server Integration Tests
// ============================================================================

describe("node-server-preload end-to-end NODE_OPTIONS=--import server tracing", () => {
  it("captures per-request IO parity, V8 route isolation, CORS preflight, header/query stripping, WS socket.emit ALS, SSE ALS, and synchronous HEAD /__sfci_flush before SIGKILL", async () => {
    const repoDir = makeTempDir("sfci-node-e2e-main-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(NodePath.join(repoDir, "data", "sub"), { recursive: true });
    NodeFS.mkdirSync(collectorDir, { recursive: true });

    NodeFS.writeFileSync(NodePath.join(repoDir, "data", "template.json"), '{"title":"hello"}');
    NodeFS.writeFileSync(NodePath.join(repoDir, "data", "meta.txt"), "meta-v1");
    NodeFS.writeFileSync(NodePath.join(repoDir, "data", "ws-msg.txt"), "ws-payload-v1");
    NodeFS.writeFileSync(NodePath.join(repoDir, "data", "sse-tick.txt"), "sse-tick-v1");
    NodeFS.writeFileSync(NodePath.join(repoDir, "data", "sub", "item.txt"), "item");

    NodeFS.writeFileSync(
      NodePath.join(repoDir, "routes.mjs"),
      `
import * as fs from "node:fs";
import * as fsp from "node:fs/promises";
import * as path from "node:path";
import * as http from "node:http";
import * as net from "node:net";
import { execFileSync } from "node:child_process";

const ROOT = process.cwd();

export async function handleRouteA() {
  const raw = fs.readFileSync(path.join(ROOT, "data", "template.json"), "utf-8");
  await fsp.stat(path.join(ROOT, "data", "meta.txt"));
  fs.readdirSync(path.join(ROOT, "data", "sub"));
  const mode = process.env.APP_MODE || "default";
  return JSON.stringify({ raw, mode });
}

export function handleRouteB() {
  return JSON.stringify({ ok: "route-b" });
}

export function handleSecretEnv() {
  return JSON.stringify({ len: (process.env.STRIPE_SECRET_KEY || "").length });
}

export function handleHmacTrackedEnv() {
  return JSON.stringify({ len: (process.env.TRACKED_API_TOKEN || "").length });
}

export function handleFullEnv() {
  return JSON.stringify({ count: Object.keys(process.env).length });
}

export function handleSubprocess() {
  const out = execFileSync(process.execPath, ["-e", "process.stdout.write('ok')"], { encoding: "utf-8" });
  return JSON.stringify({ out });
}

export function handleRedisSocket(redisPort) {
  return new Promise((resolve) => {
    const sock = net.connect({ host: "127.0.0.1", port: redisPort }, () => {
      sock.resume();
      sock.end("PING\\r\\n");
    });
    sock.on("close", () => resolve(JSON.stringify({ redis: true })));
    sock.on("error", () => resolve(JSON.stringify({ redis: false })));
  });
}

export async function handleFetchExternal(extPort) {
  const r = await fetch("http://127.0.0.1:" + extPort + "/ping");
  return await r.text();
}

export function handleWsFrame() {
  return fs.readFileSync(path.join(ROOT, "data", "ws-msg.txt"), "utf-8");
}

export function handleSseTick() {
  return fs.readFileSync(path.join(ROOT, "data", "sse-tick.txt"), "utf-8");
}

export function handleHttpRequestExternal(extPort) {
  return new Promise((resolve) => {
    const req = http.request({ host: "127.0.0.1", port: extPort, path: "/ping" }, (res) => {
      res.resume();
      res.on("end", () => resolve("ok"));
    });
    req.on("error", () => resolve("err"));
    req.end();
  });
}
`,
    );

    NodeFS.writeFileSync(
      NodePath.join(repoDir, "server.mjs"),
      `
import * as http from "node:http";
import * as crypto from "node:crypto";
import {
  handleRouteA,
  handleRouteB,
  handleSecretEnv,
  handleHmacTrackedEnv,
  handleFullEnv,
  handleSubprocess,
  handleRedisSocket,
  handleFetchExternal,
  handleHttpRequestExternal,
  handleWsFrame,
  handleSseTick,
} from "./routes.mjs";

const extPort = Number(process.env.TEST_EXT_PORT || "0");
const redisPort = Number(process.env.TEST_REDIS_PORT || "0");

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    const origin = req.headers["origin"] || "";
    if (origin === "http://allowed.local") {
      res.setHeader("Access-Control-Allow-Origin", origin);
      const acrh = req.headers["access-control-request-headers"];
      if (acrh) res.setHeader("Access-Control-Allow-Headers", acrh);
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(403);
    res.end("forbidden");
    return;
  }

  const url = req.url || "/";
  if (url === "/inspect-headers") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({
      hasTid: "x-sfci-test-id" in req.headers,
      hasRid: "x-sfci-req-id" in req.headers,
      rawHasSfci: req.rawHeaders.some((h) => h.toLowerCase().startsWith("x-sfci-")),
      url: req.url,
    }));
    return;
  }
  if (url === "/route-a") {
    res.writeHead(200);
    res.end(await handleRouteA());
    return;
  }
  if (url === "/route-b") {
    res.writeHead(200);
    res.end(handleRouteB());
    return;
  }
  if (url === "/secret") {
    res.writeHead(200);
    res.end(handleSecretEnv());
    return;
  }
  if (url === "/hmac-tracked") {
    res.writeHead(200);
    res.end(handleHmacTrackedEnv());
    return;
  }
  if (url === "/full-env") {
    res.writeHead(200);
    res.end(handleFullEnv());
    return;
  }
  if (url === "/subproc") {
    res.writeHead(200);
    res.end(handleSubprocess());
    return;
  }
  if (url === "/redis") {
    res.writeHead(200);
    res.end(await handleRedisSocket(redisPort));
    return;
  }
  if (url === "/fetch-ext") {
    res.writeHead(200);
    res.end(await handleFetchExternal(extPort));
    return;
  }
  if (url === "/http-ext") {
    res.writeHead(200);
    res.end(await handleHttpRequestExternal(extPort));
    return;
  }
  if (url === "/sse") {
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
    let ticks = 0;
    const iv = setInterval(() => {
      ticks += 1;
      const payload = ticks === 2 ? handleSseTick() : "tick-" + ticks;
      res.write("data: " + payload + "\\n\\n");
      if (ticks >= 3) {
        clearInterval(iv);
        res.end();
      }
    }, 15);
    return;
  }
  res.writeHead(404);
  res.end("not found");
});

server.on("upgrade", (req, socket) => {
  const key = req.headers["sec-websocket-key"] || "";
  const accept = crypto
    .createHash("sha1")
    .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    .digest("base64");
  const cleanUrl = req.url || "";
  socket.write(
    "HTTP/1.1 101 Switching Protocols\\r\\n" +
    "Upgrade: websocket\\r\\n" +
    "Connection: Upgrade\\r\\n" +
    "Sec-WebSocket-Accept: " + accept + "\\r\\n" +
    "X-Seen-Url: " + cleanUrl + "\\r\\n\\r\\n"
  );
  socket.on("data", () => {
    const val = handleWsFrame();
    socket.write(val);
    socket.end();
  });
});

server.listen(0, "127.0.0.1", () => {
  const addr = server.address();
  console.log("READY:" + addr.port);
});
`,
    );

    // Auxiliary mock Redis TCP server and external HTTP server
    const redisServer = NodeNet.createServer((sock) => {
      sock.on("data", () => sock.end("+PONG\r\n"));
    });
    const extHttpServer = NodeHttp.createServer((_req, res) => {
      res.writeHead(200, { connection: "keep-alive" });
      res.end("pong");
    });

    await new Promise<void>((r) => redisServer.listen(0, "127.0.0.1", () => r()));
    await new Promise<void>((r) => extHttpServer.listen(0, "127.0.0.1", () => r()));
    const redisAddr = redisServer.address();
    const extAddr = extHttpServer.address();
    const redisPort = typeof redisAddr === "object" && redisAddr ? redisAddr.port : 0;
    const extPort = typeof extAddr === "object" && extAddr ? extAddr.port : 0;

    const secretVal = "sk_live_never_persist_xyz987654";
    const hmacKey = "0123456789abcdef0123456789abcdef";

    const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir, {
      APP_MODE: "staging",
      STRIPE_SECRET_KEY: secretVal,
      TRACKED_API_TOKEN: "tok_tracked_value_123456",
      SFCI_HMAC_KEY: hmacKey,
      SFCI_HMAC_TRACKED_ENV_KEYS: "TRACKED_API_TOKEN",
      TEST_REDIS_PORT: String(redisPort),
      TEST_EXT_PORT: String(extPort),
    });

    try {
      // 1. Header & query stripping check
      const inspectRes = await httpRequest(srv.port, {
        path: "/inspect-headers?__sfci_tid=tok-inspect&__sfci_rid=req-inspect",
        headers: { "x-sfci-test-id": "tok-inspect", "x-sfci-req-id": "req-inspect" },
      });
      assert.equal(inspectRes.status, 200);
      assert.deepEqual(JSON.parse(inspectRes.body), {
        hasTid: false,
        hasRid: false,
        rawHasSfci: false,
        url: "/inspect-headers",
      });

      // 2. CORS OPTIONS preflight rewrite (allowed origin + refused origin)
      const corsOk = await httpRequest(srv.port, {
        method: "OPTIONS",
        path: "/route-a",
        headers: {
          origin: "http://allowed.local",
          "access-control-request-headers": "content-type, x-sfci-test-id, x-sfci-req-id",
        },
      });
      assert.equal(corsOk.status, 204);
      const allowHdrs = String(corsOk.headers["access-control-allow-headers"] ?? "").toLowerCase();
      assert.ok(allowHdrs.includes("content-type"));
      assert.ok(allowHdrs.includes("x-sfci-test-id"));
      assert.ok(allowHdrs.includes("x-sfci-req-id"));

      const corsDenied = await httpRequest(srv.port, {
        method: "OPTIONS",
        path: "/route-a",
        headers: {
          origin: "http://evil.local",
          "access-control-request-headers": "x-sfci-test-id",
        },
      });
      assert.equal(corsDenied.status, 403);
      assert.equal(corsDenied.headers["access-control-allow-origin"], undefined);

      // 3. Route A (IO parity) & Route B (isolated)
      assert.equal(
        (
          await httpRequest(srv.port, {
            path: "/route-a",
            headers: { "x-sfci-test-id": "tok-a", "x-sfci-req-id": "req-a" },
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await httpRequest(srv.port, {
            path: "/route-b",
            headers: { "x-sfci-test-id": "tok-b", "x-sfci-req-id": "req-b" },
          })
        ).status,
        200,
      );

      // 4. Secret env, hmac-tracked env, full env, subprocess, Redis socket, fetch keep-alive x2, http.request
      await httpRequest(srv.port, {
        path: "/secret",
        headers: { "x-sfci-test-id": "tok-secret", "x-sfci-req-id": "req-secret" },
      });
      await httpRequest(srv.port, {
        path: "/hmac-tracked",
        headers: { "x-sfci-test-id": "tok-hmac", "x-sfci-req-id": "req-hmac" },
      });
      await httpRequest(srv.port, {
        path: "/full-env",
        headers: { "x-sfci-test-id": "tok-fullenv", "x-sfci-req-id": "req-fullenv" },
      });
      await httpRequest(srv.port, {
        path: "/subproc",
        headers: { "x-sfci-test-id": "tok-subproc", "x-sfci-req-id": "req-subproc" },
      });
      await httpRequest(srv.port, {
        path: "/redis",
        headers: { "x-sfci-test-id": "tok-redis", "x-sfci-req-id": "req-redis" },
      });
      await httpRequest(srv.port, {
        path: "/fetch-ext",
        headers: { "x-sfci-test-id": "tok-fetch1", "x-sfci-req-id": "req-fetch1" },
      });
      await httpRequest(srv.port, {
        path: "/fetch-ext",
        headers: { "x-sfci-test-id": "tok-fetch2", "x-sfci-req-id": "req-fetch2" },
      });
      await httpRequest(srv.port, {
        path: "/http-ext",
        headers: { "x-sfci-test-id": "tok-httpext", "x-sfci-req-id": "req-httpext" },
      });

      // 5. SSE stream preserving ALS across setInterval ticks
      const sseRes = await httpRequest(srv.port, {
        path: "/sse",
        headers: { "x-sfci-test-id": "tok-sse", "x-sfci-req-id": "req-sse" },
      });
      assert.equal(sseRes.status, 200);
      assert.ok(sseRes.body.includes("sse-tick-v1"));

      // 6. WebSocket upgrade with ?__sfci_tid & ?__sfci_rid stripped + post-upgrade frame ALS
      const wsSeen = await new Promise<string>((resolve, reject) => {
        const sock = NodeNet.connect({ host: "127.0.0.1", port: srv.port }, () => {
          sock.write(
            "GET /ws?room=1&__sfci_tid=tok-ws&__sfci_rid=req-ws HTTP/1.1\r\n" +
              "Host: 127.0.0.1\r\n" +
              "Upgrade: websocket\r\n" +
              "Connection: Upgrade\r\n" +
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
              "Sec-WebSocket-Version: 13\r\n\r\n",
          );
        });
        let buf = "";
        let sentFrame = false;
        sock.on("data", (chunk) => {
          buf += chunk.toString("utf-8");
          if (!sentFrame && buf.includes("\r\n\r\n")) {
            sentFrame = true;
            // Send a post-upgrade data frame after a brief delay so ALS must come from socket.emit wrapper
            setTimeout(() => sock.write("hello-frame"), 20);
          }
        });
        sock.on("end", () => resolve(buf));
        sock.on("error", reject);
      });
      assert.ok(
        wsSeen.includes("X-Seen-Url: /ws?room=1\r\n"),
        `WS URL must be stripped: ${wsSeen}`,
      );
      assert.ok(wsSeen.includes("ws-payload-v1"));

      // 7. Synchronous HEAD /__sfci_flush -> 204 then immediate SIGKILL
      const flushRes = await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      assert.equal(flushRes.status, 204);
      await srv.killAndWait("SIGKILL");

      // Verify raw NDJSON contains zero plaintext secrets or HMAC key
      const files = NodeFS.readdirSync(collectorDir).filter((f) => f.endsWith(".ndjson"));
      assert.equal(files.length, 1);
      const rawNdjson = NodeFS.readFileSync(NodePath.join(collectorDir, files[0] ?? ""), "utf-8");
      assert.equal(
        rawNdjson.includes(secretVal),
        false,
        "secret value must never be written to NDJSON",
      );
      assert.equal(
        rawNdjson.includes(hmacKey),
        false,
        "SFCI_HMAC_KEY must never be written to NDJSON",
      );

      // Parse via canonical NdjsonTraceCollector
      const collection = new NdjsonTraceCollector({
        STRIPE_SECRET_KEY: secretVal,
        SFCI_HMAC_KEY: hmacKey,
      }).load(collectorDir);
      assert.deepEqual(collection.truncatedFiles, []);
      assert.equal(collection.corruptLines, 0);
      assert.equal(collection.scrubbed, false);

      const reqSpans = collection.spans.filter(
        (s): s is ServerRequestSpan => s.kind === "server_request",
      );
      const byToken = (tok: string) => reqSpans.filter((s) => s.testToken === tok);

      const spanA = byToken("tok-a")[0];
      assert.ok(spanA, "expected server_request for tok-a");
      assert.equal(spanA.completed, true);
      assert.equal(spanA.unskippable ?? false, false);
      assert.ok(spanA.assets?.includes("data/template.json"));
      assert.ok(spanA.assets?.includes("data/meta.txt"));
      assert.ok(spanA.dirReads?.includes("data/sub"));
      assert.ok(spanA.envKeys?.includes("APP_MODE"));
      assert.ok(spanA.functions?.includes("routes.mjs::handleRouteA"));
      assert.equal(spanA.functions?.includes("routes.mjs::handleRouteB") ?? false, false);

      const spanB = byToken("tok-b")[0];
      assert.ok(spanB, "expected server_request for tok-b");
      assert.equal(spanB.unskippable ?? false, false);
      assert.ok(spanB.functions?.includes("routes.mjs::handleRouteB"));
      assert.equal(spanB.functions?.includes("routes.mjs::handleRouteA") ?? false, false);
      assert.equal(spanB.assets?.includes("data/template.json") ?? false, false);

      assert.equal(byToken("tok-secret")[0]?.unskippable, true);
      assert.equal(byToken("tok-secret")[0]?.unskippableReason, "secret-env");

      assert.equal(byToken("tok-hmac")[0]?.unskippable ?? false, false);
      assert.ok(byToken("tok-hmac")[0]?.envKeys?.includes("TRACKED_API_TOKEN"));

      assert.equal(byToken("tok-fullenv")[0]?.unskippable, true);
      assert.equal(byToken("tok-fullenv")[0]?.unskippableReason, "full-env");

      assert.equal(byToken("tok-subproc")[0]?.unskippable, true);
      assert.equal(byToken("tok-subproc")[0]?.unskippableReason, "subprocess");

      assert.equal(byToken("tok-redis")[0]?.unskippable, true);
      assert.equal(byToken("tok-redis")[0]?.unskippableReason, "external-socket");

      assert.equal(byToken("tok-fetch1")[0]?.unskippable, true);
      assert.equal(byToken("tok-fetch1")[0]?.unskippableReason, "external-socket");
      assert.equal(byToken("tok-fetch2")[0]?.unskippable, true);
      assert.equal(byToken("tok-fetch2")[0]?.unskippableReason, "external-socket");

      assert.equal(byToken("tok-httpext")[0]?.unskippable, true);
      assert.equal(byToken("tok-httpext")[0]?.unskippableReason, "external-socket");

      const sseSpan = byToken("tok-sse")[0];
      assert.ok(sseSpan, "expected SSE server_request");
      assert.equal(sseSpan.completed, true);
      assert.ok(sseSpan.assets?.includes("data/sse-tick.txt"));
      assert.ok(sseSpan.functions?.includes("routes.mjs::handleSseTick"));

      const wsSpans = byToken("tok-ws");
      assert.ok(wsSpans.length >= 1, "expected WS server_request");
      const wsAssets = wsSpans.flatMap((s) => s.assets ?? []);
      const wsFuncs = wsSpans.flatMap((s) => s.functions ?? []);
      assert.ok(
        wsAssets.includes("data/ws-msg.txt"),
        `WS frame asset missing: ${JSON.stringify(wsAssets)}`,
      );
      assert.ok(
        wsFuncs.includes("routes.mjs::handleWsFrame"),
        `WS frame fn missing: ${JSON.stringify(wsFuncs)}`,
      );
    } finally {
      await srv.killAndWait("SIGKILL");
      redisServer.close();
      extHttpServer.close();
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("handles concurrent V8 overlap fan-out, Oxc singleton mutator propagation, node:sqlite DB closure, and background timer mutators", async () => {
    const repoDir = makeTempDir("sfci-node-e2e-state-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(collectorDir, { recursive: true });

    NodeFS.writeFileSync(
      NodePath.join(repoDir, "state.mjs"),
      `
const memCache = new Map();

export function writeCache(k, v) {
  memCache.set(k, v);
}

export function readCache(k) {
  return memCache.get(k) || "miss";
}

export function bgTickMutate() {
  memCache.set("bg", String(Date.now()));
}
`,
    );

    NodeFS.writeFileSync(
      NodePath.join(repoDir, "server.mjs"),
      `
import * as http from "node:http";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { writeCache, readCache, bgTickMutate } from "./state.mjs";

const db = new DatabaseSync(path.join(process.cwd(), "app.db"));
db.exec("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT)");
db.exec("CREATE TABLE IF NOT EXISTS other (id INTEGER PRIMARY KEY, val TEXT)");
const insertItem = db.prepare("INSERT INTO items (name) VALUES (?)");
const selectItems = db.prepare("SELECT * FROM items");
const selectOther = db.prepare("SELECT * FROM other");

export async function slowRouteOne() {
  await new Promise((r) => setTimeout(r, 50));
  return "one";
}
export async function slowRouteTwo() {
  await new Promise((r) => setTimeout(r, 50));
  return "two";
}
export function isolatedHealth() {
  return "ok";
}

if (process.env.ENABLE_BG_MUTATOR === "1") {
  setInterval(() => {
    bgTickMutate();
  }, 25);
}

const server = http.createServer(async (req, res) => {
  if (req.url === "/cache-write") {
    writeCache("k1", "v1");
    res.writeHead(200);
    res.end("written");
    return;
  }
  if (req.url === "/cache-read") {
    res.writeHead(200);
    res.end(readCache("k1"));
    return;
  }
  if (req.url === "/health") {
    res.writeHead(200);
    res.end(isolatedHealth());
    return;
  }
  if (req.url === "/slow-1") {
    res.writeHead(200);
    res.end(await slowRouteOne());
    return;
  }
  if (req.url === "/slow-2") {
    res.writeHead(200);
    res.end(await slowRouteTwo());
    return;
  }
  if (req.url === "/db-write") {
    insertItem.run("widget");
    res.writeHead(200);
    res.end("inserted");
    return;
  }
  if (req.url === "/db-read") {
    res.writeHead(200);
    res.end(JSON.stringify(selectItems.all()));
    return;
  }
  if (req.url === "/db-other") {
    res.writeHead(200);
    res.end(JSON.stringify(selectOther.all()));
    return;
  }
  res.writeHead(404);
  res.end();
});

server.listen(0, "127.0.0.1", () => {
  const addr = server.address();
  console.log("READY:" + addr.port);
});
`,
    );

    const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir);
    try {
      // Singleton mutator propagation: write -> read inherits write, health stays clean
      await httpRequest(srv.port, {
        path: "/cache-write",
        headers: { "x-sfci-test-id": "t-w", "x-sfci-req-id": "r-w" },
      });
      await httpRequest(srv.port, {
        path: "/cache-read",
        headers: { "x-sfci-test-id": "t-r", "x-sfci-req-id": "r-r" },
      });
      await httpRequest(srv.port, {
        path: "/health",
        headers: { "x-sfci-test-id": "t-h", "x-sfci-req-id": "r-h" },
      });

      // Concurrent V8 overlap fan-out
      await Promise.all([
        httpRequest(srv.port, {
          path: "/slow-1",
          headers: { "x-sfci-test-id": "t-c1", "x-sfci-req-id": "r-c1" },
        }),
        httpRequest(srv.port, {
          path: "/slow-2",
          headers: { "x-sfci-test-id": "t-c2", "x-sfci-req-id": "r-c2" },
        }),
      ]);

      // node:sqlite DB R/W causal closure
      await httpRequest(srv.port, {
        path: "/db-write",
        headers: { "x-sfci-test-id": "t-dbw", "x-sfci-req-id": "r-dbw" },
      });
      await httpRequest(srv.port, {
        path: "/db-read",
        headers: { "x-sfci-test-id": "t-dbr", "x-sfci-req-id": "r-dbr" },
      });
      await httpRequest(srv.port, {
        path: "/db-other",
        headers: { "x-sfci-test-id": "t-dbo", "x-sfci-req-id": "r-dbo" },
      });

      assert.equal(
        (await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" })).status,
        204,
      );
      await srv.killAndWait("SIGKILL");

      const col = new NdjsonTraceCollector().load(collectorDir);
      assert.deepEqual(col.truncatedFiles, []);
      const reqSpans = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");

      const wSpan = reqSpans.find((s) => s.testToken === "t-w");
      const rSpan = reqSpans.find((s) => s.testToken === "t-r");
      const hSpan = reqSpans.find((s) => s.testToken === "t-h");
      assert.ok(wSpan?.mutates?.includes("node-mod:state.mjs"));
      assert.equal(wSpan?.mutatesState, true);
      assert.ok(
        rSpan?.functions?.includes("state.mjs::writeCache"),
        `readCache request must inherit prior writeCache mutator: ${JSON.stringify(rSpan?.functions)}`,
      );
      assert.equal(hSpan?.functions?.includes("state.mjs::writeCache") ?? false, false);

      // Overlap fan-out: both concurrent tests capture both slow routes
      const c1Span = reqSpans.find((s) => s.testToken === "t-c1");
      const c2Span = reqSpans.find((s) => s.testToken === "t-c2");
      assert.ok(c1Span?.functions?.includes("server.mjs::slowRouteOne"));
      assert.ok(c1Span?.functions?.includes("server.mjs::slowRouteTwo"));
      assert.ok(c2Span?.functions?.includes("server.mjs::slowRouteOne"));
      assert.ok(c2Span?.functions?.includes("server.mjs::slowRouteTwo"));

      // Merge DB spans through canonical mergeDistributedTraces (include all tokens so prior requests are attributed)
      const tests: TestRecord[] = [
        makeBaseTestRecord("cache-write", "cache write"),
        makeBaseTestRecord("cache-read", "cache read"),
        makeBaseTestRecord("health", "health"),
        makeBaseTestRecord("slow-1", "slow 1"),
        makeBaseTestRecord("slow-2", "slow 2"),
        makeBaseTestRecord("db-write", "db write"),
        makeBaseTestRecord("db-read", "db read"),
        makeBaseTestRecord("db-other", "db other"),
      ];
      const clientReqs: ClientRequestRecord[] = [
        { testToken: "t-w", reqId: "r-w", host: "127.0.0.1", port: srv.port, finished: true },
        { testToken: "t-r", reqId: "r-r", host: "127.0.0.1", port: srv.port, finished: true },
        { testToken: "t-h", reqId: "r-h", host: "127.0.0.1", port: srv.port, finished: true },
        { testToken: "t-c1", reqId: "r-c1", host: "127.0.0.1", port: srv.port, finished: true },
        { testToken: "t-c2", reqId: "r-c2", host: "127.0.0.1", port: srv.port, finished: true },
        { testToken: "t-dbw", reqId: "r-dbw", host: "127.0.0.1", port: srv.port, finished: true },
        { testToken: "t-dbr", reqId: "r-dbr", host: "127.0.0.1", port: srv.port, finished: true },
        { testToken: "t-dbo", reqId: "r-dbo", host: "127.0.0.1", port: srv.port, finished: true },
      ];
      const merged = mergeDistributedTraces(tests, col.spans, clientReqs, {
        "t-w": { testId: "cache-write", workerId: "w0", order: 1 },
        "t-r": { testId: "cache-read", workerId: "w0", order: 2 },
        "t-h": { testId: "health", workerId: "w0", order: 3 },
        "t-c1": { testId: "slow-1", workerId: "w0", order: 4 },
        "t-c2": { testId: "slow-2", workerId: "w0", order: 5 },
        "t-dbw": { testId: "db-write", workerId: "w0", order: 6 },
        "t-dbr": { testId: "db-read", workerId: "w0", order: 7 },
        "t-dbo": { testId: "db-other", workerId: "w0", order: 8 },
      });
      const dbWriteRec = merged.find((t) => t.id === "db-write");
      const dbReadRec = merged.find((t) => t.id === "db-read");
      const dbOtherRec = merged.find((t) => t.id === "db-other");
      assert.ok(dbWriteRec?.dbWrites?.some((w) => w.endsWith("::items")));
      assert.ok(dbReadRec?.dbReads?.some((r) => r.endsWith("::items")));
      assert.ok(dbOtherRec?.dbReads?.some((r) => r.endsWith("::other")));
      assert.equal(dbReadRec?.unskippable, false);
      assert.equal(dbOtherRec?.unskippable, false);

      // Now test post-boot context-less repo background timer mutator
      const bgCollector = NodePath.join(repoDir, ".collector-bg");
      NodeFS.mkdirSync(bgCollector, { recursive: true });
      const bgSrv = await startPreloadedServer(repoDir, "server.mjs", bgCollector, {
        ENABLE_BG_MUTATOR: "1",
      });
      try {
        await httpRequest(bgSrv.port, {
          path: "/health",
          headers: { "x-sfci-test-id": "t-bg", "x-sfci-req-id": "r-bg" },
        });
        await new Promise((r) => setTimeout(r, 90));
        await httpRequest(bgSrv.port, { method: "HEAD", path: "/__sfci_flush" });
        await bgSrv.killAndWait("SIGKILL");

        const bgCol = new NdjsonTraceCollector().load(bgCollector);
        const bgFrames = bgCol.spans.filter((s) => s.kind === "background_frame");
        assert.ok(
          bgFrames.some((f) => f.hasRepoCode && f.mutatesState === true),
          `expected mutating background_frame span, got: ${JSON.stringify(bgFrames)}`,
        );

        const mergedBg = mergeDistributedTraces(
          [makeBaseTestRecord("health-test", "health")],
          bgCol.spans,
          [
            {
              testToken: "t-bg",
              reqId: "r-bg",
              host: "127.0.0.1",
              port: bgSrv.port,
              finished: true,
            },
          ],
          { "t-bg": "health-test" },
        );
        assert.equal(mergedBg[0]?.unskippable, true);
        assert.equal(mergedBg[0]?.unskippableReason, "background-worker");
      } finally {
        await bgSrv.killAndWait("SIGKILL");
      }
    } finally {
      await srv.killAndWait("SIGKILL");
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("patches http2.createServer for header stripping, stream/request tracing, and synchronous HEAD /__sfci_flush", async () => {
    const repoDir = makeTempDir("sfci-node-e2e-h2-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(collectorDir, { recursive: true });

    NodeFS.writeFileSync(
      NodePath.join(repoDir, "h2-server.mjs"),
      `
import * as http2 from "node:http2";

export function h2BusinessLogic() {
  return "h2-ok";
}

const server = http2.createServer((req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({
    hasTid: "x-sfci-test-id" in req.headers,
    hasRid: "x-sfci-req-id" in req.headers,
    val: h2BusinessLogic(),
  }));
});

server.listen(0, "127.0.0.1", () => {
  console.log("READY:" + server.address().port);
});
`,
    );

    const srv = await startPreloadedServer(repoDir, "h2-server.mjs", collectorDir);
    const client = NodeHttp2.connect(`http://127.0.0.1:${srv.port}`);
    try {
      const h2Body = await new Promise<string>((resolve, reject) => {
        const req = client.request({
          ":method": "GET",
          ":path": "/hello",
          "x-sfci-test-id": "tok-h2",
          "x-sfci-req-id": "req-h2",
        });
        let data = "";
        req.setEncoding("utf-8");
        req.on("data", (c: string) => {
          data += c;
        });
        req.on("end", () => resolve(data));
        req.on("error", reject);
        req.end();
      });
      assert.deepEqual(JSON.parse(h2Body), { hasTid: false, hasRid: false, val: "h2-ok" });

      const flushStatus = await new Promise<number>((resolve, reject) => {
        const req = client.request({ ":method": "HEAD", ":path": "/__sfci_flush" });
        let status = 0;
        req.on("response", (headers) => {
          status = Number(headers[":status"] ?? 0);
        });
        req.on("end", () => resolve(status));
        req.on("error", reject);
        req.end();
      });
      assert.equal(flushStatus, 204);
      client.close();
      await srv.killAndWait("SIGKILL");

      const col = new NdjsonTraceCollector().load(collectorDir);
      const h2Span = col.spans.find(
        (s): s is ServerRequestSpan => s.kind === "server_request" && s.testToken === "tok-h2",
      );
      assert.ok(h2Span, "expected HTTP/2 server_request span");
      assert.equal(h2Span.completed, true);
      assert.ok(h2Span.functions?.includes("h2-server.mjs::h2BusinessLogic"));
    } finally {
      client.close();
      await srv.killAndWait("SIGKILL");
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("catches node:timers/promises background mutators, unhooked DB fail-open, tokenless mutators, and synthesized secret provenance", async () => {
    const repoDir = makeTempDir("sfci-node-e2e-edge-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "@prisma", "client"), {
      recursive: true,
    });
    NodeFS.mkdirSync(collectorDir, { recursive: true });

    // Local stub for @prisma/client to test unhooked-db fail-open via real Module._load / ESM hook
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "@prisma", "client", "package.json"),
      JSON.stringify({ name: "@prisma/client", main: "index.cjs" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "@prisma", "client", "index.cjs"),
      "module.exports = { PrismaClient: class PrismaClient {} };\n",
    );

    NodeFS.writeFileSync(
      NodePath.join(repoDir, "bg.mjs"),
      `
import { setInterval as setIntervalPromise } from "node:timers/promises";

let bgCount = 0;
export function bumpBgPromise() {
  bgCount += 1;
  return bgCount;
}

export async function startPromiseLoop() {
  for await (const _ of setIntervalPromise(20)) {
    bumpBgPromise();
  }
}
`,
    );

    NodeFS.writeFileSync(
      NodePath.join(repoDir, "server.mjs"),
      `
import * as http from "node:http";
import { createRequire } from "node:module";
import { startPromiseLoop } from "./bg.mjs";

const require = createRequire(import.meta.url);
// Synthesize a non-ambient secret inside tracked repo code (exempt)
process.env.SYNTH_LOCAL_TOKEN = "tracked-fixture-local-value-999";
// Synthesize a secret embedding an ambient secret (must still taint secret-env)
process.env.LEAKED_SYNTH_TOKEN = "wrap-" + (process.env.REAL_AMBIENT_SECRET || "");

let sharedCounter = 0;
export function tokenlessMutator() {
  sharedCounter += 1;
  return sharedCounter;
}

export function cleanRoute() {
  return process.env.SYNTH_LOCAL_TOKEN || "";
}

export function leakedSynthRoute() {
  return (process.env.LEAKED_SYNTH_TOKEN || "").length;
}

export function loadPrismaRoute() {
  const prisma = require("@prisma/client");
  return typeof prisma.PrismaClient;
}

if (process.env.USE_PROMISE_BG === "1") {
  void startPromiseLoop();
}

const server = http.createServer((req, res) => {
  if (req.url === "/clean") {
    res.writeHead(200);
    res.end(cleanRoute());
    return;
  }
  if (req.url === "/leaked-synth") {
    res.writeHead(200);
    res.end(String(leakedSynthRoute()));
    return;
  }
  if (req.url === "/prisma") {
    res.writeHead(200);
    res.end(loadPrismaRoute());
    return;
  }
  if (req.url === "/tokenless-mutate") {
    res.writeHead(200);
    res.end(String(tokenlessMutator()));
    return;
  }
  res.writeHead(404);
  res.end();
});

server.listen(0, "127.0.0.1", () => {
  console.log("READY:" + server.address().port);
});
`,
    );

    const ambientSecret = "amb_secret_never_exempt_888";
    const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir, {
      REAL_AMBIENT_SECRET: ambientSecret,
      USE_PROMISE_BG: "1",
    });
    try {
      await httpRequest(srv.port, {
        path: "/clean",
        headers: { "x-sfci-test-id": "t-clean", "x-sfci-req-id": "r-clean" },
      });
      await httpRequest(srv.port, {
        path: "/leaked-synth",
        headers: { "x-sfci-test-id": "t-leaked", "x-sfci-req-id": "r-leaked" },
      });
      await httpRequest(srv.port, {
        path: "/prisma",
        headers: { "x-sfci-test-id": "t-prisma", "x-sfci-req-id": "r-prisma" },
      });
      // Tokenless mutating request (no x-sfci-test-id header)
      await httpRequest(srv.port, { path: "/tokenless-mutate" });

      // Wait for at least two ticks of node:timers/promises setInterval
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(
        (await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" })).status,
        204,
      );
      await srv.killAndWait("SIGKILL");

      const col = new NdjsonTraceCollector({ REAL_AMBIENT_SECRET: ambientSecret }).load(
        collectorDir,
      );
      assert.deepEqual(col.truncatedFiles, []);
      assert.equal(col.scrubbed, false);

      const reqSpans = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const cleanSpan = reqSpans.find((s) => s.testToken === "t-clean");
      const leakedSpan = reqSpans.find((s) => s.testToken === "t-leaked");
      const prismaSpan = reqSpans.find((s) => s.testToken === "t-prisma");
      const tokenlessSpan = reqSpans.find((s) => s.testToken === undefined);

      assert.equal(
        cleanSpan?.unskippable ?? false,
        false,
        "tracked-repo non-ambient synthesized secret must be exempt",
      );
      assert.equal(leakedSpan?.unskippable, true);
      assert.equal(leakedSpan?.unskippableReason, "secret-env");
      assert.equal(prismaSpan?.unskippable, true);
      assert.equal(prismaSpan?.unskippableReason, "unhooked-db");
      assert.ok(tokenlessSpan, "tokenless server_request span must be recorded");
      assert.equal(tokenlessSpan.mutatesState, true);

      const bgFrames = col.spans.filter((s) => s.kind === "background_frame");
      assert.ok(
        bgFrames.some((f) => f.hasRepoCode && f.mutatesState === true),
        `expected node:timers/promises mutating background_frame, got: ${JSON.stringify(bgFrames)}`,
      );
    } finally {
      await srv.killAndWait("SIGKILL");
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });
});
