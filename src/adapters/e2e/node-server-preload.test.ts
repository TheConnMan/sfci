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
import { captureRawFs, createRepoPathMapper } from "../shared/node-io-hooks.ts";
import { createModuleAnalysisCache, resolveV8FunctionSymbols } from "./node-ast-mutators.ts";
import {
  clearDbCatalogCache,
  findModuleMutators,
  isNonServerCliProcess,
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
      "Users",
      "analytics.orgs",
      "legacy_users",
      "permissions",
    ]);
    assert.deepEqual(getAllWriteTables(r1), []);

    // Quoted identifiers preserve exact case while unquoted identifiers fold to lowercase
    const caseMix = parseSql('SELECT * FROM "MixedCase" JOIN UnquotedTable ON 1 = 1');
    assert.equal(caseMix.wildcardRead, false);
    assert.deepEqual(getAllReadTables(caseMix), ["MixedCase", "unquotedtable"]);

    // SELECT ... INTO is DDL and widens writes to '*'
    const selInto = parseSql("SELECT id INTO temp_copy FROM users");
    assert.equal(selInto.isDdl, true);
    assert.equal(selInto.wildcardWrite, true);
    assert.deepEqual(getAllWriteTables(selInto), ["*"]);
    assert.deepEqual(getAllReadTables(selInto), ["users"]);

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

    // SQLite `IN table_name` shorthand (Finding #22)
    const inTbl = parseSql("SELECT * FROM users WHERE x IN hidden_table");
    assert.deepEqual(getAllReadTables(inTbl), ["hidden_table", "users"]);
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
      "MERGE INTO targets t USING staging s ON t.id = s.id WHEN MATCHED THEN UPDATE SET v = s.v WHEN NOT MATCHED THEN INSERT (id, v) VALUES (s.id, s.v)",
    );
    assert.equal(merge.wildcardWrite, false);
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
    assert.deepEqual(getAllWriteTables(trunc), []);
    assert.deepEqual(trunc.resets, [{ kind: "truncate", tables: ["items", "orders"] }]);

    const truncCascade = parseSql("TRUNCATE users CASCADE");
    assert.equal(truncCascade.wildcardWrite, false);
    assert.deepEqual(truncCascade.resets, [{ kind: "truncate", tables: ["users"], cascade: true }]);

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
    assert.equal(parseSql("ROLLBACK TO SAVEPOINT sp1").txControl, "rollback_to_savepoint");
    assert.equal(parseSql("ROLLBACK TO SAVEPOINT sp1").savepointName, "sp1");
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
    assert.deepEqual(meta.expandWrites(["invoices"]), {
      writes: ["audit_log", "invoices"],
      extraReads: [],
      wildcard: false,
    });

    // FK SET NULL and SET DEFAULT also mutate child rows (Finding #8)
    meta.addFkRow("public", "shipments", "public", "users", "NO ACTION", "SET NULL");
    meta.addFkRow("public", "invoices_default", "public", "users", "SET DEFAULT", "NO ACTION");
    const userWrites = meta.expandWrites(["users"]);
    assert.ok(userWrites.writes.includes("shipments"), "SET NULL child must be in expanded writes");
    assert.ok(
      userWrites.writes.includes("invoices_default"),
      "SET DEFAULT child must be in expanded writes",
    );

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

    // Finding #2: top-level inline route callback, object-literal singleton methods, class arrow fields
    const inlineMut = findModuleMutators(
      "src/app.ts",
      `const items = []; app.post('/add', (q, r) => { items.push(1); });`,
    );
    assert.ok(inlineMut.size > 0, "top-level inline callback mutator must be detected");

    const objSingletonMut = findModuleMutators(
      "src/store.ts",
      `export const store = { n: 0, inc(x) { this.n += x; }, get() { return this.n; } };`,
    );
    assert.ok(objSingletonMut.has("store.inc") || objSingletonMut.has("inc"));
    assert.equal(objSingletonMut.has("store.get"), false);

    const arrowFieldMut = findModuleMutators(
      "src/cls.ts",
      `export class Counter { n = 0; inc = () => { this.n += 1; }; read = () => this.n; }`,
    );
    assert.ok(arrowFieldMut.has("Counter.inc"));
    assert.equal(arrowFieldMut.has("Counter.read"), false);
  });

  it("resolves transpiled V8 offsets by symbol name or <unmapped> instead of misattributing to earlier functions (Finding #5)", () => {
    const dir = makeTempDir("sfci-transpile-");
    try {
      const src =
        `export function big() {\n` +
        `${"  // long comment line that tsx strips during transpilation\n".repeat(20)}` +
        `  return 1;\n` +
        `}\n` +
        `export function target() {\n` +
        `  return 2;\n` +
        `}\n`;
      NodeFS.writeFileSync(NodePath.join(dir, "t2.ts"), src);
      const rawFs = captureRawFs();
      const mapper = createRepoPathMapper({ gitRoot: dir, rawFs });
      const cache = createModuleAnalysisCache(mapper, rawFs);
      const meta = cache.getModuleAst("t2.ts");
      assert.ok(meta);
      // Transpiled script is much shorter; V8 offset [40, 80] falls inside `big` in original source,
      // while V8 explicitly reports functionName "target".
      const resolved = resolveV8FunctionSymbols(meta, 40, 80, "target", 120);
      assert.deepEqual(resolved, ["target"]);
      // Anonymous transpiled function must fail open with "<unmapped>" instead of misattributing to "big".
      const anonResolved = resolveV8FunctionSymbols(meta, 40, 80, "", 120);
      assert.deepEqual(anonResolved, ["<unmapped>"]);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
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
            rows: [
              {
                nspname: "public",
                relname: "orders",
                prosrc: "BEGIN INSERT INTO audit_log (id) VALUES (NEW.id); RETURN NEW; END;",
              },
            ],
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
    const triggerWrite = events.find((e) => e.op === "write" && e.tables.includes("orders"));
    assert.deepEqual(
      triggerWrite?.tables,
      ["audit_log", "line_items", "orders"],
      "trigger on orders must expand write to exact audit_log + FK cascade child line_items without '*'",
    );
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

  it("handles PG post-DDL catalog invalidation, Pool.connect deadlock bypass, callback ALS isolation, rejected TRUNCATE, and postgres chainable Query (Findings #6, #10, #13, #19, #21)", async () => {
    clearDbCatalogCache();
    const events: Array<{
      dbId: string;
      op: string;
      tables: string[];
      resetKind?: string | undefined;
    }> = [];
    let inIntrospection = false;
    let inHookedConnect = false;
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
      ) => {
        const prev = inHookedConnect;
        inHookedConnect = true;
        try {
          return fn();
        } finally {
          inHookedConnect = prev;
        }
      },
      runOutsideHookedDbConnect: <T>(fn: () => T) => {
        const prev = inHookedConnect;
        inHookedConnect = false;
        try {
          return fn();
        } finally {
          inHookedConnect = prev;
        }
      },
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

    // Finding #6 (DDL invalidates AFTER execution) + #21 (rejected TRUNCATE emits no reset)
    let viewCreated = false;
    class DdlPgClient {
      database = "ddl_db";
      async connect(): Promise<void> {}
      async query(sql: string): Promise<{ rows: Record<string, unknown>[] }> {
        if (sql === PG_VIEWS_QUERY) {
          return {
            rows: viewCreated
              ? [
                  {
                    schemaname: "public",
                    viewname: "active_users",
                    definition: "SELECT * FROM users",
                  },
                ]
              : [],
          };
        }
        if (sql === PG_TRIGGERS_QUERY || sql === PG_FK_CONSTRAINTS_QUERY) return { rows: [] };
        if (sql.startsWith("CREATE VIEW")) {
          viewCreated = true;
          return { rows: [] };
        }
        if (sql.startsWith("TRUNCATE")) {
          throw new Error("permission denied on truncate");
        }
        return { rows: [] };
      }
    }
    const wrappedDdlPg = wrapPgExport({ Client: DdlPgClient }, sink) as {
      Client: typeof DdlPgClient;
    };
    const ddlClient = new wrappedDdlPg.Client();
    await ddlClient.connect();
    await ddlClient.query("CREATE VIEW active_users AS SELECT * FROM users");
    await ddlClient.query("SELECT * FROM active_users");
    const viewRead = events.find((e) => e.op === "read" && e.tables.includes("active_users"));
    assert.deepEqual(viewRead?.tables, ["active_users", "users"]);

    await assert.rejects(() => ddlClient.query("TRUNCATE foo"));
    assert.equal(
      events.some((e) => e.op === "reset"),
      false,
      "rejected TRUNCATE must never emit a reset barrier",
    );

    // Finding #10 (callback ALS isolation) + #19 (cold Pool.query async connect(cb) no deadlock)
    let hookedInsideCallback: boolean | undefined;
    class AsyncPoolDouble {
      database = "pool_db";
      connect(
        cb: (err: null, client: { query: (q: string) => Promise<{ rows: unknown[] }> }) => void,
      ): void {
        setTimeout(() => {
          cb(null, {
            query: async (_q: string) => ({ rows: [] }),
          });
        }, 5);
      }
      query(sql: string, cb?: (err: null, res: { rows: unknown[] }) => void): unknown {
        if (cb) {
          this.connect((_err, client) => {
            void client.query(sql).then((res) => cb(null, res));
          });
          return undefined;
        }
        return new Promise((resolve) => {
          this.connect((_err, client) => {
            void client.query(sql).then(resolve);
          });
        });
      }
    }
    const wrappedPool = wrapPgExport({ Pool: AsyncPoolDouble }, sink) as {
      Pool: typeof AsyncPoolDouble;
    };
    const pool = new wrappedPool.Pool();
    await pool.query("SELECT * FROM foo");
    await new Promise<void>((resolve) => {
      pool.query("SELECT * FROM foo", () => {
        hookedInsideCallback = inHookedConnect;
        resolve();
      });
    });
    assert.equal(
      hookedInsideCallback,
      false,
      "hookedDbConnectAls must not leak into user callback",
    );

    // Finding #13: postgres wrapper preserves chainable Query methods (.values, .cursor, .raw, .simple, .execute)
    // AND awaiting chained calls must still record DB events (Round 2 finding #1).
    class FakePostgresQuery extends Promise<unknown[]> {
      constructor(
        executor: (
          resolve: (value: unknown[] | PromiseLike<unknown[]>) => void,
          reject: (reason?: unknown) => void,
        ) => void = (resolve) => resolve([]),
      ) {
        super(executor);
      }
      values = () => this;
      cursor = async () => [];
      raw = () => this;
      simple = () => this;
      execute = () => this;
    }
    const fakeChainablePostgres = (_url?: string) => {
      const tag = (_strings: TemplateStringsArray, ..._vals: unknown[]) => new FakePostgresQuery();
      tag.unsafe = (_q: string) => new FakePostgresQuery();
      return tag;
    };
    const wrappedChainable = wrapPostgresExport(
      fakeChainablePostgres,
      sink,
    ) as typeof fakeChainablePostgres;
    const coldSql = wrappedChainable("postgres://127.0.0.1:5432/chain_db");

    // Cold chained .values() must record DB read (not bypass proxy then)
    const chainedValuesQ = coldSql`SELECT * FROM widgets_values`.values();
    assert.equal(typeof chainedValuesQ.raw, "function");
    assert.equal(typeof chainedValuesQ.cursor, "function");
    await chainedValuesQ;
    assert.ok(
      events.some(
        (e) => e.dbId === "pg:127.0.0.1:5432/chain_db" && e.tables.includes("widgets_values"),
      ),
      "awaiting cold sql`...`.values() must record DB read",
    );

    // Chained .raw().simple().execute() must record DB read
    await coldSql`SELECT * FROM widgets_raw`.raw().simple().execute();
    assert.ok(
      events.some(
        (e) => e.dbId === "pg:127.0.0.1:5432/chain_db" && e.tables.includes("widgets_raw"),
      ),
      "awaiting sql`...`.raw().simple().execute() must record DB read",
    );

    // Chained .values().cursor() must record DB read
    await coldSql`SELECT * FROM widgets_cursor`.values().cursor();
    assert.ok(
      events.some(
        (e) => e.dbId === "pg:127.0.0.1:5432/chain_db" && e.tables.includes("widgets_cursor"),
      ),
      "awaiting sql`...`.values().cursor() must record DB read",
    );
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
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "fake-dotenv"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "fixtures"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "src"), { recursive: true });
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

    // Local stub for dotenv-like package in node_modules (Finding #11)
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "fake-dotenv", "package.json"),
      JSON.stringify({ name: "fake-dotenv", main: "index.cjs" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "fake-dotenv", "index.cjs"),
      "module.exports = { loadEnv(k, v) { process.env[k] = v; } };\n",
    );

    // Tracked fixture file that synthesizes a non-ambient secret (exempt) and an ambient-wrapping secret (not exempt)
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "fixtures", "env-setup.mjs"),
      `
export function initFixtureEnv() {
  process.env.SYNTH_FIXTURE_TOKEN = "tracked-fixture-local-value-999";
  process.env.LEAKED_SYNTH_TOKEN = "wrap-" + (process.env.REAL_AMBIENT_SECRET || "");
}
`,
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
      NodePath.join(repoDir, "src", "server.mjs"),
      `
import * as http from "node:http";
import { createRequire } from "node:module";
import { initFixtureEnv } from "../fixtures/env-setup.mjs";
import { startPromiseLoop } from "../bg.mjs";

const require = createRequire(import.meta.url);
const fakeDotenv = require("fake-dotenv");
initFixtureEnv();
// Production code synthesizing a secret literal must NOT be exempt (Finding #18)
process.env.PROD_LITERAL_TOKEN = "prod-literal-secret-not-fixture";
// node_modules dotenv loading a secret must NOT be exempt (Finding #11)
fakeDotenv.loadEnv("DOTENV_API_KEY", "dotenv-secret-from-file-123");

let sharedCounter = 0;
export function tokenlessMutator() {
  sharedCounter += 1;
  return sharedCounter;
}

export function cleanRoute() {
  return process.env.SYNTH_FIXTURE_TOKEN || "";
}

export function prodSecretRoute() {
  return (process.env.PROD_LITERAL_TOKEN || "").length;
}

export function dotenvSecretRoute() {
  return (process.env.DOTENV_API_KEY || "").length;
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
  if (req.url === "/prod-secret") {
    res.writeHead(200);
    res.end(String(prodSecretRoute()));
    return;
  }
  if (req.url === "/dotenv-secret") {
    res.writeHead(200);
    res.end(String(dotenvSecretRoute()));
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
    const srv = await startPreloadedServer(repoDir, "src/server.mjs", collectorDir, {
      REAL_AMBIENT_SECRET: ambientSecret,
      USE_PROMISE_BG: "1",
    });
    try {
      await httpRequest(srv.port, {
        path: "/clean",
        headers: { "x-sfci-test-id": "t-clean", "x-sfci-req-id": "r-clean" },
      });
      await httpRequest(srv.port, {
        path: "/prod-secret",
        headers: { "x-sfci-test-id": "t-prod", "x-sfci-req-id": "r-prod" },
      });
      await httpRequest(srv.port, {
        path: "/dotenv-secret",
        headers: { "x-sfci-test-id": "t-dotenv", "x-sfci-req-id": "r-dotenv" },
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

      // Finding #14: server_boot must NEVER contain node:* or internal/* modules
      const bootSpans = col.spans.filter((s) => s.kind === "server_boot");
      for (const b of bootSpans) {
        assert.equal(
          b.modules?.some((m) => m.startsWith("node:") || m.startsWith("internal/")) ?? false,
          false,
          `server_boot must not include node:* builtins: ${JSON.stringify(b.modules)}`,
        );
      }

      const reqSpans = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const cleanSpan = reqSpans.find((s) => s.testToken === "t-clean");
      const prodSpan = reqSpans.find((s) => s.testToken === "t-prod");
      const dotenvSpan = reqSpans.find((s) => s.testToken === "t-dotenv");
      const leakedSpan = reqSpans.find((s) => s.testToken === "t-leaked");
      const prismaSpan = reqSpans.find((s) => s.testToken === "t-prisma");
      const tokenlessSpan = reqSpans.find((s) => s.testToken === undefined);

      assert.equal(
        cleanSpan?.unskippable ?? false,
        false,
        "tracked fixture non-ambient synthesized secret must be exempt",
      );
      assert.equal(
        prodSpan?.unskippable,
        true,
        "production src/ secret literal must not be exempt",
      );
      assert.equal(prodSpan?.unskippableReason, "secret-env");
      assert.equal(dotenvSpan?.unskippable, true, "dotenv-loaded secret must not be exempt");
      assert.equal(dotenvSpan?.unskippableReason, "secret-env");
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

  it("verifies Round 1 E2E regressions: ESM DB hooks, imported state & lazy-import closure, SQLite views & tx batches, late timers, promisify/.native, mid-flight flush, and delayed POST body ALS (Findings #1, #2, #3, #4, #7, #9, #12, #15, #17, #20)", async () => {
    const repoDir = makeTempDir("sfci-node-e2e-r1-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "better-sqlite3"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "pg", "lib"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "mysql2"), { recursive: true });
    NodeFS.mkdirSync(collectorDir, { recursive: true });
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "package.json"),
      '{"name":"r1-test","type":"module"}',
    );

    // Fake CJS better-sqlite3, pg, and mysql2/promise in node_modules imported from ESM (Finding #1)
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "better-sqlite3", "package.json"),
      JSON.stringify({ name: "better-sqlite3", main: "index.cjs" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "better-sqlite3", "index.cjs"),
      `
class FakeDatabase {
  constructor(filename) { this.name = filename; }
  exec() { return this; }
  prepare() { return { run() { return { changes: 1 }; }, all() { return []; }, get() { return undefined; } }; }
  transaction(fn) { return fn; }
}
module.exports = FakeDatabase;
`,
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "pg", "package.json"),
      JSON.stringify({ name: "pg", main: "lib/index.js" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "pg", "lib", "index.js"),
      `
class Client {
  async connect() {}
  async query() { return { rows: [] }; }
}
class Pool extends Client {}
module.exports = { Client, Pool };
`,
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "mysql2", "package.json"),
      JSON.stringify({
        name: "mysql2",
        main: "index.js",
        exports: { ".": "./index.js", "./promise": "./promise.js", "./promise.js": "./promise.js" },
      }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "mysql2", "promise.js"),
      `
module.exports = {
  createPool() {
    return { async query() { return [[], []]; }, async execute() { return [[], []]; } };
  },
  async createConnection() {
    return { async query() { return [[], []]; }, async execute() { return [[], []]; } };
  },
};
`,
    );

    // Imported mutable const + validator (Finding #3) and object-literal singleton (Finding #2)
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "state.mjs"),
      `export const state = { items: [] };\nexport const store = { n: 0, inc(x) { this.n += x; }, get() { return this.n; } };\n`,
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "validate.mjs"),
      `export function validate(v) { return v + 1; }\n`,
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "add.mjs"),
      `import { state, store } from "./state.mjs";\nimport { validate } from "./validate.mjs";\nexport function addItem() { state.items.push(validate(1)); }\nexport function incStore() { store.inc(validate(1)); }\n`,
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "list.mjs"),
      `import { state, store } from "./state.mjs";\nexport function listItems() { return state.items.length; }\nexport function getStore() { return store.get(); }\n`,
    );

    // Lazy dynamic import with const-only transitive module (Finding #4)
    NodeFS.writeFileSync(NodePath.join(repoDir, "rate.mjs"), `export const RATE = 42;\n`);
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "lazy.mjs"),
      `import { RATE } from "./rate.mjs";\nexport function computeRate() { return RATE * 2; }\n`,
    );

    // Late post-response timer module (Finding #9)
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "late.mjs"),
      `let lateCount = 0;\nexport function runLate() { lateCount += 1; }\n`,
    );

    NodeFS.writeFileSync(
      NodePath.join(repoDir, "server.mjs"),
      `
import * as fs from "node:fs";
import * as http from "node:http";
import * as path from "node:path";
import * as util from "node:util";
import { exec } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import BetterSqlite from "better-sqlite3";
import { Client as PgClient } from "pg";
import { createPool as createMysqlPool } from "mysql2/promise";
import { addItem, incStore } from "./add.mjs";
import { listItems, getStore } from "./list.mjs";
import { runLate } from "./late.mjs";

const bdb = new BetterSqlite(":memory:");
const pgClient = new PgClient({ host: "127.0.0.1", port: 5432, database: "esm_pg" });
const mysqlPool = createMysqlPool({ host: "127.0.0.1", port: 3306, database: "esm_mysql" });
const db = new DatabaseSync(path.join(process.cwd(), "view.db"));
db.exec("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT)");
db.exec("CREATE VIEW IF NOT EXISTS active AS SELECT * FROM users");
const insertUser = db.prepare("INSERT INTO users (name) VALUES (?)");
const selectActive = db.prepare("SELECT * FROM active");

const server = http.createServer(async (req, res) => {
  if (req.url === "/esm-bsqlite") {
    bdb.exec("INSERT INTO esm_users (id) VALUES (1)");
    await pgClient.query("INSERT INTO esm_pg_orders (id) VALUES (1)");
    await mysqlPool.execute("INSERT INTO esm_mysql_items (id) VALUES (1)");
    res.writeHead(200);
    res.end("ok");
    return;
  }
  if (req.url === "/add") {
    addItem();
    res.writeHead(200);
    res.end("added");
    return;
  }
  if (req.url === "/list") {
    res.writeHead(200);
    res.end(String(listItems()));
    return;
  }
  if (req.url === "/inc") {
    incStore();
    res.writeHead(200);
    res.end("inc");
    return;
  }
  if (req.url === "/get") {
    res.writeHead(200);
    res.end(String(getStore()));
    return;
  }
  if (req.url === "/lazy" || req.url === "/lazy2") {
    const mod = await import("./lazy.mjs");
    res.writeHead(200);
    res.end(String(mod.computeRate()));
    return;
  }
  if (req.url === "/view-write") {
    insertUser.run("alice");
    res.writeHead(200);
    res.end("ok");
    return;
  }
  if (req.url === "/view-read") {
    res.writeHead(200);
    res.end(JSON.stringify(selectActive.all()));
    return;
  }
  if (req.url === "/tx-batch") {
    db.exec("BEGIN; INSERT INTO users (name) VALUES ('bob'); COMMIT");
    res.writeHead(200);
    res.end("ok");
    return;
  }
  if (req.url === "/promisify") {
    await util.promisify(setTimeout)(5);
    const { stdout } = await util.promisify(exec)("echo hi");
    const nativePath = fs.realpathSync.native(path.join(process.cwd(), "package.json"));
    res.writeHead(200);
    res.end(JSON.stringify({ stdout: stdout.trim(), hasNative: typeof nativePath === "string" }));
    return;
  }
  if (req.url === "/slow-flush") {
    await new Promise((r) => setTimeout(r, 80));
    res.writeHead(200);
    res.end("slow-done");
    return;
  }
  if (req.url === "/delayed-body") {
    let seen = "";
    req.on("data", () => {
      seen = fs.readFileSync(path.join(process.cwd(), "package.json"), "utf-8");
    });
    req.on("end", () => {
      res.writeHead(200);
      res.end(String(seen.length));
    });
    return;
  }
  if (req.url === "/late") {
    setTimeout(() => runLate(), 50);
    res.writeHead(200);
    res.end("scheduled");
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

    const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir);
    try {
      // #1: ESM better-sqlite3
      await httpRequest(srv.port, {
        path: "/esm-bsqlite",
        headers: { "x-sfci-test-id": "t-bsqlite", "x-sfci-req-id": "r-bsqlite" },
      });
      // #3: imported mutable const propagation (/add -> /list)
      await httpRequest(srv.port, {
        path: "/add",
        headers: { "x-sfci-test-id": "t-add", "x-sfci-req-id": "r-add" },
      });
      await httpRequest(srv.port, {
        path: "/list",
        headers: { "x-sfci-test-id": "t-list", "x-sfci-req-id": "r-list" },
      });
      // #2: object-literal singleton propagation (/inc -> /get)
      await httpRequest(srv.port, {
        path: "/inc",
        headers: { "x-sfci-test-id": "t-inc", "x-sfci-req-id": "r-inc" },
      });
      await httpRequest(srv.port, {
        path: "/get",
        headers: { "x-sfci-test-id": "t-get", "x-sfci-req-id": "r-get" },
      });
      // #4: lazy import transitive const dependency (/lazy and /lazy2)
      await httpRequest(srv.port, {
        path: "/lazy",
        headers: { "x-sfci-test-id": "t-lazy1", "x-sfci-req-id": "r-lazy1" },
      });
      await httpRequest(srv.port, {
        path: "/lazy2",
        headers: { "x-sfci-test-id": "t-lazy2", "x-sfci-req-id": "r-lazy2" },
      });
      // #7 & #20: SQLite view expansion and transaction batch order
      await httpRequest(srv.port, {
        path: "/view-write",
        headers: { "x-sfci-test-id": "t-vw", "x-sfci-req-id": "r-vw" },
      });
      await httpRequest(srv.port, {
        path: "/view-read",
        headers: { "x-sfci-test-id": "t-vr", "x-sfci-req-id": "r-vr" },
      });
      await httpRequest(srv.port, {
        path: "/tx-batch",
        headers: { "x-sfci-test-id": "t-txb", "x-sfci-req-id": "r-txb" },
      });
      // #12: promisify(setTimeout), promisify(exec), fs.realpathSync.native
      const promRes = await httpRequest(srv.port, {
        path: "/promisify",
        headers: { "x-sfci-test-id": "t-prom", "x-sfci-req-id": "r-prom" },
      });
      assert.deepEqual(JSON.parse(promRes.body), { stdout: "hi", hasNative: true });

      // #15: mid-flight HEAD /__sfci_flush while /slow-flush is running
      const slowP = httpRequest(srv.port, {
        path: "/slow-flush",
        headers: { "x-sfci-test-id": "t-slow", "x-sfci-req-id": "r-slow" },
      });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(
        (await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" })).status,
        204,
      );
      await slowP;

      // #17: Node 24 delayed POST body (flushHeaders then end 100ms later)
      const bodyLen = await new Promise<string>((resolve, reject) => {
        const req = NodeHttp.request(
          {
            host: "127.0.0.1",
            port: srv.port,
            method: "POST",
            path: "/delayed-body",
            headers: { "x-sfci-test-id": "t-body", "x-sfci-req-id": "r-body" },
          },
          (res) => {
            let out = "";
            res.on("data", (c: Buffer) => {
              out += c.toString("utf-8");
            });
            res.on("end", () => resolve(out));
          },
        );
        req.on("error", reject);
        req.flushHeaders();
        setTimeout(() => req.end("hi"), 100);
      });
      assert.ok(Number(bodyLen) > 0);

      // #9: late post-response timer fires WHILE /slow-flush is concurrently in flight
      const concurrentSlow = httpRequest(srv.port, {
        path: "/slow-flush",
        headers: { "x-sfci-test-id": "t-slow2", "x-sfci-req-id": "r-slow2" },
      });
      await httpRequest(srv.port, {
        path: "/late",
        headers: { "x-sfci-test-id": "t-late", "x-sfci-req-id": "r-late" },
      });
      await concurrentSlow;
      await new Promise((r) => setTimeout(r, 40));

      assert.equal(
        (await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" })).status,
        204,
      );
      await srv.killAndWait("SIGKILL");

      const col = new NdjsonTraceCollector().load(collectorDir);
      assert.deepEqual(col.truncatedFiles, []);
      const reqSpans = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");

      // #1 assertion: ESM better-sqlite3, pg, and mysql2/promise all wrapped
      const bsqlSpan = reqSpans.find((s) => s.testToken === "t-bsqlite");
      assert.ok(
        bsqlSpan?.dbWrites?.some((w) => w.endsWith("::esm_users")),
        `ESM better-sqlite3 write missing: ${JSON.stringify(bsqlSpan)}`,
      );
      assert.ok(
        bsqlSpan?.dbWrites?.some((w) => w.endsWith("::esm_pg_orders")),
        `ESM pg write missing: ${JSON.stringify(bsqlSpan)}`,
      );
      assert.ok(
        bsqlSpan?.dbWrites?.some((w) => w.endsWith("::esm_mysql_items")),
        `ESM mysql2/promise write missing: ${JSON.stringify(bsqlSpan)}`,
      );

      // #3 assertion
      const listSpan = reqSpans.find((s) => s.testToken === "t-list");
      assert.ok(
        listSpan?.functions?.includes("validate.mjs::validate"),
        `/list must inherit validate.mjs::validate via state.mjs: ${JSON.stringify(listSpan?.functions)}`,
      );

      // #2 assertion
      const getSpan = reqSpans.find((s) => s.testToken === "t-get");
      assert.ok(
        getSpan?.functions?.includes("validate.mjs::validate"),
        `/get must inherit validate.mjs::validate via object singleton store: ${JSON.stringify(getSpan?.functions)}`,
      );

      // #4 assertion
      const lazy2Span = reqSpans.find((s) => s.testToken === "t-lazy2");
      assert.ok(
        lazy2Span?.modules?.includes("rate.mjs"),
        `/lazy2 must include rate.mjs: ${JSON.stringify(lazy2Span?.modules)}`,
      );

      // #7 assertion
      const vrSpan = reqSpans.find((s) => s.testToken === "t-vr");
      assert.ok(
        vrSpan?.dbReads?.some((r) => r.endsWith("::users")),
        `SQLite view read must expand to base table users: ${JSON.stringify(vrSpan?.dbReads)}`,
      );

      // #20 assertion
      const txbSpan = reqSpans.find((s) => s.testToken === "t-txb");
      assert.ok(
        txbSpan?.dbWrites?.some((w) => w.endsWith("::users")),
        `BEGIN; INSERT; COMMIT batch must emit write on users: ${JSON.stringify(txbSpan?.dbWrites)}`,
      );

      // #12 assertion: promisify(exec) still taints subprocess
      const promSpan = reqSpans.find((s) => s.testToken === "t-prom");
      assert.equal(promSpan?.unskippable, true);
      assert.equal(promSpan?.unskippableReason, "subprocess");

      // #15 assertion: mid-flight flush must NOT emit completed:false for /slow-flush
      const slowSpans = reqSpans.filter((s) => s.testToken === "t-slow");
      assert.equal(slowSpans.length, 1);
      assert.equal(slowSpans[0]?.completed, true);

      // #17 assertion: delayed POST body fs.readFileSync must land on tagged server_request
      const bodySpan = reqSpans.find((s) => s.testToken === "t-body");
      assert.ok(
        bodySpan?.assets?.includes("package.json"),
        `delayed POST body read missing from server_request: ${JSON.stringify(bodySpan?.assets)}`,
      );

      // #9 assertion: late post-response timer must emit mutating background_frame with late.mjs
      const bgFrames = col.spans.filter((s) => s.kind === "background_frame");
      assert.ok(
        bgFrames.some(
          (f) => f.hasRepoCode && f.mutatesState === true && f.modules?.includes("late.mjs"),
        ),
        `late post-response timer must drain into background_frame: ${JSON.stringify(bgFrames)}`,
      );
    } finally {
      await srv.killAndWait("SIGKILL");
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("verifies independent acceptance regressions: CJS better-sqlite3, callback mysql2 Pool.query.once, promisify(execFile), lazy init function closure, pg-native probe, postgres pooled socket, single-file mutator isolation, and TRUNCATE barrier", async () => {
    const repoDir = makeTempDir("sfci-node-e2e-accept-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "better-sqlite3"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "mysql2"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "pg", "lib"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "postgres", "src"), {
      recursive: true,
    });
    NodeFS.mkdirSync(NodePath.join(repoDir, "lib"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "data"), { recursive: true });
    NodeFS.mkdirSync(collectorDir, { recursive: true });
    NodeFS.writeFileSync(NodePath.join(repoDir, "data", "x.json"), '{"ok":true}\n');

    // Fake local TCP server simulating a DB server port for postgres pooled socket + raw socket check
    const fakeDbServer = NodeNet.createServer((sock) => {
      sock.on("data", () => {});
      sock.end();
    });
    await new Promise<void>((resolve) => fakeDbServer.listen(0, "127.0.0.1", () => resolve()));
    const dbAddr = fakeDbServer.address();
    const fakeDbPort = typeof dbAddr === "object" && dbAddr ? dbAddr.port : 0;

    // 1. Fake CJS better-sqlite3 (constructor export)
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "better-sqlite3", "package.json"),
      JSON.stringify({ name: "better-sqlite3", main: "index.cjs" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "better-sqlite3", "index.cjs"),
      `
class FakeBetterSqlite {
  constructor(filename) { this.name = filename; }
  exec() { return this; }
  prepare() { return { run() { return { changes: 1 }; }, all() { return []; }, get() { return undefined; } }; }
  transaction(fn) { return fn; }
}
module.exports = FakeBetterSqlite;
`,
    );

    // 2. Fake callback mysql2 whose Pool.query delegates to conn.query(cmd).once('end', ...)
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "mysql2", "package.json"),
      JSON.stringify({ name: "mysql2", main: "index.js" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "mysql2", "index.js"),
      `
const { EventEmitter } = require("node:events");
function makeConn() {
  return {
    query(sqlOrCmd, cb) {
      const cmd = typeof sqlOrCmd === "string"
        ? Object.assign(new EventEmitter(), { sql: sqlOrCmd, onResult: cb })
        : sqlOrCmd;
      setImmediate(() => {
        if (typeof cmd.onResult === "function") cmd.onResult(null, [], []);
        cmd.emit("end");
      });
      return cmd;
    },
    release() {},
  };
}
module.exports = {
  createPool() {
    const idle = makeConn();
    const pool = {
      promise() { return { async query() { return [[], []]; } }; },
      getConnection(cb) { cb(null, idle); },
      query(sql, cb) {
        const cmd = Object.assign(new EventEmitter(), { sql, onResult: cb });
        this.getConnection((err, conn) => {
          if (err) return cb && cb(err);
          conn.query(cmd).once("end", () => conn.release());
        });
        return cmd;
      },
    };
    return pool;
  },
};
`,
    );

    // 3. Fake pg that probes optional missing `pg-native` in a try/catch at boot
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "pg", "package.json"),
      JSON.stringify({ name: "pg", main: "lib/index.js" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "pg", "lib", "index.js"),
      `
let nativeDriver = null;
try { nativeDriver = require("pg-native"); } catch {}
class Client {
  async connect() {}
  async query() { return { rows: [] }; }
}
class Pool extends Client {}
module.exports = { Client, Pool, get native() { return nativeDriver; } };
`,
    );

    // 4. Fake pure-ESM postgres that opens a pooled TCP socket asynchronously from node_modules/postgres/src/connection.js
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "postgres", "package.json"),
      JSON.stringify({ name: "postgres", type: "module", main: "src/index.js" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "postgres", "src", "connection.js"),
      `
import * as net from "node:net";
export function openPoolSocket(host, port) {
  return new Promise((resolve) => {
    const s = net.connect(port, host, () => { s.end(); resolve(); });
    s.on("error", () => resolve());
  });
}
`,
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules", "postgres", "src", "index.js"),
      `
import { openPoolSocket } from "./connection.js";
export default function postgres(url) {
  const parsed = new URL(url);
  const host = parsed.hostname || "127.0.0.1";
  const port = Number(parsed.port) || 5432;
  let pendingSocket;
  // Simulate an internal pool timer/queue opening the TCP socket outside the caller's ALS
  const triggerPoolConnect = () => {
    if (!pendingSocket) {
      pendingSocket = new Promise((resolve) => {
        setTimeout(() => { openPoolSocket(host, port).then(resolve); }, 5);
      });
    }
    return pendingSocket;
  };
  const handle = function sql(strings) {
    const p = triggerPoolConnect().then(() => []);
    p.values = () => p;
    p.raw = () => p;
    return p;
  };
  handle.unsafe = () => Promise.resolve([]);
  return handle;
}
`,
    );

    // 5. Lazy dynamic import where lz.mjs calls repDep() from lib/rep.mjs at top-level init
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "lib", "rep.mjs"),
      `export function repDep() { return "dep-v1"; }\n`,
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "lib", "lz.mjs"),
      `import { repDep } from "./rep.mjs";\nconst INIT_VAL = repDep();\nexport function get() { return INIT_VAL; }\n`,
    );

    // 6. CJS server verifying require('better-sqlite3') and callback mysql2 pool.query().once
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "cjs-server.cjs"),
      `
const http = require("node:http");
const BetterSqlite = require("better-sqlite3");
const mysql2 = require("mysql2");

const bdb = new BetterSqlite(":memory:");
const pool = mysql2.createPool({ host: "127.0.0.1", port: 3306, database: "cb_mysql" });

const server = http.createServer((req, res) => {
  if (req.url === "/cjs-bsqlite") {
    bdb.exec("INSERT INTO cjs_items (id) VALUES (1)");
    res.writeHead(200);
    res.end("ok");
    return;
  }
  if (req.url === "/cjs-mysql") {
    pool.query("INSERT INTO cb_orders (id) VALUES (1)", (err) => {
      if (err) {
        res.writeHead(500);
        res.end(String(err));
        return;
      }
      res.writeHead(200);
      res.end("mysql-ok");
    });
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

    // 7. ESM server verifying promisify(execFile), lazy init function closure, pg-native probe,
    //    postgres pooled socket, single-file writeMap isolation, and TRUNCATE barrier
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "esm-server.mjs"),
      `
import * as http from "node:http";
import * as net from "node:net";
import * as util from "node:util";
import { execFile } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import pg from "pg";
import postgres from "postgres";

const execFileAsync = util.promisify(execFile);
const pgClient = new pg.Client({ host: "127.0.0.1", port: ${fakeDbPort}, database: "pg_clean" });
const pSql = postgres("postgres://127.0.0.1:${fakeDbPort}/pg_pool_sock");
const sqDb = new DatabaseSync(":memory:");
sqDb.exec("CREATE TABLE items (id INT); CREATE TABLE other_tbl (id INT);");

const stateMap = new Map();
function writeMap(k, v) { stateMap.set(k, v); }
function readMap(k) { return stateMap.get(k) || "none"; }
function unrelatedRoute() { return "pure"; }

function writeItems() {
  sqDb.prepare("INSERT INTO items (id) VALUES (?)").run(1);
}
function readItems() {
  return sqDb.prepare("SELECT * FROM items").all();
}
function readOtherTbl() {
  return sqDb.prepare("SELECT * FROM other_tbl").all();
}
async function pgWriteItems() {
  await pgClient.query("INSERT INTO items (id) VALUES (1)");
}
async function pgReadItems() {
  await pgClient.query("SELECT * FROM items");
}

const server = http.createServer(async (req, res) => {
  if (req.url === "/execfile") {
    const { stdout } = await execFileAsync("cat", ["data/x.json"]);
    res.writeHead(200);
    res.end(stdout);
    return;
  }
  if (req.url === "/lazy") {
    const mod = await import("./lib/lz.mjs");
    res.writeHead(200);
    res.end(mod.get());
    return;
  }
  if (req.url === "/postgres-sock") {
    await pSql\`SELECT * FROM widgets\`;
    res.writeHead(200);
    res.end("ok");
    return;
  }
  if (req.url === "/raw-sock") {
    await new Promise((resolve) => {
      const s = net.connect(${fakeDbPort}, "127.0.0.1", () => { s.end(); resolve(); });
      s.on("error", () => resolve());
    });
    res.writeHead(200);
    res.end("raw");
    return;
  }
  if (req.url === "/write-map") {
    writeMap("k", "v");
    res.writeHead(200);
    res.end("w");
    return;
  }
  if (req.url === "/read-map") {
    res.writeHead(200);
    res.end(readMap("k"));
    return;
  }
  if (req.url === "/unrelated") {
    res.writeHead(200);
    res.end(unrelatedRoute());
    return;
  }
  if (req.url === "/db-write") {
    writeItems();
    res.writeHead(200);
    res.end("dbw");
    return;
  }
  if (req.url === "/db-truncate") {
    await pgClient.query("TRUNCATE TABLE items");
    res.writeHead(200);
    res.end("trunc");
    return;
  }
  if (req.url === "/db-pg-write") {
    await pgWriteItems();
    res.writeHead(200);
    res.end("pgw");
    return;
  }
  if (req.url === "/db-pg-read") {
    await pgReadItems();
    res.writeHead(200);
    res.end("pgr");
    return;
  }
  if (req.url === "/db-read-other") {
    res.writeHead(200);
    res.end(JSON.stringify(readOtherTbl()));
    return;
  }
  if (req.url === "/db-read-items") {
    res.writeHead(200);
    res.end(JSON.stringify(readItems()));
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

    const cjsCollector = NodePath.join(collectorDir, "cjs");
    const esmCollector = NodePath.join(collectorDir, "esm");
    NodeFS.mkdirSync(cjsCollector, { recursive: true });
    NodeFS.mkdirSync(esmCollector, { recursive: true });

    const cjsSrv = await startPreloadedServer(repoDir, "cjs-server.cjs", cjsCollector);
    const esmSrv = await startPreloadedServer(repoDir, "esm-server.mjs", esmCollector);
    try {
      // CJS checks: better-sqlite3 constructor + callback mysql2 pool.query().once
      const bRes = await httpRequest(cjsSrv.port, {
        path: "/cjs-bsqlite",
        headers: { "x-sfci-test-id": "t-cjs-bsq", "x-sfci-req-id": "r-cjs-bsq" },
      });
      assert.equal(bRes.status, 200);
      const mRes = await httpRequest(cjsSrv.port, {
        path: "/cjs-mysql",
        headers: { "x-sfci-test-id": "t-cjs-my", "x-sfci-req-id": "r-cjs-my" },
      });
      assert.equal(mRes.status, 200);
      assert.equal(mRes.body, "mysql-ok");
      assert.equal(
        (await httpRequest(cjsSrv.port, { method: "HEAD", path: "/__sfci_flush" })).status,
        204,
      );
      await cjsSrv.killAndWait("SIGKILL");

      const cjsCol = new NdjsonTraceCollector().load(cjsCollector);
      const cjsReqs = cjsCol.spans.filter(
        (s): s is ServerRequestSpan => s.kind === "server_request",
      );
      const bsqSpan = cjsReqs.find((s) => s.testToken === "t-cjs-bsq");
      assert.ok(
        bsqSpan?.dbWrites?.some((w) => w.endsWith("::cjs_items")),
        `CJS better-sqlite3 must record cjs_items write: ${JSON.stringify(bsqSpan)}`,
      );
      const mySpan = cjsReqs.find((s) => s.testToken === "t-cjs-my");
      assert.ok(
        mySpan?.dbWrites?.some((w) => w.endsWith("::cb_orders")),
        `callback mysql2 pool.query must record exact cb_orders write (not *): ${JSON.stringify(mySpan)}`,
      );

      // ESM checks
      const efRes = await httpRequest(esmSrv.port, {
        path: "/execfile",
        headers: { "x-sfci-test-id": "t-execfile", "x-sfci-req-id": "r-execfile" },
      });
      assert.equal(efRes.status, 200);
      assert.equal(efRes.body.trim(), '{"ok":true}');

      // Hit /lazy twice across two separate tests
      await httpRequest(esmSrv.port, {
        path: "/lazy",
        headers: { "x-sfci-test-id": "t-lz1", "x-sfci-req-id": "r-lz1" },
      });
      await httpRequest(esmSrv.port, {
        path: "/lazy",
        headers: { "x-sfci-test-id": "t-lz2", "x-sfci-req-id": "r-lz2" },
      });

      // postgres pooled socket vs raw socket to same port
      await httpRequest(esmSrv.port, {
        path: "/postgres-sock",
        headers: { "x-sfci-test-id": "t-pgsock", "x-sfci-req-id": "r-pgsock" },
      });
      await httpRequest(esmSrv.port, {
        path: "/raw-sock",
        headers: { "x-sfci-test-id": "t-rawsock", "x-sfci-req-id": "r-rawsock" },
      });

      // Single-file mutator isolation: writeMap -> readMap (inherits) vs unrelated (not smeared)
      await httpRequest(esmSrv.port, {
        path: "/write-map",
        headers: { "x-sfci-test-id": "t-wmap", "x-sfci-req-id": "r-wmap" },
      });
      await httpRequest(esmSrv.port, {
        path: "/read-map",
        headers: { "x-sfci-test-id": "t-rmap", "x-sfci-req-id": "r-rmap" },
      });
      await httpRequest(esmSrv.port, {
        path: "/unrelated",
        headers: { "x-sfci-test-id": "t-unrel", "x-sfci-req-id": "r-unrel" },
      });

      // Unrelated table isolation: write items -> read other_tbl (no inheritance)
      await httpRequest(esmSrv.port, {
        path: "/db-write",
        headers: { "x-sfci-test-id": "t-dbw", "x-sfci-req-id": "r-dbw" },
      });
      await httpRequest(esmSrv.port, {
        path: "/db-read-other",
        headers: { "x-sfci-test-id": "t-dbother", "x-sfci-req-id": "r-dbother" },
      });

      // TRUNCATE barrier on pgClient: insert -> truncate -> select
      await httpRequest(esmSrv.port, {
        path: "/db-pg-write",
        headers: { "x-sfci-test-id": "t-pgw", "x-sfci-req-id": "r-pgw" },
      });
      await new Promise((r) => setTimeout(r, 10));
      await httpRequest(esmSrv.port, {
        path: "/db-truncate",
        headers: { "x-sfci-test-id": "t-trunc", "x-sfci-req-id": "r-trunc" },
      });
      await new Promise((r) => setTimeout(r, 10));
      await httpRequest(esmSrv.port, {
        path: "/db-pg-read",
        headers: { "x-sfci-test-id": "t-pgr", "x-sfci-req-id": "r-pgr" },
      });

      assert.equal(
        (await httpRequest(esmSrv.port, { method: "HEAD", path: "/__sfci_flush" })).status,
        204,
      );
      await esmSrv.killAndWait("SIGKILL");

      const esmCol = new NdjsonTraceCollector().load(esmCollector);
      const bootSpans = esmCol.spans.filter((s) => s.kind === "server_boot");
      const reqSpans = esmCol.spans.filter(
        (s): s is ServerRequestSpan => s.kind === "server_request",
      );
      const sockSpans = esmCol.spans.filter((s) => s.kind === "socket_event");

      // Defect 5a: optional missing pg-native probe must NOT taint boot unhooked-db
      for (const b of bootSpans) {
        assert.notEqual(
          b.unskippableReason,
          "unhooked-db",
          `pg optional pg-native probe must not taint boot unhooked-db: ${JSON.stringify(b)}`,
        );
      }

      // Defect 3: promisify(execFile) must taint subprocess
      const efSpan = reqSpans.find((s) => s.testToken === "t-execfile");
      assert.equal(efSpan?.unskippable, true);
      assert.equal(efSpan?.unskippableReason, "subprocess");

      // Defect 4: second request to lazily imported module must include lib/rep.mjs::repDep
      const lz1Span = reqSpans.find((s) => s.testToken === "t-lz1");
      const lz2Span = reqSpans.find((s) => s.testToken === "t-lz2");
      assert.ok(
        lz1Span?.functions?.includes("lib/rep.mjs::repDep"),
        `first /lazy request missing lib/rep.mjs::repDep: ${JSON.stringify(lz1Span?.functions)}`,
      );
      assert.ok(
        lz2Span?.functions?.includes("lib/rep.mjs::repDep"),
        `second /lazy request missing lib/rep.mjs::repDep: ${JSON.stringify(lz2Span?.functions)}`,
      );

      // Defect 5b: postgres pooled socket emits hookedDbDriver: true (no external-socket),
      // while raw user socket to same port still emits hookedDbDriver: false + external-socket
      const pgSockSpan = reqSpans.find((s) => s.testToken === "t-pgsock");
      assert.notEqual(
        pgSockSpan?.unskippableReason,
        "external-socket",
        `postgres pooled socket must not mark external-socket: ${JSON.stringify(pgSockSpan)}`,
      );
      const rawSockSpan = reqSpans.find((s) => s.testToken === "t-rawsock");
      assert.equal(rawSockSpan?.unskippable, true);
      assert.equal(rawSockSpan?.unskippableReason, "external-socket");
      assert.ok(
        sockSpans.some((s) => s.port === fakeDbPort && s.hookedDbDriver === true),
        `expected hookedDbDriver:true socket_event for postgres pool: ${JSON.stringify(sockSpans)}`,
      );
      assert.ok(
        sockSpans.some((s) => s.port === fakeDbPort && s.hookedDbDriver === false),
        `expected hookedDbDriver:false socket_event for raw socket: ${JSON.stringify(sockSpans)}`,
      );

      // Defect 6a: single-file writeMap propagates to readMap, NOT to unrelated
      const rmapSpan = reqSpans.find((s) => s.testToken === "t-rmap");
      const unrelSpan = reqSpans.find((s) => s.testToken === "t-unrel");
      assert.ok(
        rmapSpan?.functions?.includes("esm-server.mjs::writeMap"),
        `/read-map must inherit writeMap: ${JSON.stringify(rmapSpan?.functions)}`,
      );
      assert.equal(
        unrelSpan?.functions?.includes("esm-server.mjs::writeMap") ?? false,
        false,
        `/unrelated must not be smeared with writeMap: ${JSON.stringify(unrelSpan?.functions)}`,
      );

      // Defect 6b: mergeDistributedTraces honors TRUNCATE barrier and unrelated table isolation
      const baseRecord = (id: string) => ({
        id,
        file: "e2e.spec.ts",
        name: id,
        durationMs: 10,
        modules: [],
        functions: [],
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      });
      const merged = mergeDistributedTraces(
        [
          baseRecord("test-execfile"),
          baseRecord("test-lz1"),
          baseRecord("test-lz2"),
          baseRecord("test-pgsock"),
          baseRecord("test-rawsock"),
          baseRecord("test-wmap"),
          baseRecord("test-rmap"),
          baseRecord("test-unrel"),
          baseRecord("test-dbw"),
          baseRecord("test-dbother"),
          baseRecord("test-pgw"),
          baseRecord("test-trunc"),
          baseRecord("test-pgr"),
        ],
        // Filter out socket_event for the unrelated raw-sock test so we test DB closure cleanly
        esmCol.spans.filter((s) => s.kind !== "socket_event"),
        [],
        {
          "t-execfile": { testId: "test-execfile", workerId: "w0", order: 0 },
          "t-lz1": { testId: "test-lz1", workerId: "w0", order: 1 },
          "t-lz2": { testId: "test-lz2", workerId: "w0", order: 2 },
          "t-pgsock": { testId: "test-pgsock", workerId: "w0", order: 3 },
          "t-rawsock": { testId: "test-rawsock", workerId: "w0", order: 4 },
          "t-wmap": { testId: "test-wmap", workerId: "w0", order: 5 },
          "t-rmap": { testId: "test-rmap", workerId: "w0", order: 6 },
          "t-unrel": { testId: "test-unrel", workerId: "w0", order: 7 },
          "t-dbw": { testId: "test-dbw", workerId: "w0", order: 8 },
          "t-dbother": { testId: "test-dbother", workerId: "w0", order: 9 },
          "t-pgw": { testId: "test-pgw", workerId: "w0", order: 10 },
          "t-trunc": { testId: "test-trunc", workerId: "w0", order: 11 },
          "t-pgr": { testId: "test-pgr", workerId: "w0", order: 12 },
        },
      );
      const dbOtherRec = merged.find((t) => t.id === "test-dbother");
      assert.equal(
        dbOtherRec?.functions.includes("esm-server.mjs::writeItems") ?? false,
        false,
        `reader of other_tbl must not inherit writeItems: ${JSON.stringify(dbOtherRec?.functions)}`,
      );
      assert.equal(
        dbOtherRec?.dbWrites?.some((w) => w.endsWith("::*")) ?? false,
        false,
        `boot CREATE TABLE must not inject wildcard dbWrites onto tests: ${JSON.stringify(dbOtherRec?.dbWrites)}`,
      );
      const pgReadRec = merged.find((t) => t.id === "test-pgr");
      assert.equal(
        pgReadRec?.functions.includes("esm-server.mjs::pgWriteItems") ?? false,
        false,
        `post-TRUNCATE reader must not inherit pre-TRUNCATE pgWriteItems: ${JSON.stringify(pgReadRec?.functions)}`,
      );
      const execRec = merged.find((t) => t.id === "test-execfile");
      assert.equal(execRec?.unskippable, true);
      assert.equal(execRec?.unskippableReason, "subprocess");
      const truncSpan = reqSpans.find((s) => s.testToken === "t-trunc");
      assert.equal(
        truncSpan?.dbWrites?.length ?? 0,
        0,
        `non-CASCADE TRUNCATE must not emit dbWrites on server_request: ${JSON.stringify(truncSpan?.dbWrites)}`,
      );
    } finally {
      fakeDbServer.close();
      await cjsSrv.killAndWait("SIGKILL");
      await esmSrv.killAndWait("SIGKILL");
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });
});

// ============================================================================
// 5. Round 2 Independent Acceptance Regressions (6 Defects)
// ============================================================================

describe("Round 2 independent acceptance regressions", () => {
  it("Defect 1: handles SAVEPOINT / ROLLBACK TO / RELEASE transaction reset barriers soundly", async () => {
    const spCreate = parseSql("SAVEPOINT Sp_One");
    assert.equal(spCreate.txControl, "savepoint");
    assert.equal(spCreate.savepointName, "sp_one");

    const spRb1 = parseSql("ROLLBACK TO sp_one");
    assert.equal(spRb1.txControl, "rollback_to_savepoint");
    assert.equal(spRb1.savepointName, "sp_one");

    const spRb2 = parseSql("ROLLBACK WORK TO SAVEPOINT SP_ONE");
    assert.equal(spRb2.txControl, "rollback_to_savepoint");
    assert.equal(spRb2.savepointName, "sp_one");

    const spRb3 = parseSql("ROLLBACK TRANSACTION TO Sp_One");
    assert.equal(spRb3.txControl, "rollback_to_savepoint");
    assert.equal(spRb3.savepointName, "sp_one");

    const spRel1 = parseSql("RELEASE sp_one");
    assert.equal(spRel1.txControl, "release_savepoint");
    assert.equal(spRel1.savepointName, "sp_one");

    const spRel2 = parseSql("RELEASE SAVEPOINT SP_ONE");
    assert.equal(spRel2.txControl, "release_savepoint");
    assert.equal(spRel2.savepointName, "sp_one");

    clearDbCatalogCache();
    const spEvents: Array<{ op: string; tables: string[]; resetKind?: string | undefined }> = [];
    let spInIntrospection = false;
    const spSink = {
      recordDbEvent: (
        _dbId: string,
        op: "read" | "write" | "reset",
        tables: string[],
        resetKind?: "drop_schema_cascade" | "truncate" | "fresh_schema",
      ) => {
        spEvents.push({ op, tables, resetKind });
      },
      recordSocketEvent: () => {},
      runInHookedDbConnect: <T>(
        _meta: { dbInstanceId: string; host: string; port: number },
        fn: () => T,
      ) => fn(),
      isInIntrospection: () => spInIntrospection,
      runInIntrospection: <T>(fn: () => T) => {
        const prev = spInIntrospection;
        spInIntrospection = true;
        try {
          return fn();
        } finally {
          spInIntrospection = prev;
        }
      },
    };
    class SpFakePgClient {
      database: string;
      constructor(cfg: { database?: string } = {}) {
        this.database = cfg.database ?? "sp_test_db_d1";
      }
      async connect(): Promise<void> {}
      async query(_sql: string): Promise<{ rows: Record<string, unknown>[] }> {
        return { rows: [] };
      }
    }
    const wrappedSpPg = wrapPgExport({ Client: SpFakePgClient }, spSink) as {
      Client: typeof SpFakePgClient;
    };
    const spClient = new wrappedSpPg.Client({ database: "sp_test_db_d1" });
    await spClient.connect();

    // 1a. Rolled-back TRUNCATE inside savepoint must emit ZERO reset events
    await spClient.query("BEGIN; SAVEPOINT s; TRUNCATE items; ROLLBACK TO s; COMMIT");
    assert.equal(
      spEvents.filter((e) => e.op === "reset").length,
      0,
      `rolled-back savepoint TRUNCATE must not emit reset: ${JSON.stringify(spEvents)}`,
    );

    // 1b. Duplicate/nested savepoints: ROLLBACK TO s discards after most recent s and keeps s active
    spEvents.length = 0;
    await spClient.query(
      "BEGIN; SAVEPOINT s; TRUNCATE a; SAVEPOINT s; TRUNCATE b; ROLLBACK TO s; TRUNCATE c; ROLLBACK TO s; COMMIT",
    );
    const dupResets = spEvents.filter((e) => e.op === "reset");
    assert.equal(dupResets.length, 1);
    assert.deepEqual(dupResets[0]?.tables, ["a"]);

    // 1c. RELEASE pops savepoint + inner savepoints while keeping buffered resets until COMMIT
    spEvents.length = 0;
    await spClient.query("BEGIN; SAVEPOINT s1; TRUNCATE a; SAVEPOINT s2; TRUNCATE b; RELEASE s1;");
    assert.equal(
      spEvents.filter((e) => e.op === "reset").length,
      0,
      "RELEASE inside BEGIN must keep resets buffered until COMMIT",
    );
    await spClient.query("COMMIT");
    assert.deepEqual(
      spEvents.filter((e) => e.op === "reset").map((e) => e.tables),
      [["a"], ["b"]],
    );

    // 1d. RELEASE followed by outer ROLLBACK discards buffered resets
    spEvents.length = 0;
    await spClient.query("BEGIN; SAVEPOINT s1; TRUNCATE a; RELEASE s1; ROLLBACK");
    assert.equal(spEvents.filter((e) => e.op === "reset").length, 0);

    // 1e. Unknown savepoint name on ROLLBACK TO fails open (discards buffered resets)
    spEvents.length = 0;
    await spClient.query("BEGIN; TRUNCATE a; ROLLBACK TO unknown_sp; COMMIT");
    assert.equal(
      spEvents.filter((e) => e.op === "reset").length,
      0,
      "unknown savepoint name on ROLLBACK TO must fail open and discard buffered resets",
    );

    // 1f. End-to-end preloaded server + mergeDistributedTraces proof
    const repoDir = makeTempDir("sfci-r2-d1-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "pg", "lib"), { recursive: true });
    try {
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "node_modules", "pg", "package.json"),
        JSON.stringify({ name: "pg", main: "lib/index.js" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "node_modules", "pg", "lib", "index.js"),
        `class Client { constructor() { this.database = "d1_pg"; } async connect() {} async query() { return { rows: [] }; } }\nmodule.exports = { Client };\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `
import * as http from "node:http";
import pg from "pg";
const pgClient = new pg.Client();
async function writeItems() { await pgClient.query("INSERT INTO items (id) VALUES (1)"); }
async function spRollbackTrunc() {
  await pgClient.query("BEGIN");
  await pgClient.query("SAVEPOINT s");
  await pgClient.query("TRUNCATE TABLE items");
  await pgClient.query("ROLLBACK TO s");
  await pgClient.query("COMMIT");
}
async function readItems() { await pgClient.query("SELECT * FROM items"); }
const server = http.createServer(async (req, res) => {
  if (req.url === "/w") { await writeItems(); res.writeHead(200); res.end("w"); return; }
  if (req.url === "/sp") { await spRollbackTrunc(); res.writeHead(200); res.end("sp"); return; }
  if (req.url === "/r") { await readItems(); res.writeHead(200); res.end("r"); return; }
  res.writeHead(404); res.end();
});
server.listen(0, "127.0.0.1", () => console.log("READY:" + server.address().port));
`,
      );
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir);
      try {
        for (const [tok, p] of [
          ["t-w", "/w"],
          ["t-sp", "/sp"],
          ["t-r", "/r"],
        ] as const) {
          assert.equal(
            (
              await httpRequest(srv.port, {
                path: p,
                headers: { "x-sfci-test-id": tok, "x-sfci-req-id": `r-${tok}` },
              })
            ).status,
            200,
          );
          await new Promise((r) => setTimeout(r, 5));
        }
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const merged = mergeDistributedTraces(
        [
          makeBaseTestRecord("t-w", "w"),
          makeBaseTestRecord("t-sp", "sp"),
          makeBaseTestRecord("t-r", "r"),
        ],
        col.spans,
        [],
        {
          "t-w": { testId: "t-w", workerId: "w0", order: 0 },
          "t-sp": { testId: "t-sp", workerId: "w0", order: 1 },
          "t-r": { testId: "t-r", workerId: "w0", order: 2 },
        },
      );
      assert.ok(
        merged.find((t) => t.id === "t-r")?.functions.includes("server.mjs::writeItems"),
        "reader after rolled-back savepoint TRUNCATE must still inherit pre-savepoint writer",
      );
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("Defect 2: detects module singleton mutations via alias, destructured binding, getter return, and parameter passing", async () => {
    const astDir = makeTempDir("sfci-r2-d2-");
    const collectorDir = NodePath.join(astDir, ".collector");
    try {
      NodeFS.writeFileSync(
        NodePath.join(astDir, "state.mjs"),
        `
const hidden = { count: 0, items: [] };
export function getHidden() { return hidden; }
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "ext-helper.mjs"),
        `
export function extMutate(obj) { obj.x = 1; }
export function extInspect(obj) { return obj.x; }
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "routes.mjs"),
        `
import { getHidden } from "./state.mjs";
import { extMutate, extInspect } from "./ext-helper.mjs";

const localState = { x: 0, items: [] };
const localBox = [[]];
const localMap = new Map();

function getLocalState() { return localState; }
function getLocalMap() { return localMap; }
function localMutator(s) { s.x = 99; }
function localWrappedMutator({ s }) { s.items.push("wrapped"); }
function localPureReader(s) { return s.x; }

export function viaAliasProp() { const a = localState; a.x = 1; }
export function viaAliasChain() { const a = localState; const b = a; b.items.push(1); }
export function viaDestructObj() { const { items } = localState; items.push(2); }
export function viaDestructArr() { const [arr] = localBox; arr.push(3); }
export function viaGetterProp() { getLocalState().x = 4; }
export function viaGetterMethod() { getLocalMap().set("k", "v"); }
export function viaImportedGetter() { getHidden().items.push("imp"); }
export function viaLocalHelper() { localMutator(localState); }
export function viaWrappedHelper() { localWrappedMutator({ s: localState }); }
export function viaExtHelper() { extMutate(localState); }
export function pureInspect() {
  const a = localState;
  const { items } = localState;
  return [
    a.x,
    items.length,
    localPureReader(localState),
    extInspect(localState),
    JSON.stringify(localState),
    Object.keys(localState),
    Object.assign({}, localState),
  ];
}
`,
      );

      const rawFs = captureRawFs();
      const astMapper = createRepoPathMapper({ gitRoot: astDir, rawFs });
      const astCache = createModuleAnalysisCache(astMapper, rawFs);
      const meta = astCache.getModuleAst("routes.mjs");
      assert.ok(meta);

      assert.ok(meta.mutatorStateKeys.get("viaAliasProp")?.has("routes.mjs::localState"));
      assert.ok(meta.mutatorStateKeys.get("viaAliasChain")?.has("routes.mjs::localState"));
      assert.ok(meta.mutatorStateKeys.get("viaDestructObj")?.has("routes.mjs::localState"));
      assert.ok(meta.mutatorStateKeys.get("viaDestructArr")?.has("routes.mjs::localBox"));
      assert.ok(meta.mutatorStateKeys.get("viaGetterProp")?.has("routes.mjs::localState"));
      assert.ok(meta.mutatorStateKeys.get("viaGetterMethod")?.has("routes.mjs::localMap"));
      assert.ok(meta.mutatorStateKeys.get("viaImportedGetter")?.has("state.mjs::hidden"));
      assert.ok(meta.mutatorStateKeys.get("viaLocalHelper")?.has("routes.mjs::localState"));
      assert.ok(meta.mutatorStateKeys.get("viaWrappedHelper")?.has("routes.mjs::localState"));
      assert.ok(meta.mutatorStateKeys.get("viaExtHelper")?.has("routes.mjs::localState"));
      assert.equal(meta.mutatorStateKeys.has("pureInspect"), false);

      // End-to-end server propagation across all 4 indirect forms
      NodeFS.writeFileSync(
        NodePath.join(astDir, "server.mjs"),
        `
import * as http from "node:http";
const aliasState = { n: 0 };
const destrState = { items: [] };
const getterState = { n: 0 };
const paramState = { n: 0 };

function getGetterState() { return getterState; }
function bumpParam(box) { box.s.n += 1; }

function writeAlias() { const a = aliasState; a.n += 1; }
function readAlias() { return aliasState.n; }
function writeDestr() { const { items } = destrState; items.push(1); }
function readDestr() { return destrState.items.length; }
function writeGetter() { getGetterState().n += 1; }
function readGetter() { return getGetterState().n; }
function writeParam() { bumpParam({ s: paramState }); }
function readParam() { return paramState.n; }
function unrelated() { return "ok"; }

const server = http.createServer((req, res) => {
  if (req.url === "/w-alias") { writeAlias(); res.writeHead(200); res.end("ok"); return; }
  if (req.url === "/r-alias") { res.writeHead(200); res.end(String(readAlias())); return; }
  if (req.url === "/w-destr") { writeDestr(); res.writeHead(200); res.end("ok"); return; }
  if (req.url === "/r-destr") { res.writeHead(200); res.end(String(readDestr())); return; }
  if (req.url === "/w-getter") { writeGetter(); res.writeHead(200); res.end("ok"); return; }
  if (req.url === "/r-getter") { res.writeHead(200); res.end(String(readGetter())); return; }
  if (req.url === "/w-param") { writeParam(); res.writeHead(200); res.end("ok"); return; }
  if (req.url === "/r-param") { res.writeHead(200); res.end(String(readParam())); return; }
  if (req.url === "/unrel") { res.writeHead(200); res.end(unrelated()); return; }
  res.writeHead(404); res.end();
});
server.listen(0, "127.0.0.1", () => console.log("READY:" + server.address().port));
`,
      );
      const srv = await startPreloadedServer(astDir, "server.mjs", collectorDir);
      try {
        for (const [tok, p] of [
          ["t-wa", "/w-alias"],
          ["t-ra", "/r-alias"],
          ["t-wd", "/w-destr"],
          ["t-rd", "/r-destr"],
          ["t-wg", "/w-getter"],
          ["t-rg", "/r-getter"],
          ["t-wp", "/w-param"],
          ["t-rp", "/r-param"],
          ["t-u", "/unrel"],
        ] as const) {
          assert.equal(
            (
              await httpRequest(srv.port, {
                path: p,
                headers: { "x-sfci-test-id": tok, "x-sfci-req-id": `r-${tok}` },
              })
            ).status,
            200,
          );
        }
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      assert.ok(
        reqs.find((s) => s.testToken === "t-ra")?.functions?.includes("server.mjs::writeAlias"),
      );
      assert.ok(
        reqs.find((s) => s.testToken === "t-rd")?.functions?.includes("server.mjs::writeDestr"),
      );
      assert.ok(
        reqs.find((s) => s.testToken === "t-rg")?.functions?.includes("server.mjs::writeGetter"),
      );
      assert.ok(
        reqs.find((s) => s.testToken === "t-rp")?.functions?.includes("server.mjs::writeParam"),
      );
      assert.equal(
        reqs.find((s) => s.testToken === "t-u")?.functions?.includes("server.mjs::writeAlias") ??
          false,
        false,
      );
    } finally {
      NodeFS.rmSync(astDir, { recursive: true, force: true });
    }
  });

  it("Defect 3: expands TRUNCATE ... CASCADE via PgCatalogMetadata without spurious '*' writes", async () => {
    const truncCasc = parseSql("TRUNCATE users CASCADE");
    assert.equal(truncCasc.wildcardWrite, false);
    assert.deepEqual(truncCasc.resets, [{ kind: "truncate", tables: ["users"], cascade: true }]);

    const cleanCat = new PgCatalogMetadata();
    assert.deepEqual(cleanCat.expandTruncate(["users"], true), {
      resetTables: ["users"],
      writes: [],
      extraReads: [],
      wildcard: false,
    });

    const fkCat = new PgCatalogMetadata();
    fkCat.addFkRow("public", "order_items", "public", "orders", "NO ACTION", "NO ACTION");
    fkCat.addFkRow("public", "item_notes", "public", "order_items", "RESTRICT", "RESTRICT");
    assert.deepEqual(fkCat.expandTruncate(["orders"], true), {
      resetTables: ["item_notes", "order_items", "orders"],
      writes: [],
      extraReads: [],
      wildcard: false,
    });

    fkCat.addTriggerRow(
      "public",
      "order_items",
      "BEGIN INSERT INTO audit_log VALUES (1); RETURN NULL; END;",
    );
    assert.deepEqual(fkCat.expandTruncate(["orders"], true), {
      resetTables: ["item_notes", "order_items", "orders"],
      writes: ["audit_log"],
      extraReads: [],
      wildcard: false,
    });

    const dynCat = new PgCatalogMetadata();
    dynCat.addTriggerRow(
      "public",
      "orders",
      "BEGIN EXECUTE 'INSERT INTO ' || TG_TABLE_NAME || '_log VALUES (1)'; RETURN NULL; END;",
    );
    assert.equal(dynCat.expandTruncate(["orders"], true).wildcard, true);

    fkCat.incomplete = true;
    assert.equal(fkCat.expandTruncate(["orders"], true).wildcard, true);

    // Driver-level check: clean catalog emits reset without '*', incomplete catalog emits '*'
    clearDbCatalogCache();
    const evs: Array<{ op: string; tables: string[] }> = [];
    let inIntro = false;
    const sink = {
      recordDbEvent: (_dbId: string, op: "read" | "write" | "reset", tables: string[]) => {
        evs.push({ op, tables });
      },
      recordSocketEvent: () => {},
      runInHookedDbConnect: <T>(
        _: { dbInstanceId: string; host: string; port: number },
        fn: () => T,
      ) => fn(),
      isInIntrospection: () => inIntro,
      runInIntrospection: <T>(fn: () => T) => {
        const prev = inIntro;
        inIntro = true;
        try {
          return fn();
        } finally {
          inIntro = prev;
        }
      },
    };
    class CleanPgClient {
      database: string;
      constructor(cfg: { database?: string } = {}) {
        this.database = cfg.database ?? "d3_clean_pg";
      }
      async connect(): Promise<void> {}
      async query(_sql: string): Promise<{ rows: Record<string, unknown>[] }> {
        return { rows: [] };
      }
    }
    class BrokenCatalogPgClient {
      database: string;
      constructor(cfg: { database?: string } = {}) {
        this.database = cfg.database ?? "d3_broken_pg";
      }
      async connect(): Promise<void> {}
      async query(sql: string): Promise<{ rows: Record<string, unknown>[] }> {
        if (
          sql === PG_VIEWS_QUERY ||
          sql === PG_TRIGGERS_QUERY ||
          sql === PG_FK_CONSTRAINTS_QUERY
        ) {
          throw new Error("catalog denied");
        }
        return { rows: [] };
      }
    }
    const wClean = wrapPgExport({ Client: CleanPgClient }, sink) as {
      Client: typeof CleanPgClient;
    };
    const c1 = new wClean.Client({ database: "d3_clean_pg" });
    await c1.connect();
    await c1.query("TRUNCATE items CASCADE");
    assert.equal(
      evs.some((e) => e.op === "write" && e.tables.includes("*")),
      false,
      `clean catalog TRUNCATE CASCADE must not emit '*': ${JSON.stringify(evs)}`,
    );
    assert.ok(evs.some((e) => e.op === "reset" && e.tables.includes("items")));

    evs.length = 0;
    const wBroken = wrapPgExport({ Client: BrokenCatalogPgClient }, sink) as {
      Client: typeof BrokenCatalogPgClient;
    };
    const c2 = new wBroken.Client({ database: "d3_broken_pg" });
    await c2.connect();
    await c2.query("TRUNCATE items CASCADE");
    assert.ok(
      evs.some((e) => e.op === "write" && e.tables.includes("*")),
      `incomplete catalog TRUNCATE CASCADE must fail open with '*': ${JSON.stringify(evs)}`,
    );
  });

  it("Defect 4: parses PL/pgSQL and SQLite trigger prosrc for exact targets and falls back to '*' only when needed", async () => {
    const trigMeta = new PgCatalogMetadata();
    trigMeta.addTriggerRow(
      "public",
      "invoices",
      "BEGIN INSERT INTO audit_log (id) VALUES (NEW.id); RETURN NEW; END;",
    );
    trigMeta.addTriggerRow("public", "profiles", "BEGIN NEW.updated_at := NOW(); RETURN NEW; END;");
    trigMeta.addTriggerRow(
      "public",
      "payments",
      "DECLARE v_rate NUMERIC; BEGIN SELECT rate INTO v_rate FROM tax_rates WHERE id = NEW.tax_id; UPDATE totals SET amt = amt + v_rate; RETURN NEW; END;",
    );
    trigMeta.addTriggerRow(
      "main",
      "sq_items",
      "CREATE TRIGGER log_sq AFTER INSERT ON sq_items BEGIN INSERT INTO sq_audit(id) VALUES (NEW.id); END",
    );
    trigMeta.addTriggerRow(
      "public",
      "dyn_tbl",
      "BEGIN EXECUTE 'INSERT INTO ' || TG_TABLE_NAME || '_log VALUES (1)'; RETURN NEW; END;",
    );
    trigMeta.addTriggerRow(
      "public",
      "udf_tbl",
      "BEGIN PERFORM unknown_custom_udf(NEW.id); RETURN NEW; END;",
    );
    trigMeta.addTriggerRow("public", "empty_tbl", "");
    trigMeta.addTriggerRow("public", "c_tbl", "suppress_redundant_updates_trigger");

    assert.deepEqual(trigMeta.expandWrites(["invoices"]), {
      writes: ["audit_log", "invoices"],
      extraReads: [],
      wildcard: false,
    });
    assert.deepEqual(trigMeta.expandWrites(["profiles"]), {
      writes: ["profiles"],
      extraReads: [],
      wildcard: false,
    });
    assert.deepEqual(trigMeta.expandWrites(["payments"]), {
      writes: ["payments", "totals"],
      extraReads: ["tax_rates", "totals"],
      wildcard: false,
    });
    assert.deepEqual(trigMeta.expandWrites(["sq_items"]), {
      writes: ["sq_audit", "sq_items"],
      extraReads: [],
      wildcard: false,
    });
    assert.equal(trigMeta.expandWrites(["dyn_tbl"]).wildcard, true);
    assert.equal(trigMeta.expandWrites(["udf_tbl"]).wildcard, true);
    assert.equal(trigMeta.expandWrites(["empty_tbl"]).wildcard, true);
    assert.equal(trigMeta.expandWrites(["c_tbl"]).wildcard, true);

    // End-to-end SQLite trigger precision: write orders -> triggers audit_log, does NOT smear unrelated
    const repoDir = makeTempDir("sfci-r2-d4-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    try {
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `
import * as http from "node:http";
import { DatabaseSync } from "node:sqlite";
const db = new DatabaseSync(":memory:");
db.exec(\`
  CREATE TABLE orders (id INT);
  CREATE TABLE audit_log (order_id INT);
  CREATE TABLE unrelated (id INT);
  CREATE TRIGGER trg_orders AFTER INSERT ON orders BEGIN
    INSERT INTO audit_log(order_id) VALUES (NEW.id);
  END;
\`);
function writeOrder() { db.prepare("INSERT INTO orders (id) VALUES (?)").run(1); }
function readAudit() { return db.prepare("SELECT * FROM audit_log").all(); }
function readUnrelated() { return db.prepare("SELECT * FROM unrelated").all(); }
const server = http.createServer((req, res) => {
  if (req.url === "/w") { writeOrder(); res.writeHead(200); res.end("w"); return; }
  if (req.url === "/ra") { res.writeHead(200); res.end(JSON.stringify(readAudit())); return; }
  if (req.url === "/ru") { res.writeHead(200); res.end(JSON.stringify(readUnrelated())); return; }
  res.writeHead(404); res.end();
});
server.listen(0, "127.0.0.1", () => console.log("READY:" + server.address().port));
`,
      );
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir);
      try {
        for (const [tok, p] of [
          ["t-w", "/w"],
          ["t-ra", "/ra"],
          ["t-ru", "/ru"],
        ] as const) {
          assert.equal(
            (
              await httpRequest(srv.port, {
                path: p,
                headers: { "x-sfci-test-id": tok, "x-sfci-req-id": `r-${tok}` },
              })
            ).status,
            200,
          );
          await new Promise((r) => setTimeout(r, 5));
        }
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const merged = mergeDistributedTraces(
        [
          makeBaseTestRecord("t-w", "w"),
          makeBaseTestRecord("t-ra", "ra"),
          makeBaseTestRecord("t-ru", "ru"),
        ],
        col.spans,
        [],
        {
          "t-w": { testId: "t-w", workerId: "w0", order: 0 },
          "t-ra": { testId: "t-ra", workerId: "w0", order: 1 },
          "t-ru": { testId: "t-ru", workerId: "w0", order: 2 },
        },
      );
      assert.ok(merged.find((t) => t.id === "t-ra")?.functions.includes("server.mjs::writeOrder"));
      assert.equal(
        merged.find((t) => t.id === "t-ru")?.functions.includes("server.mjs::writeOrder") ?? false,
        false,
        "parsed SQLite trigger on orders->audit_log must not smear unrelated table",
      );
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("Defect 5: tracks exact MemberExpression properties on import * as namespace and falls back to '*' only on dynamic/escaping uses", async () => {
    const repoDir = makeTempDir("sfci-r2-d5-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    try {
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "state.mjs"),
        `
export const mapA = new Map();
export const mapB = new Map();
export function writeA(v) { mapA.set("k", v); }
export function readA() { return mapA.get("k") || "none"; }
export function readB() { return mapB.get("k") || "none"; }
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "dispatcher.mjs"),
        `
import * as stateNs from "./state.mjs";
export function nsWriteA() { stateNs.mapA.set("k", "v"); }
export function nsReadB() { return stateNs.mapB.get("k"); }
export function nsDispatch(r) {
  if (r === "wa") return stateNs.writeA("x");
  if (r === "ra") return stateNs.readA();
  return stateNs.readB();
}
export function nsDynamicRead(k) { return stateNs[k]; }
export function nsEscapeValues() { return Object.values(stateNs); }
export function nsEscapeSpread() { return { ...stateNs }; }
export function nsEscapeReturn() { return stateNs; }
export function nsEscapeArg(fn) { return fn(stateNs); }
export function nsEscapeAlias() { const s = stateNs; return s; }
export function nsStaticAlias() { const s = stateNs; return s.mapB.get("k"); }
`,
      );
      const rawFs = captureRawFs();
      const astMapper = createRepoPathMapper({ gitRoot: repoDir, rawFs });
      const astCache = createModuleAnalysisCache(astMapper, rawFs);
      const meta = astCache.getModuleAst("dispatcher.mjs");
      assert.ok(meta);

      assert.deepEqual([...(meta.mutatorStateKeys.get("nsWriteA") ?? [])], ["state.mjs::mapA"]);
      assert.deepEqual([...(meta.readerStateKeys.get("nsReadB") ?? [])], ["state.mjs::mapB"]);
      assert.equal(meta.readerStateKeys.get("nsDispatch")?.has("state.mjs::*") ?? false, false);
      assert.deepEqual([...(meta.readerStateKeys.get("nsStaticAlias") ?? [])], ["state.mjs::mapB"]);
      assert.ok(meta.readerStateKeys.get("nsDynamicRead")?.has("state.mjs::*"));
      assert.ok(meta.readerStateKeys.get("nsEscapeValues")?.has("state.mjs::*"));
      assert.ok(meta.readerStateKeys.get("nsEscapeSpread")?.has("state.mjs::*"));
      assert.ok(meta.readerStateKeys.get("nsEscapeReturn")?.has("state.mjs::*"));
      assert.ok(meta.readerStateKeys.get("nsEscapeArg")?.has("state.mjs::*"));
      assert.ok(meta.readerStateKeys.get("nsEscapeAlias")?.has("state.mjs::*"));

      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `
import * as http from "node:http";
import { nsDispatch } from "./dispatcher.mjs";
const server = http.createServer((req, res) => {
  if (req.url === "/wa") { nsDispatch("wa"); res.writeHead(200); res.end("ok"); return; }
  if (req.url === "/ra") { res.writeHead(200); res.end(String(nsDispatch("ra"))); return; }
  if (req.url === "/rb") { res.writeHead(200); res.end(String(nsDispatch("rb"))); return; }
  res.writeHead(404); res.end();
});
server.listen(0, "127.0.0.1", () => console.log("READY:" + server.address().port));
`,
      );
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir);
      try {
        for (const [tok, p] of [
          ["t-wa", "/wa"],
          ["t-ra", "/ra"],
          ["t-rb", "/rb"],
        ] as const) {
          assert.equal(
            (
              await httpRequest(srv.port, {
                path: p,
                headers: { "x-sfci-test-id": tok, "x-sfci-req-id": `r-${tok}` },
              })
            ).status,
            200,
          );
        }
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      assert.ok(reqs.find((s) => s.testToken === "t-ra")?.functions?.includes("state.mjs::writeA"));
      assert.equal(
        reqs.find((s) => s.testToken === "t-rb")?.functions?.includes("state.mjs::writeA") ?? false,
        false,
        "import * as state dispatcher must not smear writeA onto readB",
      );
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("Defect 6: matches Python secret-env direct-repo-caller parity so third-party PGPASSWORD probes do not taint secret-env while repo reads do", async () => {
    const repoDir = makeTempDir("sfci-r2-d6-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "pg", "lib"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules", "dotenv"), { recursive: true });
    try {
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "node_modules", "pg", "package.json"),
        JSON.stringify({ name: "pg", main: "lib/index.js" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "node_modules", "pg", "lib", "index.js"),
        `
const defaultPw = process.env.PGPASSWORD;
const defaultAuth = process.env.PGREQUIREAUTH;
const defaultTarget = process.env.PGTARGETSESSIONATTRS;
class Client {
  constructor() {
    this.password = process.env.PGPASSWORD || defaultPw;
    this.auth = process.env.PGREQUIREAUTH || defaultAuth;
    this.target = process.env.PGTARGETSESSIONATTRS || defaultTarget;
  }
}
module.exports = { Client };
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "node_modules", "dotenv", "package.json"),
        JSON.stringify({ name: "dotenv", main: "index.js" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "node_modules", "dotenv", "index.js"),
        `module.exports = { config() { process.env.DOTENV_API_SECRET = "from-dotenv"; } };\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `
import * as http from "node:http";
import pg from "pg";
import dotenv from "dotenv";

dotenv.config();
new pg.Client();

const server = http.createServer((req, res) => {
  if (req.url === "/pg-ctor") {
    new pg.Client();
    res.writeHead(200); res.end("ok"); return;
  }
  if (req.url === "/repo-secret") {
    const v = process.env.PGPASSWORD || "";
    res.writeHead(200); res.end(String(v.length)); return;
  }
  if (req.url === "/dotenv-secret") {
    const v = process.env.DOTENV_API_SECRET || "";
    res.writeHead(200); res.end(String(v.length)); return;
  }
  if (req.url === "/full-env") {
    res.writeHead(200); res.end(String(Object.keys(process.env).length)); return;
  }
  res.writeHead(404); res.end();
});
server.listen(0, "127.0.0.1", () => console.log("READY:" + server.address().port));
`,
      );

      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir, {
        PGPASSWORD: "ambient-pg-secret-value",
        PGREQUIREAUTH: "scram-sha-256",
        PGTARGETSESSIONATTRS: "read-write",
      });
      try {
        for (const [tok, p] of [
          ["t-pg", "/pg-ctor"],
          ["t-repo", "/repo-secret"],
          ["t-dotenv", "/dotenv-secret"],
          ["t-full", "/full-env"],
        ] as const) {
          assert.equal(
            (
              await httpRequest(srv.port, {
                path: p,
                headers: { "x-sfci-test-id": tok, "x-sfci-req-id": `r-${tok}` },
              })
            ).status,
            200,
          );
        }
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }

      const col = new NdjsonTraceCollector().load(collectorDir);
      const bootSpans = col.spans.filter((s) => s.kind === "server_boot");
      const reqSpans = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");

      for (const b of bootSpans) {
        assert.notEqual(
          b.unskippableReason,
          "secret-env",
          `third-party pg PGPASSWORD probe at boot must not taint secret-env: ${JSON.stringify(b)}`,
        );
      }
      const pgSpan = reqSpans.find((s) => s.testToken === "t-pg");
      assert.equal(pgSpan?.unskippable ?? false, false);
      const repoSpan = reqSpans.find((s) => s.testToken === "t-repo");
      assert.equal(repoSpan?.unskippable, true);
      assert.equal(repoSpan?.unskippableReason, "secret-env");
      const dotenvSpan = reqSpans.find((s) => s.testToken === "t-dotenv");
      assert.equal(dotenvSpan?.unskippable, true);
      assert.equal(dotenvSpan?.unskippableReason, "secret-env");
      const fullSpan = reqSpans.find((s) => s.testToken === "t-full");
      assert.equal(fullSpan?.unskippable, true);
      assert.equal(fullSpan?.unskippableReason, "full-env");
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });
});

// ============================================================================
// 6. Round 2 Review Blocking Findings (nested transactions, named iteration
//    callbacks, re-export and CJS require state keys)
// ============================================================================

describe("Round 2 review blocking findings", () => {
  it("Finding 1A: nested better-sqlite3 transaction rollback discards only inner resets", () => {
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

    // Inner transaction truncates inner_t, throws, and is caught by the outer
    // transaction, which truncates outer_t and commits. Only [["outer_t"]]
    // may be emitted: the rolled-back inner reset must be discarded.
    const inner = db.transaction(() => {
      db.exec("TRUNCATE TABLE inner_t");
      throw new Error("inner failure");
    });
    const outer = db.transaction(() => {
      try {
        inner();
      } catch {
        // Inner rollback must not discard resets buffered by the outer transaction.
      }
      db.exec("TRUNCATE TABLE outer_t");
    });
    outer();
    assert.deepEqual(
      events.filter((e) => e.op === "reset").map((e) => e.tables),
      [["outer_t"]],
      `inner rolled-back TRUNCATE must be discarded, outer committed TRUNCATE kept: ${JSON.stringify(events)}`,
    );

    // Inner rollback followed by outer rollback discards everything.
    events.length = 0;
    const inner2 = db.transaction(() => {
      db.exec("TRUNCATE TABLE inner_t");
      throw new Error("inner failure 2");
    });
    const outer2 = db.transaction(() => {
      try {
        inner2();
      } catch {
        // Swallow the inner failure, then fail the outer transaction.
      }
      db.exec("TRUNCATE TABLE outer_t");
      throw new Error("outer failure");
    });
    assert.throws(() => outer2(), /outer failure/);
    assert.deepEqual(
      events.filter((e) => e.op === "reset").map((e) => e.tables),
      [],
      `outer rollback must discard all buffered resets: ${JSON.stringify(events)}`,
    );
  });

  it("Finding 1B: nested postgres begin/savepoint with distinct handles shares the outer transaction buffer", async () => {
    clearDbCatalogCache();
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

    // Fake porsager/postgres where every begin/savepoint hands the callback a
    // distinct transaction handle object, mirroring the real driver.
    type FakeSqlHandle = {
      unsafe: (q: string) => Promise<unknown[]>;
      begin: (fn: (tx: FakeSqlHandle) => Promise<unknown>) => Promise<unknown>;
      savepoint: (name: string, fn: (tx: FakeSqlHandle) => Promise<unknown>) => Promise<unknown>;
    };
    const makeFakeSqlHandle = (): FakeSqlHandle &
      ((strings: TemplateStringsArray, ...vals: unknown[]) => Promise<unknown[]>) => {
      const tag = async (
        _strings: TemplateStringsArray,
        ..._vals: unknown[]
      ): Promise<unknown[]> => [];
      const handle = Object.assign(tag, {
        unsafe: async (_q: string): Promise<unknown[]> => [],
        begin: async (fn: (tx: FakeSqlHandle) => Promise<unknown>): Promise<unknown> =>
          fn(makeFakeSqlHandle()),
        savepoint: async (...args: unknown[]): Promise<unknown> => {
          const fn = args.find((a) => typeof a === "function") as (
            tx: FakeSqlHandle,
          ) => Promise<unknown>;
          return fn(makeFakeSqlHandle());
        },
      });
      return handle;
    };
    const fakeFactory = (_url?: string) => makeFakeSqlHandle();
    const wrappedPostgres = wrapPostgresExport(fakeFactory, sink) as typeof fakeFactory;
    const sql = wrappedPostgres("postgres://127.0.0.1:5432/nested_tx_db");

    // Inner begin truncates inner_t and resolves, then the outer begin throws
    // and rolls back. The inner commit must merge into the outer transaction
    // instead of flushing early, so no reset may be emitted.
    await assert.rejects(
      sql.begin(async (tx) => {
        await tx.begin(async (inner) => {
          await inner.unsafe("TRUNCATE TABLE inner_t");
        });
        throw new Error("outer failure");
      }),
      /outer failure/,
    );
    assert.deepEqual(
      events.filter((e) => e.op === "reset").map((e) => e.tables),
      [],
      `inner postgres begin commit must not flush before outer rollback: ${JSON.stringify(events)}`,
    );

    // Inner savepoint truncates inner_t and resolves, then the outer begin
    // throws and rolls back. Again nothing may be emitted.
    events.length = 0;
    await assert.rejects(
      sql.begin(async (tx) => {
        await tx.savepoint("sp1", async (sp) => {
          await sp.unsafe("TRUNCATE TABLE inner_t");
        });
        throw new Error("outer failure 2");
      }),
      /outer failure 2/,
    );
    assert.deepEqual(
      events.filter((e) => e.op === "reset").map((e) => e.tables),
      [],
      `inner postgres savepoint commit must not flush before outer rollback: ${JSON.stringify(events)}`,
    );

    // Inner begin throws and is caught by the outer transaction, which
    // truncates outer_t and commits. Only [["outer_t"]] may be emitted.
    events.length = 0;
    await sql.begin(async (tx) => {
      try {
        await tx.begin(async (inner) => {
          await inner.unsafe("TRUNCATE TABLE inner_t");
          throw new Error("inner failure");
        });
      } catch {
        // Inner rollback must discard only the inner buffered reset.
      }
      await tx.unsafe("TRUNCATE TABLE outer_t");
    });
    assert.deepEqual(
      events.filter((e) => e.op === "reset").map((e) => e.tables),
      [["outer_t"]],
      `inner postgres rollback must discard only inner resets: ${JSON.stringify(events)}`,
    );

    // Inner savepoint throws and is caught by the outer transaction, which
    // truncates outer_t and commits. Only [["outer_t"]] may be emitted.
    events.length = 0;
    await sql.begin(async (tx) => {
      try {
        await tx.savepoint("sp2", async (sp) => {
          await sp.unsafe("TRUNCATE TABLE inner_t");
          throw new Error("savepoint failure");
        });
      } catch {
        // Savepoint rollback must discard only the inner buffered reset.
      }
      await tx.unsafe("TRUNCATE TABLE outer_t");
    });
    assert.deepEqual(
      events.filter((e) => e.op === "reset").map((e) => e.tables),
      [["outer_t"]],
      `inner postgres savepoint rollback must discard only inner resets: ${JSON.stringify(events)}`,
    );
  });

  it("Finding 1C: bracket-quoted SQLite savepoint names parse and roll back", async () => {
    assert.equal(parseSql("SAVEPOINT [s]").txControl, "savepoint");
    assert.equal(parseSql("SAVEPOINT [s]").savepointName, "s");
    assert.equal(parseSql("ROLLBACK TO [s]").txControl, "rollback_to_savepoint");
    assert.equal(parseSql("ROLLBACK TO [s]").savepointName, "s");
    assert.equal(parseSql("ROLLBACK TO SAVEPOINT [My_Sp]").savepointName, "my_sp");
    assert.equal(parseSql("RELEASE [s]").txControl, "release_savepoint");
    assert.equal(parseSql("RELEASE [s]").savepointName, "s");
    assert.equal(parseSql("RELEASE SAVEPOINT [s]").savepointName, "s");

    clearDbCatalogCache();
    const events: Array<{ op: string; tables: string[] }> = [];
    let inIntrospection = false;
    const sink = {
      recordDbEvent: (_dbId: string, op: "read" | "write" | "reset", tables: string[]) => {
        events.push({ op, tables });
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
    class BracketPgClient {
      database: string;
      constructor(cfg: { database?: string } = {}) {
        this.database = cfg.database ?? "bracket_sp_db";
      }
      async connect(): Promise<void> {}
      async query(_sql: string): Promise<{ rows: Record<string, unknown>[] }> {
        return { rows: [] };
      }
    }
    const wrapped = wrapPgExport({ Client: BracketPgClient }, sink) as {
      Client: typeof BracketPgClient;
    };
    const client = new wrapped.Client({ database: "bracket_sp_db" });
    await client.connect();
    await client.query("BEGIN; SAVEPOINT [s]; TRUNCATE items; ROLLBACK TO [s]; COMMIT");
    assert.equal(
      events.filter((e) => e.op === "reset").length,
      0,
      `bracket-quoted savepoint rollback must discard TRUNCATE: ${JSON.stringify(events)}`,
    );
    events.length = 0;
    await client.query("BEGIN; SAVEPOINT [s]; TRUNCATE items; RELEASE [s]; COMMIT");
    assert.deepEqual(
      events.filter((e) => e.op === "reset").map((e) => e.tables),
      [["items"]],
      `bracket-quoted savepoint release must keep TRUNCATE until COMMIT: ${JSON.stringify(events)}`,
    );
  });

  it("Finding 2: named same-file and imported iteration callbacks record collection mutations", async () => {
    const astDir = makeTempDir("sfci-r2-f2-");
    const collectorDir = NodePath.join(astDir, ".collector");
    try {
      NodeFS.writeFileSync(
        NodePath.join(astDir, "helper.mjs"),
        `
export function markItem(it) { it.done = true; }
export function inspectItem(it) { return it.id; }
export function markAccItem(acc, item) { item.done = true; return acc; }
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "routes.mjs"),
        `
import { markItem, inspectItem, markAccItem } from "./helper.mjs";
import * as helpers from "./helper.mjs";

const items = [{ id: 1, done: false }];
const callbacks = {
  mark(it) { it.done = true; },
  inspect(it) { return it.id; },
};

function mark(it) { it.done = true; }
function inspectOnly(it) { return it.id; }
function markReduce(acc, item) { item.done = true; return acc; }
function processItems(list) { list.forEach(mark); }

export function viaForEachNamed() { items.forEach(mark); }
export function viaMapNamed() { items.map(mark); }
export function viaFilterNamed() { items.filter(mark); }
export function viaSomeNamed() { items.some(mark); }
export function viaEveryNamed() { items.every(mark); }
export function viaFindNamed() { items.find(mark); }
export function viaFindIndexNamed() { items.findIndex(mark); }
export function viaFlatMapNamed() { items.flatMap(mark); }
export function viaReduceNamed() { items.reduce(markReduce, null); }
export function viaReduceRightNamed() { items.reduceRight(markReduce, null); }
export function viaInlineReduce() {
  items.reduce((acc, item) => { item.done = true; return acc; }, null);
}
export function viaImportedNamed() { items.forEach(markItem); }
export function viaImportedNsNamed() { items.forEach(helpers.markItem); }
export function viaImportedReduce() { items.reduce(markAccItem, null); }
export function viaObjMethodNamed() { items.forEach(callbacks.mark); }
export function viaProcessNamed() { processItems(items); }
export function viaUnknownNamed() { items.forEach(externalCallback); }
export function readViaInspectNamed() { items.forEach(inspectOnly); return items.length; }
export function readViaImportedInspect() { items.forEach(inspectItem); return items.length; }
export function readViaObjInspect() { items.forEach(callbacks.inspect); return items.length; }
export function readItems() { return items[0].done; }
`,
      );

      const rawFs = captureRawFs();
      const astMapper = createRepoPathMapper({ gitRoot: astDir, rawFs });
      const astCache = createModuleAnalysisCache(astMapper, rawFs);
      const meta = astCache.getModuleAst("routes.mjs");
      assert.ok(meta);

      const mutatingRoutes = [
        "viaForEachNamed",
        "viaMapNamed",
        "viaFilterNamed",
        "viaSomeNamed",
        "viaEveryNamed",
        "viaFindNamed",
        "viaFindIndexNamed",
        "viaFlatMapNamed",
        "viaReduceNamed",
        "viaReduceRightNamed",
        "viaInlineReduce",
        "viaImportedNamed",
        "viaImportedNsNamed",
        "viaImportedReduce",
        "viaObjMethodNamed",
        "viaProcessNamed",
        "viaUnknownNamed",
      ];
      for (const fnName of mutatingRoutes) {
        assert.ok(
          meta.mutatorStateKeys.get(fnName)?.has("routes.mjs::items"),
          `${fnName} must record a mutation of routes.mjs::items through its iteration callback`,
        );
      }
      for (const fnName of ["readViaInspectNamed", "readViaImportedInspect", "readViaObjInspect"]) {
        assert.equal(
          meta.mutatorStateKeys.get(fnName)?.has("routes.mjs::items") ?? false,
          false,
          `${fnName} uses a proven read-only callback and must not record a mutation`,
        );
      }
      assert.ok(meta.readerStateKeys.get("readItems")?.has("routes.mjs::items"));

      // End-to-end propagation: a reader of the collection must inherit the
      // writer that mutates items through a named callback, and only that writer.
      NodeFS.writeFileSync(
        NodePath.join(astDir, "server.mjs"),
        `
import * as http from "node:http";
const items = [{ id: 1, done: false }];
function mark(it) { it.done = true; }
function writeViaNamed() { items.forEach(mark); }
function readItems() { return items[0].done; }
function unrelated() { return "ok"; }
const server = http.createServer((req, res) => {
  if (req.url === "/w") { writeViaNamed(); res.writeHead(200); res.end("ok"); return; }
  if (req.url === "/r") { res.writeHead(200); res.end(String(readItems())); return; }
  if (req.url === "/u") { res.writeHead(200); res.end(unrelated()); return; }
  res.writeHead(404); res.end();
});
server.listen(0, "127.0.0.1", () => console.log("READY:" + server.address().port));
`,
      );
      const srv = await startPreloadedServer(astDir, "server.mjs", collectorDir);
      try {
        for (const [tok, p] of [
          ["t-f2w", "/w"],
          ["t-f2r", "/r"],
          ["t-f2u", "/u"],
        ] as const) {
          assert.equal(
            (
              await httpRequest(srv.port, {
                path: p,
                headers: { "x-sfci-test-id": tok, "x-sfci-req-id": `r-${tok}` },
              })
            ).status,
            200,
          );
        }
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      assert.ok(
        reqs.find((s) => s.testToken === "t-f2r")?.functions?.includes("server.mjs::writeViaNamed"),
        "reader must inherit the named-callback writer",
      );
      assert.equal(
        reqs
          .find((s) => s.testToken === "t-f2u")
          ?.functions?.includes("server.mjs::writeViaNamed") ?? false,
        false,
        "unrelated route must not inherit the named-callback writer",
      );
    } finally {
      NodeFS.rmSync(astDir, { recursive: true, force: true });
    }
  });

  it("Finding 3: barrel re-exports and CJS whole-object require resolve to canonical state keys", () => {
    const astDir = makeTempDir("sfci-r2-f3-");
    try {
      NodeFS.writeFileSync(
        NodePath.join(astDir, "state.mjs"),
        `
export let count = 0;
export const items = [];
export function readDirect() { return count; }
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "reexport.mjs"),
        `
export * from "./state.mjs";
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "named-reexport.mjs"),
        `
export { count } from "./state.mjs";
export { count as total } from "./state.mjs";
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "cycle1.mjs"),
        `
export * from "./cycle2.mjs";
export { count } from "./state.mjs";
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "cycle2.mjs"),
        `
export * from "./cycle1.mjs";
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "writer.mjs"),
        `
import { count } from "./reexport.mjs";
import { count as total } from "./named-reexport.mjs";
import { count as directCount, items as directItems } from "./state.mjs";
import { count as cycleCount, items as cycleItems } from "./cycle1.mjs";

export function bumpViaWildcard() { count++; }
export function bumpViaNamedAlias() { total++; }
export function bumpDirect() { directCount++; }
export function bumpViaCycleNamed() { cycleCount++; }
export function pushViaCycleWildcard() { cycleItems.push(1); }
export function pushDirect() { directItems.push(1); }
export function readViaWildcard() { return count; }
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "reader.mjs"),
        `
import { count, items } from "./state.mjs";
export function readCount() { return count; }
export function readItems() { return items.length; }
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(astDir, "cjs-writer.cjs"),
        `
const state = require("./state.mjs");
const { items: cjsItems } = require("./state.mjs");
export function bumpViaRequire() { state.count++; }
export function pushViaRequireDestructure() { cjsItems.push(1); }
export function readViaRequire() { return state.count; }
`,
      );

      const rawFs = captureRawFs();
      const astMapper = createRepoPathMapper({ gitRoot: astDir, rawFs });
      const astCache = createModuleAnalysisCache(astMapper, rawFs);
      const writer = astCache.getModuleAst("writer.mjs");
      const reader = astCache.getModuleAst("reader.mjs");
      const cjsWriter = astCache.getModuleAst("cjs-writer.cjs");
      assert.ok(writer);
      assert.ok(reader);
      assert.ok(cjsWriter);

      // Barrel writers must canonicalize to the defining module binding so
      // they link with direct readers of state.mjs.
      for (const fnName of [
        "bumpViaWildcard",
        "bumpViaNamedAlias",
        "bumpDirect",
        "bumpViaCycleNamed",
      ]) {
        assert.ok(
          writer.mutatorStateKeys.get(fnName)?.has("state.mjs::count"),
          `${fnName} must canonicalize to state.mjs::count, got ${JSON.stringify([...(writer.mutatorStateKeys.get(fnName) ?? [])])}`,
        );
      }
      assert.ok(writer.mutatorStateKeys.get("pushDirect")?.has("state.mjs::items"));
      assert.ok(
        writer.readerStateKeys.get("readViaWildcard")?.has("state.mjs::count"),
        "wildcard barrel reader must canonicalize to state.mjs::count",
      );
      assert.ok(reader.readerStateKeys.get("readCount")?.has("state.mjs::count"));
      assert.ok(reader.readerStateKeys.get("readItems")?.has("state.mjs::items"));

      // Wildcard cycles must terminate with the unresolved barrel key rather than hang.
      assert.ok(
        writer.mutatorStateKeys.get("pushViaCycleWildcard")?.has("cycle1.mjs::items"),
        `cycle wildcard must fall back to cycle1.mjs::items, got ${JSON.stringify([...(writer.mutatorStateKeys.get("pushViaCycleWildcard") ?? [])])}`,
      );

      // Whole-object CJS require must resolve property accesses to the
      // defining module binding, matching ESM readers of the same property.
      assert.ok(
        cjsWriter.mutatorStateKeys.get("bumpViaRequire")?.has("state.mjs::count"),
        `CJS require writer must canonicalize to state.mjs::count, got ${JSON.stringify([...(cjsWriter.mutatorStateKeys.get("bumpViaRequire") ?? [])])}`,
      );
      assert.ok(
        cjsWriter.mutatorStateKeys.get("pushViaRequireDestructure")?.has("state.mjs::items"),
      );
      assert.ok(
        cjsWriter.readerStateKeys.get("readViaRequire")?.has("state.mjs::count"),
        "CJS require reader must canonicalize to state.mjs::count",
      );
    } finally {
      NodeFS.rmSync(astDir, { recursive: true, force: true });
    }
  });

  it("ignores node_modules full-env enumeration (e.g. express debug) and suppresses X-SFCI-Internal sourcemap fetches", async () => {
    const repoDir = makeTempDir("sfci-node-e2e-express-env-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(collectorDir, { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "node_modules/fake-debug"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "dist"), { recursive: true });

    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules/fake-debug/package.json"),
      JSON.stringify({ name: "fake-debug", main: "index.cjs" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "node_modules/fake-debug/index.cjs"),
      "const keys = Object.keys(process.env);\nmodule.exports = { envCount: keys.length };\n",
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "dist/app.js.map"),
      JSON.stringify({ version: 3, sources: [], names: [], mappings: "" }),
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "server.mjs"),
      `import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
const req = createRequire(import.meta.url);
const dbg = req("fake-debug");

export function handleClean() {
  return { envCount: dbg.envCount };
}
export function handleRepoFullEnv() {
  return { count: Object.keys(process.env).length };
}

const server = http.createServer((rq, res) => {
  const u = (rq.url || "/").split("?")[0];
  if (u === "/clean") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(handleClean()));
    return;
  }
  if (u === "/full-env") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(handleRepoFullEnv()));
    return;
  }
  if (u === "/app.js.map") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(fs.readFileSync(path.join(process.cwd(), "dist/app.js.map"), "utf-8"));
    return;
  }
  res.writeHead(404);
  res.end("nf");
});
server.listen(0, "127.0.0.1", () => {
  const addr = server.address();
  console.log("READY:" + addr.port);
});
`,
    );

    const internalNonce = "test-internal-nonce-0123456789abcdef";
    const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir, {
      SFCI_INTERNAL_NONCE: internalNonce,
    });
    try {
      const cleanRes = await httpRequest(srv.port, {
        path: "/clean",
        headers: { "X-SFCI-Test-Id": "tok-clean", "X-SFCI-Req-Id": "r-clean" },
      });
      assert.equal(cleanRes.status, 200);

      // Simulate sfci's internal .js.map fetch with authenticated per-run nonce
      const mapRes = await httpRequest(srv.port, {
        path: "/app.js.map",
        headers: { "X-SFCI-Internal": internalNonce },
      });
      assert.equal(mapRes.status, 200);
      assert.ok(mapRes.body.includes('"version":3'));

      // Direct repo Object.keys(process.env) MUST still taint full-env
      const fullRes = await httpRequest(srv.port, {
        path: "/full-env",
        headers: { "X-SFCI-Test-Id": "tok-full", "X-SFCI-Req-Id": "r-full" },
      });
      assert.equal(fullRes.status, 200);

      await httpRequest(srv.port, { path: "/__sfci_flush", method: "HEAD" });
      const col = new NdjsonTraceCollector().load(collectorDir);

      const boots = col.spans.filter((s) => s.kind === "server_boot");
      assert.ok(boots.length >= 1);
      for (const b of boots) {
        assert.equal(
          b.unskippable ?? false,
          false,
          `node_modules Object.keys(process.env) must not taint boot span: ${JSON.stringify(b)}`,
        );
      }

      const reqSpans = col.spans.filter((s) => s.kind === "server_request");
      // Internal .map fetch must NOT emit any tokenless server_request or record dist/app.js.map
      assert.equal(
        reqSpans.filter((s) => !s.testToken).length,
        0,
        `internal sourcemap fetch emitted tokenless server_request: ${JSON.stringify(reqSpans)}`,
      );
      for (const s of col.spans) {
        if ("assets" in s) {
          assert.equal(
            s.assets?.includes("dist/app.js.map") ?? false,
            false,
            `internal sourcemap fetch leaked dist/app.js.map into span: ${JSON.stringify(s)}`,
          );
        }
      }

      const cleanSpan = reqSpans.find((s) => s.testToken === "tok-clean");
      assert.ok(cleanSpan);
      assert.equal(cleanSpan.unskippable ?? false, false);
      assert.ok(cleanSpan.functions?.includes("server.mjs::handleClean"));

      const fullSpan = reqSpans.find((s) => s.testToken === "tok-full");
      assert.ok(fullSpan);
      assert.equal(fullSpan.unskippable, true);
      assert.equal(fullSpan.unskippableReason, "full-env");
    } finally {
      await srv.killAndWait("SIGKILL");
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("Group 2.2 & 2.4: does not falsely report module mutations on static http.createServer handlers or background-worker on fs.readFile callbacks under X-SFCI-Internal", async () => {
    const staticServerCode = `
import http from "http";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const STATIC_DIR = path.join(ROOT, "dist");
const FALLBACK = process.env.FALLBACK_FILE || "index.html";

http.createServer((req, res) => {
  const rel = req.url === "/" ? FALLBACK : req.url.slice(1);
  const full = path.join(STATIC_DIR, rel);
  fs.readFile(full, (err, buf) => {
    if (err) { res.writeHead(404); res.end("nf"); return; }
    res.writeHead(200);
    res.end(buf);
  });
}).listen(0);
`;
    const muts = findModuleMutators("server.mjs", staticServerCode);
    assert.equal(
      muts.size,
      0,
      `static http.createServer must have zero module mutators, got ${JSON.stringify([...muts.entries()].map(([k, v]) => [k, [...v]]))}`,
    );

    const repoDir = makeTempDir("sfci-g2-static-cb-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    try {
      NodeFS.mkdirSync(NodePath.join(repoDir, "dist"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(repoDir, "dist/a.html"), "<h1>A</h1>");
      NodeFS.writeFileSync(NodePath.join(repoDir, "dist/b.html"), "<h1>B</h1>");
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "dist/app.js.map"),
        JSON.stringify({ version: 3, sources: [], mappings: "A".repeat(150_000) }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `import http from "http";
import fs from "fs";
import path from "path";
const DIST_DIR = path.join(process.cwd(), "dist");
const srv = http.createServer((req, res) => {
  const u = (req.url || "/").split("?")[0];
  const target = u === "/b" ? "b.html" : u === "/app.js.map" ? "app.js.map" : "a.html";
  fs.readFile(path.join(DIST_DIR, target), (err, buf) => {
    if (err) { res.writeHead(404); res.end("nf"); return; }
    res.writeHead(200);
    res.end(buf);
  });
});
srv.listen(0, "127.0.0.1", () => console.log("READY:" + srv.address().port));
`,
      );

      const internalNonce = "test-internal-nonce-fedcba9876543210";
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir, {
        SFCI_INTERNAL_NONCE: internalNonce,
      });
      try {
        assert.equal(
          (
            await httpRequest(srv.port, {
              path: "/a",
              headers: { "X-SFCI-Test-Id": "t-a", "X-SFCI-Req-Id": "r-a" },
            })
          ).status,
          200,
        );
        await Promise.all([
          httpRequest(srv.port, {
            path: "/app.js.map",
            headers: { "X-SFCI-Internal": internalNonce },
          }),
          new Promise((r) => setTimeout(r, 1)).then(() =>
            httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" }),
          ),
        ]);
        assert.equal(
          (
            await httpRequest(srv.port, {
              path: "/b",
              headers: { "X-SFCI-Test-Id": "t-b", "X-SFCI-Req-Id": "r-b" },
            })
          ).status,
          200,
        );
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }

      const col = new NdjsonTraceCollector().load(collectorDir);
      const merged = mergeDistributedTraces(
        [makeBaseTestRecord("t-a", "a"), makeBaseTestRecord("t-b", "b")],
        col.spans,
        [
          { testToken: "t-a", reqId: "r-a", host: "127.0.0.1", port: srv.port, finished: true },
          { testToken: "t-b", reqId: "r-b", host: "127.0.0.1", port: srv.port, finished: true },
        ],
        {
          "t-a": { testId: "t-a", workerId: "w0", order: 0 },
          "t-b": { testId: "t-b", workerId: "w0", order: 1 },
        },
      );
      const ta = merged.find((t) => t.id === "t-a");
      const tb = merged.find((t) => t.id === "t-b");
      assert.ok(ta && tb);
      assert.equal(ta.unskippable, false, `ta unskippable: ${ta.unskippableReason}`);
      assert.equal(tb.unskippable, false, `tb unskippable: ${tb.unskippableReason}`);
      assert.deepEqual(ta.assets, ["dist/a.html"]);
      assert.deepEqual(tb.assets, ["dist/b.html"]);
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("Group 2.5: still taints subprocess when repo code directly spawns a child process (even esbuild)", async () => {
    const repoDir = makeTempDir("sfci-g2-subproc-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    try {
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `import http from "node:http";
import { spawnSync } from "node:child_process";
const srv = http.createServer((req, res) => {
  if (req.url === "/spawn") {
    spawnSync(process.execPath, ["-e", "process.exit(0)"]);
    res.writeHead(200);
    res.end("spawned");
    return;
  }
  res.writeHead(200);
  res.end("clean");
});
srv.listen(0, "127.0.0.1", () => console.log("READY:" + srv.address().port));
`,
      );
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir);
      try {
        assert.equal(
          (
            await httpRequest(srv.port, {
              path: "/clean",
              headers: { "X-SFCI-Test-Id": "t-clean", "X-SFCI-Req-Id": "r-clean" },
            })
          ).status,
          200,
        );
        assert.equal(
          (
            await httpRequest(srv.port, {
              path: "/spawn",
              headers: { "X-SFCI-Test-Id": "t-spawn", "X-SFCI-Req-Id": "r-spawn" },
            })
          ).status,
          200,
        );
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const cleanSpan = reqs.find((s) => s.testToken === "t-clean");
      const spawnSpan = reqs.find((s) => s.testToken === "t-spawn");
      assert.ok(cleanSpan && spawnSpan);
      assert.equal(cleanSpan.unskippable ?? false, false);
      assert.equal(spawnSpan.unskippable, true);
      assert.equal(spawnSpan.unskippableReason, "subprocess");
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("Finding 8: authenticates X-SFCI-Internal via per-run nonce on GET/HEAD only, strips header, and never suppresses concurrent background coverage", async () => {
    const repoDir = makeTempDir("sfci-f8-internal-auth-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    const nonce = "nonce-a1b2c3d4e5f6a1b2c3d4e5f6";
    try {
      NodeFS.writeFileSync(NodePath.join(repoDir, "secret-data.txt"), "hello\n");
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `import http from "node:http";
import fs from "node:fs";
import path from "node:path";

function bgWork() { return "bg-ran"; }

const srv = http.createServer((req, res) => {
  const u = (req.url || "/").split("?")[0];
  const sawHeader = Boolean(req.headers["x-sfci-internal"]) || req.rawHeaders.some((h) => h.toLowerCase() === "x-sfci-internal");
  if (u === "/slow-internal") {
    setTimeout(() => {
      fs.readFileSync(path.join(process.cwd(), "secret-data.txt"), "utf-8");
      res.writeHead(200);
      res.end(JSON.stringify({ sawHeader }));
    }, 60);
    return;
  }
  if (u === "/schedule-bg") {
    setTimeout(() => { bgWork(); }, 25);
    res.writeHead(200);
    res.end("scheduled");
    return;
  }
  fs.readFileSync(path.join(process.cwd(), "secret-data.txt"), "utf-8");
  res.writeHead(200);
  res.end(JSON.stringify({ sawHeader, method: req.method }));
});
srv.listen(0, "127.0.0.1", () => console.log("READY:" + srv.address().port));
`,
      );
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir, {
        SFCI_INTERNAL_NONCE: nonce,
      });
      try {
        // 1. Unauthenticated X-SFCI-Internal: 1 MUST NOT be suppressed
        const unauth = await httpRequest(srv.port, {
          path: "/unauth",
          headers: { "X-SFCI-Internal": "1", "X-SFCI-Test-Id": "t-unauth", "X-SFCI-Req-Id": "r-1" },
        });
        assert.equal(unauth.status, 200);
        assert.equal(JSON.parse(unauth.body).sawHeader, false);

        // 2. Authenticated nonce on POST MUST NOT be suppressed
        const postAuth = await httpRequest(srv.port, {
          method: "POST",
          path: "/post-auth",
          headers: {
            "X-SFCI-Internal": nonce,
            "X-SFCI-Test-Id": "t-post",
            "X-SFCI-Req-Id": "r-2",
          },
        });
        assert.equal(postAuth.status, 200);
        assert.equal(JSON.parse(postAuth.body).sawHeader, false);

        // 3. Schedule a real background timer, then fire an authenticated slow GET internal request
        //    so the background timer fires WHILE the internal request is in flight!
        await httpRequest(srv.port, {
          path: "/schedule-bg",
          headers: { "X-SFCI-Test-Id": "t-sched", "X-SFCI-Req-Id": "r-3" },
        });
        const slowRes = await httpRequest(srv.port, {
          path: "/slow-internal",
          headers: { "X-SFCI-Internal": nonce },
        });
        assert.equal(slowRes.status, 200);
        assert.equal(JSON.parse(slowRes.body).sawHeader, false);

        await new Promise((r) => setTimeout(r, 40));
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }

      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqSpans = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const unauthSpan = reqSpans.find((s) => s.testToken === "t-unauth");
      assert.ok(unauthSpan, "unauthenticated X-SFCI-Internal: 1 must emit server_request");
      assert.ok(unauthSpan.assets?.includes("secret-data.txt"));

      const postSpan = reqSpans.find((s) => s.testToken === "t-post");
      assert.ok(postSpan, "POST with X-SFCI-Internal nonce must emit server_request");
      assert.ok(postSpan.assets?.includes("secret-data.txt"));

      const bgFrames = col.spans.filter((s) => s.kind === "background_frame" && s.hasRepoCode);
      assert.ok(
        bgFrames.length >= 1,
        `concurrent background timer during in-flight internal request must NOT be suppressed: ${JSON.stringify(col.spans)}`,
      );
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("Finding 10: taints repo-initiated esbuild.build() inside a route handler as subprocess", async () => {
    const repoDir = makeTempDir("sfci-f10-esbuild-route-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    const sfciNodeModules = NodePath.resolve(
      NodePath.dirname(NodeURL.fileURLToPath(import.meta.url)),
      "../../../node_modules",
    );
    try {
      NodeFS.symlinkSync(sfciNodeModules, NodePath.join(repoDir, "node_modules"), "dir");
      NodeFS.mkdirSync(NodePath.join(repoDir, "lib"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(repoDir, "lib/widget.ts"), "export const W = 1;\n");
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `import http from "node:http";
import * as esbuild from "esbuild";

const srv = http.createServer(async (req, res) => {
  if (req.url === "/build") {
    const out = await esbuild.build({
      entryPoints: ["lib/widget.ts"],
      bundle: true,
      write: false,
    });
    res.writeHead(200);
    res.end(out.outputFiles[0].text);
    return;
  }
  res.writeHead(200);
  res.end("ok");
});
srv.listen(0, "127.0.0.1", () => console.log("READY:" + srv.address().port));
`,
      );
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir);
      try {
        const okRes = await httpRequest(srv.port, {
          path: "/ok",
          headers: { "X-SFCI-Test-Id": "t-ok", "X-SFCI-Req-Id": "r-ok" },
        });
        assert.equal(okRes.status, 200);
        const buildRes = await httpRequest(srv.port, {
          path: "/build",
          headers: { "X-SFCI-Test-Id": "t-build", "X-SFCI-Req-Id": "r-build" },
        });
        assert.equal(buildRes.status, 200);
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const buildSpan = reqs.find((s) => s.testToken === "t-build");
      assert.ok(buildSpan);
      assert.equal(
        buildSpan.unskippable,
        true,
        `repo esbuild.build() must taint as subprocess: ${JSON.stringify(buildSpan)}`,
      );
      assert.equal(buildSpan.unskippableReason, "subprocess");
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("Finding 11: tracks mutable RegExp, pathToFileURL, http.globalAgent, node:process env, crypto.randomFillSync, and aliased fs.readSync", () => {
    const cases: Array<[string, string]> = [
      [
        "regexp-literal",
        `const RE = /x/g;
import { useRe } from "./helper.mjs";
export function run() { useRe(RE); }
`,
      ],
      [
        "pathToFileURL",
        `import { pathToFileURL } from "node:url";
import { tweak } from "./helper.mjs";
const U = pathToFileURL("/tmp/x");
export function run() { tweak(U); }
`,
      ],
      [
        "http-globalAgent",
        `import http from "node:http";
export function run() { http.globalAgent.maxSockets = 4; }
`,
      ],
      [
        "http-globalAgent-alias",
        `import http from "node:http";
const agent = http.globalAgent;
export function run() { agent.maxSockets = 4; }
`,
      ],
      [
        "node-process-env",
        `import proc from "node:process";
export function run() { proc.env.MY_FLAG = "1"; }
`,
      ],
      [
        "crypto-randomFillSync",
        `import crypto from "node:crypto";
const buf = Buffer.alloc(8);
export function run() { crypto.randomFillSync(buf); }
`,
      ],
      [
        "crypto-randomFillSync-bare",
        `import crypto from "crypto";
const buf = Buffer.alloc(8);
export function run() { crypto.randomFillSync(buf); }
`,
      ],
      [
        "fs-readSync-aliased",
        `import { readSync as myRead } from "node:fs";
const buf = Buffer.alloc(8);
export function run(fd) { myRead(fd, buf, 0, 8, 0); }
`,
      ],
    ];
    for (const [label, code] of cases) {
      const muts = findModuleMutators(`${label}.mjs`, code);
      assert.ok(
        muts.has("run"),
        `${label}: expected run() to be detected as mutator, got ${JSON.stringify([...muts.entries()].map(([k, v]) => [k, [...v]]))}`,
      );
    }
  });

  it("Finding 12: records direct repo reads of NODE_OPTIONS and NODE_CLUSTER_SCHED_POLICY and keeps them in SecretEnvProvenance ambient checks", async () => {
    const prov = new SecretEnvProvenance({
      NODE_OPTIONS: "--max-old-space-size=4096",
      NODE_CLUSTER_SCHED_POLICY: "rr",
    });
    prov.recordWrite("MY_API_SECRET", "prefix --max-old-space-size=4096 suffix", true);
    assert.equal(
      prov.classifySecretRead(
        "MY_API_SECRET",
        "prefix --max-old-space-size=4096 suffix",
        "",
        new Set(),
      ),
      "unskippable",
      "NODE_OPTIONS ambient value must stay in synthesized-secret provenance check",
    );

    const repoDir = makeTempDir("sfci-f12-node-env-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    try {
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `import http from "node:http";
const srv = http.createServer((req, res) => {
  if (req.url === "/read-node-env") {
    const a = process.env.NODE_OPTIONS || "";
    const b = process.env.NODE_CLUSTER_SCHED_POLICY || "";
    res.writeHead(200);
    res.end(a + ":" + b);
    return;
  }
  res.writeHead(200);
  res.end("ok");
});
srv.listen(0, "127.0.0.1", () => console.log("READY:" + srv.address().port));
`,
      );
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir, {
        NODE_CLUSTER_SCHED_POLICY: "rr",
      });
      try {
        await httpRequest(srv.port, {
          path: "/read-node-env",
          headers: { "X-SFCI-Test-Id": "t-env", "X-SFCI-Req-Id": "r-env" },
        });
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const envSpan = reqs.find((s) => s.testToken === "t-env");
      assert.ok(envSpan);
      assert.ok(
        envSpan.envKeys?.includes("NODE_OPTIONS"),
        `expected NODE_OPTIONS in envKeys, got ${JSON.stringify(envSpan.envKeys)}`,
      );
      assert.ok(
        envSpan.envKeys?.includes("NODE_CLUSTER_SCHED_POLICY"),
        `expected NODE_CLUSTER_SCHED_POLICY in envKeys, got ${JSON.stringify(envSpan.envKeys)}`,
      );
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("recordStat omits parent dirReads for existing regular files while preserving missing-file and directory probes", async () => {
    const repoDir = makeTempDir("sfci-stat-dir-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(NodePath.join(repoDir, "dist/assets"), { recursive: true });
    NodeFS.writeFileSync(NodePath.join(repoDir, "dist/assets/beta.css"), "body{}", "utf-8");
    NodeFS.mkdirSync(NodePath.join(repoDir, "data/sub"), { recursive: true });
    try {
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
const srv = http.createServer((req, res) => {
  if (req.url === "/existing") {
    res.writeHead(200);
    res.end(String(fs.existsSync(path.resolve("dist/assets/beta.css")) && fs.statSync(path.resolve("dist/assets/beta.css")).isFile()));
    return;
  }
  if (req.url === "/missing") {
    res.writeHead(200);
    res.end(String(fs.existsSync(path.resolve("data/absent.flag"))));
    return;
  }
  if (req.url === "/dir") {
    res.writeHead(200);
    res.end(String(fs.statSync(path.resolve("data/sub")).isDirectory()));
    return;
  }
  res.writeHead(200);
  res.end("ok");
});
srv.listen(0, "127.0.0.1", () => console.log("READY:" + srv.address().port));
`,
      );
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir);
      try {
        await httpRequest(srv.port, {
          path: "/existing",
          headers: { "X-SFCI-Test-Id": "t-existing", "X-SFCI-Req-Id": "r-existing" },
        });
        await httpRequest(srv.port, {
          path: "/missing",
          headers: { "X-SFCI-Test-Id": "t-missing", "X-SFCI-Req-Id": "r-missing" },
        });
        await httpRequest(srv.port, {
          path: "/dir",
          headers: { "X-SFCI-Test-Id": "t-dir", "X-SFCI-Req-Id": "r-dir" },
        });
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const existingSpan = reqs.find((s) => s.testToken === "t-existing");
      const missingSpan = reqs.find((s) => s.testToken === "t-missing");
      const dirSpan = reqs.find((s) => s.testToken === "t-dir");
      assert.ok(existingSpan);
      assert.ok(existingSpan.assets?.includes("dist/assets/beta.css"));
      assert.equal(
        existingSpan.dirReads?.includes("dist/assets") ?? false,
        false,
        `existing regular file stat should not add parent dirReads, got ${JSON.stringify(existingSpan.dirReads)}`,
      );
      assert.ok(missingSpan);
      assert.ok(missingSpan.dirReads?.includes("data"));
      assert.ok(dirSpan);
      assert.ok(dirSpan.dirReads?.includes("data"));
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("recordStat records direct repo statSync/existsSync/accessSync on .mjs/.ts while ignoring module imports", async () => {
    const repoDir = makeTempDir("sfci-stat-js-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(NodePath.join(repoDir, "plugins"), { recursive: true });
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "plugins/sz.mjs"),
      "export const pluginTag = 'v1';\n",
      "utf-8",
    );
    NodeFS.writeFileSync(
      NodePath.join(repoDir, "plugins/helper.ts"),
      "export const helperTag = 'h1';\n",
      "utf-8",
    );
    try {
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "server.mjs"),
        `
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import util from "node:util";
const statAsync = util.promisify(fs.stat);
const srv = http.createServer(async (req, res) => {
  if (req.url === "/stat-mjs") {
    const st = fs.statSync(path.resolve("plugins/sz.mjs"));
    res.writeHead(200);
    res.end(String(st.size));
    return;
  }
  if (req.url === "/stat-promisify") {
    const st = await statAsync(path.resolve("plugins/sz.mjs"));
    res.writeHead(200);
    res.end(String(st.size));
    return;
  }
  if (req.url === "/exists-ts") {
    res.writeHead(200);
    res.end(String(fs.existsSync(path.resolve("plugins/helper.ts"))));
    return;
  }
  if (req.url === "/access-mjs") {
    fs.accessSync(path.resolve("plugins/sz.mjs"));
    res.writeHead(200);
    res.end("ok");
    return;
  }
  if (req.url === "/import-only") {
    const mod = await import("./plugins/sz.mjs");
    res.writeHead(200);
    res.end(mod.pluginTag);
    return;
  }
  res.writeHead(200);
  res.end("ok");
});
srv.listen(0, "127.0.0.1", () => console.log("READY:" + srv.address().port));
`,
      );
      const srv = await startPreloadedServer(repoDir, "server.mjs", collectorDir);
      try {
        for (const [ep, tid] of [
          ["/stat-mjs", "t-stat-mjs"],
          ["/stat-promisify", "t-stat-promisify"],
          ["/exists-ts", "t-exists-ts"],
          ["/access-mjs", "t-access-mjs"],
          ["/import-only", "t-import-only"],
        ] as const) {
          await httpRequest(srv.port, {
            path: ep,
            headers: { "X-SFCI-Test-Id": tid, "X-SFCI-Req-Id": `r-${tid}` },
          });
        }
        await httpRequest(srv.port, { method: "HEAD", path: "/__sfci_flush" });
      } finally {
        await srv.killAndWait("SIGKILL");
      }
      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const statMjs = reqs.find((s) => s.testToken === "t-stat-mjs");
      const statPromisify = reqs.find((s) => s.testToken === "t-stat-promisify");
      const existsTs = reqs.find((s) => s.testToken === "t-exists-ts");
      const accessMjs = reqs.find((s) => s.testToken === "t-access-mjs");
      const importOnly = reqs.find((s) => s.testToken === "t-import-only");
      assert.ok(
        statMjs?.assets?.includes("plugins/sz.mjs"),
        `statMjs=${JSON.stringify(statMjs?.assets)}`,
      );
      assert.ok(
        statPromisify?.assets?.includes("plugins/sz.mjs"),
        `statPromisify=${JSON.stringify(statPromisify?.assets)}`,
      );
      assert.ok(
        existsTs?.assets?.includes("plugins/helper.ts"),
        `existsTs=${JSON.stringify(existsTs?.assets)}`,
      );
      assert.ok(
        accessMjs?.assets?.includes("plugins/sz.mjs"),
        `accessMjs=${JSON.stringify(accessMjs?.assets)}`,
      );
      assert.equal(
        importOnly?.assets?.includes("plugins/sz.mjs") ?? false,
        false,
        `dynamic import should not record JS/TS asset edge via stat, got ${JSON.stringify(importOnly?.assets)}`,
      );
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("skips V8 coverage drains on static servers with zero repo scripts and activates automatically when a repo script loads later", async () => {
    const repoDir = makeTempDir("sfci-static-skip-repo-");
    const extDir = makeTempDir("sfci-static-skip-ext-");
    const collectorDir = NodePath.join(repoDir, ".collector");
    NodeFS.mkdirSync(collectorDir, { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "public"), { recursive: true });
    NodeFS.mkdirSync(NodePath.join(repoDir, "plugins"), { recursive: true });
    try {
      NodeFS.writeFileSync(NodePath.join(repoDir, "public/hello.txt"), "hello-static\n");
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "plugins/lazy-handler.mjs"),
        "export function computeAnswer() { return 'answer-42'; }\n",
      );

      // Spy preload installed BEFORE node-server-preload.ts to count real Profiler.takePreciseCoverage calls.
      const spyPreloadPath = NodePath.join(extDir, "inspector-spy.mjs");
      NodeFS.writeFileSync(
        spyPreloadPath,
        `import inspector from "node:inspector";
globalThis.__sfciTestTakeCoverageCalls = 0;
const origPost = inspector.Session.prototype.post;
inspector.Session.prototype.post = function patchedPost(method, ...rest) {
  if (method === "Profiler.takePreciseCoverage") {
    globalThis.__sfciTestTakeCoverageCalls += 1;
  }
  return origPost.call(this, method, ...rest);
};
`,
      );

      // Server script lives OUTSIDE the repo (mimicking node_modules/vite preview):
      // before /load-repo, zero repo scripts are compiled so V8 coverage drains must stay 0;
      // after /load-repo dynamically imports a repo script, V8 drain activates automatically.
      const extServerPath = NodePath.join(extDir, "static-server.mjs");
      NodeFS.writeFileSync(
        extServerPath,
        `import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";

const REPO = process.env.TARGET_REPO;
let lazyMod = null;
const srv = http.createServer(async (req, res) => {
  const url = (req.url || "/").split("?")[0];
  if (url === "/static") {
    const body = fs.readFileSync(path.join(REPO, "public/hello.txt"), "utf-8");
    res.writeHead(200);
    res.end(body);
    return;
  }
  if (url === "/drain-count") {
    res.writeHead(200);
    res.end(String(globalThis.__sfciTestTakeCoverageCalls ?? -1));
    return;
  }
  if (url === "/load-repo") {
    if (!lazyMod) {
      lazyMod = await import(pathToFileURL(path.join(REPO, "plugins/lazy-handler.mjs")).href);
    }
    res.writeHead(200);
    res.end(lazyMod.computeAnswer());
    return;
  }
  res.writeHead(404);
  res.end("not found");
});
srv.listen(0, "127.0.0.1", () => console.log("READY:" + srv.address().port));
`,
      );

      const existingNodeOpts = process.env["NODE_OPTIONS"] ?? "";
      const spyFlag = `--import ${NodeURL.pathToFileURL(spyPreloadPath).href}`;
      const importFlag = `--import ${NodeURL.pathToFileURL(PRELOAD_PATH).href}`;
      const nodeOptions = existingNodeOpts
        ? `${existingNodeOpts} ${spyFlag} ${importFlag}`
        : `${spyFlag} ${importFlag}`;
      const proc = spawn(process.execPath, [extServerPath], {
        cwd: repoDir,
        env: {
          ...process.env,
          TARGET_REPO: repoDir,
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
          reject(new Error(`Static server failed to start:\n${stderrBuf}`));
        }, 10_000);
        proc.stdout?.on("data", (d: Buffer) => {
          stdoutBuf += d.toString("utf-8");
          const m = /READY:(\d+)/.exec(stdoutBuf);
          if (m?.[1]) {
            clearTimeout(timer);
            resolve(Number(m[1]));
          }
        });
      });

      try {
        // 1. Static requests before any repo script compiles: must trace HTTP + fs IO with 0 V8 drains
        for (let i = 0; i < 3; i++) {
          const rStatic = await httpRequest(port, {
            path: "/static",
            headers: { "X-SFCI-Test-Id": "t-static", "X-SFCI-Req-Id": `r-static-${i}` },
          });
          assert.equal(rStatic.status, 200);
          assert.equal(rStatic.body.trim(), "hello-static");
        }
        const beforeCount = await httpRequest(port, { path: "/drain-count" });
        assert.equal(
          Number(beforeCount.body),
          0,
          `expected 0 Profiler.takePreciseCoverage calls before any repo script compiled, got ${beforeCount.body}`,
        );

        // 2. Dynamic import of repo script activates V8 drain automatically
        const rRepo = await httpRequest(port, {
          path: "/load-repo",
          headers: { "X-SFCI-Test-Id": "t-repo", "X-SFCI-Req-Id": "r-repo" },
        });
        assert.equal(rRepo.status, 200);
        assert.equal(rRepo.body, "answer-42");

        await httpRequest(port, { method: "HEAD", path: "/__sfci_flush" });
        const afterCount = await httpRequest(port, { path: "/drain-count" });
        assert.ok(
          Number(afterCount.body) > 0,
          `expected >0 Profiler.takePreciseCoverage calls after repo script compiled, got ${afterCount.body}`,
        );
      } finally {
        const exitPromise = new Promise<void>((res) => proc.once("exit", () => res()));
        proc.kill("SIGKILL");
        await exitPromise;
      }

      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const staticSpan = reqs.find((s) => s.testToken === "t-static");
      const repoSpan = reqs.find((s) => s.testToken === "t-repo");
      assert.ok(staticSpan, "static request span must be recorded");
      assert.ok(
        staticSpan.assets?.includes("public/hello.txt"),
        `static span must record public/hello.txt IO, got ${JSON.stringify(staticSpan.assets)}`,
      );
      assert.equal(staticSpan.modules?.length ?? 0, 0);

      assert.ok(repoSpan, "repo request span must be recorded");
      assert.ok(
        repoSpan.modules?.includes("plugins/lazy-handler.mjs"),
        `repo span must activate V8 drain and record plugins/lazy-handler.mjs, got ${JSON.stringify(repoSpan.modules)}`,
      );
      assert.ok(
        repoSpan.functions?.includes("plugins/lazy-handler.mjs::computeAnswer"),
        `repo span must attribute computeAnswer, got ${JSON.stringify(repoSpan.functions)}`,
      );
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
      NodeFS.rmSync(extDir, { recursive: true, force: true });
    }
  });

  it("marks prematurely destroyed HTTP/1 and HTTP/2 responses completed:false and fails open while clean responses stay completed:true", async () => {
    const repoDir = makeTempDir("sfci-premature-close-");
    const collectorDir = NodePath.join(repoDir, "collector");
    NodeFS.mkdirSync(collectorDir, { recursive: true });
    try {
      // HTTP/1 server with clean /ok and prematurely destroyed /partial
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "h1-server.mjs"),
        `import http from "node:http";
const srv = http.createServer((req, res) => {
  if (req.url === "/ok") {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("complete");
    return;
  }
  if (req.url === "/partial") {
    res.writeHead(200, { "content-length": "1000" });
    res.write("x");
    res.destroy();
    return;
  }
  res.writeHead(404);
  res.end("nope");
});
srv.listen(0, "127.0.0.1", () => {
  console.log("READY:" + srv.address().port);
});
`,
      );
      // HTTP/2 server with clean /ok, destroyed /partial, and reset /rst
      NodeFS.writeFileSync(
        NodePath.join(repoDir, "h2-server.mjs"),
        `import http2 from "node:http2";
const srv = http2.createServer();
srv.on("stream", (stream, headers) => {
  stream.on("error", Function.prototype);
  const p = headers[":path"];
  if (p === "/ok") {
    stream.respond({ ":status": 200 });
    stream.end("ok");
    return;
  }
  if (p === "/partial") {
    stream.respond({ ":status": 200, "content-length": "1000" });
    stream.write("x");
    stream.destroy();
    return;
  }
  if (p === "/rst") {
    stream.respond({ ":status": 200 });
    stream.close(http2.constants.NGHTTP2_INTERNAL_ERROR);
    return;
  }
  stream.respond({ ":status": 404 });
  stream.end();
});
srv.listen(0, "127.0.0.1", () => {
  console.log("READY:" + srv.address().port);
});
`,
      );

      const h1 = await startPreloadedServer(repoDir, "h1-server.mjs", collectorDir);
      const h2 = await startPreloadedServer(repoDir, "h2-server.mjs", collectorDir);
      try {
        const ok1 = await httpRequest(h1.port, {
          path: "/ok",
          headers: { "X-SFCI-Test-Id": "t-h1-ok", "X-SFCI-Req-Id": "r-h1-ok" },
        });
        assert.equal(ok1.status, 200);
        await new Promise<void>((resolve) => {
          const req = NodeHttp.request(
            {
              host: "127.0.0.1",
              port: h1.port,
              path: "/partial",
              headers: { "X-SFCI-Test-Id": "t-h1-partial", "X-SFCI-Req-Id": "r-h1-partial" },
            },
            (res) => {
              res.resume();
              res.once("close", () => resolve());
              res.once("error", () => resolve());
            },
          );
          req.once("error", () => resolve());
          req.end();
        });
        await httpRequest(h1.port, { method: "HEAD", path: "/__sfci_flush" });

        const client2 = NodeHttp2.connect(`http://127.0.0.1:${h2.port}`);
        try {
          for (const [path, tok, rid] of [
            ["/ok", "t-h2-ok", "r-h2-ok"],
            ["/partial", "t-h2-partial", "r-h2-partial"],
            ["/rst", "t-h2-rst", "r-h2-rst"],
          ] as const) {
            await new Promise<void>((resolve) => {
              const s = client2.request({
                ":path": path,
                "x-sfci-test-id": tok,
                "x-sfci-req-id": rid,
              });
              s.on("data", () => {});
              s.once("close", () => resolve());
              s.once("error", () => resolve());
              s.end();
            });
          }
          await new Promise<void>((resolve) => {
            const s = client2.request({ ":method": "HEAD", ":path": "/__sfci_flush" });
            s.once("close", () => resolve());
            s.once("error", () => resolve());
            s.end();
          });
        } finally {
          client2.close();
        }
      } finally {
        await h1.killAndWait("SIGKILL");
        await h2.killAndWait("SIGKILL");
      }

      const col = new NdjsonTraceCollector().load(collectorDir);
      const reqs = col.spans.filter((s): s is ServerRequestSpan => s.kind === "server_request");
      const byReq = new Map(reqs.map((s) => [s.reqId, s]));
      assert.equal(
        byReq.get("r-h1-ok")?.completed,
        true,
        "clean HTTP/1 response must be completed:true",
      );
      assert.equal(
        byReq.get("r-h1-partial")?.completed,
        false,
        "destroyed partial HTTP/1 response must be completed:false",
      );
      assert.equal(
        byReq.get("r-h2-ok")?.completed,
        true,
        "clean HTTP/2 response must be completed:true",
      );
      assert.equal(
        byReq.get("r-h2-partial")?.completed,
        false,
        "destroyed partial HTTP/2 stream must be completed:false",
      );
      assert.equal(
        byReq.get("r-h2-rst")?.completed,
        false,
        "RST_STREAM HTTP/2 response must be completed:false",
      );

      // Verify mergeDistributedTraces fails open for partial HTTP/1 & HTTP/2 while keeping clean ok skippable
      const tests = [
        makeBaseTestRecord("h1-ok", "h1-ok"),
        makeBaseTestRecord("h1-partial", "h1-partial"),
        makeBaseTestRecord("h2-ok", "h2-ok"),
        makeBaseTestRecord("h2-partial", "h2-partial"),
        makeBaseTestRecord("h2-rst", "h2-rst"),
      ];
      const clientReqs: ClientRequestRecord[] = [
        {
          testToken: "t-h1-ok",
          reqId: "r-h1-ok",
          host: "127.0.0.1",
          port: h1.port,
          finished: false,
        },
        {
          testToken: "t-h1-partial",
          reqId: "r-h1-partial",
          host: "127.0.0.1",
          port: h1.port,
          finished: false,
        },
        {
          testToken: "t-h2-ok",
          reqId: "r-h2-ok",
          host: "127.0.0.1",
          port: h2.port,
          finished: false,
        },
        {
          testToken: "t-h2-partial",
          reqId: "r-h2-partial",
          host: "127.0.0.1",
          port: h2.port,
          finished: false,
        },
        {
          testToken: "t-h2-rst",
          reqId: "r-h2-rst",
          host: "127.0.0.1",
          port: h2.port,
          finished: false,
        },
      ];
      const merged = mergeDistributedTraces(tests, col.spans, clientReqs, {
        "t-h1-ok": "h1-ok",
        "t-h1-partial": "h1-partial",
        "t-h2-ok": "h2-ok",
        "t-h2-partial": "h2-partial",
        "t-h2-rst": "h2-rst",
      });
      const byId = new Map(merged.map((t) => [t.id, t]));
      assert.equal(byId.get("h1-ok")?.unskippable, false);
      assert.equal(byId.get("h2-ok")?.unskippable, false);
      assert.equal(byId.get("h1-partial")?.unskippable, true);
      assert.equal(byId.get("h1-partial")?.unskippableReason, "incomplete-server-trace");
      assert.equal(byId.get("h2-partial")?.unskippable, true);
      assert.equal(byId.get("h2-partial")?.unskippableReason, "incomplete-server-trace");
      assert.equal(byId.get("h2-rst")?.unskippable, true);
      assert.equal(byId.get("h2-rst")?.unskippableReason, "incomplete-server-trace");
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it("isNonServerCliProcess never skips repo paths like apps/npm/dist/server.js while skipping package managers in node_modules or global dirs", () => {
    const repoDir = makeTempDir("sfci-cli-skip-");
    try {
      const env = { SFCI_GIT_ROOT: repoDir };
      // Repo paths must NEVER be skipped, even if named npm/dist/ or yarn/bin/ or pnpm.mjs
      assert.equal(
        isNonServerCliProcess(["node", NodePath.join(repoDir, "apps/npm/dist/server.js")], env),
        false,
      );
      assert.equal(
        isNonServerCliProcess(["node", NodePath.join(repoDir, "apps/yarn/bin/server.js")], env),
        false,
      );
      assert.equal(
        isNonServerCliProcess(["node", NodePath.join(repoDir, "tools/pnpm.mjs")], env),
        false,
      );
      assert.equal(
        isNonServerCliProcess(["node", "/tmp/external-app/npm/dist/server.js"], env),
        false,
      );
      // Package managers & build CLIs inside node_modules or global manager dirs MUST be skipped
      assert.equal(
        isNonServerCliProcess(
          ["node", NodePath.join(repoDir, "node_modules/npm/dist/cli.js")],
          env,
        ),
        true,
      );
      assert.equal(
        isNonServerCliProcess(["node", "/usr/lib/node_modules/npm/bin/npm-cli.js"], env),
        true,
      );
      assert.equal(isNonServerCliProcess(["node", "/home/user/.local/share/pnpm/pnpm"], env), true);
      assert.equal(
        isNonServerCliProcess(
          ["node", NodePath.join(repoDir, "node_modules/typescript/bin/tsc")],
          env,
        ),
        true,
      );
      assert.equal(
        isNonServerCliProcess(
          ["node", NodePath.join(repoDir, "node_modules/vite/bin/vite.js"), "build"],
          env,
        ),
        true,
      );
      assert.equal(
        isNonServerCliProcess(
          ["node", NodePath.join(repoDir, "node_modules/vite/bin/vite.js"), "preview"],
          env,
        ),
        false,
      );
    } finally {
      NodeFS.rmSync(repoDir, { recursive: true, force: true });
    }
  });
});
