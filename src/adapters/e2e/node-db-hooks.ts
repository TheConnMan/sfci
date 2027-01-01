/**
 * SQL database driver hooks for Node E2E server preload.
 *
 * Wraps:
 * - `node:sqlite` (`DatabaseSync` / `StatementSync` / `createTagStore`) with
 *   `sqlite_master` view/trigger/FK catalog introspection
 * - `better-sqlite3` (CJS + ESM) with `sqlite_master` view/trigger/FK introspection
 * - `pg` (CJS + ESM `Client` & `Pool`) with PG catalog introspection, deadlock-safe
 *   internal connection bypass, post-DDL cache invalidation, and callback ALS isolation
 * - `postgres` (`porsager/postgres`, CJS + pure-ESM) preserving authentic `Query`
 *   chainable objects (`.values`, `.cursor`, `.raw`) and nested fragment reconstruction
 * - `mysql2` and `mysql2/promise` (CJS + ESM) with `information_schema` view/trigger/FK
 *   introspection and callback ALS isolation
 * - Fail-open `unhooked-db` detection for Prisma Rust, MongoDB, pg-native, etc.
 *
 * Processes multi-statement batches in exact statement order and emits transaction
 * control / reset barriers strictly after successful driver execution.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeModule from "node:module";
import * as NodePath from "node:path";
import {
  isObject,
  isRecord,
  patchMethod,
  patchProtoMethod,
  pathToString,
  type RawFsSnapshot,
  UNHOOKED_DB_PATH_RE,
} from "../shared/node-io-hooks.ts";
import {
  getAllReadTables,
  getAllWriteTables,
  MYSQL_FK_CONSTRAINTS_QUERY,
  MYSQL_TRIGGERS_QUERY,
  MYSQL_VIEWS_QUERY,
  PG_FK_CONSTRAINTS_QUERY,
  PG_TRIGGERS_QUERY,
  PG_VIEWS_QUERY,
  PgCatalogMetadata,
  parseSqlStatements,
  type SqlParseResult,
  type SqlResetKind,
} from "./sql-parser.ts";

export interface DbHookSink {
  recordDbEvent: (
    dbInstanceId: string,
    operation: "read" | "write" | "reset",
    tables: string[],
    resetKind?: SqlResetKind,
  ) => void;
  recordSocketEvent: (
    host: string,
    port: number,
    hookedDbDriver: boolean,
    dbInstanceId?: string,
  ) => void;
  registerHookedDbEndpoint?:
    | ((host: string, port: number, dbInstanceId: string) => void)
    | undefined;
  runInHookedDbConnect: <T>(
    meta: { dbInstanceId: string; host: string; port: number },
    fn: () => T,
  ) => T;
  runOutsideHookedDbConnect?: (<T>(fn: () => T) => T) | undefined;
  isInIntrospection: () => boolean;
  runInIntrospection: <T>(fn: () => T) => T;
  onUnhookedDb?: (() => void) | undefined;
  onExternalSocket?: (() => void) | undefined;
}

interface SavepointEntry {
  readonly name: string;
  readonly resetLen: number;
}

interface NestedTxMark {
  readonly resetLen: number;
  readonly savepointLen: number;
}

interface TxState {
  txDepth: number;
  pendingResets: Array<{ kind: SqlResetKind; tables: string[] }>;
  savepointStack: SavepointEntry[];
  nestedTxMarks: NestedTxMark[];
}

const UNHOOKED_DB_PACKAGES = new Set([
  "@prisma/client",
  "@prisma/engines",
  "prisma",
  "pg-native",
  "libpq",
  "sqlite3",
  "sql.js",
  "mongodb",
  "mongoose",
  "mssql",
  "tedious",
  "oracledb",
  "mariadb",
  "@libsql/client",
  "duckdb",
  "cassandra-driver",
  "neo4j-driver",
]);

const connTxStates = new WeakMap<object, TxState>();
const catalogCache = new Map<string, PgCatalogMetadata>();
const catalogInFlight = new Map<string, Promise<PgCatalogMetadata>>();
const wrappedExports = new WeakSet<object>();
const wrappedByOrig = new WeakMap<object, unknown>();
const postgresFragmentSql = new WeakMap<object, string>();
const seenMysqlCommands = new WeakSet<object>();
const inPgPoolQueryAls = new AsyncLocalStorage<boolean>();
const inMysqlPoolQueryAls = new AsyncLocalStorage<boolean>();
let sqliteMemSeq = 0;

function readString(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  return typeof v === "string" ? v : undefined;
}

function readNumber(obj: Record<string, unknown>, key: string): number | undefined {
  const v = obj[key];
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return isObject(value) && typeof Reflect.get(value, "then") === "function";
}

function runOutsideConnect<T>(sink: DbHookSink, fn: () => T): T {
  const run = (): T => (sink.runOutsideHookedDbConnect ? sink.runOutsideHookedDbConnect(fn) : fn());
  const runNoMysql = (): T =>
    inMysqlPoolQueryAls.getStore() ? inMysqlPoolQueryAls.run(false, run) : run();
  return inPgPoolQueryAls.getStore() ? inPgPoolQueryAls.run(false, runNoMysql) : runNoMysql();
}

function getTxState(conn: object): TxState {
  let state = connTxStates.get(conn);
  if (!state) {
    state = { txDepth: 0, pendingResets: [], savepointStack: [], nestedTxMarks: [] };
    connTxStates.set(conn, state);
  }
  return state;
}

export function clearDbCatalogCache(): void {
  catalogCache.clear();
}

function computeSqliteDbInstanceId(
  location: unknown,
  rawFs?: Pick<RawFsSnapshot, "existsSync" | "realpathSync" | "statSync">,
): string {
  const rawExists = rawFs?.existsSync ?? NodeFS.existsSync;
  const rawRealpath = rawFs?.realpathSync ?? NodeFS.realpathSync;
  const rawStat = rawFs?.statSync ?? NodeFS.statSync;
  const raw = pathToString(location) ?? "";
  const uriPath = raw.startsWith("file:") ? (raw.slice(5).split("?")[0] ?? "") : raw;
  if (!uriPath || uriPath === ":memory:" || uriPath.startsWith(":memory:")) {
    sqliteMemSeq += 1;
    return `sqlite:mem:${sqliteMemSeq}`;
  }
  let material = NodePath.resolve(uriPath);
  try {
    if (rawExists(uriPath)) {
      const real = rawRealpath(uriPath);
      const st = rawStat(real);
      material = `${real}:${st.dev}:${st.ino}`;
    }
  } catch {
    // keep resolved path
  }
  const digest = NodeCrypto.createHash("sha256")
    .update(material, "utf-8")
    .digest("hex")
    .slice(0, 16);
  return `sqlite:${digest}`;
}

function parsePgConnectionInfo(
  arg0: unknown,
  arg1?: unknown,
  rawEnv?: NodeJS.ProcessEnv,
): { host: string; port: number; database: string; dbInstanceId: string } {
  let host: string | undefined;
  let port: number | undefined;
  let database: string | undefined;

  const applyUrl = (connStr: string): void => {
    try {
      const parsed = new URL(connStr);
      if (parsed.hostname) host = parsed.hostname;
      if (parsed.port) port = Number(parsed.port) || port;
      const dbPath = parsed.pathname.replace(/^\/+/, "");
      if (dbPath) database = dbPath;
    } catch {
      // keep defaults
    }
  };

  const applyOpts = (opts: Record<string, unknown>): void => {
    const cs = readString(opts, "connectionString");
    if (cs) applyUrl(cs);
    const h = readString(opts, "host");
    if (h) host = h;
    const p = readNumber(opts, "port") ?? Number(readString(opts, "port") ?? "");
    if (Number.isFinite(p) && p > 0) port = p;
    const db = readString(opts, "database") ?? readString(opts, "db");
    if (db) database = db;
  };

  if (typeof arg0 === "string") applyUrl(arg0);
  else if (isRecord(arg0)) applyOpts(arg0);
  if (isRecord(arg1)) applyOpts(arg1);

  const envSource = rawEnv ?? process.env;
  const resolvedHost = host ?? (envSource["PGHOST"] || "127.0.0.1");
  const resolvedPort = port ?? (Number(envSource["PGPORT"] || "5432") || 5432);
  const resolvedDb = database ?? (envSource["PGDATABASE"] || "postgres");

  const normHost =
    resolvedHost === "localhost" ||
    resolvedHost === "::1" ||
    resolvedHost === "[::1]" ||
    resolvedHost === "0.0.0.0"
      ? "127.0.0.1"
      : resolvedHost.toLowerCase();
  return {
    host: normHost,
    port: resolvedPort,
    database: resolvedDb,
    dbInstanceId: `pg:${normHost}:${resolvedPort}/${resolvedDb}`,
  };
}

function parseMysqlConnectionInfo(arg0: unknown): {
  host: string;
  port: number;
  database: string;
  dbInstanceId: string;
} {
  let host = "127.0.0.1";
  let port = 3306;
  let database = "mysql";

  if (typeof arg0 === "string") {
    try {
      const parsed = new URL(arg0);
      if (parsed.hostname) host = parsed.hostname;
      if (parsed.port) port = Number(parsed.port) || port;
      const dbPath = parsed.pathname.replace(/^\/+/, "");
      if (dbPath) database = dbPath;
    } catch {
      // keep defaults
    }
  } else if (isRecord(arg0)) {
    const uri = readString(arg0, "uri");
    if (uri) {
      const fromUri = parseMysqlConnectionInfo(uri);
      host = fromUri.host;
      port = fromUri.port;
      database = fromUri.database;
    }
    const h = readString(arg0, "host");
    if (h) host = h;
    const p = readNumber(arg0, "port") ?? Number(readString(arg0, "port") ?? "");
    if (Number.isFinite(p) && p > 0) port = p;
    const db = readString(arg0, "database");
    if (db) database = db;
  }

  const normHost =
    host === "localhost" || host === "::1" || host === "[::1]" || host === "0.0.0.0"
      ? "127.0.0.1"
      : host.toLowerCase();
  return { host: normHost, port, database, dbInstanceId: `mysql:${normHost}:${port}/${database}` };
}

/**
 * Emit conservative read/write edges for every statement in a batch immediately,
 * and return a callback that applies transaction control transitions and emits
 * reset barriers ONLY after the driver reports execution succeeded.
 */
function prepareBatchSqlExecution(
  conn: object,
  dbInstanceId: string,
  stmts: readonly SqlParseResult[],
  sink: DbHookSink,
  catalogMeta?: PgCatalogMetadata,
): { hasDdl: boolean; applySuccessEffects: () => void } {
  let hasDdl = false;
  const resolvedResetsByStmt: Array<Array<{ kind: SqlResetKind; tables: string[] }>> = [];

  for (const stmt of stmts) {
    if (stmt.isDdl) hasDdl = true;
    let readTables = getAllReadTables(stmt);
    let writeTables = getAllWriteTables(stmt);

    if (catalogMeta) {
      if (readTables.length > 0) {
        readTables = catalogMeta.expandReads(readTables).tables;
      }
      if (writeTables.length > 0) {
        const exp = catalogMeta.expandWrites(writeTables);
        writeTables = exp.writes;
        if (exp.extraReads.length > 0) {
          const merged = new Set([...readTables, ...exp.extraReads]);
          readTables = merged.has("*") ? ["*"] : [...merged].sort();
        }
      }
    }

    const stmtResets: Array<{ kind: SqlResetKind; tables: string[] }> = [];
    for (const rst of stmt.resets) {
      if (rst.kind === "truncate") {
        if (catalogMeta && !catalogMeta.incomplete) {
          const exp = catalogMeta.expandTruncate(rst.tables, rst.cascade === true);
          stmtResets.push({ kind: rst.kind, tables: exp.resetTables });
          if (exp.writes.length > 0) {
            const mergedW = new Set([...writeTables, ...exp.writes]);
            writeTables = mergedW.has("*") ? ["*"] : [...mergedW].sort();
          }
          if (exp.extraReads.length > 0) {
            const mergedR = new Set([...readTables, ...exp.extraReads]);
            readTables = mergedR.has("*") ? ["*"] : [...mergedR].sort();
          }
        } else {
          stmtResets.push({ kind: rst.kind, tables: rst.tables });
          if (rst.cascade === true || catalogMeta?.incomplete === true) {
            writeTables = ["*"];
          }
        }
      } else {
        stmtResets.push({ kind: rst.kind, tables: rst.tables });
      }
    }
    resolvedResetsByStmt.push(stmtResets);

    if (readTables.length > 0) {
      sink.recordDbEvent(dbInstanceId, "read", readTables);
    }
    if (writeTables.length > 0) {
      sink.recordDbEvent(dbInstanceId, "write", writeTables);
    }
  }

  const applySuccessEffects = (): void => {
    const tx = getTxState(conn);
    const flushPendingResets = (): void => {
      if (tx.pendingResets.length === 0) return;
      const resets = tx.pendingResets.splice(0, tx.pendingResets.length);
      for (const r of resets) {
        sink.recordDbEvent(dbInstanceId, "reset", r.tables, r.kind);
      }
    };

    for (let i = 0; i < stmts.length; i++) {
      const stmt = stmts[i];
      if (!stmt) continue;
      if (stmt.txControl === "begin") {
        tx.nestedTxMarks.push({
          resetLen: tx.pendingResets.length,
          savepointLen: tx.savepointStack.length,
        });
        tx.txDepth += 1;
        continue;
      }
      if (stmt.txControl === "savepoint") {
        if (stmt.savepointName !== undefined) {
          tx.savepointStack.push({
            name: stmt.savepointName,
            resetLen: tx.pendingResets.length,
          });
        }
        continue;
      }
      if (stmt.txControl === "rollback_to_savepoint") {
        const spName = stmt.savepointName;
        if (spName === undefined) {
          // Ambiguous syntax: fail open by discarding buffered resets so we never falsely reset.
          tx.pendingResets.length = 0;
          tx.savepointStack.length = 0;
          continue;
        }
        let foundIdx = -1;
        for (let s = tx.savepointStack.length - 1; s >= 0; s--) {
          if (tx.savepointStack[s]?.name === spName) {
            foundIdx = s;
            break;
          }
        }
        if (foundIdx === -1) {
          // Unknown savepoint name: fail open by discarding buffered resets.
          tx.pendingResets.length = 0;
          tx.savepointStack.length = 0;
        } else {
          const entry = tx.savepointStack[foundIdx];
          if (entry) {
            tx.pendingResets.length = Math.min(tx.pendingResets.length, entry.resetLen);
          }
          // Keep the rolled-back savepoint itself active and discard any inner savepoints.
          tx.savepointStack.length = foundIdx + 1;
        }
        continue;
      }
      if (stmt.txControl === "release_savepoint") {
        const spName = stmt.savepointName;
        if (spName !== undefined) {
          let foundIdx = -1;
          for (let s = tx.savepointStack.length - 1; s >= 0; s--) {
            if (tx.savepointStack[s]?.name === spName) {
              foundIdx = s;
              break;
            }
          }
          if (foundIdx !== -1) {
            // Pop this savepoint and any inner savepoints while keeping their buffered resets.
            tx.savepointStack.length = foundIdx;
            // In SQLite, an implicit savepoint transaction (txDepth === 0) commits on outermost RELEASE.
            if (tx.txDepth === 0 && tx.savepointStack.length === 0) {
              flushPendingResets();
            }
          }
        }
        continue;
      }
      if (stmt.txControl === "commit") {
        const commitMark = tx.nestedTxMarks.pop();
        tx.txDepth = Math.max(0, tx.txDepth - 1);
        if (tx.txDepth === 0) {
          tx.nestedTxMarks.length = 0;
          tx.savepointStack.length = 0;
          flushPendingResets();
        } else if (commitMark !== undefined) {
          // Inner commit merges into the outer transaction: keep buffered
          // resets, but release savepoints created inside the inner scope.
          tx.savepointStack.length = Math.min(tx.savepointStack.length, commitMark.savepointLen);
        }
        continue;
      }
      if (stmt.txControl === "rollback") {
        const rollbackMark = tx.nestedTxMarks.pop();
        if (rollbackMark !== undefined) {
          // Discard only resets buffered inside this (possibly nested)
          // transaction, preserving resets from outer scopes.
          tx.pendingResets.length = Math.min(tx.pendingResets.length, rollbackMark.resetLen);
          tx.savepointStack.length = Math.min(tx.savepointStack.length, rollbackMark.savepointLen);
        }
        tx.txDepth = Math.max(0, tx.txDepth - 1);
        if (tx.txDepth === 0) {
          tx.nestedTxMarks.length = 0;
          tx.pendingResets.length = 0;
          tx.savepointStack.length = 0;
        }
        continue;
      }
      const resetsForStmt = resolvedResetsByStmt[i] ?? [];
      for (const rst of resetsForStmt) {
        if (tx.txDepth > 0 || tx.savepointStack.length > 0) {
          tx.pendingResets.push({ kind: rst.kind, tables: rst.tables });
        } else {
          sink.recordDbEvent(dbInstanceId, "reset", rst.tables, rst.kind);
        }
      }
    }
    if (hasDdl) {
      catalogCache.delete(dbInstanceId);
    }
  };

  return { hasDdl, applySuccessEffects };
}

function extractRowsFromQueryResult(res: unknown): Record<string, unknown>[] {
  if (Array.isArray(res)) {
    // mysql2/promise returns [rows, fields] where rows is an array of records
    if (res.length > 0 && Array.isArray(res[0])) {
      return res[0].filter((r): r is Record<string, unknown> => isRecord(r));
    }
    return res.filter((r): r is Record<string, unknown> => isRecord(r));
  }
  if (isRecord(res) && Array.isArray(res["rows"])) {
    return res["rows"].filter((r): r is Record<string, unknown> => isRecord(r));
  }
  return [];
}

async function runSqlCatalogIntrospection(
  dbInstanceId: string,
  queries: { views: string; triggers: string; fks: string },
  execQuery: (sql: string) => Promise<unknown>,
  sink: DbHookSink,
  defaultSchema?: string,
): Promise<PgCatalogMetadata> {
  const cached = catalogCache.get(dbInstanceId);
  if (cached) return cached;
  const inflight = catalogInFlight.get(dbInstanceId);
  if (inflight !== undefined) return inflight;

  const stripDefaultSchema = (sch: string): string =>
    defaultSchema && sch.toLowerCase() === defaultSchema.toLowerCase() ? "public" : sch;

  const promise = (async () => {
    const meta = new PgCatalogMetadata();
    try {
      const viewRows = extractRowsFromQueryResult(
        await sink.runInIntrospection(() => execQuery(queries.views)),
      );
      for (const row of viewRows) {
        const sch = stripDefaultSchema(readString(row, "schemaname") ?? "");
        const vname = readString(row, "viewname") ?? "";
        const rawDef = readString(row, "definition") ?? "";
        const def =
          defaultSchema && rawDef
            ? rawDef.replaceAll(`\`${defaultSchema}\`.`, "").replaceAll(`${defaultSchema}.`, "")
            : rawDef;
        if (vname) meta.addViewRow(sch, vname, def);
      }
    } catch {
      meta.incomplete = true;
    }
    try {
      const trigRows = extractRowsFromQueryResult(
        await sink.runInIntrospection(() => execQuery(queries.triggers)),
      );
      for (const row of trigRows) {
        const sch = stripDefaultSchema(readString(row, "nspname") ?? "");
        const rel = readString(row, "relname") ?? "";
        const src = readString(row, "prosrc") ?? "";
        if (rel) meta.addTriggerRow(sch, rel, src);
      }
    } catch {
      meta.incomplete = true;
    }
    try {
      const fkRows = extractRowsFromQueryResult(
        await sink.runInIntrospection(() => execQuery(queries.fks)),
      );
      for (const row of fkRows) {
        const cSch = stripDefaultSchema(readString(row, "child_schema") ?? "");
        const cTbl = readString(row, "child_table") ?? "";
        const pSch = stripDefaultSchema(readString(row, "parent_schema") ?? "");
        const pTbl = readString(row, "parent_table") ?? "";
        const upd = readString(row, "update_rule") ?? "";
        const del = readString(row, "delete_rule") ?? "";
        if (cTbl && pTbl) meta.addFkRow(cSch, cTbl, pSch, pTbl, upd, del);
      }
    } catch {
      meta.incomplete = true;
    }

    if (!meta.incomplete) {
      catalogCache.set(dbInstanceId, meta);
    }
    return meta;
  })();

  catalogInFlight.set(dbInstanceId, promise);
  try {
    return await promise;
  } finally {
    catalogInFlight.delete(dbInstanceId);
  }
}

function extractSqliteViewSelectSql(createViewSql: string): string {
  const match = /\bAS\b([\s\S]+)$/i.exec(createViewSql);
  return match?.[1]?.trim() ?? "";
}

function introspectSqliteCatalogSync(
  dbId: string,
  rawPrepare: (sql: string) => unknown,
  sink: DbHookSink,
): PgCatalogMetadata {
  const cached = catalogCache.get(dbId);
  if (cached) return cached;
  const meta = new PgCatalogMetadata();
  sink.runInIntrospection(() => {
    try {
      const stmt = rawPrepare(
        "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE type IN ('view', 'trigger', 'table')",
      );
      if (!isObject(stmt)) {
        meta.incomplete = true;
        return;
      }
      const allFn = Reflect.get(stmt, "all");
      if (typeof allFn !== "function") {
        meta.incomplete = true;
        return;
      }
      const rows = Reflect.apply(allFn, stmt, []);
      if (!Array.isArray(rows)) return;
      const tableNames: string[] = [];
      for (const row of rows) {
        if (!isRecord(row)) continue;
        const type = (readString(row, "type") ?? "").toLowerCase();
        const name = readString(row, "name") ?? "";
        const tblName = readString(row, "tbl_name") ?? "";
        const sqlText = readString(row, "sql") ?? "";
        if (type === "view" && name) {
          const def = extractSqliteViewSelectSql(sqlText);
          meta.addViewRow("main", name, def);
          if (name.toLowerCase() !== name) meta.addViewRow("main", name.toLowerCase(), def);
        } else if (type === "trigger" && tblName) {
          meta.addTriggerRow("main", tblName, sqlText || name);
          if (tblName.toLowerCase() !== tblName) {
            meta.addTriggerRow("main", tblName.toLowerCase(), sqlText || name);
          }
        } else if (type === "table" && name && !name.startsWith("sqlite_")) {
          tableNames.push(name);
        }
      }
      for (const tbl of tableNames) {
        const safeTbl = tbl.replaceAll('"', '""');
        const fkStmt = rawPrepare(`PRAGMA foreign_key_list("${safeTbl}")`);
        if (!isObject(fkStmt)) continue;
        const fkAll = Reflect.get(fkStmt, "all");
        if (typeof fkAll !== "function") continue;
        const fkRows = Reflect.apply(fkAll, fkStmt, []);
        if (!Array.isArray(fkRows)) continue;
        for (const fk of fkRows) {
          if (!isRecord(fk)) continue;
          const parent = readString(fk, "table") ?? "";
          const onUpdate = readString(fk, "on_update") ?? "";
          const onDelete = readString(fk, "on_delete") ?? "";
          if (parent) {
            meta.addFkRow("main", tbl, "main", parent, onUpdate, onDelete);
            if (tbl.toLowerCase() !== tbl || parent.toLowerCase() !== parent) {
              meta.addFkRow(
                "main",
                tbl.toLowerCase(),
                "main",
                parent.toLowerCase(),
                onUpdate,
                onDelete,
              );
            }
          }
        }
      }
    } catch {
      meta.incomplete = true;
    }
  });
  if (!meta.incomplete) {
    catalogCache.set(dbId, meta);
  }
  return meta;
}

// ---------------------------------------------------------------------------
// 1. better-sqlite3 Wrapper
// ---------------------------------------------------------------------------

export function wrapBetterSqlite3Export(
  exported: unknown,
  sink: DbHookSink,
  rawFs?: Pick<RawFsSnapshot, "existsSync" | "realpathSync" | "statSync">,
): unknown {
  if (typeof exported !== "function") return exported;
  if (wrappedExports.has(exported)) return exported;
  const cached = wrappedByOrig.get(exported);
  if (cached !== undefined) return cached;

  const dbIds = new WeakMap<object, string>();
  const rawPrepareMap = new WeakMap<object, (sql: string) => unknown>();

  const ensureDbMeta = (db: object, location?: unknown): string => {
    const existing = dbIds.get(db);
    if (existing) return existing;
    const rawLoc = location ?? Reflect.get(db, "name");
    const dbId = computeSqliteDbInstanceId(rawLoc, rawFs);
    dbIds.set(db, dbId);
    return dbId;
  };

  const patchBetterSqliteInstanceOrProto = (target: object): void => {
    if (wrappedExports.has(target)) return;
    wrappedExports.add(target);

    const origPrepareFn: unknown = Reflect.get(target, "prepare");
    const runRawPrepare = (db: object, sql: string): unknown => {
      const saved = rawPrepareMap.get(db);
      if (saved) return saved(sql);
      if (typeof origPrepareFn === "function") return Reflect.apply(origPrepareFn, db, [sql]);
      return undefined;
    };

    const wrapStmt = (db: object, stmt: unknown, sql: string): unknown => {
      if (!isObject(stmt)) return stmt;
      const stmts = parseSqlStatements(sql);
      const isDdlBatch = stmts.some((s) => s.isDdl);
      for (const m of ["run", "get", "all", "iterate"]) {
        patchMethod(stmt, m, (orig) => (...args) => {
          if (sink.isInIntrospection()) return orig(...args);
          const dbId = ensureDbMeta(db);
          const meta = isDdlBatch
            ? undefined
            : introspectSqliteCatalogSync(dbId, (q) => runRawPrepare(db, q), sink);
          const { applySuccessEffects } = prepareBatchSqlExecution(db, dbId, stmts, sink, meta);
          const res = orig(...args);
          applySuccessEffects();
          return res;
        });
      }
      return stmt;
    };

    patchProtoMethod(
      target,
      "exec",
      (orig) =>
        function patchedExec(this: unknown, sql: unknown, ...rest: unknown[]) {
          if (!isObject(this) || sink.isInIntrospection()) return orig.call(this, sql, ...rest);
          const dbId = ensureDbMeta(this);
          const stmts =
            typeof sql === "string"
              ? parseSqlStatements(sql)
              : parseSqlStatements("UNPARSEABLE_WILDCARD");
          const isDdlBatch = stmts.some((s) => s.isDdl);
          const meta = isDdlBatch
            ? undefined
            : introspectSqliteCatalogSync(dbId, (q) => runRawPrepare(this, q), sink);
          const { applySuccessEffects } = prepareBatchSqlExecution(this, dbId, stmts, sink, meta);
          const res = orig.call(this, sql, ...rest);
          applySuccessEffects();
          return res;
        },
    );

    patchProtoMethod(
      target,
      "prepare",
      (orig) =>
        function patchedPrepare(this: unknown, sql: unknown, ...rest: unknown[]) {
          const stmt = orig.call(this, sql, ...rest);
          if (!isObject(this) || sink.isInIntrospection()) return stmt;
          return wrapStmt(this, stmt, typeof sql === "string" ? sql : "UNPARSEABLE_WILDCARD");
        },
    );

    patchProtoMethod(
      target,
      "pragma",
      (orig) =>
        function patchedPragma(this: unknown, sql: unknown, ...rest: unknown[]) {
          if (isObject(this) && !sink.isInIntrospection() && typeof sql === "string") {
            const dbId = ensureDbMeta(this);
            const stmts = parseSqlStatements(`PRAGMA ${sql}`);
            const { applySuccessEffects } = prepareBatchSqlExecution(this, dbId, stmts, sink);
            const res = orig.call(this, sql, ...rest);
            applySuccessEffects();
            return res;
          }
          return orig.call(this, sql, ...rest);
        },
    );

    patchProtoMethod(
      target,
      "transaction",
      (orig) =>
        function patchedTransaction(this: unknown, fn: unknown, ...rest: unknown[]) {
          const txWrapper = orig.call(this, fn, ...rest);
          if (!isObject(this) || typeof txWrapper !== "function") return txWrapper;
          const ownerDb = this;
          return new Proxy(txWrapper, {
            apply(fnTarget, thisArg, argArray) {
              const dbId = ensureDbMeta(ownerDb);
              prepareBatchSqlExecution(
                ownerDb,
                dbId,
                parseSqlStatements("BEGIN"),
                sink,
              ).applySuccessEffects();
              try {
                const res = Reflect.apply(fnTarget, thisArg, argArray);
                prepareBatchSqlExecution(
                  ownerDb,
                  dbId,
                  parseSqlStatements("COMMIT"),
                  sink,
                ).applySuccessEffects();
                return res;
              } catch (err) {
                prepareBatchSqlExecution(
                  ownerDb,
                  dbId,
                  parseSqlStatements("ROLLBACK"),
                  sink,
                ).applySuccessEffects();
                throw err;
              }
            },
          });
        },
    );
  };

  // Patch prototype in-place so even unproxied ESM/CJS references are covered.
  const proto: unknown = Reflect.get(exported, "prototype");
  if (isObject(proto)) {
    patchBetterSqliteInstanceOrProto(proto);
  }

  const proxy = new Proxy(exported, {
    construct(target, argArray, newTarget) {
      const instance: unknown = Reflect.construct(target, argArray, newTarget);
      if (isObject(instance)) {
        ensureDbMeta(instance, argArray[0]);
        if (!isObject(proto)) patchBetterSqliteInstanceOrProto(instance);
        return instance;
      }
      return {};
    },
    apply(target, thisArg, argArray) {
      const instance: unknown = Reflect.apply(target, thisArg, argArray);
      if (isObject(instance)) {
        ensureDbMeta(instance, argArray[0]);
        if (!isObject(proto)) patchBetterSqliteInstanceOrProto(instance);
      }
      return instance;
    },
  });
  wrappedExports.add(proxy);
  wrappedByOrig.set(exported, proxy);
  return proxy;
}

// ---------------------------------------------------------------------------
// 2. node:sqlite Wrapper
// ---------------------------------------------------------------------------

export function wrapNodeSqliteModule(
  mod: unknown,
  sink: DbHookSink,
  rawFs?: Pick<RawFsSnapshot, "existsSync" | "realpathSync" | "statSync">,
): void {
  if (!isObject(mod)) return;
  const origDbCtor: unknown = Reflect.get(mod, "DatabaseSync");
  if (typeof origDbCtor !== "function") return;
  if (wrappedExports.has(origDbCtor)) return;

  const dbIds = new WeakMap<object, string>();
  const stmtMeta = new WeakMap<
    object,
    { db: object; dbId: string; stmts: SqlParseResult[]; isDdlBatch: boolean }
  >();

  const dbProto: unknown = Reflect.get(origDbCtor, "prototype");
  let origPrepareRaw: unknown;
  if (isObject(dbProto)) {
    origPrepareRaw = Reflect.get(dbProto, "prepare");
    const runRawPrepare = (db: object, sql: string): unknown =>
      typeof origPrepareRaw === "function" ? Reflect.apply(origPrepareRaw, db, [sql]) : undefined;

    patchProtoMethod(
      dbProto,
      "exec",
      (orig) =>
        function patchedExec(this: unknown, sql: unknown, ...rest: unknown[]) {
          if (!isObject(this) || sink.isInIntrospection()) return orig.call(this, sql, ...rest);
          const dbId = dbIds.get(this) ?? "sqlite:unknown";
          const stmts =
            typeof sql === "string"
              ? parseSqlStatements(sql)
              : parseSqlStatements("UNPARSEABLE_WILDCARD");
          const isDdlBatch = stmts.some((s) => s.isDdl);
          const meta = isDdlBatch
            ? undefined
            : introspectSqliteCatalogSync(dbId, (q) => runRawPrepare(this, q), sink);
          const { applySuccessEffects } = prepareBatchSqlExecution(this, dbId, stmts, sink, meta);
          const res = orig.call(this, sql, ...rest);
          applySuccessEffects();
          return res;
        },
    );

    patchProtoMethod(
      dbProto,
      "prepare",
      (orig) =>
        function patchedPrepare(this: unknown, sql: unknown, ...rest: unknown[]) {
          const stmt = orig.call(this, sql, ...rest);
          if (isObject(this) && isObject(stmt) && !sink.isInIntrospection()) {
            const dbId = dbIds.get(this) ?? "sqlite:unknown";
            const stmts =
              typeof sql === "string"
                ? parseSqlStatements(sql)
                : parseSqlStatements("UNPARSEABLE_WILDCARD");
            stmtMeta.set(stmt, {
              db: this,
              dbId,
              stmts,
              isDdlBatch: stmts.some((s) => s.isDdl),
            });
          }
          return stmt;
        },
    );

    patchProtoMethod(
      dbProto,
      "createTagStore",
      (orig) =>
        function patchedTagStore(this: unknown, ...rest: unknown[]) {
          const store = orig.call(this, ...rest);
          if (isObject(this) && isObject(store)) {
            const dbId = dbIds.get(this) ?? "sqlite:unknown";
            for (const m of ["all", "get", "run", "iterate"]) {
              patchMethod(store, m, (origM) => (strings, ...vals) => {
                if (sink.isInIntrospection()) return origM(strings, ...vals);
                const sql = Array.isArray(strings) ? strings.join(" ? ") : "UNPARSEABLE_WILDCARD";
                const stmts = parseSqlStatements(sql);
                const isDdlBatch = stmts.some((s) => s.isDdl);
                const meta = isDdlBatch
                  ? undefined
                  : introspectSqliteCatalogSync(dbId, (q) => runRawPrepare(this, q), sink);
                const { applySuccessEffects } = prepareBatchSqlExecution(
                  this,
                  dbId,
                  stmts,
                  sink,
                  meta,
                );
                const res = origM(strings, ...vals);
                applySuccessEffects();
                return res;
              });
            }
          }
          return store;
        },
    );

    const origStmtCtor: unknown = Reflect.get(mod, "StatementSync");
    const stmtProto: unknown = isObject(origStmtCtor)
      ? Reflect.get(origStmtCtor, "prototype")
      : null;
    if (isObject(stmtProto)) {
      for (const m of ["all", "get", "run", "iterate"]) {
        patchProtoMethod(
          stmtProto,
          m,
          (orig) =>
            function patchedStmtExec(this: unknown, ...args: unknown[]) {
              if (!isObject(this) || sink.isInIntrospection()) return orig.apply(this, args);
              const metaInfo = stmtMeta.get(this);
              if (!metaInfo) return orig.apply(this, args);
              const catalog = metaInfo.isDdlBatch
                ? undefined
                : introspectSqliteCatalogSync(
                    metaInfo.dbId,
                    (q) => runRawPrepare(metaInfo.db, q),
                    sink,
                  );
              const { applySuccessEffects } = prepareBatchSqlExecution(
                metaInfo.db,
                metaInfo.dbId,
                metaInfo.stmts,
                sink,
                catalog,
              );
              const res = orig.apply(this, args);
              applySuccessEffects();
              return res;
            },
        );
      }
    }
  }

  const wrappedDbCtor = new Proxy(origDbCtor, {
    construct(target, argArray, newTarget) {
      const instance: unknown = Reflect.construct(target, argArray, newTarget);
      if (isObject(instance)) {
        dbIds.set(instance, computeSqliteDbInstanceId(argArray[0], rawFs));
        return instance;
      }
      return {};
    },
  });
  wrappedExports.add(wrappedDbCtor);
  Reflect.set(mod, "DatabaseSync", wrappedDbCtor);
}

// ---------------------------------------------------------------------------
// 3. pg (node-postgres) Wrapper
// ---------------------------------------------------------------------------

const PG_CATALOG_QUERIES = {
  views: PG_VIEWS_QUERY,
  triggers: PG_TRIGGERS_QUERY,
  fks: PG_FK_CONSTRAINTS_QUERY,
};

function extractPgSqlText(arg0: unknown): string | undefined {
  if (typeof arg0 === "string") return arg0;
  if (isRecord(arg0) && typeof arg0["text"] === "string") return arg0["text"];
  return undefined;
}

function wrapUserCallbackArgs(
  args: unknown[],
  sink: DbHookSink,
  onSuccess?: () => void,
  onFinally?: () => void,
): { wrappedArgs: unknown[]; hasCallback: boolean } {
  const cbIdx = args.findIndex((a) => typeof a === "function");
  if (cbIdx !== -1) {
    const userCb = args[cbIdx];
    if (typeof userCb === "function") {
      const next = [...args];
      next[cbIdx] = function wrappedDbCallback(this: unknown, err: unknown, ...rest: unknown[]) {
        if (!err && onSuccess) onSuccess();
        if (onFinally) onFinally();
        return runOutsideConnect(sink, () => Reflect.apply(userCb, this, [err, ...rest]));
      };
      return { wrappedArgs: next, hasCallback: true };
    }
  }
  const first = args[0];
  if (isRecord(first) && typeof first["callback"] === "function") {
    const userCb = first["callback"];
    const nextFirst = {
      ...first,
      callback: function wrappedObjCallback(this: unknown, err: unknown, ...rest: unknown[]) {
        if (!err && onSuccess) onSuccess();
        if (onFinally) onFinally();
        return runOutsideConnect(sink, () => Reflect.apply(userCb, this, [err, ...rest]));
      },
    };
    const next = [...args];
    next[0] = nextFirst;
    return { wrappedArgs: next, hasCallback: true };
  }
  return { wrappedArgs: args, hasCallback: false };
}

export function wrapPgExport(
  exported: unknown,
  sink: DbHookSink,
  rawEnv?: NodeJS.ProcessEnv,
): unknown {
  if (!isObject(exported)) return exported;
  if (wrappedExports.has(exported)) return exported;

  const clientInfoMap = new WeakMap<
    object,
    { host: string; port: number; database: string; dbInstanceId: string }
  >();

  const getClientInfo = (
    inst: object,
  ): { host: string; port: number; database: string; dbInstanceId: string } => {
    const existing = clientInfoMap.get(inst);
    if (existing) return existing;
    const rawOpts =
      Reflect.get(inst, "connectionParameters") ?? Reflect.get(inst, "options") ?? inst;
    const parsed = parsePgConnectionInfo(rawOpts, undefined, rawEnv);
    clientInfoMap.set(inst, parsed);
    return parsed;
  };

  const patchQueryCarrier = (proto: object, isPoolProto: boolean): void => {
    if (wrappedExports.has(proto)) return;
    wrappedExports.add(proto);

    patchProtoMethod(
      proto,
      "connect",
      (orig) =>
        function patchedConnect(this: unknown, ...args: unknown[]) {
          if (!isObject(this)) return orig.apply(this, args);
          const info = getClientInfo(this);
          // Bypass catalog introspection on internal connections opened during introspection
          // (prevents Pool.query -> introspection -> Pool.connect deadlock).
          if (sink.isInIntrospection()) {
            return sink.runInHookedDbConnect(
              { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
              () => orig.apply(this, args),
            );
          }
          sink.recordSocketEvent(info.host, info.port, true, info.dbInstanceId);
          const cbIdx = args.findIndex((a) => typeof a === "function");
          const callArgs = [...args];
          if (cbIdx !== -1) {
            const userCb = args[cbIdx];
            if (typeof userCb === "function") {
              callArgs[cbIdx] = (err: unknown, connected: unknown, ...rest: unknown[]) => {
                if (err) {
                  return runOutsideConnect(sink, () =>
                    Reflect.apply(userCb, undefined, [err, connected, ...rest]),
                  );
                }
                const targetClient = isObject(connected) ? connected : this;
                clientInfoMap.set(targetClient, info);
                const queryFn = Reflect.get(targetClient, "query");
                if (typeof queryFn === "function" && !catalogCache.has(info.dbInstanceId)) {
                  void runSqlCatalogIntrospection(
                    info.dbInstanceId,
                    PG_CATALOG_QUERIES,
                    (q) =>
                      sink.runInHookedDbConnect(
                        { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                        () => Promise.resolve(Reflect.apply(queryFn, targetClient, [q])),
                      ),
                    sink,
                  ).finally(() => {
                    runOutsideConnect(sink, () =>
                      Reflect.apply(userCb, undefined, [err, connected, ...rest]),
                    );
                  });
                  return undefined;
                }
                return runOutsideConnect(sink, () =>
                  Reflect.apply(userCb, undefined, [err, connected, ...rest]),
                );
              };
            }
          }
          const result = sink.runInHookedDbConnect(
            { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
            () => orig.apply(this, callArgs),
          );
          if (isThenable(result)) {
            return Promise.resolve(result).then(async (connected) => {
              const targetClient = isObject(connected) ? connected : this;
              clientInfoMap.set(targetClient, info);
              const queryFn = Reflect.get(targetClient, "query");
              if (typeof queryFn === "function") {
                await runSqlCatalogIntrospection(
                  info.dbInstanceId,
                  PG_CATALOG_QUERIES,
                  (q) =>
                    sink.runInHookedDbConnect(
                      { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                      () => Promise.resolve(Reflect.apply(queryFn, targetClient, [q])),
                    ),
                  sink,
                );
              }
              return connected;
            });
          }
          return result;
        },
    );

    patchProtoMethod(
      proto,
      "query",
      (orig) =>
        function patchedQuery(this: unknown, ...args: unknown[]) {
          if (
            !isObject(this) ||
            sink.isInIntrospection() ||
            (!isPoolProto && inPgPoolQueryAls.getStore() === true)
          ) {
            return orig.apply(this, args);
          }
          const info = getClientInfo(this);
          const sqlText = extractPgSqlText(args[0]);
          const stmts =
            sqlText !== undefined
              ? parseSqlStatements(sqlText)
              : parseSqlStatements("UNPARSEABLE_WILDCARD");
          const isDdlBatch = stmts.some((s) => s.isDdl);

          const executeWithMeta = (meta: PgCatalogMetadata | undefined): unknown => {
            const { applySuccessEffects } = prepareBatchSqlExecution(
              this,
              info.dbInstanceId,
              stmts,
              sink,
              meta,
            );
            const invalidateIfDdl = (): void => {
              if (isDdlBatch) catalogCache.delete(info.dbInstanceId);
            };
            const { wrappedArgs, hasCallback } = wrapUserCallbackArgs(
              args,
              sink,
              applySuccessEffects,
              invalidateIfDdl,
            );
            const invokeOrig = (): unknown =>
              sink.runInHookedDbConnect(
                { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                () => orig.apply(this, wrappedArgs),
              );
            const res = isPoolProto ? inPgPoolQueryAls.run(true, invokeOrig) : invokeOrig();
            if (!hasCallback && isThenable(res)) {
              return Promise.resolve(res).then(
                (val) => {
                  applySuccessEffects();
                  invalidateIfDdl();
                  return val;
                },
                (err: unknown) => {
                  invalidateIfDdl();
                  throw err;
                },
              );
            }
            return res;
          };

          // On DDL, never introspect before the DDL executes; invalidate AFTER it completes.
          if (isDdlBatch) {
            return executeWithMeta(undefined);
          }

          const cachedMeta = catalogCache.get(info.dbInstanceId);
          const hasCallback =
            args.some((a) => typeof a === "function") ||
            (isRecord(args[0]) && typeof args[0]["callback"] === "function");

          if (cachedMeta) {
            return executeWithMeta(cachedMeta);
          }

          const execCatalogQuery = (q: string): Promise<unknown> =>
            new Promise((resolve, reject) => {
              let settled = false;
              const ret = sink.runInHookedDbConnect(
                { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                () =>
                  orig.call(this, q, (err: unknown, res: unknown) => {
                    if (settled) return;
                    settled = true;
                    if (err) reject(err);
                    else resolve(res);
                  }),
              );
              if (isThenable(ret)) {
                Promise.resolve(ret).then(
                  (v) => {
                    if (!settled) {
                      settled = true;
                      resolve(v);
                    }
                  },
                  (e: unknown) => {
                    if (!settled) {
                      settled = true;
                      reject(e);
                    }
                  },
                );
              }
            });

          if (hasCallback) {
            void runSqlCatalogIntrospection(
              info.dbInstanceId,
              PG_CATALOG_QUERIES,
              execCatalogQuery,
              sink,
            ).then(
              (freshMeta) => {
                executeWithMeta(freshMeta);
              },
              () => {
                executeWithMeta(Object.assign(new PgCatalogMetadata(), { incomplete: true }));
              },
            );
            return undefined;
          }

          return runSqlCatalogIntrospection(
            info.dbInstanceId,
            PG_CATALOG_QUERIES,
            (q) =>
              sink.runInHookedDbConnect(
                { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                () => Promise.resolve(orig.call(this, q)),
              ),
            sink,
          ).then((freshMeta) => executeWithMeta(freshMeta));
        },
    );
  };

  for (const key of ["Client", "Pool"]) {
    const ctor: unknown = Reflect.get(exported, key);
    if (typeof ctor === "function") {
      const proto: unknown = Reflect.get(ctor, "prototype");
      if (isObject(proto)) patchQueryCarrier(proto, key === "Pool");
      const wrappedCtor = new Proxy(ctor, {
        construct(target, argArray, newTarget) {
          const inst: unknown = Reflect.construct(target, argArray, newTarget);
          if (isObject(inst)) {
            const info = parsePgConnectionInfo(argArray[0], undefined, rawEnv);
            clientInfoMap.set(inst, info);
            if (sink.registerHookedDbEndpoint) {
              sink.registerHookedDbEndpoint(info.host, info.port, info.dbInstanceId);
            }
            return inst;
          }
          return {};
        },
      });
      Reflect.set(exported, key, wrappedCtor);
    }
  }

  // Handle direct imports of `pg/lib/client.js` or `pg/lib/pool.js`
  if (typeof exported === "function") {
    const proto: unknown = Reflect.get(exported, "prototype");
    if (isObject(proto) && typeof Reflect.get(proto, "query") === "function") {
      patchQueryCarrier(proto, exported.name === "Pool");
    }
  }

  wrappedExports.add(exported);
  return exported;
}

// ---------------------------------------------------------------------------
// 4. postgres (porsager/postgres) Wrapper
// ---------------------------------------------------------------------------

const DYNAMIC_TABLE_CONTEXT_RE =
  /\b(?:from|join|into|update|table|truncate|using)\s+(?:only\s+)?$/i;

function reconstructPostgresTemplateSql(
  strings: readonly string[],
  values: readonly unknown[],
): string {
  let sql = "";
  for (let i = 0; i < strings.length; i++) {
    const seg = strings[i] ?? "";
    sql += seg;
    if (i < strings.length - 1) {
      const val = values[i];
      const nestedFrag = isObject(val) ? postgresFragmentSql.get(val) : undefined;
      if (nestedFrag !== undefined) {
        sql += ` ${nestedFrag} `;
      } else if (DYNAMIC_TABLE_CONTEXT_RE.test(seg)) {
        return "UNPARSEABLE_DYNAMIC_IDENT";
      } else {
        sql += " $1 ";
      }
    }
  }
  return sql;
}

export function wrapPostgresExport(
  exported: unknown,
  sink: DbHookSink,
  rawEnv?: NodeJS.ProcessEnv,
): unknown {
  if (typeof exported !== "function") return exported;
  if (wrappedExports.has(exported)) return exported;
  const cached = wrappedByOrig.get(exported);
  if (cached !== undefined) return cached;

  const wrapSqlHandle = (
    handle: object,
    info: { host: string; port: number; database: string; dbInstanceId: string },
  ): object => {
    if (wrappedExports.has(handle)) return handle;

    const origUnsafeRaw: unknown = Reflect.get(handle, "unsafe");
    const rawUnsafeFn =
      typeof origUnsafeRaw === "function"
        ? (q: string) =>
            sink.runInHookedDbConnect(
              { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
              () => Reflect.apply(origUnsafeRaw, handle, [q]),
            )
        : undefined;

    /**
     * Wrap the returned `Query` object in-place (preserving `.values`, `.cursor`,
     * `.raw`, `.simple`, `.execute`, and nested fragment composition) by intercepting
     * `.then` and `.cursor` lazily when execution actually starts.
     */
    const instrumentQueryObject = (queryObj: unknown, sqlText: string): unknown => {
      if (!isObject(queryObj)) return queryObj;
      postgresFragmentSql.set(queryObj, sqlText);
      const stmts = parseSqlStatements(sqlText);
      const isDdlBatch = stmts.some((s) => s.isDdl);
      let recorded = false;

      const runBeforeAndAfter = <T>(execFn: () => Promise<T>): Promise<T> => {
        if (sink.isInIntrospection() || recorded) return execFn();
        recorded = true;
        if (isDdlBatch) {
          const { applySuccessEffects } = prepareBatchSqlExecution(
            handle,
            info.dbInstanceId,
            stmts,
            sink,
          );
          return execFn().then(
            (val) => {
              applySuccessEffects();
              catalogCache.delete(info.dbInstanceId);
              return val;
            },
            (err: unknown) => {
              catalogCache.delete(info.dbInstanceId);
              throw err;
            },
          );
        }

        const cached = catalogCache.get(info.dbInstanceId);
        const catalogP =
          cached !== undefined
            ? Promise.resolve(cached)
            : rawUnsafeFn
              ? runSqlCatalogIntrospection(
                  info.dbInstanceId,
                  PG_CATALOG_QUERIES,
                  (q) => Promise.resolve(rawUnsafeFn(q)),
                  sink,
                )
              : Promise.resolve(Object.assign(new PgCatalogMetadata(), { incomplete: true }));

        return catalogP.then((meta) => {
          const { applySuccessEffects } = prepareBatchSqlExecution(
            handle,
            info.dbInstanceId,
            stmts,
            sink,
            meta,
          );
          return execFn().then((val) => {
            applySuccessEffects();
            return val;
          });
        });
      };

      const origThen: unknown = Reflect.get(queryObj, "then");
      const wrappedThen =
        typeof origThen === "function"
          ? function patchedQueryThen(onFulfilled?: unknown, onRejected?: unknown) {
              const p = runBeforeAndAfter(
                () =>
                  new Promise((resolve, reject) => {
                    sink.runInHookedDbConnect(
                      { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                      () => Reflect.apply(origThen, queryObj, [resolve, reject]),
                    );
                  }),
              );
              return p.then(
                typeof onFulfilled === "function"
                  ? (v) => Reflect.apply(onFulfilled, undefined, [v])
                  : undefined,
                typeof onRejected === "function"
                  ? (e: unknown) => Reflect.apply(onRejected, undefined, [e])
                  : undefined,
              );
            }
          : undefined;

      const origCursor: unknown = Reflect.get(queryObj, "cursor");
      const wrappedCursor =
        typeof origCursor === "function"
          ? function patchedQueryCursor(...cArgs: unknown[]) {
              const cached = catalogCache.get(info.dbInstanceId);
              const meta = cached ?? Object.assign(new PgCatalogMetadata(), { incomplete: true });
              const { applySuccessEffects } = prepareBatchSqlExecution(
                handle,
                info.dbInstanceId,
                stmts,
                sink,
                isDdlBatch ? undefined : meta,
              );
              recorded = true;
              const res = sink.runInHookedDbConnect(
                { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                () => Reflect.apply(origCursor, queryObj, cArgs),
              );
              if (isThenable(res)) {
                return Promise.resolve(res).then((v) => {
                  applySuccessEffects();
                  return v;
                });
              }
              applySuccessEffects();
              return res;
            }
          : undefined;

      const CHAINABLE_QUERY_METHODS = new Set<string | symbol>([
        "values",
        "raw",
        "simple",
        "describe",
        "readable",
        "writable",
        "forEach",
        "execute",
      ]);

      // Return a Proxy over queryObj so chainable Query methods (.values, .cursor, .raw,
      // .simple, .execute) remain intact, keep returning the proxy when chaining, AND V8
      // `await` always invokes patchedQueryThen even on native Promise subclasses.
      const queryProxy: object = new Proxy(queryObj, {
        get(target, prop, receiver) {
          if (prop === "then" && wrappedThen) return wrappedThen;
          if (prop === "cursor" && wrappedCursor) return wrappedCursor;
          if (prop === "catch" && wrappedThen) {
            return (onRejected?: unknown) => wrappedThen(undefined, onRejected);
          }
          if (prop === "finally" && wrappedThen) {
            return (onFinally?: unknown) =>
              wrappedThen().finally(
                typeof onFinally === "function"
                  ? () => Reflect.apply(onFinally, undefined, [])
                  : undefined,
              );
          }
          const val: unknown = Reflect.get(target, prop, receiver);
          if (typeof val !== "function") return val;
          return function wrappedQueryChainMethod(...mArgs: unknown[]) {
            const ret: unknown = Reflect.apply(val, target, mArgs);
            if (ret === target) return queryProxy;
            if (prop === "execute" && isThenable(ret)) {
              return runBeforeAndAfter(() => Promise.resolve(ret));
            }
            if (CHAINABLE_QUERY_METHODS.has(prop) && isObject(ret) && isThenable(ret)) {
              return instrumentQueryObject(ret, sqlText);
            }
            return ret;
          };
        },
      });
      postgresFragmentSql.set(queryProxy, sqlText);
      return queryProxy;
    };

    patchMethod(handle, "unsafe", (orig) => (query, ...rest) => {
      if (sink.isInIntrospection()) return orig(query, ...rest);
      const sqlText = typeof query === "string" ? query : "UNPARSEABLE_WILDCARD";
      const queryObj = sink.runInHookedDbConnect(
        { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
        () => orig(query, ...rest),
      );
      return instrumentQueryObject(queryObj, sqlText);
    });

    const wrapNestedTxCallback =
      (orig: (...a: unknown[]) => unknown) =>
      (...args: unknown[]) => {
        const cbIdx = args.findIndex((a) => typeof a === "function");
        if (cbIdx === -1) return orig(...args);
        const userCb = args[cbIdx];
        if (typeof userCb !== "function") return orig(...args);
        const nextArgs = [...args];
        nextArgs[cbIdx] = async (txSql: unknown) => {
          const txConn = isObject(txSql) ? txSql : handle;
          const parentState = getTxState(handle);
          const parentActive =
            parentState.txDepth > 0 ||
            parentState.nestedTxMarks.length > 0 ||
            parentState.savepointStack.length > 0;
          if (parentActive && txConn !== handle) {
            // Link the child transaction handle to the parent transaction
            // state so its resets buffer into the outer transaction. The
            // synthetic nested BEGIN mark truncates on inner rollback and
            // merges on inner commit; only the outermost COMMIT flushes.
            connTxStates.set(txConn, parentState);
          }
          const wrappedTx = isObject(txSql) ? wrapSqlHandle(txSql, info) : txSql;
          prepareBatchSqlExecution(
            txConn,
            info.dbInstanceId,
            parseSqlStatements("BEGIN"),
            sink,
          ).applySuccessEffects();
          try {
            const out = await Promise.resolve(
              runOutsideConnect(sink, () => Reflect.apply(userCb, undefined, [wrappedTx])),
            );
            prepareBatchSqlExecution(
              txConn,
              info.dbInstanceId,
              parseSqlStatements("COMMIT"),
              sink,
            ).applySuccessEffects();
            return out;
          } catch (err) {
            prepareBatchSqlExecution(
              txConn,
              info.dbInstanceId,
              parseSqlStatements("ROLLBACK"),
              sink,
            ).applySuccessEffects();
            throw err;
          }
        };
        return orig(...nextArgs);
      };

    patchMethod(handle, "begin", wrapNestedTxCallback);
    patchMethod(handle, "savepoint", wrapNestedTxCallback);

    patchMethod(handle, "reserve", (orig) => (...args) => {
      const res = orig(...args);
      if (isThenable(res)) {
        return Promise.resolve(res).then((reserved) =>
          isObject(reserved) ? wrapSqlHandle(reserved, info) : reserved,
        );
      }
      return res;
    });

    const proxy =
      typeof handle === "function"
        ? new Proxy(handle, {
            apply(target, thisArg, argArray) {
              const first = argArray[0];
              if (Array.isArray(first) && Array.isArray(Reflect.get(first, "raw"))) {
                const strings = first.filter((s): s is string => typeof s === "string");
                const sqlText = reconstructPostgresTemplateSql(strings, argArray.slice(1));
                const queryObj = sink.runInHookedDbConnect(
                  { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                  () => Reflect.apply(target, thisArg, argArray),
                );
                return instrumentQueryObject(queryObj, sqlText);
              }
              return Reflect.apply(target, thisArg, argArray);
            },
          })
        : handle;

    wrappedExports.add(proxy);
    return proxy;
  };

  const factoryProxy = new Proxy(exported, {
    apply(target, thisArg, argArray) {
      const info = parsePgConnectionInfo(argArray[0], argArray[1], rawEnv);
      if (sink.registerHookedDbEndpoint) {
        sink.registerHookedDbEndpoint(info.host, info.port, info.dbInstanceId);
      }
      sink.recordSocketEvent(info.host, info.port, true, info.dbInstanceId);
      const handle = sink.runInHookedDbConnect(
        { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
        () => Reflect.apply(target, thisArg, argArray),
      );
      return isObject(handle) ? wrapSqlHandle(handle, info) : handle;
    },
  });
  wrappedExports.add(factoryProxy);
  wrappedByOrig.set(exported, factoryProxy);
  return factoryProxy;
}

// ---------------------------------------------------------------------------
// 5. mysql2 & mysql2/promise Wrapper (with information_schema introspection)
// ---------------------------------------------------------------------------

const MYSQL_CATALOG_QUERIES = {
  views: MYSQL_VIEWS_QUERY,
  triggers: MYSQL_TRIGGERS_QUERY,
  fks: MYSQL_FK_CONSTRAINTS_QUERY,
};

function extractMysqlSqlText(arg0: unknown): string | undefined {
  if (typeof arg0 === "string") return arg0;
  if (isRecord(arg0) && typeof arg0["sql"] === "string") return arg0["sql"];
  return undefined;
}

export function wrapMysql2Export(
  exported: unknown,
  sink: DbHookSink,
  isPromiseModule = false,
): unknown {
  if (!isObject(exported)) return exported;
  if (wrappedExports.has(exported)) return exported;

  const wrapConn = (
    conn: object,
    info: { host: string; port: number; database: string; dbInstanceId: string },
    isPromiseConn: boolean,
    isPool = false,
  ): object => {
    if (wrappedExports.has(conn)) return conn;
    const rawQueryFn: unknown = Reflect.get(conn, "query");

    // For callback mysql2 connections/pools, kick off non-blocking FIFO catalog warmup so
    // catalogCache is populated without ever turning query() return values into Promises.
    const triggerCallbackWarmup = (): void => {
      if (isPromiseConn || typeof rawQueryFn !== "function") return;
      if (catalogCache.has(info.dbInstanceId) || catalogInFlight.has(info.dbInstanceId)) return;
      const runCbQuery = (q: string): Promise<unknown> =>
        new Promise((resolve, reject) => {
          try {
            const emitter = sink.runInHookedDbConnect(
              { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
              () =>
                Reflect.apply(rawQueryFn, conn, [
                  q,
                  (err: unknown, rows: unknown) => {
                    if (err) reject(err);
                    else resolve(rows);
                  },
                ]),
            );
            if (isObject(emitter)) {
              const onFn = Reflect.get(emitter, "on");
              if (typeof onFn === "function") {
                Reflect.apply(onFn, emitter, ["error", () => {}]);
              }
            }
          } catch (err) {
            reject(err);
          }
        });
      void runSqlCatalogIntrospection(
        info.dbInstanceId,
        MYSQL_CATALOG_QUERIES,
        runCbQuery,
        sink,
        info.database,
      ).catch(() => {});
    };

    for (const m of ["query", "execute"]) {
      patchMethod(conn, m, (orig) => (...args) => {
        if (sink.isInIntrospection()) return orig(...args);

        // Pool.query(sql, cb) in callback mysql2 delegates to conn.query(Command) on the
        // checked-out connection (either synchronously from idle pool or async on connect);
        // pass straight through without double-recording or widening.
        const firstArg = args[0];
        if (
          (!isPool && inMysqlPoolQueryAls.getStore() === true) ||
          (isObject(firstArg) && seenMysqlCommands.has(firstArg))
        ) {
          return sink.runInHookedDbConnect(
            { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
            () => orig(...args),
          );
        }

        const sqlText = extractMysqlSqlText(firstArg);
        const stmts =
          sqlText !== undefined
            ? parseSqlStatements(sqlText)
            : parseSqlStatements("UNPARSEABLE_WILDCARD");
        const isDdlBatch = stmts.some((s) => s.isDdl);

        const executeSyncOrAsync = (meta: PgCatalogMetadata | undefined): unknown => {
          if (isObject(firstArg)) seenMysqlCommands.add(firstArg);
          const { applySuccessEffects } = prepareBatchSqlExecution(
            conn,
            info.dbInstanceId,
            stmts,
            sink,
            meta,
          );
          const invalidateIfDdl = (): void => {
            if (isDdlBatch) {
              catalogCache.delete(info.dbInstanceId);
              if (!isPromiseConn) triggerCallbackWarmup();
            }
          };

          // Wrap function callbacks AND mysql2 Command.onResult callbacks.
          let { wrappedArgs, hasCallback } = wrapUserCallbackArgs(
            args,
            sink,
            applySuccessEffects,
            invalidateIfDdl,
          );
          if (!hasCallback && isRecord(firstArg) && typeof firstArg["onResult"] === "function") {
            const origOnResult = firstArg["onResult"];
            firstArg["onResult"] = function wrappedMysqlOnResult(
              this: unknown,
              err: unknown,
              ...rest: unknown[]
            ) {
              if (!err) applySuccessEffects();
              invalidateIfDdl();
              return runOutsideConnect(sink, () =>
                Reflect.apply(origOnResult, this, [err, ...rest]),
              );
            };
            hasCallback = true;
            wrappedArgs = args;
          }

          const invokeOrig = (): unknown =>
            sink.runInHookedDbConnect(
              { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
              () => orig(...wrappedArgs),
            );
          const res = isPool ? inMysqlPoolQueryAls.run(true, invokeOrig) : invokeOrig();
          if (isObject(res)) seenMysqlCommands.add(res);

          if (!hasCallback && isThenable(res)) {
            return Promise.resolve(res).then(
              (val) => {
                applySuccessEffects();
                invalidateIfDdl();
                return val;
              },
              (err: unknown) => {
                invalidateIfDdl();
                throw err;
              },
            );
          }

          // Callback mysql2 Query EventEmitter with no callback: apply effects on 'end' without error.
          if (!hasCallback && isObject(res)) {
            const onceFn = Reflect.get(res, "once");
            if (typeof onceFn === "function") {
              let hadError = false;
              Reflect.apply(onceFn, res, [
                "error",
                () => {
                  hadError = true;
                  invalidateIfDdl();
                },
              ]);
              Reflect.apply(onceFn, res, [
                "end",
                () => {
                  if (!hadError) applySuccessEffects();
                  invalidateIfDdl();
                },
              ]);
            }
          }
          return res;
        };

        if (isDdlBatch) return executeSyncOrAsync(undefined);

        const cachedMeta = catalogCache.get(info.dbInstanceId);
        // CRITICAL: Callback mysql2 MUST return the synchronous Query EventEmitter (never a Promise),
        // because mysql2 Pool.query() chains `conn.query(cmd).once('end', ...)`.
        if (!isPromiseConn) {
          if (cachedMeta) {
            return executeSyncOrAsync(cachedMeta);
          }
          triggerCallbackWarmup();
          const cbIdx = args.findIndex((a) => typeof a === "function");
          const inflightCatalog = catalogInFlight.get(info.dbInstanceId);
          // When a user callback is provided on a cold callback pool/conn, start the native
          // query synchronously (returning its Query EventEmitter immediately), and await
          // the in-flight catalog warmup before recording events and invoking userCb so
          // cold writes are never spuriously widened to '*'.
          if (cbIdx !== -1 && inflightCatalog !== undefined) {
            if (isObject(firstArg)) seenMysqlCommands.add(firstArg);
            const userCb = args[cbIdx];
            if (typeof userCb === "function") {
              const nextArgs = [...args];
              nextArgs[cbIdx] = function wrappedColdMysqlCb(
                this: unknown,
                err: unknown,
                ...rest: unknown[]
              ) {
                const finishWithMeta = (meta: PgCatalogMetadata): void => {
                  const { applySuccessEffects } = prepareBatchSqlExecution(
                    conn,
                    info.dbInstanceId,
                    stmts,
                    sink,
                    meta,
                  );
                  if (!err) applySuccessEffects();
                  runOutsideConnect(sink, () => Reflect.apply(userCb, this, [err, ...rest]));
                };
                const ready = catalogCache.get(info.dbInstanceId);
                if (ready) {
                  finishWithMeta(ready);
                  return;
                }
                void inflightCatalog.then(
                  (meta) => finishWithMeta(meta),
                  () =>
                    finishWithMeta(Object.assign(new PgCatalogMetadata(), { incomplete: true })),
                );
              };
              const invokeOrig = (): unknown =>
                sink.runInHookedDbConnect(
                  { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
                  () => orig(...nextArgs),
                );
              const res = isPool ? inMysqlPoolQueryAls.run(true, invokeOrig) : invokeOrig();
              if (isObject(res)) seenMysqlCommands.add(res);
              return res;
            }
          }
          const meta = Object.assign(new PgCatalogMetadata(), { incomplete: true });
          return executeSyncOrAsync(meta);
        }

        if (cachedMeta || typeof rawQueryFn !== "function") {
          const meta = cachedMeta ?? Object.assign(new PgCatalogMetadata(), { incomplete: true });
          return executeSyncOrAsync(meta);
        }

        return runSqlCatalogIntrospection(
          info.dbInstanceId,
          MYSQL_CATALOG_QUERIES,
          (q) =>
            sink.runInHookedDbConnect(
              { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
              () => Promise.resolve(Reflect.apply(rawQueryFn, conn, [q])),
            ),
          sink,
          info.database,
        ).then((freshMeta) => executeSyncOrAsync(freshMeta));
      });
    }

    // Wrap callback conn.promise() so promise-mode wrapper stays instrumented too.
    if (!isPromiseConn && typeof Reflect.get(conn, "promise") === "function") {
      patchMethod(conn, "promise", (orig) => (...args) => {
        const pConn = orig(...args);
        return isObject(pConn) ? wrapConn(pConn, info, true, isPool) : pConn;
      });
    }

    for (const [methodName, sqlKw] of [
      ["beginTransaction", "BEGIN"],
      ["commit", "COMMIT"],
      ["rollback", "ROLLBACK"],
    ] as const) {
      patchMethod(conn, methodName, (orig) => (...args) => {
        const apply = (): void => {
          prepareBatchSqlExecution(
            conn,
            info.dbInstanceId,
            parseSqlStatements(sqlKw),
            sink,
          ).applySuccessEffects();
        };
        const { wrappedArgs, hasCallback } = wrapUserCallbackArgs(args, sink, apply);
        const res = orig(...wrappedArgs);
        if (!hasCallback && isThenable(res)) {
          return Promise.resolve(res).then((val) => {
            apply();
            return val;
          });
        }
        return res;
      });
    }

    patchMethod(conn, "getConnection", (orig) => (...args) => {
      const cbIdx = args.findIndex((a) => typeof a === "function");
      if (cbIdx !== -1) {
        const userCb = args[cbIdx];
        if (typeof userCb === "function") {
          const nextArgs = [...args];
          nextArgs[cbIdx] = (err: unknown, c: unknown, ...rest: unknown[]) => {
            const wrappedC = isObject(c) ? wrapConn(c, info, isPromiseConn) : c;
            return runOutsideConnect(sink, () =>
              Reflect.apply(userCb, undefined, [err, wrappedC, ...rest]),
            );
          };
          return sink.runInHookedDbConnect(
            { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
            () => orig(...nextArgs),
          );
        }
      }
      const res = sink.runInHookedDbConnect(
        { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
        () => orig(...args),
      );
      if (isThenable(res)) {
        return Promise.resolve(res).then((c) => (isObject(c) ? wrapConn(c, info, true) : c));
      }
      return res;
    });

    wrappedExports.add(conn);
    if (!isPromiseConn) triggerCallbackWarmup();
    return conn;
  };

  for (const factoryName of ["createConnection", "createPool"]) {
    patchMethod(exported, factoryName, (orig) => (...args) => {
      const info = parseMysqlConnectionInfo(args[0]);
      if (sink.registerHookedDbEndpoint) {
        sink.registerHookedDbEndpoint(info.host, info.port, info.dbInstanceId);
      }
      sink.recordSocketEvent(info.host, info.port, true, info.dbInstanceId);
      const res = sink.runInHookedDbConnect(
        { dbInstanceId: info.dbInstanceId, host: info.host, port: info.port },
        () => orig(...args),
      );
      if (isThenable(res)) {
        return Promise.resolve(res).then((c) =>
          isObject(c) ? wrapConn(c, info, true, factoryName === "createPool") : c,
        );
      }
      if (isObject(res)) {
        const detectedPromise =
          isPromiseModule || typeof Reflect.get(res, "promise") !== "function";
        return wrapConn(res, info, detectedPromise, factoryName === "createPool");
      }
      return res;
    });
  }

  wrappedExports.add(exported);
  return exported;
}

// ---------------------------------------------------------------------------
// 6. CJS + ESM Auto-Hooking Installer (`Module._load` + `Module.registerHooks`)
// ---------------------------------------------------------------------------

function wrapUndiciExport(exported: unknown, sink: DbHookSink): unknown {
  if (!isObject(exported) || wrappedExports.has(exported)) return exported;
  for (const fnName of ["request", "fetch", "stream", "pipeline", "connect"]) {
    patchMethod(exported, fnName, (orig) => (...args) => {
      if (sink.onExternalSocket) sink.onExternalSocket();
      return orig(...args);
    });
  }
  const dispatcher = Reflect.get(exported, "Dispatcher");
  if (typeof dispatcher === "function") {
    const proto = Reflect.get(dispatcher, "prototype");
    if (isObject(proto)) {
      patchProtoMethod(
        proto,
        "dispatch",
        (orig) =>
          function patchedDispatch(this: unknown, ...args: unknown[]) {
            if (sink.onExternalSocket) sink.onExternalSocket();
            return orig.apply(this, args);
          },
      );
    }
  }
  wrappedExports.add(exported);
  return exported;
}

function isUnhookedDbRequest(reqName: string): boolean {
  if (UNHOOKED_DB_PACKAGES.has(reqName)) return true;
  for (const pkg of UNHOOKED_DB_PACKAGES) {
    if (reqName.startsWith(`${pkg}/`)) return true;
  }
  return UNHOOKED_DB_PATH_RE.test(reqName.replaceAll("\\", "/"));
}

function matchPackageKindFromRequest(reqName: string): string | undefined {
  if (reqName === "better-sqlite3") return "better-sqlite3";
  if (
    reqName === "pg" ||
    reqName === "pg/lib" ||
    reqName === "pg/lib/index.js" ||
    reqName === "pg/lib/client" ||
    reqName === "pg/lib/client.js" ||
    reqName === "pg/lib/pool" ||
    reqName === "pg/lib/pool.js"
  ) {
    return "pg";
  }
  if (reqName === "postgres") return "postgres";
  if (reqName === "mysql2") return "mysql2";
  if (reqName === "mysql2/promise" || reqName === "mysql2/promise.js") return "mysql2-promise";
  if (reqName === "undici") return "undici";

  // Match resolved absolute paths (used when ESM imports CJS packages via Module._load).
  const norm = reqName.replaceAll("\\", "/");
  if (/\/node_modules\/better-sqlite3\/(?:lib\/)?(?:index|database)\.[cm]?js$/.test(norm)) {
    return "better-sqlite3";
  }
  if (/\/node_modules\/pg\/lib\/(?:index|client|pool)\.[cm]?js$/.test(norm)) {
    return "pg";
  }
  if (/\/node_modules\/postgres\/(?:cjs\/)?src\/index\.[cm]?js$/.test(norm)) {
    return "postgres";
  }
  if (/\/node_modules\/mysql2\/index\.[cm]?js$/.test(norm)) {
    return "mysql2";
  }
  if (/\/node_modules\/mysql2\/promise\.[cm]?js$/.test(norm)) {
    return "mysql2-promise";
  }
  if (/\/node_modules\/undici\/index\.[cm]?js$/.test(norm)) {
    return "undici";
  }
  return undefined;
}

export function installDbAndPackageHooks(
  sink: DbHookSink,
  cjsRequire: NodeRequire,
  rawFs: Pick<RawFsSnapshot, "existsSync" | "realpathSync" | "statSync">,
  rawEnv?: NodeJS.ProcessEnv,
): void {
  try {
    const nodeSqliteMod: unknown = cjsRequire("node:sqlite");
    wrapNodeSqliteModule(nodeSqliteMod, sink, rawFs);
  } catch {
    // node:sqlite unavailable on older Node runtimes
  }

  const wrapLoadedPackage = (reqName: string, loaded: unknown): unknown => {
    const kind = matchPackageKindFromRequest(reqName);
    if (kind === "better-sqlite3") return wrapBetterSqlite3Export(loaded, sink, rawFs);
    if (kind === "pg") return wrapPgExport(loaded, sink, rawEnv);
    if (kind === "postgres") return wrapPostgresExport(loaded, sink, rawEnv);
    if (kind === "mysql2") return wrapMysql2Export(loaded, sink, false);
    if (kind === "mysql2-promise") return wrapMysql2Export(loaded, sink, true);
    if (kind === "undici") return wrapUndiciExport(loaded, sink);
    if (isUnhookedDbRequest(reqName) && sink.onUnhookedDb) {
      sink.onUnhookedDb();
    }
    return loaded;
  };

  // Hook CJS Module._load (handles both bare require() and ESM-translated CJS file paths)
  const mutableModule: unknown = cjsRequire("node:module");
  if (isObject(mutableModule)) {
    patchMethod(mutableModule, "_load", (orig) => (request, parent, isMain) => {
      const loaded = orig(request, parent, isMain);
      if (typeof request === "string") {
        return wrapLoadedPackage(request, loaded);
      }
      return loaded;
    });
  }

  // Hook ESM imports via Node 22.15+ synchronous Module.registerHooks so BOTH pure-ESM
  // packages (`postgres`) AND ESM default/named imports of CJS drivers (`better-sqlite3`,
  // `pg`, `mysql2`, `mysql2/promise`, `undici`) are guaranteed to be wrapped.
  const WRAP_FN_SYM = Symbol.for("sfci.nodePreload.wrapEsmDriver");
  Reflect.set(globalThis, WRAP_FN_SYM, (kind: string, mod: unknown) => {
    if (kind === "better-sqlite3") return wrapBetterSqlite3Export(mod, sink, rawFs);
    if (kind === "pg") return wrapPgExport(mod, sink, rawEnv);
    if (kind === "postgres") return wrapPostgresExport(mod, sink, rawEnv);
    if (kind === "mysql2") return wrapMysql2Export(mod, sink, false);
    if (kind === "mysql2-promise") return wrapMysql2Export(mod, sink, true);
    if (kind === "undici") return wrapUndiciExport(mod, sink);
    return mod;
  });

  const ESM_WRAP_SPECIFIERS = new Map<string, string>([
    ["better-sqlite3", "better-sqlite3"],
    ["pg", "pg"],
    ["postgres", "postgres"],
    ["mysql2", "mysql2"],
    ["mysql2/promise", "mysql2-promise"],
    ["mysql2/promise.js", "mysql2-promise"],
    ["undici", "undici"],
  ]);

  const registerHooksFn: unknown = Reflect.get(NodeModule, "registerHooks");
  if (typeof registerHooksFn === "function") {
    try {
      Reflect.apply(registerHooksFn, NodeModule, [
        {
          resolve(
            specifier: string,
            context: Record<string, unknown>,
            nextResolve: (s: string, c: Record<string, unknown>) => Record<string, unknown>,
          ) {
            const parentUrl = readString(context, "parentURL") ?? "";
            const conditions = context["conditions"];
            const isEsmImport = Array.isArray(conditions) && conditions.includes("import");
            const wrapKind = ESM_WRAP_SPECIFIERS.get(specifier);

            // CRITICAL: Only redirect ESM `import` (conditions includes "import") to virtual
            // `sfci-wrap:` ESM modules. CJS `require()` has condition "require" and MUST stay
            // on Module._load so `require('better-sqlite3')` returns the constructor directly
            // rather than an ESM `{ __esModule, default }` namespace.
            if (isEsmImport && wrapKind && !parentUrl.startsWith("sfci-wrap:")) {
              const resolved = nextResolve(specifier, context);
              const resolvedUrl = readString(resolved, "url");
              if (resolvedUrl) {
                return {
                  url: `sfci-wrap:${wrapKind}?orig=${encodeURIComponent(resolvedUrl)}`,
                  shortCircuit: true,
                };
              }
              return resolved;
            }

            // Resolve FIRST so optional probes (like pg probing optional `pg-native` in try/catch)
            // do not taint boot as unhooked-db when the package is not installed.
            const resolved = nextResolve(specifier, context);
            if (isUnhookedDbRequest(specifier) && sink.onUnhookedDb) {
              sink.onUnhookedDb();
            }
            return resolved;
          },
          load(
            url: string,
            context: Record<string, unknown>,
            nextLoad: (u: string, c: Record<string, unknown>) => Record<string, unknown>,
          ) {
            if (url.startsWith("sfci-wrap:")) {
              const qIdx = url.indexOf("?orig=");
              const kind = url.slice("sfci-wrap:".length, qIdx);
              const origUrl = decodeURIComponent(url.slice(qIdx + "?orig=".length));
              if (kind === "better-sqlite3" || kind === "postgres") {
                return {
                  format: "module",
                  shortCircuit: true,
                  source:
                    `import orig from ${JSON.stringify(origUrl)};\n` +
                    `const wrapped = globalThis[Symbol.for("sfci.nodePreload.wrapEsmDriver")](${JSON.stringify(kind)}, orig);\n` +
                    `export default wrapped;\n`,
                };
              }
              if (kind === "pg") {
                return {
                  format: "module",
                  shortCircuit: true,
                  // Never spread origNs on pg (would evaluate pg's lazy `.native` getter).
                  source:
                    `import * as origNs from ${JSON.stringify(origUrl)};\n` +
                    `const base = origNs.default ?? { Client: origNs.Client, Pool: origNs.Pool, Connection: origNs.Connection, types: origNs.types, defaults: origNs.defaults };\n` +
                    `const wrapped = globalThis[Symbol.for("sfci.nodePreload.wrapEsmDriver")]("pg", base);\n` +
                    `export const Client = wrapped.Client;\n` +
                    `export const Pool = wrapped.Pool;\n` +
                    `export const Connection = wrapped.Connection;\n` +
                    `export const types = wrapped.types;\n` +
                    `export const defaults = wrapped.defaults;\n` +
                    `export default wrapped;\n`,
                };
              }
              if (kind === "mysql2" || kind === "mysql2-promise") {
                return {
                  format: "module",
                  shortCircuit: true,
                  source:
                    `import * as origNs from ${JSON.stringify(origUrl)};\n` +
                    `const base = origNs.default ?? { ...origNs };\n` +
                    `const wrapped = globalThis[Symbol.for("sfci.nodePreload.wrapEsmDriver")](${JSON.stringify(kind)}, base);\n` +
                    `export const createConnection = wrapped.createConnection;\n` +
                    `export const createPool = wrapped.createPool;\n` +
                    `export const createPoolCluster = wrapped.createPoolCluster;\n` +
                    `export const format = wrapped.format;\n` +
                    `export const escape = wrapped.escape;\n` +
                    `export const escapeId = wrapped.escapeId;\n` +
                    `export default wrapped;\n`,
                };
              }
              if (kind === "undici") {
                return {
                  format: "module",
                  shortCircuit: true,
                  source:
                    `import * as origNs from ${JSON.stringify(origUrl)};\n` +
                    `const base = origNs.default ?? { ...origNs };\n` +
                    `const wrapped = globalThis[Symbol.for("sfci.nodePreload.wrapEsmDriver")]("undici", base);\n` +
                    `export const request = wrapped.request;\n` +
                    `export const fetch = wrapped.fetch;\n` +
                    `export const stream = wrapped.stream;\n` +
                    `export const pipeline = wrapped.pipeline;\n` +
                    `export const connect = wrapped.connect;\n` +
                    `export const Dispatcher = wrapped.Dispatcher;\n` +
                    `export const Agent = wrapped.Agent;\n` +
                    `export const Pool = wrapped.Pool;\n` +
                    `export const Client = wrapped.Client;\n` +
                    `export default wrapped;\n`,
                };
              }
            }
            if (UNHOOKED_DB_PATH_RE.test(url) && sink.onUnhookedDb) {
              sink.onUnhookedDb();
            }
            return nextLoad(url, context);
          },
        },
      ]);
    } catch {
      // Ignore if loader hooks cannot be registered in this environment
    }
  }
}
