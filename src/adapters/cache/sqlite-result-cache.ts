import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { DatabaseSync } from "node:sqlite";
import * as NodeZlib from "node:zlib";
import type {
  GraphMetadata,
  ResultCacheEntry,
  ResultCachePort,
  TestRecord,
} from "../../domain/types.ts";
import {
  collectSecretNeedles,
  findLeakedSecretInJson,
  redactTextWithNeedles,
} from "../shared/secret-scrub.ts";

const DEFAULT_MAX_PER_TEST = 8;
const DEFAULT_MAX_TOTAL_ROWS = 50_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function parseTestRecord(raw: unknown): TestRecord | undefined {
  if (!isRecord(raw)) return undefined;
  const id = raw["id"];
  const file = raw["file"];
  const name = raw["name"];
  const durationMs = raw["durationMs"];
  const modules = raw["modules"];
  const functions = raw["functions"];
  const assets = raw["assets"];
  const envKeys = raw["envKeys"];
  const dirReads = raw["dirReads"];
  const dbReads = raw["dbReads"];
  const dbWrites = raw["dbWrites"];
  const mutates = raw["mutates"];
  const unskippable = raw["unskippable"];
  const skipped = raw["skipped"];
  if (
    typeof id !== "string" ||
    typeof file !== "string" ||
    typeof name !== "string" ||
    typeof durationMs !== "number" ||
    !isStringArray(modules) ||
    !isStringArray(functions) ||
    !isStringArray(assets) ||
    !isStringArray(envKeys) ||
    !isStringArray(dirReads) ||
    (dbReads !== undefined && !isStringArray(dbReads)) ||
    (dbWrites !== undefined && !isStringArray(dbWrites)) ||
    (mutates !== undefined && !isStringArray(mutates)) ||
    typeof unskippable !== "boolean" ||
    (skipped !== undefined && typeof skipped !== "boolean")
  ) {
    return undefined;
  }
  return {
    id,
    file,
    name,
    durationMs,
    modules,
    functions,
    assets,
    envKeys,
    dirReads,
    ...(dbReads !== undefined ? { dbReads } : {}),
    ...(dbWrites !== undefined ? { dbWrites } : {}),
    ...(mutates !== undefined ? { mutates } : {}),
    unskippable,
    ...(skipped ? { skipped: true } : {}),
  };
}

function parseMetadata(raw: unknown): GraphMetadata | undefined {
  if (!isRecord(raw)) return undefined;
  const os = raw["os"];
  const runtimeVersion = raw["runtimeVersion"];
  const adapterVersion = raw["adapterVersion"];
  if (
    typeof os !== "string" ||
    typeof runtimeVersion !== "string" ||
    typeof adapterVersion !== "string"
  ) {
    return undefined;
  }
  const scope = raw["scope"];
  const arch = raw["arch"];
  const e2eMode = raw["e2eMode"];
  if (scope !== undefined && typeof scope !== "string") return undefined;
  if (arch !== undefined && typeof arch !== "string") return undefined;
  if (e2eMode !== undefined && typeof e2eMode !== "boolean") return undefined;
  return {
    os,
    runtimeVersion,
    adapterVersion,
    ...(scope !== undefined ? { scope } : {}),
    ...(arch !== undefined ? { arch } : {}),
    ...(e2eMode !== undefined ? { e2eMode } : {}),
  };
}

export function validateResultCacheEntry(raw: unknown): ResultCacheEntry | undefined {
  if (!isRecord(raw)) return undefined;
  const closureDigest = raw["closureDigest"];
  const language = raw["language"];
  const scope = raw["scope"];
  const testId = raw["testId"];
  const file = raw["file"];
  const name = raw["name"];
  const hmacKeyFingerprint = raw["hmacKeyFingerprint"];
  const passedAt = raw["passedAt"];
  const durationMs = raw["durationMs"];
  const record = parseTestRecord(raw["record"]);
  const meta = parseMetadata(raw["meta"]);
  if (
    typeof closureDigest !== "string" ||
    !closureDigest ||
    typeof language !== "string" ||
    !language ||
    typeof scope !== "string" ||
    !scope ||
    typeof testId !== "string" ||
    !testId ||
    typeof file !== "string" ||
    !file ||
    typeof name !== "string" ||
    typeof hmacKeyFingerprint !== "string" ||
    typeof passedAt !== "string" ||
    typeof durationMs !== "number" ||
    !record ||
    !meta
  ) {
    return undefined;
  }
  // Never admit unskippable, skipped/ignored, E2E, DB/state-mutating, or identity-mismatched entries
  if (
    meta.e2eMode === true ||
    record.unskippable ||
    record.skipped ||
    (record.dbReads !== undefined && record.dbReads.length > 0) ||
    (record.dbWrites !== undefined && record.dbWrites.length > 0) ||
    (record.mutates !== undefined && record.mutates.length > 0) ||
    record.id !== testId ||
    record.file !== file ||
    record.name !== name
  ) {
    return undefined;
  }
  return {
    closureDigest,
    language,
    scope,
    testId,
    file,
    name,
    record,
    hmacKeyFingerprint,
    meta,
    passedAt,
    durationMs,
  };
}

export interface SqliteResultCacheOptions {
  maxPerTest?: number | undefined;
  maxTotalRows?: number | undefined;
}

/**
 * Local SQLite content-addressed test result cache powered by Node's built-in `node:sqlite`.
 * Single-file storage (`.sfci/results.sqlite`) designed to work seamlessly with both local
 * dev/agent loops and GitHub Actions `actions/cache` without extra infrastructure.
 */
function encodeRecordText(recordJson: string): string {
  const compressed = NodeZlib.deflateRawSync(Buffer.from(recordJson, "utf-8"));
  if (compressed.length + 3 < recordJson.length) {
    return `z:${compressed.toString("base64")}`;
  }
  return recordJson;
}

function decodeRecordText(stored: string): string {
  if (stored.startsWith("z:")) {
    return NodeZlib.inflateRawSync(Buffer.from(stored.slice(2), "base64")).toString("utf-8");
  }
  return stored;
}

export class SqliteResultCache implements ResultCachePort {
  private readonly dbPath: string;
  private readonly maxPerTest: number;
  private readonly maxTotalRows: number;

  constructor(dbPath: string, opts: SqliteResultCacheOptions = {}) {
    this.dbPath = NodePath.resolve(dbPath);
    this.maxPerTest = opts.maxPerTest ?? DEFAULT_MAX_PER_TEST;
    this.maxTotalRows = opts.maxTotalRows ?? DEFAULT_MAX_TOTAL_ROWS;
  }

  private openDb(createIfMissing: boolean): DatabaseSync | undefined {
    if (!createIfMissing && !NodeFS.existsSync(this.dbPath)) {
      return undefined;
    }
    if (createIfMissing) {
      NodeFS.mkdirSync(NodePath.dirname(this.dbPath), { recursive: true });
    }
    const db = new DatabaseSync(this.dbPath);
    db.exec(`
      PRAGMA journal_mode = DELETE;
      PRAGMA synchronous = NORMAL;
      CREATE TABLE IF NOT EXISTS result_cache (
        language TEXT NOT NULL,
        scope TEXT NOT NULL,
        test_id TEXT NOT NULL,
        closure_digest TEXT NOT NULL,
        file TEXT NOT NULL,
        name TEXT NOT NULL,
        record_json TEXT NOT NULL,
        meta_json TEXT NOT NULL,
        hmac_key_fingerprint TEXT NOT NULL,
        passed_at TEXT NOT NULL,
        duration_ms REAL NOT NULL,
        last_hit_at TEXT NOT NULL,
        PRIMARY KEY (language, scope, test_id, closure_digest)
      );
      CREATE INDEX IF NOT EXISTS idx_result_cache_lookup
        ON result_cache (language, scope, test_id, last_hit_at DESC);
      CREATE INDEX IF NOT EXISTS idx_result_cache_lru
        ON result_cache (last_hit_at ASC);
    `);
    return db;
  }

  async lookup(
    language: string,
    scope: string,
    testIds: readonly string[],
  ): Promise<Map<string, ResultCacheEntry[]>> {
    const out = new Map<string, ResultCacheEntry[]>();
    if (testIds.length === 0) return out;
    let db: DatabaseSync | undefined;
    try {
      db = this.openDb(false);
      if (!db) return out;
      const stmt = db.prepare(`
        SELECT closure_digest, file, name, record_json, meta_json, hmac_key_fingerprint, passed_at, duration_ms
        FROM result_cache
        WHERE language = ? AND scope = ? AND test_id = ?
        ORDER BY last_hit_at DESC
        LIMIT ?
      `);
      for (const testId of testIds) {
        const rows = stmt.all(language, scope, testId, this.maxPerTest);
        const list: ResultCacheEntry[] = [];
        for (const row of rows) {
          if (!isRecord(row)) continue;
          const recordRaw = typeof row["record_json"] === "string" ? row["record_json"] : "";
          const metaRaw = typeof row["meta_json"] === "string" ? row["meta_json"] : "";
          let parsedRecord: unknown;
          let parsedMeta: unknown;
          try {
            parsedRecord = JSON.parse(decodeRecordText(recordRaw));
            parsedMeta = JSON.parse(metaRaw);
          } catch {
            continue;
          }
          const validated = validateResultCacheEntry({
            closureDigest: row["closure_digest"],
            language,
            scope,
            testId,
            file: row["file"],
            name: row["name"],
            record: parsedRecord,
            meta: parsedMeta,
            hmacKeyFingerprint: row["hmac_key_fingerprint"],
            passedAt: row["passed_at"],
            durationMs: row["duration_ms"],
          });
          if (validated) list.push(validated);
        }
        if (list.length > 0) out.set(testId, list);
      }
      return out;
    } catch (err) {
      process.stderr.write(
        `sfci: warning: failed to read SQLite result cache (${err instanceof Error ? err.message : String(err)}); failing open.\n`,
      );
      return new Map();
    } finally {
      try {
        db?.close();
      } catch {
        // ignore close error
      }
    }
  }

  async store(entries: readonly ResultCacheEntry[]): Promise<void> {
    if (entries.length === 0) return;
    const needles = collectSecretNeedles();
    const safeEntries: Array<{
      entry: ResultCacheEntry;
      recordJson: string;
      metaJson: string;
    }> = [];

    for (const raw of entries) {
      const entry = validateResultCacheEntry(raw);
      if (!entry || entry.record.unskippable) continue;
      // If secret redaction would alter testId or name, skip caching (secret-bearing test is never cached)
      if (
        redactTextWithNeedles(entry.testId, needles).changed ||
        redactTextWithNeedles(entry.name, needles).changed
      ) {
        continue;
      }
      const recordJson = JSON.stringify(entry.record);
      const metaJson = JSON.stringify(entry.meta);
      const combined = `${entry.testId}\n${entry.file}\n${entry.name}\n${recordJson}\n${metaJson}`;
      const leaked = findLeakedSecretInJson(combined, needles);
      if (leaked !== undefined) {
        process.stderr.write(
          `sfci: warning: result cache entry matched secret-like env value (${leaked}); skipping entry.\n`,
        );
        continue;
      }
      safeEntries.push({ entry, recordJson, metaJson });
    }

    if (safeEntries.length === 0) return;

    let db: DatabaseSync | undefined;
    try {
      db = this.openDb(true);
      if (!db) return;
      const now = new Date().toISOString();
      const upsert = db.prepare(`
        INSERT INTO result_cache (
          language, scope, test_id, closure_digest, file, name,
          record_json, meta_json, hmac_key_fingerprint, passed_at, duration_ms, last_hit_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(language, scope, test_id, closure_digest) DO UPDATE SET
          record_json = excluded.record_json,
          meta_json = excluded.meta_json,
          passed_at = excluded.passed_at,
          duration_ms = excluded.duration_ms,
          last_hit_at = excluded.last_hit_at
      `);
      const prunePerTest = db.prepare(`
        DELETE FROM result_cache
        WHERE language = ? AND scope = ? AND test_id = ?
          AND closure_digest NOT IN (
            SELECT closure_digest FROM result_cache
            WHERE language = ? AND scope = ? AND test_id = ?
            ORDER BY last_hit_at DESC
            LIMIT ?
          )
      `);

      db.exec("BEGIN IMMEDIATE");
      try {
        for (const { entry, recordJson, metaJson } of safeEntries) {
          upsert.run(
            entry.language,
            entry.scope,
            entry.testId,
            entry.closureDigest,
            entry.file,
            entry.name,
            encodeRecordText(recordJson),
            metaJson,
            entry.hmacKeyFingerprint,
            entry.passedAt,
            entry.durationMs,
            now,
          );
          prunePerTest.run(
            entry.language,
            entry.scope,
            entry.testId,
            entry.language,
            entry.scope,
            entry.testId,
            this.maxPerTest,
          );
        }

        const countRow = db.prepare("SELECT COUNT(*) AS cnt FROM result_cache").get();
        const total =
          isRecord(countRow) && typeof countRow["cnt"] === "number" ? countRow["cnt"] : 0;
        if (total > this.maxTotalRows) {
          const excess = total - this.maxTotalRows;
          db.prepare(`
            DELETE FROM result_cache WHERE rowid IN (
              SELECT rowid FROM result_cache ORDER BY last_hit_at ASC LIMIT ?
            )
          `).run(excess);
        }
        db.exec("COMMIT");
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }
    } catch (err) {
      process.stderr.write(
        `sfci: warning: failed to write SQLite result cache (${err instanceof Error ? err.message : String(err)}); recreating on next run.\n`,
      );
      try {
        db?.close();
      } catch {
        // ignore
      }
      db = undefined;
      NodeFS.rmSync(this.dbPath, { force: true });
    } finally {
      try {
        db?.close();
      } catch {
        // ignore
      }
    }
  }
}
