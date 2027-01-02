import type {
  FileHashes,
  GraphMetadata,
  ResultCacheEntry,
  SelectionPlan,
  SelectionReason,
  TestFileBodyHashes,
  TestRecord,
} from "./types.ts";

export const CLOSURE_SCHEMA_VERSION = 1;

export type HashStringFn = (payload: string) => string;

export interface ClosureWorkspaceAccess {
  language: string;
  meta: GraphMetadata;
  globalHashes: Record<string, string>;
  /** Non-reversible fingerprint of active SFCI_HMAC_KEY (empty string when unset). */
  hmacKeyFingerprint: string;
  /** Resolve current AST FileHashes for a source file (undefined on missing or parse error). */
  getFileHashes: (relPath: string) => Promise<FileHashes | undefined>;
  /** Resolve current raw file hash (content SHA-256, "MISSING", or undefined). */
  getRawFileHash: (relPath: string) => string | undefined;
  /** Optional per-test body decomposition for test files. */
  getTestFileBodies?: (relPath: string) => Promise<TestFileBodyHashes | undefined>;
  /**
   * Optional fail-closed predicate proving `relPath` is isolated for per-test body identity
   * (recorded `testFileBodies[relPath]` exists, file is not structurally bypassed, and every
   * test in `relPath` touches only proven-stateless repo modules with zero shared-state risk).
   * When omitted or returning `false`, `computeClosureDigest` binds the raw full test file hash.
   */
  isTestFileBodyIsolated?: (relPath: string) => Promise<boolean> | boolean;
  /** Resolve current directory listing hash (or "MISSING" / undefined). */
  getDirHash: (relPath: string) => string | undefined;
  /** Resolve current keyed HMAC digest (or explicit null when unset) for a non-secret env key. */
  getEnvDigest: (key: string) => string | null | undefined;
}

export function isMissingSnapshotProbe(relPath: string, hash: string | undefined): boolean {
  if (hash !== "MISSING") return false;
  return (
    relPath === "__snapshots__" ||
    relPath.endsWith("/__snapshots__") ||
    relPath.includes("__snapshots__/")
  );
}

export function isRecordCacheIneligible(record: TestRecord): boolean {
  return Boolean(
    record.unskippable ||
      record.skipped ||
      (record.dbReads !== undefined && record.dbReads.length > 0) ||
      (record.dbWrites !== undefined && record.dbWrites.length > 0) ||
      (record.mutates !== undefined && record.mutates.length > 0),
  );
}

export function splitFunctionEdge(
  edge: string,
  hasFile: (relPath: string) => boolean,
): { fileRel: string; symbol: string } | undefined {
  for (let sep = edge.lastIndexOf("::"); sep > 0; sep = edge.lastIndexOf("::", sep - 1)) {
    if (sep + 2 >= edge.length) continue;
    const candidate = edge.slice(0, sep);
    if (hasFile(candidate)) {
      return { fileRel: candidate, symbol: edge.slice(sep + 2) };
    }
  }
  const firstSep = edge.indexOf("::");
  if (firstSep > 0 && firstSep + 2 < edge.length) {
    return { fileRel: edge.slice(0, firstSep), symbol: edge.slice(firstSep + 2) };
  }
  return undefined;
}

/**
 * Resolve the canonical body hash key for a test inside `TestFileBodyHashes.bodies`.
 * Handles Vitest / node-test `fullName`, pytest `TestClass.test_fn` (including parametrized `[...]`),
 * and Rust `mod::test_fn`.
 */
export function resolveTestBodyKey(
  test: { id: string; file: string; name: string },
  bodies: Record<string, string>,
): string | undefined {
  if (Object.hasOwn(bodies, test.name)) return test.name;
  const prefix = `${test.file}::`;
  const suffix = test.id.startsWith(prefix) ? test.id.slice(prefix.length) : undefined;
  if (suffix !== undefined) {
    if (Object.hasOwn(bodies, suffix)) return suffix;
    const dotSuffix = suffix.replaceAll("::", ".");
    if (Object.hasOwn(bodies, dotSuffix)) return dotSuffix;
    const bracketIdx = suffix.indexOf("[");
    if (bracketIdx > 0) {
      const base = suffix.slice(0, bracketIdx);
      if (Object.hasOwn(bodies, base)) return base;
      const dotBase = base.replaceAll("::", ".");
      if (Object.hasOwn(bodies, dotBase)) return dotBase;
    }
  }
  const nameBracket = test.name.indexOf("[");
  if (nameBracket > 0) {
    const baseName = test.name.slice(0, nameBracket);
    if (Object.hasOwn(bodies, baseName)) return baseName;
  }
  return undefined;
}

function metadataMatches(a: GraphMetadata, b: GraphMetadata): boolean {
  return (
    (a.scope ?? ".") === (b.scope ?? ".") &&
    a.os === b.os &&
    (a.arch ?? "") === (b.arch ?? "") &&
    a.runtimeVersion === b.runtimeVersion &&
    a.adapterVersion === b.adapterVersion &&
    Boolean(a.e2eMode) === Boolean(b.e2eMode)
  );
}

/**
 * Compute a deterministic content-addressed SHA-256 closure digest for a passing `TestRecord`
 * evaluated against the workspace's live inputs on disk.
 *
 * Returns `undefined` whenever soundness cannot be proven:
 * - `record.unskippable` is true
 * - Any referenced module/function source file is missing or fails to parse
 * - `record.envKeys` is non-empty but no HMAC key is active (or env digest is unavailable)
 * - The test file itself is missing on disk
 */
export async function computeClosureDigest(
  record: TestRecord,
  ws: ClosureWorkspaceAccess,
  hashString: HashStringFn,
): Promise<string | undefined> {
  if (isRecordCacheIneligible(record) || ws.meta.e2eMode === true) {
    return undefined;
  }

  if (record.envKeys.length > 0 && !ws.hmacKeyFingerprint) {
    return undefined;
  }

  const rawTestFileHash = ws.getRawFileHash(record.file);
  if (!rawTestFileHash || rawTestFileHash === "MISSING" || rawTestFileHash === "NOT_A_FILE") {
    return undefined;
  }

  const fileHashCache = new Map<string, FileHashes | null>();
  const loadFileHashes = async (rel: string): Promise<FileHashes | undefined> => {
    const cached = fileHashCache.get(rel);
    if (cached !== undefined) return cached ?? undefined;
    const computed = await ws.getFileHashes(rel);
    fileHashCache.set(rel, computed ?? null);
    return computed;
  };

  let recordStateless = record.envKeys.length === 0;

  const moduleDigests: Array<[string, string]> = [];
  for (const modRel of [...new Set(record.modules)].sort()) {
    const fh = await loadFileHashes(modRel);
    if (fh) {
      if (fh.stateless !== true) recordStateless = false;
      moduleDigests.push([modRel, `ast:${fh.module}`]);
    } else {
      recordStateless = false;
      const raw = ws.getRawFileHash(modRel);
      if (!raw || raw === "MISSING" || raw === "NOT_A_FILE") return undefined;
      moduleDigests.push([modRel, `raw:${raw}`]);
    }
  }

  const functionDigests: Array<[string, string]> = [];
  for (const edge of [...new Set(record.functions)].sort()) {
    // Try candidate file prefixes against loaded or hashable files
    let matchedFile: string | undefined;
    let matchedSymbol: string | undefined;
    let matchedHashes: FileHashes | undefined;
    for (let sep = edge.lastIndexOf("::"); sep > 0; sep = edge.lastIndexOf("::", sep - 1)) {
      if (sep + 2 >= edge.length) continue;
      const candFile = edge.slice(0, sep);
      const fh = await loadFileHashes(candFile);
      if (fh) {
        matchedFile = candFile;
        matchedSymbol = edge.slice(sep + 2);
        matchedHashes = fh;
        break;
      }
    }
    if (!matchedFile || !matchedSymbol || !matchedHashes) {
      return undefined;
    }
    if (matchedHashes.stateless !== true) {
      recordStateless = false;
    }
    if (matchedSymbol === "<module>") {
      functionDigests.push([edge, `mod:${matchedHashes.module}`]);
    } else if (Object.hasOwn(matchedHashes.functions, matchedSymbol)) {
      const fnHash = matchedHashes.functions[matchedSymbol];
      if (fnHash === undefined) return undefined;
      functionDigests.push([edge, `fn:${fnHash}`]);
    } else {
      // Unmapped runtime symbol (e.g. anonymous closure or macro): pin to full normalized AST
      functionDigests.push([edge, `unmapped:${matchedHashes.full}`]);
    }
  }

  const assetDigests: Array<[string, string]> = [];
  for (const assetRel of [...new Set(record.assets)].sort()) {
    const assetHash = ws.getRawFileHash(assetRel);
    if (!assetHash || assetHash === "NOT_A_FILE") {
      return undefined;
    }
    if (!isMissingSnapshotProbe(assetRel, assetHash)) {
      recordStateless = false;
    }
    assetDigests.push([assetRel, assetHash]);
  }

  const dirDigests: Array<[string, string]> = [];
  for (const dirRel of [...new Set(record.dirReads)].sort()) {
    const dirHash = ws.getDirHash(dirRel);
    if (!dirHash || dirHash === "NOT_A_DIR") {
      return undefined;
    }
    if (!isMissingSnapshotProbe(dirRel, dirHash)) {
      recordStateless = false;
    }
    dirDigests.push([dirRel, dirHash]);
  }

  const envDigests: Array<[string, string | null]> = [];
  for (const envKey of [...new Set(record.envKeys)].sort()) {
    const digest = ws.getEnvDigest(envKey);
    if (digest === undefined) return undefined;
    envDigests.push([envKey, digest]);
  }

  let testIdentity:
    | { kind: "body"; skeleton: string; body: string }
    | { kind: "file"; hash: string } = { kind: "file", hash: rawTestFileHash };

  if (
    recordStateless &&
    ws.getTestFileBodies &&
    ws.isTestFileBodyIsolated &&
    (await ws.isTestFileBodyIsolated(record.file)) === true
  ) {
    const bodyHashes = await ws.getTestFileBodies(record.file);
    if (bodyHashes) {
      const bodyKey = resolveTestBodyKey(record, bodyHashes.bodies);
      const bodyHash = bodyKey !== undefined ? bodyHashes.bodies[bodyKey] : undefined;
      if (bodyHash !== undefined) {
        testIdentity = { kind: "body", skeleton: bodyHashes.skeleton, body: bodyHash };
      }
    }
  }

  const globalEntries = Object.keys(ws.globalHashes)
    .sort()
    .map((k): [string, string] => [k, ws.globalHashes[k] ?? ""]);

  const canonical = {
    v: CLOSURE_SCHEMA_VERSION,
    language: ws.language,
    meta: {
      scope: ws.meta.scope ?? ".",
      os: ws.meta.os,
      arch: ws.meta.arch ?? "",
      runtimeVersion: ws.meta.runtimeVersion,
      adapterVersion: ws.meta.adapterVersion,
    },
    testId: record.id,
    file: record.file,
    name: record.name,
    testIdentity,
    globalHashes: globalEntries,
    hmacKeyFingerprint: record.envKeys.length > 0 ? ws.hmacKeyFingerprint : "",
    modules: moduleDigests,
    functions: functionDigests,
    assets: assetDigests,
    dirReads: dirDigests,
    env: envDigests,
  };

  return hashString(JSON.stringify(canonical));
}

export interface CacheHitReason {
  selection: SelectionReason;
  closureDigest: string;
  passedAt: string;
  entry: ResultCacheEntry;
}

export interface ResultCachePartition {
  cacheHits: CacheHitReason[];
  toExecute: SelectionReason[];
}

/**
 * Partition a `SelectionPlan`'s selected tests into proven content-addressed cache hits and
 * tests that must still execute.
 *
 * Soundness invariant: NEVER bypasses `plan.runAll === true` (missing graph, global input change,
 * unrecognized file change, conftest change, stale baseCommit, etc.).
 */
export async function partitionByResultCache(
  plan: SelectionPlan,
  candidatesByTestId: ReadonlyMap<string, readonly ResultCacheEntry[]>,
  ws: ClosureWorkspaceAccess,
  hashString: HashStringFn,
  currentRecordsByTestId: ReadonlyMap<string, TestRecord>,
): Promise<ResultCachePartition> {
  if (plan.runAll || plan.selected.length === 0 || ws.meta.e2eMode === true) {
    return { cacheHits: [], toExecute: [...plan.selected] };
  }

  const cacheHits: CacheHitReason[] = [];
  const toExecute: SelectionReason[] = [];

  for (const sel of plan.selected) {
    const currentRec = currentRecordsByTestId.get(sel.testId);
    if (
      (currentRec !== undefined && isRecordCacheIneligible(currentRec)) ||
      sel.testId === sel.file ||
      sel.testId.endsWith("::<file>") ||
      sel.testId.endsWith("::<new-file>")
    ) {
      toExecute.push(sel);
      continue;
    }
    const candidates = candidatesByTestId.get(sel.testId);
    if (!candidates || candidates.length === 0) {
      toExecute.push(sel);
      continue;
    }

    let matched: CacheHitReason | undefined;
    for (const entry of candidates) {
      if (isRecordCacheIneligible(entry.record) || entry.meta.e2eMode === true) continue;
      if (entry.language !== ws.language) continue;
      if (!metadataMatches(entry.meta, ws.meta)) continue;
      if (
        entry.testId !== sel.testId ||
        entry.file !== sel.file ||
        entry.name !== sel.name ||
        entry.record.id !== sel.testId ||
        entry.record.file !== sel.file ||
        entry.record.name !== sel.name
      ) {
        continue;
      }
      if (
        entry.record.envKeys.length > 0 &&
        (!ws.hmacKeyFingerprint || entry.hmacKeyFingerprint !== ws.hmacKeyFingerprint)
      ) {
        continue;
      }

      const liveDigest = await computeClosureDigest(entry.record, ws, hashString);
      if (liveDigest !== undefined && liveDigest === entry.closureDigest) {
        matched = {
          selection: sel,
          closureDigest: liveDigest,
          passedAt: entry.passedAt,
          entry,
        };
        break;
      }
    }

    if (matched) {
      cacheHits.push(matched);
    } else {
      toExecute.push(sel);
    }
  }

  return { cacheHits, toExecute };
}
