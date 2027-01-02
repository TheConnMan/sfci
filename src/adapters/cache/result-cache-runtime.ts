import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import {
  type ClosureWorkspaceAccess,
  computeClosureDigest,
  isMissingSnapshotProbe,
  isRecordCacheIneligible,
  partitionByResultCache,
  type ResultCachePartition,
} from "../../domain/closure.ts";
import { isTestRecordStatelessIsolated, mergeDuplicateTestRecords } from "../../domain/selector.ts";
import type {
  AstHasherPort,
  DependencyGraph,
  FileHashes,
  GraphMetadata,
  ResultCacheEntry,
  ResultCachePort,
  SelectionPlan,
  SelectionReason,
  TestFileBodyHashes,
  TestRecord,
} from "../../domain/types.ts";
import {
  AMBIENT_ENV_SENTINEL,
  hashDirListing,
  hashRawFile,
  hmacEnvValue,
  hmacKeyFingerprint,
  resolveEnvValueForHmac,
} from "../shared/crypto.ts";
import { collectSecretNeedles, redactTextWithNeedles } from "../shared/secret-scrub.ts";

function sha256Hex(payload: string): string {
  return NodeCrypto.createHash("sha256").update(payload, "utf-8").digest("hex");
}

function resolveRecordedPath(gitRoot: string, recorded: string): string {
  return NodePath.isAbsolute(recorded) ? recorded : NodePath.join(gitRoot, recorded);
}

export interface WorkspaceClosureOptions {
  gitRoot: string;
  language: string;
  meta: GraphMetadata;
  globalHashes: Record<string, string>;
  hasher: AstHasherPort;
  /** Optional precomputed AST file hashes to avoid duplicate hashing across candidate checks. */
  precomputedFileHashes?: ReadonlyMap<string, FileHashes> | undefined;
  /** Optional precomputed test file body hashes. */
  precomputedTestBodies?: ReadonlyMap<string, TestFileBodyHashes | null> | undefined;
  /** All known tests in the current graph/run, used to verify file-wide stateless isolation. */
  referenceTests?: readonly TestRecord[] | undefined;
  /** Recorded testFileBodies from the current graph/run (required for body-isolated digests). */
  recordedTestFileBodies?: Readonly<Record<string, TestFileBodyHashes>> | undefined;
  /** Structurally changed test files that must bypass body-isolated digest reuse. */
  bypassFiles?: ReadonlySet<string> | undefined;
}

/**
 * Create a memoized live-disk `ClosureWorkspaceAccess` that hashes every module, function,
 * test body, asset, directory listing, and HMAC env digest from current workspace state.
 */
export function createWorkspaceClosureAccess(
  opts: WorkspaceClosureOptions,
): ClosureWorkspaceAccess {
  const activeHmacKey = process.env["SFCI_HMAC_KEY"] ?? "";
  const activeFingerprint = activeHmacKey ? hmacKeyFingerprint(activeHmacKey) : "";
  const fileCache = new Map<string, FileHashes | null>(opts.precomputedFileHashes ?? []);
  const bodyCache = new Map<string, TestFileBodyHashes | null>(opts.precomputedTestBodies ?? []);
  const rawCache = new Map<string, string>();
  const dirCache = new Map<string, string>();
  const envCache = new Map<string, string | null>();
  const isolationCache = new Map<string, boolean>();
  const testsByFile = new Map<string, TestRecord[]>();
  for (const t of opts.referenceTests ?? []) {
    const list = testsByFile.get(t.file) ?? [];
    list.push(t);
    testsByFile.set(t.file, list);
  }

  const getFileHashes = async (relPath: string): Promise<FileHashes | undefined> => {
    const cached = fileCache.get(relPath);
    if (cached !== undefined) return cached ?? undefined;
    if (!opts.hasher.canHash(relPath)) {
      fileCache.set(relPath, null);
      return undefined;
    }
    const abs = resolveRecordedPath(opts.gitRoot, relPath);
    try {
      if (!NodeFS.existsSync(abs) || !NodeFS.statSync(abs).isFile()) {
        fileCache.set(relPath, null);
        return undefined;
      }
      const code = NodeFS.readFileSync(abs, "utf-8");
      const hashed = await opts.hasher.hashSource(relPath, code);
      fileCache.set(relPath, hashed);
      return hashed;
    } catch {
      fileCache.set(relPath, null);
      return undefined;
    }
  };

  const getRawFileHash = (relPath: string): string => {
    const cached = rawCache.get(relPath);
    if (cached !== undefined) return cached;
    const h = hashRawFile(resolveRecordedPath(opts.gitRoot, relPath));
    rawCache.set(relPath, h);
    return h;
  };

  const getTestFileBodies = async (relPath: string): Promise<TestFileBodyHashes | undefined> => {
    if (!opts.hasher.hashTestFile) return undefined;
    const cached = bodyCache.get(relPath);
    if (cached !== undefined) return cached ?? undefined;
    const abs = resolveRecordedPath(opts.gitRoot, relPath);
    try {
      if (!NodeFS.existsSync(abs) || !NodeFS.statSync(abs).isFile()) {
        bodyCache.set(relPath, null);
        return undefined;
      }
      const code = NodeFS.readFileSync(abs, "utf-8");
      const bodies = await opts.hasher.hashTestFile(relPath, code);
      bodyCache.set(relPath, bodies ?? null);
      return bodies;
    } catch {
      bodyCache.set(relPath, null);
      return undefined;
    }
  };

  const getDirHash = (relPath: string): string => {
    const cached = dirCache.get(relPath);
    if (cached !== undefined) return cached;
    const h = hashDirListing(resolveRecordedPath(opts.gitRoot, relPath));
    dirCache.set(relPath, h);
    return h;
  };

  const isTestFileBodyIsolated = async (relPath: string): Promise<boolean> => {
    const cached = isolationCache.get(relPath);
    if (cached !== undefined) return cached;

    const finish = (val: boolean): boolean => {
      isolationCache.set(relPath, val);
      return val;
    };

    if (opts.bypassFiles?.has(relPath)) return finish(false);
    if (!opts.recordedTestFileBodies || !Object.hasOwn(opts.recordedTestFileBodies, relPath)) {
      return finish(false);
    }
    const fileTests = testsByFile.get(relPath);
    if (!fileTests || fileTests.length === 0) return finish(false);

    const liveBodies = await getTestFileBodies(relPath);
    if (!liveBodies) return finish(false);

    for (const t of fileTests) {
      if (isRecordCacheIneligible(t) || t.envKeys.length > 0) return finish(false);
      for (const a of t.assets) {
        if (!isMissingSnapshotProbe(a, getRawFileHash(a))) return finish(false);
      }
      for (const d of t.dirReads) {
        if (!isMissingSnapshotProbe(d, getDirHash(d))) return finish(false);
      }
      for (const m of t.modules) {
        const fh = await getFileHashes(m);
        if (fh?.stateless !== true) return finish(false);
      }
      for (const edge of t.functions) {
        let matched: FileHashes | undefined;
        for (let sep = edge.lastIndexOf("::"); sep > 0; sep = edge.lastIndexOf("::", sep - 1)) {
          if (sep + 2 >= edge.length) continue;
          const fh = await getFileHashes(edge.slice(0, sep));
          if (fh) {
            matched = fh;
            break;
          }
        }
        if (matched?.stateless !== true) return finish(false);
      }
    }

    return finish(true);
  };

  return {
    language: opts.language,
    meta: opts.meta,
    globalHashes: opts.globalHashes,
    hmacKeyFingerprint: activeFingerprint,
    getFileHashes,
    getRawFileHash,
    getTestFileBodies,
    isTestFileBodyIsolated,
    getDirHash,
    getEnvDigest: (key: string): string | null | undefined => {
      if (!activeHmacKey) return undefined;
      if (envCache.has(key)) return envCache.get(key) ?? null;
      const handedOver =
        key === AMBIENT_ENV_SENTINEL ? process.env["SFCI_AMBIENT_ENV_DIGEST"] : undefined;
      const digest = handedOver || hmacEnvValue(activeHmacKey, resolveEnvValueForHmac(key));
      envCache.set(key, digest);
      return digest;
    },
  };
}

export async function filterPlanWithResultCache(
  plan: SelectionPlan,
  currentGraph: DependencyGraph,
  cache: ResultCachePort,
  opts: WorkspaceClosureOptions,
  bypassFiles?: ReadonlySet<string>,
): Promise<ResultCachePartition> {
  if (
    plan.runAll ||
    plan.selected.length === 0 ||
    opts.meta.e2eMode === true ||
    currentGraph.meta.e2eMode === true
  ) {
    return { cacheHits: [], toExecute: [...plan.selected] };
  }
  const scope = opts.meta.scope ?? ".";
  const currentRecordsByTestId = mergeDuplicateTestRecords(currentGraph.tests);
  // Never pass secret-bearing test IDs, cache-ineligible current records, or structurally changed
  // test files into any cache lookup; force them to execute locally instead.
  const needles = collectSecretNeedles();
  const safeSelected: SelectionReason[] = [];
  const forcedLocal: SelectionReason[] = [];
  for (const sel of plan.selected) {
    const currentRec = currentRecordsByTestId.get(sel.testId);
    if (
      bypassFiles?.has(sel.file) ||
      (currentRec !== undefined && isRecordCacheIneligible(currentRec)) ||
      sel.testId === sel.file ||
      sel.testId.endsWith("::<file>") ||
      sel.testId.endsWith("::<new-file>") ||
      redactTextWithNeedles(sel.testId, needles).changed ||
      redactTextWithNeedles(sel.name, needles).changed
    ) {
      forcedLocal.push(sel);
    } else {
      safeSelected.push(sel);
    }
  }
  if (safeSelected.length === 0) {
    return { cacheHits: [], toExecute: [...plan.selected] };
  }
  const testIds = [...new Set(safeSelected.map((s) => s.testId))];
  const candidates = await cache.lookup(opts.language, scope, testIds);
  if (candidates.size === 0) {
    return { cacheHits: [], toExecute: [...plan.selected] };
  }
  const ws = createWorkspaceClosureAccess({
    ...opts,
    referenceTests: opts.referenceTests ?? currentGraph.tests,
    recordedTestFileBodies: opts.recordedTestFileBodies ?? currentGraph.testFileBodies,
    bypassFiles: bypassFiles ?? opts.bypassFiles,
  });
  const part = await partitionByResultCache(
    { ...plan, selected: safeSelected },
    candidates,
    ws,
    sha256Hex,
    currentRecordsByTestId,
  );
  if (forcedLocal.length > 0) {
    part.toExecute.push(...forcedLocal);
  }
  return part;
}

/**
 * Build and store content-addressed `ResultCacheEntry` records for freshly traced passing tests.
 * Skips any `unskippable` test or any test whose closure digest cannot be soundly computed.
 */
export async function storeTracedPassingResults(
  records: readonly TestRecord[],
  cache: ResultCachePort,
  opts: WorkspaceClosureOptions,
): Promise<number> {
  if (records.length === 0 || opts.meta.e2eMode === true) return 0;
  // Duplicate test IDs in the same run (e.g. duplicate describe/it names) are ambiguous
  // for per-test content-addressed caching: never cache any duplicate ID.
  const idCounts = new Map<string, number>();
  for (const record of records) {
    idCounts.set(record.id, (idCounts.get(record.id) ?? 0) + 1);
  }

  // Overlay freshly traced records onto any baseline reference tests so file-wide isolation
  // checks see every sibling test in the file even during subset traced select runs.
  const mergedById = new Map<string, TestRecord>();
  for (const t of opts.referenceTests ?? []) {
    mergedById.set(t.id, t);
  }
  for (const r of records) {
    mergedById.set(r.id, r);
  }
  const ws = createWorkspaceClosureAccess({
    ...opts,
    referenceTests: [...mergedById.values()],
  });
  const scope = opts.meta.scope ?? ".";
  const now = new Date().toISOString();
  const entries: ResultCacheEntry[] = [];

  for (const record of records) {
    if (isRecordCacheIneligible(record)) continue;
    if ((idCounts.get(record.id) ?? 0) > 1) continue;
    const digest = await computeClosureDigest(record, ws, sha256Hex);
    if (!digest) continue;
    entries.push({
      closureDigest: digest,
      language: opts.language,
      scope,
      testId: record.id,
      file: record.file,
      name: record.name,
      record,
      hmacKeyFingerprint: record.envKeys.length > 0 ? ws.hmacKeyFingerprint : "",
      meta: opts.meta,
      passedAt: now,
      durationMs: record.durationMs,
    });
  }

  if (entries.length > 0) {
    await cache.store(entries);
  }
  return entries.length;
}

/**
 * Identify known test files whose raw hash changed on disk and cannot be proven to be a pure
 * body-only edit of already-recorded isolated tests (for example, a newly added test, edited
 * skeleton/helper, undecomposable file, or a file touching non-stateless modules).
 *
 * Result-cache hits MUST be bypassed for these files so newly added tests always execute.
 */
export async function findStructurallyChangedTestFiles(
  gitRoot: string,
  graph: DependencyGraph,
  hasher: AstHasherPort,
): Promise<Set<string>> {
  const bypass = new Set<string>();
  const testsByFile = new Map<string, TestRecord[]>();
  for (const t of graph.tests) {
    const list = testsByFile.get(t.file) ?? [];
    list.push(t);
    testsByFile.set(t.file, list);
  }

  for (const [rel, oldRawHash] of Object.entries(graph.testFileHashes)) {
    const abs = resolveRecordedPath(gitRoot, rel);
    const curRawHash = hashRawFile(abs);
    if (curRawHash === oldRawHash) continue;

    const oldBodies =
      graph.testFileBodies && Object.hasOwn(graph.testFileBodies, rel)
        ? graph.testFileBodies[rel]
        : undefined;
    if (!oldBodies || !hasher.hashTestFile) {
      if (graph.language === "rust" && Object.hasOwn(graph.fileHashes, rel)) {
        const oldSrc = graph.fileHashes[rel];
        try {
          if (oldSrc && NodeFS.existsSync(abs) && NodeFS.statSync(abs).isFile()) {
            const curSrc = await hasher.hashSource(rel, NodeFS.readFileSync(abs, "utf-8"));
            if (
              curSrc.module === oldSrc.module &&
              curSrc.stateless === true &&
              oldSrc.stateless === true
            ) {
              continue;
            }
          }
        } catch {
          // fall through to bypass
        }
      }
      bypass.add(rel);
      continue;
    }

    let newBodies: TestFileBodyHashes | undefined;
    try {
      if (NodeFS.existsSync(abs) && NodeFS.statSync(abs).isFile()) {
        newBodies = await hasher.hashTestFile(rel, NodeFS.readFileSync(abs, "utf-8"));
      }
    } catch {
      newBodies = undefined;
    }
    if (!newBodies || newBodies.skeleton !== oldBodies.skeleton) {
      bypass.add(rel);
      continue;
    }
    const hasNewTestKey = Object.keys(newBodies.bodies).some(
      (k) => !Object.hasOwn(oldBodies.bodies, k),
    );
    if (hasNewTestKey) {
      bypass.add(rel);
      continue;
    }
    const fileTests = testsByFile.get(rel) ?? [];
    let allStateless =
      fileTests.length > 0 &&
      fileTests.every((t) =>
        isTestRecordStatelessIsolated(t, graph.fileHashes, graph.assetHashes, graph.dirHashes),
      );
    if (allStateless) {
      const checkedMods = new Set<string>();
      for (const t of fileTests) {
        for (const m of t.modules) {
          if (checkedMods.has(m)) continue;
          checkedMods.add(m);
          const mAbs = resolveRecordedPath(gitRoot, m);
          try {
            if (!NodeFS.existsSync(mAbs) || !NodeFS.statSync(mAbs).isFile() || !hasher.canHash(m)) {
              allStateless = false;
              break;
            }
            const curMod = await hasher.hashSource(m, NodeFS.readFileSync(mAbs, "utf-8"));
            if (curMod.stateless !== true) {
              allStateless = false;
              break;
            }
          } catch {
            allStateless = false;
            break;
          }
        }
        if (!allStateless) break;
      }
    }
    if (!allStateless) {
      bypass.add(rel);
    }
  }

  return bypass;
}
