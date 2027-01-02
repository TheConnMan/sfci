import { resolveTestBodyKey, splitFunctionEdge } from "./closure.ts";
import { propagateNonStatelessSiblingEdges } from "./selector.ts";
import type { DependencyGraph, FileHashes, TestFileBodyHashes, TestRecord } from "./types.ts";

export interface MergedSiblingPropagationOptions {
  /** Group tests into isolated propagation units. Defaults to the test file. */
  groupKey?: (test: TestRecord) => string;
  /** When true, union sibling edges across every test in a group (Rust tests run in any order). */
  bidirectional?: boolean;
  /** Optional execution-order rank within a group for non-bidirectional propagation. */
  orderOf?: (test: TestRecord) => number | undefined;
}

export interface IncrementalMergeInput {
  prior: DependencyGraph;
  /** Freshly recorded graph covering only `selectedIds` (undefined when selectedIds was empty). */
  subset: DependencyGraph | undefined;
  /** Current live discovered test IDs (deleted tests are pruned). */
  discoveredIds: readonly string[];
  /** Test IDs that selection marked affected (dropped from prior even if subset omitted them). */
  selectedIds: readonly string[];
  /** Current HEAD commit SHA for the merged graph. */
  headCommit: string;
  /** Re-hash any referenced source file on disk (returns undefined on missing/parse error). */
  hashSourceFile: (relPath: string) => Promise<FileHashes | undefined>;
  /** Optional re-hash of test file bodies for kept/fresh test files. */
  hashTestFileBodies?: (relPath: string) => Promise<TestFileBodyHashes | undefined>;
  /**
   * Sibling-edge propagation applied to the full merged graph. Defaults to per-file ordered
   * propagation (falling back to bidirectional when order is unknown); pass `false` to let the
   * caller run it explicitly right after the merge (e.g. Rust per-target grouping).
   */
  siblingPropagation?: MergedSiblingPropagationOptions | false;
}

/**
 * Re-apply non-stateless sibling propagation across the FULL merged graph (not just the freshly
 * recorded subset). Prevents an incremental record where one previously stateless module/test
 * becomes non-stateless from losing the sibling edges that connect the kept and fresh records.
 */
export function propagateMergedSiblingEdges(
  graph: DependencyGraph,
  options: MergedSiblingPropagationOptions = {},
): void {
  const groups = new Map<string, TestRecord[]>();
  for (const test of graph.tests) {
    const key = options.groupKey ? options.groupKey(test) : test.file;
    const list = groups.get(key);
    if (list) list.push(test);
    else groups.set(key, [test]);
  }

  for (const [key, group] of groups.entries()) {
    if (options.bidirectional) {
      propagateNonStatelessSiblingEdges(
        group,
        graph.fileHashes,
        graph.assetHashes,
        graph.dirHashes,
        { bidirectional: true },
      );
      continue;
    }

    let ordered: TestRecord[] | undefined;
    if (options.orderOf) {
      const ranked: Array<{ test: TestRecord; idx: number; rank: number }> = [];
      let allRanked = true;
      for (let idx = 0; idx < group.length; idx++) {
        const test = group[idx];
        if (!test) continue;
        const rank = options.orderOf(test);
        if (rank === undefined) {
          allRanked = false;
          break;
        }
        ranked.push({ test, idx, rank });
      }
      if (allRanked) {
        ranked.sort((a, b) => a.rank - b.rank || a.idx - b.idx);
        ordered = ranked.map((entry) => entry.test);
      }
    } else if (options.groupKey === undefined) {
      const bodies = graph.testFileBodies?.[key]?.bodies;
      if (bodies) {
        const rankByKey = new Map<string, number>();
        let idx = 0;
        for (const bodyKey of Object.keys(bodies)) rankByKey.set(bodyKey, idx++);
        const ranked: Array<{ test: TestRecord; idx: number; rank: number }> = [];
        let allRanked = true;
        for (let i = 0; i < group.length; i++) {
          const test = group[i];
          if (!test) continue;
          const rank = rankByKey.get(test.name);
          if (rank === undefined) {
            allRanked = false;
            break;
          }
          ranked.push({ test, idx: i, rank });
        }
        if (allRanked) {
          ranked.sort((a, b) => a.rank - b.rank || a.idx - b.idx);
          ordered = ranked.map((entry) => entry.test);
        }
      }
    }

    if (ordered) {
      propagateNonStatelessSiblingEdges(
        ordered,
        graph.fileHashes,
        graph.assetHashes,
        graph.dirHashes,
      );
    } else {
      // Execution order cannot be reconstructed from the merged graph: use the bidirectional
      // superset so an incremental merge never drops a sibling edge.
      propagateNonStatelessSiblingEdges(
        group,
        graph.fileHashes,
        graph.assetHashes,
        graph.dirHashes,
        { bidirectional: true },
      );
    }
  }
}

/**
 * Pure canonical incremental graph merger for all languages (Vitest, node-test, Rust, etc.).
 *
 * Mirrors the soundness invariants of `sfci_py/incremental.py`:
 * 1. Prunes deleted tests not in `discoveredIds`.
 * 2. Drops EVERY test in `selectedIds` from `prior`, replacing only with freshly traced records
 *    from `subset` (so a selected test that failed to record is never trusted on stale edges).
 * 3. Preserves prior verified hashes for kept tests' assets/dirs/env/testFiles so edits made by
 *    the subset run itself are never silently blessed.
 * 4. Recomputes fresh AST `fileHashes` for every referenced source module on disk.
 */
export async function mergeIncrementalGraph(
  input: IncrementalMergeInput,
): Promise<DependencyGraph> {
  const { prior, subset, discoveredIds, selectedIds, headCommit, hashSourceFile } = input;
  const discoveredSet = new Set(discoveredIds);
  const selectedSet = new Set(selectedIds);
  const keepIds = new Set<string>();
  for (const id of discoveredSet) {
    if (!selectedSet.has(id)) keepIds.add(id);
  }

  const kept: TestRecord[] = prior.tests.filter((t) => keepIds.has(t.id));
  const freshTests: TestRecord[] = subset ? subset.tests : [];
  const tests = [...kept, ...freshTests].sort((a, b) => a.id.localeCompare(b.id));

  const collectRefs = (
    records: readonly TestRecord[],
    field: "modules" | "functions" | "assets" | "envKeys" | "dirReads",
  ): Set<string> => {
    const out = new Set<string>();
    for (const r of records) {
      for (const item of r[field]) out.add(item);
    }
    return out;
  };

  const carryStringMap = (
    priorMap: Record<string, string>,
    freshMap: Record<string, string> | undefined,
    keptKeys: ReadonlySet<string>,
  ): Record<string, string> => {
    const out: Record<string, string> = {};
    if (freshMap) {
      for (const [k, v] of Object.entries(freshMap)) out[k] = v;
    }
    for (const k of [...keptKeys].sort()) {
      if (Object.hasOwn(priorMap, k)) {
        const val = priorMap[k];
        if (val !== undefined) out[k] = val;
      }
    }
    return out;
  };

  const carryEnvSnapshot = (
    priorMap: Record<string, string | null>,
    freshMap: Record<string, string | null> | undefined,
    keptKeys: ReadonlySet<string>,
  ): Record<string, string | null> => {
    const out: Record<string, string | null> = {};
    if (freshMap) {
      for (const [k, v] of Object.entries(freshMap)) out[k] = v;
    }
    for (const k of [...keptKeys].sort()) {
      if (Object.hasOwn(priorMap, k)) {
        const val = priorMap[k];
        if (val !== undefined) out[k] = val;
      }
    }
    return out;
  };

  const keptAssets = new Set<string>(collectRefs(kept, "assets"));
  for (const mod of collectRefs(kept, "modules")) {
    if (!Object.hasOwn(prior.fileHashes, mod) && Object.hasOwn(prior.assetHashes, mod)) {
      keptAssets.add(mod);
    }
  }
  const keptDirs = collectRefs(kept, "dirReads");
  const keptEnv = collectRefs(kept, "envKeys");
  const keptTestFiles = new Set<string>(kept.map((t) => t.file));

  // Collect every referenced source file across kept + fresh tests
  const allModules = collectRefs(tests, "modules");
  const allFnFiles = new Set<string>();
  const knownFileCheck = (rel: string): boolean =>
    allModules.has(rel) ||
    Object.hasOwn(prior.fileHashes, rel) ||
    (subset !== undefined && Object.hasOwn(subset.fileHashes, rel));

  for (const edge of collectRefs(tests, "functions")) {
    const split = splitFunctionEdge(edge, knownFileCheck);
    if (split) allFnFiles.add(split.fileRel);
  }

  const candidateSourceFiles = new Set<string>([...allModules, ...allFnFiles]);
  const fileHashes: Record<string, FileHashes> = {};
  const assetHashes = carryStringMap(prior.assetHashes, subset?.assetHashes, keptAssets);

  for (const rel of [...candidateSourceFiles].sort()) {
    const hashed = await hashSourceFile(rel);
    if (hashed) {
      fileHashes[rel] = hashed;
    }
  }

  const envSnapshot = carryEnvSnapshot(prior.envSnapshot, subset?.envSnapshot, keptEnv);
  const dirHashes = carryStringMap(prior.dirHashes, subset?.dirHashes, keptDirs);

  // Soundness invariant: `testFileHashes[f]` and `testFileBodies[f]` MUST always come from the
  // exact same verified snapshot. Pairing an older raw hash with newer body hashes lets a revert
  // match the stale raw hash and silently skip a broken test.
  const testFileHashes: Record<string, string> = {};
  const mergedBodies: Record<string, TestFileBodyHashes> = {};
  const keptByFile = new Map<string, TestRecord[]>();
  for (const t of kept) {
    const list = keptByFile.get(t.file) ?? [];
    list.push(t);
    keptByFile.set(t.file, list);
  }
  const freshIds = new Set(freshTests.map((t) => t.id));
  const allTestFiles = new Set<string>([
    ...keptTestFiles,
    ...Object.keys(subset?.testFileHashes ?? {}),
  ]);

  for (const tf of [...allTestFiles].sort()) {
    const priorHash = Object.hasOwn(prior.testFileHashes, tf)
      ? prior.testFileHashes[tf]
      : undefined;
    const freshHash =
      subset && Object.hasOwn(subset.testFileHashes, tf) ? subset.testFileHashes[tf] : undefined;
    const priorBody =
      prior.testFileBodies && Object.hasOwn(prior.testFileBodies, tf)
        ? prior.testFileBodies[tf]
        : undefined;
    const freshBody =
      subset?.testFileBodies && Object.hasOwn(subset.testFileBodies, tf)
        ? subset.testFileBodies[tf]
        : undefined;
    const keptInFile = keptByFile.get(tf) ?? [];

    if (keptInFile.length === 0) {
      // Every surviving test in `tf` came from `subset`: use the fresh snapshot atomically.
      if (freshHash !== undefined) testFileHashes[tf] = freshHash;
      if (freshBody) mergedBodies[tf] = freshBody;
      continue;
    }

    if (freshHash === undefined || freshHash === priorHash) {
      // No fresh raw change for `tf`: preserve the prior snapshot atomically, unless `subset`
      // re-recorded `tf` and proved body decomposition is no longer supported (`freshBody === undefined`).
      if (priorHash !== undefined) testFileHashes[tf] = priorHash;
      if (freshHash !== undefined) {
        if (freshBody) mergedBodies[tf] = freshBody;
      } else if (priorBody) {
        mergedBodies[tf] = priorBody;
      }
      continue;
    }

    // Mixed file: some tests in `tf` were kept from `prior` and others were freshly recorded in
    // `subset`, AND the raw hash of `tf` changed. Adopt the fresh (hash, bodies) pair ONLY when
    // the file skeleton is unchanged, every kept test's own body hash is unchanged, and every
    // selected test in `tf` was freshly recorded. Otherwise keep the prior pair atomically so the
    // next selection detects the raw hash change and re-runs `tf`.
    const selectedInFile = prior.tests.filter((t) => t.file === tf && selectedSet.has(t.id));
    const allSelectedReRecorded = selectedInFile.every((t) => freshIds.has(t.id));
    const canAdoptFresh =
      priorBody !== undefined &&
      freshBody !== undefined &&
      priorBody.skeleton === freshBody.skeleton &&
      allSelectedReRecorded &&
      keptInFile.every((t) => {
        const oldKey = resolveTestBodyKey(t, priorBody.bodies);
        const newKey = resolveTestBodyKey(t, freshBody.bodies);
        return (
          oldKey !== undefined &&
          newKey !== undefined &&
          oldKey === newKey &&
          priorBody.bodies[oldKey] === freshBody.bodies[newKey]
        );
      });

    if (canAdoptFresh) {
      testFileHashes[tf] = freshHash;
      mergedBodies[tf] = freshBody;
    }
    // Else: omit both `testFileHashes[tf]` and `mergedBodies[tf]` so graph integrity validation
    // refuses mixed-revision edges and fails open to a full record.
  }

  const testFileBodies = Object.keys(mergedBodies).length > 0 ? mergedBodies : undefined;

  const globalHashes: Record<string, string> = {
    ...prior.globalHashes,
    ...(subset?.globalHashes ?? {}),
  };

  const hmacKeyFingerprint =
    Object.keys(envSnapshot).length > 0
      ? subset?.hmacKeyFingerprint || prior.hmacKeyFingerprint
      : "";

  const observedRepoPaths =
    prior.observedRepoPaths !== undefined &&
    (subset === undefined || subset.observedRepoPaths !== undefined)
      ? [...new Set([...prior.observedRepoPaths, ...(subset?.observedRepoPaths ?? [])])].sort()
      : undefined;

  const mergedMeta = {
    ...(subset?.meta ?? prior.meta),
    ...(prior.meta.e2eMode === true || subset?.meta.e2eMode === true ? { e2eMode: true } : {}),
  };

  const merged: DependencyGraph = {
    version: 3,
    language: prior.language,
    baseCommit: headCommit,
    hmacKeyFingerprint,
    meta: mergedMeta,
    globalHashes,
    envSnapshot,
    dirHashes,
    fileHashes,
    assetHashes,
    testFileHashes,
    ...(observedRepoPaths !== undefined ? { observedRepoPaths } : {}),
    ...(testFileBodies ? { testFileBodies } : {}),
    tests,
  };

  if (input.siblingPropagation !== false) {
    propagateMergedSiblingEdges(merged, input.siblingPropagation ?? {});
  }

  return merged;
}
