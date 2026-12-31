import { splitFunctionEdge } from "./closure.ts";
import type { DependencyGraph, FileHashes, TestFileBodyHashes, TestRecord } from "./types.ts";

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
  const testFileHashes = carryStringMap(
    prior.testFileHashes,
    subset?.testFileHashes,
    keptTestFiles,
  );

  let testFileBodies: Record<string, TestFileBodyHashes> | undefined;
  const mergedBodies: Record<string, TestFileBodyHashes> = {};
  if (subset?.testFileBodies) {
    for (const [k, v] of Object.entries(subset.testFileBodies)) mergedBodies[k] = v;
  }
  if (prior.testFileBodies) {
    for (const k of [...keptTestFiles].sort()) {
      if (!Object.hasOwn(mergedBodies, k) && Object.hasOwn(prior.testFileBodies, k)) {
        const prevBody = prior.testFileBodies[k];
        if (prevBody) mergedBodies[k] = prevBody;
      }
    }
  }
  if (input.hashTestFileBodies) {
    for (const tf of Object.keys(testFileHashes).sort()) {
      if (!Object.hasOwn(mergedBodies, tf)) {
        const bodies = await input.hashTestFileBodies(tf);
        if (bodies) mergedBodies[tf] = bodies;
      }
    }
  }
  if (Object.keys(mergedBodies).length > 0) {
    testFileBodies = mergedBodies;
  }

  const globalHashes: Record<string, string> = {
    ...prior.globalHashes,
    ...(subset?.globalHashes ?? {}),
  };

  const hmacKeyFingerprint =
    Object.keys(envSnapshot).length > 0
      ? subset?.hmacKeyFingerprint || prior.hmacKeyFingerprint
      : "";

  return {
    version: 2,
    language: prior.language,
    baseCommit: headCommit,
    hmacKeyFingerprint,
    meta: subset?.meta ?? prior.meta,
    globalHashes,
    envSnapshot,
    dirHashes,
    fileHashes,
    assetHashes,
    testFileHashes,
    ...(testFileBodies ? { testFileBodies } : {}),
    tests,
  };
}
