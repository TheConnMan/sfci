import type {
  AstHasherPort,
  DependencyGraph,
  FileHashes,
  SelectionPlan,
  SelectionReason,
  WorkspaceSnapshot,
} from "./types.ts";

export interface SelectionPolicy {
  /** Glob prefixes (simple prefix match) whose modification forces a full test run. */
  alwaysRunPrefixes?: string[];
}

/**
 * Pure, fail-open regression test selector.
 *
 * Guarantee: whenever an input cannot be proven unchanged (lockfile bump, unknown/unmapped
 * runtime symbol, directory listing change, env var change, external-IO test), the selector
 * fails open and schedules the test.
 */
export async function selectAffectedTests(
  graph: DependencyGraph,
  snapshot: WorkspaceSnapshot,
  hasher: AstHasherPort,
  policy: SelectionPolicy = {},
): Promise<SelectionPlan> {
  const totalCount = graph.tests.length;

  // 1. Global invalidation: lockfiles, runtime versions, CI definitions
  const allGlobalKeys = new Set([
    ...Object.keys(graph.globalHashes),
    ...Object.keys(snapshot.globalHashes),
  ]);
  for (const key of allGlobalKeys) {
    if (graph.globalHashes[key] !== snapshot.globalHashes[key]) {
      return runAllPlan(graph, `global input changed: ${key}`);
    }
  }

  for (const file of snapshot.changedFiles) {
    if (policy.alwaysRunPrefixes?.some((prefix) => file.startsWith(prefix))) {
      return runAllPlan(graph, `always-run path changed: ${file}`);
    }
  }

  const changedFilesSet = new Set(snapshot.changedFiles);
  const changedSymbols = new Set<string>();
  const changedAssets = new Set<string>();
  const changedTestFiles = new Set<string>();
  const fullAstChangedFiles = new Set<string>();

  // 2. Hash only the changed files present in the recorded graph
  for (const rel of changedFilesSet) {
    if (rel in graph.testFileHashes) {
      if (snapshot.hashRawFile(rel) !== graph.testFileHashes[rel]) {
        changedTestFiles.add(rel);
      }
    }

    if (rel in graph.assetHashes) {
      if (snapshot.hashRawFile(rel) !== graph.assetHashes[rel]) {
        changedAssets.add(rel);
      }
    }

    const oldHashes = graph.fileHashes[rel];
    if (!oldHashes) continue;

    const newCode = snapshot.readText(rel);
    if (newCode === undefined || !hasher.canHash(rel)) {
      // Deleted or unhashable source file: fail open on every test touching this module
      changedSymbols.add(`${rel}::<module>`);
      fullAstChangedFiles.add(rel);
      continue;
    }

    const newHashes: FileHashes = await hasher.hashSource(rel, newCode);
    if (newHashes.full !== oldHashes.full) {
      fullAstChangedFiles.add(rel);
    }
    if (newHashes.module !== oldHashes.module) {
      changedSymbols.add(`${rel}::<module>`);
    }
    const allFnNames = new Set([
      ...Object.keys(oldHashes.functions),
      ...Object.keys(newHashes.functions),
    ]);
    for (const fn of allFnNames) {
      if (oldHashes.functions[fn] !== newHashes.functions[fn]) {
        changedSymbols.add(`${rel}::${fn}`);
      }
    }
  }

  // 3. Detect changed environment variables and directory listings (negative dependencies)
  const changedEnvKeys = new Set<string>();
  for (const [k, oldVal] of Object.entries(graph.envSnapshot)) {
    if (snapshot.currentEnv[k] !== oldVal) {
      changedEnvKeys.add(k);
    }
  }

  const changedDirs = new Set<string>();
  for (const [dir, oldHash] of Object.entries(graph.dirHashes)) {
    if (snapshot.currentDirHashes[dir] !== oldHash) {
      changedDirs.add(dir);
    }
  }

  // 4. Score every test
  const selected: SelectionReason[] = [];
  let fileLevelWouldRunCount = 0;

  for (const t of graph.tests) {
    const fileHit =
      t.unskippable ||
      changedFilesSet.has(t.file) ||
      t.modules.some((m) => changedFilesSet.has(m)) ||
      t.assets.some((a) => changedFilesSet.has(a));
    if (fileHit) fileLevelWouldRunCount++;

    const why = findTriggerReason(
      t,
      graph,
      changedTestFiles,
      changedAssets,
      changedEnvKeys,
      changedDirs,
      changedSymbols,
      fullAstChangedFiles,
    );
    if (why) {
      selected.push({ testId: t.id, file: t.file, name: t.name, why });
    }
  }

  return {
    runAll: false,
    changedSymbols: [...changedSymbols].sort(),
    selected,
    skippedCount: totalCount - selected.length,
    totalCount,
    fileLevelWouldRunCount,
  };
}

function findTriggerReason(
  t: DependencyGraph["tests"][number],
  graph: DependencyGraph,
  changedTestFiles: Set<string>,
  changedAssets: Set<string>,
  changedEnvKeys: Set<string>,
  changedDirs: Set<string>,
  changedSymbols: Set<string>,
  fullAstChangedFiles: Set<string>,
): string | undefined {
  if (t.unskippable) return "unskippable (external IO or pinned)";
  if (changedTestFiles.has(t.file)) return `test file changed: ${t.file}`;

  for (const asset of t.assets) {
    if (changedAssets.has(asset)) return `asset changed: ${asset}`;
  }
  for (const key of t.envKeys) {
    if (changedEnvKeys.has(key)) return `env changed: ${key}`;
  }
  for (const dir of t.dirReads) {
    if (changedDirs.has(dir)) return `directory listing changed: ${dir}`;
  }
  for (const mod of t.modules) {
    if (changedSymbols.has(`${mod}::<module>`)) return `module skeleton changed: ${mod}`;
  }
  for (const edge of t.functions) {
    if (changedSymbols.has(edge)) return `function changed: ${edge}`;
    // Fail open: if runtime captured a symbol absent from static AST map and the file AST changed
    const sep = edge.lastIndexOf("::");
    const modRel = edge.slice(0, sep);
    const fnName = edge.slice(sep + 2);
    if (
      fullAstChangedFiles.has(modRel) &&
      fnName !== "<module>" &&
      graph.fileHashes[modRel] &&
      !(fnName in graph.fileHashes[modRel].functions)
    ) {
      return `unmapped symbol fail-open: ${edge}`;
    }
  }
  return undefined;
}

function runAllPlan(graph: DependencyGraph, reason: string): SelectionPlan {
  return {
    runAll: true,
    runAllReason: reason,
    changedSymbols: [],
    selected: graph.tests.map((t) => ({
      testId: t.id,
      file: t.file,
      name: t.name,
      why: reason,
    })),
    skippedCount: 0,
    totalCount: graph.tests.length,
    fileLevelWouldRunCount: graph.tests.length,
  };
}
