import type {
  AstHasherPort,
  DependencyGraph,
  DiscoveredTest,
  FileHashes,
  SelectionPlan,
  SelectionReason,
  TestRecord,
  WorkspaceSnapshot,
} from "./types.ts";

export interface SelectionPolicy {
  /** Glob prefixes (simple prefix match) whose modification forces a full test run. */
  alwaysRunPrefixes?: string[];
}

const SECRET_ENV_PATTERNS = [
  /secret/i,
  /token/i,
  /password/i,
  /passwd/i,
  /api[_-]?key/i,
  /private[_-]?key/i,
  /access[_-]?key/i,
  /auth/i,
  /credential/i,
  /cookie/i,
  /session/i,
  /^aws_/i,
  /^gcp_/i,
  /^azure_/i,
  /^github_/i,
  /^stripe_/i,
  /^openai_/i,
  /^anthropic_/i,
  /^database_url$/i,
  /^redis_url$/i,
  /^pgpassword$/i,
];

/** Returns true if an environment variable name looks like it may carry a secret or credential. */
export function isSecretEnvKey(name: string): boolean {
  return SECRET_ENV_PATTERNS.some((re) => re.test(name));
}

const CONFIG_OR_SOURCE_EXT_RE =
  /\.(?:py|pyi|ts|tsx|mts|cts|js|jsx|mjs|cjs|json|jsonc|yaml|yml|toml|ini|cfg|conf|sql|env|sh|bash|zsh|xml|graphql|gql|proto)$/i;

const CONFIG_BASENAMES = new Set([
  "conftest.py",
  "pyproject.toml",
  "setup.py",
  "setup.cfg",
  "pytest.ini",
  "tox.ini",
  "package.json",
  "tsconfig.json",
  "vitest.config.ts",
  "vitest.config.js",
  "vitest.config.mts",
  "vite.config.ts",
  "vite.config.js",
  "vite.config.mts",
  "dockerfile",
  "makefile",
]);

function isInsideTrackedDir(relPath: string, dirHashes: Record<string, string>): boolean {
  let cur = relPath;
  while (cur.includes("/")) {
    cur = cur.slice(0, cur.lastIndexOf("/"));
    if (Object.hasOwn(dirHashes, cur)) return true;
  }
  return Object.hasOwn(dirHashes, ".") || Object.hasOwn(dirHashes, "");
}

function isRiskyUnrecognizedFile(
  relPath: string,
  hasher: AstHasherPort,
  dirHashes: Record<string, string>,
): boolean {
  if (hasher.canHash(relPath)) return true;
  const base = relPath.split("/").pop()?.toLowerCase() ?? "";
  if (CONFIG_BASENAMES.has(base)) return true;
  if (base.startsWith(".env")) return true;
  if (isInsideTrackedDir(relPath, dirHashes)) return false;
  return CONFIG_OR_SOURCE_EXT_RE.test(base);
}

/**
 * Pure, fail-open regression test selector.
 *
 * Guarantee: whenever an input cannot be proven unchanged (stale baseCommit, lockfile bump,
 * unrecognized added source/config file, parse error, unknown/unmapped runtime symbol,
 * directory listing change, env var change, external-IO test), the selector fails open
 * and schedules the affected tests (or all tests when global).
 */
export async function selectAffectedTests(
  graph: DependencyGraph,
  snapshot: WorkspaceSnapshot,
  hasher: AstHasherPort,
  policy: SelectionPolicy = {},
): Promise<SelectionPlan> {
  const liveTests = snapshot.discoveredTests;

  // 0. Base commit provenance check
  if (!snapshot.baseCommitValid) {
    return runAllPlan(
      graph,
      snapshot.baseCommitError ?? `stale or unreachable baseCommit: ${graph.baseCommit}`,
      liveTests,
    );
  }

  // 1. Global invalidation: lockfiles, runtime versions, CI definitions
  const allGlobalKeys = new Set([
    ...Object.keys(graph.globalHashes),
    ...Object.keys(snapshot.globalHashes),
  ]);
  for (const key of allGlobalKeys) {
    if (graph.globalHashes[key] !== snapshot.globalHashes[key]) {
      return runAllPlan(graph, `global input changed: ${key}`, liveTests);
    }
  }

  for (const file of snapshot.changedFiles) {
    if (policy.alwaysRunPrefixes?.some((prefix) => file.startsWith(prefix))) {
      return runAllPlan(graph, `always-run path changed: ${file}`, liveTests);
    }
  }

  const discoveredFiles = new Set((liveTests ?? []).map((t) => t.file));
  const changedFilesSet = new Set(snapshot.changedFiles);
  const changedSymbols = new Set<string>();
  const changedAssets = new Set<string>();
  const changedTestFiles = new Set<string>();
  const fullAstChangedFiles = new Set<string>();

  // 2. Hash only the changed files present in the recorded graph; fail open on unrecognized source/config files
  for (const rel of changedFilesSet) {
    const isKnownTestFile = Object.hasOwn(graph.testFileHashes, rel) || discoveredFiles.has(rel);
    const isKnownAsset = Object.hasOwn(graph.assetHashes, rel);
    const isKnownSource = Object.hasOwn(graph.fileHashes, rel);

    if (isKnownTestFile) {
      if (!Object.hasOwn(graph.testFileHashes, rel) || snapshot.hashRawFile(rel) !== graph.testFileHashes[rel]) {
        changedTestFiles.add(rel);
      }
    }

    if (isKnownAsset) {
      if (snapshot.hashRawFile(rel) !== graph.assetHashes[rel]) {
        changedAssets.add(rel);
      }
    }

    if (!isKnownSource) {
      if (!isKnownTestFile && !isKnownAsset && isRiskyUnrecognizedFile(rel, hasher, graph.dirHashes)) {
        return runAllPlan(graph, `unrecognized source or config file changed: ${rel}`, liveTests);
      }
      continue;
    }

    const oldHashes = graph.fileHashes[rel]!;
    const newCode = snapshot.readText(rel);
    if (newCode === undefined || !hasher.canHash(rel)) {
      // Deleted or unhashable source file: fail open on every test touching this module
      markFileFailOpen(rel, oldHashes, changedSymbols, fullAstChangedFiles);
      continue;
    }

    let newHashes: FileHashes;
    try {
      newHashes = await hasher.hashSource(rel, newCode);
    } catch {
      // Parse error: fail open on every test touching this file
      markFileFailOpen(rel, oldHashes, changedSymbols, fullAstChangedFiles);
      continue;
    }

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
      const oldFn = Object.hasOwn(oldHashes.functions, fn) ? oldHashes.functions[fn] : undefined;
      const newFn = Object.hasOwn(newHashes.functions, fn) ? newHashes.functions[fn] : undefined;
      if (oldFn !== newFn) {
        changedSymbols.add(`${rel}::${fn}`);
      }
    }
  }

  // 3. Detect changed environment variables (keyed HMAC digests + explicit null sentinel) and directory listings
  const changedEnvKeys = new Set<string>();
  for (const [k, oldDigest] of Object.entries(graph.envSnapshot)) {
    const curDigest = Object.hasOwn(snapshot.currentEnv, k) ? snapshot.currentEnv[k] : null;
    if (curDigest !== oldDigest) {
      changedEnvKeys.add(k);
    }
  }

  const changedDirs = new Set<string>();
  for (const [dir, oldHash] of Object.entries(graph.dirHashes)) {
    const curHash = Object.hasOwn(snapshot.currentDirHashes, dir) ? snapshot.currentDirHashes[dir] : undefined;
    if (curHash !== oldHash) {
      changedDirs.add(dir);
    }
  }

  // 4. Reconcile recorded tests with live framework test discovery
  const graphById = new Map<string, TestRecord>();
  for (const t of graph.tests) {
    graphById.set(t.id, t);
  }

  const selected: SelectionReason[] = [];
  let fileLevelWouldRunCount = 0;
  let totalCount = 0;

  if (liveTests) {
    totalCount = liveTests.length;
    for (const dt of liveTests) {
      const recorded = graphById.get(dt.id);
      if (!recorded) {
        fileLevelWouldRunCount++;
        const isNewFile = !Object.hasOwn(graph.testFileHashes, dt.file);
        selected.push({
          testId: dt.id,
          file: dt.file,
          name: dt.name,
          why: isNewFile ? `new test file: ${dt.file}` : `new test in existing file: ${dt.id}`,
        });
        continue;
      }

      const fileHit =
        recorded.unskippable ||
        changedFilesSet.has(recorded.file) ||
        recorded.modules.some((m) => changedFilesSet.has(m)) ||
        recorded.assets.some((a) => changedFilesSet.has(a));
      if (fileHit) fileLevelWouldRunCount++;

      const why = findTriggerReason(
        recorded,
        graph,
        changedTestFiles,
        changedAssets,
        changedEnvKeys,
        changedDirs,
        changedSymbols,
        fullAstChangedFiles,
      );
      if (why) {
        selected.push({ testId: recorded.id, file: recorded.file, name: recorded.name, why });
      }
    }
  } else {
    totalCount = graph.tests.length;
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

function markFileFailOpen(
  rel: string,
  oldHashes: FileHashes,
  changedSymbols: Set<string>,
  fullAstChangedFiles: Set<string>,
): void {
  changedSymbols.add(`${rel}::<module>`);
  fullAstChangedFiles.add(rel);
  for (const fn of Object.keys(oldHashes.functions)) {
    changedSymbols.add(`${rel}::${fn}`);
  }
}

function findTriggerReason(
  t: TestRecord,
  graph: DependencyGraph,
  changedTestFiles: Set<string>,
  changedAssets: Set<string>,
  changedEnvKeys: Set<string>,
  changedDirs: Set<string>,
  changedSymbols: Set<string>,
  fullAstChangedFiles: Set<string>,
): string | undefined {
  if (t.unskippable) return "unskippable (external IO, secret/full env, or pinned)";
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
    // Fail open: if runtime captured a symbol absent from static AST map and the file AST changed.
    // Use Object.hasOwn so Object.prototype keys like "toString" or "constructor" never mask unmapped symbols.
    const sep = edge.lastIndexOf("::");
    const modRel = edge.slice(0, sep);
    const fnName = edge.slice(sep + 2);
    if (
      fullAstChangedFiles.has(modRel) &&
      fnName !== "<module>" &&
      Object.hasOwn(graph.fileHashes, modRel) &&
      !Object.hasOwn(graph.fileHashes[modRel]!.functions, fnName)
    ) {
      return `unmapped symbol fail-open: ${edge}`;
    }
  }
  return undefined;
}

function runAllPlan(
  graph: DependencyGraph,
  reason: string,
  liveTests?: DiscoveredTest[],
): SelectionPlan {
  const targets = liveTests
    ? liveTests.map((t) => ({ testId: t.id, file: t.file, name: t.name, why: reason }))
    : graph.tests.map((t) => ({ testId: t.id, file: t.file, name: t.name, why: reason }));
  return {
    runAll: true,
    runAllReason: reason,
    changedSymbols: [],
    selected: targets,
    skippedCount: 0,
    totalCount: targets.length,
    fileLevelWouldRunCount: targets.length,
  };
}
