import secretPatternSources from "./secret-patterns.json" with { type: "json" };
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
  alwaysRunPrefixes?: string[] | undefined;
  /**
   * Default off. For node-test graphs only, trust the recorded graph to be complete: an ordinary
   * modified JS/TS file that appears nowhere in it no longer forces a full run.
   */
  trustGraph?: boolean | undefined;
}

const SECRET_ENV_PATTERNS: readonly RegExp[] = secretPatternSources.map(
  (pattern) => new RegExp(pattern, "i"),
);

export function isSecretEnvKey(name: string): boolean {
  return SECRET_ENV_PATTERNS.some((re) => re.test(name));
}

const SAFE_IGNORE_BASENAMES = new Set([
  "license",
  "license.md",
  "license.txt",
  ".gitignore",
  ".editorconfig",
]);

const CONFIG_BASENAMES = new Set([
  "conftest.py",
  "sitecustomize.py",
  "usercustomize.py",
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
  "vitest.config.mjs",
  "vitest.config.cts",
  "vitest.config.cjs",
  "vite.config.ts",
  "vite.config.js",
  "vite.config.mts",
  "vite.config.mjs",
  "vite.config.cts",
  "vite.config.cjs",
  "playwright.config.ts",
  "playwright.config.js",
  "playwright.config.mts",
  "playwright.config.mjs",
  "playwright.config.cts",
  "playwright.config.cjs",
  "next.config.ts",
  "next.config.js",
  "next.config.mts",
  "next.config.mjs",
  "next.config.cts",
  "next.config.cjs",
  "nuxt.config.ts",
  "nuxt.config.js",
  "nuxt.config.mts",
  "nuxt.config.mjs",
  "nuxt.config.cts",
  "nuxt.config.cjs",
  "svelte.config.ts",
  "svelte.config.js",
  "svelte.config.mts",
  "svelte.config.mjs",
  "svelte.config.cts",
  "svelte.config.cjs",
  "astro.config.ts",
  "astro.config.js",
  "astro.config.mts",
  "astro.config.mjs",
  "astro.config.cts",
  "astro.config.cjs",
  "webpack.config.ts",
  "webpack.config.js",
  "webpack.config.mts",
  "webpack.config.mjs",
  "webpack.config.cts",
  "webpack.config.cjs",
  "rspack.config.ts",
  "rspack.config.js",
  "rspack.config.mts",
  "rspack.config.mjs",
  "rspack.config.cts",
  "rspack.config.cjs",
  "tailwind.config.ts",
  "tailwind.config.js",
  "tailwind.config.mts",
  "tailwind.config.mjs",
  "tailwind.config.cts",
  "tailwind.config.cjs",
  "postcss.config.ts",
  "postcss.config.js",
  "postcss.config.mts",
  "postcss.config.mjs",
  "postcss.config.cts",
  "postcss.config.cjs",
  "schema.prisma",
  "drizzle.config.ts",
  "drizzle.config.js",
  "drizzle.config.mts",
  "drizzle.config.mjs",
  "drizzle.config.cts",
  "drizzle.config.cjs",
  "alembic.ini",
  "dockerfile",
  "makefile",
  "cargo.toml",
  "cargo.lock",
  "build.rs",
  "rust-toolchain.toml",
  "rust-toolchain",
]);

const CONFIG_FILENAME_RE =
  /^(?:vitest|vite|playwright|jest|babel|postcss|webpack|rspack|rollup|next|nuxt|svelte|astro|tsup|esbuild|tailwind|drizzle)\.config\.[cm]?[jt]sx?$|^vitest\.workspace\.[cm]?[jt]s$|^tsconfig\..*\.json$/i;

const PYTHON_CODE_EXTENSIONS = new Set([".py"]);
const SHELL_SCRIPT_EXTENSIONS = new Set([".sh", ".bash", ".zsh"]);

function isConfigOrStartupFile(relPath: string): boolean {
  const base = relPath.split("/").pop()?.toLowerCase() ?? "";
  return CONFIG_BASENAMES.has(base) || base.startsWith(".env") || CONFIG_FILENAME_RE.test(base);
}

const SAFE_TRACKED_DIR_EXTENSIONS = new Set([
  ".sql",
  ".json",
  ".yaml",
  ".yml",
  ".txt",
  ".csv",
  ".xml",
  ".toml",
  ".html",
]);

function immediateParentDir(relPath: string): string {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? "." : relPath.slice(0, idx);
}

function fileExtensionLower(relPath: string): string {
  const base = relPath.split("/").pop() ?? "";
  const dot = base.lastIndexOf(".");
  return dot <= 0 ? "" : base.slice(dot).toLowerCase();
}

/**
 * Exempts an unrecognized file ONLY when it is a proven addition or deletion of a known
 * plain data/asset extension directly inside a tracked non-root directory whose listing
 * hash actually changed (so dirReads catches it). Never lets a single test's directory
 * read exempt unknown binary/style/snapshot/doc types (.wasm, .snap, .css, .dat, .md, etc.).
 */
function isCoveredByTrackedParentDir(
  relPath: string,
  graphDirHashes: Record<string, string>,
  currentDirHashes: Record<string, string>,
  addedOrDeletedSet: Set<string>,
): boolean {
  if (!addedOrDeletedSet.has(relPath)) return false;
  if (!SAFE_TRACKED_DIR_EXTENSIONS.has(fileExtensionLower(relPath))) return false;
  const parent = immediateParentDir(relPath);
  if (parent === "." || parent === "") return false;
  if (!Object.hasOwn(graphDirHashes, parent)) return false;
  const oldHash = graphDirHashes[parent];
  const curHash = Object.hasOwn(currentDirHashes, parent) ? currentDirHashes[parent] : undefined;
  return curHash !== oldHash;
}

/**
 * Inverted-proof exemption for split CI jobs (e.g. fast-tests / browser-tests / self-host-tests).
 * Exempts a changed unreferenced code or shell-script file ONLY when ALL of the following hold:
 * 1. Kernel-level strace emitted `observedRepoPaths` (unpruned set of every repo path opened,
 *    statted, readlinked, accessed, or executed by any process during recording).
 * 2. The file was NEVER observed during recording (`!observedRepoSet.has(relPath)`).
 * 3. Git raw diff proved it is a content-only modification of an existing regular file with
 *    unchanged mode (`plainModifiedRegularFiles` — never a symlink, typechange, mode change,
 *    addition, deletion, rename, or untracked file).
 * 4. It is not a config/startup file (`isConfigOrStartupFile`) and matches a supported language.
 */
function isUnreferencedModifiedCodeOrScript(
  relPath: string,
  graph: DependencyGraph,
  observedRepoSet: Set<string>,
  plainModifiedRegularFiles: string[] | undefined,
  plainModifiedRegularSet: Set<string>,
  provenSiblingTestSet: Set<string>,
): boolean {
  if (graph.observedRepoPaths === undefined) return false;
  if (observedRepoSet.has(relPath)) return false;
  if (plainModifiedRegularFiles === undefined) return false;
  if (!plainModifiedRegularSet.has(relPath)) return false;
  if (graph.meta.e2eMode === true) {
    return provenSiblingTestSet.has(relPath);
  }
  const ext = fileExtensionLower(relPath);
  if (graph.language === "python") {
    return PYTHON_CODE_EXTENSIONS.has(ext) || SHELL_SCRIPT_EXTENSIONS.has(ext);
  }
  return false;
}

const NODE_SOURCE_RE = /\.[cm]?[jt]sx?$/i;
const NODE_CONFIG_RE = /\.config\.[cm]?[jt]sx?$/i;

/** Case-insensitive and Unicode-normalizing filesystems can record a spelling git never reports. */
function foldPath(relPath: string): string {
  return relPath.normalize("NFC").toLowerCase();
}

function collectRecordedPaths(graph: DependencyGraph): Set<string> {
  const paths = [
    ...Object.keys(graph.fileHashes),
    ...Object.keys(graph.assetHashes),
    ...Object.keys(graph.testFileHashes),
    ...(graph.observedRepoPaths ?? []),
  ];
  for (const t of graph.tests) {
    paths.push(t.file, ...t.modules, ...t.assets);
    for (const edge of t.functions) paths.push(edge.slice(0, edge.lastIndexOf("::")));
  }
  return new Set(paths.map(foldPath));
}

/**
 * Opt-in `trustGraph` exemption. Absence from a node-test graph is evidence, not proof, that no
 * test depends on a file (DESIGN.md lists what the recorder cannot see), so it stays limited to
 * content-only edits of ordinary source files. Dot paths, `*.config.*` files, and `node_modules`
 * (which the recorder ignores on purpose) keep failing open.
 */
function isTrustedUnrecordedSource(
  relPath: string,
  trustedRecordedPaths: Set<string>,
  plainModifiedRegularSet: Set<string>,
  addedOrDeletedSet: Set<string>,
): boolean {
  if (!plainModifiedRegularSet.has(relPath) || addedOrDeletedSet.has(relPath)) return false;
  if (!NODE_SOURCE_RE.test(relPath) || NODE_CONFIG_RE.test(relPath)) return false;
  if (relPath.split("/").some((seg) => seg.startsWith(".") || seg === "node_modules")) return false;
  return !trustedRecordedPaths.has(foldPath(relPath));
}

/**
 * Inverted unknown-file rule: ANY unrecognized changed file fails open (runAll),
 * with ONLY a tiny explicit safe-ignore allowlist (*.md, LICENSE, .gitignore, .editorconfig)
 * that no test was seen reading, a proven addition/deletion directly inside a tracked
 * non-root directory whose listing hash changed, a proven plain-modified regular
 * code/script file that was never observed during recording, or an unrecorded source file
 * under the opt-in `trustGraph` policy.
 */
function isRiskyUnrecognizedFile(
  relPath: string,
  graph: DependencyGraph,
  hasher: AstHasherPort,
  observedRepoSet: Set<string>,
  plainModifiedRegularFiles: string[] | undefined,
  plainModifiedRegularSet: Set<string>,
  provenSiblingTestSet: Set<string>,
  currentDirHashes: Record<string, string>,
  addedOrDeletedSet: Set<string>,
  trustedRecordedPaths: Set<string> | undefined,
): boolean {
  // sfci's own derived cache lives in .sfci/ inside the repo by default.
  // Its contents are outputs, never test inputs (recorders exclude it), so
  // a change there alone must not fail open to run-all.
  if (relPath.split("/").includes(".sfci")) return false;
  if (isConfigOrStartupFile(relPath)) return true;
  if (
    isUnreferencedModifiedCodeOrScript(
      relPath,
      graph,
      observedRepoSet,
      plainModifiedRegularFiles,
      plainModifiedRegularSet,
      provenSiblingTestSet,
    )
  ) {
    return false;
  }
  if (
    trustedRecordedPaths !== undefined &&
    isTrustedUnrecordedSource(
      relPath,
      trustedRecordedPaths,
      plainModifiedRegularSet,
      addedOrDeletedSet,
    )
  ) {
    return false;
  }
  if (hasher.canHash(relPath)) return true;
  const base = relPath.split("/").pop()?.toLowerCase() ?? "";
  if (base.endsWith(".md") || SAFE_IGNORE_BASENAMES.has(base)) return false;
  if (isCoveredByTrackedParentDir(relPath, graph.dirHashes, currentDirHashes, addedOrDeletedSet)) {
    return false;
  }
  return true;
}

function mergeOptionalSorted(
  a: string[] | undefined,
  b: string[] | undefined,
): string[] | undefined {
  if (a === undefined && b === undefined) return undefined;
  return [...new Set([...(a ?? []), ...(b ?? [])])].sort();
}

export function mergeDuplicateTestRecords(tests: TestRecord[]): Map<string, TestRecord> {
  const byId = new Map<string, TestRecord>();
  for (const t of tests) {
    const existing = byId.get(t.id);
    if (!existing) {
      byId.set(t.id, t);
      continue;
    }
    const dbReads = mergeOptionalSorted(existing.dbReads, t.dbReads);
    const dbWrites = mergeOptionalSorted(existing.dbWrites, t.dbWrites);
    const mutates = mergeOptionalSorted(existing.mutates, t.mutates);
    const unskippable = existing.unskippable || t.unskippable;
    const unskippableReason = unskippable
      ? (existing.unskippableReason ?? t.unskippableReason)
      : undefined;
    byId.set(t.id, {
      id: existing.id,
      file: existing.file,
      name: existing.name,
      durationMs: existing.durationMs + t.durationMs,
      modules: [...new Set([...existing.modules, ...t.modules])].sort(),
      functions: [...new Set([...existing.functions, ...t.functions])].sort(),
      assets: [...new Set([...existing.assets, ...t.assets])].sort(),
      envKeys: [...new Set([...existing.envKeys, ...t.envKeys])].sort(),
      dirReads: [...new Set([...existing.dirReads, ...t.dirReads])].sort(),
      ...(dbReads !== undefined ? { dbReads } : {}),
      ...(dbWrites !== undefined ? { dbWrites } : {}),
      ...(mutates !== undefined ? { mutates } : {}),
      unskippable,
      ...(unskippableReason !== undefined ? { unskippableReason } : {}),
    });
  }
  return byId;
}

/**
 * Pure, fail-open regression test selector.
 * Whenever an input cannot be proven unchanged, schedules affected tests (or all tests when global).
 */
export async function selectAffectedTests(
  graph: DependencyGraph,
  snapshot: WorkspaceSnapshot,
  hasher: AstHasherPort,
  policy: SelectionPolicy = {},
): Promise<SelectionPlan> {
  const liveTests = snapshot.discoveredTests;

  if (!snapshot.baseCommitValid) {
    return runAllPlan(
      graph,
      snapshot.baseCommitError ?? `stale or unreachable baseCommit: ${graph.baseCommit}`,
      liveTests,
    );
  }

  for (const key of new Set([
    ...Object.keys(graph.globalHashes),
    ...Object.keys(snapshot.globalHashes),
  ])) {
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
  const provenSiblingTestSet = new Set(snapshot.provenSiblingTestFiles ?? []);
  const changedFilesSet = new Set(snapshot.changedFiles);
  const addedOrDeletedSet = new Set(snapshot.addedOrDeletedFiles ?? []);
  const plainModifiedRegularSet = new Set(snapshot.plainModifiedRegularFiles ?? []);
  const observedRepoSet = new Set(graph.observedRepoPaths ?? []);
  const trustedRecordedPaths =
    policy.trustGraph === true && graph.language === "node-test"
      ? collectRecordedPaths(graph)
      : undefined;
  const changedSymbols = new Set<string>();
  const changedAssets = new Set<string>();
  const changedTestFiles = new Set<string>();
  const fullAstChangedFiles = new Set<string>();

  // Unconditionally re-hash every recorded asset and test file against disk so gitignored
  // or untracked generated fixtures/assets are never missed even if git diff omits them.
  for (const [rel, oldHash] of Object.entries(graph.assetHashes)) {
    if (snapshot.hashRawFile(rel) !== oldHash) {
      changedAssets.add(rel);
      changedFilesSet.add(rel);
    }
  }
  for (const [rel, oldHash] of Object.entries(graph.testFileHashes)) {
    if (snapshot.hashRawFile(rel) !== oldHash) {
      changedTestFiles.add(rel);
      changedFilesSet.add(rel);
    }
  }

  for (const rel of changedFilesSet) {
    const baseName = rel.split("/").pop()?.toLowerCase() ?? "";
    if (baseName === "conftest.py") {
      return runAllPlan(graph, `pytest conftest changed: ${rel}`, liveTests);
    }
    if (isConfigOrStartupFile(rel)) {
      return runAllPlan(graph, `config or env file changed: ${rel}`, liveTests);
    }
    const isKnownTestFile = Object.hasOwn(graph.testFileHashes, rel) || discoveredFiles.has(rel);
    const isKnownAsset = Object.hasOwn(graph.assetHashes, rel);
    const isKnownSource = Object.hasOwn(graph.fileHashes, rel);

    if (
      isKnownTestFile &&
      (!Object.hasOwn(graph.testFileHashes, rel) ||
        snapshot.hashRawFile(rel) !== graph.testFileHashes[rel])
    ) {
      changedTestFiles.add(rel);
    }
    if (isKnownAsset && snapshot.hashRawFile(rel) !== graph.assetHashes[rel]) {
      changedAssets.add(rel);
    }
    if (!isKnownSource) {
      if (
        !isKnownTestFile &&
        !isKnownAsset &&
        isRiskyUnrecognizedFile(
          rel,
          graph,
          hasher,
          observedRepoSet,
          snapshot.plainModifiedRegularFiles,
          plainModifiedRegularSet,
          provenSiblingTestSet,
          snapshot.currentDirHashes,
          addedOrDeletedSet,
          trustedRecordedPaths,
        )
      ) {
        return runAllPlan(graph, `unrecognized file changed: ${rel}`, liveTests);
      }
      continue;
    }

    const oldHashes = graph.fileHashes[rel];
    if (!oldHashes) continue;

    const newCode = snapshot.readText(rel);
    if (newCode === undefined || !hasher.canHash(rel)) {
      markFileFailOpen(rel, oldHashes, changedSymbols, fullAstChangedFiles);
      continue;
    }

    let newHashes: FileHashes;
    try {
      newHashes = await hasher.hashSource(rel, newCode);
    } catch {
      markFileFailOpen(rel, oldHashes, changedSymbols, fullAstChangedFiles);
      continue;
    }

    let symbolChanged = false;
    if (newHashes.module !== oldHashes.module) {
      changedSymbols.add(`${rel}::<module>`);
      symbolChanged = true;
    }
    for (const fn of new Set([
      ...Object.keys(oldHashes.functions),
      ...Object.keys(newHashes.functions),
    ])) {
      const oldFn = Object.hasOwn(oldHashes.functions, fn) ? oldHashes.functions[fn] : undefined;
      const newFn = Object.hasOwn(newHashes.functions, fn) ? newHashes.functions[fn] : undefined;
      if (oldFn !== newFn) {
        changedSymbols.add(`${rel}::${fn}`);
        symbolChanged = true;
      }
    }
    if (newHashes.full !== oldHashes.full) {
      fullAstChangedFiles.add(rel);
      if (!symbolChanged) changedSymbols.add(`${rel}::<module>`);
    }
  }

  const envHmacValid = snapshot.envHmacValid !== false;
  const changedEnvKeys = new Set(
    Object.entries(graph.envSnapshot)
      .filter(
        ([k, oldDigest]) =>
          !envHmacValid ||
          (Object.hasOwn(snapshot.currentEnv, k) ? snapshot.currentEnv[k] : null) !== oldDigest,
      )
      .map(([k]) => k),
  );
  const changedDirs = new Set(
    Object.entries(graph.dirHashes)
      .filter(
        ([d, oldHash]) =>
          (Object.hasOwn(snapshot.currentDirHashes, d)
            ? snapshot.currentDirHashes[d]
            : undefined) !== oldHash,
      )
      .map(([d]) => d),
  );

  const graphById = mergeDuplicateTestRecords(graph.tests);
  const targets: DiscoveredTest[] =
    liveTests ?? [...graphById.values()].map((t) => ({ id: t.id, file: t.file, name: t.name }));

  const selected: SelectionReason[] = [];
  let fileLevelWouldRunCount = 0;

  for (const dt of targets) {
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

    if (
      recorded.unskippable ||
      changedFilesSet.has(recorded.file) ||
      recorded.modules.some((m) => changedFilesSet.has(m)) ||
      recorded.assets.some((a) => changedFilesSet.has(a))
    ) {
      fileLevelWouldRunCount++;
    }

    const why = findTriggerReason(
      recorded,
      graph,
      changedTestFiles,
      changedAssets,
      changedEnvKeys,
      envHmacValid,
      changedDirs,
      changedSymbols,
      fullAstChangedFiles,
    );
    if (why) selected.push({ testId: recorded.id, file: recorded.file, name: recorded.name, why });
  }

  return {
    runAll: false,
    changedSymbols: [...changedSymbols].sort(),
    selected,
    skippedCount: targets.length - selected.length,
    totalCount: targets.length,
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
  envHmacValid: boolean,
  changedDirs: Set<string>,
  changedSymbols: Set<string>,
  fullAstChangedFiles: Set<string>,
): string | undefined {
  if (t.unskippable) {
    return t.unskippableReason
      ? `unskippable (${t.unskippableReason})`
      : "unskippable (external IO, secret/full env, or pinned)";
  }
  if (changedTestFiles.has(t.file)) return `test file changed: ${t.file}`;
  for (const asset of t.assets) if (changedAssets.has(asset)) return `asset changed: ${asset}`;
  if (!envHmacValid && t.envKeys.length > 0) {
    return "HMAC key missing or mismatched for env verification";
  }
  for (const key of t.envKeys) if (changedEnvKeys.has(key)) return `env changed: ${key}`;
  for (const dir of t.dirReads)
    if (changedDirs.has(dir)) return `directory listing changed: ${dir}`;
  for (const mod of t.modules) {
    if (changedSymbols.has(`${mod}::<module>`)) return `module skeleton changed: ${mod}`;
  }
  for (const edge of t.functions) {
    if (changedSymbols.has(edge)) return `function changed: ${edge}`;
    const sep = edge.lastIndexOf("::");
    const modRel = edge.slice(0, sep);
    const fnName = edge.slice(sep + 2);
    const modHashes = Object.hasOwn(graph.fileHashes, modRel)
      ? graph.fileHashes[modRel]
      : undefined;
    if (
      fullAstChangedFiles.has(modRel) &&
      fnName !== "<module>" &&
      modHashes !== undefined &&
      !Object.hasOwn(modHashes.functions, fnName)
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
  const targets = (liveTests ?? graph.tests).map((t) => ({
    testId: t.id,
    file: t.file,
    name: t.name,
    why: reason,
  }));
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
