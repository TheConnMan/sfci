import { isMissingSnapshotProbe, resolveTestBodyKey, splitFunctionEdge } from "./closure.ts";
import secretPatternSources from "./secret-patterns.json" with { type: "json" };
import type {
  AstHasherPort,
  DependencyGraph,
  DiscoveredTest,
  FileHashes,
  SelectionPlan,
  SelectionReason,
  TestFileBodyHashes,
  TestRecord,
  WorkspaceSnapshot,
} from "./types.ts";

export interface SelectionPolicy {
  alwaysRunPrefixes?: string[] | undefined;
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

/**
 * Inverted unknown-file rule: ANY unrecognized changed file fails open (runAll),
 * with ONLY a tiny explicit safe-ignore allowlist (*.md, LICENSE, .gitignore, .editorconfig)
 * that no test was seen reading, a proven addition/deletion directly inside a tracked
 * non-root directory whose listing hash changed, or a proven plain-modified regular
 * code/script file that was never observed during recording.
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

export function isTestRecordStatelessIsolated(
  t: TestRecord,
  fileHashes: Readonly<Record<string, FileHashes>>,
  assetHashes?: Readonly<Record<string, string>>,
  dirHashes?: Readonly<Record<string, string>>,
): boolean {
  if (
    t.unskippable ||
    t.skipped ||
    t.envKeys.length > 0 ||
    t.assets.some((a) => !isMissingSnapshotProbe(a, assetHashes?.[a])) ||
    t.dirReads.some((d) => !isMissingSnapshotProbe(d, dirHashes?.[d])) ||
    (t.dbReads !== undefined && t.dbReads.length > 0) ||
    (t.dbWrites !== undefined && t.dbWrites.length > 0) ||
    (t.mutates !== undefined && t.mutates.length > 0)
  ) {
    return false;
  }
  for (const mod of t.modules) {
    if (fileHashes[mod]?.stateless !== true) return false;
  }
  for (const edge of t.functions) {
    const split = splitFunctionEdge(edge, (r) => Object.hasOwn(fileHashes, r));
    if (!split || fileHashes[split.fileRel]?.stateless !== true) return false;
  }
  return true;
}

export interface PropagateSiblingEdgesOptions {
  /**
   * When true (used by runners such as Cargo/Rust whose tests in a binary can execute in
   * arbitrary or concurrent order), propagate the union of sibling edges bidirectionally across
   * every non-skipped test in a file whenever any sibling (or the file itself) is non-stateless.
   */
  bidirectional?: boolean | undefined;
}

export function propagateNonStatelessSiblingEdges(
  testsInExecutionOrder: readonly TestRecord[],
  fileHashes: Readonly<Record<string, FileHashes>>,
  assetHashes?: Readonly<Record<string, string>>,
  dirHashes?: Readonly<Record<string, string>>,
  options?: PropagateSiblingEdgesOptions,
): void {
  if (options?.bidirectional) {
    const byFile = new Map<string, TestRecord[]>();
    for (const t of testsInExecutionOrder) {
      const list = byFile.get(t.file);
      if (list) list.push(t);
      else byFile.set(t.file, [t]);
    }

    for (const [file, group] of byFile.entries()) {
      const active = group.filter((t) => !t.skipped);
      if (active.length < 2) continue;
      const fileItselfNonStateless =
        Object.hasOwn(fileHashes, file) && fileHashes[file]?.stateless !== true;
      const anyNonStateless =
        fileItselfNonStateless ||
        active.some(
          (t) =>
            t.envKeys.length > 0 ||
            !isTestRecordStatelessIsolated(t, fileHashes, assetHashes, dirHashes),
        );
      if (!anyNonStateless) continue;

      const modules = new Set<string>();
      const functions = new Set<string>();
      const assets = new Set<string>();
      const dirReads = new Set<string>();
      const envKeys = new Set<string>();
      let unskippable = false;
      let unskippableReason: TestRecord["unskippableReason"];

      for (const t of active) {
        for (const m of t.modules) modules.add(m);
        for (const f of t.functions) functions.add(f);
        for (const a of t.assets) assets.add(a);
        for (const d of t.dirReads) dirReads.add(d);
        for (const e of t.envKeys) envKeys.add(e);
        if (t.unskippable) {
          unskippable = true;
          unskippableReason ??= t.unskippableReason;
        }
      }

      const sortedFunctions = [...functions].sort();
      const sortedAssets = [...assets].sort();
      const sortedDirReads = [...dirReads].sort();
      const sortedEnvKeys = [...envKeys].sort();

      for (const t of active) {
        const mods = new Set(t.modules);
        for (const m of modules) {
          if (m !== t.file) mods.add(m);
        }
        t.modules = [...mods].sort();
        t.functions = [...sortedFunctions];
        t.assets = [...sortedAssets];
        t.dirReads = [...sortedDirReads];
        t.envKeys = [...sortedEnvKeys];
        if (unskippable) {
          t.unskippable = true;
          if (!t.unskippableReason && unskippableReason) {
            t.unskippableReason = unskippableReason;
          }
        }
      }
    }
    return;
  }

  const accumByFile = new Map<
    string,
    {
      modules: Set<string>;
      functions: Set<string>;
      assets: Set<string>;
      dirReads: Set<string>;
      envKeys: Set<string>;
      unskippable: boolean;
    }
  >();

  for (const t of testsInExecutionOrder) {
    const prior = accumByFile.get(t.file);
    if (prior) {
      const mods = new Set(t.modules);
      for (const m of prior.modules) {
        if (m !== t.file) mods.add(m);
      }
      t.modules = [...mods].sort();
      t.functions = [...new Set([...t.functions, ...prior.functions])].sort();
      t.assets = [...new Set([...t.assets, ...prior.assets])].sort();
      t.dirReads = [...new Set([...t.dirReads, ...prior.dirReads])].sort();
      t.envKeys = [...new Set([...t.envKeys, ...prior.envKeys])].sort();
      if (prior.unskippable) t.unskippable = true;
    }

    const touchesNonStateless =
      t.envKeys.length > 0 || !isTestRecordStatelessIsolated(t, fileHashes, assetHashes, dirHashes);

    if (touchesNonStateless) {
      let bucket = accumByFile.get(t.file);
      if (!bucket) {
        bucket = {
          modules: new Set(),
          functions: new Set(),
          assets: new Set(),
          dirReads: new Set(),
          envKeys: new Set(),
          unskippable: false,
        };
        accumByFile.set(t.file, bucket);
      }
      for (const m of t.modules) bucket.modules.add(m);
      for (const f of t.functions) bucket.functions.add(f);
      for (const a of t.assets) bucket.assets.add(a);
      for (const d of t.dirReads) bucket.dirReads.add(d);
      for (const e of t.envKeys) bucket.envKeys.add(e);
      if (t.unskippable) bucket.unskippable = true;
    }
  }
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
      ...(existing.skipped && t.skipped ? { skipped: true } : {}),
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
  const changedSymbols = new Set<string>();
  const changedAssets = new Set<string>();
  const changedTestFiles = new Set<string>();
  const testFileBodyDiffs = new Map<
    string,
    { oldBodies: TestFileBodyHashes; newBodies: TestFileBodyHashes }
  >();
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

  const effectiveFileHashes: Record<string, FileHashes> = { ...graph.fileHashes };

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
      effectiveFileHashes[rel] = { ...oldHashes, stateless: false };
      markFileFailOpen(rel, oldHashes, changedSymbols, fullAstChangedFiles);
      continue;
    }

    let newHashes: FileHashes;
    try {
      newHashes = await hasher.hashSource(rel, newCode);
    } catch {
      effectiveFileHashes[rel] = { ...oldHashes, stateless: false };
      markFileFailOpen(rel, oldHashes, changedSymbols, fullAstChangedFiles);
      continue;
    }

    if (oldHashes.stateless !== true || newHashes.stateless !== true) {
      effectiveFileHashes[rel] = { ...newHashes, stateless: false };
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

  // When a recorded test file changed and the graph recorded per-test body hashes,
  // re-hash its test bodies so editing one test does not re-run unchanged sibling tests —
  // ONLY when the skeleton is unchanged, no new test bodies appeared, and every recorded test
  // in that file touches only proven-stateless modules (both baseline and live, with zero
  // assets/dirReads/envKeys/DB/mutates).
  if (hasher.hashTestFile && graph.testFileBodies) {
    for (const rel of changedTestFiles) {
      const oldBodies = Object.hasOwn(graph.testFileBodies, rel)
        ? graph.testFileBodies[rel]
        : undefined;
      if (!oldBodies) continue;
      const code = snapshot.readText(rel);
      if (code === undefined) continue;
      try {
        const newBodies = await hasher.hashTestFile(rel, code);
        if (!newBodies || newBodies.skeleton !== oldBodies.skeleton) continue;
        const hasNewBodyKey = Object.keys(newBodies.bodies).some(
          (k) => !Object.hasOwn(oldBodies.bodies, k),
        );
        if (hasNewBodyKey) continue;
        const fileTests = graph.tests.filter((t) => t.file === rel);
        if (fileTests.length === 0) continue;
        const allIsolatedAndStateless = fileTests.every((t) =>
          isTestRecordStatelessIsolated(t, effectiveFileHashes, graph.assetHashes, graph.dirHashes),
        );
        if (allIsolatedAndStateless) {
          testFileBodyDiffs.set(rel, { oldBodies, newBodies });
        }
      } catch {
        // Parse error or unsupported construct: fail open to whole changed test file.
      }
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
      testFileBodyDiffs,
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
  testFileBodyDiffs: Map<string, { oldBodies: TestFileBodyHashes; newBodies: TestFileBodyHashes }>,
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
  if (changedTestFiles.has(t.file)) {
    const bodyDiff = testFileBodyDiffs.get(t.file);
    if (!bodyDiff) {
      return `test file changed: ${t.file}`;
    }
    const oldKey = resolveTestBodyKey(t, bodyDiff.oldBodies.bodies);
    const newKey = resolveTestBodyKey(t, bodyDiff.newBodies.bodies);
    if (
      oldKey === undefined ||
      newKey === undefined ||
      oldKey !== newKey ||
      bodyDiff.oldBodies.bodies[oldKey] !== bodyDiff.newBodies.bodies[newKey]
    ) {
      return `test body changed: ${t.id}`;
    }
  }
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
    const split = splitFunctionEdge(edge, (rel) => Object.hasOwn(graph.fileHashes, rel));
    if (!split) continue;
    const modRel = split.fileRel;
    const fnName = split.symbol;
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
