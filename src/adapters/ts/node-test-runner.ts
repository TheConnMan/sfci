import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { mergeIncrementalGraph, propagateMergedSiblingEdges } from "../../domain/incremental.ts";
import { propagateNonStatelessSiblingEdges } from "../../domain/selector.ts";
import type {
  DependencyGraph,
  DiscoveredTest,
  FileHashes,
  SelectionReason,
  TestFileBodyHashes,
  TestRecord,
} from "../../domain/types.ts";
import {
  collectGlobalFileHashes,
  generateEnvHmacKey,
  hashDirListing,
  hashRawFile,
  hmacEnvValue,
  hmacKeyFingerprint,
} from "../shared/crypto.ts";
import { JsonGraphStore } from "../store/json-store.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";
import { OxcAstHasher } from "./oxc-hasher.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const PRELOAD_SCRIPT = NodePath.join(THIS_DIR, "node-test-preload.ts");

const NODE_GLOBAL_FILES = [
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "tsconfig.json",
];

const SKIP_DIRS = new Set(["node_modules", ".git", ".sfci", ".venv", "venv"]);

const NATIVE_TEST_FILENAME_RE = /(?:\.(?:test|spec)|[-_]test|^test[-_].*|^test)\.[cm]?[jt]s$/i;
const TEST_DIR_FILE_RE = /\.[cm]?[jt]s$/i;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === "string");
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function leafTestName(fullName: string): string {
  const idx = fullName.lastIndexOf(" > ");
  return idx === -1 ? fullName : fullName.slice(idx + 3);
}

function parseTestRecordsFromPreload(raw: unknown): TestRecord[] {
  if (!Array.isArray(raw)) return [];
  const out: TestRecord[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    const id = item["id"];
    const file = item["file"];
    const name = item["name"];
    const durationMs = item["durationMs"];
    const modules = item["modules"];
    const functions = item["functions"];
    const assets = item["assets"];
    const envKeys = item["envKeys"];
    const dirReads = item["dirReads"];
    const unskippable = item["unskippable"];
    if (
      typeof id === "string" &&
      typeof file === "string" &&
      typeof name === "string" &&
      typeof durationMs === "number" &&
      isStringArray(modules) &&
      isStringArray(functions) &&
      isStringArray(assets) &&
      isStringArray(envKeys) &&
      isStringArray(dirReads) &&
      typeof unskippable === "boolean"
    ) {
      out.push({
        id,
        file,
        name,
        durationMs,
        modules,
        functions,
        assets,
        envKeys,
        dirReads,
        unskippable,
        ...(item["skipped"] === true ? { skipped: true } : {}),
      });
    }
  }
  return out;
}

/**
 * Matches Node's native `node --test` discovery:
 * `*.test.*`, `*.spec.*`, `*-test.*`, `*_test.*`, `test-*.*`, `test.*`, and files under `test/`.
 */
export function discoverNodeTestFiles(
  scopeRoot: string,
  gitRoot?: string,
  extraNodeTestArgs: readonly string[] = [],
): DiscoveredTest[] {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot ?? scopeRoot);
  const out: DiscoveredTest[] = [];

  const positional = extraNodeTestArgs.filter((a) => !a.startsWith("-"));
  if (positional.length > 0) {
    const seen = new Set<string>();
    const addPath = (raw: string) => {
      const full = NodePath.resolve(absScope, raw);
      if (!NodeFS.existsSync(full)) return;
      const st = NodeFS.statSync(full);
      if (st.isFile()) {
        const rel = NodePath.relative(absGit, full).replaceAll("\\", "/");
        if (!rel.startsWith("..") && !seen.has(rel)) {
          seen.add(rel);
          out.push({ id: rel, file: rel, name: rel });
        }
      } else if (st.isDirectory()) {
        for (const t of discoverNodeTestFiles(full, absGit)) {
          if (!seen.has(t.file)) {
            seen.add(t.file);
            out.push(t);
          }
        }
      }
    };
    for (const p of positional) addPath(p);
    return out.sort((a, b) => a.id.localeCompare(b.id));
  }

  const walk = (dir: string, insideTestDir: boolean) => {
    if (!NodeFS.existsSync(dir)) return;
    for (const ent of NodeFS.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(ent.name)) continue;
      const full = NodePath.join(dir, ent.name);
      if (ent.isDirectory()) {
        const nextInTest = insideTestDir || ent.name === "test";
        walk(full, nextInTest);
      } else if (
        NATIVE_TEST_FILENAME_RE.test(ent.name) ||
        (insideTestDir && TEST_DIR_FILE_RE.test(ent.name))
      ) {
        const rel = NodePath.relative(absGit, full).replaceAll("\\", "/");
        if (!rel.startsWith("..")) {
          out.push({ id: rel, file: rel, name: rel });
        }
      }
    }
  };

  walk(absScope, false);
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

/**
 * Reconcile per-test `node --test` targets against an existing graph + disk files so
 * individual recorded tests stay addressable while new test files are always scheduled.
 */
export function reconcileNodeTests(
  scopeRoot: string,
  gitRoot: string,
  graph: DependencyGraph | undefined,
  extraNodeTestArgs: readonly string[] = [],
): DiscoveredTest[] {
  const absGit = NodePath.resolve(gitRoot);
  const diskFiles = discoverNodeTestFiles(scopeRoot, gitRoot, extraNodeTestArgs);
  if (!graph) return diskFiles;

  const out: DiscoveredTest[] = [];
  const seenFiles = new Set<string>();
  const seenIds = new Set<string>();

  for (const t of graph.tests) {
    if (!NodeFS.existsSync(NodePath.join(absGit, t.file))) continue;
    seenFiles.add(t.file);
    if (!seenIds.has(t.id)) {
      seenIds.add(t.id);
      out.push({ id: t.id, file: t.file, name: t.name });
    }
  }

  for (const tf of diskFiles) {
    if (!seenFiles.has(tf.file)) {
      out.push(tf);
    }
  }

  return out.sort((a, b) => a.id.localeCompare(b.id));
}

export class NodeTestFailureError extends Error {
  readonly exitCode: number;

  constructor(message: string, exitCode: number) {
    super(message);
    this.name = "NodeTestFailureError";
    this.exitCode = exitCode;
  }
}

interface TracedNodeFileResult {
  tests: TestRecord[];
  executedNames: Set<string>;
}

function parseTapSkippedTestNames(tapOutput: string): Set<string> {
  const skipped = new Set<string>();
  const suiteStack: string[] = [];
  for (const rawLine of tapOutput.split(/\r?\n/)) {
    const indentMatch = /^( *)/.exec(rawLine);
    const depth = Math.floor((indentMatch?.[1]?.length ?? 0) / 4);
    const trimmed = rawLine.trim();
    if (trimmed.startsWith("# Subtest: ")) {
      const name = trimmed.slice("# Subtest: ".length).trim();
      suiteStack.length = depth;
      suiteStack[depth] = name;
      continue;
    }
    const okSkip = /^ok\s+\d+\s+-\s+(.+?)\s+#\s+(?:SKIP|TODO)\b/i.exec(trimmed);
    if (okSkip?.[1]) {
      const leaf = okSkip[1].trim();
      const ancestors = suiteStack.slice(0, depth).filter(Boolean);
      const fullName = ancestors.length > 0 ? [...ancestors, leaf].join(" > ") : leaf;
      skipped.add(fullName);
    }
  }
  return skipped;
}

function traceSingleNodeTestFile(
  absScope: string,
  gitRoot: string,
  fileRel: string,
  extraFlags: readonly string[],
  tmpDir: string,
  pattern?: string,
): TracedNodeFileResult {
  const preloadUrl = NodeURL.pathToFileURL(PRELOAD_SCRIPT).href;
  const safeName = fileRel.replaceAll("/", "__");
  const covDir = NodePath.join(tmpDir, `${safeName}.cov`);
  const traceOut = NodePath.join(tmpDir, `${safeName}.trace.json`);
  const ioOut = NodePath.join(tmpDir, `${safeName}.io.json`);
  NodeFS.mkdirSync(covDir, { recursive: true });
  const fileFull = NodePath.join(gitRoot, fileRel);

  const hasCustomReporter = extraFlags.some((f) => f.startsWith("--test-reporter"));
  const args = [
    "--import",
    preloadUrl,
    "--test",
    "--test-concurrency=1",
    ...(hasCustomReporter ? [] : ["--test-reporter=tap"]),
    ...extraFlags,
  ];
  if (pattern) {
    args.push(`--test-name-pattern=${pattern}`);
  }
  args.push(fileFull);

  const t0 = performance.now();
  const proc = spawnSync(process.execPath, args, {
    cwd: absScope,
    encoding: "utf-8",
    env: {
      ...process.env,
      NODE_V8_COVERAGE: covDir,
      SFCI_NODE_TRACE_OUT: traceOut,
      SFCI_NODE_IO_OUT: ioOut,
      SFCI_NODE_TEST_FILE: fileRel,
      SFCI_GIT_ROOT: gitRoot,
      SFCI_REPO_ROOT: absScope,
    },
  });

  const combined = `${proc.stdout ?? ""}\n${proc.stderr ?? ""}`;
  const reportedFailure = /\bfail\s+[1-9]\d*/i.test(combined);
  if (proc.status !== 0 || reportedFailure) {
    if (reportedFailure) {
      throw new NodeTestFailureError(
        `node --test ${fileRel} failed:\n${combined}`,
        proc.status && proc.status !== 0 ? proc.status : 1,
      );
    }
    throw new Error(`node --test ${fileRel} failed:\n${combined}`);
  }
  const durationMs = Math.round((performance.now() - t0) * 100) / 100;

  // Read V8 file-level coverage as fallback / safety net
  const v8Modules = new Set<string>();
  const v8Funcs = new Set<string>();
  for (const fname of NodeFS.readdirSync(covDir)) {
    if (!fname.endsWith(".json")) continue;
    try {
      const data: unknown = JSON.parse(NodeFS.readFileSync(NodePath.join(covDir, fname), "utf-8"));
      if (!isRecord(data) || !Array.isArray(data["result"])) continue;
      for (const script of data["result"]) {
        if (!isRecord(script) || typeof script["url"] !== "string") continue;
        if (!script["url"].startsWith("file://")) continue;
        let fsPath: string;
        try {
          fsPath = NodeURL.fileURLToPath(script["url"]);
        } catch {
          continue;
        }
        const resolved = NodePath.resolve(fsPath);
        if (!resolved.startsWith(gitRoot + NodePath.sep)) continue;
        const rel = resolved.slice(gitRoot.length + 1).replaceAll("\\", "/");
        if (
          rel === fileRel ||
          rel === "src/adapters/ts/node-test-preload.ts" ||
          rel.startsWith("node_modules/") ||
          rel.includes("/node_modules/") ||
          !/\.[cm]?[jt]sx?$/i.test(rel)
        ) {
          continue;
        }
        const fns = Array.isArray(script["functions"]) ? script["functions"] : [];
        let touched = false;
        for (let idx = 0; idx < fns.length; idx++) {
          const fn = fns[idx];
          if (!isRecord(fn) || !Array.isArray(fn["ranges"])) continue;
          const executed = fn["ranges"].some(
            (r) => isRecord(r) && typeof r["count"] === "number" && r["count"] > 0,
          );
          if (!executed) continue;
          touched = true;
          const fnName = typeof fn["functionName"] === "string" ? fn["functionName"] : "";
          if (fnName) v8Funcs.add(`${rel}::${fnName}`);
          else if (idx > 0) v8Funcs.add(`${rel}::<anonymous>`);
        }
        if (touched) v8Modules.add(rel);
      }
    } catch {
      // ignore malformed V8 coverage file
    }
  }

  const tapSkippedNames = parseTapSkippedTestNames(proc.stdout ?? "");

  let executedNames = new Set<string>();
  if (NodeFS.existsSync(traceOut)) {
    try {
      const traceData: unknown = JSON.parse(NodeFS.readFileSync(traceOut, "utf-8"));
      if (isRecord(traceData)) {
        if (isStringArray(traceData["executedNames"])) {
          executedNames = new Set(traceData["executedNames"]);
        }
        const hasDupes = traceData["hasDuplicateNames"] === true;
        const perTests = parseTestRecordsFromPreload(traceData["tests"]);
        const summaryRaw = isRecord(traceData["fileSummary"])
          ? traceData["fileSummary"]
          : undefined;
        const summaryMods = isStringArray(summaryRaw?.["modules"])
          ? summaryRaw["modules"]
          : [...v8Modules].sort();
        const summaryFuncs = isStringArray(summaryRaw?.["functions"])
          ? summaryRaw["functions"]
          : [...v8Funcs].sort();
        const summaryAssets = isStringArray(summaryRaw?.["assets"]) ? summaryRaw["assets"] : [];
        const summaryEnv = isStringArray(summaryRaw?.["envKeys"]) ? summaryRaw["envKeys"] : [];
        const summaryDirs = isStringArray(summaryRaw?.["dirReads"]) ? summaryRaw["dirReads"] : [];
        const summaryUnskip = summaryRaw?.["unskippable"] === true;

        if (!hasDupes && (perTests.length > 0 || tapSkippedNames.size > 0)) {
          const byName = new Map<string, TestRecord>();
          for (const rec of perTests) {
            if (tapSkippedNames.has(rec.name)) {
              rec.skipped = true;
            }
            byName.set(rec.name, rec);
          }
          for (const skipName of tapSkippedNames) {
            if (!byName.has(skipName)) {
              perTests.push({
                id: `${fileRel}::${skipName}`,
                file: fileRel,
                name: skipName,
                durationMs: 0,
                modules: [...summaryMods],
                functions: [...summaryFuncs],
                assets: [...summaryAssets],
                envKeys: [...summaryEnv],
                dirReads: [...summaryDirs],
                unskippable: summaryUnskip,
                skipped: true,
              });
            }
          }
          return { tests: perTests, executedNames };
        }
      }
    } catch {
      // fall through to file-level record
    }
  }

  let ioAssets: string[] = [];
  let ioDirs: string[] = [];
  let ioEnv: string[] = [];
  let ioUnskippable = false;
  if (NodeFS.existsSync(ioOut)) {
    try {
      const ioData: unknown = JSON.parse(NodeFS.readFileSync(ioOut, "utf-8"));
      if (isRecord(ioData)) {
        if (isStringArray(ioData["assets"])) ioAssets = ioData["assets"];
        if (isStringArray(ioData["dirReads"])) ioDirs = ioData["dirReads"];
        if (isStringArray(ioData["envKeys"])) ioEnv = ioData["envKeys"];
        if (typeof ioData["unskippable"] === "boolean") ioUnskippable = ioData["unskippable"];
      }
    } catch {
      ioUnskippable = true;
    }
  }

  return {
    tests: [
      {
        id: fileRel,
        file: fileRel,
        name: fileRel,
        durationMs,
        modules: [...v8Modules].sort(),
        functions: [...v8Funcs].sort(),
        assets: ioAssets,
        envKeys: ioEnv,
        dirReads: ioDirs,
        unskippable: ioUnskippable,
      },
    ],
    executedNames,
  };
}

export async function recordNodeTestGraph(
  scopeRoot: string,
  graphPath: string,
  extraNodeTestArgs: string[] = [],
): Promise<DependencyGraph> {
  const absScope = NodePath.resolve(scopeRoot);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(absScope) ?? absScope;
  const scopeRel = NodePath.relative(gitRoot, absScope).replaceAll("\\", "/") || ".";

  const testFiles = discoverNodeTestFiles(absScope, gitRoot, extraNodeTestArgs);
  if (testFiles.length === 0) {
    throw new Error(`No node --test files discovered in ${absScope}`);
  }

  const extraFlags = extraNodeTestArgs.filter((a) => a.startsWith("-"));
  const covBase = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-node-v8-"));

  try {
    const tests: TestRecord[] = [];
    const refSources = new Set<string>();
    const refAssets = new Set<string>();
    const refDirs = new Set<string>();
    const refEnv = new Set<string>();
    const refTestFiles = new Set<string>();

    for (const tf of testFiles) {
      const traced = traceSingleNodeTestFile(absScope, gitRoot, tf.file, extraFlags, covBase);
      refTestFiles.add(tf.file);
      for (const rec of traced.tests) {
        for (const m of rec.modules) refSources.add(m);
        for (const a of rec.assets) refAssets.add(a);
        for (const d of rec.dirReads) refDirs.add(d);
        for (const e of rec.envKeys) refEnv.add(e);
        tests.push(rec);
      }
    }

    const hasher = new OxcAstHasher(absScope);
    const fileHashes: DependencyGraph["fileHashes"] = {};
    for (const rel of [...refSources].sort()) {
      const full = NodePath.join(gitRoot, rel);
      if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile() && hasher.canHash(rel)) {
        fileHashes[rel] = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
      }
    }

    // Propagate edges from earlier tests touching non-stateless modules / IO into later sibling
    // tests in the same file BEFORE sorting by ID (preserves execution order).
    propagateNonStatelessSiblingEdges(tests, fileHashes);

    const assetHashes: Record<string, string> = {};
    for (const rel of [...refAssets].sort()) {
      assetHashes[rel] = hashRawFile(NodePath.join(gitRoot, rel));
    }

    const dirHashes: Record<string, string> = {};
    for (const rel of [...refDirs].sort()) {
      dirHashes[rel] = hashDirListing(NodePath.join(gitRoot, rel));
    }

    const testFileHashes: Record<string, string> = {};
    const testFileBodies: Record<string, TestFileBodyHashes> = {};
    for (const rel of [...refTestFiles].sort()) {
      const full = NodePath.join(gitRoot, rel);
      testFileHashes[rel] = hashRawFile(full);
      if (hasher.canHash(rel) && NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        try {
          const bodies = await hasher.hashTestFile(rel, NodeFS.readFileSync(full, "utf-8"));
          if (bodies) testFileBodies[rel] = bodies;
        } catch {
          // fail open to whole-file hashing
        }
      }
    }

    const envHmacKey = process.env["SFCI_HMAC_KEY"] || generateEnvHmacKey();
    const envSnapshot: Record<string, string | null> = {};
    for (const k of [...refEnv].sort()) {
      envSnapshot[k] = hmacEnvValue(envHmacKey, process.env[k]);
    }
    const keyFingerprint = refEnv.size > 0 ? hmacKeyFingerprint(envHmacKey) : "";

    const globalHashes: Record<string, string> = {
      ...collectGlobalFileHashes(gitRoot, absScope, NODE_GLOBAL_FILES),
      "config:node-test": extraNodeTestArgs.join(" ").trim(),
      "runtime:node": process.version,
      "runtime:os": process.platform,
      "runtime:arch": process.arch,
    };

    const graph: DependencyGraph = {
      version: 3,
      language: "node-test",
      baseCommit: vcs.getHeadCommit(gitRoot) ?? "NO_GIT_HEAD",
      hmacKeyFingerprint: keyFingerprint,
      meta: {
        scope: scopeRel,
        os: process.platform,
        arch: process.arch,
        runtimeVersion: `node-${process.version}`,
        adapterVersion: "0.7.0",
      },
      globalHashes,
      envSnapshot,
      dirHashes,
      fileHashes,
      assetHashes,
      testFileHashes,
      ...(Object.keys(testFileBodies).length > 0 ? { testFileBodies } : {}),
      tests: tests.sort((a, b) => a.id.localeCompare(b.id)),
    };

    new JsonGraphStore().save(NodePath.resolve(graphPath), graph);
    return graph;
  } finally {
    NodeFS.rmSync(covBase, { recursive: true, force: true });
  }
}

export interface NodeTestRunResult {
  exitCode: number;
  executedCount: number;
  skippedCount: number;
  tracedRecords?: TestRecord[] | undefined;
}

function parseNodeTestOutputCounts(combined: string): {
  executedCount: number;
  skippedCount: number;
} {
  const mPass = combined.match(/pass\s+(\d+)/i);
  const mFail = combined.match(/fail\s+(\d+)/i);
  const mSkip = combined.match(/skipped\s+(\d+)/i);
  const mTests = combined.match(/tests\s+(\d+)/i);
  const skippedCount = Number(mSkip?.[1] ?? 0);
  const executedCount =
    mPass || mFail ? Number(mPass?.[1] ?? 0) + Number(mFail?.[1] ?? 0) : Number(mTests?.[1] ?? 0);
  return { executedCount, skippedCount };
}

export function runSelectedNodeTests(
  scopeRoot: string,
  gitRoot: string,
  files?: string[],
  extraNodeTestArgs: string[] = [],
): NodeTestRunResult {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const args = ["--test"];
  if (files && files.length > 0) {
    const extraFlags = extraNodeTestArgs.filter((a) => a.startsWith("-"));
    args.push(...extraFlags);
    for (const f of files) {
      args.push(NodePath.join(absGit, f));
    }
  } else if (extraNodeTestArgs.length > 0) {
    args.push(...extraNodeTestArgs);
  } else {
    const discovered = discoverNodeTestFiles(absScope, absGit);
    for (const tf of discovered) {
      args.push(NodePath.join(absGit, tf.file));
    }
  }
  const proc = spawnSync(process.execPath, args, {
    cwd: absScope,
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (proc.stdout) process.stdout.write(proc.stdout);
  if (proc.stderr) process.stderr.write(proc.stderr);
  const combined = `${proc.stdout ?? ""}\n${proc.stderr ?? ""}`;
  const counts = parseNodeTestOutputCounts(combined);
  return { exitCode: proc.status ?? 1, ...counts };
}

/**
 * Execute selected `node --test` tests at per-test granularity via `--test-name-pattern`
 * with post-run verification (`SFCI_NODE_VERIFY_OUT`) and optional per-test tracing for
 * content-addressed result caching. Falls back to whole-file execution if any selected test
 * ID was not executed.
 */
export function runSelectedNodeTestItems(
  scopeRoot: string,
  gitRoot: string,
  selected: readonly SelectionReason[],
  allDiscovered: readonly DiscoveredTest[],
  extraNodeTestArgs: string[] = [],
  options: { trace?: boolean | undefined } = {},
): NodeTestRunResult {
  if (selected.length === 0) {
    return { exitCode: 0, executedCount: 0, skippedCount: 0, tracedRecords: [] };
  }

  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const extraFlags = extraNodeTestArgs.filter((a) => a.startsWith("-"));
  const preloadUrl = NodeURL.pathToFileURL(PRELOAD_SCRIPT).href;

  const discoveredByFile = new Map<string, number>();
  for (const d of allDiscovered) {
    discoveredByFile.set(d.file, (discoveredByFile.get(d.file) ?? 0) + 1);
  }

  const byFile = new Map<string, SelectionReason[]>();
  for (const s of selected) {
    const list = byFile.get(s.file) ?? [];
    list.push(s);
    byFile.set(s.file, list);
  }

  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-node-sel-"));
  let totalExecuted = 0;
  let totalSkipped = 0;
  let overallExit = 0;
  const tracedRecords: TestRecord[] = [];

  try {
    for (const [fileRel, items] of [...byFile.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const hasFileLevel = items.some((s) => s.testId === s.file);
      const totalInFile = discoveredByFile.get(fileRel) ?? 0;
      const runWholeFile = hasFileLevel || (totalInFile > 0 && items.length >= totalInFile);
      const leafNames = runWholeFile ? [] : [...new Set(items.map((s) => leafTestName(s.name)))];
      const pattern =
        !runWholeFile && leafNames.length > 0
          ? `^(?:${leafNames.map(escapeRegExp).join("|")})$`
          : undefined;

      if (options.trace) {
        try {
          const traced = traceSingleNodeTestFile(
            absScope,
            absGit,
            fileRel,
            extraFlags,
            tmpDir,
            pattern,
          );
          // Verify every selected test executed
          const missing = !runWholeFile && items.some((s) => !traced.executedNames.has(s.name));
          if (missing) {
            process.stderr.write(
              `sfci: per-test node --test selection missed a test in ${fileRel}; failing open to whole file.\n`,
            );
            const fullTraced = traceSingleNodeTestFile(
              absScope,
              absGit,
              fileRel,
              extraFlags,
              tmpDir,
            );
            tracedRecords.push(...fullTraced.tests);
            totalExecuted += Math.max(fullTraced.executedNames.size, fullTraced.tests.length);
          } else {
            tracedRecords.push(...traced.tests);
            totalExecuted += Math.max(traced.executedNames.size, traced.tests.length);
          }
        } catch (err) {
          if (err instanceof NodeTestFailureError) {
            process.stderr.write(`${err.message}\n`);
            overallExit = err.exitCode || 1;
            totalExecuted += 1;
          } else {
            process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
            overallExit = 1;
          }
        }
        continue;
      }

      if (runWholeFile) {
        const res = runSelectedNodeTests(absScope, absGit, [fileRel], extraNodeTestArgs);
        if (res.exitCode !== 0) overallExit = res.exitCode;
        totalExecuted += res.executedCount;
        totalSkipped += res.skippedCount;
        continue;
      }

      const verifyOut = NodePath.join(tmpDir, `${fileRel.replaceAll("/", "__")}.verify.json`);
      const args = [
        "--import",
        preloadUrl,
        "--test",
        ...extraFlags,
        ...(pattern ? [`--test-name-pattern=${pattern}`] : []),
        NodePath.join(absGit, fileRel),
      ];
      const proc = spawnSync(process.execPath, args, {
        cwd: absScope,
        encoding: "utf-8",
        stdio: ["ignore", "pipe", "pipe"],
        env: {
          ...process.env,
          SFCI_NODE_VERIFY_OUT: verifyOut,
          SFCI_GIT_ROOT: absGit,
          SFCI_REPO_ROOT: absScope,
        },
      });
      if (proc.stdout) process.stdout.write(proc.stdout);
      if (proc.stderr) process.stderr.write(proc.stderr);
      const combined = `${proc.stdout ?? ""}\n${proc.stderr ?? ""}`;
      const counts = parseNodeTestOutputCounts(combined);
      const reportedFailure = /\bfail\s+[1-9]\d*/i.test(combined);
      const rc = proc.status !== 0 ? (proc.status ?? 1) : reportedFailure ? 1 : 0;

      let verified = false;
      if (rc === 0 && NodeFS.existsSync(verifyOut)) {
        try {
          const vRaw: unknown = JSON.parse(NodeFS.readFileSync(verifyOut, "utf-8"));
          if (isRecord(vRaw) && isStringArray(vRaw["executedNames"])) {
            const executedSet = new Set(vRaw["executedNames"]);
            verified = items.every((s) => executedSet.has(s.name));
          }
        } catch {
          verified = false;
        }
      }

      if (rc === 0 && !verified) {
        process.stderr.write(
          `sfci: per-test node --test selection missed a test in ${fileRel}; failing open to whole file.\n`,
        );
        const fallback = runSelectedNodeTests(absScope, absGit, [fileRel], extraNodeTestArgs);
        if (fallback.exitCode !== 0) overallExit = fallback.exitCode;
        totalExecuted += fallback.executedCount;
        totalSkipped += fallback.skippedCount;
      } else {
        if (rc !== 0) overallExit = rc;
        totalExecuted += counts.executedCount;
        totalSkipped += counts.skippedCount;
      }
    }

    if (options.trace && overallExit === 0 && tracedRecords.length > 0) {
      const hasher = new OxcAstHasher(absScope);
      const tracedFileHashes: Record<string, FileHashes> = {};
      for (const t of tracedRecords) {
        for (const m of t.modules) {
          if (Object.hasOwn(tracedFileHashes, m) || !hasher.canHash(m)) continue;
          const full = NodePath.join(absGit, m);
          if (!NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) continue;
          try {
            tracedFileHashes[m] = hasher.hashSourceSync(m, NodeFS.readFileSync(full, "utf-8"));
          } catch {
            // fail closed (omitted => non-stateless)
          }
        }
      }
      propagateNonStatelessSiblingEdges(tracedRecords, tracedFileHashes);
    }

    return {
      exitCode: overallExit,
      executedCount: totalExecuted,
      skippedCount: totalSkipped,
      tracedRecords: options.trace && overallExit === 0 ? tracedRecords : undefined,
    };
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Bring a warm `node --test` dependency graph up to HEAD incrementally by tracing only affected tests.
 */
export async function recordNodeTestIncremental(
  scopeRoot: string,
  gitRoot: string,
  graphPath: string,
  prior: DependencyGraph,
  selected: readonly SelectionReason[],
  discovered: readonly DiscoveredTest[],
  extraNodeTestArgs: string[] = [],
): Promise<
  { exitCode: number; graphSaved: boolean; totalTests: number; selectedTests: number } | undefined
> {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const vcs = new GitVcsAdapter();
  const hasher = new OxcAstHasher(absScope);

  let subsetGraph: DependencyGraph | undefined;
  if (selected.length > 0) {
    const res = runSelectedNodeTestItems(
      absScope,
      absGit,
      selected,
      discovered,
      extraNodeTestArgs,
      { trace: true },
    );
    if (res.exitCode !== 0) {
      return {
        exitCode: res.exitCode,
        graphSaved: false,
        totalTests: discovered.length,
        selectedTests: selected.length,
      };
    }
    if (!res.tracedRecords) return undefined;
    const traced = res.tracedRecords;
    const refAssets = new Set<string>();
    const refDirs = new Set<string>();
    const refEnv = new Set<string>();
    const refTestFiles = new Set<string>();
    for (const t of traced) {
      refTestFiles.add(t.file);
      for (const a of t.assets) refAssets.add(a);
      for (const d of t.dirReads) refDirs.add(d);
      for (const e of t.envKeys) refEnv.add(e);
    }
    const assetHashes: Record<string, string> = {};
    for (const rel of [...refAssets].sort())
      assetHashes[rel] = hashRawFile(NodePath.join(absGit, rel));
    const dirHashes: Record<string, string> = {};
    for (const rel of [...refDirs].sort())
      dirHashes[rel] = hashDirListing(NodePath.join(absGit, rel));
    const testFileHashes: Record<string, string> = {};
    const testFileBodies: Record<string, TestFileBodyHashes> = {};
    for (const rel of [...refTestFiles].sort()) {
      const full = NodePath.join(absGit, rel);
      testFileHashes[rel] = hashRawFile(full);
      if (hasher.canHash(rel) && NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        try {
          const bodies = await hasher.hashTestFile(rel, NodeFS.readFileSync(full, "utf-8"));
          if (bodies) testFileBodies[rel] = bodies;
        } catch {
          // ignore
        }
      }
    }
    const envHmacKey = process.env["SFCI_HMAC_KEY"] || generateEnvHmacKey();
    const envSnapshot: Record<string, string | null> = {};
    for (const k of [...refEnv].sort()) {
      envSnapshot[k] = hmacEnvValue(envHmacKey, process.env[k]);
    }
    subsetGraph = {
      version: 3,
      language: "node-test",
      baseCommit: vcs.getHeadCommit(absGit) ?? "NO_GIT_HEAD",
      hmacKeyFingerprint: refEnv.size > 0 ? hmacKeyFingerprint(envHmacKey) : "",
      meta: prior.meta,
      globalHashes: prior.globalHashes,
      envSnapshot,
      dirHashes,
      fileHashes: {},
      assetHashes,
      testFileHashes,
      ...(Object.keys(testFileBodies).length > 0 ? { testFileBodies } : {}),
      tests: traced,
    };
  }

  try {
    const merged = await mergeIncrementalGraph({
      prior,
      subset: subsetGraph,
      discoveredIds: discovered.map((d) => d.id),
      selectedIds: selected.map((s) => s.testId),
      headCommit: vcs.getHeadCommit(absGit) ?? "NO_GIT_HEAD",
      siblingPropagation: false,
      hashSourceFile: async (rel) => {
        const full = NodePath.join(absGit, rel);
        if (!hasher.canHash(rel) || !NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) {
          return undefined;
        }
        try {
          return await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
        } catch {
          return undefined;
        }
      },
      hashTestFileBodies: async (rel) => {
        const full = NodePath.join(absGit, rel);
        if (!hasher.canHash(rel) || !NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) {
          return undefined;
        }
        try {
          return await hasher.hashTestFile(rel, NodeFS.readFileSync(full, "utf-8"));
        } catch {
          return undefined;
        }
      },
    });
    propagateMergedSiblingEdges(merged);
    new JsonGraphStore().save(NodePath.resolve(graphPath), merged);
    return {
      exitCode: 0,
      graphSaved: NodeFS.existsSync(graphPath),
      totalTests: discovered.length,
      selectedTests: selected.length,
    };
  } catch {
    return undefined;
  }
}
