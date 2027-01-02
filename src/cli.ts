#!/usr/bin/env node
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import type { ExecutedRange } from "./adapters/e2e/sourcemap-resolver.ts";
import type {
  BrowserContextSpan,
  ClientRequestRecord,
  SuiteSetupSpan,
  TestTokenMeta,
  TokenMap,
  TraceSpan,
} from "./domain/e2e-merge.ts";
import {
  type DiscoveredTest,
  type FileHashes,
  type TestFileBodyHashes,
  type TestRecord,
  UNSKIPPABLE_REASONS,
  type UnskippableReason,
} from "./domain/types.ts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function parseDiscoveredTests(raw: unknown): DiscoveredTest[] {
  if (!Array.isArray(raw)) throw new Error("Invalid discovered tests JSON: expected array");
  const out: DiscoveredTest[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    const id = item["id"];
    const file = item["file"];
    const name = item["name"];
    if (typeof id === "string" && typeof file === "string" && typeof name === "string") {
      out.push({ id, file, name });
    }
  }
  return out;
}

function numberOrUndefined(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function parseUnskippableReason(value: unknown): UnskippableReason | undefined {
  if (typeof value !== "string") return undefined;
  for (const allowed of UNSKIPPABLE_REASONS) {
    if (allowed === value) return allowed;
  }
  return undefined;
}

function checkedStringList(value: unknown, label: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new Error(`Invalid merge-e2e input: ${label} must be a string array`);
  }
  return [...value];
}

function checkedNumber(value: unknown, label: string): number {
  const num = numberOrUndefined(value);
  if (num === undefined) throw new Error(`Invalid merge-e2e input: ${label} must be a number`);
  return num;
}

function parseTestRecord(raw: unknown, label: string): TestRecord {
  if (!isRecord(raw)) throw new Error(`Invalid merge-e2e input: ${label} must be an object`);
  const id = raw["id"];
  const file = raw["file"];
  const name = raw["name"];
  if (typeof id !== "string" || typeof file !== "string" || typeof name !== "string") {
    throw new Error(`Invalid merge-e2e input: ${label} needs string id, file, and name`);
  }
  if (raw["durationMs"] !== undefined && numberOrUndefined(raw["durationMs"]) === undefined) {
    throw new Error(`Invalid merge-e2e input: ${label}.durationMs must be a number`);
  }
  if (raw["unskippable"] !== undefined && typeof raw["unskippable"] !== "boolean") {
    throw new Error(`Invalid merge-e2e input: ${label}.unskippable must be a boolean`);
  }
  const record: TestRecord = {
    id,
    file,
    name,
    durationMs: numberOrUndefined(raw["durationMs"]) ?? 0,
    modules: checkedStringList(raw["modules"], `${label}.modules`),
    functions: checkedStringList(raw["functions"], `${label}.functions`),
    assets: checkedStringList(raw["assets"], `${label}.assets`),
    envKeys: checkedStringList(raw["envKeys"], `${label}.envKeys`),
    dirReads: checkedStringList(raw["dirReads"], `${label}.dirReads`),
    unskippable: raw["unskippable"] === true,
  };
  if (raw["dbReads"] !== undefined) {
    record.dbReads = checkedStringList(raw["dbReads"], `${label}.dbReads`);
  }
  if (raw["dbWrites"] !== undefined) {
    record.dbWrites = checkedStringList(raw["dbWrites"], `${label}.dbWrites`);
  }
  if (raw["mutates"] !== undefined) {
    record.mutates = checkedStringList(raw["mutates"], `${label}.mutates`);
  }
  if (raw["unskippableReason"] !== undefined) {
    const reason = parseUnskippableReason(raw["unskippableReason"]);
    if (reason === undefined) {
      throw new Error(`Invalid merge-e2e input: ${label}.unskippableReason is unsupported`);
    }
    record.unskippableReason = reason;
  }
  if (raw["skipped"] !== undefined) {
    if (typeof raw["skipped"] !== "boolean") {
      throw new Error(`Invalid merge-e2e input: ${label}.skipped must be a boolean`);
    }
    if (raw["skipped"]) record.skipped = true;
  }
  return record;
}

function parseTestRecords(raw: unknown): TestRecord[] {
  if (!Array.isArray(raw)) throw new Error("Invalid tests JSON: expected a test array or object");
  return raw.map((item, index) => parseTestRecord(item, `tests[${index}]`));
}

function parseClientRequest(raw: unknown, label: string): ClientRequestRecord {
  if (!isRecord(raw)) throw new Error(`Invalid merge-e2e input: ${label} must be an object`);
  const testToken = raw["testToken"];
  const reqId = raw["reqId"];
  const host = raw["host"];
  if (typeof testToken !== "string" || typeof reqId !== "string" || typeof host !== "string") {
    throw new Error(`Invalid merge-e2e input: ${label} needs string testToken, reqId, and host`);
  }
  const port = checkedNumber(raw["port"], `${label}.port`);
  const record: ClientRequestRecord = { testToken, reqId, host, port };
  if (raw["finished"] !== undefined) {
    if (typeof raw["finished"] !== "boolean") {
      throw new Error(`Invalid merge-e2e input: ${label}.finished must be a boolean`);
    }
    record.finished = raw["finished"];
  }
  if (raw["serverId"] !== undefined) {
    if (typeof raw["serverId"] !== "string") {
      throw new Error(`Invalid merge-e2e input: ${label}.serverId must be a string`);
    }
    record.serverId = raw["serverId"];
  }
  if (raw["startedAtMs"] !== undefined) {
    record.startedAtMs = checkedNumber(raw["startedAtMs"], `${label}.startedAtMs`);
  }
  if (raw["endedAtMs"] !== undefined) {
    record.endedAtMs = checkedNumber(raw["endedAtMs"], `${label}.endedAtMs`);
  }
  return record;
}

function parseClientRequests(raw: unknown): ClientRequestRecord[] {
  if (raw === undefined) return [];
  const list = Array.isArray(raw) ? raw : isRecord(raw) ? raw["clientRequests"] : undefined;
  if (!Array.isArray(list)) {
    throw new Error("Invalid merge-e2e input: clientRequests must be an array");
  }
  return list.map((item, index) => parseClientRequest(item, `clientRequests[${index}]`));
}

function parseTokenMap(raw: unknown): TokenMap {
  const out: TokenMap = {};
  if (raw === undefined) return out;
  if (!isRecord(raw)) throw new Error("Invalid merge-e2e input: tokenMap must be an object");
  for (const [token, entry] of Object.entries(raw)) {
    if (typeof entry === "string") {
      out[token] = entry;
      continue;
    }
    if (!isRecord(entry) || typeof entry["testId"] !== "string") {
      throw new Error(`Invalid merge-e2e input: tokenMap[${JSON.stringify(token)}] is malformed`);
    }
    const meta: TestTokenMeta = { testId: entry["testId"] };
    if (entry["workerId"] !== undefined) {
      if (typeof entry["workerId"] !== "string") {
        throw new Error(`Invalid merge-e2e input: tokenMap[${JSON.stringify(token)}].workerId`);
      }
      meta.workerId = entry["workerId"];
    }
    if (entry["order"] !== undefined) {
      meta.order = checkedNumber(entry["order"], `tokenMap[${JSON.stringify(token)}].order`);
    }
    if (entry["startedAtMs"] !== undefined) {
      meta.startedAtMs = checkedNumber(
        entry["startedAtMs"],
        `tokenMap[${JSON.stringify(token)}].startedAtMs`,
      );
    }
    if (entry["endedAtMs"] !== undefined) {
      meta.endedAtMs = checkedNumber(
        entry["endedAtMs"],
        `tokenMap[${JSON.stringify(token)}].endedAtMs`,
      );
    }
    out[token] = meta;
  }
  return out;
}

function parseExecutedRange(
  raw: unknown,
  label: string,
  inheritedName: string | undefined,
): ExecutedRange {
  if (!isRecord(raw))
    throw new Error(`Invalid resolve-sourcemap input: ${label} must be an object`);
  const startOffset = numberOrUndefined(raw["startOffset"]) ?? numberOrUndefined(raw["start"]);
  const endOffset = numberOrUndefined(raw["endOffset"]) ?? numberOrUndefined(raw["end"]);
  if (startOffset === undefined || endOffset === undefined) {
    throw new Error(
      `Invalid resolve-sourcemap input: ${label} needs numeric start and end offsets`,
    );
  }
  const range: ExecutedRange = { startOffset, endOffset };
  const functionName =
    typeof raw["functionName"] === "string" ? raw["functionName"] : inheritedName;
  if (functionName !== undefined) range.functionName = functionName;
  return range;
}

function parseExecutedRanges(raw: unknown): ExecutedRange[] {
  if (!Array.isArray(raw)) {
    throw new Error("Invalid resolve-sourcemap input: ranges must be an array");
  }
  const out: ExecutedRange[] = [];
  raw.forEach((item, index) => {
    const label = `ranges[${index}]`;
    if (!isRecord(item))
      throw new Error(`Invalid resolve-sourcemap input: ${label} must be an object`);
    // Accept both flat {startOffset,endOffset} entries and raw V8 precise
    // coverage entries {functionName, ranges:[...]}.
    if (Array.isArray(item["ranges"])) {
      const inheritedName =
        typeof item["functionName"] === "string" ? item["functionName"] : undefined;
      item["ranges"].forEach((sub, subIndex) => {
        out.push(parseExecutedRange(sub, `${label}.ranges[${subIndex}]`, inheritedName));
      });
      return;
    }
    if (item["ranges"] !== undefined) {
      throw new Error(`Invalid resolve-sourcemap input: ${label}.ranges must be an array`);
    }
    out.push(parseExecutedRange(item, label, undefined));
  });
  return out;
}

async function cmdSelect(args: string[]): Promise<number> {
  const graphPath = parseFlag(args, "--graph");
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const discoveredPath = parseFlag(args, "--discovered");
  const alwaysRunRaw = parseFlag(args, "--always-run");

  if (!graphPath) {
    process.stderr.write(
      "Usage: sfci select --graph <path> [--repo <dir>] [--discovered <json>]\n",
    );
    return 2;
  }

  const [{ JsonGraphStore }, { GitVcsAdapter }, runtimeMod, { selectAffectedTests }] =
    await Promise.all([
      import("./adapters/store/json-store.ts"),
      import("./adapters/vcs/git-vcs.ts"),
      import("./adapters/shared/runtime.ts"),
      import("./domain/selector.ts"),
    ]);

  const graph = new JsonGraphStore().load(NodePath.resolve(graphPath));
  if (!graph) {
    process.stderr.write(`Graph file not found: ${graphPath}\n`);
    return 2;
  }

  const discoveredTests = discoveredPath
    ? parseDiscoveredTests(
        JSON.parse(NodeFS.readFileSync(NodePath.resolve(discoveredPath), "utf-8")),
      )
    : undefined;

  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const scopeRel = NodePath.relative(gitRoot, scopeRoot).replaceAll("\\", "/") || ".";
  const provErr = runtimeMod.validateGraphProvenance(graph, undefined, scopeRel);
  if (provErr) {
    const targets = (discoveredTests ?? graph.tests).map((t) => ({
      testId: t.id,
      file: t.file,
      name: t.name,
      why: provErr,
    }));
    process.stdout.write(
      `${JSON.stringify(
        {
          runAll: true,
          runAllReason: provErr,
          changedSymbols: [],
          selected: targets,
          skippedCount: 0,
          totalCount: targets.length,
          fileLevelWouldRunCount: targets.length,
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }

  const snapshot = runtimeMod.buildWorkspaceSnapshot(graph, scopeRoot, discoveredTests);

  // Batch-hash all changed known .py source files and test files in single python3 invocations
  const changedPyFiles = snapshot.changedFiles.filter(
    (rel) => rel.endsWith(".py") && Object.hasOwn(graph.fileHashes, rel),
  );
  const changedPyTestFiles = snapshot.changedFiles.filter(
    (rel) =>
      rel.endsWith(".py") &&
      graph.testFileBodies !== undefined &&
      Object.hasOwn(graph.testFileBodies, rel),
  );
  let pyBatch: Map<string, FileHashes> | undefined;
  let pyBodiesBatch: Map<string, TestFileBodyHashes | null> | undefined;
  if (changedPyFiles.length > 0 || changedPyTestFiles.length > 0) {
    const { PythonAstHasher } = await import("./adapters/python/py-hasher-port.ts");
    if (changedPyFiles.length > 0) {
      pyBatch = PythonAstHasher.batchHashFiles(gitRoot, changedPyFiles);
    }
    if (changedPyTestFiles.length > 0) {
      pyBodiesBatch = PythonAstHasher.batchHashTestFiles(gitRoot, changedPyTestFiles);
    }
  }

  const hasher = new runtimeMod.CompositeAstHasher(scopeRoot, pyBatch, pyBodiesBatch);
  const alwaysRunPrefixes = alwaysRunRaw ? alwaysRunRaw.split(",").filter(Boolean) : undefined;

  const plan = await selectAffectedTests(graph, snapshot, hasher, { alwaysRunPrefixes });
  process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
  return 0;
}

const JS_TS_HASH_EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"]);

async function cmdHash(args: string[]): Promise<number> {
  const repoRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const files = args.filter((a, i) => !a.startsWith("--") && args[i - 1] !== "--repo");
  if (files.length === 0) {
    process.stderr.write("Usage: sfci hash [--repo <dir>] <file...>\n");
    return 2;
  }
  const allJsTs = files.every((rel) => JS_TS_HASH_EXTS.has(NodePath.extname(rel).toLowerCase()));
  const hasher = allJsTs
    ? new (await import("./adapters/ts/oxc-hasher.ts")).OxcAstHasher(repoRoot)
    : new (await import("./adapters/shared/runtime.ts")).CompositeAstHasher(repoRoot);
  const out: Record<string, FileHashes> = {};
  for (const rel of files) {
    const full = NodePath.resolve(repoRoot, rel);
    out[rel] = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
  }
  process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
  return 0;
}

function readJsonFile(pathValue: string): unknown {
  return JSON.parse(NodeFS.readFileSync(NodePath.resolve(pathValue), "utf-8"));
}

async function cmdMergeE2e(args: string[]): Promise<number> {
  const testsPath = parseFlag(args, "--tests");
  const spansDir = parseFlag(args, "--spans-dir");
  const outPath = parseFlag(args, "--out");
  const clientRequestsPath = parseFlag(args, "--client-requests");
  const tokenMapPath = parseFlag(args, "--token-map");

  if (!testsPath || !spansDir) {
    process.stderr.write(
      "Usage: sfci merge-e2e --tests <json> --spans-dir <dir> [--out <json>] [--client-requests <json>] [--token-map <json>]\n",
    );
    return 2;
  }
  const spansDirAbs = NodePath.resolve(spansDir);
  if (!NodeFS.existsSync(spansDirAbs) || !NodeFS.statSync(spansDirAbs).isDirectory()) {
    process.stderr.write(`Span collector directory not found: ${spansDir}\n`);
    return 2;
  }

  const testsRaw = readJsonFile(testsPath);
  let tests: TestRecord[];
  let clientRequests: ClientRequestRecord[] = [];
  let tokenMap: TokenMap = {};
  if (Array.isArray(testsRaw)) {
    tests = parseTestRecords(testsRaw);
  } else if (isRecord(testsRaw)) {
    tests = parseTestRecords(testsRaw["tests"]);
    clientRequests = parseClientRequests(testsRaw["clientRequests"]);
    tokenMap = parseTokenMap(testsRaw["tokenMap"]);
  } else {
    throw new Error("Invalid tests JSON: expected a test array or object");
  }
  if (clientRequestsPath !== undefined) {
    clientRequests = parseClientRequests(readJsonFile(clientRequestsPath));
  }
  if (tokenMapPath !== undefined) {
    const extra = readJsonFile(tokenMapPath);
    tokenMap = {
      ...tokenMap,
      ...parseTokenMap(isRecord(extra) ? (extra["tokenMap"] ?? extra) : extra),
    };
  }

  const [{ applyTraceCollectionTaints, NdjsonTraceCollector }, { mergeDistributedTraces }] =
    await Promise.all([
      import("./adapters/e2e/trace-collector.ts"),
      import("./domain/e2e-merge.ts"),
    ]);

  const collection = new NdjsonTraceCollector().load(spansDirAbs);
  applyTraceCollectionTaints(tests, collection, clientRequests, tokenMap);

  const merged = mergeDistributedTraces(tests, collection.spans, clientRequests, tokenMap);

  const payload = {
    tests: merged,
    incompleteServerIds: collection.incompleteServerIds,
    truncatedFiles: collection.truncatedFiles,
    unknownIncomplete: collection.unknownIncomplete,
    scrubbed: collection.scrubbed,
    scrubbedUnattributed: collection.scrubbedUnattributed,
    diagnostics: collection.diagnostics,
  };
  const text = `${JSON.stringify(payload, null, 2)}\n`;
  if (outPath !== undefined) {
    const outAbs = NodePath.resolve(outPath);
    NodeFS.mkdirSync(NodePath.dirname(outAbs), { recursive: true });
    NodeFS.writeFileSync(outAbs, text, "utf-8");
  } else {
    process.stdout.write(text);
  }
  return 0;
}

async function cmdRecordVitest(args: string[]): Promise<number> {
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const graphPath = NodePath.resolve(
    parseFlag(args, "--graph") ?? NodePath.join(scopeRoot, ".sfci/graph.json"),
  );
  const configPath = parseFlag(args, "--config");
  const { recordVitestGraph } = await import("./adapters/ts/vitest-runner.ts");
  const graph = await recordVitestGraph(scopeRoot, graphPath, configPath);
  process.stdout.write(
    `${JSON.stringify({ recorded: graph.tests.length, graphPath, baseCommit: graph.baseCommit }, null, 2)}\n`,
  );
  return 0;
}

async function cmdDiscoverVitest(args: string[]): Promise<number> {
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const graphPath = parseFlag(args, "--graph");
  const [{ GitVcsAdapter }, { JsonGraphStore }, { reconcileVitestTests }] = await Promise.all([
    import("./adapters/vcs/git-vcs.ts"),
    import("./adapters/store/json-store.ts"),
    import("./adapters/ts/vitest-runner.ts"),
  ]);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const graph = graphPath ? new JsonGraphStore().load(NodePath.resolve(graphPath)) : undefined;
  const tests = reconcileVitestTests(scopeRoot, gitRoot, graph);
  process.stdout.write(`${JSON.stringify(tests, null, 2)}\n`);
  return 0;
}

async function cmdRecordRust(args: string[]): Promise<number> {
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const graphPath = NodePath.resolve(
    parseFlag(args, "--graph") ?? NodePath.join(scopeRoot, ".sfci/graph.json"),
  );
  const { recordRustGraph } = await import("./adapters/rust/cargo-runner.ts");
  const graph = await recordRustGraph(scopeRoot, graphPath);
  process.stdout.write(
    `${JSON.stringify({ recorded: graph.tests.length, graphPath, baseCommit: graph.baseCommit }, null, 2)}\n`,
  );
  return 0;
}

async function cmdDiscoverRust(args: string[]): Promise<number> {
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const [{ GitVcsAdapter }, { discoverRustTests }] = await Promise.all([
    import("./adapters/vcs/git-vcs.ts"),
    import("./adapters/rust/cargo-runner.ts"),
  ]);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const tests = discoverRustTests(scopeRoot, gitRoot);
  process.stdout.write(`${JSON.stringify(tests, null, 2)}\n`);
  return 0;
}

async function cmdResolveSourcemap(args: string[]): Promise<number> {
  const bundlePath = parseFlag(args, "--bundle");
  const repoRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const mapPath = parseFlag(args, "--map");
  const metafilePath = parseFlag(args, "--metafile");
  const moduleGraphPath = parseFlag(args, "--module-graph");
  const rangesPath = parseFlag(args, "--ranges");
  const outPath = parseFlag(args, "--out");
  const outputPath = parseFlag(args, "--output");
  const servedUrl = parseFlag(args, "--served-url");
  const servedSha256 = parseFlag(args, "--served-sha256");

  if (!bundlePath) {
    process.stderr.write(
      "Usage: sfci resolve-sourcemap --bundle <path> [--repo <dir>] [--map <path>] [--metafile <path>] [--output <path>] [--module-graph <path> --served-url <url>] [--ranges <json>] [--out <json>]\n",
    );
    return 2;
  }

  const bundleAbs = NodePath.resolve(bundlePath);
  const bundleCode = NodeFS.readFileSync(bundleAbs, "utf-8");
  const [{ VlqSourceMapResolver }, { OxcAstHasher }] = await Promise.all([
    import("./adapters/e2e/sourcemap-resolver.ts"),
    import("./adapters/ts/oxc-hasher.ts"),
  ]);
  const resolver = new VlqSourceMapResolver(repoRoot, { hasher: new OxcAstHasher(repoRoot) });
  const resolution = resolver.resolve({
    bundleCode,
    bundlePath: bundleAbs,
    ...(mapPath !== undefined ? { sourceMapPath: NodePath.resolve(mapPath) } : {}),
    ...(metafilePath !== undefined
      ? { metafileText: NodeFS.readFileSync(NodePath.resolve(metafilePath), "utf-8") }
      : {}),
    ...(outputPath !== undefined ? { outputPath } : {}),
    ...(moduleGraphPath !== undefined
      ? { moduleGraphText: NodeFS.readFileSync(NodePath.resolve(moduleGraphPath), "utf-8") }
      : {}),
    ...(servedUrl !== undefined ? { servedUrl } : {}),
    ...(servedSha256 !== undefined ? { servedSha256 } : {}),
    ...(rangesPath !== undefined
      ? { executedRanges: parseExecutedRanges(readJsonFile(rangesPath)) }
      : {}),
  });

  const text = `${JSON.stringify(resolution, null, 2)}\n`;
  if (outPath !== undefined) {
    const outAbs = NodePath.resolve(outPath);
    NodeFS.mkdirSync(NodePath.dirname(outAbs), { recursive: true });
    NodeFS.writeFileSync(outAbs, text, "utf-8");
  } else {
    process.stdout.write(text);
  }
  return 0;
}

async function cmdFinalizeE2e(args: string[]): Promise<number> {
  const inputPath = parseFlag(args, "--input");
  const outPath = parseFlag(args, "--out");
  if (!inputPath) {
    process.stderr.write("Usage: sfci finalize-e2e --input <json> [--out <json>]\n");
    return 2;
  }

  const raw = readJsonFile(inputPath);
  if (!isRecord(raw) || typeof raw["repoRoot"] !== "string") {
    throw new Error("Invalid finalize-e2e input: expected object with string repoRoot");
  }
  const repoRoot = NodePath.resolve(raw["repoRoot"]);
  const tokenMap = parseTokenMap(raw["tokenMap"]);
  const clientRequests = parseClientRequests(raw["clientRequests"]);
  const extraHashFiles = checkedStringList(raw["extraHashFiles"], "extraHashFiles");

  const [
    { OxcAstHasher },
    { VlqSourceMapResolver, UNMAPPED_SYMBOL },
    {
      absorbAdditionalSpansIntoCollection,
      applyTraceCollectionTaints,
      collectSecretNeedles,
      NdjsonTraceCollector,
      redactSecretsInText,
      scrubTraceSpans,
    },
    { mergeDistributedTraces },
  ] = await Promise.all([
    import("./adapters/ts/oxc-hasher.ts"),
    import("./adapters/e2e/sourcemap-resolver.ts"),
    import("./adapters/e2e/trace-collector.ts"),
    import("./domain/e2e-merge.ts"),
  ]);

  const hasher = new OxcAstHasher(repoRoot);
  const resolver = new VlqSourceMapResolver(repoRoot, { hasher });
  const jsFileHashes: Record<string, FileHashes> = {};
  const promotedJsFiles = new Set<string>();

  const ensureJsHashed = async (rel: string): Promise<FileHashes | undefined> => {
    if (!JS_TS_HASH_EXTS.has(NodePath.extname(rel).toLowerCase())) return undefined;
    if (Object.hasOwn(jsFileHashes, rel)) return jsFileHashes[rel];
    const full = NodePath.resolve(repoRoot, rel);
    if (!NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) return undefined;
    try {
      const hashed = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
      jsFileHashes[rel] = hashed;
      return hashed;
    } catch {
      return undefined;
    }
  };

  const urlToRel: Record<string, string> = {};
  if (isRecord(raw["urlToRel"])) {
    for (const [u, r] of Object.entries(raw["urlToRel"])) {
      if (typeof r === "string") urlToRel[u] = r;
    }
  }

  const setupSpansMap: Record<string, Record<string, unknown>> = {};
  if (isRecord(raw["setupSpans"])) {
    for (const [sid, val] of Object.entries(raw["setupSpans"])) {
      if (isRecord(val)) setupSpansMap[sid] = { ...val };
    }
  }

  const setupDependents: Record<string, string[]> = {};
  if (isRecord(raw["setupDependents"])) {
    for (const [sid, deps] of Object.entries(raw["setupDependents"])) {
      if (Array.isArray(deps)) {
        setupDependents[sid] = deps.filter((d): d is string => typeof d === "string");
      }
    }
  }

  const generatedBrowserSpans: TraceSpan[] = [];
  if (isRecord(raw["browserBuckets"])) {
    const strArr = (v: unknown): string[] =>
      Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

    for (const [token, bRaw] of Object.entries(raw["browserBuckets"])) {
      if (!isRecord(bRaw)) continue;
      const scriptsRaw = isRecord(bRaw["scripts"]) ? bRaw["scripts"] : {};
      const smapsRaw = isRecord(bRaw["scriptSourcemaps"]) ? bRaw["scriptSourcemaps"] : {};
      const mods = new Set<string>();
      const funcs = new Set<string>();
      const assets = new Set<string>(strArr(bRaw["assets"]));
      let unskippable = bRaw["unskippable"] === true;
      let unskippableReason = parseUnskippableReason(bRaw["unskippableReason"]);

      for (const [url, fnEntriesRaw] of Object.entries(scriptsRaw)) {
        const rel = urlToRel[url];
        if (!rel) continue;
        if (!JS_TS_HASH_EXTS.has(NodePath.extname(rel).toLowerCase())) {
          assets.add(rel);
          continue;
        }
        const absPath = NodePath.resolve(repoRoot, rel);
        const hasSmap = Boolean(smapsRaw[url]) || NodeFS.existsSync(`${absPath}.map`);
        if (hasSmap && NodeFS.existsSync(absPath) && NodeFS.statSync(absPath).isFile()) {
          const bundleCode = NodeFS.readFileSync(absPath, "utf-8");
          const executedRanges = Array.isArray(fnEntriesRaw)
            ? parseExecutedRanges(fnEntriesRaw)
            : [];
          const res = resolver.resolve({
            bundleCode,
            bundlePath: absPath,
            executedRanges,
          });
          if (!res.missingSourcemap) {
            for (const m of res.modules) {
              mods.add(m);
              if (JS_TS_HASH_EXTS.has(NodePath.extname(m).toLowerCase())) {
                await ensureJsHashed(m);
                promotedJsFiles.add(m);
              }
            }
            for (const f of res.functions) funcs.add(f);
            promotedJsFiles.add(rel);
            continue;
          }
          unskippable = true;
          if (unskippableReason === undefined) unskippableReason = "missing-sourcemap";
          continue;
        }

        const fhash = await ensureJsHashed(rel);
        if (fhash !== undefined) {
          mods.add(rel);
          promotedJsFiles.add(rel);
          const knownFns = fhash.functions;
          if (Array.isArray(fnEntriesRaw)) {
            for (const fnEntry of fnEntriesRaw) {
              if (!isRecord(fnEntry)) continue;
              const fnName =
                typeof fnEntry["functionName"] === "string" ? fnEntry["functionName"] : "";
              if (!fnName) continue;
              if (Object.hasOwn(knownFns, fnName)) {
                funcs.add(`${rel}::${fnName}`);
              } else if (fnName.includes(".")) {
                const suffix = fnName.slice(fnName.lastIndexOf(".") + 1);
                if (Object.hasOwn(knownFns, suffix)) {
                  funcs.add(`${rel}::${suffix}`);
                } else if (
                  !fnName.startsWith("window.") &&
                  !fnName.startsWith("globalThis.") &&
                  !fnName.startsWith("self.")
                ) {
                  funcs.add(`${rel}::${UNMAPPED_SYMBOL}`);
                }
              } else {
                funcs.add(`${rel}::${UNMAPPED_SYMBOL}`);
              }
            }
          }
        } else {
          assets.add(rel);
        }
      }

      const storageStates = strArr(bRaw["storageStateAssets"]);
      if (token.startsWith("__suite_setup__")) {
        const existing = setupSpansMap[token];
        if (existing !== undefined) {
          existing["modules"] = [...new Set([...strArr(existing["modules"]), ...mods])].sort();
          existing["functions"] = [...new Set([...strArr(existing["functions"]), ...funcs])].sort();
          existing["assets"] = [...new Set([...strArr(existing["assets"]), ...assets])].sort();
          if (storageStates.length > 0) {
            existing["storageStateAssets"] = [
              ...new Set([...strArr(existing["storageStateAssets"]), ...storageStates]),
            ].sort();
          }
          if (unskippable) {
            existing["unskippable"] = true;
            if (unskippableReason !== undefined && existing["unskippableReason"] === undefined) {
              existing["unskippableReason"] = unskippableReason;
            }
          }
        } else if (
          mods.size > 0 ||
          funcs.size > 0 ||
          assets.size > 0 ||
          storageStates.length > 0 ||
          unskippable
        ) {
          const setupSpan: SuiteSetupSpan = {
            kind: "suite_setup",
            setupId: token,
            ...(mods.size > 0 ? { modules: [...mods].sort() } : {}),
            ...(funcs.size > 0 ? { functions: [...funcs].sort() } : {}),
            ...(assets.size > 0 ? { assets: [...assets].sort() } : {}),
            ...(storageStates.length > 0
              ? { storageStateAssets: [...new Set(storageStates)].sort() }
              : {}),
            ...(unskippable ? { unskippable: true } : {}),
            ...(unskippable && unskippableReason !== undefined ? { unskippableReason } : {}),
          };
          generatedBrowserSpans.push(setupSpan);
        }
        continue;
      }

      const metaEntry = tokenMap[token];
      if (metaEntry === undefined) continue;
      const meta: TestTokenMeta = typeof metaEntry === "string" ? { testId: metaEntry } : metaEntry;
      const contextsUsed = strArr(bRaw["contextsUsed"]).sort();
      const contextMutated = new Set(strArr(bRaw["contextMutated"]));
      const contextClosed = new Set(strArr(bRaw["contextClosed"]));
      const ctxIds = contextsUsed.length > 0 ? contextsUsed : [`browser-${token}`];

      for (let i = 0; i < ctxIds.length; i++) {
        const cid = ctxIds[i] ?? `browser-${token}`;
        const span: BrowserContextSpan = {
          kind: "browser_context",
          contextId: cid,
          testToken: token,
          closedAfter: contextClosed.has(cid) || cid.startsWith("browser-"),
          ...(meta.workerId !== undefined ? { workerId: meta.workerId } : {}),
          ...(meta.order !== undefined ? { order: meta.order } : {}),
          ...(contextMutated.has(cid) ? { mutatesState: true } : {}),
          ...(i === 0 && mods.size > 0 ? { modules: [...mods].sort() } : {}),
          ...(i === 0 && funcs.size > 0 ? { functions: [...funcs].sort() } : {}),
          ...(i === 0 && assets.size > 0 ? { assets: [...assets].sort() } : {}),
          ...(i === 0 && storageStates.length > 0
            ? { storageStateAssets: [...new Set(storageStates)].sort() }
            : {}),
          ...(i === 0 && unskippable ? { unskippable: true } : {}),
          ...(i === 0 && unskippable && unskippableReason !== undefined
            ? { unskippableReason }
            : {}),
        };
        generatedBrowserSpans.push(span);
      }
    }
  }

  for (const rel of extraHashFiles) {
    await ensureJsHashed(rel);
  }

  const spansDirRaw = typeof raw["spansDir"] === "string" ? raw["spansDir"] : undefined;
  let mergedTests: TestRecord[] | undefined;
  let collectionSummary: Record<string, unknown> = {};

  const strArr = (v: unknown): string[] =>
    Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

  const setupSpansForMerge: TraceSpan[] = [];
  for (const [sid, sObj] of Object.entries(setupSpansMap)) {
    const deps = setupDependents[sid];
    const reason = parseUnskippableReason(sObj["unskippableReason"]);
    const ss: SuiteSetupSpan = {
      kind: "suite_setup",
      setupId: sid,
      ...(deps && deps.length > 0 ? { dependentTestIds: [...deps].sort() } : {}),
      ...(strArr(sObj["modules"]).length > 0 ? { modules: strArr(sObj["modules"]) } : {}),
      ...(strArr(sObj["functions"]).length > 0 ? { functions: strArr(sObj["functions"]) } : {}),
      ...(strArr(sObj["assets"]).length > 0 ? { assets: strArr(sObj["assets"]) } : {}),
      ...(strArr(sObj["envKeys"]).length > 0 ? { envKeys: strArr(sObj["envKeys"]) } : {}),
      ...(strArr(sObj["dirReads"]).length > 0 ? { dirReads: strArr(sObj["dirReads"]) } : {}),
      ...(strArr(sObj["dbReads"]).length > 0 ? { dbReads: strArr(sObj["dbReads"]) } : {}),
      ...(strArr(sObj["dbWrites"]).length > 0 ? { dbWrites: strArr(sObj["dbWrites"]) } : {}),
      ...(strArr(sObj["mutates"]).length > 0 ? { mutates: strArr(sObj["mutates"]) } : {}),
      ...(strArr(sObj["storageStateAssets"]).length > 0
        ? { storageStateAssets: strArr(sObj["storageStateAssets"]) }
        : {}),
      ...(sObj["unskippable"] === true ? { unskippable: true } : {}),
      ...(sObj["unskippable"] === true && reason !== undefined
        ? { unskippableReason: reason }
        : {}),
    };
    setupSpansForMerge.push(ss);
  }

  let outputBrowserSpans: TraceSpan[] = generatedBrowserSpans;
  const outputSetupSpansMap: Record<string, Record<string, unknown>> = {};
  const secretNeedles = collectSecretNeedles(process.env);
  const scrubSetupMapValue = (val: unknown): { value: unknown; changed: boolean } => {
    if (typeof val === "string") return redactSecretsInText(val, secretNeedles);
    if (Array.isArray(val)) {
      let changed = false;
      const out = val.map((item) => {
        const r = scrubSetupMapValue(item);
        if (r.changed) changed = true;
        return r.value;
      });
      return { value: out, changed };
    }
    if (isRecord(val)) {
      let changed = false;
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val)) {
        const r = scrubSetupMapValue(v);
        if (r.changed) changed = true;
        out[k] = r.value;
      }
      return { value: out, changed };
    }
    return { value: val, changed: false };
  };
  for (const [sid, sObj] of Object.entries(setupSpansMap)) {
    const scrubbedSid = redactSecretsInText(sid, secretNeedles);
    const scrubbedObj = scrubSetupMapValue(sObj);
    const rec = isRecord(scrubbedObj.value) ? { ...scrubbedObj.value } : {};
    if (scrubbedSid.changed || scrubbedObj.changed) {
      rec["unskippable"] = true;
      if (rec["unskippableReason"] === undefined) rec["unskippableReason"] = "redacted-secret";
    }
    outputSetupSpansMap[scrubbedSid.value] = rec;
  }

  if (spansDirRaw !== undefined && raw["tests"] !== undefined) {
    const spansDirAbs = NodePath.resolve(spansDirRaw);
    if (!NodeFS.existsSync(spansDirAbs) || !NodeFS.statSync(spansDirAbs).isDirectory()) {
      process.stderr.write(`Span collector directory not found: ${spansDirRaw}\n`);
      return 2;
    }
    const tests = parseTestRecords(raw["tests"]);
    const collection = new NdjsonTraceCollector().load(spansDirAbs);
    const scrubbedBrowserSpans = absorbAdditionalSpansIntoCollection(
      collection,
      generatedBrowserSpans,
    );
    absorbAdditionalSpansIntoCollection(collection, setupSpansForMerge);
    outputBrowserSpans = scrubbedBrowserSpans;

    applyTraceCollectionTaints(tests, collection, clientRequests, tokenMap);
    mergedTests = mergeDistributedTraces(tests, collection.spans, clientRequests, tokenMap);

    // Hash every polyglot JS/TS module referenced by merged tests in the same Node process
    for (const t of mergedTests) {
      for (const m of t.modules) await ensureJsHashed(m);
      for (const fn of t.functions) {
        const sep = fn.lastIndexOf("::");
        if (sep > 0) await ensureJsHashed(fn.slice(0, sep));
      }
    }

    collectionSummary = {
      incompleteServerIds: collection.incompleteServerIds,
      truncatedFiles: collection.truncatedFiles,
      unknownIncomplete: collection.unknownIncomplete,
      scrubbed: collection.scrubbed,
      scrubbedUnattributed: collection.scrubbedUnattributed,
      diagnostics: collection.diagnostics,
    };
  } else {
    const scrubbedRes = scrubTraceSpans(generatedBrowserSpans);
    outputBrowserSpans = scrubbedRes.spans;
    if (scrubbedRes.scrubbed) {
      collectionSummary = {
        scrubbed: true,
        scrubbedUnattributed: scrubbedRes.scrubbedUnattributed,
      };
    }
  }

  const payload = {
    ...(mergedTests !== undefined ? { tests: mergedTests } : {}),
    jsFileHashes,
    promotedJsFiles: [...promotedJsFiles].sort(),
    browserSpans: outputBrowserSpans,
    setupSpans: outputSetupSpansMap,
    ...collectionSummary,
  };
  const text = `${JSON.stringify(payload, null, 2)}\n`;
  if (outPath !== undefined) {
    const outAbs = NodePath.resolve(outPath);
    NodeFS.mkdirSync(NodePath.dirname(outAbs), { recursive: true });
    NodeFS.writeFileSync(outAbs, text, "utf-8");
  } else {
    process.stdout.write(text);
  }
  return 0;
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  let code = 0;
  if (cmd === "select") {
    code = await cmdSelect(rest);
  } else if (cmd === "lint") {
    const { runLintCli } = await import("./lint-entry.ts");
    code = await runLintCli(rest);
  } else if (cmd === "hash") {
    code = await cmdHash(rest);
  } else if (cmd === "record-vitest") {
    code = await cmdRecordVitest(rest);
  } else if (cmd === "discover-vitest") {
    code = await cmdDiscoverVitest(rest);
  } else if (cmd === "record-rust") {
    code = await cmdRecordRust(rest);
  } else if (cmd === "discover-rust") {
    code = await cmdDiscoverRust(rest);
  } else if (cmd === "merge-e2e") {
    code = await cmdMergeE2e(rest);
  } else if (cmd === "resolve-sourcemap") {
    code = await cmdResolveSourcemap(rest);
  } else if (cmd === "finalize-e2e") {
    code = await cmdFinalizeE2e(rest);
  } else {
    process.stderr.write(
      "Usage: sfci <select|lint|hash|record-vitest|discover-vitest|record-rust|discover-rust|merge-e2e|resolve-sourcemap|finalize-e2e> [options]\n",
    );
    code = 2;
  }
  process.exitCode = code;
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
  process.exitCode = 1;
});
