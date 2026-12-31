#!/usr/bin/env node
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { type ExecutedRange, VlqSourceMapResolver } from "./adapters/e2e/sourcemap-resolver.ts";
import { NdjsonTraceCollector } from "./adapters/e2e/trace-collector.ts";
import { PythonAstHasher } from "./adapters/python/py-hasher-port.ts";
import { discoverRustTests, recordRustGraph } from "./adapters/rust/cargo-runner.ts";
import {
  buildWorkspaceSnapshot,
  CompositeAstHasher,
  validateGraphProvenance,
} from "./adapters/shared/runtime.ts";
import { JsonGraphStore } from "./adapters/store/json-store.ts";
import { OxcAstHasher } from "./adapters/ts/oxc-hasher.ts";
import { reconcileVitestTests, recordVitestGraph } from "./adapters/ts/vitest-runner.ts";
import { GitVcsAdapter } from "./adapters/vcs/git-vcs.ts";
import {
  type ClientRequestRecord,
  mergeDistributedTraces,
  type TestTokenMeta,
  type TokenMap,
  type TraceSpan,
} from "./domain/e2e-merge.ts";
import { selectAffectedTests } from "./domain/selector.ts";
import {
  type DiscoveredTest,
  type FileHashes,
  type TestRecord,
  UNSKIPPABLE_REASONS,
  type UnskippableReason,
} from "./domain/types.ts";
import { runLintCli } from "./lint-entry.ts";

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

function stringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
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

function parseTestRecord(raw: unknown): TestRecord | undefined {
  if (!isRecord(raw)) return undefined;
  const id = raw["id"];
  const file = raw["file"];
  const name = raw["name"];
  if (typeof id !== "string" || typeof file !== "string" || typeof name !== "string") {
    return undefined;
  }
  const record: TestRecord = {
    id,
    file,
    name,
    durationMs: numberOrUndefined(raw["durationMs"]) ?? 0,
    modules: stringList(raw["modules"]),
    functions: stringList(raw["functions"]),
    assets: stringList(raw["assets"]),
    envKeys: stringList(raw["envKeys"]),
    dirReads: stringList(raw["dirReads"]),
    unskippable: raw["unskippable"] === true,
  };
  if (Array.isArray(raw["dbReads"])) record.dbReads = stringList(raw["dbReads"]);
  if (Array.isArray(raw["dbWrites"])) record.dbWrites = stringList(raw["dbWrites"]);
  if (Array.isArray(raw["mutates"])) record.mutates = stringList(raw["mutates"]);
  const reason = parseUnskippableReason(raw["unskippableReason"]);
  if (reason !== undefined) record.unskippableReason = reason;
  return record;
}

function parseTestRecords(raw: unknown): TestRecord[] {
  if (!Array.isArray(raw)) throw new Error("Invalid tests JSON: expected a test array or object");
  const out: TestRecord[] = [];
  for (const item of raw) {
    const record = parseTestRecord(item);
    if (record !== undefined) out.push(record);
  }
  return out;
}

function parseClientRequest(raw: unknown): ClientRequestRecord | undefined {
  if (!isRecord(raw)) return undefined;
  const testToken = raw["testToken"];
  const reqId = raw["reqId"];
  const host = raw["host"];
  const port = numberOrUndefined(raw["port"]);
  if (
    typeof testToken !== "string" ||
    typeof reqId !== "string" ||
    typeof host !== "string" ||
    port === undefined
  ) {
    return undefined;
  }
  const record: ClientRequestRecord = { testToken, reqId, host, port };
  if (raw["finished"] === true || raw["finished"] === false) record.finished = raw["finished"];
  if (typeof raw["serverId"] === "string") record.serverId = raw["serverId"];
  const startedAtMs = numberOrUndefined(raw["startedAtMs"]);
  const endedAtMs = numberOrUndefined(raw["endedAtMs"]);
  if (startedAtMs !== undefined) record.startedAtMs = startedAtMs;
  if (endedAtMs !== undefined) record.endedAtMs = endedAtMs;
  return record;
}

function parseClientRequests(raw: unknown): ClientRequestRecord[] {
  const list = Array.isArray(raw) ? raw : isRecord(raw) ? raw["clientRequests"] : undefined;
  if (!Array.isArray(list)) return [];
  const out: ClientRequestRecord[] = [];
  for (const item of list) {
    const record = parseClientRequest(item);
    if (record !== undefined) out.push(record);
  }
  return out;
}

function parseTokenMap(raw: unknown): TokenMap {
  const out: TokenMap = {};
  if (!isRecord(raw)) return out;
  for (const [token, entry] of Object.entries(raw)) {
    if (typeof entry === "string") {
      out[token] = entry;
      continue;
    }
    if (!isRecord(entry) || typeof entry["testId"] !== "string") continue;
    const meta: TestTokenMeta = { testId: entry["testId"] };
    if (typeof entry["workerId"] === "string") meta.workerId = entry["workerId"];
    const order = numberOrUndefined(entry["order"]);
    const startedAtMs = numberOrUndefined(entry["startedAtMs"]);
    const endedAtMs = numberOrUndefined(entry["endedAtMs"]);
    if (order !== undefined) meta.order = order;
    if (startedAtMs !== undefined) meta.startedAtMs = startedAtMs;
    if (endedAtMs !== undefined) meta.endedAtMs = endedAtMs;
    out[token] = meta;
  }
  return out;
}

function parseExecutedRanges(raw: unknown): ExecutedRange[] {
  if (!Array.isArray(raw)) return [];
  const out: ExecutedRange[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    const startOffset = numberOrUndefined(item["startOffset"]) ?? numberOrUndefined(item["start"]);
    const endOffset = numberOrUndefined(item["endOffset"]) ?? numberOrUndefined(item["end"]);
    if (startOffset === undefined || endOffset === undefined) continue;
    const range: ExecutedRange = { startOffset, endOffset };
    if (typeof item["functionName"] === "string") range.functionName = item["functionName"];
    out.push(range);
  }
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
  const provErr = validateGraphProvenance(graph, undefined, scopeRel);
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

  const snapshot = buildWorkspaceSnapshot(graph, scopeRoot, discoveredTests);

  // Batch-hash all changed known .py source files in one python3 invocation
  const changedPyFiles = snapshot.changedFiles.filter(
    (rel) => rel.endsWith(".py") && Object.hasOwn(graph.fileHashes, rel),
  );
  const pyBatch =
    changedPyFiles.length > 0 ? PythonAstHasher.batchHashFiles(gitRoot, changedPyFiles) : undefined;

  const hasher = new CompositeAstHasher(scopeRoot, pyBatch);
  const alwaysRunPrefixes = alwaysRunRaw ? alwaysRunRaw.split(",").filter(Boolean) : undefined;

  const plan = await selectAffectedTests(graph, snapshot, hasher, { alwaysRunPrefixes });
  process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
  return 0;
}

async function cmdHash(args: string[]): Promise<number> {
  const repoRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const files = args.filter((a, i) => !a.startsWith("--") && args[i - 1] !== "--repo");
  if (files.length === 0) {
    process.stderr.write("Usage: sfci hash [--repo <dir>] <file...>\n");
    return 2;
  }
  const hasher = new CompositeAstHasher(repoRoot);
  const out: Record<string, FileHashes> = {};
  for (const rel of files) {
    const full = NodePath.resolve(repoRoot, rel);
    out[rel] = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
  }
  process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
  return 0;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"]);

function endpointKey(host: string, port: number): string {
  const lower = host.trim().toLowerCase();
  const normalized = LOOPBACK_HOSTS.has(lower) ? "loopback" : lower;
  return `${normalized}:${port}`;
}

function resolveTokenTestId(tokenMap: TokenMap, token: string): string | undefined {
  const entry = tokenMap[token];
  if (entry === undefined) return undefined;
  return typeof entry === "string" ? entry : entry.testId;
}

function buildServerTestContacts(
  spans: readonly TraceSpan[],
  clientRequests: readonly ClientRequestRecord[],
  tokenMap: TokenMap,
): Map<string, Set<string>> {
  const contacts = new Map<string, Set<string>>();
  const endpointToServer = new Map<string, string>();
  const link = (serverId: string, testId: string): void => {
    let set = contacts.get(serverId);
    if (!set) {
      set = new Set();
      contacts.set(serverId, set);
    }
    set.add(testId);
  };
  const registerEndpoint = (serverId: string, host: string, port: number): void => {
    const key = endpointKey(host, port);
    if (!endpointToServer.has(key)) endpointToServer.set(key, serverId);
  };

  for (const span of spans) {
    if (span.kind === "server_boot") {
      if (span.host !== undefined && span.port !== undefined) {
        registerEndpoint(span.serverId, span.host, span.port);
      }
      for (const ep of span.endpoints ?? []) registerEndpoint(span.serverId, ep.host, ep.port);
    } else if (span.kind === "server_request") {
      if (span.host !== undefined && span.port !== undefined) {
        registerEndpoint(span.serverId, span.host, span.port);
      }
      if (span.testToken !== undefined) {
        const testId = resolveTokenTestId(tokenMap, span.testToken);
        if (testId !== undefined) link(span.serverId, testId);
      }
    } else if (span.kind === "db_event" || span.kind === "socket_event") {
      if (span.serverId !== undefined && span.testToken !== undefined) {
        const testId = resolveTokenTestId(tokenMap, span.testToken);
        if (testId !== undefined) link(span.serverId, testId);
      }
    }
  }

  for (const cr of clientRequests) {
    const testId = resolveTokenTestId(tokenMap, cr.testToken);
    if (testId === undefined) continue;
    const serverId = cr.serverId ?? endpointToServer.get(endpointKey(cr.host, cr.port));
    if (serverId !== undefined) link(serverId, testId);
  }
  return contacts;
}

function applyTaint(
  tests: TestRecord[],
  testIds: ReadonlySet<string> | undefined,
  reason: UnskippableReason,
): void {
  for (const test of tests) {
    if (testIds !== undefined && !testIds.has(test.id)) continue;
    if (!test.unskippable) {
      test.unskippable = true;
      test.unskippableReason = reason;
    } else if (test.unskippableReason === undefined) {
      test.unskippableReason = reason;
    }
  }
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

  const collection = new NdjsonTraceCollector().load(spansDirAbs);
  const merged = mergeDistributedTraces(tests, collection.spans, clientRequests, tokenMap);
  const contacts = buildServerTestContacts(collection.spans, clientRequests, tokenMap);

  if (collection.unknownIncomplete) {
    applyTaint(merged, undefined, "incomplete-server-trace");
  }
  for (const serverId of collection.incompleteServerIds) {
    const contacted = contacts.get(serverId);
    applyTaint(
      merged,
      contacted !== undefined && contacted.size > 0 ? contacted : undefined,
      "incomplete-server-trace",
    );
  }
  const scrubbedTestIds = new Set<string>();
  for (const token of collection.scrubbedTestTokens) {
    const testId = resolveTokenTestId(tokenMap, token);
    if (testId !== undefined) scrubbedTestIds.add(testId);
  }
  if (scrubbedTestIds.size > 0) applyTaint(merged, scrubbedTestIds, "redacted-secret");
  for (const serverId of collection.scrubbedServerIds) {
    const contacted = contacts.get(serverId);
    if (contacted !== undefined && contacted.size > 0) {
      applyTaint(merged, contacted, "redacted-secret");
    }
  }

  const payload = {
    tests: merged,
    incompleteServerIds: collection.incompleteServerIds,
    truncatedFiles: collection.truncatedFiles,
    unknownIncomplete: collection.unknownIncomplete,
    scrubbed: collection.scrubbed,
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
  const graph = await recordVitestGraph(scopeRoot, graphPath, configPath);
  process.stdout.write(
    `${JSON.stringify({ recorded: graph.tests.length, graphPath, baseCommit: graph.baseCommit }, null, 2)}\n`,
  );
  return 0;
}

async function cmdDiscoverVitest(args: string[]): Promise<number> {
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
  const graphPath = parseFlag(args, "--graph");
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
  const graph = await recordRustGraph(scopeRoot, graphPath);
  process.stdout.write(
    `${JSON.stringify({ recorded: graph.tests.length, graphPath, baseCommit: graph.baseCommit }, null, 2)}\n`,
  );
  return 0;
}

async function cmdDiscoverRust(args: string[]): Promise<number> {
  const scopeRoot = NodePath.resolve(parseFlag(args, "--repo") ?? process.cwd());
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

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  let code = 0;
  if (cmd === "select") {
    code = await cmdSelect(rest);
  } else if (cmd === "lint") {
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
  } else {
    process.stderr.write(
      "Usage: sfci <select|lint|hash|record-vitest|discover-vitest|record-rust|discover-rust|merge-e2e|resolve-sourcemap> [options]\n",
    );
    code = 2;
  }
  process.exitCode = code;
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
  process.exitCode = 1;
});
