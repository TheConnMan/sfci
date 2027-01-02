/**
 * `@playwright/test` runner adapter for sfci v2.
 *
 * Auto-detects `playwright.config.{ts,js,mjs}`, injects `NODE_OPTIONS=--import`
 * (`playwright-preload.ts` for runner/workers and `node-server-preload.ts` for webServer,
 * preserving existing `NODE_OPTIONS`), discovers live tests via `playwright test --list`
 * with Playwright project names in canonical test IDs, resolves browser V8 coverage
 * through `SourceMapResolverPort` (VLQ with all `sources[]` module edges, byte-bound
 * esbuild metafile / Vite moduleGraph fallback, fail-open `missing-sourcemap` with
 * actionable Step Summary fix hint), merges distributed server + browser + DB + setup
 * traces via `mergeDistributedTraces`, and executes whole-file selections asserting the
 * JSON-reporter `executedCount > 0` invariant.
 */
import { spawnSync } from "node:child_process";
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import {
  type ClientRequestRecord,
  mergeDistributedTraces,
  type SpanEdges,
  type SuiteSetupSpan,
  type TestTokenMeta,
  type TokenMap,
  type TraceSpan,
} from "../../domain/e2e-merge.ts";
import {
  type DependencyGraph,
  type DiscoveredTest,
  type TestRecord,
  UNSKIPPABLE_REASONS,
  type UnskippableReason,
} from "../../domain/types.ts";
import {
  type ExecutedRange,
  extractJsTsStaticImports,
  extractSourceMappingUrl,
  type SourceMapResolverPort,
  UNMAPPED_SYMBOL,
  VlqSourceMapResolver,
} from "../e2e/sourcemap-resolver.ts";
import {
  absorbAdditionalSpansIntoCollection,
  applyTraceCollectionTaints,
  NdjsonTraceCollector,
} from "../e2e/trace-collector.ts";
import {
  collectGlobalFileHashes,
  computePlaywrightConfigFingerprint,
  findPlaywrightConfig,
  generateEnvHmacKey,
  hashDirListing,
  hashRawFile,
  hasPlaywrightConfig,
  hmacEnvValue,
  hmacKeyFingerprint,
  isEphemeralOutputDir,
  PLAYWRIGHT_CONFIG_CANDIDATES,
  resolveEnvValueForHmac,
} from "../shared/crypto.ts";
import { isRecord } from "../shared/node-io-hooks.ts";
import { JsonGraphStore } from "../store/json-store.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";
import { OxcAstHasher } from "./oxc-hasher.ts";
import {
  buildPreloadNodeOptions,
  type CapturedScriptSource,
  canonicalPlaywrightTestId,
  computeScriptSourceHash,
  extractScriptHashFromKey,
  flattenV8ExecutedRanges,
  isLoopbackHost,
  isViteClientScriptCode,
  isViteDevInternalPath,
  type PlaywrightWorkerShard,
  parseNetworkUrl,
  type SerializedBrowserBucket,
  stripScriptHashKey,
  type V8ExecutedFunctionEntry,
} from "./playwright-preload.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const SFCI_ROOT = NodePath.resolve(THIS_DIR, "../../..");
const PW_PRELOAD_SCRIPT = NodePath.join(THIS_DIR, "playwright-preload.ts");
const NODE_SERVER_PRELOAD_SCRIPT = NodePath.resolve(THIS_DIR, "../e2e/node-server-preload.ts");

export {
  computePlaywrightConfigFingerprint,
  findPlaywrightConfig,
  hasPlaywrightConfig,
  PLAYWRIGHT_CONFIG_CANDIDATES,
};

const PLAYWRIGHT_GLOBAL_FILES = [
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "tsconfig.json",
  ...PLAYWRIGHT_CONFIG_CANDIDATES,
  "vite.config.ts",
  "vite.config.mts",
  "vite.config.js",
  "vite.config.mjs",
  "next.config.ts",
  "next.config.mjs",
  "next.config.js",
];

const BUILD_OUTPUT_SEGMENTS = new Set([
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".output",
  ".vite",
]);

const JS_TS_EXTS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const IMPORT_RE =
  /(?:import|export)\s+(?:[^"'()]*?\s+from\s+)?["']([^"']+)["']|require\s*\(\s*["']([^"']+)["']\s*\)/g;

export interface PlaywrightCommand {
  bin: string;
  prefix: string[];
}

export interface PlaywrightConfigMeta {
  configFile?: string | undefined;
  rootDir?: string | undefined;
  globalSetup?: string | undefined;
  projectDependencies: Record<string, string[]>;
  projectStorageStates: Record<string, string[]>;
}

export interface PlaywrightFailedTest {
  id: string;
  file: string;
  name: string;
}

export interface ParsedPlaywrightReport {
  tests: DiscoveredTest[];
  executedIds: Set<string>;
  skippedIds: Set<string>;
  reportedFiles: string[];
  executedFiles: string[];
  executedCount: number;
  passedCount: number;
  failedCount: number;
  skippedCount: number;
  totalCount: number;
  failures: PlaywrightFailedTest[];
  configMeta: PlaywrightConfigMeta;
}

export interface PlaywrightRunResult {
  exitCode: number;
  executedCount: number;
  passedCount: number;
  failedCount: number;
  skippedCount: number;
  totalCount: number;
  reportedFiles: string[];
  executedFiles: string[];
  failures: PlaywrightFailedTest[];
}

export interface PlaywrightRecordResult {
  graph: DependencyGraph;
  missingSourcemapUrls: string[];
}

export class PlaywrightTestFailureError extends Error {
  readonly exitCode: number;
  readonly totalCount: number;
  readonly failedCount: number;

  constructor(message: string, exitCode: number, totalCount: number, failedCount: number) {
    super(message);
    this.name = "PlaywrightTestFailureError";
    this.exitCode = exitCode;
    this.totalCount = totalCount;
    this.failedCount = failedCount;
  }
}

export function resolvePlaywrightCommand(scopeRoot: string): PlaywrightCommand {
  let cur = NodePath.resolve(scopeRoot);
  while (true) {
    const pwBin = NodePath.join(cur, "node_modules/.bin/playwright");
    if (NodeFS.existsSync(pwBin)) return { bin: pwBin, prefix: [] };
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  const sfciBin = NodePath.join(SFCI_ROOT, "node_modules/.bin/playwright");
  if (NodeFS.existsSync(sfciBin)) return { bin: sfciBin, prefix: [] };
  return { bin: "npx", prefix: ["--no-install", "playwright"] };
}

function toGitRel(gitRoot: string, baseDir: string, rawPath: string): string {
  const abs = NodePath.isAbsolute(rawPath) ? rawPath : NodePath.resolve(baseDir, rawPath);
  const rel = NodePath.relative(gitRoot, abs).replaceAll("\\", "/");
  if (!rel || rel.startsWith("..") || NodePath.isAbsolute(rel)) {
    return rawPath.replaceAll("\\", "/");
  }
  return rel;
}

function computeStaticImportClosure(gitRoot: string, startRel: string): Set<string> {
  const visited = new Set<string>();
  const queue = [startRel];
  const absGit = NodePath.resolve(gitRoot);
  while (queue.length > 0) {
    const rel = queue.pop();
    if (!rel || visited.has(rel)) continue;
    visited.add(rel);
    if (!/\.[cm]?[jt]sx?$/i.test(rel)) continue;
    const full = NodePath.join(absGit, rel);
    if (!NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) continue;
    let src = "";
    try {
      src = NodeFS.readFileSync(full, "utf-8");
    } catch {
      continue;
    }
    const baseDir = NodePath.dirname(full);
    for (const m of src.matchAll(IMPORT_RE)) {
      const spec = m[1] ?? m[2];
      if (!spec?.startsWith(".")) continue;
      const base = NodePath.resolve(baseDir, spec);
      const cands = [base];
      if (/\.[cm]?js$/i.test(base)) {
        cands.push(
          base.replace(/\.js$/i, ".ts"),
          base.replace(/\.js$/i, ".tsx"),
          base.replace(/\.mjs$/i, ".mts"),
          base.replace(/\.cjs$/i, ".cts"),
        );
      }
      for (const ext of JS_TS_EXTS) {
        cands.push(`${base}${ext}`, NodePath.join(base, `index${ext}`));
      }
      for (const c of cands) {
        if (NodeFS.existsSync(c) && NodeFS.statSync(c).isFile()) {
          const depRel = NodePath.relative(absGit, c).replaceAll("\\", "/");
          if (depRel && !depRel.startsWith("..") && !depRel.includes("node_modules/")) {
            if (!visited.has(depRel)) queue.push(depRel);
          }
          break;
        }
      }
    }
  }
  return visited;
}

/**
 * Parse a Playwright JSON reporter document (from `--list --reporter=json` or a full/selected
 * run with `--reporter=line,json` + `PLAYWRIGHT_JSON_OUTPUT_NAME`) into canonical test IDs,
 * execution counts, failures, and project dependency metadata.
 */
export function parsePlaywrightJsonReport(
  report: unknown,
  gitRoot: string,
  scopeRoot: string,
): ParsedPlaywrightReport {
  const absGit = NodePath.resolve(gitRoot);
  const absScope = NodePath.resolve(scopeRoot);
  const configMeta: PlaywrightConfigMeta = {
    projectDependencies: {},
    projectStorageStates: {},
  };
  let rootDir = absScope;

  if (isRecord(report) && isRecord(report["config"])) {
    const cfg = report["config"];
    if (typeof cfg["configFile"] === "string" && cfg["configFile"]) {
      configMeta.configFile = cfg["configFile"];
    }
    if (typeof cfg["rootDir"] === "string" && cfg["rootDir"]) {
      configMeta.rootDir = cfg["rootDir"];
      rootDir = cfg["rootDir"];
    }
    if (typeof cfg["globalSetup"] === "string" && cfg["globalSetup"]) {
      configMeta.globalSetup = toGitRel(absGit, absScope, cfg["globalSetup"]);
    }
    const projectLists: unknown[][] = [];
    if (Array.isArray(cfg["projects"])) projectLists.push(cfg["projects"]);
    if (Array.isArray(cfg["filteredProjects"])) projectLists.push(cfg["filteredProjects"]);
    for (const plist of projectLists) {
      for (const proj of plist) {
        if (!isRecord(proj) || typeof proj["name"] !== "string") continue;
        const pName = proj["name"];
        if (Array.isArray(proj["dependencies"])) {
          const deps = proj["dependencies"].filter((d): d is string => typeof d === "string");
          if (deps.length > 0) {
            configMeta.projectDependencies[pName] = [
              ...new Set([...(configMeta.projectDependencies[pName] ?? []), ...deps]),
            ];
          }
        }
        const useObj = proj["use"];
        if (
          isRecord(useObj) &&
          typeof useObj["storageState"] === "string" &&
          useObj["storageState"]
        ) {
          const rel = toGitRel(absGit, absScope, useObj["storageState"]);
          if (rel && !rel.startsWith("..")) {
            const list = configMeta.projectStorageStates[pName] ?? [];
            if (!list.includes(rel)) list.push(rel);
            configMeta.projectStorageStates[pName] = list;
          }
        }
      }
    }
  }

  const tests: DiscoveredTest[] = [];
  const seenIds = new Set<string>();
  const executedIds = new Set<string>();
  const skippedIds = new Set<string>();
  const failures: PlaywrightFailedTest[] = [];
  let passedCount = 0;
  let failedCount = 0;
  let skippedCount = 0;

  const visitSuite = (suite: unknown, describeTitles: string[], inheritedFile: string): void => {
    if (!isRecord(suite)) return;
    const suiteFile =
      typeof suite["file"] === "string" && suite["file"].length > 0 ? suite["file"] : inheritedFile;
    const suiteTitle = typeof suite["title"] === "string" ? suite["title"] : "";
    const isFileSuite =
      suiteTitle === suiteFile ||
      (suiteTitle.length > 0 &&
        suiteFile.length > 0 &&
        NodePath.posix.basename(suiteFile.replaceAll("\\", "/")) === suiteTitle);
    const nextTitles =
      suiteTitle.length > 0 && !isFileSuite ? [...describeTitles, suiteTitle] : describeTitles;

    const specs = Array.isArray(suite["specs"]) ? suite["specs"] : [];
    for (const spec of specs) {
      if (!isRecord(spec)) continue;
      const specTitle = typeof spec["title"] === "string" ? spec["title"] : "<test>";
      const specFile =
        typeof spec["file"] === "string" && spec["file"].length > 0 ? spec["file"] : suiteFile;
      const relFile = toGitRel(absGit, rootDir, specFile);
      const specTests = Array.isArray(spec["tests"]) ? spec["tests"] : [];

      for (const t of specTests) {
        if (!isRecord(t)) continue;
        const projName = typeof t["projectName"] === "string" ? t["projectName"] : undefined;
        const canon = canonicalPlaywrightTestId(relFile, projName, [...nextTitles, specTitle]);
        if (!seenIds.has(canon.id)) {
          seenIds.add(canon.id);
          tests.push(canon);
        }

        const results = Array.isArray(t["results"]) ? t["results"] : [];
        const testStatus = typeof t["status"] === "string" ? t["status"] : "";
        let anyExecuted = false;
        let finalFailed = false;
        for (const r of results) {
          if (!isRecord(r)) continue;
          const rs = typeof r["status"] === "string" ? r["status"] : "";
          if (rs && rs !== "skipped") {
            anyExecuted = true;
          }
        }
        if (testStatus === "unexpected") {
          finalFailed = true;
        } else if (results.length > 0) {
          const last = results[results.length - 1];
          const lastStatus =
            isRecord(last) && typeof last["status"] === "string" ? last["status"] : "";
          if (
            lastStatus === "failed" ||
            lastStatus === "timedOut" ||
            lastStatus === "interrupted"
          ) {
            finalFailed = true;
          }
        }

        if (anyExecuted) {
          executedIds.add(canon.id);
          if (finalFailed) {
            failedCount += 1;
            failures.push({ id: canon.id, file: canon.file, name: canon.name });
          } else {
            passedCount += 1;
          }
        } else if (results.length > 0 || testStatus === "skipped") {
          skippedIds.add(canon.id);
          skippedCount += 1;
        }
      }
    }

    const childSuites = Array.isArray(suite["suites"]) ? suite["suites"] : [];
    for (const child of childSuites) {
      visitSuite(child, nextTitles, suiteFile);
    }
  };

  if (isRecord(report) && Array.isArray(report["suites"])) {
    for (const rootSuite of report["suites"]) {
      visitSuite(rootSuite, [], "");
    }
  }

  const executedFiles = new Set<string>();
  const reportedFiles = new Set<string>();
  for (const t of tests) {
    reportedFiles.add(t.file);
    if (executedIds.has(t.id)) executedFiles.add(t.file);
  }
  tests.sort((a, b) => a.id.localeCompare(b.id));
  return {
    tests,
    executedIds,
    skippedIds,
    reportedFiles: [...reportedFiles].sort(),
    executedFiles: [...executedFiles].sort(),
    executedCount: passedCount + failedCount,
    passedCount,
    failedCount,
    skippedCount,
    totalCount: tests.length,
    failures,
    configMeta,
  };
}

const PW_LIST_STRIP_BOOL_FLAGS = new Set(["--ui", "--list"]);
const PW_LIST_STRIP_VALUE_FLAGS = new Set([
  "--reporter",
  "--add-reporter",
  "--ui-host",
  "--ui-port",
]);
const PW_BOOL_FLAGS = new Set([
  "--fail-on-flaky-tests",
  "--forbid-only",
  "--fully-parallel",
  "--headed",
  "--ignore-snapshots",
  "--last-failed",
  "--list",
  "--no-deps",
  "--pass-with-no-tests",
  "--quiet",
  "--ui",
  "-x",
]);

/**
 * Returns true when `extraArgs` contains Playwright's own dynamic-subset flags
 * (`--only-changed`, `--last-failed`) before `--`. Discovery must fail open
 * because `--list` would otherwise return a non-empty strict subset of the suite.
 */
export function hasDynamicSubsetPlaywrightFlag(extraArgs: readonly string[]): boolean {
  for (const a of extraArgs) {
    if (a === "--") break;
    if (a === "--only-changed" || a.startsWith("--only-changed=") || a === "--last-failed") {
      return true;
    }
  }
  return false;
}

/**
 * Prepare `playwright-args` for `playwright test --list --reporter=json`.
 *
 * Forward all options and positional filters verbatim so Playwright's own CLI
 * parser handles value-taking, optional-value, variadic (`--project a b`), and
 * future flags without ever leaking an option's value as a positional filter.
 * Strip only the unambiguous flags that conflict with `--list --reporter=json`.
 */
export function forwardFilterFlags(extraArgs: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < extraArgs.length; i++) {
    const a = extraArgs[i] ?? "";
    if (a === "--") {
      out.push(...extraArgs.slice(i));
      break;
    }
    if (PW_LIST_STRIP_BOOL_FLAGS.has(a)) continue;
    if (PW_LIST_STRIP_VALUE_FLAGS.has(a)) {
      if (i + 1 < extraArgs.length && !(extraArgs[i + 1] ?? "").startsWith("-")) {
        i += 1;
        continue;
      }
      // Preserve dangling value flags so Playwright rejects them and discovery fails open.
      out.push(a);
      continue;
    }
    const eqIdx = a.indexOf("=");
    if (eqIdx > 0 && PW_LIST_STRIP_VALUE_FLAGS.has(a.slice(0, eqIdx))) {
      continue;
    }
    out.push(a);
  }
  return out;
}

function stripWorkersArgs(extraArgs: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < extraArgs.length; i++) {
    const a = extraArgs[i] ?? "";
    if (a === "--workers" || a === "-j") {
      i += 1;
      continue;
    }
    if (a.startsWith("--workers=") || a.startsWith("-j=")) continue;
    out.push(a);
  }
  return out;
}

function stripReporterArgs(extraArgs: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < extraArgs.length; i++) {
    const a = extraArgs[i] ?? "";
    if (a === "--reporter") {
      i += 1;
      continue;
    }
    if (a.startsWith("--reporter=")) continue;
    out.push(a);
  }
  return out;
}

/**
 * Live Playwright test discovery via `playwright test --list --reporter=json`,
 * preserving Playwright project names in canonical test IDs.
 */
export function discoverPlaywrightTests(
  scopeRoot: string,
  gitRoot: string,
  explicitConfig?: string,
  extraArgs: readonly string[] = [],
): { tests: DiscoveredTest[]; configMeta: PlaywrightConfigMeta } | undefined {
  if (hasDynamicSubsetPlaywrightFlag(extraArgs)) return undefined;
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const pwCmd = resolvePlaywrightCommand(absScope);
  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-list-"));
  const jsonOut = NodePath.join(tmpDir, "list.json");
  try {
    const args = [...pwCmd.prefix, "test", "--list", "--reporter=json"];
    if (explicitConfig) {
      args.push("--config", NodePath.resolve(absScope, explicitConfig));
    }
    args.push(...forwardFilterFlags(extraArgs));

    const proc = spawnSync(pwCmd.bin, args, {
      cwd: absScope,
      encoding: "utf-8",
      maxBuffer: 64 * 1024 * 1024,
      timeout: 60_000,
      env: {
        ...process.env,
        PLAYWRIGHT_JSON_OUTPUT_NAME: jsonOut,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (proc.status !== 0) return undefined;

    let rawText: string | undefined;
    if (NodeFS.existsSync(jsonOut)) {
      rawText = NodeFS.readFileSync(jsonOut, "utf-8");
    } else if (proc.stdout) {
      const idx = proc.stdout.indexOf("{");
      if (idx >= 0) rawText = proc.stdout.slice(idx);
    }
    if (!rawText) return undefined;
    const parsed: unknown = JSON.parse(rawText);
    const report = parsePlaywrightJsonReport(parsed, absGit, absScope);
    return { tests: report.tests, configMeta: report.configMeta };
  } catch {
    return undefined;
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function reconcilePlaywrightTests(
  scopeRoot: string,
  gitRoot: string,
  _graph: DependencyGraph | undefined,
  explicitConfig?: string,
  extraArgs: readonly string[] = [],
): DiscoveredTest[] {
  const live = discoverPlaywrightTests(scopeRoot, gitRoot, explicitConfig, extraArgs);
  return live ? live.tests : [];
}

// ---------------------------------------------------------------------------
// Browser V8 Coverage Attribution Through SourceMapResolverPort
// ---------------------------------------------------------------------------

const sha256Memo = new Map<string, string>();
function sha256Hex(text: string): string {
  const hit = sha256Memo.get(text);
  if (hit !== undefined) return hit;
  const digest = NodeCrypto.createHash("sha256").update(text, "utf-8").digest("hex");
  if (sha256Memo.size >= 512) sha256Memo.clear();
  sha256Memo.set(text, digest);
  return digest;
}

function isBuildOutputRel(rel: string): boolean {
  const parts = rel.replaceAll("\\", "/").split("/");
  return parts.some((seg) => BUILD_OUTPUT_SEGMENTS.has(seg));
}

function findBuildRootRel(rel: string, gitRoot?: string): string | undefined {
  const parts = rel.replaceAll("\\", "/").split("/");
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (seg !== undefined && BUILD_OUTPUT_SEGMENTS.has(seg)) {
      const baseRoot = parts.slice(0, i + 1).join("/");
      const nextSeg = parts[i + 1];
      if (
        gitRoot !== undefined &&
        (nextSeg === "client" || nextSeg === "public" || nextSeg === "browser")
      ) {
        const subRoot = `${baseRoot}/${nextSeg}`;
        const subAbs = NodePath.join(NodePath.resolve(gitRoot), subRoot);
        if (
          NodeFS.existsSync(NodePath.join(subAbs, ".vite/manifest.json")) ||
          NodeFS.existsSync(NodePath.join(subAbs, "manifest.json")) ||
          NodeFS.existsSync(NodePath.join(subAbs, "index.html"))
        ) {
          return subRoot;
        }
      }
      return baseRoot;
    }
  }
  return undefined;
}

function getGitTrackedFiles(gitRoot: string): Set<string> | undefined {
  const proc = spawnSync("git", ["ls-files", "-z"], {
    cwd: gitRoot,
    encoding: "utf-8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (proc.status !== 0 || typeof proc.stdout !== "string") return undefined;
  const out = new Set<string>();
  for (const entry of proc.stdout.split("\0")) {
    const norm = entry.replaceAll("\\", "/");
    if (norm) out.add(norm);
  }
  return out;
}

function parseHtmlTagAttributes(tagBody: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const attrRe = /([A-Za-z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  for (const m of tagBody.matchAll(attrRe)) {
    const name = m[1]?.toLowerCase();
    if (!name) continue;
    const val = m[2] ?? m[3] ?? m[4] ?? "";
    attrs[name] = val;
  }
  return attrs;
}

function extractHtmlReferences(htmlText: string): {
  scriptSrcs: string[];
  inlineModuleSpecs: string[];
  hasUnresolvableInlineScript: boolean;
  stylesheetHrefs: string[];
} {
  const stripped = htmlText.replace(/<!--[\s\S]*?-->/g, "");
  const scriptSrcs: string[] = [];
  const inlineModuleSpecs: string[] = [];
  let hasUnresolvableInlineScript = false;
  const stylesheetHrefs: string[] = [];
  const isLocalRef = (ref: string): boolean => {
    const t = ref.trim();
    if (!t || t.startsWith("//") || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(t)) return false;
    return true;
  };
  for (const m of stripped.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = parseHtmlTagAttributes(m[1] ?? "");
    const body = (m[2] ?? "").trim();
    const src = attrs["src"]?.trim();
    if (src) {
      if (isLocalRef(src) && !scriptSrcs.includes(src)) {
        scriptSrcs.push(src);
      }
      continue;
    }
    const typeAttr = (attrs["type"] ?? "").trim().toLowerCase();
    if (typeAttr === "module" && body.length > 0) {
      const extracted = extractJsTsStaticImports("inline-module.ts", body);
      if (extracted.parseError || extracted.hasDynamicImport) {
        hasUnresolvableInlineScript = true;
      }
      for (const spec of extracted.imports) {
        if (isLocalRef(spec) && !inlineModuleSpecs.includes(spec)) {
          inlineModuleSpecs.push(spec);
        }
      }
    }
  }
  // Also catch unclosed/self-closing <script src="..."> tags if any
  for (const m of stripped.matchAll(/<script\b([^>]*)\/>/gi)) {
    const attrs = parseHtmlTagAttributes(m[1] ?? "");
    const src = attrs["src"]?.trim();
    if (src && isLocalRef(src) && !scriptSrcs.includes(src)) {
      scriptSrcs.push(src);
    }
  }
  for (const m of stripped.matchAll(/<link\b([^>]*)>/gi)) {
    const attrs = parseHtmlTagAttributes(m[1] ?? "");
    const href = attrs["href"]?.trim();
    const rel = (attrs["rel"] ?? "").toLowerCase();
    const asAttr = (attrs["as"] ?? "").toLowerCase();
    const relTokens = rel.split(/\s+/).filter(Boolean);
    const isStylesheet =
      relTokens.includes("stylesheet") ||
      (relTokens.includes("preload") && asAttr === "style") ||
      (href !== undefined && /\.css(?:[?#]|$)/i.test(href) && relTokens.includes("modulepreload"));
    if (href && isStylesheet && isLocalRef(href) && !stylesheetHrefs.includes(href)) {
      stylesheetHrefs.push(href);
    }
  }
  return { scriptSrcs, inlineModuleSpecs, hasUnresolvableInlineScript, stylesheetHrefs };
}

function resolveRefFromHtmlFile(
  gitRoot: string,
  htmlRel: string,
  rawRef: string,
  trackedFiles: ReadonlySet<string> | undefined,
): string | undefined {
  const clean = rawRef.trim().split(/[?#]/)[0] ?? "";
  if (!clean) return undefined;
  const absGit = NodePath.resolve(gitRoot);
  const htmlAbs = NodePath.join(absGit, htmlRel);
  const htmlDirAbs = NodePath.dirname(htmlAbs);

  const candidates: string[] = [];
  const push = (abs: string): void => {
    const rel = NodePath.relative(absGit, abs).replaceAll("\\", "/");
    if (
      rel &&
      !rel.startsWith("..") &&
      !NodePath.isAbsolute(rel) &&
      !rel.split("/").includes("node_modules") &&
      !candidates.includes(rel)
    ) {
      candidates.push(rel);
    }
  };

  const pushWithProbes = (abs: string): void => {
    push(abs);
    if (!NodePath.extname(abs)) {
      for (const ext of JS_TS_EXTS) {
        push(`${abs}${ext}`);
        push(NodePath.join(abs, `index${ext}`));
      }
    }
  };

  if (clean.startsWith("/")) {
    const stripped = clean.replace(/^\/+/, "");
    // Walk up from htmlDirAbs to gitRoot so Vite `root: "web"` (`/src/alpha.ts` inside `web/alpha.html`)
    // resolves cleanly to `web/src/alpha.ts` before falling back to `<gitRoot>/src/alpha.ts`.
    let cur = htmlDirAbs;
    while (true) {
      pushWithProbes(NodePath.resolve(cur, stripped));
      if (cur === absGit) break;
      const parent = NodePath.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
    pushWithProbes(NodePath.resolve(absGit, stripped));
  } else {
    pushWithProbes(NodePath.resolve(htmlDirAbs, clean));
  }

  for (const rel of candidates) {
    const abs = NodePath.join(absGit, rel);
    if (NodeFS.existsSync(abs) && NodeFS.statSync(abs).isFile()) {
      if (trackedFiles === undefined || trackedFiles.has(rel)) return rel;
    }
  }
  return undefined;
}

function resolveRefInsideBuildDir(
  gitRoot: string,
  htmlRel: string,
  buildRootRel: string,
  rawRef: string,
): string | undefined {
  const clean = rawRef.trim().split(/[?#]/)[0] ?? "";
  if (!clean) return undefined;
  const absGit = NodePath.resolve(gitRoot);
  const buildRootAbs = NodePath.join(absGit, buildRootRel);
  const htmlDirAbs = NodePath.dirname(NodePath.join(absGit, htmlRel));
  const cands = clean.startsWith("/")
    ? [
        NodePath.resolve(buildRootAbs, clean.replace(/^\/+/, "")),
        NodePath.resolve(absGit, clean.replace(/^\/+/, "")),
      ]
    : [NodePath.resolve(htmlDirAbs, clean), NodePath.resolve(buildRootAbs, clean)];
  for (const abs of cands) {
    if (NodeFS.existsSync(abs) && NodeFS.statSync(abs).isFile()) {
      const rel = NodePath.relative(absGit, abs).replaceAll("\\", "/");
      if (rel && !rel.startsWith("..") && !NodePath.isAbsolute(rel)) return rel;
    }
  }
  return undefined;
}

interface ViteManifestEntry {
  key: string;
  file: string;
  src?: string | undefined;
  css: string[];
  isEntry: boolean;
}

function loadViteManifestEntries(
  gitRoot: string,
  buildRootRel: string,
): ViteManifestEntry[] | undefined {
  const buildAbs = NodePath.join(NodePath.resolve(gitRoot), buildRootRel);
  for (const relCand of [".vite/manifest.json", "manifest.json"]) {
    const full = NodePath.join(buildAbs, relCand);
    if (!NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) continue;
    try {
      const parsed: unknown = JSON.parse(NodeFS.readFileSync(full, "utf-8"));
      if (!isRecord(parsed)) continue;
      const entries: ViteManifestEntry[] = [];
      for (const [key, val] of Object.entries(parsed)) {
        if (!isRecord(val) || typeof val["file"] !== "string") continue;
        const cssRaw = val["css"];
        const css = Array.isArray(cssRaw)
          ? cssRaw.filter((c): c is string => typeof c === "string")
          : [];
        entries.push({
          key,
          file: val["file"].replaceAll("\\", "/").replace(/^\/+/, ""),
          src: typeof val["src"] === "string" ? val["src"].replaceAll("\\", "/") : undefined,
          css: css.map((c) => c.replaceAll("\\", "/").replace(/^\/+/, "")),
          isEntry: val["isEntry"] === true,
        });
      }
      if (entries.length > 0) return entries;
    } catch {
      // ignore invalid manifest JSON
    }
  }
  return undefined;
}

function resolveManifestSourceToTracked(
  gitRoot: string,
  buildRootRel: string,
  rawSrc: string,
  trackedFiles: ReadonlySet<string> | undefined,
): string | undefined {
  const clean = rawSrc.replaceAll("\\", "/").replace(/^\/+/, "");
  if (!clean) return undefined;
  const absGit = NodePath.resolve(gitRoot);
  const buildParentRel = NodePath.posix.dirname(buildRootRel);
  const cands: string[] = [clean];
  if (buildParentRel && buildParentRel !== ".") {
    cands.push(NodePath.posix.normalize(`${buildParentRel}/${clean}`));
  }
  for (const prefix of ["web", "client", "frontend", "app", "src"]) {
    cands.push(NodePath.posix.normalize(`${prefix}/${clean}`));
  }
  const matched: string[] = [];
  for (const rel of cands) {
    if (rel.startsWith("..") || isBuildOutputRel(rel)) continue;
    const abs = NodePath.join(absGit, rel);
    if (NodeFS.existsSync(abs) && NodeFS.statSync(abs).isFile()) {
      if (trackedFiles === undefined || trackedFiles.has(rel)) {
        if (!matched.includes(rel)) matched.push(rel);
      }
    }
  }
  return matched.length === 1 ? matched[0] : undefined;
}

function resolveDiskCandidateForUrl(
  url: string,
  gitRoot: string,
  serverAssetPaths?: ReadonlySet<string>,
  scopeRoot?: string,
  serverDirReads?: ReadonlySet<string>,
): string | undefined {
  const absGit = NodePath.resolve(gitRoot);
  const absScope = scopeRoot ? NodePath.resolve(scopeRoot) : undefined;
  const checkRoots = absScope && absScope !== absGit ? [absScope, absGit] : [absGit];
  if (url.startsWith("file://")) {
    try {
      const fsPath = NodeURL.fileURLToPath(url);
      const rel = NodePath.relative(absGit, NodePath.resolve(fsPath)).replaceAll("\\", "/");
      if (rel && !rel.startsWith("..") && !rel.includes("node_modules/")) {
        return NodeFS.existsSync(NodePath.join(absGit, rel)) ? rel : undefined;
      }
    } catch {
      return undefined;
    }
    return undefined;
  }
  const parsed = parseNetworkUrl(url);
  if (!parsed || !isLoopbackHost(parsed.host)) return undefined;
  const decodedPath = (() => {
    try {
      return decodeURIComponent(parsed.pathname);
    } catch {
      return parsed.pathname;
    }
  })();
  if (decodedPath.startsWith("/@fs/")) {
    const fsAbs = NodePath.resolve(decodedPath.slice("/@fs".length));
    const rel = NodePath.relative(absGit, fsAbs).replaceAll("\\", "/");
    if (
      rel &&
      !rel.startsWith("..") &&
      !NodePath.isAbsolute(rel) &&
      !rel.split("/").includes("node_modules") &&
      NodeFS.existsSync(fsAbs) &&
      NodeFS.statSync(fsAbs).isFile()
    ) {
      return rel;
    }
    return undefined;
  }
  const cleanPath = decodedPath.replace(/^\/+/, "");
  if (!cleanPath) return undefined;
  for (const baseRoot of checkRoots) {
    const direct = NodePath.join(baseRoot, cleanPath);
    if (NodeFS.existsSync(direct) && NodeFS.statSync(direct).isFile()) {
      const rel = NodePath.relative(absGit, direct).replaceAll("\\", "/");
      if (rel && !rel.startsWith("..") && !rel.includes("node_modules/")) return rel;
    }
  }
  if (serverAssetPaths && serverAssetPaths.size > 0) {
    const matches: string[] = [];
    const base = NodePath.posix.basename(cleanPath);
    for (const rel of serverAssetPaths) {
      if (rel === cleanPath || rel.endsWith(`/${cleanPath}`)) return rel;
      if (NodePath.posix.basename(rel) === base) matches.push(rel);
    }
    if (matches.length === 1 && matches[0]) return matches[0];
  }
  if (serverDirReads && serverDirReads.size > 0) {
    const dirMatches: string[] = [];
    for (const dirRel of serverDirReads) {
      const cand = NodePath.join(absGit, dirRel, cleanPath);
      if (NodeFS.existsSync(cand) && NodeFS.statSync(cand).isFile()) {
        const rel = NodePath.relative(absGit, cand).replaceAll("\\", "/");
        if (
          rel &&
          !rel.startsWith("..") &&
          !rel.includes("node_modules/") &&
          !dirMatches.includes(rel)
        ) {
          dirMatches.push(rel);
        }
      }
    }
    if (dirMatches.length === 1 && dirMatches[0]) return dirMatches[0];
  }
  for (const baseRoot of checkRoots) {
    for (const prefix of [
      "dist",
      "dist/client",
      "dist/public",
      "build/client",
      "web/dist",
      "client/dist",
      "frontend/dist",
      "app/dist",
      "build",
      "public",
      "static",
      "assets",
      "client",
      "web",
      "frontend",
    ]) {
      const cand = NodePath.join(baseRoot, prefix, cleanPath);
      if (NodeFS.existsSync(cand) && NodeFS.statSync(cand).isFile()) {
        const rel = NodePath.relative(absGit, cand).replaceAll("\\", "/");
        if (rel && !rel.startsWith("..") && !rel.includes("node_modules/")) return rel;
      }
    }
  }
  return undefined;
}

const VITE_PRELOAD_POLYFILL_FILE_RE =
  /^(?:modulepreload-polyfill|preload-helper)(?:-[A-Za-z0-9_-]+)?\.js$/i;
const ROLLDOWN_RUNTIME_FILE_RE = /^rolldown-runtime(?:-[A-Za-z0-9_-]+)?\.js$/i;

function isBundlerSyntheticRuntimeChunk(
  url: string,
  bundleCode: string,
  sourceMapText: string | undefined,
  adjacentMapPath: string | undefined,
): boolean {
  const urlBase = (() => {
    const p = parseNetworkUrl(url);
    return p ? NodePath.posix.basename(p.pathname) : NodePath.posix.basename(url);
  })();
  if (
    ROLLDOWN_RUNTIME_FILE_RE.test(urlBase) &&
    bundleCode.length <= 4_096 &&
    sourceMapText === undefined &&
    adjacentMapPath === undefined &&
    extractSourceMappingUrl(bundleCode) === undefined &&
    bundleCode.includes("Symbol.toStringTag") &&
    bundleCode.includes("__esModule")
  ) {
    return true;
  }
  return isViteModulePreloadPolyfill(url, bundleCode, sourceMapText, adjacentMapPath);
}

function isViteModulePreloadPolyfill(
  url: string,
  bundleCode: string,
  sourceMapText: string | undefined,
  adjacentMapPath: string | undefined,
): boolean {
  if (bundleCode.length > 16_384) return false;
  if (!bundleCode.includes("modulepreload")) return false;
  if (
    !bundleCode.includes("relList") &&
    !bundleCode.includes("vite:preloadError") &&
    !bundleCode.includes("__vitePreload")
  ) {
    return false;
  }

  const urlBase = (() => {
    const p = parseNetworkUrl(url);
    return p ? NodePath.posix.basename(p.pathname) : NodePath.posix.basename(url);
  })();
  const urlMatches = VITE_PRELOAD_POLYFILL_FILE_RE.test(urlBase);

  let mapRaw = sourceMapText;
  if (mapRaw === undefined && adjacentMapPath && NodeFS.existsSync(adjacentMapPath)) {
    try {
      mapRaw = NodeFS.readFileSync(adjacentMapPath, "utf-8");
    } catch {
      return false;
    }
  }
  const inlineUrl = mapRaw === undefined ? extractSourceMappingUrl(bundleCode) : undefined;
  if (mapRaw === undefined && inlineUrl?.startsWith("data:")) {
    const comma = inlineUrl.indexOf(",");
    if (comma !== -1) {
      try {
        const header = inlineUrl.slice(0, comma);
        const data = inlineUrl.slice(comma + 1);
        mapRaw = header.includes(";base64")
          ? Buffer.from(data, "base64").toString("utf-8")
          : decodeURIComponent(data);
      } catch {
        return false;
      }
    }
  }

  // Current Vite builds emit no .map and no sourceMappingURL for the built-in
  // modulepreload-polyfill chunk even when build.sourcemap is enabled.
  if (mapRaw === undefined) {
    return urlMatches && inlineUrl === undefined && adjacentMapPath === undefined;
  }

  let parsedMap: unknown;
  try {
    parsedMap = JSON.parse(mapRaw);
  } catch {
    return false;
  }
  if (!isRecord(parsedMap)) return false;
  const sources = parsedMap["sources"];
  if (!Array.isArray(sources) || sources.length !== 0) return false;

  const mapFile =
    typeof parsedMap["file"] === "string" ? NodePath.posix.basename(parsedMap["file"]) : "";
  return urlMatches || VITE_PRELOAD_POLYFILL_FILE_RE.test(mapFile);
}

export interface BrowserScriptResolutionResult {
  modules: string[];
  functions: string[];
  assets: string[];
  promotedAssets: string[];
  builtScriptModules: Record<string, string[]>;
  missingSourcemap: boolean;
  missingSourcemapUrls: string[];
  diagnostics: string[];
}

function isViteDevCssAsJsModule(bundleCode: string): boolean {
  return (
    bundleCode.includes("__vite__updateStyle") ||
    (bundleCode.includes("__vite__css") && bundleCode.includes("import.meta.hot"))
  );
}

function isAlreadyFlattenedDisjoint(fnEntries: readonly V8ExecutedFunctionEntry[]): boolean {
  let prevEnd = -1;
  for (const fn of fnEntries) {
    for (const r of fn.ranges) {
      if (r.count <= 0 || r.startOffset < 0 || r.endOffset <= r.startOffset) return false;
      if (r.startOffset < prevEnd) return false;
      prevEnd = r.endOffset;
    }
  }
  return prevEnd >= 0;
}

export interface BrowserScriptResolutionCache {
  diskRelByUrl: Map<string, string | null>;
  diskTextByRel: Map<string, string | null>;
  adjacentMapByAbs: Map<string, string | null>;
  existsFileByRel: Map<string, boolean>;
}

export function resolveBrowserScriptCoverage(options: {
  gitRoot: string;
  scopeRoot?: string | undefined;
  bucketScripts: Readonly<Record<string, V8ExecutedFunctionEntry[]>>;
  bucketSourcemaps: Readonly<Record<string, string>>;
  bucketScriptHashes?: Readonly<Record<string, string>> | undefined;
  scriptSources: Readonly<Record<string, CapturedScriptSource>>;
  scriptSourcesByHash?: Readonly<Record<string, CapturedScriptSource>> | undefined;
  resolver: SourceMapResolverPort;
  hasher: OxcAstHasher;
  metafileText?: string | undefined;
  moduleGraphText?: string | undefined;
  serverAssetPaths?: ReadonlySet<string> | undefined;
  serverDirReads?: ReadonlySet<string> | undefined;
  viteDevOrigins?: ReadonlySet<string> | undefined;
  cache?: BrowserScriptResolutionCache | undefined;
}): BrowserScriptResolutionResult {
  const absGit = NodePath.resolve(options.gitRoot);
  const cache = options.cache;
  const modules = new Set<string>();
  const functions = new Set<string>();
  const assets = new Set<string>();
  const promotedAssets = new Set<string>();
  const builtScriptModules: Record<string, string[]> = {};
  const missingSourcemapUrls = new Set<string>();
  const diagnostics: string[] = [];
  let missingSourcemap = false;
  const cssClosureResolver =
    options.resolver instanceof VlqSourceMapResolver
      ? options.resolver
      : new VlqSourceMapResolver(absGit, { hasher: options.hasher });
  const recordPromotedDiskAsset = (relOrAbs: string | undefined): void => {
    if (!relOrAbs) return;
    const rel = NodePath.isAbsolute(relOrAbs)
      ? NodePath.relative(absGit, relOrAbs).replaceAll("\\", "/")
      : relOrAbs.replaceAll("\\", "/");
    if (rel && !rel.startsWith("..") && !NodePath.isAbsolute(rel)) {
      promotedAssets.add(rel);
    }
  };
  const fileExistsOnDisk = (rel: string): boolean => {
    if (cache) {
      const hit = cache.existsFileByRel.get(rel);
      if (hit !== undefined) return hit;
    }
    const mAbs = NodePath.join(absGit, rel);
    const ok = NodeFS.existsSync(mAbs) && NodeFS.statSync(mAbs).isFile();
    cache?.existsFileByRel.set(rel, ok);
    return ok;
  };

  for (const [scriptKey, rawFnEntries] of Object.entries(options.bucketScripts)) {
    const url = stripScriptHashKey(scriptKey);
    const scriptHash =
      options.bucketScriptHashes?.[scriptKey] ?? extractScriptHashFromKey(scriptKey);
    const parsedNet = parseNetworkUrl(url);
    const isLocalFile = url.startsWith("file://");
    if (!isLocalFile && (!parsedNet || !isLoopbackHost(parsedNet.host))) {
      continue;
    }
    // Only consider Vite dev internal path exemptions on origins proven to be running
    // a Vite dev server (observed `/@vite/client` with Vite client markers), and NEVER
    // exempt a script whose source map resolves to repo source files.
    const isProvenViteInternal =
      parsedNet !== undefined &&
      options.viteDevOrigins?.has(parsedNet.origin) === true &&
      isViteDevInternalPath(parsedNet.pathname);

    const fnEntries = isAlreadyFlattenedDisjoint(rawFnEntries)
      ? rawFnEntries
      : flattenV8ExecutedRanges(rawFnEntries);
    const executedRanges: ExecutedRange[] = [];
    for (const fn of fnEntries) {
      for (const r of fn.ranges) {
        if (r.count > 0) {
          executedRanges.push({
            startOffset: r.startOffset,
            endOffset: r.endOffset,
            functionName: fn.functionName,
            ...(r.afterHole ? { skipGoverningSegment: true } : {}),
          });
        }
      }
    }

    const captured =
      (scriptHash !== undefined ? options.scriptSourcesByHash?.[scriptHash] : undefined) ??
      options.scriptSources[scriptKey] ??
      options.scriptSources[url];
    let diskRel: string | undefined;
    if (cache?.diskRelByUrl.has(url)) {
      diskRel = cache.diskRelByUrl.get(url) ?? undefined;
    } else {
      diskRel = resolveDiskCandidateForUrl(
        url,
        absGit,
        options.serverAssetPaths,
        options.scopeRoot,
        options.serverDirReads,
      );
      cache?.diskRelByUrl.set(url, diskRel ?? null);
    }
    const diskAbs = diskRel ? NodePath.join(absGit, diskRel) : undefined;
    let diskText: string | undefined;
    if (diskRel !== undefined && diskAbs !== undefined) {
      if (cache?.diskTextByRel.has(diskRel)) {
        diskText = cache.diskTextByRel.get(diskRel) ?? undefined;
      } else {
        diskText =
          NodeFS.existsSync(diskAbs) && NodeFS.statSync(diskAbs).isFile()
            ? NodeFS.readFileSync(diskAbs, "utf-8")
            : undefined;
        cache?.diskTextByRel.set(diskRel, diskText ?? null);
      }
    }
    const bundleCode = captured?.code ?? diskText;

    if (bundleCode === undefined) {
      if (isProvenViteInternal) continue;
      missingSourcemap = true;
      missingSourcemapUrls.add(url);
      diagnostics.push(`${url}: script source unavailable for attribution`);
      continue;
    }

    // 0. Vite dev server CSS-as-JS modules (`import "./alpha.css"` compiled to `__vite__updateStyle`):
    //    map directly to the tracked repo CSS file and its transitive `@import` closure.
    if (
      diskRel !== undefined &&
      diskText !== undefined &&
      !isBuildOutputRel(diskRel) &&
      /\.(?:css|scss|sass|less)$/i.test(diskRel) &&
      isViteDevCssAsJsModule(bundleCode)
    ) {
      const cssClosure = cssClosureResolver.collectStaticImportClosure([diskRel], diagnostics);
      for (const rel of cssClosure.modules) assets.add(rel);
      if (cssClosure.unresolvable) {
        missingSourcemap = true;
        missingSourcemapUrls.add(url);
      }
      continue;
    }

    const mapRef =
      captured?.sourceMapUrl ??
      options.bucketSourcemaps[scriptKey] ??
      options.bucketSourcemaps[url] ??
      extractSourceMappingUrl(bundleCode);
    let adjacentMapPath: string | undefined;
    if (diskAbs) {
      if (cache?.adjacentMapByAbs.has(diskAbs)) {
        adjacentMapPath = cache.adjacentMapByAbs.get(diskAbs) ?? undefined;
      } else {
        adjacentMapPath = NodeFS.existsSync(`${diskAbs}.map`) ? `${diskAbs}.map` : undefined;
        cache?.adjacentMapByAbs.set(diskAbs, adjacentMapPath ?? null);
      }
    }
    const hasExplicitMap =
      captured?.sourceMapText !== undefined ||
      mapRef !== undefined ||
      adjacentMapPath !== undefined;

    if (isProvenViteInternal && !hasExplicitMap) {
      continue;
    }

    // 1. Unbundled repo JS/TS source served verbatim (exact byte match, outside build output dirs,
    //    and no source map): attribute directly via OxcAstHasher UTF-16 spans.
    if (
      !hasExplicitMap &&
      diskRel !== undefined &&
      diskText !== undefined &&
      !isBuildOutputRel(diskRel) &&
      options.hasher.canHash(diskRel) &&
      sha256Hex(diskText) === sha256Hex(bundleCode)
    ) {
      modules.add(diskRel);
      recordPromotedDiskAsset(diskRel);
      for (const range of executedRanges) {
        const sym = options.hasher.resolveSymbolAtRange(
          diskText,
          range.startOffset,
          range.endOffset,
          diskRel,
          range.functionName,
        );
        if (sym !== "<module>") {
          functions.add(`${diskRel}::${sym}`);
        } else if (
          range.functionName &&
          range.functionName !== "<instance_members_initializer>" &&
          !range.functionName.startsWith("window.") &&
          !range.functionName.startsWith("globalThis.") &&
          !range.functionName.startsWith("self.")
        ) {
          functions.add(`${diskRel}::${UNMAPPED_SYMBOL}`);
        }
      }
      continue;
    }

    // 2. Bundled / transformed JS (or anything with a source map, esbuild metafile, or Vite moduleGraph):
    //    always resolve through SourceMapResolverPort and fail open on missingSourcemap.
    if (isBundlerSyntheticRuntimeChunk(url, bundleCode, captured?.sourceMapText, adjacentMapPath)) {
      recordPromotedDiskAsset(diskRel);
      recordPromotedDiskAsset(adjacentMapPath);
      continue;
    }
    const servedUrlPath = parsedNet ? parsedNet.pathname : undefined;
    const derivedMapPath =
      adjacentMapPath ??
      (captured?.sourceMapText !== undefined
        ? mapRef && !mapRef.startsWith("data:")
          ? diskRel !== undefined
            ? NodePath.posix.normalize(
                NodePath.posix.join(
                  NodePath.posix.dirname(diskRel),
                  mapRef.split(/[?#]/)[0] ?? mapRef,
                ),
              )
            : servedUrlPath !== undefined
              ? NodePath.posix
                  .resolve(NodePath.posix.dirname(servedUrlPath), mapRef.split(/[?#]/)[0] ?? mapRef)
                  .replace(/^\/+/, "")
              : undefined
          : diskRel !== undefined
            ? `${diskRel}.map`
            : undefined
        : undefined);
    const res = options.resolver.resolve({
      bundleCode,
      ...(diskRel !== undefined ? { bundlePath: diskRel, outputPath: diskRel } : {}),
      ...(captured?.sourceMapText !== undefined ? { sourceMapText: captured.sourceMapText } : {}),
      ...(derivedMapPath !== undefined ? { sourceMapPath: derivedMapPath } : {}),
      ...(options.metafileText !== undefined ? { metafileText: options.metafileText } : {}),
      ...(options.moduleGraphText !== undefined
        ? { moduleGraphText: options.moduleGraphText }
        : {}),
      ...(servedUrlPath !== undefined ? { servedUrl: servedUrlPath } : {}),
      servedSha256: sha256Hex(bundleCode),
      executedRanges,
    });

    // On a proven Vite dev server, internal Vite runtime / prebundled node_modules scripts
    // whose source maps reference ZERO existing repo files on disk (for example Vite's own
    // `/@vite/client` with synthetic source `"client"` or `/@fs/.../node_modules/vite/.../env.mjs`)
    // are safely exempt; if their source map points to ANY real repo source file on disk,
    // keep full repo attribution and fail-open rules.
    const existingRepoModules = res.modules.filter((m) => fileExistsOnDisk(m));
    if (isProvenViteInternal && existingRepoModules.length === 0) {
      continue;
    }

    let missingOnDisk = false;
    for (const m of res.modules) {
      if (fileExistsOnDisk(m)) {
        modules.add(m);
      } else {
        missingOnDisk = true;
        diagnostics.push(`${url}: resolved source map module ${m} does not exist on disk`);
      }
    }
    for (const f of res.functions) functions.add(f);
    for (const d of res.diagnostics) diagnostics.push(`${url}: ${d}`);
    if (res.missingSourcemap || missingOnDisk) {
      missingSourcemap = true;
      missingSourcemapUrls.add(url);
    } else {
      if (diskRel !== undefined && res.modules.length > 0) {
        const existing = builtScriptModules[diskRel] ?? [];
        builtScriptModules[diskRel] = [...new Set([...existing, ...res.modules])].sort();
      }
      recordPromotedDiskAsset(diskRel);
      recordPromotedDiskAsset(adjacentMapPath);
      recordPromotedDiskAsset(derivedMapPath);
    }
  }

  return {
    modules: [...modules].sort(),
    functions: [...functions].sort(),
    assets: [...assets].sort(),
    promotedAssets: [...promotedAssets].sort(),
    builtScriptModules,
    missingSourcemap,
    missingSourcemapUrls: [...missingSourcemapUrls].sort(),
    diagnostics,
  };
}

function findOptionalMetafileText(
  absScope: string,
  absGit: string,
  serverAssetPaths?: ReadonlySet<string>,
): string | undefined {
  const explicit = process.env["SFCI_METAFILE_PATH"];
  const candidates = [
    ...(explicit ? [NodePath.resolve(absScope, explicit)] : []),
    NodePath.join(absScope, "metafile.json"),
    NodePath.join(absScope, "dist/metafile.json"),
    NodePath.join(absGit, "metafile.json"),
    NodePath.join(absGit, "dist/metafile.json"),
  ];
  if (serverAssetPaths) {
    for (const rel of serverAssetPaths) {
      const buildRoot = findBuildRootRel(rel);
      if (buildRoot) {
        const cand = NodePath.join(absGit, buildRoot, "metafile.json");
        if (!candidates.includes(cand)) candidates.push(cand);
      }
    }
  }
  for (const c of candidates) {
    if (NodeFS.existsSync(c) && NodeFS.statSync(c).isFile()) {
      try {
        return NodeFS.readFileSync(c, "utf-8");
      } catch {
        // ignore unreadable
      }
    }
  }
  return undefined;
}

function findOptionalModuleGraphText(absScope: string, absGit: string): string | undefined {
  const explicit = process.env["SFCI_VITE_MODULE_GRAPH"];
  const candidates = [
    ...(explicit ? [NodePath.resolve(absScope, explicit)] : []),
    NodePath.join(absScope, ".vite/module-graph.json"),
    NodePath.join(absGit, ".vite/module-graph.json"),
  ];
  for (const c of candidates) {
    if (NodeFS.existsSync(c) && NodeFS.statSync(c).isFile()) {
      try {
        return NodeFS.readFileSync(c, "utf-8");
      } catch {
        // ignore unreadable
      }
    }
  }
  return undefined;
}

function parseUnskippableReason(raw: unknown): UnskippableReason | undefined {
  if (typeof raw !== "string") return undefined;
  for (const allowed of UNSKIPPABLE_REASONS) {
    if (allowed === raw) return allowed;
  }
  return undefined;
}

function parseSerializedBucket(bRaw: unknown): SerializedBrowserBucket | undefined {
  if (!isRecord(bRaw)) return undefined;
  const scripts: Record<string, V8ExecutedFunctionEntry[]> = {};
  if (isRecord(bRaw["compactScripts"])) {
    for (const [url, list] of Object.entries(bRaw["compactScripts"])) {
      if (!Array.isArray(list)) continue;
      const entries: V8ExecutedFunctionEntry[] = [];
      for (const item of list) {
        if (!Array.isArray(item) || typeof item[0] !== "string" || !Array.isArray(item[1])) {
          continue;
        }
        const ranges: V8ExecutedFunctionEntry["ranges"] = [];
        for (const r of item[1]) {
          if (Array.isArray(r) && typeof r[0] === "number" && typeof r[1] === "number") {
            ranges.push({
              startOffset: r[0],
              endOffset: r[1],
              count: 1,
              ...(r[2] === 1 ? { afterHole: true } : {}),
            });
          }
        }
        if (ranges.length > 0) entries.push({ functionName: item[0], ranges });
      }
      scripts[url] = entries;
    }
  } else if (isRecord(bRaw["scripts"])) {
    for (const [url, list] of Object.entries(bRaw["scripts"])) {
      if (!Array.isArray(list)) continue;
      const entries: V8ExecutedFunctionEntry[] = [];
      for (const e of list) {
        if (!isRecord(e) || !Array.isArray(e["ranges"])) continue;
        const ranges: V8ExecutedFunctionEntry["ranges"] = [];
        for (const r of e["ranges"]) {
          if (
            isRecord(r) &&
            typeof r["startOffset"] === "number" &&
            typeof r["endOffset"] === "number" &&
            typeof r["count"] === "number"
          ) {
            ranges.push({
              startOffset: r["startOffset"],
              endOffset: r["endOffset"],
              count: r["count"],
              ...(r["afterHole"] === true ? { afterHole: true } : {}),
            });
          }
        }
        entries.push({
          functionName: typeof e["functionName"] === "string" ? e["functionName"] : "",
          ranges,
        });
      }
      scripts[url] = entries;
    }
  }
  const scriptSourcemaps: Record<string, string> = {};
  if (isRecord(bRaw["scriptSourcemaps"])) {
    for (const [k, v] of Object.entries(bRaw["scriptSourcemaps"])) {
      if (typeof v === "string") scriptSourcemaps[k] = v;
    }
  }
  const scriptHashes: Record<string, string> = {};
  if (isRecord(bRaw["scriptHashes"])) {
    for (const [k, v] of Object.entries(bRaw["scriptHashes"])) {
      if (typeof v === "string" && v.length > 0) scriptHashes[k] = v;
    }
  }
  const strArr = (v: unknown): string[] =>
    Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  const reason = parseUnskippableReason(bRaw["unskippableReason"]);
  const nodeMods = strArr(bRaw["nodeModules"]);
  const webUrls = strArr(bRaw["webUrls"]);
  return {
    scripts,
    scriptSourcemaps,
    ...(Object.keys(scriptHashes).length > 0 ? { scriptHashes } : {}),
    ...(nodeMods.length > 0 ? { nodeModules: nodeMods } : {}),
    ...(webUrls.length > 0 ? { webUrls } : {}),
    assets: strArr(bRaw["assets"]),
    dirReads: strArr(bRaw["dirReads"]),
    envKeys: strArr(bRaw["envKeys"]),
    unskippable: bRaw["unskippable"] === true,
    ...(reason !== undefined ? { unskippableReason: reason } : {}),
    contextsUsed: strArr(bRaw["contextsUsed"]),
    contextMutated: strArr(bRaw["contextMutated"]),
    contextClosed: strArr(bRaw["contextClosed"]),
    storageStateAssets: strArr(bRaw["storageStateAssets"]),
  };
}

export function mergeSerializedBuckets(
  base: SerializedBrowserBucket,
  incoming: SerializedBrowserBucket,
): SerializedBrowserBucket {
  const scripts: Record<string, V8ExecutedFunctionEntry[]> = {};
  for (const [k, v] of Object.entries(base.scripts)) scripts[k] = [...v];
  for (const [k, v] of Object.entries(incoming.scripts)) {
    const existing = scripts[k];
    if (existing) existing.push(...v);
    else scripts[k] = [...v];
  }
  const scriptSourcemaps: Record<string, string> = {
    ...base.scriptSourcemaps,
    ...incoming.scriptSourcemaps,
  };
  const scriptHashes: Record<string, string> = {
    ...(base.scriptHashes ?? {}),
    ...(incoming.scriptHashes ?? {}),
  };
  const unionSort = (
    a: readonly string[] | undefined,
    b: readonly string[] | undefined,
  ): string[] => [...new Set([...(a ?? []), ...(b ?? [])])].sort();
  const nodeMods = unionSort(base.nodeModules, incoming.nodeModules);
  const webUrls = unionSort(base.webUrls, incoming.webUrls);
  const unskippable = base.unskippable || incoming.unskippable;
  const unskippableReason = base.unskippableReason ?? incoming.unskippableReason;
  return {
    scripts,
    scriptSourcemaps,
    ...(Object.keys(scriptHashes).length > 0 ? { scriptHashes } : {}),
    ...(nodeMods.length > 0 ? { nodeModules: nodeMods } : {}),
    ...(webUrls.length > 0 ? { webUrls } : {}),
    assets: unionSort(base.assets, incoming.assets),
    dirReads: unionSort(base.dirReads, incoming.dirReads),
    envKeys: unionSort(base.envKeys, incoming.envKeys),
    unskippable,
    ...(unskippableReason !== undefined ? { unskippableReason } : {}),
    contextsUsed: unionSort(base.contextsUsed, incoming.contextsUsed),
    contextMutated: unionSort(base.contextMutated, incoming.contextMutated),
    contextClosed: unionSort(base.contextClosed, incoming.contextClosed),
    storageStateAssets: unionSort(base.storageStateAssets, incoming.storageStateAssets),
  };
}

function parseShardFile(raw: unknown): PlaywrightWorkerShard | undefined {
  if (!isRecord(raw)) return undefined;
  const pid = typeof raw["pid"] === "number" ? raw["pid"] : 0;
  const role = raw["role"] === "main" || raw["role"] === "worker" ? raw["role"] : "worker";
  const workerId = typeof raw["workerId"] === "string" ? raw["workerId"] : String(pid);
  const tests: PlaywrightWorkerShard["tests"] = [];
  if (Array.isArray(raw["tests"])) {
    for (const item of raw["tests"]) {
      if (!isRecord(item)) continue;
      if (
        typeof item["token"] === "string" &&
        typeof item["id"] === "string" &&
        typeof item["file"] === "string" &&
        typeof item["name"] === "string"
      ) {
        tests.push({
          token: item["token"],
          id: item["id"],
          file: item["file"],
          name: item["name"],
          ...(typeof item["projectName"] === "string" ? { projectName: item["projectName"] } : {}),
          durationMs: typeof item["durationMs"] === "number" ? item["durationMs"] : 0,
          workerId: typeof item["workerId"] === "string" ? item["workerId"] : workerId,
          order: typeof item["order"] === "number" ? item["order"] : 0,
          startedAtMs: typeof item["startedAtMs"] === "number" ? item["startedAtMs"] : 0,
          endedAtMs: typeof item["endedAtMs"] === "number" ? item["endedAtMs"] : 0,
          ...(typeof item["status"] === "string" ? { status: item["status"] } : {}),
        });
      }
    }
  }
  const tokenMap: Record<string, TestTokenMeta> = {};
  if (isRecord(raw["tokenMap"])) {
    for (const [tok, entry] of Object.entries(raw["tokenMap"])) {
      if (!isRecord(entry) || typeof entry["testId"] !== "string") continue;
      tokenMap[tok] = {
        testId: entry["testId"],
        ...(typeof entry["workerId"] === "string" ? { workerId: entry["workerId"] } : {}),
        ...(typeof entry["order"] === "number" ? { order: entry["order"] } : {}),
        ...(typeof entry["startedAtMs"] === "number" ? { startedAtMs: entry["startedAtMs"] } : {}),
        ...(typeof entry["endedAtMs"] === "number" ? { endedAtMs: entry["endedAtMs"] } : {}),
      };
    }
  }
  const buckets: Record<string, SerializedBrowserBucket> = {};
  if (isRecord(raw["buckets"])) {
    for (const [tok, bRaw] of Object.entries(raw["buckets"])) {
      const parsedBucket = parseSerializedBucket(bRaw);
      if (parsedBucket) buckets[tok] = parsedBucket;
    }
  }
  const clientRequests: ClientRequestRecord[] = [];
  if (Array.isArray(raw["clientRequests"])) {
    for (const cr of raw["clientRequests"]) {
      if (
        isRecord(cr) &&
        typeof cr["testToken"] === "string" &&
        typeof cr["reqId"] === "string" &&
        typeof cr["host"] === "string" &&
        typeof cr["port"] === "number"
      ) {
        clientRequests.push({
          testToken: cr["testToken"],
          reqId: cr["reqId"],
          host: cr["host"],
          port: cr["port"],
          ...(typeof cr["finished"] === "boolean" ? { finished: cr["finished"] } : {}),
          ...(typeof cr["startedAtMs"] === "number" ? { startedAtMs: cr["startedAtMs"] } : {}),
          ...(typeof cr["endedAtMs"] === "number" ? { endedAtMs: cr["endedAtMs"] } : {}),
        });
      }
    }
  }
  const scriptSources: Record<string, CapturedScriptSource> = {};
  if (isRecord(raw["scriptSources"])) {
    for (const [url, src] of Object.entries(raw["scriptSources"])) {
      if (isRecord(src) && typeof src["code"] === "string") {
        scriptSources[url] = {
          code: src["code"],
          ...(typeof src["sourceMapUrl"] === "string" ? { sourceMapUrl: src["sourceMapUrl"] } : {}),
          ...(typeof src["sourceMapText"] === "string"
            ? { sourceMapText: src["sourceMapText"] }
            : {}),
        };
      }
    }
  }
  const scriptSourcesByHash: Record<string, CapturedScriptSource> = {};
  if (isRecord(raw["scriptSourcesByHash"])) {
    for (const [hash, src] of Object.entries(raw["scriptSourcesByHash"])) {
      if (isRecord(src) && typeof src["code"] === "string") {
        scriptSourcesByHash[hash] = {
          code: src["code"],
          ...(typeof src["sourceMapUrl"] === "string" ? { sourceMapUrl: src["sourceMapUrl"] } : {}),
          ...(typeof src["sourceMapText"] === "string"
            ? { sourceMapText: src["sourceMapText"] }
            : {}),
        };
      }
    }
  }
  const projectDependencies: Record<string, string[]> = {};
  if (isRecord(raw["projectDependencies"])) {
    for (const [k, v] of Object.entries(raw["projectDependencies"])) {
      if (Array.isArray(v)) {
        projectDependencies[k] = v.filter((x): x is string => typeof x === "string");
      }
    }
  }
  const projectStorageStates: Record<string, string[]> = {};
  if (isRecord(raw["projectStorageStates"])) {
    for (const [k, v] of Object.entries(raw["projectStorageStates"])) {
      if (Array.isArray(v)) {
        projectStorageStates[k] = v.filter((x): x is string => typeof x === "string");
      }
    }
  }

  const moduleImportGraph: Record<string, string[]> = {};
  if (isRecord(raw["moduleImportGraph"])) {
    for (const [k, v] of Object.entries(raw["moduleImportGraph"])) {
      if (Array.isArray(v)) {
        moduleImportGraph[k] = v.filter((x): x is string => typeof x === "string");
      }
    }
  }

  const viteDevOrigins = Array.isArray(raw["viteDevOrigins"])
    ? raw["viteDevOrigins"].filter((x): x is string => typeof x === "string")
    : [];

  return {
    pid,
    role,
    workerId,
    tests,
    tokenMap,
    buckets,
    clientRequests,
    scriptSources,
    ...(Object.keys(scriptSourcesByHash).length > 0 ? { scriptSourcesByHash } : {}),
    ...(Object.keys(moduleImportGraph).length > 0 ? { moduleImportGraph } : {}),
    ...(Object.keys(projectDependencies).length > 0 ? { projectDependencies } : {}),
    ...(Object.keys(projectStorageStates).length > 0 ? { projectStorageStates } : {}),
    ...(viteDevOrigins.length > 0 ? { viteDevOrigins } : {}),
    ...(typeof raw["globalSetup"] === "string" ? { globalSetup: raw["globalSetup"] } : {}),
  };
}

function collectTransitiveSetupProjects(
  projectName: string,
  depsMap: Readonly<Record<string, string[]>>,
): Set<string> {
  const result = new Set<string>();
  const queue = [...(depsMap[projectName] ?? [])];
  while (queue.length > 0) {
    const dep = queue.pop();
    if (!dep || result.has(dep)) continue;
    result.add(dep);
    for (const next of depsMap[dep] ?? []) {
      if (!result.has(next)) queue.push(next);
    }
  }
  return result;
}

// ---------------------------------------------------------------------------
// Recording & Running Playwright Suites
// ---------------------------------------------------------------------------

export interface RecordPlaywrightOptions {
  explicitConfig?: string | undefined;
  extraArgs?: readonly string[] | undefined;
  recordWorkers?: string | number | undefined;
  sourceMapResolver?: SourceMapResolverPort | undefined;
}

export async function recordPlaywrightGraph(
  scopeRoot: string,
  graphPath: string,
  options: RecordPlaywrightOptions = {},
): Promise<PlaywrightRecordResult> {
  const absScope = NodePath.resolve(scopeRoot);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(absScope) ?? absScope;
  const scopeRel = NodePath.relative(gitRoot, absScope).replaceAll("\\", "/") || ".";

  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-record-"));
  const collectorDir = NodePath.join(tmpDir, "spans");
  const shardDir = NodePath.join(tmpDir, "shards");
  const jsonReportPath = NodePath.join(tmpDir, "pw-report.json");
  NodeFS.mkdirSync(collectorDir, { recursive: true });
  NodeFS.mkdirSync(shardDir, { recursive: true });

  const pwPreloadUrl = NodeURL.pathToFileURL(PW_PRELOAD_SCRIPT).href;
  const serverPreloadUrl = NodeURL.pathToFileURL(NODE_SERVER_PRELOAD_SCRIPT).href;
  const pwCmd = resolvePlaywrightCommand(absScope);

  const extraArgs = stripReporterArgs(options.extraArgs ?? []);
  const recordWorkersRaw =
    options.recordWorkers !== undefined ? String(options.recordWorkers).trim() : "";
  const effectiveExtraArgs = recordWorkersRaw ? stripWorkersArgs(extraArgs) : extraArgs;

  const args = [...pwCmd.prefix, "test", "--reporter=line,json"];
  if (options.explicitConfig) {
    args.push("--config", NodePath.resolve(absScope, options.explicitConfig));
  }
  if (recordWorkersRaw) {
    args.push(`--workers=${recordWorkersRaw}`);
  }
  args.push(...effectiveExtraArgs);

  const nodeOptions = buildPreloadNodeOptions(process.env["NODE_OPTIONS"], pwPreloadUrl, [
    pwPreloadUrl,
    serverPreloadUrl,
  ]);

  const internalNonce = NodeCrypto.randomBytes(24).toString("hex");

  try {
    const proc = spawnSync(pwCmd.bin, args, {
      cwd: absScope,
      stdio: "inherit",
      env: {
        ...process.env,
        NODE_OPTIONS: nodeOptions,
        PLAYWRIGHT_JSON_OUTPUT_NAME: jsonReportPath,
        SFCI_PW_SHARD_DIR: shardDir,
        SFCI_PW_ROLE: "main",
        SFCI_TRACE_COLLECTOR_DIR: collectorDir,
        SFCI_NODE_SERVER_PRELOAD_URL: serverPreloadUrl,
        SFCI_INTERNAL_NONCE: internalNonce,
        SFCI_GIT_ROOT: gitRoot,
        SFCI_REPO_ROOT: absScope,
      },
    });

    let parsedReport: ParsedPlaywrightReport | undefined;
    if (NodeFS.existsSync(jsonReportPath)) {
      try {
        parsedReport = parsePlaywrightJsonReport(
          JSON.parse(NodeFS.readFileSync(jsonReportPath, "utf-8")),
          gitRoot,
          absScope,
        );
      } catch {
        parsedReport = undefined;
      }
    }

    if ((proc.status ?? 1) !== 0) {
      if (parsedReport && parsedReport.failedCount > 0) {
        throw new PlaywrightTestFailureError(
          `Playwright tests failed (${parsedReport.failedCount} failed of ${parsedReport.totalCount})`,
          proc.status ?? 1,
          parsedReport.totalCount,
          parsedReport.failedCount,
        );
      }
      throw new Error(`Playwright recording run exited with code ${proc.status ?? 1}`);
    }

    // Load all preload shards (final JSON summaries + incremental NDJSON per-test logs + deduped script sources)
    const shardsByKey = new Map<string, PlaywrightWorkerShard>();
    const dedupScriptSources: Record<string, CapturedScriptSource> = {};
    const dedupScriptSourcesByHash: Record<string, CapturedScriptSource> = {};
    for (const name of NodeFS.readdirSync(shardDir).sort()) {
      if (name.startsWith("script-") && name.endsWith(".json")) {
        try {
          const parsed: unknown = JSON.parse(
            NodeFS.readFileSync(NodePath.join(shardDir, name), "utf-8"),
          );
          if (
            isRecord(parsed) &&
            typeof parsed["url"] === "string" &&
            typeof parsed["code"] === "string"
          ) {
            const sourceMapUrl =
              typeof parsed["sourceMapUrl"] === "string" ? parsed["sourceMapUrl"] : undefined;
            const sourceMapText =
              typeof parsed["sourceMapText"] === "string" ? parsed["sourceMapText"] : undefined;
            const entry: CapturedScriptSource = {
              code: parsed["code"],
              ...(sourceMapUrl !== undefined ? { sourceMapUrl } : {}),
              ...(sourceMapText !== undefined ? { sourceMapText } : {}),
            };
            const contentHash =
              typeof parsed["hash"] === "string" && parsed["hash"].length > 0
                ? parsed["hash"]
                : computeScriptSourceHash(
                    parsed["url"],
                    parsed["code"],
                    sourceMapUrl,
                    sourceMapText,
                  );
            dedupScriptSourcesByHash[contentHash] = entry;
            if (!dedupScriptSources[parsed["url"]]) {
              dedupScriptSources[parsed["url"]] = entry;
            }
          }
        } catch {
          // ignore corrupt/partial script source file
        }
        continue;
      }
      if (name.startsWith("pw-") && name.endsWith(".json")) {
        try {
          const parsed = parseShardFile(
            JSON.parse(NodeFS.readFileSync(NodePath.join(shardDir, name), "utf-8")),
          );
          if (parsed) shardsByKey.set(`${parsed.role}-${parsed.pid}`, parsed);
        } catch {
          // corrupt shard handled below via missing-test fail-open
        }
      }
    }
    for (const name of NodeFS.readdirSync(shardDir).sort()) {
      if (!name.startsWith("pw-") || !name.endsWith(".ndjson")) continue;
      const lines = NodeFS.readFileSync(NodePath.join(shardDir, name), "utf-8")
        .split("\n")
        .filter((l) => l.length > 0);
      for (const line of lines) {
        try {
          const rec: unknown = JSON.parse(line);
          if (!isRecord(rec) || rec["kind"] !== "test") continue;
          const pid = typeof rec["pid"] === "number" ? rec["pid"] : 0;
          const role = rec["role"] === "main" || rec["role"] === "worker" ? rec["role"] : "worker";
          const workerId = typeof rec["workerId"] === "string" ? rec["workerId"] : String(pid);
          const key = `${role}-${pid}`;
          let shard = shardsByKey.get(key);
          if (!shard) {
            shard = {
              pid,
              role,
              workerId,
              tests: [],
              tokenMap: {},
              buckets: {},
              clientRequests: [],
              scriptSources: {},
            };
            shardsByKey.set(key, shard);
          }
          const tok = typeof rec["token"] === "string" ? rec["token"] : "";
          const meta = rec["meta"];
          if (
            isRecord(meta) &&
            typeof meta["token"] === "string" &&
            typeof meta["id"] === "string" &&
            typeof meta["file"] === "string" &&
            typeof meta["name"] === "string"
          ) {
            if (!shard.tests.some((t) => t.token === meta["token"])) {
              shard.tests.push({
                token: meta["token"],
                id: meta["id"],
                file: meta["file"],
                name: meta["name"],
                ...(typeof meta["projectName"] === "string"
                  ? { projectName: meta["projectName"] }
                  : {}),
                durationMs: typeof meta["durationMs"] === "number" ? meta["durationMs"] : 0,
                workerId: typeof meta["workerId"] === "string" ? meta["workerId"] : workerId,
                order: typeof meta["order"] === "number" ? meta["order"] : 0,
                startedAtMs: typeof meta["startedAtMs"] === "number" ? meta["startedAtMs"] : 0,
                endedAtMs: typeof meta["endedAtMs"] === "number" ? meta["endedAtMs"] : 0,
                ...(typeof meta["status"] === "string" ? { status: meta["status"] } : {}),
              });
            }
          }
          const tmeta = rec["tokenMeta"];
          if (tok && isRecord(tmeta) && typeof tmeta["testId"] === "string") {
            if (!shard.tokenMap[tok]) {
              shard.tokenMap[tok] = {
                testId: tmeta["testId"],
                ...(typeof tmeta["workerId"] === "string" ? { workerId: tmeta["workerId"] } : {}),
                ...(typeof tmeta["order"] === "number" ? { order: tmeta["order"] } : {}),
                ...(typeof tmeta["startedAtMs"] === "number"
                  ? { startedAtMs: tmeta["startedAtMs"] }
                  : {}),
                ...(typeof tmeta["endedAtMs"] === "number"
                  ? { endedAtMs: tmeta["endedAtMs"] }
                  : {}),
              };
            }
          }
          if (tok && rec["bucket"] !== undefined) {
            const parsedB = parseSerializedBucket(rec["bucket"]);
            if (parsedB) {
              const existingB = shard.buckets[tok];
              shard.buckets[tok] = existingB ? mergeSerializedBuckets(existingB, parsedB) : parsedB;
            }
          }
          if (Array.isArray(rec["clientRequests"])) {
            for (const cr of rec["clientRequests"]) {
              if (
                isRecord(cr) &&
                typeof cr["testToken"] === "string" &&
                typeof cr["reqId"] === "string" &&
                typeof cr["host"] === "string" &&
                typeof cr["port"] === "number"
              ) {
                if (
                  !shard.clientRequests.some(
                    (existing) =>
                      existing.reqId === cr["reqId"] && existing.testToken === cr["testToken"],
                  )
                ) {
                  shard.clientRequests.push({
                    testToken: cr["testToken"],
                    reqId: cr["reqId"],
                    host: cr["host"],
                    port: cr["port"],
                    ...(typeof cr["finished"] === "boolean" ? { finished: cr["finished"] } : {}),
                    ...(typeof cr["startedAtMs"] === "number"
                      ? { startedAtMs: cr["startedAtMs"] }
                      : {}),
                    ...(typeof cr["endedAtMs"] === "number" ? { endedAtMs: cr["endedAtMs"] } : {}),
                  });
                }
              }
            }
          }
        } catch {
          // corrupt ndjson line handled via missing-test fail-open
        }
      }
    }
    const shards: PlaywrightWorkerShard[] = [...shardsByKey.values()];

    // Load all Node server NDJSON spans via TraceCollectorPort
    const collection = new NdjsonTraceCollector().load(collectorDir);

    // Collect known server asset paths and directory reads for script URL resolution
    const serverAssetPaths = new Set<string>();
    const serverDirReads = new Set<string>();
    for (const sp of collection.spans) {
      if (
        sp.kind === "server_boot" ||
        sp.kind === "server_request" ||
        sp.kind === "background_frame"
      ) {
        for (const a of sp.assets ?? []) serverAssetPaths.add(a);
        for (const d of sp.dirReads ?? []) serverDirReads.add(d);
      }
    }

    // Merge shared metadata across JSON report and worker shards
    const projectDependencies: Record<string, string[]> = {
      ...(parsedReport?.configMeta.projectDependencies ?? {}),
    };
    const projectStorageStates: Record<string, string[]> = {
      ...(parsedReport?.configMeta.projectStorageStates ?? {}),
    };
    let globalSetupRel = parsedReport?.configMeta.globalSetup;

    const allScriptSources: Record<string, CapturedScriptSource> = { ...dedupScriptSources };
    const allScriptSourcesByHash: Record<string, CapturedScriptSource> = {
      ...dedupScriptSourcesByHash,
    };
    const allViteDevOrigins = new Set<string>();
    for (const [url, src] of Object.entries(dedupScriptSources)) {
      const parsedSrc = parseNetworkUrl(url);
      if (
        parsedSrc &&
        isLoopbackHost(parsedSrc.host) &&
        parsedSrc.pathname === "/@vite/client" &&
        isViteClientScriptCode(src.code)
      ) {
        allViteDevOrigins.add(parsedSrc.origin);
      }
    }
    const allClientRequests: ClientRequestRecord[] = [];
    const tokenMap: TokenMap = {};
    const initialTestsById = new Map<string, TestRecord>();
    const testProjectById = new Map<string, string>();
    const workerTestIds = new Map<string, string[]>();

    for (const shard of shards) {
      if (shard.globalSetup && !globalSetupRel) globalSetupRel = shard.globalSetup;
      for (const origin of shard.viteDevOrigins ?? []) allViteDevOrigins.add(origin);
      for (const [p, deps] of Object.entries(shard.projectDependencies ?? {})) {
        projectDependencies[p] = [...new Set([...(projectDependencies[p] ?? []), ...deps])];
      }
      for (const [p, states] of Object.entries(shard.projectStorageStates ?? {})) {
        projectStorageStates[p] = [...new Set([...(projectStorageStates[p] ?? []), ...states])];
      }
      for (const [url, src] of Object.entries(shard.scriptSources)) {
        if (!allScriptSources[url]) allScriptSources[url] = src;
        const parsedSrc = parseNetworkUrl(url);
        if (
          parsedSrc &&
          isLoopbackHost(parsedSrc.host) &&
          parsedSrc.pathname === "/@vite/client" &&
          isViteClientScriptCode(src.code)
        ) {
          allViteDevOrigins.add(parsedSrc.origin);
        }
      }
      for (const [hash, src] of Object.entries(shard.scriptSourcesByHash ?? {})) {
        if (!allScriptSourcesByHash[hash]) allScriptSourcesByHash[hash] = src;
      }
      allClientRequests.push(...shard.clientRequests);
      for (const [tok, meta] of Object.entries(shard.tokenMap)) {
        tokenMap[tok] = meta;
      }
      for (const tm of shard.tests) {
        // Soundness rule #3: never record a skipped test that did not execute as passing/covered.
        if (tm.status === "skipped") continue;
        if (parsedReport?.skippedIds.has(tm.id) && !parsedReport.executedIds.has(tm.id)) {
          continue;
        }
        if (tm.projectName) testProjectById.set(tm.id, tm.projectName);
        const wList = workerTestIds.get(shard.workerId) ?? [];
        wList.push(tm.id);
        workerTestIds.set(shard.workerId, wList);

        if (!initialTestsById.has(tm.id)) {
          initialTestsById.set(tm.id, {
            id: tm.id,
            file: tm.file,
            name: tm.name,
            durationMs: tm.durationMs,
            modules: [],
            functions: [],
            assets: [],
            envKeys: [],
            dirReads: [],
            unskippable: false,
          });
        }
      }
    }

    // Any executed test in the JSON report missing from preload shards fails open!
    if (parsedReport) {
      for (const dt of parsedReport.tests) {
        if (!parsedReport.executedIds.has(dt.id)) continue;
        if (!initialTestsById.has(dt.id)) {
          initialTestsById.set(dt.id, {
            id: dt.id,
            file: dt.file,
            name: dt.name,
            durationMs: 0,
            modules: [],
            functions: [],
            assets: [],
            envKeys: [],
            dirReads: [],
            unskippable: true,
            unskippableReason: "incomplete-server-trace",
          });
        }
        if (!testProjectById.has(dt.id)) {
          const projMatch = /::\[([^\]]+)\]::/.exec(dt.id);
          if (projMatch?.[1]) testProjectById.set(dt.id, projMatch[1]);
        }
      }
    }

    const oxcHasher = new OxcAstHasher(gitRoot);
    const vlqResolver =
      options.sourceMapResolver instanceof VlqSourceMapResolver
        ? options.sourceMapResolver
        : new VlqSourceMapResolver(gitRoot, { hasher: oxcHasher });
    const resolver = options.sourceMapResolver ?? vlqResolver;
    const metafileText = findOptionalMetafileText(absScope, gitRoot, serverAssetPaths);
    const moduleGraphText = findOptionalModuleGraphText(absScope, gitRoot);

    const browserSpans: TraceSpan[] = [];
    const missingSourcemapUrls = new Set<string>();
    const promotedAssetsByTestId = new Map<string, Set<string>>();
    const allPromotedBundleAssets = new Set<string>();
    const builtScriptToSourceMods = new Map<string, Set<string>>();

    const allTestIds = [...initialTestsById.keys()].sort();
    const testsByFileProject = new Map<string, string[]>();
    const testsByFile = new Map<string, string[]>();
    for (const tid of allTestIds) {
      const rec = initialTestsById.get(tid);
      if (!rec) continue;
      const proj = testProjectById.get(tid) ?? "";
      const key = `${rec.file}:${proj}`;
      const list = testsByFileProject.get(key) ?? [];
      list.push(tid);
      testsByFileProject.set(key, list);
      const fList = testsByFile.get(rec.file) ?? [];
      fList.push(tid);
      testsByFile.set(rec.file, fList);
    }

    // Merge runtime module import graphs collected across main + worker shards
    const mergedImportGraph = new Map<string, Set<string>>();
    for (const shard of shards) {
      for (const [parent, children] of Object.entries(shard.moduleImportGraph ?? {})) {
        let set = mergedImportGraph.get(parent);
        if (!set) {
          set = new Set();
          mergedImportGraph.set(parent, set);
        }
        for (const child of children) set.add(child);
      }
    }
    const walkRuntimeImports = (startRel: string): Set<string> => {
      const visited = new Set<string>();
      const queue = [startRel];
      while (queue.length > 0) {
        const cur = queue.pop();
        if (!cur || visited.has(cur)) continue;
        visited.add(cur);
        const children = mergedImportGraph.get(cur);
        if (!children) continue;
        for (const child of children) {
          if (!visited.has(child)) queue.push(child);
        }
      }
      visited.delete(startRel);
      return visited;
    };

    const resolutionCache: BrowserScriptResolutionCache = {
      diskRelByUrl: new Map(),
      diskTextByRel: new Map(),
      adjacentMapByAbs: new Map(),
      existsFileByRel: new Map(),
    };
    for (const shard of shards) {
      for (const [token, bucket] of Object.entries(shard.buckets)) {
        const resolved = resolveBrowserScriptCoverage({
          gitRoot,
          scopeRoot: absScope,
          bucketScripts: bucket.scripts,
          bucketSourcemaps: bucket.scriptSourcemaps,
          bucketScriptHashes: bucket.scriptHashes,
          scriptSources: allScriptSources,
          scriptSourcesByHash: allScriptSourcesByHash,
          resolver,
          hasher: oxcHasher,
          metafileText,
          moduleGraphText,
          serverAssetPaths,
          serverDirReads,
          viteDevOrigins: allViteDevOrigins,
          cache: resolutionCache,
        });
        for (const u of resolved.missingSourcemapUrls) missingSourcemapUrls.add(u);
        for (const pa of resolved.promotedAssets) allPromotedBundleAssets.add(pa);
        for (const [bRel, sMods] of Object.entries(resolved.builtScriptModules)) {
          let mSet = builtScriptToSourceMods.get(bRel);
          if (!mSet) {
            mSet = new Set();
            builtScriptToSourceMods.set(bRel, mSet);
          }
          for (const sm of sMods) mSet.add(sm);
        }

        // Resolve browser-observed loopback HTML/CSS URLs (covers Vite dev server serving
        // tracked HTML/CSS from RAM cache without hitting fs.readFile during the request).
        const webUrlAssets: string[] = [];
        let webUrlUnresolvable = false;
        for (const webUrl of bucket.webUrls ?? []) {
          const webRel = resolveDiskCandidateForUrl(
            webUrl,
            gitRoot,
            serverAssetPaths,
            absScope,
            serverDirReads,
          );
          if (!webRel) continue;
          webUrlAssets.push(webRel);
          if (!isBuildOutputRel(webRel) && /\.(?:css|scss|sass)$/i.test(webRel)) {
            const cssClosure = vlqResolver.collectStaticImportClosure([webRel], []);
            for (const dep of cssClosure.modules) webUrlAssets.push(dep);
            if (cssClosure.unresolvable) {
              webUrlUnresolvable = true;
              missingSourcemapUrls.add(webUrl);
            }
          }
        }

        const bucketNodeMods = bucket.nodeModules ?? [];
        const mods = [...new Set([...resolved.modules, ...bucketNodeMods])].sort();
        const funcs = [
          ...new Set([
            ...resolved.functions,
            ...bucketNodeMods.map((m) => `${m}::${UNMAPPED_SYMBOL}`),
          ]),
        ].sort();
        const assets = [...new Set([...bucket.assets, ...resolved.assets, ...webUrlAssets])].sort();
        const dirReads = [...new Set(bucket.dirReads)].sort();
        const envKeys = [...new Set(bucket.envKeys)].sort();
        const unskippable = bucket.unskippable || resolved.missingSourcemap || webUrlUnresolvable;
        const unskippableReason: UnskippableReason | undefined = unskippable
          ? (bucket.unskippableReason ??
            (resolved.missingSourcemap || webUrlUnresolvable ? "missing-sourcemap" : "unknown"))
          : undefined;

        const baseEdges: SpanEdges = {
          ...(mods.length > 0 ? { modules: mods } : {}),
          ...(funcs.length > 0 ? { functions: funcs } : {}),
          ...(assets.length > 0 ? { assets } : {}),
          ...(dirReads.length > 0 ? { dirReads } : {}),
          ...(envKeys.length > 0 ? { envKeys } : {}),
          ...(unskippable ? { unskippable: true } : {}),
          ...(unskippableReason !== undefined ? { unskippableReason } : {}),
        };

        if (token.startsWith("__suite_setup__:")) {
          const suffix = token.slice("__suite_setup__:".length);
          let dependentTestIds: string[] | undefined;
          if (suffix === "globalSetup") {
            dependentTestIds = undefined; // applies to all tests
          } else if (suffix.startsWith("worker-")) {
            const wId = suffix.slice("worker-".length);
            dependentTestIds = workerTestIds.get(wId) ?? [];
          } else if (suffix.startsWith("file:")) {
            const fpKey = suffix.slice("file:".length);
            if (fpKey.endsWith(":*")) {
              const fileOnly = fpKey.slice(0, -2);
              dependentTestIds = testsByFile.get(fileOnly) ?? [];
            } else {
              dependentTestIds = testsByFileProject.get(fpKey) ?? [];
            }
          }
          const hasAnyContent =
            mods.length > 0 ||
            funcs.length > 0 ||
            assets.length > 0 ||
            dirReads.length > 0 ||
            envKeys.length > 0 ||
            bucket.storageStateAssets.length > 0 ||
            unskippable ||
            allClientRequests.some((cr) => cr.testToken === token);
          if (hasAnyContent) {
            const setupSpan: SuiteSetupSpan = {
              ...baseEdges,
              kind: "suite_setup",
              setupId: token,
              ...(dependentTestIds !== undefined ? { dependentTestIds } : {}),
              ...(bucket.storageStateAssets.length > 0
                ? { storageStateAssets: [...bucket.storageStateAssets].sort() }
                : {}),
            };
            browserSpans.push(setupSpan);
          }
          continue;
        }

        const metaEntry = tokenMap[token];
        if (!metaEntry) continue;
        const metaObj: TestTokenMeta =
          typeof metaEntry === "string" ? { testId: metaEntry } : metaEntry;

        if (resolved.promotedAssets.length > 0) {
          let pSet = promotedAssetsByTestId.get(metaObj.testId);
          if (!pSet) {
            pSet = new Set();
            promotedAssetsByTestId.set(metaObj.testId, pSet);
          }
          for (const pa of resolved.promotedAssets) pSet.add(pa);
        }

        // Preserve primary browser/worker unskippable reasons (for example `unprofiled-target`
        // on Service Workers) on the initial TestRecord BEFORE mergeDistributedTraces processes
        // clientRequests so secondary `incomplete-server-trace` never masks the primary cause.
        if (unskippable) {
          const initRec = initialTestsById.get(metaObj.testId);
          if (initRec) {
            initRec.unskippable = true;
            if (initRec.unskippableReason === undefined && unskippableReason !== undefined) {
              initRec.unskippableReason = unskippableReason;
            }
          }
        }

        const ctxIds =
          bucket.contextsUsed.length > 0 ? [...bucket.contextsUsed].sort() : [`browser-${token}`];
        const mutatedSet = new Set(bucket.contextMutated);
        const closedSet = new Set(bucket.contextClosed);

        for (let i = 0; i < ctxIds.length; i++) {
          const cid = ctxIds[i] ?? `browser-${token}`;
          const closedAfter = closedSet.has(cid) || cid.startsWith("browser-");
          browserSpans.push({
            ...(i === 0 ? baseEdges : {}),
            kind: "browser_context",
            contextId: cid,
            testToken: token,
            ...(metaObj.workerId !== undefined ? { workerId: metaObj.workerId } : {}),
            ...(metaObj.order !== undefined ? { order: metaObj.order } : {}),
            ...(mutatedSet.has(cid) ? { mutatesState: true } : {}),
            closedAfter,
            ...(i === 0 && bucket.storageStateAssets.length > 0
              ? { storageStateAssets: [...bucket.storageStateAssets].sort() }
              : {}),
          });
        }
      }
    }

    // Add configured project-level storageState assets as SuiteSetupSpans for their projects
    for (const [projName, states] of Object.entries(projectStorageStates)) {
      if (states.length === 0) continue;
      const depIds = allTestIds.filter((id) => testProjectById.get(id) === projName);
      if (depIds.length === 0) continue;
      browserSpans.push({
        kind: "suite_setup",
        setupId: `__suite_setup__:storageState:${projName}`,
        dependentTestIds: depIds,
        storageStateAssets: [...new Set(states)].sort(),
      });
    }

    // Attach runtime spec-level module import closures (captured across main + worker
    // CJS require and ESM resolve hooks, including tsconfig path aliases) to each spec's tests.
    for (const [specFile, specTestIds] of testsByFile.entries()) {
      const runtimeDeps = walkRuntimeImports(specFile);
      if (runtimeDeps.size === 0) continue;
      const specMods: string[] = [];
      const specFuncs: string[] = [];
      const specAssets: string[] = [];
      for (const dep of [...runtimeDeps].sort()) {
        if (/\.[cm]?[jt]sx?$/i.test(dep)) {
          specMods.push(dep);
          specFuncs.push(`${dep}::${UNMAPPED_SYMBOL}`);
        } else {
          specAssets.push(dep);
        }
      }
      if (specMods.length > 0 || specAssets.length > 0) {
        browserSpans.push({
          kind: "suite_setup",
          setupId: `__suite_setup__:spec-imports:${specFile}`,
          dependentTestIds: specTestIds,
          ...(specMods.length > 0 ? { modules: specMods, functions: specFuncs } : {}),
          ...(specAssets.length > 0 ? { assets: specAssets } : {}),
        });
      }
    }

    const initialTests = [...initialTestsById.values()].sort((a, b) => a.id.localeCompare(b.id));
    absorbAdditionalSpansIntoCollection(collection, browserSpans);

    // Apply canonical collector-level incomplete/scrubbed taints before merging so they
    // propagate through DB and browser-context causal closure.
    applyTraceCollectionTaints(initialTests, collection, allClientRequests, tokenMap);

    // Pass 1: merge distributed server + browser + DB + context + globalSetup spans
    let mergedTests = mergeDistributedTraces(
      initialTests,
      collection.spans,
      allClientRequests,
      tokenMap,
    );

    // Pass 2: setup-project dependency closure (propagate every setup project's complete merged
    // server/DB/browser/storageState edges + setup spec files into dependent project tests).
    const setupProjectSpans: SuiteSetupSpan[] = [];
    const byProject = new Map<string, TestRecord[]>();
    for (const t of mergedTests) {
      const p = testProjectById.get(t.id) ?? "";
      const list = byProject.get(p) ?? [];
      list.push(t);
      byProject.set(p, list);
    }
    for (const [projName, projTests] of byProject.entries()) {
      const setupDeps = collectTransitiveSetupProjects(projName, projectDependencies);
      if (setupDeps.size === 0 || projTests.length === 0) continue;
      const depTestIds = projTests.map((t) => t.id);
      for (const setupProj of setupDeps) {
        const setupTests = byProject.get(setupProj) ?? [];
        if (setupTests.length === 0) continue;
        const mods = new Set<string>();
        const funcs = new Set<string>();
        const assets = new Set<string>();
        const envKeys = new Set<string>();
        const dirReads = new Set<string>();
        const dbReads = new Set<string>();
        const dbWrites = new Set<string>();
        const mutates = new Set<string>();
        let unskippable = false;
        let reason: UnskippableReason | undefined;
        for (const st of setupTests) {
          assets.add(st.file);
          for (const m of st.modules) mods.add(m);
          for (const f of st.functions) funcs.add(f);
          for (const a of st.assets) assets.add(a);
          for (const e of st.envKeys) envKeys.add(e);
          for (const d of st.dirReads) dirReads.add(d);
          for (const r of st.dbReads ?? []) dbReads.add(r);
          for (const w of st.dbWrites ?? []) dbWrites.add(w);
          for (const mu of st.mutates ?? []) mutates.add(mu);
          if (st.unskippable) {
            unskippable = true;
            if (reason === undefined) reason = st.unskippableReason ?? "unknown";
          }
        }
        setupProjectSpans.push({
          kind: "suite_setup",
          setupId: `__suite_setup__:project:${setupProj}->${projName}`,
          dependentTestIds: depTestIds,
          ...(mods.size > 0 ? { modules: [...mods].sort() } : {}),
          ...(funcs.size > 0 ? { functions: [...funcs].sort() } : {}),
          ...(assets.size > 0 ? { assets: [...assets].sort() } : {}),
          ...(envKeys.size > 0 ? { envKeys: [...envKeys].sort() } : {}),
          ...(dirReads.size > 0 ? { dirReads: [...dirReads].sort() } : {}),
          ...(dbReads.size > 0 ? { dbReads: [...dbReads].sort() } : {}),
          ...(dbWrites.size > 0 ? { dbWrites: [...dbWrites].sort() } : {}),
          ...(mutates.size > 0 ? { mutates: [...mutates].sort() } : {}),
          ...(unskippable ? { unskippable: true } : {}),
          ...(reason !== undefined ? { unskippableReason: reason } : {}),
        });
      }
    }
    if (setupProjectSpans.length > 0) {
      mergedTests = mergeDistributedTraces(mergedTests, setupProjectSpans, [], {});
    }

    // Resolve gitignored/untracked build-output web artifacts (dist/*.html, dist/assets/*.css,
    // dist/assets/*.js, dist/assets/*.map) back to verified tracked source files BEFORE stripping.
    // Never silently drop an unmapped built HTML or CSS artifact: fail open (`missing-sourcemap`).
    const trackedFiles = getGitTrackedFiles(gitRoot);
    interface TrackedHtmlInfo {
      scriptRels: Set<string>;
      cssRels: Set<string>;
      hasUnresolvable: boolean;
    }
    const trackedHtmlMeta = new Map<string, TrackedHtmlInfo>();
    const trackedHtmlList: string[] = [];
    if (trackedFiles) {
      for (const rel of trackedFiles) {
        if (/\.html?$/i.test(rel) && !isBuildOutputRel(rel) && !rel.includes("node_modules/")) {
          trackedHtmlList.push(rel);
        }
      }
    }
    const getTrackedHtmlInfo = (htmlRel: string): TrackedHtmlInfo => {
      const cached = trackedHtmlMeta.get(htmlRel);
      if (cached) return cached;
      const scriptRels = new Set<string>();
      const cssRels = new Set<string>();
      let hasUnresolvable = false;
      try {
        const full = NodePath.join(gitRoot, htmlRel);
        if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
          const refs = extractHtmlReferences(NodeFS.readFileSync(full, "utf-8"));
          if (refs.hasUnresolvableInlineScript) hasUnresolvable = true;
          for (const s of [...refs.scriptSrcs, ...refs.inlineModuleSpecs]) {
            const resolved = resolveRefFromHtmlFile(gitRoot, htmlRel, s, trackedFiles);
            if (resolved) scriptRels.add(resolved);
            else hasUnresolvable = true;
          }
          for (const c of refs.stylesheetHrefs) {
            const resolved = resolveRefFromHtmlFile(gitRoot, htmlRel, c, trackedFiles);
            if (resolved) {
              cssRels.add(resolved);
              if (/\.(?:css|scss|sass)$/i.test(resolved)) {
                const closure = vlqResolver.collectStaticImportClosure([resolved], []);
                for (const dep of closure.modules) cssRels.add(dep);
                if (closure.unresolvable) hasUnresolvable = true;
              }
            } else {
              hasUnresolvable = true;
            }
          }
        }
      } catch {
        hasUnresolvable = true;
      }
      const info: TrackedHtmlInfo = { scriptRels, cssRels, hasUnresolvable };
      trackedHtmlMeta.set(htmlRel, info);
      return info;
    };

    const manifestCache = new Map<string, ViteManifestEntry[] | null>();
    const getManifestForBuildRoot = (buildRootRel: string): ViteManifestEntry[] | undefined => {
      const cached = manifestCache.get(buildRootRel);
      if (cached !== undefined) return cached ?? undefined;
      const loaded = loadViteManifestEntries(gitRoot, buildRootRel);
      manifestCache.set(buildRootRel, loaded ?? null);
      return loaded;
    };

    const parsedMetafileOutputs: Record<string, unknown> | undefined = (() => {
      if (!metafileText) return undefined;
      try {
        const p: unknown = JSON.parse(metafileText);
        return isRecord(p) && isRecord(p["outputs"]) ? p["outputs"] : undefined;
      } catch {
        return undefined;
      }
    })();

    const resolveBuiltScriptSourceModules = (scriptRel: string): ReadonlySet<string> => {
      const known = builtScriptToSourceMods.get(scriptRel);
      if (known && known.size > 0) return known;
      const set = new Set<string>();
      const full = NodePath.join(gitRoot, scriptRel);
      if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        try {
          const code = NodeFS.readFileSync(full, "utf-8");
          const res = resolver.resolve({
            bundleCode: code,
            bundlePath: scriptRel,
            outputPath: scriptRel,
            ...(metafileText !== undefined ? { metafileText } : {}),
            servedSha256: sha256Hex(code),
          });
          if (!res.missingSourcemap) {
            for (const m of res.modules) set.add(m);
          }
        } catch {
          // ignore
        }
      }
      builtScriptToSourceMods.set(scriptRel, set);
      return set;
    };

    /**
     * Resolve ONLY the direct entry script(s) for a built JS output (never transitive
     * imported modules!). Checks manifest entry, esbuild metafile `entryPoint`, and
     * finally DAG roots of the static import graph across the script's source modules.
     */
    const resolveBuiltScriptDirectEntries = (
      scriptRel: string,
      buildRootRel: string,
    ): ReadonlySet<string> => {
      const entries = new Set<string>();
      const relInBuild = NodePath.posix
        .normalize(scriptRel.slice(buildRootRel.length + 1))
        .replace(/^\/+/, "");
      const manifest = getManifestForBuildRoot(buildRootRel);
      if (manifest) {
        for (const entry of manifest) {
          const normFile = NodePath.posix.normalize(entry.file).replace(/^\/+/, "");
          if (normFile !== relInBuild) continue;
          const entrySrc = entry.src ?? entry.key;
          const tracked = resolveManifestSourceToTracked(
            gitRoot,
            buildRootRel,
            entrySrc,
            trackedFiles,
          );
          if (tracked && /\.[cm]?[jt]sx?$/i.test(tracked)) entries.add(tracked);
        }
        if (entries.size > 0) return entries;
      }

      if (parsedMetafileOutputs) {
        for (const [outKey, outVal] of Object.entries(parsedMetafileOutputs)) {
          const normKey = NodePath.posix
            .normalize(outKey.replaceAll("\\", "/"))
            .replace(/^\.\//, "");
          if (normKey !== scriptRel || !isRecord(outVal)) continue;
          const ep = outVal["entryPoint"];
          if (typeof ep === "string" && ep.length > 0) {
            const normEp = NodePath.posix.normalize(ep.replaceAll("\\", "/")).replace(/^\.\//, "");
            if (trackedFiles === undefined || trackedFiles.has(normEp)) {
              entries.add(normEp);
            }
          }
        }
        if (entries.size > 0) return entries;
      }

      const sourceMods = [...resolveBuiltScriptSourceModules(scriptRel)].filter((m) =>
        /\.[cm]?[jt]sx?$/i.test(m),
      );
      if (sourceMods.length <= 1) {
        for (const m of sourceMods) entries.add(m);
        return entries;
      }
      // Compute direct entry roots: exclude any module that is statically imported by
      // another module in the same bundle so transitive imports are never treated as entries.
      const modSet = new Set(sourceMods);
      const importedByPeer = new Set<string>();
      for (const m of sourceMods) {
        const sub = vlqResolver.collectStaticImportClosure([m], []);
        for (const dep of sub.modules) {
          if (dep !== m && modSet.has(dep)) importedByPeer.add(dep);
        }
      }
      for (const m of sourceMods) {
        if (!importedByPeer.has(m)) entries.add(m);
      }
      return entries;
    };

    const builtHtmlSourcesCache = new Map<
      string,
      {
        trackedHtmls: string[];
        trackedCss: string[];
        linkedBuiltCss: string[];
        mapped: boolean;
      }
    >();
    const resolveBuiltHtmlSources = (
      htmlRel: string,
    ): {
      trackedHtmls: string[];
      trackedCss: string[];
      linkedBuiltCss: string[];
      mapped: boolean;
    } => {
      const cached = builtHtmlSourcesCache.get(htmlRel);
      if (cached) return cached;
      const result = resolveBuiltHtmlSourcesUncached(htmlRel);
      builtHtmlSourcesCache.set(htmlRel, result);
      return result;
    };
    const resolveBuiltHtmlSourcesUncached = (
      htmlRel: string,
    ): {
      trackedHtmls: string[];
      trackedCss: string[];
      linkedBuiltCss: string[];
      mapped: boolean;
    } => {
      const buildRootRel = findBuildRootRel(htmlRel, gitRoot);
      if (!buildRootRel) {
        return { trackedHtmls: [], trackedCss: [], linkedBuiltCss: [], mapped: false };
      }
      const relInBuild = NodePath.posix
        .normalize(htmlRel.slice(buildRootRel.length + 1))
        .replace(/^\/+/, "");
      const buildParentRel = NodePath.posix.dirname(buildRootRel);
      const parentPrefixedRel =
        buildParentRel && buildParentRel !== "."
          ? NodePath.posix.normalize(`${buildParentRel}/${relInBuild}`)
          : undefined;
      const htmlFull = NodePath.join(gitRoot, htmlRel);
      const htmlText =
        NodeFS.existsSync(htmlFull) && NodeFS.statSync(htmlFull).isFile()
          ? NodeFS.readFileSync(htmlFull, "utf-8")
          : "";
      const refs = htmlText
        ? extractHtmlReferences(htmlText)
        : {
            scriptSrcs: [],
            inlineModuleSpecs: [],
            hasUnresolvableInlineScript: false,
            stylesheetHrefs: [],
          };
      const linkedBuiltCss: string[] = [];
      for (const href of refs.stylesheetHrefs) {
        const cssRel = resolveRefInsideBuildDir(gitRoot, htmlRel, buildRootRel, href);
        if (cssRel && !linkedBuiltCss.includes(cssRel)) linkedBuiltCss.push(cssRel);
      }
      const linkedBuiltScripts: string[] = [];
      for (const src of refs.scriptSrcs) {
        const jsRel = resolveRefInsideBuildDir(gitRoot, htmlRel, buildRootRel, src);
        if (jsRel && !linkedBuiltScripts.includes(jsRel)) linkedBuiltScripts.push(jsRel);
      }

      const trackedHtmls = new Set<string>();
      const trackedCss = new Set<string>();

      // 1. Try .vite/manifest.json / manifest.json in the served build dir using EXACT
      //    normalized relative output paths (NEVER `.endsWith`, which conflates `index.html`
      //    with `admin/index.html`).
      const manifest = getManifestForBuildRoot(buildRootRel);
      if (manifest) {
        for (const entry of manifest) {
          const entrySrc = entry.src ?? entry.key;
          const normEntryFile = NodePath.posix.normalize(entry.file).replace(/^\/+/, "");
          const normEntrySrc = NodePath.posix.normalize(entrySrc).replace(/^\/+/, "");
          const matchesHtmlPath =
            normEntryFile === relInBuild ||
            normEntrySrc === relInBuild ||
            (parentPrefixedRel !== undefined && normEntrySrc === parentPrefixedRel);
          const matchesLinkedScript = linkedBuiltScripts.some((s) => {
            const sRelInBuild = NodePath.posix
              .normalize(s.slice(buildRootRel.length + 1))
              .replace(/^\/+/, "");
            return sRelInBuild === normEntryFile;
          });
          if ((matchesHtmlPath || matchesLinkedScript) && /\.html?$/i.test(entrySrc)) {
            const resolvedHtml = resolveManifestSourceToTracked(
              gitRoot,
              buildRootRel,
              entrySrc,
              trackedFiles,
            );
            if (resolvedHtml) trackedHtmls.add(resolvedHtml);
          }
        }
      }

      // 2. Without manifest.json (or for Vite `public/*.html` static copies omitted from
      //    `.vite/manifest.json`), match an exact byte-identical tracked static copy under
      //    `<buildParent>/public/<relInBuild>` or `public/<relInBuild>`.
      if (trackedHtmls.size === 0 && htmlText.length > 0) {
        const htmlHash = sha256Hex(htmlText);
        const publicCands = [
          ...(buildParentRel && buildParentRel !== "."
            ? [NodePath.posix.normalize(`${buildParentRel}/public/${relInBuild}`)]
            : []),
          NodePath.posix.normalize(`public/${relInBuild}`),
        ];
        for (const pubRel of publicCands) {
          if (trackedFiles !== undefined && !trackedFiles.has(pubRel)) continue;
          const pubAbs = NodePath.join(gitRoot, pubRel);
          if (!NodeFS.existsSync(pubAbs) || !NodeFS.statSync(pubAbs).isFile()) continue;
          try {
            if (sha256Hex(NodeFS.readFileSync(pubAbs, "utf-8")) === htmlHash) {
              trackedHtmls.add(pubRel);
              break;
            }
          } catch {
            // ignore unreadable candidate
          }
        }
      }

      // 3. Without manifest.json, match served built HTML's DIRECT entry scripts uniquely
      //    across ALL tracked HTML candidates (including inline `<script type="module">`).
      //    Never treat transitive imported modules as entry scripts; fail open on ambiguity.
      if (trackedHtmls.size === 0 && linkedBuiltScripts.length > 0 && trackedHtmlList.length > 0) {
        const directEntryModules = new Set<string>();
        for (const sRel of linkedBuiltScripts) {
          for (const mod of resolveBuiltScriptDirectEntries(sRel, buildRootRel)) {
            directEntryModules.add(mod);
          }
        }
        if (directEntryModules.size > 0) {
          const matchingTracked: string[] = [];
          for (const candHtml of trackedHtmlList) {
            const info = getTrackedHtmlInfo(candHtml);
            if (info.scriptRels.size === 0) continue;
            let hits = 0;
            for (const sRel of info.scriptRels) {
              if (directEntryModules.has(sRel)) hits += 1;
            }
            if (hits > 0 && hits === info.scriptRels.size) {
              matchingTracked.push(candHtml);
            }
          }
          if (matchingTracked.length === 1 && matchingTracked[0]) {
            const winnerInfo = getTrackedHtmlInfo(matchingTracked[0]);
            if (!winnerInfo.hasUnresolvable) {
              trackedHtmls.add(matchingTracked[0]);
            }
          }
        }
      }

      // Collect linked tracked CSS (and recursive @import/url()/composes/@use closure) +
      // JS-imported CSS for mapped HTML; fail open if any CSS/JS closure is unresolvable.
      let closureUnresolvable = false;
      for (const srcHtml of trackedHtmls) {
        const info = getTrackedHtmlInfo(srcHtml);
        if (info.hasUnresolvable) closureUnresolvable = true;
        for (const c of info.cssRels) trackedCss.add(c);
        if (info.scriptRels.size > 0) {
          const closure = vlqResolver.collectStaticImportClosure(info.scriptRels, []);
          if (closure.unresolvable) closureUnresolvable = true;
          for (const dep of closure.modules) {
            if (/\.(?:css|scss|sass)$/i.test(dep)) trackedCss.add(dep);
          }
        }
      }

      return {
        trackedHtmls: [...trackedHtmls].sort(),
        trackedCss: [...trackedCss].sort(),
        linkedBuiltCss,
        mapped: trackedHtmls.size > 0 && !closureUnresolvable,
      };
    };

    const builtCssSourcesCache = new Map<string, { trackedCss: string[]; mapped: boolean }>();
    const resolveBuiltCssSources = (cssRel: string): { trackedCss: string[]; mapped: boolean } => {
      const cached = builtCssSourcesCache.get(cssRel);
      if (cached) return cached;
      const result = resolveBuiltCssSourcesUncached(cssRel);
      builtCssSourcesCache.set(cssRel, result);
      return result;
    };
    const resolveBuiltCssSourcesUncached = (
      cssRel: string,
    ): { trackedCss: string[]; mapped: boolean } => {
      const buildRootRel = findBuildRootRel(cssRel, gitRoot);
      if (!buildRootRel) return { trackedCss: [], mapped: false };
      const relInBuild = NodePath.posix
        .normalize(cssRel.slice(buildRootRel.length + 1))
        .replace(/^\/+/, "");
      const cssFull = NodePath.join(gitRoot, cssRel);
      const foundCss = new Set<string>();
      let closureUnresolvable = false;

      const addTrackedCssWithImports = (rel: string): void => {
        if (trackedFiles !== undefined && !trackedFiles.has(rel)) {
          closureUnresolvable = true;
          return;
        }
        foundCss.add(rel);
        if (/\.(?:css|scss|sass)$/i.test(rel)) {
          const closure = vlqResolver.collectStaticImportClosure([rel], []);
          if (closure.unresolvable) closureUnresolvable = true;
          for (const dep of closure.modules) {
            if (trackedFiles === undefined || trackedFiles.has(dep)) foundCss.add(dep);
          }
        }
      };

      // 1. Verified CSS sourcemap (inline or adjacent .css.map)
      if (NodeFS.existsSync(cssFull) && NodeFS.statSync(cssFull).isFile()) {
        try {
          const cssText = NodeFS.readFileSync(cssFull, "utf-8");
          const hasMap =
            extractSourceMappingUrl(cssText) !== undefined || NodeFS.existsSync(`${cssFull}.map`);
          if (hasMap) {
            const res = vlqResolver.resolve({
              bundleCode: cssText,
              bundlePath: cssRel,
              ...(NodeFS.existsSync(`${cssFull}.map`) ? { sourceMapPath: `${cssFull}.map` } : {}),
            });
            if (!res.missingSourcemap && res.modules.length > 0) {
              for (const m of res.modules) addTrackedCssWithImports(m);
            } else {
              closureUnresolvable = true;
            }
          }
        } catch {
          // ignore
        }
      }

      // 2. Exact .vite/manifest.json / manifest.json entry accounting for THIS specific CSS output
      if (foundCss.size === 0 && !closureUnresolvable) {
        const manifest = getManifestForBuildRoot(buildRootRel);
        if (manifest) {
          for (const entry of manifest) {
            const entrySrc = entry.src ?? entry.key;
            const normEntryFile = NodePath.posix.normalize(entry.file).replace(/^\/+/, "");
            const normEntryCss = entry.css.map((c) =>
              NodePath.posix.normalize(c).replace(/^\/+/, ""),
            );
            if (normEntryFile === relInBuild) {
              const tracked = resolveManifestSourceToTracked(
                gitRoot,
                buildRootRel,
                entrySrc,
                trackedFiles,
              );
              if (tracked) addTrackedCssWithImports(tracked);
            } else if (normEntryCss.includes(relInBuild)) {
              const tracked = resolveManifestSourceToTracked(
                gitRoot,
                buildRootRel,
                entrySrc,
                trackedFiles,
              );
              if (!tracked) {
                // Code-split Vite shared chunks (e.g. `_ContentEditable-HASH.js`) have no
                // single tracked `src` in manifest.json; resolve CSS sources through the
                // chunk's own verified sourcemap + static import closure.
                const chunkRel = NodePath.posix.normalize(`${buildRootRel}/${normEntryFile}`);
                const chunkMods = resolveBuiltScriptSourceModules(chunkRel);
                if (chunkMods.size > 0) {
                  const closure = vlqResolver.collectStaticImportClosure(chunkMods, []);
                  if (closure.unresolvable) closureUnresolvable = true;
                  for (const dep of closure.modules) {
                    if (/\.(?:css|scss|sass)$/i.test(dep)) addTrackedCssWithImports(dep);
                  }
                }
                continue;
              }
              if (/\.html?$/i.test(tracked)) {
                const info = getTrackedHtmlInfo(tracked);
                if (info.hasUnresolvable) closureUnresolvable = true;
                for (const c of info.cssRels) addTrackedCssWithImports(c);
                if (info.scriptRels.size > 0) {
                  const closure = vlqResolver.collectStaticImportClosure(info.scriptRels, []);
                  if (closure.unresolvable) closureUnresolvable = true;
                  for (const dep of closure.modules) {
                    if (/\.(?:css|scss|sass)$/i.test(dep)) addTrackedCssWithImports(dep);
                  }
                }
              } else if (/\.[cm]?[jt]sx?$/i.test(tracked)) {
                const closure = vlqResolver.collectStaticImportClosure([tracked], []);
                if (closure.unresolvable) closureUnresolvable = true;
                for (const dep of closure.modules) {
                  if (/\.(?:css|scss|sass)$/i.test(dep)) addTrackedCssWithImports(dep);
                }
              } else if (/\.(?:css|scss|sass)$/i.test(tracked)) {
                addTrackedCssWithImports(tracked);
              }
            }
          }
        }
      }

      // 3. Byte-bound esbuild metafile CSS output mapping
      if (
        foundCss.size === 0 &&
        !closureUnresolvable &&
        metafileText !== undefined &&
        NodeFS.existsSync(cssFull)
      ) {
        try {
          const cssText = NodeFS.readFileSync(cssFull, "utf-8");
          const res = vlqResolver.resolve({
            bundleCode: cssText,
            bundlePath: cssRel,
            outputPath: cssRel,
            metafileText,
            servedSha256: sha256Hex(cssText),
          });
          if (!res.missingSourcemap && res.modules.length > 0) {
            for (const m of res.modules) addTrackedCssWithImports(m);
          } else {
            closureUnresolvable = true;
          }
        } catch {
          // ignore
        }
      }

      // NEVER discharge an unmapped built CSS file merely because the test knows about
      // some unrelated tracked CSS or linked HTML; only verified `.css.map`, byte-bound
      // metafile, or exact manifest entry with `unresolvable === false` may replace it.
      return {
        trackedCss: [...foundCss].sort(),
        mapped: foundCss.size > 0 && !closureUnresolvable,
      };
    };

    for (const t of mergedTests) {
      const testPromoted = promotedAssetsByTestId.get(t.id) ?? new Set<string>();
      const keptAssets = new Set<string>();
      const untrackedBuildHtmls: string[] = [];
      const untrackedBuildCss: string[] = [];
      const untrackedBuildJsMaps: string[] = [];

      for (const a of t.assets) {
        if (testPromoted.has(a)) continue;
        if (isBuildOutputRel(a) && (trackedFiles === undefined || !trackedFiles.has(a))) {
          if (/\.html?$/i.test(a)) {
            untrackedBuildHtmls.push(a);
          } else if (/\.css$/i.test(a)) {
            untrackedBuildCss.push(a);
          } else if (/\.(?:map|[cm]?js)$/i.test(a)) {
            untrackedBuildJsMaps.push(a);
          } else {
            keptAssets.add(a);
          }
        } else {
          keptAssets.add(a);
        }
      }

      for (const jsOrMap of untrackedBuildJsMaps) {
        if (!NodeFS.existsSync(NodePath.join(gitRoot, jsOrMap))) {
          keptAssets.add(jsOrMap);
          continue;
        }
        const isPromoted =
          allPromotedBundleAssets.has(jsOrMap) ||
          (jsOrMap.endsWith(".map") && allPromotedBundleAssets.has(jsOrMap.slice(0, -4)));
        if (!isPromoted) {
          t.unskippable = true;
          if (t.unskippableReason === undefined) t.unskippableReason = "missing-sourcemap";
        }
      }

      for (const builtHtml of untrackedBuildHtmls) {
        if (!NodeFS.existsSync(NodePath.join(gitRoot, builtHtml))) {
          // Negative ENOENT probe inside a build dir (for example Vite preview / sirv
          // probing `dist/<spa-route>.html` before falling back to `dist/index.html`).
          keptAssets.add(builtHtml);
          continue;
        }
        const res = resolveBuiltHtmlSources(builtHtml);
        if (res.mapped) {
          for (const h of res.trackedHtmls) keptAssets.add(h);
          for (const c of res.trackedCss) keptAssets.add(c);
        } else {
          // Unmapped built HTML inside gitignored/untracked build dir -> fail open!
          t.unskippable = true;
          if (t.unskippableReason === undefined) t.unskippableReason = "missing-sourcemap";
        }
      }

      for (const builtCss of untrackedBuildCss) {
        if (!NodeFS.existsSync(NodePath.join(gitRoot, builtCss))) {
          keptAssets.add(builtCss);
          continue;
        }
        const res = resolveBuiltCssSources(builtCss);
        if (res.mapped) {
          for (const c of res.trackedCss) keptAssets.add(c);
        } else {
          // Unmapped built CSS inside gitignored/untracked build dir -> fail open!
          t.unskippable = true;
          if (t.unskippableReason === undefined) t.unskippableReason = "missing-sourcemap";
        }
      }

      t.assets = [...keptAssets].sort();
    }

    // Hash all referenced source files, assets, dirs, test files, env keys, and global files
    const refSources = new Set<string>();
    const refAssets = new Set<string>();
    const refDirs = new Set<string>();
    const refEnv = new Set<string>();
    const refTestFiles = new Set<string>();

    const ephemeralDirCache = new Map<string, boolean>();
    const isEphemeralDir = (relDir: string): boolean => {
      const cached = ephemeralDirCache.get(relDir);
      if (cached !== undefined) return cached;
      const val = isEphemeralOutputDir(gitRoot, relDir, trackedFiles);
      ephemeralDirCache.set(relDir, val);
      return val;
    };

    for (const t of mergedTests) {
      t.dirReads = t.dirReads.filter((d) => !isEphemeralDir(d));
      refTestFiles.add(t.file);
      for (const m of t.modules) refSources.add(m);
      for (const a of t.assets) refAssets.add(a);
      for (const d of t.dirReads) refDirs.add(d);
      for (const e of t.envKeys) refEnv.add(e);
    }

    const fileHashes: DependencyGraph["fileHashes"] = {};
    const movedToAssets = new Set<string>();
    for (const rel of [...refSources].sort()) {
      const full = NodePath.join(gitRoot, rel);
      if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        if (oxcHasher.canHash(rel)) {
          fileHashes[rel] = await oxcHasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
        } else {
          refAssets.add(rel);
          movedToAssets.add(rel);
        }
      }
    }

    for (const t of mergedTests) {
      const cleanMods: string[] = [];
      const extraAssets = new Set(t.assets);
      let droppedUnresolvableModule = false;
      for (const m of t.modules) {
        if (Object.hasOwn(fileHashes, m)) cleanMods.push(m);
        else if (movedToAssets.has(m)) extraAssets.add(m);
        else droppedUnresolvableModule = true;
      }
      t.modules = cleanMods;
      t.assets = [...extraAssets].sort();
      const cleanFuncs: string[] = [];
      for (const fnKey of t.functions) {
        const sep = fnKey.indexOf("::");
        const fileRel = sep === -1 ? fnKey : fnKey.slice(0, sep);
        if (Object.hasOwn(fileHashes, fileRel)) cleanFuncs.push(fnKey);
        else if (!movedToAssets.has(fileRel)) droppedUnresolvableModule = true;
      }
      t.functions = cleanFuncs;
      // Soundness rule #1: never silently drop a non-existent source-map/runtime module
      // while leaving the test skippable.
      if (droppedUnresolvableModule) {
        t.unskippable = true;
        if (t.unskippableReason === undefined) {
          t.unskippableReason = "missing-sourcemap";
        }
      }
    }

    const assetHashes: Record<string, string> = {};
    for (const rel of [...refAssets].sort()) {
      assetHashes[rel] = hashRawFile(NodePath.join(gitRoot, rel));
    }
    const dirHashes: Record<string, string> = {};
    for (const rel of [...refDirs].sort()) {
      dirHashes[rel] = hashDirListing(NodePath.join(gitRoot, rel), gitRoot, trackedFiles);
    }
    const testFileHashes: Record<string, string> = {};
    for (const rel of [...refTestFiles].sort()) {
      testFileHashes[rel] = hashRawFile(NodePath.join(gitRoot, rel));
    }

    const envHmacKey = process.env["SFCI_HMAC_KEY"] || generateEnvHmacKey();
    const envSnapshot: Record<string, string | null> = {};
    for (const k of [...refEnv].sort()) {
      envSnapshot[k] = hmacEnvValue(envHmacKey, resolveEnvValueForHmac(k));
    }
    const keyFingerprint = refEnv.size > 0 ? hmacKeyFingerprint(envHmacKey) : "";

    const globalHashes: Record<string, string> = {
      ...collectGlobalFileHashes(gitRoot, absScope, PLAYWRIGHT_GLOBAL_FILES),
      "config:playwright": computePlaywrightConfigFingerprint(absScope, options.explicitConfig),
      ...(extraArgs.length > 0 ? { "config:playwright-args": extraArgs.join(" ").trim() } : {}),
      "runtime:node": process.version,
      "runtime:os": process.platform,
      "runtime:arch": process.arch,
    };

    const resolvedConfigAbs = findPlaywrightConfig(absScope, options.explicitConfig);
    const closureSeeds: string[] = [];
    if (resolvedConfigAbs) {
      const cfgRel = NodePath.relative(gitRoot, resolvedConfigAbs).replaceAll("\\", "/");
      if (cfgRel && !cfgRel.startsWith("..")) closureSeeds.push(cfgRel);
    }
    if (globalSetupRel && !globalSetupRel.startsWith("..")) {
      closureSeeds.push(globalSetupRel);
    }
    for (const base of [absScope, gitRoot]) {
      for (const name of [
        "vite.config.ts",
        "vite.config.mts",
        "vite.config.js",
        "vite.config.mjs",
      ]) {
        const absCfg = NodePath.join(base, name);
        if (NodeFS.existsSync(absCfg) && NodeFS.statSync(absCfg).isFile()) {
          const cfgRel = NodePath.relative(gitRoot, absCfg).replaceAll("\\", "/");
          if (cfgRel && !cfgRel.startsWith("..") && !closureSeeds.includes(cfgRel)) {
            closureSeeds.push(cfgRel);
          }
        }
      }
    }
    for (const seedRel of closureSeeds) {
      const deps = new Set([
        ...computeStaticImportClosure(gitRoot, seedRel),
        ...walkRuntimeImports(seedRel),
      ]);
      for (const depRel of deps) {
        globalHashes[depRel] = hashRawFile(NodePath.join(gitRoot, depRel));
      }
    }

    const graph: DependencyGraph = {
      version: 3,
      language: "playwright",
      baseCommit: vcs.getHeadCommit(gitRoot) ?? "NO_GIT_HEAD",
      hmacKeyFingerprint: keyFingerprint,
      meta: {
        scope: scopeRel,
        os: process.platform,
        arch: process.arch,
        runtimeVersion: `node-${process.version}`,
        adapterVersion: "0.7.0",
        e2eMode: true,
      },
      globalHashes,
      envSnapshot,
      dirHashes,
      fileHashes,
      assetHashes,
      testFileHashes,
      tests: mergedTests,
    };

    new JsonGraphStore().save(NodePath.resolve(graphPath), graph);
    return { graph, missingSourcemapUrls: [...missingSourcemapUrls].sort() };
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Escape and anchor a repo/scope-relative POSIX file path so Playwright's regex
 * positional file filter matches bracketed/parenthesised filenames (e.g.
 * `tests/ids/[slug].spec.ts`, `tests/(group)/a.spec.ts`) literally.
 */
export function escapePlaywrightFileArg(scopeRelPosix: string): string {
  const escaped = scopeRelPosix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return `(?:^|[\\\\/])${escaped}$`;
}

/**
 * Execute whole selected Playwright test files (never `-g` regexes) and parse
 * Playwright's JSON reporter output to enforce the `executedCount > 0` and
 * selected-file coverage invariants.
 */
export function runPlaywrightFiles(
  scopeRoot: string,
  gitRoot: string,
  files?: readonly string[],
  explicitConfig?: string,
  extraArgs: readonly string[] = [],
): PlaywrightRunResult {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const pwCmd = resolvePlaywrightCommand(absScope);
  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-pw-run-"));
  const jsonOut = NodePath.join(tmpDir, "report.json");

  try {
    const cleanedExtra = stripReporterArgs(extraArgs);
    const args = [...pwCmd.prefix, "test", "--reporter=line,json"];
    if (explicitConfig) {
      args.push("--config", NodePath.resolve(absScope, explicitConfig));
    }
    if (files && files.length > 0) {
      const scopeFilePatterns = files.map((f) => {
        const scopeRel = NodePath.relative(absScope, NodePath.join(absGit, f)).replaceAll(
          "\\",
          "/",
        );
        return escapePlaywrightFileArg(scopeRel);
      });
      // Place selected file filters before forwarded flags so variadic `--project p1 p2`
      // never consumes a selected file pattern as a project name.
      args.push(...scopeFilePatterns);
      // Forward flag arguments alongside explicit test files, preserving variadic `--project` values.
      for (let i = 0; i < cleanedExtra.length; i++) {
        const a = cleanedExtra[i] ?? "";
        if (a === "--") break;
        if (!a.startsWith("-")) continue;
        args.push(a);
        if (a.includes("=") || PW_BOOL_FLAGS.has(a)) continue;
        if (a === "--project") {
          while (i + 1 < cleanedExtra.length && !(cleanedExtra[i + 1] ?? "").startsWith("-")) {
            args.push(cleanedExtra[i + 1] ?? "");
            i += 1;
          }
          continue;
        }
        if (i + 1 < cleanedExtra.length && !(cleanedExtra[i + 1] ?? "").startsWith("-")) {
          args.push(cleanedExtra[i + 1] ?? "");
          i += 1;
        }
      }
    } else {
      args.push(...cleanedExtra);
    }

    const proc = spawnSync(pwCmd.bin, args, {
      cwd: absScope,
      stdio: "inherit",
      env: {
        ...process.env,
        PLAYWRIGHT_JSON_OUTPUT_NAME: jsonOut,
      },
    });

    if (NodeFS.existsSync(jsonOut)) {
      const exportPath = process.env["SFCI_PLAYWRIGHT_JSON_OUT"];
      if (exportPath) {
        NodeFS.mkdirSync(NodePath.dirname(exportPath), { recursive: true });
        NodeFS.copyFileSync(jsonOut, exportPath);
      }
      try {
        const parsed = parsePlaywrightJsonReport(
          JSON.parse(NodeFS.readFileSync(jsonOut, "utf-8")),
          absGit,
          absScope,
        );
        return {
          exitCode: proc.status ?? 1,
          executedCount: parsed.executedCount,
          passedCount: parsed.passedCount,
          failedCount: parsed.failedCount,
          skippedCount: parsed.skippedCount,
          totalCount: parsed.totalCount,
          reportedFiles: parsed.reportedFiles,
          executedFiles: parsed.executedFiles,
          failures: parsed.failures,
        };
      } catch {
        // fall through to zero-count result
      }
    }

    return {
      exitCode: proc.status ?? 1,
      executedCount: 0,
      passedCount: 0,
      failedCount: 0,
      skippedCount: 0,
      totalCount: 0,
      reportedFiles: [],
      executedFiles: [],
      failures: [],
    };
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// GitHub Step Summary Diagnostics (unskippableReason Breakdown + Fix Hints)
// ---------------------------------------------------------------------------

const REASON_FIX_HINTS: Record<UnskippableReason, string> = {
  "missing-sourcemap":
    "Enable sourcemaps and manifest in your bundler (Vite: `build: { sourcemap: true, manifest: true }`, esbuild: `sourcemap: true` or `metafile: true`, webpack: `devtool: 'source-map'`, Next.js: `productionBrowserSourceMaps: true`).",
  "external-socket": "Stub or mock non-loopback network calls so tests only contact local servers.",
  "secret-env":
    "Synthesize test credentials inside a tracked test/fixture file or opt in via `hmac-tracked-env-keys` with a >= 32-byte `hmac-key`.",
  "non-chromium":
    "V8 precise coverage is only available on Chromium; Firefox and WebKit projects stay fail-open.",
  "unprofiled-target":
    "Service Workers or unattached browser targets cannot be V8-profiled and stay fail-open.",
  "incomplete-server-trace":
    "Ensure local servers finish cleanly and handle `HEAD /__sfci_flush` before shutdown.",
  "uninstrumented-server":
    "Run local Node servers under `webServer` or with `NODE_OPTIONS` preserved so sfci server preload attaches.",
  "unattributed-request": "Avoid mutating server requests without `X-SFCI-Test-Id` propagation.",
  "background-worker":
    "Avoid post-boot background timers/workers mutating shared state outside request handlers.",
  "unhooked-db":
    "Use a supported DB driver (`node:sqlite`, `better-sqlite3`, `pg`, `postgres`, `mysql2`) for per-table DB attribution.",
  subprocess: "Avoid spawning untracked subprocesses inside tests when possible.",
  "full-env":
    "Read individual `process.env.KEY` properties instead of enumerating all of `process.env`.",
  pinned: "Test was explicitly pinned unskippable.",
  "redacted-secret": "A trace payload contained a secret-like value and was scrubbed fail-open.",
  unknown: "Test triggered a generic fail-open boundary.",
};

export function formatUnskippableSummaryLines(
  tests: readonly TestRecord[],
  missingSourcemapUrls: readonly string[] = [],
): string[] {
  const counts = new Map<UnskippableReason, number>();
  let totalUnskippable = 0;
  for (const t of tests) {
    if (!t.unskippable) continue;
    totalUnskippable += 1;
    const reason: UnskippableReason = t.unskippableReason ?? "unknown";
    counts.set(reason, (counts.get(reason) ?? 0) + 1);
  }
  if (totalUnskippable === 0) return [];

  const sorted = [...counts.entries()].sort((a, b) =>
    b[1] !== a[1] ? b[1] - a[1] : a[0].localeCompare(b[0]),
  );

  const lines: string[] = [
    "",
    `### Unskippable Test Breakdown (${totalUnskippable} of ${tests.length})`,
    "",
    "| Reason | Tests | Fix Hint |",
    "| --- | ---: | --- |",
  ];
  for (const [reason, count] of sorted) {
    lines.push(`| \`${reason}\` | ${count} | ${REASON_FIX_HINTS[reason]} |`);
  }
  if (counts.has("missing-sourcemap") && missingSourcemapUrls.length > 0) {
    const sample = missingSourcemapUrls
      .slice(0, 5)
      .map((u) => `\`${u}\``)
      .join(", ");
    lines.push("", `Unmapped browser scripts: ${sample}`);
  }
  return lines;
}
