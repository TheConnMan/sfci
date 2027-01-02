#!/usr/bin/env node
/**
 * GitHub Action entry point for sfci.
 *
 * Designed for 100% drop-in execution on stock cold GitHub Actions runners (ubuntu-latest)
 * with standard actions/cache. Gates cache saves strictly on default-branch push events,
 * fails open on missing/corrupt/stale caches, enforces executed-count invariants, supports
 * optional canary audits across all languages, and writes a clear GitHub Step Summary.
 */
import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { CompositeResultCache } from "./adapters/cache/composite-result-cache.ts";
import { HttpResultCache } from "./adapters/cache/http-result-cache.ts";
import {
  filterPlanWithResultCache,
  findStructurallyChangedTestFiles,
  storeTracedPassingResults,
  type WorkspaceClosureOptions,
} from "./adapters/cache/result-cache-runtime.ts";
import { SqliteResultCache } from "./adapters/cache/sqlite-result-cache.ts";
import { PythonAstHasher } from "./adapters/python/py-hasher-port.ts";
import {
  discoverRustTests,
  loadCargoWorkspace,
  parseRustTestId,
  RustTestFailureError,
  type RustWorkspaceInfo,
  reconcileRustTests,
  recordRustGraph,
  recordRustIncremental,
  runCargoWorkspaceForAudit,
  runSelectedRustTargets,
} from "./adapters/rust/cargo-runner.ts";
import {
  buildWorkspaceSnapshot,
  CompositeAstHasher,
  validateGraphProvenance,
} from "./adapters/shared/runtime.ts";
import { JsonGraphStore } from "./adapters/store/json-store.ts";
import {
  discoverNodeTestFiles,
  NodeTestFailureError,
  reconcileNodeTests,
  recordNodeTestGraph,
  recordNodeTestIncremental,
  runSelectedNodeTestItems,
  runSelectedNodeTests,
} from "./adapters/ts/node-test-runner.ts";
import {
  formatUnskippableSummaryLines,
  hasPlaywrightConfig,
  PlaywrightTestFailureError,
  reconcilePlaywrightTests,
  recordPlaywrightGraph,
  runPlaywrightFiles,
} from "./adapters/ts/playwright-runner.ts";
import {
  reconcileVitestTests,
  recordVitestGraph,
  recordVitestIncremental,
  runVitestFiles,
  runVitestSelectedTests,
  VitestTestFailureError,
} from "./adapters/ts/vitest-runner.ts";
import { GitVcsAdapter } from "./adapters/vcs/git-vcs.ts";
import { selectAffectedTests } from "./domain/selector.ts";
import type {
  DependencyGraph,
  DiscoveredTest,
  ResultCachePort,
  SelectionPlan,
  SelectionReason,
} from "./domain/types.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const PY_ADAPTER_DIR = NodePath.join(THIS_DIR, "adapters/python");

type Lang = "python" | "vitest" | "node-test" | "playwright" | "rust";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateGraphPath(scopeRoot: string, gitRoot: string, graphRel: string): string {
  const realScope = NodeFS.realpathSync(scopeRoot);
  const realGit = NodeFS.realpathSync(gitRoot);
  const graphAbs = NodePath.resolve(scopeRoot, graphRel);

  const checkBounds = (targetAbs: string, baseScope: string, baseGit: string): void => {
    const relToScope = NodePath.relative(baseScope, targetAbs);
    const relToGit = NodePath.relative(baseGit, targetAbs);
    const firstGitSegment = relToGit.split(NodePath.sep)[0];
    if (
      !relToScope ||
      relToScope === "." ||
      relToScope.startsWith("..") ||
      NodePath.isAbsolute(relToScope) ||
      !relToGit ||
      relToGit === "." ||
      relToGit.startsWith("..") ||
      NodePath.isAbsolute(relToGit) ||
      NodePath.dirname(targetAbs) === baseScope ||
      NodePath.dirname(targetAbs) === baseGit ||
      firstGitSegment === ".git"
    ) {
      throw new Error(
        `Invalid graph-path "${graphRel}": must resolve to a file inside a dedicated subdirectory of scope (not '.', repo root, outside workspace, or .git)`,
      );
    }
  };

  checkBounds(graphAbs, scopeRoot, gitRoot);

  // Walk every segment from scopeRoot down to graphAbs and reject symlinks
  const relSegments = NodePath.relative(scopeRoot, graphAbs).split(NodePath.sep).filter(Boolean);
  let cur = scopeRoot;
  let deepestExisting = scopeRoot;
  let remainingIdx = 0;
  for (let i = 0; i < relSegments.length; i++) {
    const seg = relSegments[i] ?? "";
    cur = NodePath.join(cur, seg);
    let lst: NodeFS.Stats | undefined;
    try {
      lst = NodeFS.lstatSync(cur);
    } catch {
      lst = undefined;
    }
    if (lst) {
      if (lst.isSymbolicLink()) {
        throw new Error(
          `Invalid graph-path "${graphRel}": symlink segment "${seg}" is not allowed`,
        );
      }
      deepestExisting = cur;
      remainingIdx = i + 1;
    } else {
      break;
    }
  }

  const realDeepest = NodeFS.realpathSync(deepestExisting);
  const realGraphAbs = NodePath.join(realDeepest, ...relSegments.slice(remainingIdx));
  checkBounds(realGraphAbs, realScope, realGit);

  try {
    if (NodeFS.lstatSync(graphAbs).isDirectory()) {
      throw new Error(`Invalid graph-path "${graphRel}": resolves to a directory`);
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes("resolves to a directory")) throw err;
  }
  return graphAbs;
}

const DETECT_SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".sfci",
  ".venv",
  "venv",
  "__pycache__",
  ".pytest_cache",
  "dist",
  "build",
  "coverage",
  "target",
]);

const PY_TEST_FILE_RE = /^(?:test_.*|.*_test)\.py$/i;
const JS_TEST_FILE_RE = /(?:\.(?:test|spec)|[-_]test|^test[-_].*)\.[cm]?[jt]sx?$/i;

function scanTestLanguages(scopeRoot: string): { hasPy: boolean; hasJs: boolean } {
  let hasPy = false;
  let hasJs = false;
  const walk = (dir: string, depth: number) => {
    if (depth > 8 || (hasPy && hasJs) || !NodeFS.existsSync(dir)) return;
    let entries: NodeFS.Dirent[];
    try {
      entries = NodeFS.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (DETECT_SKIP_DIRS.has(ent.name)) continue;
      const full = NodePath.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full, depth + 1);
      } else {
        if (!hasPy && PY_TEST_FILE_RE.test(ent.name)) hasPy = true;
        if (!hasJs && JS_TEST_FILE_RE.test(ent.name)) hasJs = true;
      }
      if (hasPy && hasJs) return;
    }
  };
  walk(scopeRoot, 0);
  return { hasPy, hasJs };
}

function hasExplicitVitestConfig(scopeRoot: string): boolean {
  for (const cfg of [
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.js",
    "vitest.config.mjs",
  ]) {
    if (NodeFS.existsSync(NodePath.join(scopeRoot, cfg))) return true;
  }
  return false;
}

function preferVitestForJs(scopeRoot: string): boolean {
  if (hasExplicitVitestConfig(scopeRoot)) return true;
  const pkgPath = NodePath.join(scopeRoot, "package.json");
  if (!NodeFS.existsSync(pkgPath)) return false;
  try {
    const parsed: unknown = JSON.parse(NodeFS.readFileSync(pkgPath, "utf-8"));
    if (!isRecord(parsed)) return false;
    const scripts = isRecord(parsed["scripts"]) ? parsed["scripts"] : undefined;
    const testScript = typeof scripts?.["test"] === "string" ? scripts["test"] : "";
    if (testScript.includes("node --test")) return false;
    if (testScript.includes("vitest")) return true;
    const deps = isRecord(parsed["dependencies"]) ? parsed["dependencies"] : {};
    const devDeps = isRecord(parsed["devDependencies"]) ? parsed["devDependencies"] : {};
    return Object.hasOwn(deps, "vitest") || Object.hasOwn(devDeps, "vitest");
  } catch {
    return false;
  }
}

function detectLanguage(scopeRoot: string, requested: string): Lang {
  const norm = requested.toLowerCase();
  if (norm === "python" || norm === "pytest") return "python";
  if (norm === "vitest") return "vitest";
  if (norm === "playwright" || norm === "pw") return "playwright";
  if (norm === "node" || norm === "node-test") return "node-test";
  if (norm === "rust" || norm === "cargo" || norm === "nextest" || norm === "cargo-nextest") {
    return "rust";
  }
  if (norm === "ts" || norm === "js") {
    if (hasPlaywrightConfig(scopeRoot) && !hasExplicitVitestConfig(scopeRoot)) {
      return "playwright";
    }
    return preferVitestForJs(scopeRoot) ? "vitest" : "node-test";
  }

  const hasCargo = NodeFS.existsSync(NodePath.join(scopeRoot, "Cargo.toml"));
  const hasPwConfig = hasPlaywrightConfig(scopeRoot);
  const hasVitestCfg = hasExplicitVitestConfig(scopeRoot);
  const { hasPy, hasJs } = scanTestLanguages(scopeRoot);
  if (hasCargo && (hasPy || hasJs || hasPwConfig)) {
    throw new Error(
      `Ambiguous language: auto in ${scopeRoot} (found Cargo.toml alongside Python or JS/TS test files). Set language explicitly to rust, python, vitest, playwright, or node-test.`,
    );
  }
  if (hasPy && (hasJs || hasPwConfig)) {
    throw new Error(
      `Ambiguous language: auto in ${scopeRoot} (found both Python and JS/TS test files). Set language explicitly to python, vitest, playwright, or node-test.`,
    );
  }
  if (hasPwConfig && hasVitestCfg) {
    throw new Error(
      `Ambiguous language: auto in ${scopeRoot} (found both playwright.config and vitest.config). Set language explicitly to playwright or vitest.`,
    );
  }
  if (hasCargo) return "rust";
  if (hasPwConfig) return "playwright";
  if (hasPy) return "python";
  if (hasJs) return preferVitestForJs(scopeRoot) ? "vitest" : "node-test";

  const hasPyConfig =
    NodeFS.existsSync(NodePath.join(scopeRoot, "pyproject.toml")) ||
    NodeFS.existsSync(NodePath.join(scopeRoot, "pytest.ini")) ||
    NodeFS.existsSync(NodePath.join(scopeRoot, "requirements.txt"));
  const hasJsConfig = NodeFS.existsSync(NodePath.join(scopeRoot, "package.json"));

  if (hasPyConfig && hasJsConfig) {
    throw new Error(
      `Ambiguous language: auto in ${scopeRoot} (found both Python and Node config files with no test files). Set language explicitly.`,
    );
  }
  if (hasJsConfig) return preferVitestForJs(scopeRoot) ? "vitest" : "node-test";
  if (hasPyConfig) return "python";
  throw new Error(
    `Could not detect test language in ${scopeRoot}. Set language explicitly to rust, python, vitest, playwright, or node-test.`,
  );
}

function resolveMode(requested: string): "record" | "select" | "audit" {
  const norm = requested.toLowerCase();
  if (norm === "record") return "record";
  if (norm === "select" || norm === "run") return "select";
  if (norm === "audit") return "audit";
  const eventName = process.env["GITHUB_EVENT_NAME"] ?? "";
  if (eventName === "pull_request" || eventName === "pull_request_target") {
    return "select";
  }
  if (eventName === "merge_group") {
    return "audit";
  }
  return "record";
}

function getDefaultBranch(): string {
  const eventPath = process.env["GITHUB_EVENT_PATH"];
  if (eventPath && NodeFS.existsSync(eventPath)) {
    try {
      const parsed: unknown = JSON.parse(NodeFS.readFileSync(eventPath, "utf-8"));
      if (isRecord(parsed) && isRecord(parsed["repository"])) {
        const def = parsed["repository"]["default_branch"];
        if (typeof def === "string" && def.length > 0) return def;
      }
    } catch {
      // ignore malformed event payload
    }
  }
  return process.env["SFCI_DEFAULT_BRANCH"] || "main";
}

/**
 * Strictly gate cache saving on push events to the repository's default branch.
 * Never save caches on PR runs or feature-branch pushes, even in explicit record mode.
 */
function isDefaultBranchPush(): boolean {
  const eventName = process.env["GITHUB_EVENT_NAME"] ?? "";
  const ref = process.env["GITHUB_REF"] ?? "";
  if (eventName !== "push") return false;
  const defaultBranch = getDefaultBranch();
  return ref === `refs/heads/${defaultBranch}`;
}

function resolvePythonBin(scopeRoot: string, gitRoot: string): string {
  const explicit = process.env["SFCI_INPUT_PYTHON_BIN"];
  if (explicit) return explicit;
  const candidates = [
    NodePath.join(scopeRoot, ".venv/bin/python"),
    NodePath.join(gitRoot, ".venv/bin/python"),
    NodePath.join(scopeRoot, "venv/bin/python"),
    NodePath.join(gitRoot, "venv/bin/python"),
  ];
  for (const c of candidates) {
    if (NodeFS.existsSync(c)) return c;
  }
  return "python3";
}

function setOutput(key: string, value: string): void {
  const outPath = process.env["GITHUB_OUTPUT"];
  if (outPath) {
    NodeFS.appendFileSync(outPath, `${key}=${value}\n`, "utf-8");
  }
}

function writeSummary(lines: string[]): void {
  const summaryPath = process.env["GITHUB_STEP_SUMMARY"];
  const body = `${lines.join("\n")}\n`;
  if (summaryPath) {
    NodeFS.appendFileSync(summaryPath, body, "utf-8");
  }
  process.stdout.write(body);
}

function applyCanaryAudit(
  plan: SelectionPlan,
  allTests: DiscoveredTest[],
  canaryRate: number,
): SelectionPlan {
  if (plan.runAll || canaryRate <= 0) return plan;
  const selectedIds = new Set(plan.selected.map((s) => s.testId));
  const skipped = allTests.filter((t) => !selectedIds.has(t.id));
  if (skipped.length === 0) return plan;
  const canaryCount = Math.min(skipped.length, Math.max(1, Math.ceil(skipped.length * canaryRate)));
  const pool = [...skipped];
  const added: SelectionReason[] = [];
  for (let i = 0; i < canaryCount; i++) {
    const idx = Math.floor(Math.random() * pool.length);
    const pick = pool.splice(idx, 1)[0];
    if (!pick) break;
    added.push({
      testId: pick.id,
      file: pick.file,
      name: pick.name,
      why: `canary audit (${Math.round(canaryRate * 100)}%)`,
    });
  }
  const nextSelected = [...plan.selected, ...added];
  return {
    ...plan,
    selected: nextSelected,
    skippedCount: Math.max(0, plan.totalCount - nextSelected.length),
  };
}

interface PythonStats {
  totalTests: number;
  selectedTests: number;
  skippedTests: number;
  executedCount: number;
  skippedRuntimeCount: number;
  runAll: boolean;
  runAllReason?: string | undefined;
}

function readPythonStats(statsPath: string): PythonStats | undefined {
  if (!NodeFS.existsSync(statsPath)) return undefined;
  try {
    const raw: unknown = JSON.parse(NodeFS.readFileSync(statsPath, "utf-8"));
    if (!isRecord(raw)) return undefined;
    const totalTests = typeof raw["totalTests"] === "number" ? raw["totalTests"] : 0;
    const selectedTests = typeof raw["selectedTests"] === "number" ? raw["selectedTests"] : 0;
    const skippedTests = typeof raw["skippedTests"] === "number" ? raw["skippedTests"] : 0;
    const executedCount = typeof raw["executedCount"] === "number" ? raw["executedCount"] : 0;
    const skippedRuntimeCount =
      typeof raw["skippedRuntimeCount"] === "number" ? raw["skippedRuntimeCount"] : 0;
    const runAll = typeof raw["runAll"] === "boolean" ? raw["runAll"] : false;
    const runAllReason = typeof raw["runAllReason"] === "string" ? raw["runAllReason"] : undefined;
    return {
      totalTests,
      selectedTests,
      skippedTests,
      executedCount,
      skippedRuntimeCount,
      runAll,
      runAllReason,
    };
  } catch {
    return undefined;
  }
}

/**
 * Shell-style quote-preserving argument splitter (shlex-equivalent) so
 * pytest-args like `-k "not slow"` are forwarded cleanly.
 */
function parseExtraArgs(raw: string | undefined): string[] {
  if (!raw?.trim()) return [];
  const args: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;
  let tokenStarted = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i] ?? "";
    if (quote !== null) {
      if (ch === quote) {
        quote = null;
      } else if (quote === '"' && ch === "\\" && i + 1 < raw.length) {
        i++;
        current += raw[i] ?? "";
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      tokenStarted = true;
    } else if (ch === "\\" && i + 1 < raw.length) {
      i++;
      current += raw[i] ?? "";
      tokenStarted = true;
    } else if (/\s/.test(ch)) {
      if (tokenStarted) {
        args.push(current);
        current = "";
        tokenStarted = false;
      }
    } else {
      current += ch;
      tokenStarted = true;
    }
  }
  if (tokenStarted) args.push(current);
  return args;
}

function isPythonMonitoringSupported(pythonBin: string): boolean {
  const probe = spawnSync(
    pythonBin,
    ["-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"],
    { stdio: "ignore", timeout: 5000 },
  );
  return probe.status === 0;
}

function isStraceUsable(): boolean {
  if (process.platform !== "linux" || process.env["SFCI_DISABLE_STRACE"] === "1") return false;
  const probe = spawnSync("strace", ["-e", "trace=none", "--", "true"], {
    stdio: "ignore",
    timeout: 5000,
  });
  return probe.status === 0;
}

function isStraceSeccompUsable(): boolean {
  if (process.platform !== "linux" || process.env["SFCI_DISABLE_STRACE"] === "1") return false;
  const probe = spawnSync("strace", ["-f", "--seccomp-bpf", "-e", "trace=none", "--", "true"], {
    stdio: "ignore",
    timeout: 5000,
  });
  return probe.status === 0;
}

// Keep in sync with SYSCALL_SPEC in strace_tracer.py (asserted by action-entry.test.ts).
const STRACE_SYSCALL_SPEC =
  "openat,open,stat,lstat,newfstatat,statx,readlink,readlinkat,getdents,getdents64,chdir,fchdir,connect,sendto,recvfrom,execve,fork,vfork,clone,clone3,bind,getsockname,accept,accept4,sendmsg,sendmmsg,?access,?faccessat,?faccessat2,?openat2,?creat,?execveat,?mkdir,?mkdirat,?symlink,?symlinkat,?link,?linkat,?rename,?renameat,?renameat2,?io_uring_setup";

function pythonAdapterEnv(
  pythonBin: string,
  scopeRoot: string,
  gitRoot: string,
): Record<string, string | undefined> {
  return {
    ...process.env,
    PYTHONDONTWRITEBYTECODE: "1",
    SFCI_GIT_ROOT: gitRoot,
    SFCI_SCOPE_ROOT: scopeRoot,
    SFCI_INPUT_PYTHON_BIN: pythonBin,
    PYTHONPATH: [PY_ADAPTER_DIR, scopeRoot, process.env["PYTHONPATH"]].filter(Boolean).join(":"),
  };
}

function scopeUsesPlaywright(scopeRoot: string): boolean {
  const e2eEnv = (process.env["SFCI_INPUT_E2E"] ?? process.env["SFCI_E2E"] ?? "auto")
    .trim()
    .toLowerCase();
  if (e2eEnv === "false" || e2eEnv === "0" || e2eEnv === "no" || e2eEnv === "off") return false;
  if (e2eEnv === "true" || e2eEnv === "1" || e2eEnv === "yes" || e2eEnv === "on") return true;
  let found = false;
  const walk = (dir: string, depth: number) => {
    if (found || depth > 6 || !NodeFS.existsSync(dir)) return;
    let entries: NodeFS.Dirent[];
    try {
      entries = NodeFS.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (found || DETECT_SKIP_DIRS.has(ent.name)) continue;
      const full = NodePath.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full, depth + 1);
      } else if (ent.name.endsWith(".py")) {
        try {
          const text = NodeFS.readFileSync(full, "utf-8");
          if (text.includes("playwright")) {
            found = true;
            return;
          }
        } catch {
          // ignore unreadable file
        }
      }
    }
  };
  walk(scopeRoot, 0);
  return found;
}

interface StartedRunServer {
  proc: ChildProcess;
  endpoint: string;
  host: string;
  port: number;
}

function startPlaywrightRunServer(
  pythonBin: string,
  tmpDir: string,
  env: Record<string, string | undefined>,
): StartedRunServer | undefined {
  const readyFile = NodePath.join(tmpDir, "pw-run-server.json");
  const proc = spawn(pythonBin, ["-m", "sfci_py.browser_tracer", "--run-server", readyFile], {
    env,
    stdio: ["pipe", "ignore", "ignore"],
  });
  const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      return undefined;
    }
    if (NodeFS.existsSync(readyFile)) {
      try {
        const parsed: unknown = JSON.parse(NodeFS.readFileSync(readyFile, "utf-8"));
        if (
          isRecord(parsed) &&
          typeof parsed["endpoint"] === "string" &&
          typeof parsed["host"] === "string" &&
          typeof parsed["port"] === "number"
        ) {
          return {
            proc,
            endpoint: parsed["endpoint"],
            host: parsed["host"],
            port: parsed["port"],
          };
        }
      } catch {
        // retry briefly
      }
    }
    Atomics.wait(sleepBuf, 0, 0, 25);
  }
  try {
    proc.kill("SIGTERM");
  } catch {
    // ignore
  }
  return undefined;
}

function stopPlaywrightRunServer(srv: StartedRunServer | undefined): void {
  if (!srv) return;
  try {
    srv.proc.stdin?.end();
  } catch {
    // ignore
  }
  try {
    srv.proc.kill("SIGTERM");
  } catch {
    // ignore
  }
}

/**
 * Run pytest under the sfci recorder (and strace when usable) and move the finished graph to
 * `graphPath`. The graph stays in a temp dir until strace IO is merged, because before that
 * merge it lacks every child-process dependency and must never be selectable.
 */
function runInstrumentedPytest(
  pythonBin: string,
  scopeRoot: string,
  gitRoot: string,
  graphPath: string,
  pytestArgs: string[],
): { exitCode: number; graphSaved: boolean; stats?: PythonStats | undefined } {
  const baseEnv = pythonAdapterEnv(pythonBin, scopeRoot, gitRoot);
  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-record-"));
  const tmpGraph = NodePath.join(tmpDir, "graph.json");
  let existingStatsPath: string | undefined;
  for (let i = 0; i < pytestArgs.length; i++) {
    const a = pytestArgs[i] ?? "";
    if (a.startsWith("--sfci-stats-out=")) {
      existingStatsPath = a.slice("--sfci-stats-out=".length);
      break;
    }
    if (a === "--sfci-stats-out" && i + 1 < pytestArgs.length) {
      existingStatsPath = pytestArgs[i + 1];
      break;
    }
  }
  const ownStatsPath = existingStatsPath ? undefined : NodePath.join(tmpDir, "stats.json");
  const statsPath = existingStatsPath ?? ownStatsPath;
  const args = [
    "-m",
    "pytest",
    "-p",
    "sfci_py.pytest_sfci",
    `--sfci-record=${tmpGraph}`,
    ...(ownStatsPath ? [`--sfci-stats-out=${ownStatsPath}`] : []),
    ...pytestArgs,
  ];
  let runServer: StartedRunServer | undefined;
  try {
    let exitCode: number;
    if (isStraceUsable()) {
      const traceLog = NodePath.join(tmpDir, "trace.log");
      const markerMap = NodePath.join(tmpDir, "markers.json");
      const e2eCollectorDir = NodePath.join(tmpDir, "e2e-spans");
      if (!process.env["SFCI_PW_WS_ENDPOINT"] && scopeUsesPlaywright(scopeRoot)) {
        runServer = startPlaywrightRunServer(pythonBin, tmpDir, baseEnv);
      }
      const straceArgs = ["-f"];
      if (isStraceSeccompUsable()) straceArgs.push("--seccomp-bpf");
      straceArgs.push(
        "-y",
        "-e",
        `trace=${STRACE_SYSCALL_SPEC}`,
        "-s",
        "256",
        "-o",
        traceLog,
        "--",
      );
      const proc = spawnSync("strace", [...straceArgs, pythonBin, ...args], {
        cwd: scopeRoot,
        env: {
          ...baseEnv,
          SFCI_STRACE_MARKERS: "1",
          SFCI_STRACE_MARKER_MAP: markerMap,
          SFCI_STRACE_E2E_COLLECTOR_DIR: e2eCollectorDir,
          ...(runServer ? { SFCI_PW_WS_ENDPOINT: runServer.endpoint } : {}),
        },
        stdio: "inherit",
      });
      exitCode = proc.status ?? 1;
      if (exitCode === 0 && NodeFS.existsSync(tmpGraph)) {
        const mergeProc = spawnSync(
          pythonBin,
          [
            "-m",
            "sfci_py.strace_tracer",
            "--merge",
            traceLog,
            markerMap,
            tmpGraph,
            gitRoot,
            scopeRoot,
          ],
          {
            cwd: scopeRoot,
            env: {
              ...baseEnv,
              ...(runServer
                ? {
                    SFCI_STRACE_EXEMPT_DRIVER_ADDRS: JSON.stringify([
                      [runServer.host, runServer.port],
                    ]),
                  }
                : {}),
            },
            stdio: "inherit",
          },
        );
        if (mergeProc.status !== 0) {
          process.stderr.write(
            `sfci: strace_tracer --merge failed (exit ${mergeProc.status ?? 1}); discarding incomplete graph.\n`,
          );
          NodeFS.rmSync(tmpGraph, { force: true });
        }
      }
    } else {
      const proc = spawnSync(pythonBin, args, { cwd: scopeRoot, env: baseEnv, stdio: "inherit" });
      exitCode = proc.status ?? 1;
    }
    const stats = statsPath ? readPythonStats(statsPath) : undefined;
    if (exitCode !== 0) return { exitCode, graphSaved: false, stats };
    if (!NodeFS.existsSync(tmpGraph)) {
      // A passing run that yields no trustworthy graph also invalidates the previous one
      NodeFS.rmSync(graphPath, { force: true });
      return { exitCode, graphSaved: false, stats };
    }
    NodeFS.mkdirSync(NodePath.dirname(graphPath), { recursive: true });
    NodeFS.copyFileSync(tmpGraph, graphPath);
    return { exitCode, graphSaved: true, stats };
  } finally {
    stopPlaywrightRunServer(runServer);
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function runPythonRecord(
  pythonBin: string,
  scopeRoot: string,
  gitRoot: string,
  graphPath: string,
  extraPytestArgs: string[],
): { exitCode: number; graphSaved: boolean; stats?: PythonStats | undefined } {
  const runPlain = (reason: string): { exitCode: number; graphSaved: boolean } => {
    process.stderr.write(`sfci: ${reason}; failing open to plain pytest run (no cache save).\n`);
    const plain = spawnSync(pythonBin, ["-m", "pytest", ...extraPytestArgs], {
      cwd: scopeRoot,
      env: pythonAdapterEnv(pythonBin, scopeRoot, gitRoot),
      stdio: "inherit",
    });
    return { exitCode: plain.status ?? 1, graphSaved: false };
  };

  if (!isPythonMonitoringSupported(pythonBin)) {
    return runPlain("Python < 3.12 lacks sys.monitoring");
  }
  const rec = runInstrumentedPytest(pythonBin, scopeRoot, gitRoot, graphPath, extraPytestArgs);
  if (rec.exitCode === 3 || rec.exitCode === 4) {
    NodeFS.rmSync(graphPath, { force: true });
    return runPlain(`instrumented pytest exited with code ${rec.exitCode}`);
  }
  return rec;
}

interface IncrementalRecord {
  exitCode: number;
  graphSaved: boolean;
  totalTests: number;
  selectedTests: number;
}

/**
 * Bring a warm cached graph up to HEAD by re-recording only the tests selection says are
 * affected. Returns undefined whenever anything is uncertain, and the caller then records the
 * full suite.
 */
function runPythonIncrementalRecord(
  pythonBin: string,
  scopeRoot: string,
  gitRoot: string,
  graphPath: string,
  extraPytestArgs: string[],
): IncrementalRecord | undefined {
  if (!isPythonMonitoringSupported(pythonBin)) return undefined;
  const fallBack = (reason: string): undefined => {
    process.stderr.write(`sfci: ${reason}; recording the full suite.\n`);
    return undefined;
  };
  const discovered = collectPythonTests(pythonBin, scopeRoot, gitRoot, extraPytestArgs);
  if (!discovered || discovered.length === 0) return fallBack("test discovery found no tests");
  const plan = selectPythonPlan(pythonBin, scopeRoot, graphPath, discovered);
  if (!plan) return fallBack("selection against the cached graph failed");
  if (plan.runAll) return fallBack(plan.runAllReason ?? "selection requires every test");

  const discoveredIds = [...new Set(discovered.map((t) => t.id))];
  const selectedIds = [...new Set(plan.selected.map((s) => s.testId))].sort();
  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-incremental-"));
  try {
    let subset: string | undefined;
    if (selectedIds.length > 0) {
      subset = NodePath.join(tmpDir, "subset.json");
      const idsPath = NodePath.join(tmpDir, "ids.json");
      const statsPath = NodePath.join(tmpDir, "stats.json");
      NodeFS.writeFileSync(idsPath, JSON.stringify(selectedIds), "utf-8");
      const rec = runInstrumentedPytest(pythonBin, scopeRoot, gitRoot, subset, [
        `--sfci-incremental-select=${idsPath}`,
        `--sfci-stats-out=${statsPath}`,
        ...extraPytestArgs,
      ]);
      const stats = readPythonStats(statsPath);
      if (rec.exitCode >= 3 || !stats) {
        return fallBack(`incremental pytest exited with code ${rec.exitCode}`);
      }
      if (stats.selectedTests < selectedIds.length) {
        return fallBack(
          `pytest collected ${stats.selectedTests} of ${selectedIds.length} selected tests`,
        );
      }
      if (
        rec.exitCode === 0 &&
        stats.executedCount === 0 &&
        stats.skippedRuntimeCount < stats.selectedTests
      ) {
        return fallBack("executed-count invariant violated (selected > 0 but executed === 0)");
      }
      if (rec.exitCode !== 0) {
        // A real failure. Keep the previous graph, which is still valid for its own commit.
        return {
          exitCode: rec.exitCode,
          graphSaved: false,
          totalTests: discoveredIds.length,
          selectedTests: selectedIds.length,
        };
      }
      if (!rec.graphSaved) return fallBack("the incremental recording produced no graph");
    }

    const mergedPath = NodePath.join(tmpDir, "merged.json");
    const planPath = NodePath.join(tmpDir, "plan.json");
    NodeFS.writeFileSync(
      planPath,
      JSON.stringify({
        prior: graphPath,
        subset: subset ?? null,
        out: mergedPath,
        discovered: discoveredIds,
        selected: selectedIds,
      }),
      "utf-8",
    );
    const merge = spawnSync(pythonBin, ["-m", "sfci_py.incremental", planPath, gitRoot], {
      cwd: scopeRoot,
      env: pythonAdapterEnv(pythonBin, scopeRoot, gitRoot),
      stdio: "inherit",
    });
    if (merge.status !== 0) return fallBack("merging the incremental graph failed");
    try {
      new JsonGraphStore().load(mergedPath);
    } catch (err) {
      return fallBack(
        `merged graph failed validation (${err instanceof Error ? err.message : String(err)})`,
      );
    }
    NodeFS.copyFileSync(mergedPath, graphPath);
    return {
      exitCode: 0,
      graphSaved: true,
      totalTests: discoveredIds.length,
      selectedTests: selectedIds.length,
    };
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function runPythonSelect(
  pythonBin: string,
  scopeRoot: string,
  gitRoot: string,
  graphPath: string,
  hasValidGraph: boolean,
  canaryRate: number,
  extraPytestArgs: string[],
): { exitCode: number; stats: PythonStats | undefined } {
  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-py-stats-"));
  const statsPath = NodePath.join(tmpDir, "stats.json");
  try {
    const env = pythonAdapterEnv(pythonBin, scopeRoot, gitRoot);
    const junitOut = process.env["SFCI_PYTEST_JUNIT_OUT"]?.trim();
    const junitArgs = junitOut ? [`--junitxml=${junitOut}`] : [];
    const args = hasValidGraph
      ? [
          "-m",
          "pytest",
          "-p",
          "sfci_py.pytest_sfci",
          `--sfci-select=${graphPath}`,
          `--sfci-canary-rate=${canaryRate}`,
          `--sfci-stats-out=${statsPath}`,
          ...junitArgs,
          ...extraPytestArgs,
        ]
      : ["-m", "pytest", ...junitArgs, ...extraPytestArgs];
    const proc = spawnSync(pythonBin, args, {
      cwd: scopeRoot,
      env,
      stdio: "inherit",
    });
    const rawRc = proc.status ?? 1;
    const stats = readPythonStats(statsPath);

    // Treat pytest exit code 5 (no tests collected/run) as 0 ONLY when sfci intentionally
    // deselected every collected test (totalTests > 0 and selectedTests === 0).
    let exitCode = rawRc;
    if (hasValidGraph && (rawRc === 3 || rawRc === 4)) {
      process.stderr.write(
        `sfci: instrumented pytest select exited with code ${rawRc}; failing open to plain pytest run.\n`,
      );
      const fallback = spawnSync(pythonBin, ["-m", "pytest", ...extraPytestArgs], {
        cwd: scopeRoot,
        env,
        stdio: "inherit",
      });
      exitCode = fallback.status ?? 1;
    } else if (rawRc === 5 && stats && stats.totalTests > 0 && stats.selectedTests === 0) {
      exitCode = 0;
    } else if (
      rawRc === 0 &&
      stats &&
      stats.selectedTests > 0 &&
      stats.executedCount === 0 &&
      stats.skippedRuntimeCount === 0
    ) {
      // Executed-count invariant: selected tests silently executed 0 tests -> fail open!
      process.stderr.write(
        "sfci: executed-count invariant violated (selected > 0 but executed === 0); failing open to full pytest run.\n",
      );
      const fallback = spawnSync(pythonBin, ["-m", "pytest", ...extraPytestArgs], {
        cwd: scopeRoot,
        env,
        stdio: "inherit",
      });
      exitCode = fallback.status ?? 1;
    }

    return { exitCode, stats };
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

interface FailedTest {
  id: string;
  file: string;
  name: string;
}

interface LoadedGraph {
  graph: DependencyGraph | undefined;
  loadFailureReason: string | undefined;
}

interface AuditSelection {
  runAll: boolean;
  selectedIds: Set<string>;
  selectedFiles: Set<string>;
  totalCount: number;
  selectedCount: number;
}

interface FullSuiteResult {
  exitCode: number;
  failures: FailedTest[];
  totalTests: number;
}

function loadValidatedGraph(
  graphPath: string,
  graphRel: string,
  lang: Lang,
  scopeRel: string,
): LoadedGraph {
  try {
    const graph = new JsonGraphStore().load(graphPath);
    if (!graph) {
      return { graph: undefined, loadFailureReason: `cache miss: ${graphRel} not found` };
    }
    const expectedLang = lang === "vitest" ? "ts" : lang;
    const provErr = validateGraphProvenance(graph, expectedLang, scopeRel);
    if (provErr) {
      return { graph: undefined, loadFailureReason: provErr };
    }
    return { graph, loadFailureReason: undefined };
  } catch (err) {
    return {
      graph: undefined,
      loadFailureReason: `corrupt or incompatible cache: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

function toGitRel(gitRoot: string, scopeRoot: string, maybeRel: string): string {
  const abs = NodePath.isAbsolute(maybeRel) ? maybeRel : NodePath.resolve(scopeRoot, maybeRel);
  const rel = NodePath.relative(gitRoot, abs).replaceAll("\\", "/");
  if (!rel || rel.startsWith("..") || NodePath.isAbsolute(rel)) {
    return maybeRel.replaceAll("\\", "/");
  }
  return rel;
}

function attrValue(attrs: string, name: string): string | undefined {
  const re = new RegExp(`\\b${name}="([^"]*)"`);
  const m = re.exec(attrs);
  return m?.[1];
}

function existingPyFile(absPath: string): boolean {
  try {
    return NodeFS.statSync(absPath).isFile();
  } catch {
    return false;
  }
}

function resolveJunitClassname(
  classname: string,
  gitRoot: string,
  scopeRoot: string,
): { file: string; classParts: string[] } {
  const segments = classname.split(".").filter((seg) => seg.length > 0);
  for (let n = segments.length; n >= 1; n--) {
    const relPy = `${segments.slice(0, n).join("/")}.py`;
    const scopeAbs = NodePath.join(scopeRoot, relPy);
    const gitAbs = NodePath.join(gitRoot, relPy);
    if (existingPyFile(scopeAbs)) {
      return { file: toGitRel(gitRoot, scopeRoot, scopeAbs), classParts: segments.slice(n) };
    }
    if (existingPyFile(gitAbs)) {
      return { file: toGitRel(gitRoot, scopeRoot, gitAbs), classParts: segments.slice(n) };
    }
  }
  const fallback = classname ? `${classname.replaceAll(".", "/")}.py` : "unknown.py";
  return { file: toGitRel(gitRoot, scopeRoot, fallback), classParts: [] };
}

function parseJunitFailures(xml: string, gitRoot: string, scopeRoot: string): FailedTest[] {
  const failures: FailedTest[] = [];
  const re = /<testcase\b([^>]*)\/>|<testcase\b([^>]*)>([\s\S]*?)<\/testcase>/g;
  for (const m of xml.matchAll(re)) {
    const attrs = m[1] ?? m[2] ?? "";
    const body = m[3] ?? "";
    if (!/<failure\b|<error\b/.test(body)) continue;
    const name = attrValue(attrs, "name") ?? "unknown";
    const classname = attrValue(attrs, "classname") ?? "";
    const fileAttr = attrValue(attrs, "file");
    let file: string;
    let classParts: string[] = [];
    if (fileAttr) {
      file = toGitRel(gitRoot, scopeRoot, fileAttr);
      const resolved = resolveJunitClassname(classname, gitRoot, scopeRoot);
      classParts = resolved.classParts;
      if (classParts.length === 0) {
        const classTail = classname.includes(".") ? (classname.split(".").pop() ?? "") : "";
        if (classTail && /^[A-Z]/.test(classTail)) classParts = [classTail];
      }
    } else {
      const resolved = resolveJunitClassname(classname, gitRoot, scopeRoot);
      file = resolved.file;
      classParts = resolved.classParts;
    }
    const id =
      classParts.length > 0 ? `${file}::${classParts.join("::")}::${name}` : `${file}::${name}`;
    failures.push({ id, file, name });
  }
  return failures;
}

function parseVitestFailures(jsonPath: string, gitRoot: string, scopeRoot: string): FailedTest[] {
  if (!NodeFS.existsSync(jsonPath)) return [];
  try {
    const parsed: unknown = JSON.parse(NodeFS.readFileSync(jsonPath, "utf-8"));
    if (!isRecord(parsed) || !Array.isArray(parsed["testResults"])) return [];
    const failures: FailedTest[] = [];
    for (const suite of parsed["testResults"]) {
      if (!isRecord(suite)) continue;
      const suiteName = typeof suite["name"] === "string" ? suite["name"] : "";
      const file = suiteName ? toGitRel(gitRoot, scopeRoot, suiteName) : "";
      const assertions = Array.isArray(suite["assertionResults"]) ? suite["assertionResults"] : [];
      for (const assertion of assertions) {
        if (!isRecord(assertion)) continue;
        const status = typeof assertion["status"] === "string" ? assertion["status"] : "";
        if (status !== "failed" && status !== "fail") continue;
        const title = typeof assertion["title"] === "string" ? assertion["title"] : "unknown";
        const fullName =
          typeof assertion["fullName"] === "string" && assertion["fullName"].length > 0
            ? assertion["fullName"]
            : title;
        failures.push({ id: `${file}::${fullName}`, file, name: fullName });
      }
      const suiteStatus = typeof suite["status"] === "string" ? suite["status"] : "";
      if (assertions.length === 0 && (suiteStatus === "failed" || suiteStatus === "fail") && file) {
        failures.push({ id: `${file}::<suite>`, file, name: file });
      }
    }
    return failures;
  } catch {
    return [];
  }
}

function looksLikeNodeTestFile(raw: string): boolean {
  return /\.(?:test|spec)\.[cm]?[jt]s$/i.test(raw.replace(/^file:\/\//, ""));
}

function parseNodeTestFailures(output: string, gitRoot: string, scopeRoot: string): FailedTest[] {
  const failures: FailedTest[] = [];
  const seen = new Set<string>();
  const addFailure = (rawFile: string, name?: string): void => {
    const cleaned = rawFile.replace(/^file:\/\//, "").trim();
    const file = toGitRel(gitRoot, scopeRoot, cleaned);
    if (!file) return;
    const cleanName = name?.trim() ?? "";
    const id = cleanName && cleanName !== file ? `${file}::${cleanName}` : file;
    if (seen.has(id)) return;
    seen.add(id);
    failures.push({ id, file, name: cleanName || file });
  };

  // Match spec-reporter failure blocks: `test at <file>:line:col\n✖ <test name> (0.12ms)`
  const specBlock =
    /test at (\S+\.(?:test|spec)\.[cm]?[jt]s)(?::\d+:\d+)?\r?\n\s*✖\s+(.+?)\s+\([\d.]+m?s\)/gi;
  const specMatchedFiles = new Set<string>();
  for (const m of output.matchAll(specBlock)) {
    const rawFile = m[1] ?? "";
    const testName = m[2] ?? "";
    if (rawFile) {
      addFailure(rawFile, testName);
      specMatchedFiles.add(toGitRel(gitRoot, scopeRoot, rawFile.replace(/^file:\/\//, "").trim()));
    }
  }

  const testAt = /(?:test at |not ok \d+ - )(\S+\.(?:test|spec)\.[cm]?[jt]s)/gi;
  for (const m of output.matchAll(testAt)) {
    const rawFile = m[1] ?? "";
    const rel = toGitRel(gitRoot, scopeRoot, rawFile.replace(/^file:\/\//, "").trim());
    if (!specMatchedFiles.has(rel)) addFailure(rawFile);
  }

  let tapFile = "";
  for (const line of output.split(/\r?\n/)) {
    const sub = /^# Subtest:\s+(.+)$/.exec(line);
    if (sub?.[1] && looksLikeNodeTestFile(sub[1])) {
      tapFile = sub[1].trim();
      continue;
    }
    const notOk = /^\s*not ok \d+ - (.+)$/.exec(line);
    if (!notOk?.[1]) continue;
    const label = notOk[1].trim();
    if (looksLikeNodeTestFile(label)) {
      addFailure(label, label);
    } else if (tapFile) {
      addFailure(tapFile, label);
    }
  }

  if (failures.length === 0 && /fail|✖|not ok/i.test(output)) {
    const fileLine = /(?:^|\n)#?\s*((?:\/|\w)[^\n]*\.(?:test|spec)\.[cm]?[jt]s)\s*(?:\n|$)/g;
    for (const m of output.matchAll(fileLine)) {
      addFailure(m[1] ?? "");
    }
  }
  return failures;
}

function cargoArtifactStem(artifactPath: string): string | undefined {
  const base = artifactPath.replaceAll("\\", "/").split("/").pop() ?? "";
  const noExe = base.toLowerCase().endsWith(".exe") ? base.slice(0, -4) : base;
  const hashed = /^(.*)-[0-9a-fA-F]+$/.exec(noExe);
  return hashed?.[1] ?? (noExe.length > 0 ? noExe : undefined);
}

function matchRustUnittestTarget(
  src: string,
  artifactPath: string | undefined,
  discovered: DiscoveredTest[],
  ws: RustWorkspaceInfo,
): { target: DiscoveredTest | undefined; pkgName: string | undefined } {
  const srcNorm = src.replaceAll("\\", "/");
  const stem = artifactPath ? cargoArtifactStem(artifactPath) : undefined;
  if (stem) {
    const libPkg = ws.packages.find((pkg) => pkg.name.replaceAll("-", "_") === stem);
    if (libPkg && (srcNorm.endsWith("lib.rs") || srcNorm.includes("/lib.rs"))) {
      return {
        target: discovered.find((t) => t.id === `${libPkg.name}::lib`),
        pkgName: libPkg.name,
      };
    }
    for (const pkg of ws.packages) {
      for (const target of pkg.targets) {
        if (target.kind === "bin" && target.targetName.replaceAll("-", "_") === stem) {
          return {
            target: discovered.find((t) => t.id === target.id),
            pkgName: pkg.name,
          };
        }
      }
    }
    if (libPkg) {
      return {
        target: discovered.find((t) => t.id === `${libPkg.name}::lib`),
        pkgName: libPkg.name,
      };
    }
  }
  const fallback =
    discovered.find((t) => t.id.endsWith("::lib") && srcNorm.endsWith("lib.rs")) ??
    discovered.find((t) => t.file.endsWith(srcNorm) || srcNorm.endsWith(t.file));
  return { target: fallback, pkgName: fallback?.id.split("::")[0] };
}

function parseRustFailures(
  output: string,
  discovered: DiscoveredTest[],
  ws: RustWorkspaceInfo,
): FailedTest[] {
  const failures: FailedTest[] = [];
  const seen = new Set<string>();
  let current: DiscoveredTest | undefined;
  let currentPkg: string | undefined;
  const lines = output.split(/\r?\n/);
  for (const line of lines) {
    const runningUni = /^\s*Running unittests (\S+)(?: \((\S+)\))?/.exec(line);
    const runningTest = /^\s*Running tests\/(\S+\.rs)(?: \((\S+)\))?/.exec(line);
    const docTests = /^\s*Doc-tests\s+(\S+)/.exec(line);
    if (runningUni?.[1]) {
      const matched = matchRustUnittestTarget(runningUni[1], runningUni[2], discovered, ws);
      current = matched.target;
      currentPkg = matched.pkgName;
    } else if (runningTest?.[1]) {
      const tname = runningTest[1].replace(/\.rs$/i, "");
      const stem = runningTest[2] ? cargoArtifactStem(runningTest[2]) : tname.replaceAll("-", "_");
      const pkgMatches = ws.packages.filter((pkg) =>
        pkg.targets.some(
          (t) =>
            t.kind === "test" &&
            (t.targetName === tname || t.targetName.replaceAll("-", "_") === stem),
        ),
      );
      const pkg =
        (currentPkg ? pkgMatches.find((p) => p.name === currentPkg) : undefined) ??
        (pkgMatches.length === 1 ? pkgMatches[0] : undefined) ??
        pkgMatches.find((p) => p.name.replaceAll("-", "_") === stem);
      const targetId = pkg ? `${pkg.name}::test::${tname}` : undefined;
      current =
        (targetId ? discovered.find((t) => t.id === targetId) : undefined) ??
        discovered.find((t) => t.file.endsWith(`tests/${runningTest[1]}`));
      if (pkg) currentPkg = pkg.name;
    } else if (docTests?.[1]) {
      const pkg = docTests[1];
      current = discovered.find((t) => t.id === `${pkg}::doc`);
      currentPkg = pkg;
    }
    const failed = /^\s*test (\S+) \.\.\. FAILED/.exec(line);
    if (failed?.[1]) {
      const target = current;
      const id =
        target && target.id !== `${currentPkg ?? ""}::doc`
          ? `${target.id}::${failed[1]}`
          : (target?.id ?? failed[1]);
      if (seen.has(id)) continue;
      seen.add(id);
      failures.push({ id, file: target?.file ?? "", name: failed[1] });
    }
  }
  return failures;
}

/** Collect canonical test IDs through the pytest plugin, or undefined when collection fails. */
function collectPythonTests(
  pythonBin: string,
  scopeRoot: string,
  gitRoot: string,
  extraPytestArgs: string[],
): DiscoveredTest[] | undefined {
  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-collect-"));
  const outPath = NodePath.join(tmpDir, "collected.json");
  try {
    const proc = spawnSync(
      pythonBin,
      [
        "-m",
        "pytest",
        "-p",
        "sfci_py.pytest_sfci",
        "--collect-only",
        `--sfci-collect-out=${outPath}`,
        ...extraPytestArgs,
      ],
      {
        cwd: scopeRoot,
        env: pythonAdapterEnv(pythonBin, scopeRoot, gitRoot),
        stdio: "ignore",
      },
    );
    if (proc.status !== 0) return undefined;
    const raw: unknown = JSON.parse(NodeFS.readFileSync(outPath, "utf-8"));
    if (!Array.isArray(raw)) return undefined;
    const tests: DiscoveredTest[] = [];
    for (const item of raw) {
      if (!isRecord(item)) return undefined;
      const { id, file, name } = item;
      if (typeof id !== "string" || typeof file !== "string" || typeof name !== "string") {
        return undefined;
      }
      tests.push({ id, file, name });
    }
    return tests;
  } catch {
    return undefined;
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function selectPythonPlan(
  pythonBin: string,
  scopeRoot: string,
  graphPath: string,
  discovered: DiscoveredTest[],
): SelectionPlan | undefined {
  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-audit-py-"));
  const discPath = NodePath.join(tmpDir, "discovered.json");
  try {
    NodeFS.writeFileSync(discPath, JSON.stringify(discovered), "utf-8");
    const proc = spawnSync(
      process.execPath,
      [
        NodePath.join(THIS_DIR, "cli.ts"),
        "select",
        "--graph",
        graphPath,
        "--repo",
        scopeRoot,
        "--discovered",
        discPath,
      ],
      {
        encoding: "utf-8",
        cwd: scopeRoot,
        env: { ...process.env, SFCI_INPUT_PYTHON_BIN: pythonBin },
        maxBuffer: 256 * 1024 * 1024,
      },
    );
    if (proc.status !== 0) return undefined;
    const parsed: unknown = JSON.parse(proc.stdout ?? "");
    if (!isRecord(parsed) || typeof parsed["runAll"] !== "boolean") return undefined;
    const selectedRaw = Array.isArray(parsed["selected"]) ? parsed["selected"] : [];
    const selected: SelectionReason[] = [];
    for (const item of selectedRaw) {
      if (!isRecord(item)) continue;
      const testId = item["testId"];
      const file = item["file"];
      const name = item["name"];
      const why = item["why"];
      if (
        typeof testId === "string" &&
        typeof file === "string" &&
        typeof name === "string" &&
        typeof why === "string"
      ) {
        selected.push({ testId, file, name, why });
      }
    }
    return {
      runAll: parsed["runAll"],
      runAllReason: typeof parsed["runAllReason"] === "string" ? parsed["runAllReason"] : undefined,
      changedSymbols: [],
      selected,
      skippedCount: typeof parsed["skippedCount"] === "number" ? parsed["skippedCount"] : 0,
      totalCount: typeof parsed["totalCount"] === "number" ? parsed["totalCount"] : selected.length,
      fileLevelWouldRunCount:
        typeof parsed["fileLevelWouldRunCount"] === "number"
          ? parsed["fileLevelWouldRunCount"]
          : selected.length,
    };
  } catch {
    return undefined;
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function planToAuditSelection(plan: SelectionPlan): AuditSelection {
  return {
    runAll: plan.runAll,
    selectedIds: new Set(plan.selected.map((s) => s.testId)),
    selectedFiles: new Set(plan.selected.map((s) => s.file)),
    totalCount: plan.totalCount,
    selectedCount: plan.selected.length,
  };
}

function failureWouldBeSelected(
  selection: AuditSelection,
  fail: FailedTest,
  fileGranular: boolean,
): boolean {
  if (selection.runAll) return true;
  if (selection.selectedIds.has(fail.id)) return true;
  const parsedRust = parseRustTestId(fail.id);
  if (parsedRust && selection.selectedIds.has(parsedRust.targetId)) return true;
  if (fileGranular && fail.file && selection.selectedFiles.has(fail.file)) return true;
  if (fail.file && fail.name) {
    for (const id of selection.selectedIds) {
      if (id === `${fail.file}::${fail.name}`) return true;
      if (id.startsWith(`${fail.file}::`) && id.endsWith(`::${fail.name}`)) return true;
      if (id.startsWith(`${fail.file}::`) && id.endsWith(` > ${fail.name}`)) return true;
    }
  }
  if (fail.id === fail.file && fail.file && selection.selectedFiles.has(fail.file)) {
    return true;
  }
  return false;
}

async function runFullSuiteForAudit(
  lang: Lang,
  scopeRoot: string,
  gitRoot: string,
  vitestConfig: string | undefined,
  extraVitestArgs: string[],
  extraPytestArgs: string[],
  extraNodeTestArgs: string[],
  extraCargoArgs: string[],
  playwrightConfig: string | undefined,
  extraPlaywrightArgs: string[],
): Promise<FullSuiteResult> {
  if (lang === "python") {
    const pyBin = resolvePythonBin(scopeRoot, gitRoot);
    const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-audit-junit-"));
    const junitOut = NodePath.join(tmpDir, "junit.xml");
    try {
      const proc = spawnSync(
        pyBin,
        ["-m", "pytest", `--junitxml=${junitOut}`, ...extraPytestArgs],
        {
          cwd: scopeRoot,
          env: {
            ...process.env,
            PYTHONDONTWRITEBYTECODE: "1",
            SFCI_GIT_ROOT: gitRoot,
            SFCI_SCOPE_ROOT: scopeRoot,
            SFCI_PYTEST_JUNIT_OUT: junitOut,
          },
          stdio: "inherit",
        },
      );
      const xml = NodeFS.existsSync(junitOut) ? NodeFS.readFileSync(junitOut, "utf-8") : "";
      const failures = xml ? parseJunitFailures(xml, gitRoot, scopeRoot) : [];
      const totalMatch = /tests="(\d+)"/.exec(xml);
      return {
        exitCode: proc.status ?? 1,
        failures,
        totalTests: totalMatch ? Number(totalMatch[1]) : failures.length,
      };
    } finally {
      NodeFS.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  if (lang === "vitest") {
    const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-audit-vitest-"));
    const jsonOut = NodePath.join(tmpDir, "report.json");
    const prev = process.env["SFCI_VITEST_JSON_OUT"];
    process.env["SFCI_VITEST_JSON_OUT"] = jsonOut;
    try {
      const res = runVitestFiles(scopeRoot, gitRoot, undefined, vitestConfig, extraVitestArgs);
      return {
        exitCode: res.exitCode,
        failures: parseVitestFailures(jsonOut, gitRoot, scopeRoot),
        totalTests: res.totalCount,
      };
    } finally {
      if (prev === undefined) delete process.env["SFCI_VITEST_JSON_OUT"];
      else process.env["SFCI_VITEST_JSON_OUT"] = prev;
      NodeFS.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  if (lang === "playwright") {
    const res = runPlaywrightFiles(
      scopeRoot,
      gitRoot,
      undefined,
      playwrightConfig,
      extraPlaywrightArgs,
    );
    return {
      exitCode: res.exitCode,
      failures: res.failures,
      totalTests: res.totalCount,
    };
  }

  if (lang === "rust") {
    const discovered = discoverRustTests(scopeRoot, gitRoot);
    const ws = loadCargoWorkspace(scopeRoot, gitRoot);
    const res = await runCargoWorkspaceForAudit(scopeRoot, gitRoot, extraCargoArgs);
    return {
      exitCode: res.exitCode,
      failures: parseRustFailures(res.output, discovered, ws),
      totalTests: discovered.length,
    };
  }

  const discovered = discoverNodeTestFiles(scopeRoot, gitRoot, extraNodeTestArgs);
  const args = ["--test", "--test-reporter=spec"];
  const extraFlags = extraNodeTestArgs.filter((a) => a.startsWith("-"));
  if (extraNodeTestArgs.length > 0) args.push(...extraFlags);
  for (const tf of discovered) {
    args.push(NodePath.join(gitRoot, tf.file));
  }
  const proc = spawnSync(process.execPath, args, {
    cwd: scopeRoot,
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (proc.stdout) process.stdout.write(proc.stdout);
  if (proc.stderr) process.stderr.write(proc.stderr);
  const combined = `${proc.stdout ?? ""}\n${proc.stderr ?? ""}`;
  return {
    exitCode: proc.status ?? 1,
    failures: parseNodeTestFailures(combined, gitRoot, scopeRoot),
    totalTests: discovered.length,
  };
}

async function computeAuditSelection(
  lang: Lang,
  scopeRoot: string,
  gitRoot: string,
  graph: DependencyGraph,
  graphPath: string,
  vitestConfig: string | undefined,
  extraVitestArgs: string[],
  extraPytestArgs: string[],
  playwrightConfig: string | undefined,
  extraPlaywrightArgs: string[],
  extraNodeTestArgs: string[],
): Promise<AuditSelection> {
  if (lang === "python") {
    const pyBin = resolvePythonBin(scopeRoot, gitRoot);
    const discovered = collectPythonTests(pyBin, scopeRoot, gitRoot, extraPytestArgs) ?? [];
    const plan =
      discovered.length > 0 ? selectPythonPlan(pyBin, scopeRoot, graphPath, discovered) : undefined;
    if (!plan) {
      return {
        runAll: true,
        selectedIds: new Set(discovered.map((t) => t.id)),
        selectedFiles: new Set(discovered.map((t) => t.file)),
        totalCount: discovered.length,
        selectedCount: discovered.length,
      };
    }
    return planToAuditSelection(plan);
  }

  const discovered =
    lang === "vitest"
      ? reconcileVitestTests(scopeRoot, gitRoot, graph, vitestConfig, extraVitestArgs)
      : lang === "playwright"
        ? reconcilePlaywrightTests(scopeRoot, gitRoot, graph, playwrightConfig, extraPlaywrightArgs)
        : lang === "rust"
          ? await reconcileRustTests(scopeRoot, gitRoot, graph)
          : reconcileNodeTests(scopeRoot, gitRoot, graph, extraNodeTestArgs);

  let plan: SelectionPlan;
  if (graph.tests.length > 0 && discovered.length === 0) {
    plan = {
      runAll: true,
      runAllReason: "graph has recorded tests but discovery found 0 tests",
      changedSymbols: [],
      selected: [],
      skippedCount: 0,
      totalCount: 0,
      fileLevelWouldRunCount: 0,
    };
  } else {
    const snapshot = buildWorkspaceSnapshot(
      graph,
      scopeRoot,
      discovered,
      vitestConfig,
      playwrightConfig,
    );
    const hasher = new CompositeAstHasher(scopeRoot);
    plan = await selectAffectedTests(graph, snapshot, hasher);
  }
  return planToAuditSelection(plan);
}

function emitAuditOutputs(
  lang: Lang,
  suite: FullSuiteResult,
  selection: AuditSelection | undefined,
  cacheMissReason: string | undefined,
  wallS: string,
): void {
  const fileGranular = lang === "playwright";
  const escapes: FailedTest[] = [];
  if (selection && !selection.runAll) {
    for (const fail of suite.failures) {
      if (!failureWouldBeSelected(selection, fail, fileGranular)) escapes.push(fail);
    }
    if (suite.exitCode !== 0 && suite.failures.length === 0) {
      escapes.push({ id: "<suite>", file: "", name: "unidentified suite failure" });
    }
  }

  const selectedCount = selection?.runAll
    ? suite.totalTests
    : (selection?.selectedCount ?? suite.totalTests);
  const skippedCount = Math.max(0, suite.totalTests - selectedCount);
  const skipPct =
    suite.totalTests === 0 ? 0 : Math.round((skippedCount / suite.totalTests) * 1000) / 10;

  setOutput("run-all", "true");
  setOutput("total-tests", String(suite.totalTests));
  setOutput("selected-tests", String(suite.totalTests));
  setOutput("skipped-tests", "0");
  setOutput("skip-pct", "0.0");
  setOutput("wall-seconds", wallS);
  setOutput("should-save-cache", "false");
  setOutput("audit-escapes", String(escapes.length));
  setOutput("audit-passed", escapes.length === 0 ? "true" : "false");

  const summaryLines = [
    "## sfci Summary",
    "",
    "| Mode | Language | Total Tests | Would Select | Would Skip | Wall Time | Audit Escapes | Audit Passed |",
    "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    `| audit | ${lang} | ${suite.totalTests} | ${selectedCount} | ${skippedCount} (${skipPct.toFixed(1)}%) | ${wallS}s | ${escapes.length} | ${escapes.length === 0 ? "yes" : "no"} |`,
  ];
  if (cacheMissReason) {
    summaryLines.push(
      "",
      `Cache miss: \`${cacheMissReason}\`. Full suite ran; audit recorded 0 escapes.`,
    );
  }
  if (escapes.length > 0) {
    const ids = escapes.map((e) => e.id).join(", ");
    process.stderr.write(
      `::warning::sfci merge-queue audit detected ${escapes.length} escape(s): ${ids}\n`,
    );
    summaryLines.push(
      "",
      "### Merge-queue selection escapes",
      "",
      "| Test ID | File |",
      "| --- | --- |",
      ...escapes.map((e) => `| \`${e.id}\` | \`${e.file}\` |`),
    );
  }
  writeSummary(summaryLines);
  process.exitCode = suite.exitCode;
}

function isResultCacheEnabled(): boolean {
  const raw = (process.env["SFCI_INPUT_RESULT_CACHE"] ?? "true").trim().toLowerCase();
  return raw !== "false" && raw !== "0" && raw !== "no" && raw !== "off";
}

function createResultCache(
  scopeRoot: string,
  gitRoot: string,
): { cache: ResultCachePort; cachePath: string } | undefined {
  if (!isResultCacheEnabled()) return undefined;
  const cacheRel = process.env["SFCI_INPUT_RESULT_CACHE_PATH"] || ".sfci/results.sqlite";
  const cachePath = validateGraphPath(scopeRoot, gitRoot, cacheRel);
  const l1 = new SqliteResultCache(cachePath);
  const remoteUrl = (
    process.env["SFCI_INPUT_RESULT_CACHE_URL"] ||
    process.env["SFCI_RESULT_CACHE_URL"] ||
    ""
  ).trim();
  if (!remoteUrl) {
    return { cache: l1, cachePath };
  }
  const token = (
    process.env["SFCI_INPUT_RESULT_CACHE_TOKEN"] ||
    process.env["SFCI_RESULT_CACHE_TOKEN"] ||
    ""
  ).trim();
  const hmacKey = (process.env["SFCI_HMAC_KEY"] ?? "").trim();
  if (!hmacKey) {
    process.stderr.write(
      "sfci: warning: remote result cache URL set without SFCI_HMAC_KEY; disabling untrusted remote L2 cache.\n",
    );
    return { cache: l1, cachePath };
  }
  const allowRemoteWrites =
    isDefaultBranchPush() || process.env["SFCI_RESULT_CACHE_REMOTE_WRITE"] === "1";
  const l2 = new HttpResultCache({
    baseUrl: remoteUrl,
    token: token || undefined,
    hmacKey,
    allowWrites: allowRemoteWrites,
  });
  return { cache: new CompositeResultCache(l1, l2), cachePath };
}

function shouldTraceSelectForCache(toExecuteCount: number, totalCount: number): boolean {
  if (toExecuteCount <= 0) return false;
  if (process.env["SFCI_RESULT_CACHE_TRACE_ALL"] === "1") return true;
  const maxTests = Number(process.env["SFCI_RESULT_CACHE_TRACE_MAX_TESTS"] || "200") || 200;
  if (toExecuteCount > maxTests) return false;
  if (toExecuteCount <= 50) return true;
  const maxRatio = Number(process.env["SFCI_RESULT_CACHE_TRACE_MAX_RATIO"] || "0.35") || 0.35;
  return totalCount > 0 && toExecuteCount / totalCount <= maxRatio;
}

function makeClosureOptions(
  gitRoot: string,
  graph: DependencyGraph,
  snapshotGlobalHashes: Record<string, string>,
  hasher: CompositeAstHasher,
  bypassFiles?: ReadonlySet<string>,
): WorkspaceClosureOptions {
  return {
    gitRoot,
    language: graph.language,
    meta: graph.meta,
    globalHashes: snapshotGlobalHashes,
    hasher,
    referenceTests: graph.tests,
    recordedTestFileBodies: graph.testFileBodies,
    ...(bypassFiles !== undefined ? { bypassFiles } : {}),
  };
}

/**
 * Run a selected Python subset via `--sfci-incremental-select`, optionally tracing it so passing
 * results can populate the content-addressed result cache.
 */
function runPythonSubsetSelect(
  pythonBin: string,
  scopeRoot: string,
  gitRoot: string,
  priorGraphPath: string,
  selectedIds: string[],
  traceForCache: boolean,
  extraPytestArgs: string[],
): { exitCode: number; tracedGraph?: DependencyGraph | undefined } {
  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-py-subset-"));
  const idsPath = NodePath.join(tmpDir, "ids.json");
  const statsPath = NodePath.join(tmpDir, "stats.json");
  const subsetGraphPath = NodePath.join(tmpDir, "subset.json");
  const mergedGraphPath = NodePath.join(tmpDir, "merged.json");
  const planPath = NodePath.join(tmpDir, "plan.json");

  try {
    NodeFS.writeFileSync(idsPath, JSON.stringify(selectedIds), "utf-8");
    const junitOut = process.env["SFCI_PYTEST_JUNIT_OUT"]?.trim();
    const junitArgs = junitOut ? [`--junitxml=${junitOut}`] : [];

    if (traceForCache && isPythonMonitoringSupported(pythonBin)) {
      const rec = runInstrumentedPytest(pythonBin, scopeRoot, gitRoot, subsetGraphPath, [
        `--sfci-incremental-select=${idsPath}`,
        `--sfci-stats-out=${statsPath}`,
        ...junitArgs,
        ...extraPytestArgs,
      ]);
      const stats = readPythonStats(statsPath);
      if (rec.exitCode === 3 || rec.exitCode === 4 || !stats) {
        const plain = spawnSync(pythonBin, ["-m", "pytest", ...junitArgs, ...extraPytestArgs], {
          cwd: scopeRoot,
          env: pythonAdapterEnv(pythonBin, scopeRoot, gitRoot),
          stdio: "inherit",
        });
        return { exitCode: plain.status ?? 1 };
      }
      if (
        rec.exitCode === 0 &&
        stats.selectedTests > 0 &&
        stats.executedCount === 0 &&
        stats.skippedRuntimeCount === 0
      ) {
        const plain = spawnSync(pythonBin, ["-m", "pytest", ...junitArgs, ...extraPytestArgs], {
          cwd: scopeRoot,
          env: pythonAdapterEnv(pythonBin, scopeRoot, gitRoot),
          stdio: "inherit",
        });
        return { exitCode: plain.status ?? 1 };
      }
      if (rec.exitCode !== 0) {
        return { exitCode: rec.exitCode };
      }
      if (rec.graphSaved && NodeFS.existsSync(subsetGraphPath)) {
        NodeFS.writeFileSync(
          planPath,
          JSON.stringify({
            prior: priorGraphPath,
            subset: subsetGraphPath,
            out: mergedGraphPath,
            discovered: selectedIds,
            selected: selectedIds,
          }),
          "utf-8",
        );
        const merge = spawnSync(pythonBin, ["-m", "sfci_py.incremental", planPath, gitRoot], {
          cwd: scopeRoot,
          env: pythonAdapterEnv(pythonBin, scopeRoot, gitRoot),
          stdio: "ignore",
        });
        const loadTarget =
          merge.status === 0 && NodeFS.existsSync(mergedGraphPath)
            ? mergedGraphPath
            : subsetGraphPath;
        try {
          const loaded = new JsonGraphStore().load(loadTarget);
          return { exitCode: 0, tracedGraph: loaded };
        } catch {
          return { exitCode: 0 };
        }
      }
      return { exitCode: 0 };
    }

    const env = pythonAdapterEnv(pythonBin, scopeRoot, gitRoot);
    const proc = spawnSync(
      pythonBin,
      [
        "-m",
        "pytest",
        "-p",
        "sfci_py.pytest_sfci",
        `--sfci-incremental-select=${idsPath}`,
        `--sfci-stats-out=${statsPath}`,
        ...junitArgs,
        ...extraPytestArgs,
      ],
      { cwd: scopeRoot, env, stdio: "inherit" },
    );
    const rawRc = proc.status ?? 1;
    const stats = readPythonStats(statsPath);
    if (
      rawRc === 3 ||
      rawRc === 4 ||
      (rawRc === 0 &&
        stats &&
        stats.selectedTests > 0 &&
        stats.executedCount === 0 &&
        stats.skippedRuntimeCount === 0)
    ) {
      const plain = spawnSync(pythonBin, ["-m", "pytest", ...junitArgs, ...extraPytestArgs], {
        cwd: scopeRoot,
        env,
        stdio: "inherit",
      });
      return { exitCode: plain.status ?? 1 };
    }
    return { exitCode: rawRc };
  } finally {
    NodeFS.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  const t0 = performance.now();
  const requestedMode = process.env["SFCI_INPUT_MODE"] || "auto";
  const requestedLang = process.env["SFCI_INPUT_LANGUAGE"] || "auto";
  const scope = process.env["SFCI_INPUT_SCOPE"] || ".";
  const graphRel = process.env["SFCI_INPUT_GRAPH_PATH"] || ".sfci/graph.json";
  const vitestConfig = process.env["SFCI_INPUT_VITEST_CONFIG"] || undefined;
  const playwrightConfig = process.env["SFCI_INPUT_PLAYWRIGHT_CONFIG"] || undefined;
  const extraVitestArgs = parseExtraArgs(process.env["SFCI_INPUT_VITEST_ARGS"]);
  const extraPlaywrightArgs = parseExtraArgs(process.env["SFCI_INPUT_PLAYWRIGHT_ARGS"]);
  const extraPytestArgs = parseExtraArgs(process.env["SFCI_INPUT_PYTEST_ARGS"]);
  const extraNodeTestArgs = parseExtraArgs(process.env["SFCI_INPUT_NODE_TEST_ARGS"]);
  const extraCargoArgs = parseExtraArgs(process.env["SFCI_INPUT_CARGO_ARGS"]);
  const recordWorkers = process.env["SFCI_INPUT_RECORD_WORKERS"]?.trim() || undefined;
  const canaryRate = Math.max(
    0,
    Math.min(1, Number(process.env["SFCI_INPUT_CANARY_RATE"] || "0") || 0),
  );

  const scopeRoot = NodePath.resolve(process.cwd(), scope);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const scopeRel = NodePath.relative(gitRoot, scopeRoot).replaceAll("\\", "/") || ".";
  const graphPath = validateGraphPath(scopeRoot, gitRoot, graphRel);
  const resultCacheHandle = createResultCache(scopeRoot, gitRoot);
  const lang = detectLanguage(scopeRoot, requestedLang);
  const mode = resolveMode(requestedMode);

  setOutput("mode", mode);
  setOutput("language", lang);

  if (mode === "record") {
    let rc = 0;
    let totalTests = 0;
    let graphSaved = false;
    let incremental: IncrementalRecord | undefined;
    let recordedGraph: DependencyGraph | undefined;
    let missingSourcemapUrls: string[] = [];
    try {
      if (lang === "python") {
        const pyBin = resolvePythonBin(scopeRoot, gitRoot);
        if (loadValidatedGraph(graphPath, graphRel, lang, scopeRel).graph) {
          incremental = runPythonIncrementalRecord(
            pyBin,
            scopeRoot,
            gitRoot,
            graphPath,
            extraPytestArgs,
          );
        }
        const rec =
          incremental ?? runPythonRecord(pyBin, scopeRoot, gitRoot, graphPath, extraPytestArgs);
        rc = rec.exitCode;
        graphSaved = rec.graphSaved;
        if (incremental) {
          totalTests = incremental.totalTests;
        } else if (rc === 0 && graphSaved && NodeFS.existsSync(graphPath)) {
          const loaded = new JsonGraphStore().load(graphPath);
          recordedGraph = loaded;
          totalTests = loaded ? loaded.tests.length : 0;
        } else if ("stats" in rec && rec.stats && rec.stats.totalTests > 0) {
          totalTests = rec.stats.totalTests;
        }
      } else if (lang === "playwright") {
        try {
          const rec = await recordPlaywrightGraph(scopeRoot, graphPath, {
            explicitConfig: playwrightConfig,
            extraArgs: extraPlaywrightArgs,
            recordWorkers,
          });
          recordedGraph = rec.graph;
          missingSourcemapUrls = rec.missingSourcemapUrls;
          totalTests = rec.graph.tests.length;
          graphSaved = NodeFS.existsSync(graphPath);
        } catch (recErr) {
          NodeFS.rmSync(graphPath, { force: true });
          if (recErr instanceof PlaywrightTestFailureError) {
            rc = recErr.exitCode;
            totalTests = recErr.totalCount;
            graphSaved = false;
          } else {
            process.stderr.write(
              `sfci: Playwright recording failed (${recErr instanceof Error ? recErr.message : String(recErr)}); failing open to plain Playwright run (no cache save).\n`,
            );
            const plain = runPlaywrightFiles(
              scopeRoot,
              gitRoot,
              undefined,
              playwrightConfig,
              extraPlaywrightArgs,
            );
            rc = plain.exitCode;
            totalTests = plain.totalCount;
            graphSaved = false;
          }
        }
      } else if (lang === "vitest") {
        const priorGraph = loadValidatedGraph(graphPath, graphRel, lang, scopeRel).graph;
        if (priorGraph) {
          const discovered = reconcileVitestTests(
            scopeRoot,
            gitRoot,
            priorGraph,
            vitestConfig,
            extraVitestArgs,
          );
          if (discovered.length > 0) {
            const snapshot = buildWorkspaceSnapshot(
              priorGraph,
              scopeRoot,
              discovered,
              vitestConfig,
            );
            const plan = await selectAffectedTests(
              priorGraph,
              snapshot,
              new CompositeAstHasher(scopeRoot),
            );
            if (!plan.runAll) {
              incremental = await recordVitestIncremental(
                scopeRoot,
                gitRoot,
                graphPath,
                priorGraph,
                plan.selected,
                discovered,
                vitestConfig,
                extraVitestArgs,
              );
            }
          }
        }
        if (incremental) {
          rc = incremental.exitCode;
          graphSaved = incremental.graphSaved;
          totalTests = incremental.totalTests;
        } else {
          try {
            const g = await recordVitestGraph(scopeRoot, graphPath, vitestConfig, extraVitestArgs);
            totalTests = g.tests.length;
            graphSaved = NodeFS.existsSync(graphPath);
          } catch (recErr) {
            NodeFS.rmSync(graphPath, { force: true });
            if (recErr instanceof VitestTestFailureError) {
              rc = recErr.exitCode;
              totalTests = recErr.totalCount;
              graphSaved = false;
            } else {
              process.stderr.write(
                `sfci: Vitest recording failed (${recErr instanceof Error ? recErr.message : String(recErr)}); failing open to plain Vitest run (no cache save).\n`,
              );
              const plain = runVitestFiles(
                scopeRoot,
                gitRoot,
                undefined,
                vitestConfig,
                extraVitestArgs,
              );
              rc = plain.exitCode;
              totalTests = plain.totalCount;
              graphSaved = false;
            }
          }
        }
      } else if (lang === "rust") {
        const priorGraph = loadValidatedGraph(graphPath, graphRel, lang, scopeRel).graph;
        if (priorGraph) {
          const discovered = await reconcileRustTests(scopeRoot, gitRoot, priorGraph);
          if (discovered.length > 0) {
            const snapshot = buildWorkspaceSnapshot(priorGraph, scopeRoot, discovered);
            const plan = await selectAffectedTests(
              priorGraph,
              snapshot,
              new CompositeAstHasher(scopeRoot),
            );
            if (!plan.runAll) {
              incremental = await recordRustIncremental(
                scopeRoot,
                gitRoot,
                graphPath,
                priorGraph,
                plan.selected,
                discovered,
                extraCargoArgs,
              );
            }
          }
        }
        if (incremental) {
          rc = incremental.exitCode;
          graphSaved = incremental.graphSaved;
          totalTests = incremental.totalTests;
        } else {
          try {
            const g = await recordRustGraph(scopeRoot, graphPath, extraCargoArgs);
            totalTests = g.tests.length;
            graphSaved = NodeFS.existsSync(graphPath);
          } catch (recErr) {
            NodeFS.rmSync(graphPath, { force: true });
            if (recErr instanceof RustTestFailureError) {
              process.stderr.write(`${recErr.message}\n`);
              rc = recErr.exitCode;
              totalTests = recErr.totalCount;
              graphSaved = false;
            } else {
              process.stderr.write(
                `sfci: Rust recording failed (${recErr instanceof Error ? recErr.message : String(recErr)}); failing open to plain cargo test (no cache save).\n`,
              );
              const plain = runSelectedRustTargets(scopeRoot, undefined, extraCargoArgs);
              rc = plain.exitCode;
              totalTests = plain.executedCount + plain.ignoredCount;
              graphSaved = false;
            }
          }
        }
      } else {
        const priorGraph = loadValidatedGraph(graphPath, graphRel, lang, scopeRel).graph;
        if (priorGraph) {
          const discovered = reconcileNodeTests(scopeRoot, gitRoot, priorGraph, extraNodeTestArgs);
          if (discovered.length > 0) {
            const snapshot = buildWorkspaceSnapshot(priorGraph, scopeRoot, discovered);
            const plan = await selectAffectedTests(
              priorGraph,
              snapshot,
              new CompositeAstHasher(scopeRoot),
            );
            if (!plan.runAll) {
              incremental = await recordNodeTestIncremental(
                scopeRoot,
                gitRoot,
                graphPath,
                priorGraph,
                plan.selected,
                discovered,
                extraNodeTestArgs,
              );
            }
          }
        }
        if (incremental) {
          rc = incremental.exitCode;
          graphSaved = incremental.graphSaved;
          totalTests = incremental.totalTests;
        } else {
          try {
            const g = await recordNodeTestGraph(scopeRoot, graphPath, extraNodeTestArgs);
            totalTests = g.tests.length;
            graphSaved = NodeFS.existsSync(graphPath);
          } catch (recErr) {
            NodeFS.rmSync(graphPath, { force: true });
            if (recErr instanceof NodeTestFailureError) {
              process.stderr.write(`${recErr.message}\n`);
              rc = recErr.exitCode;
              graphSaved = false;
            } else {
              process.stderr.write(
                `sfci: node-test recording failed (${recErr instanceof Error ? recErr.message : String(recErr)}); failing open to plain node --test run (no cache save).\n`,
              );
              const plain = runSelectedNodeTests(scopeRoot, gitRoot, undefined, extraNodeTestArgs);
              rc = plain.exitCode;
              totalTests = plain.executedCount + plain.skippedCount;
              graphSaved = false;
            }
          }
        }
      }
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      rc = 1;
    }

    let resultCacheUpdated = false;
    if (rc === 0 && graphSaved && NodeFS.existsSync(graphPath)) {
      try {
        const savedGraph = new JsonGraphStore().load(graphPath);
        if (savedGraph) {
          recordedGraph ??= savedGraph;
          if (resultCacheHandle && savedGraph.meta.e2eMode !== true) {
            const precomputed = new Map(Object.entries(savedGraph.fileHashes));
            const precomputedBodies = savedGraph.testFileBodies
              ? new Map(Object.entries(savedGraph.testFileBodies))
              : undefined;
            const stored = await storeTracedPassingResults(
              savedGraph.tests,
              resultCacheHandle.cache,
              {
                gitRoot,
                language: savedGraph.language,
                meta: savedGraph.meta,
                globalHashes: savedGraph.globalHashes,
                hasher: new CompositeAstHasher(scopeRoot),
                precomputedFileHashes: precomputed,
                precomputedTestBodies: precomputedBodies,
                referenceTests: savedGraph.tests,
                recordedTestFileBodies: savedGraph.testFileBodies,
              },
            );
            resultCacheUpdated = stored > 0;
          }
        }
      } catch {
        // Result cache seeding is best-effort and never breaks record mode
      }
    }

    const wallS = ((performance.now() - t0) / 1000).toFixed(2);
    const dirtyTracked = vcs.hasDirtyTrackedFiles(gitRoot);
    if (dirtyTracked && rc === 0 && graphSaved) {
      process.stderr.write(
        "sfci: tracked files have uncommitted edits relative to HEAD; skipping cache save (should-save-cache=false).\n",
      );
    }
    const shouldSave =
      rc === 0 &&
      graphSaved &&
      !dirtyTracked &&
      NodeFS.existsSync(graphPath) &&
      isDefaultBranchPush();
    const selectedTests = incremental ? incremental.selectedTests : totalTests;
    const skippedTests = totalTests - selectedTests;
    const skipPct = (totalTests === 0 ? 0 : (skippedTests / totalTests) * 100).toFixed(1);
    setOutput("run-all", incremental ? "false" : "true");
    setOutput("total-tests", String(totalTests));
    setOutput("selected-tests", String(selectedTests));
    setOutput("skipped-tests", String(skippedTests));
    setOutput("cache-hit-tests", "0");
    setOutput("skip-pct", skipPct);
    setOutput("wall-seconds", wallS);
    setOutput("should-save-cache", shouldSave ? "true" : "false");
    setOutput(
      "should-save-result-cache",
      shouldSave && resultCacheUpdated && resultCacheHandle ? "true" : "false",
    );

    const recordSummary = [
      "## sfci Summary",
      "",
      "| Mode | Language | Total Tests | Selected | Skipped | Wall Time | Cache Saved |",
      "| --- | --- | ---: | ---: | ---: | ---: | --- |",
      `| ${incremental ? "record (incremental)" : "record"} | ${lang} | ${totalTests} | ${selectedTests} | ${skippedTests} (${skipPct}%) | ${wallS}s | ${shouldSave ? "yes" : "no"} |`,
    ];
    if (recordedGraph) {
      recordSummary.push(
        ...formatUnskippableSummaryLines(recordedGraph.tests, missingSourcemapUrls),
      );
    }
    writeSummary(recordSummary);
    process.exitCode = rc;
    return;
  }

  if (mode === "audit") {
    const loaded = loadValidatedGraph(graphPath, graphRel, lang, scopeRel);
    let selection: AuditSelection | undefined;
    if (loaded.graph) {
      try {
        selection = await computeAuditSelection(
          lang,
          scopeRoot,
          gitRoot,
          loaded.graph,
          graphPath,
          vitestConfig,
          extraVitestArgs,
          extraPytestArgs,
          playwrightConfig,
          extraPlaywrightArgs,
          extraNodeTestArgs,
        );
      } catch (err) {
        process.stderr.write(
          `sfci: audit selection failed (${err instanceof Error ? err.message : String(err)}); treating as run-all.\n`,
        );
        selection = {
          runAll: true,
          selectedIds: new Set(),
          selectedFiles: new Set(),
          totalCount: 0,
          selectedCount: 0,
        };
      }
    }
    const suite = await runFullSuiteForAudit(
      lang,
      scopeRoot,
      gitRoot,
      vitestConfig,
      extraVitestArgs,
      extraPytestArgs,
      extraNodeTestArgs,
      extraCargoArgs,
      playwrightConfig,
      extraPlaywrightArgs,
    );
    const wallS = ((performance.now() - t0) / 1000).toFixed(2);
    setOutput("cache-hit-tests", "0");
    setOutput("should-save-result-cache", "false");
    emitAuditOutputs(
      lang,
      suite,
      selection,
      loaded.graph ? undefined : loaded.loadFailureReason,
      wallS,
    );
    return;
  }

  // Select mode: load, validate schema, and validate full provenance (fail open on any mismatch)
  let graph: DependencyGraph | undefined;
  let loadFailureReason: string | undefined;
  try {
    graph = new JsonGraphStore().load(graphPath);
    if (!graph) {
      loadFailureReason = `cache miss: ${graphRel} not found`;
    } else {
      const expectedLang = lang === "vitest" ? "ts" : lang;
      const provErr = validateGraphProvenance(graph, expectedLang, scopeRel);
      if (provErr) {
        loadFailureReason = provErr;
        graph = undefined;
      }
    }
  } catch (err) {
    loadFailureReason = `corrupt or incompatible cache: ${err instanceof Error ? err.message : String(err)}`;
  }

  if (lang === "python") {
    const pyBin = resolvePythonBin(scopeRoot, gitRoot);
    let exitCode = 0;
    let totalTests = 0;
    let selectedTests = 0;
    let skippedTests = 0;
    let cacheHitTests = 0;
    let runAll = !graph;
    let reason: string | undefined = loadFailureReason;
    let savedResultCache = false;

    if (graph && resultCacheHandle && canaryRate === 0 && graph.meta.e2eMode !== true) {
      const discovered = collectPythonTests(pyBin, scopeRoot, gitRoot, extraPytestArgs);
      const plan =
        discovered && discovered.length > 0
          ? selectPythonPlan(pyBin, scopeRoot, graphPath, discovered)
          : undefined;
      if (plan && !plan.runAll) {
        totalTests = plan.totalCount;
        const snapshot = buildWorkspaceSnapshot(graph, scopeRoot, discovered);
        const pyChanged = snapshot.changedFiles.filter((r) => r.endsWith(".py"));
        const pyBatch =
          pyChanged.length > 0 ? PythonAstHasher.batchHashFiles(gitRoot, pyChanged) : undefined;
        const pyTestChanged = pyChanged.filter((r) => Object.hasOwn(graph.testFileHashes, r));
        const pyBodiesBatch =
          pyTestChanged.length > 0
            ? PythonAstHasher.batchHashTestFiles(gitRoot, pyTestChanged)
            : undefined;
        const hasher = new CompositeAstHasher(scopeRoot, pyBatch, pyBodiesBatch);
        const bypassFiles = await findStructurallyChangedTestFiles(gitRoot, graph, hasher);
        const closureOpts = makeClosureOptions(
          gitRoot,
          graph,
          snapshot.globalHashes,
          hasher,
          bypassFiles,
        );
        const part = await filterPlanWithResultCache(
          plan,
          graph,
          resultCacheHandle.cache,
          closureOpts,
          bypassFiles,
        );
        cacheHitTests = part.cacheHits.length;
        const toExecute = part.toExecute;
        selectedTests = toExecute.length;
        skippedTests = Math.max(0, totalTests - selectedTests);
        runAll = false;

        if (toExecute.length > 0) {
          const traceThisRun = shouldTraceSelectForCache(toExecute.length, totalTests);
          const subsetRes = runPythonSubsetSelect(
            pyBin,
            scopeRoot,
            gitRoot,
            graphPath,
            [...new Set(toExecute.map((s) => s.testId))].sort(),
            traceThisRun,
            extraPytestArgs,
          );
          exitCode = subsetRes.exitCode;
          if (
            exitCode === 0 &&
            subsetRes.tracedGraph &&
            subsetRes.tracedGraph.meta.e2eMode !== true
          ) {
            try {
              const stored = await storeTracedPassingResults(
                subsetRes.tracedGraph.tests,
                resultCacheHandle.cache,
                {
                  ...closureOpts,
                  meta: subsetRes.tracedGraph.meta,
                  precomputedFileHashes: new Map(Object.entries(subsetRes.tracedGraph.fileHashes)),
                  precomputedTestBodies: subsetRes.tracedGraph.testFileBodies
                    ? new Map(Object.entries(subsetRes.tracedGraph.testFileBodies))
                    : undefined,
                  recordedTestFileBodies:
                    subsetRes.tracedGraph.testFileBodies ?? graph.testFileBodies,
                },
              );
              savedResultCache = stored > 0;
            } catch {
              // ignore cache store failure
            }
          }
        }
      } else {
        const res = runPythonSelect(
          pyBin,
          scopeRoot,
          gitRoot,
          graphPath,
          Boolean(graph),
          canaryRate,
          extraPytestArgs,
        );
        exitCode = res.exitCode;
        totalTests = res.stats?.totalTests ?? 0;
        selectedTests = res.stats?.selectedTests ?? totalTests;
        skippedTests = res.stats?.skippedTests ?? 0;
        runAll = !graph || (res.stats?.runAll ?? true);
        reason = loadFailureReason ?? res.stats?.runAllReason;
      }
    } else {
      const res = runPythonSelect(
        pyBin,
        scopeRoot,
        gitRoot,
        graphPath,
        Boolean(graph),
        canaryRate,
        extraPytestArgs,
      );
      exitCode = res.exitCode;
      totalTests = res.stats?.totalTests ?? 0;
      selectedTests = res.stats?.selectedTests ?? totalTests;
      skippedTests = res.stats?.skippedTests ?? 0;
      runAll = !graph || (res.stats?.runAll ?? true);
      reason = loadFailureReason ?? res.stats?.runAllReason;
    }

    const wallS = ((performance.now() - t0) / 1000).toFixed(2);
    const skipPct = totalTests === 0 ? 0 : Math.round((skippedTests / totalTests) * 1000) / 10;

    setOutput("run-all", runAll ? "true" : "false");
    setOutput("total-tests", String(totalTests));
    setOutput("selected-tests", String(selectedTests));
    setOutput("skipped-tests", String(skippedTests));
    setOutput("cache-hit-tests", String(cacheHitTests));
    setOutput("skip-pct", skipPct.toFixed(1));
    setOutput("wall-seconds", wallS);
    setOutput("should-save-cache", "false");
    setOutput("should-save-result-cache", exitCode === 0 && savedResultCache ? "true" : "false");

    const summaryLines = [
      "## sfci Summary",
      "",
      "| Mode | Language | Total Tests | Selected | Skipped | Cache Hits | Wall Time |",
      "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
      `| select | ${lang} | ${totalTests} | ${selectedTests} | ${skippedTests} (${skipPct.toFixed(1)}%) | ${cacheHitTests} | ${wallS}s |`,
    ];
    if (runAll && reason) {
      summaryLines.push("", `Fail-open reason: \`${reason}\``);
    } else if (skippedTests === 0 && totalTests > 0) {
      summaryLines.push("", "Skip reason: all tests were selected by changed inputs.");
    }
    if (graph) {
      summaryLines.push(...formatUnskippableSummaryLines(graph.tests));
    }
    writeSummary(summaryLines);
    process.exitCode = exitCode;
    return;
  }

  // Vitest, Playwright, node-test, or Rust selection
  const discovered =
    lang === "vitest"
      ? reconcileVitestTests(scopeRoot, gitRoot, graph, vitestConfig, extraVitestArgs)
      : lang === "playwright"
        ? reconcilePlaywrightTests(scopeRoot, gitRoot, graph, playwrightConfig, extraPlaywrightArgs)
        : lang === "rust"
          ? await reconcileRustTests(scopeRoot, gitRoot, graph)
          : reconcileNodeTests(scopeRoot, gitRoot, graph, extraNodeTestArgs);

  let plan: SelectionPlan;
  let snapshotGlobalHashes: Record<string, string> = {};
  const hasher = new CompositeAstHasher(scopeRoot);
  if (!graph) {
    const reason = loadFailureReason ?? "missing graph cache";
    plan = {
      runAll: true,
      runAllReason: reason,
      changedSymbols: [],
      selected: discovered.map((t) => ({ testId: t.id, file: t.file, name: t.name, why: reason })),
      skippedCount: 0,
      totalCount: discovered.length,
      fileLevelWouldRunCount: discovered.length,
    };
  } else if (graph.tests.length > 0 && discovered.length === 0) {
    const reason = "graph has recorded tests but discovery found 0 tests";
    plan = {
      runAll: true,
      runAllReason: reason,
      changedSymbols: [],
      selected: [],
      skippedCount: 0,
      totalCount: 0,
      fileLevelWouldRunCount: 0,
    };
  } else {
    const snapshot = buildWorkspaceSnapshot(
      graph,
      scopeRoot,
      discovered,
      vitestConfig,
      playwrightConfig,
    );
    snapshotGlobalHashes = snapshot.globalHashes;
    plan = await selectAffectedTests(graph, snapshot, hasher);
  }

  // Content-addressed closureDigest result cache lookup runs BEFORE canary selection so canaries
  // are never bypassed by cached passing records (never bypasses plan.runAll or E2E mode).
  let toExecute: SelectionReason[] = plan.selected;
  let cacheHitTests = 0;
  let savedResultCache = false;
  let closureOpts: WorkspaceClosureOptions | undefined;

  if (
    graph &&
    !plan.runAll &&
    resultCacheHandle &&
    plan.selected.length > 0 &&
    lang !== "playwright" &&
    graph.meta.e2eMode !== true
  ) {
    const bypassFiles = await findStructurallyChangedTestFiles(gitRoot, graph, hasher);
    closureOpts = makeClosureOptions(gitRoot, graph, snapshotGlobalHashes, hasher, bypassFiles);
    const part = await filterPlanWithResultCache(
      plan,
      graph,
      resultCacheHandle.cache,
      closureOpts,
      bypassFiles,
    );
    cacheHitTests = part.cacheHits.length;
    toExecute = part.toExecute;
  }

  if (graph && !plan.runAll && canaryRate > 0) {
    const withCanaries = applyCanaryAudit(plan, discovered, canaryRate);
    if (withCanaries.selected.length > plan.selected.length) {
      const existingSelectedIds = new Set(plan.selected.map((s) => s.testId));
      const canaryAdditions = withCanaries.selected.filter(
        (s) => !existingSelectedIds.has(s.testId),
      );
      if (canaryAdditions.length > 0) {
        toExecute = [...toExecute, ...canaryAdditions];
      }
      plan = withCanaries;
    }
  }

  let rc = 0;
  let effectiveRunAll = plan.runAll;
  let effectiveReason = plan.runAllReason;
  let reportedTotal = plan.totalCount;
  let reportedSelected = toExecute.length;
  let reportedSkipped = Math.max(0, reportedTotal - reportedSelected);

  if (lang === "playwright") {
    if (plan.runAll) {
      const res = runPlaywrightFiles(
        scopeRoot,
        gitRoot,
        undefined,
        playwrightConfig,
        extraPlaywrightArgs,
      );
      rc = res.exitCode;
      if (res.totalCount > 0) {
        reportedTotal = res.totalCount;
        reportedSelected = res.totalCount;
        reportedSkipped = 0;
      }
      if (rc === 0 && res.executedCount === 0 && res.skippedCount === 0) {
        process.stderr.write("sfci: Playwright executed 0 tests on full run; failing.\n");
        rc = 1;
      }
    } else if (plan.selected.length > 0) {
      // Execute whole selected Playwright test files (never -g regexes)
      const selectedFiles = [...new Set(plan.selected.map((s) => s.file))].sort();
      const selectedFileSet = new Set(selectedFiles);
      const fileExpandedSelected = discovered.filter((t) => selectedFileSet.has(t.file)).length;
      reportedSelected = Math.max(plan.selected.length, fileExpandedSelected);
      reportedSkipped = Math.max(0, reportedTotal - reportedSelected);

      const res = runPlaywrightFiles(
        scopeRoot,
        gitRoot,
        selectedFiles,
        playwrightConfig,
        extraPlaywrightArgs,
      );
      const reportedFileSet = new Set(res.reportedFiles);
      const missingSelectedFiles = selectedFiles.filter((f) => !reportedFileSet.has(f));
      const zeroExecutedNoFailures = res.executedCount === 0 && res.failedCount === 0;
      const missingFilesOnGreen = res.exitCode === 0 && missingSelectedFiles.length > 0;
      if (zeroExecutedNoFailures || missingFilesOnGreen) {
        const reasonDetail =
          missingSelectedFiles.length > 0
            ? `selected file(s) missing from Playwright JSON report: ${missingSelectedFiles.join(", ")}`
            : "0 tests executed";
        process.stderr.write(
          `sfci: executed-count invariant violated (${reasonDetail}); failing open to full suite.\n`,
        );
        effectiveRunAll = true;
        effectiveReason = `executed-count invariant violated (${reasonDetail})`;
        const fallback = runPlaywrightFiles(
          scopeRoot,
          gitRoot,
          undefined,
          playwrightConfig,
          extraPlaywrightArgs,
        );
        reportedSelected = fallback.totalCount > 0 ? fallback.totalCount : reportedTotal;
        reportedTotal = Math.max(reportedTotal, reportedSelected);
        reportedSkipped = 0;
        rc = fallback.exitCode === 0 && fallback.executedCount === 0 ? 1 : fallback.exitCode;
      } else {
        rc = res.exitCode;
      }
    }
  } else if (lang === "vitest") {
    if (plan.runAll) {
      const res = runVitestFiles(scopeRoot, gitRoot, undefined, vitestConfig, extraVitestArgs);
      rc = res.exitCode;
      if (res.totalCount > 0) {
        reportedTotal = res.totalCount;
        reportedSelected = res.totalCount;
        reportedSkipped = 0;
      }
      if (rc === 0 && res.executedCount === 0 && res.skippedCount === 0) {
        process.stderr.write("sfci: Vitest executed 0 tests on full run; failing.\n");
        rc = 1;
      }
    } else if (toExecute.length > 0) {
      const traceThisRun =
        Boolean(resultCacheHandle && closureOpts) &&
        shouldTraceSelectForCache(toExecute.length, reportedTotal);
      const res = runVitestSelectedTests(
        scopeRoot,
        gitRoot,
        toExecute,
        discovered,
        vitestConfig,
        extraVitestArgs,
        { trace: traceThisRun },
      );
      if (res.fellBackToFiles) {
        const selectedFileSet = new Set(toExecute.map((s) => s.file));
        const fileExpanded = discovered.filter((t) => selectedFileSet.has(t.file)).length;
        reportedSelected = Math.max(toExecute.length, fileExpanded);
        reportedSkipped = Math.max(0, reportedTotal - reportedSelected);
      }
      if (res.exitCode === 0 && res.executedCount === 0 && res.skippedCount === 0) {
        process.stderr.write(
          "sfci: executed-count invariant violated (Vitest executed 0 tests for selected tests); failing open to full suite.\n",
        );
        effectiveRunAll = true;
        effectiveReason = "executed-count invariant violated (0 tests executed)";
        const fallback = runVitestFiles(
          scopeRoot,
          gitRoot,
          undefined,
          vitestConfig,
          extraVitestArgs,
        );
        reportedSelected = reportedTotal;
        reportedSkipped = 0;
        rc =
          fallback.exitCode === 0 && fallback.executedCount === 0 && fallback.skippedCount === 0
            ? 1
            : fallback.exitCode;
      } else {
        rc = res.exitCode;
        if (rc === 0 && res.tracedRecords && resultCacheHandle && closureOpts) {
          try {
            const stored = await storeTracedPassingResults(
              res.tracedRecords,
              resultCacheHandle.cache,
              closureOpts,
            );
            savedResultCache = stored > 0;
          } catch {
            // best-effort cache store
          }
        }
      }
    }
  } else if (lang === "rust") {
    if (plan.runAll || discovered.length === 0) {
      if (discovered.length === 0) {
        effectiveRunAll = true;
        effectiveReason =
          effectiveReason ??
          "0 Rust test targets discovered; falling back to cargo test --workspace";
      }
      const res = runSelectedRustTargets(scopeRoot, undefined, extraCargoArgs);
      rc = res.exitCode;
    } else if (toExecute.length > 0) {
      const selectedIds = [...new Set(toExecute.map((s) => s.testId))].sort();
      const traceThisRun =
        Boolean(resultCacheHandle && closureOpts) &&
        shouldTraceSelectForCache(selectedIds.length, reportedTotal);
      if (traceThisRun && resultCacheHandle && closureOpts) {
        try {
          const tracedGraph = await recordRustGraph(
            scopeRoot,
            "",
            extraCargoArgs,
            new Set(selectedIds),
          );
          rc = 0;
          if (tracedGraph.meta.e2eMode !== true) {
            const stored = await storeTracedPassingResults(
              tracedGraph.tests,
              resultCacheHandle.cache,
              {
                ...closureOpts,
                meta: tracedGraph.meta,
                precomputedFileHashes: new Map(Object.entries(tracedGraph.fileHashes)),
                precomputedTestBodies: tracedGraph.testFileBodies
                  ? new Map(Object.entries(tracedGraph.testFileBodies))
                  : undefined,
                recordedTestFileBodies: tracedGraph.testFileBodies ?? graph?.testFileBodies,
              },
            );
            savedResultCache = stored > 0;
          }
        } catch (err) {
          if (err instanceof RustTestFailureError) {
            process.stderr.write(`${err.message}\n`);
            rc = err.exitCode;
          } else {
            const res = runSelectedRustTargets(scopeRoot, selectedIds, extraCargoArgs, discovered);
            rc = res.exitCode;
          }
        }
      } else {
        const res = runSelectedRustTargets(scopeRoot, selectedIds, extraCargoArgs, discovered);
        rc = res.exitCode;
      }
    }
  } else {
    // node-test: per-test selection with verification and optional traced result cache writeback
    if (plan.runAll || discovered.length === 0) {
      if (discovered.length === 0) {
        effectiveRunAll = true;
        effectiveReason =
          effectiveReason ?? "0 test files discovered; falling back to native node --test";
      }
      const res = runSelectedNodeTests(scopeRoot, gitRoot, undefined, extraNodeTestArgs);
      rc = res.exitCode;
      if (rc === 0 && res.executedCount === 0 && res.skippedCount === 0) {
        process.stderr.write("sfci: native node --test executed 0 tests on full run; failing.\n");
        rc = 1;
      }
    } else if (toExecute.length > 0) {
      const traceThisRun =
        Boolean(resultCacheHandle && closureOpts) &&
        shouldTraceSelectForCache(toExecute.length, reportedTotal);
      const res = runSelectedNodeTestItems(
        scopeRoot,
        gitRoot,
        toExecute,
        discovered,
        extraNodeTestArgs,
        { trace: traceThisRun },
      );
      if (res.exitCode === 0 && res.executedCount === 0 && res.skippedCount === 0) {
        process.stderr.write(
          "sfci: executed-count invariant violated (node --test executed 0 tests); failing open.\n",
        );
        effectiveRunAll = true;
        effectiveReason = "executed-count invariant violated (0 tests executed)";
        const fallback = runSelectedNodeTests(scopeRoot, gitRoot, undefined, extraNodeTestArgs);
        reportedSelected = reportedTotal;
        reportedSkipped = 0;
        rc =
          fallback.exitCode === 0 && fallback.executedCount === 0 && fallback.skippedCount === 0
            ? 1
            : fallback.exitCode;
      } else {
        rc = res.exitCode;
        if (rc === 0 && res.tracedRecords && resultCacheHandle && closureOpts) {
          try {
            const stored = await storeTracedPassingResults(
              res.tracedRecords,
              resultCacheHandle.cache,
              closureOpts,
            );
            savedResultCache = stored > 0;
          } catch {
            // best-effort cache store
          }
        }
      }
    }
  }

  const wallS = ((performance.now() - t0) / 1000).toFixed(2);
  const skipPct =
    reportedTotal === 0 ? 0 : Math.round((reportedSkipped / reportedTotal) * 1000) / 10;

  setOutput("run-all", effectiveRunAll ? "true" : "false");
  setOutput("total-tests", String(reportedTotal));
  setOutput("selected-tests", String(reportedSelected));
  setOutput("skipped-tests", String(reportedSkipped));
  setOutput("cache-hit-tests", String(cacheHitTests));
  setOutput("skip-pct", skipPct.toFixed(1));
  setOutput("wall-seconds", wallS);
  setOutput("should-save-cache", "false");
  setOutput("should-save-result-cache", rc === 0 && savedResultCache ? "true" : "false");

  const summaryLines = [
    "## sfci Summary",
    "",
    "| Mode | Language | Total Tests | Selected | Skipped | Cache Hits | Wall Time |",
    "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    `| select | ${lang} | ${reportedTotal} | ${reportedSelected} | ${reportedSkipped} (${skipPct.toFixed(1)}%) | ${cacheHitTests} | ${wallS}s |`,
  ];
  if (effectiveRunAll && effectiveReason) {
    summaryLines.push("", `Fail-open reason: \`${effectiveReason}\``);
  } else if (toExecute.length > 0) {
    const sampleReasons = toExecute.slice(0, 5).map((s) => `${s.testId} (${s.why})`);
    summaryLines.push("", `Selected sample: ${sampleReasons.join("; ")}`);
  } else if (cacheHitTests > 0) {
    summaryLines.push(
      "",
      `Skip reason: ${cacheHitTests} affected test(s) reused from content-addressed result cache.`,
    );
  } else if (reportedTotal > 0) {
    summaryLines.push("", "Skip reason: 0 tests affected by changed inputs.");
  }
  if (graph) {
    summaryLines.push(...formatUnskippableSummaryLines(graph.tests));
  }
  writeSummary(summaryLines);
  process.exitCode = rc;
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
  process.exitCode = 1;
});
