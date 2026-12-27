#!/usr/bin/env node
/**
 * GitHub Action entry point for sfci.
 *
 * Designed for 100% drop-in execution on stock cold GitHub Actions runners (ubuntu-latest)
 * with standard actions/cache. Gates cache saves strictly on default-branch push events,
 * fails open on missing/corrupt/stale caches, enforces executed-count invariants, supports
 * optional canary audits across all languages, and writes a clear GitHub Step Summary.
 */
import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import {
  discoverRustTests,
  RustTestFailureError,
  recordRustGraph,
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
  recordNodeTestGraph,
  runSelectedNodeTests,
} from "./adapters/ts/node-test-runner.ts";
import {
  reconcileVitestTests,
  recordVitestGraph,
  runVitestFiles,
  VitestTestFailureError,
} from "./adapters/ts/vitest-runner.ts";
import { GitVcsAdapter } from "./adapters/vcs/git-vcs.ts";
import { selectAffectedTests } from "./domain/selector.ts";
import type {
  DependencyGraph,
  DiscoveredTest,
  SelectionPlan,
  SelectionReason,
} from "./domain/types.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const PY_ADAPTER_DIR = NodePath.join(THIS_DIR, "adapters/python");

type Lang = "python" | "vitest" | "node-test" | "rust";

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

function preferVitestForJs(scopeRoot: string): boolean {
  for (const cfg of [
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.js",
    "vitest.config.mjs",
  ]) {
    if (NodeFS.existsSync(NodePath.join(scopeRoot, cfg))) return true;
  }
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
  if (norm === "node" || norm === "node-test") return "node-test";
  if (norm === "rust" || norm === "cargo" || norm === "nextest" || norm === "cargo-nextest") {
    return "rust";
  }
  if (norm === "ts" || norm === "js") {
    return preferVitestForJs(scopeRoot) ? "vitest" : "node-test";
  }

  const hasCargo = NodeFS.existsSync(NodePath.join(scopeRoot, "Cargo.toml"));
  const { hasPy, hasJs } = scanTestLanguages(scopeRoot);
  if (hasCargo && (hasPy || hasJs)) {
    throw new Error(
      `Ambiguous language: auto in ${scopeRoot} (found Cargo.toml alongside Python or JS/TS test files). Set language explicitly to rust, python, vitest, or node-test.`,
    );
  }
  if (hasPy && hasJs) {
    throw new Error(
      `Ambiguous language: auto in ${scopeRoot} (found both Python and JS/TS test files). Set language explicitly to python, vitest, or node-test.`,
    );
  }
  if (hasCargo) return "rust";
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
    `Could not detect test language in ${scopeRoot}. Set language explicitly to rust, python, vitest, or node-test.`,
  );
}

function resolveMode(requested: string): "record" | "select" {
  const norm = requested.toLowerCase();
  if (norm === "record") return "record";
  if (norm === "select" || norm === "run") return "select";
  const eventName = process.env["GITHUB_EVENT_NAME"] ?? "";
  if (eventName === "pull_request" || eventName === "pull_request_target") {
    return "select";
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

const STRACE_SYSCALL_SPEC =
  "openat,open,stat,lstat,newfstatat,statx,readlink,readlinkat,getdents,getdents64,chdir,fchdir,connect,sendto,recvfrom,execve,fork,vfork,clone,clone3";

function runPythonRecord(
  pythonBin: string,
  scopeRoot: string,
  gitRoot: string,
  graphPath: string,
  extraPytestArgs: string[],
): { exitCode: number; graphSaved: boolean } {
  const baseEnv: Record<string, string | undefined> = {
    ...process.env,
    PYTHONDONTWRITEBYTECODE: "1",
    SFCI_GIT_ROOT: gitRoot,
    SFCI_SCOPE_ROOT: scopeRoot,
    SFCI_INPUT_PYTHON_BIN: pythonBin,
    PYTHONPATH: [PY_ADAPTER_DIR, scopeRoot, process.env["PYTHONPATH"]].filter(Boolean).join(":"),
  };

  if (!isPythonMonitoringSupported(pythonBin)) {
    process.stderr.write(
      "sfci: Python < 3.12 lacks sys.monitoring; failing open to plain pytest run (skipping cache save).\n",
    );
    const plain = spawnSync(pythonBin, ["-m", "pytest", ...extraPytestArgs], {
      cwd: scopeRoot,
      env: baseEnv,
      stdio: "inherit",
    });
    return { exitCode: plain.status ?? 1, graphSaved: false };
  }

  const pytestArgs = [
    "-m",
    "pytest",
    "-p",
    "sfci_py.pytest_sfci",
    `--sfci-record=${graphPath}`,
    ...extraPytestArgs,
  ];

  const runPlainFallback = (reason: string): { exitCode: number; graphSaved: boolean } => {
    process.stderr.write(`sfci: ${reason}; failing open to plain pytest run (no cache save).\n`);
    NodeFS.rmSync(graphPath, { force: true });
    const plain = spawnSync(pythonBin, ["-m", "pytest", ...extraPytestArgs], {
      cwd: scopeRoot,
      env: baseEnv,
      stdio: "inherit",
    });
    return { exitCode: plain.status ?? 1, graphSaved: false };
  };

  if (!isStraceUsable()) {
    const proc = spawnSync(pythonBin, pytestArgs, {
      cwd: scopeRoot,
      env: baseEnv,
      stdio: "inherit",
    });
    const rc = proc.status ?? 1;
    if (rc === 3 || rc === 4) {
      return runPlainFallback(`instrumented pytest exited with code ${rc}`);
    }
    return { exitCode: rc, graphSaved: rc === 0 && NodeFS.existsSync(graphPath) };
  }

  const tmpDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-strace-"));
  const traceLog = NodePath.join(tmpDir, "trace.log");
  const markerMap = NodePath.join(tmpDir, "markers.json");
  try {
    const env = {
      ...baseEnv,
      SFCI_STRACE_MARKERS: "1",
      SFCI_STRACE_MARKER_MAP: markerMap,
    };
    const proc = spawnSync(
      "strace",
      [
        "-f",
        "-y",
        "-e",
        `trace=${STRACE_SYSCALL_SPEC}`,
        "-s",
        "256",
        "-o",
        traceLog,
        "--",
        pythonBin,
        ...pytestArgs,
      ],
      {
        cwd: scopeRoot,
        env,
        stdio: "inherit",
      },
    );
    const rc = proc.status ?? 1;
    if (rc === 3 || rc === 4) {
      return runPlainFallback(`strace-instrumented pytest exited with code ${rc}`);
    }
    if (rc === 0 && NodeFS.existsSync(graphPath) && NodeFS.existsSync(traceLog)) {
      const mergeProc = spawnSync(
        pythonBin,
        [
          "-m",
          "sfci_py.strace_tracer",
          "--merge",
          traceLog,
          markerMap,
          graphPath,
          gitRoot,
          scopeRoot,
        ],
        { cwd: scopeRoot, env: baseEnv, stdio: "inherit" },
      );
      if (mergeProc.status !== 0) {
        process.stderr.write(
          `sfci: strace_tracer --merge failed (exit ${mergeProc.status ?? 1}); discarding incomplete graph.\n`,
        );
        NodeFS.rmSync(graphPath, { force: true });
        return { exitCode: 0, graphSaved: false };
      }
    }
    return { exitCode: rc, graphSaved: rc === 0 && NodeFS.existsSync(graphPath) };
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
    const env = {
      ...process.env,
      PYTHONDONTWRITEBYTECODE: "1",
      SFCI_GIT_ROOT: gitRoot,
      SFCI_SCOPE_ROOT: scopeRoot,
      SFCI_INPUT_PYTHON_BIN: pythonBin,
      PYTHONPATH: [PY_ADAPTER_DIR, scopeRoot, process.env["PYTHONPATH"]].filter(Boolean).join(":"),
    };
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

async function main(): Promise<void> {
  const t0 = performance.now();
  const requestedMode = process.env["SFCI_INPUT_MODE"] || "auto";
  const requestedLang = process.env["SFCI_INPUT_LANGUAGE"] || "auto";
  const scope = process.env["SFCI_INPUT_SCOPE"] || ".";
  const graphRel = process.env["SFCI_INPUT_GRAPH_PATH"] || ".sfci/graph.json";
  const vitestConfig = process.env["SFCI_INPUT_VITEST_CONFIG"] || undefined;
  const extraPytestArgs = parseExtraArgs(process.env["SFCI_INPUT_PYTEST_ARGS"]);
  const extraNodeTestArgs = parseExtraArgs(process.env["SFCI_INPUT_NODE_TEST_ARGS"]);
  const extraCargoArgs = parseExtraArgs(process.env["SFCI_INPUT_CARGO_ARGS"]);
  const canaryRate = Math.max(
    0,
    Math.min(1, Number(process.env["SFCI_INPUT_CANARY_RATE"] || "0") || 0),
  );

  const scopeRoot = NodePath.resolve(process.cwd(), scope);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const scopeRel = NodePath.relative(gitRoot, scopeRoot).replaceAll("\\", "/") || ".";
  const graphPath = validateGraphPath(scopeRoot, gitRoot, graphRel);
  const lang = detectLanguage(scopeRoot, requestedLang);
  const mode = resolveMode(requestedMode);

  setOutput("mode", mode);
  setOutput("language", lang);

  if (mode === "record") {
    let rc = 0;
    let totalTests = 0;
    let graphSaved = false;
    try {
      if (lang === "python") {
        const pyBin = resolvePythonBin(scopeRoot, gitRoot);
        const rec = runPythonRecord(pyBin, scopeRoot, gitRoot, graphPath, extraPytestArgs);
        rc = rec.exitCode;
        graphSaved = rec.graphSaved;
        if (rc === 0 && graphSaved && NodeFS.existsSync(graphPath)) {
          const loaded = new JsonGraphStore().load(graphPath);
          totalTests = loaded ? loaded.tests.length : 0;
        }
      } else if (lang === "vitest") {
        try {
          const g = await recordVitestGraph(scopeRoot, graphPath, vitestConfig);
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
            const plain = runVitestFiles(scopeRoot, gitRoot, undefined, vitestConfig);
            rc = plain.exitCode;
            totalTests = plain.totalCount;
            graphSaved = false;
          }
        }
      } else if (lang === "rust") {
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
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      rc = 1;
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
    setOutput("run-all", "true");
    setOutput("total-tests", String(totalTests));
    setOutput("selected-tests", String(totalTests));
    setOutput("skipped-tests", "0");
    setOutput("skip-pct", "0.0");
    setOutput("wall-seconds", wallS);
    setOutput("should-save-cache", shouldSave ? "true" : "false");

    writeSummary([
      "## sfci Summary",
      "",
      "| Mode | Language | Total Tests | Selected | Skipped | Wall Time | Cache Saved |",
      "| --- | --- | ---: | ---: | ---: | ---: | --- |",
      `| record | ${lang} | ${totalTests} | ${totalTests} | 0 (0.0%) | ${wallS}s | ${shouldSave ? "yes" : "no"} |`,
    ]);
    process.exitCode = rc;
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
    const { exitCode, stats } = runPythonSelect(
      pyBin,
      scopeRoot,
      gitRoot,
      graphPath,
      Boolean(graph),
      canaryRate,
      extraPytestArgs,
    );
    const wallS = ((performance.now() - t0) / 1000).toFixed(2);
    const totalTests = stats?.totalTests ?? 0;
    const selectedTests = stats?.selectedTests ?? totalTests;
    const skippedTests = stats?.skippedTests ?? 0;
    const runAll = !graph || (stats?.runAll ?? true);
    const skipPct = totalTests === 0 ? 0 : Math.round((skippedTests / totalTests) * 1000) / 10;

    setOutput("run-all", runAll ? "true" : "false");
    setOutput("total-tests", String(totalTests));
    setOutput("selected-tests", String(selectedTests));
    setOutput("skipped-tests", String(skippedTests));
    setOutput("skip-pct", skipPct.toFixed(1));
    setOutput("wall-seconds", wallS);
    setOutput("should-save-cache", "false");

    const summaryLines = [
      "## sfci Summary",
      "",
      "| Mode | Language | Total Tests | Selected | Skipped | Wall Time |",
      "| --- | --- | ---: | ---: | ---: | ---: |",
      `| select | ${lang} | ${totalTests} | ${selectedTests} | ${skippedTests} (${skipPct.toFixed(1)}%) | ${wallS}s |`,
    ];
    const reason = loadFailureReason ?? stats?.runAllReason;
    if (runAll && reason) {
      summaryLines.push("", `Fail-open reason: \`${reason}\``);
    } else if (skippedTests === 0 && totalTests > 0) {
      summaryLines.push("", "Skip reason: all tests were selected by changed inputs.");
    }
    writeSummary(summaryLines);
    process.exitCode = exitCode;
    return;
  }

  // Vitest, node-test, or Rust selection
  const discovered =
    lang === "vitest"
      ? reconcileVitestTests(scopeRoot, gitRoot, graph, vitestConfig)
      : lang === "rust"
        ? discoverRustTests(scopeRoot, gitRoot)
        : discoverNodeTestFiles(scopeRoot, gitRoot);

  let plan: SelectionPlan;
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
    const snapshot = buildWorkspaceSnapshot(graph, scopeRoot, discovered, vitestConfig);
    const hasher = new CompositeAstHasher(scopeRoot);
    plan = await selectAffectedTests(graph, snapshot, hasher);
    plan = applyCanaryAudit(plan, discovered, canaryRate);
  }

  let rc = 0;
  let effectiveRunAll = plan.runAll;
  let effectiveReason = plan.runAllReason;
  let reportedTotal = plan.totalCount;
  let reportedSelected = plan.selected.length;
  let reportedSkipped = plan.skippedCount;

  if (lang === "vitest") {
    if (plan.runAll) {
      const res = runVitestFiles(scopeRoot, gitRoot, undefined, vitestConfig);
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
    } else if (plan.selected.length > 0) {
      // Execute whole selected test files WITHOUT -t (100% sound for describe() blocks)
      const selectedFiles = [...new Set(plan.selected.map((s) => s.file))].sort();
      const selectedFileSet = new Set(selectedFiles);
      const fileExpandedSelected = discovered.filter((t) => selectedFileSet.has(t.file)).length;
      reportedSelected = Math.max(plan.selected.length, fileExpandedSelected);
      reportedSkipped = Math.max(0, reportedTotal - reportedSelected);

      const res = runVitestFiles(scopeRoot, gitRoot, selectedFiles, vitestConfig);
      if (res.exitCode === 0 && res.executedCount === 0 && res.skippedCount === 0) {
        process.stderr.write(
          "sfci: executed-count invariant violated (Vitest executed 0 tests for selected files); failing open to full suite.\n",
        );
        effectiveRunAll = true;
        effectiveReason = "executed-count invariant violated (0 tests executed)";
        const fallback = runVitestFiles(scopeRoot, gitRoot, undefined, vitestConfig);
        reportedSelected = reportedTotal;
        reportedSkipped = 0;
        rc =
          fallback.exitCode === 0 && fallback.executedCount === 0 && fallback.skippedCount === 0
            ? 1
            : fallback.exitCode;
      } else {
        rc = res.exitCode;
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
    } else if (plan.selected.length > 0) {
      const selectedIds = [...new Set(plan.selected.map((s) => s.testId))].sort();
      const res = runSelectedRustTargets(scopeRoot, selectedIds, extraCargoArgs);
      rc = res.exitCode;
    }
  } else {
    // node-test: align full-run fallback discovery with recording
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
    } else if (plan.selected.length > 0) {
      const selectedFiles = [...new Set(plan.selected.map((s) => s.file))].sort();
      const res = runSelectedNodeTests(scopeRoot, gitRoot, selectedFiles, extraNodeTestArgs);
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
  setOutput("skip-pct", skipPct.toFixed(1));
  setOutput("wall-seconds", wallS);
  setOutput("should-save-cache", "false");

  const summaryLines = [
    "## sfci Summary",
    "",
    "| Mode | Language | Total Tests | Selected | Skipped | Wall Time |",
    "| --- | --- | ---: | ---: | ---: | ---: |",
    `| select | ${lang} | ${reportedTotal} | ${reportedSelected} | ${reportedSkipped} (${skipPct.toFixed(1)}%) | ${wallS}s |`,
  ];
  if (effectiveRunAll && effectiveReason) {
    summaryLines.push("", `Fail-open reason: \`${effectiveReason}\``);
  } else if (plan.selected.length > 0) {
    const sampleReasons = plan.selected.slice(0, 5).map((s) => `${s.testId} (${s.why})`);
    summaryLines.push("", `Selected sample: ${sampleReasons.join("; ")}`);
  } else if (reportedTotal > 0) {
    summaryLines.push("", "Skip reason: 0 tests affected by changed inputs.");
  }
  writeSummary(summaryLines);
  process.exitCode = rc;
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
  process.exitCode = 1;
});
