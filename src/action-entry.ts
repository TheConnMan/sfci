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
import { buildWorkspaceSnapshot, CompositeAstHasher } from "./adapters/shared/runtime.ts";
import { JsonGraphStore } from "./adapters/store/json-store.ts";
import {
  discoverNodeTestFiles,
  recordNodeTestGraph,
  runSelectedNodeTests,
} from "./adapters/ts/node-test-runner.ts";
import {
  reconcileVitestTests,
  recordVitestGraph,
  runVitestFiles,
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

type Lang = "python" | "vitest" | "node-test";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function detectLanguage(scopeRoot: string, requested: string): Lang {
  const norm = requested.toLowerCase();
  if (norm === "python" || norm === "pytest") return "python";
  if (norm === "vitest") return "vitest";
  if (norm === "node" || norm === "node-test") return "node-test";
  if (norm === "ts" || norm === "js") {
    const pkgPath = NodePath.join(scopeRoot, "package.json");
    if (NodeFS.existsSync(pkgPath)) {
      const pkg = NodeFS.readFileSync(pkgPath, "utf-8");
      if (pkg.includes("vitest")) return "vitest";
    }
    return "node-test";
  }
  const pkgPath = NodePath.join(scopeRoot, "package.json");
  if (NodeFS.existsSync(pkgPath)) {
    const pkg = NodeFS.readFileSync(pkgPath, "utf-8");
    if (pkg.includes("vitest") && !pkg.includes('"name": "sfci"')) return "vitest";
    return "node-test";
  }
  if (
    NodeFS.existsSync(NodePath.join(scopeRoot, "pyproject.toml")) ||
    NodeFS.existsSync(NodePath.join(scopeRoot, "pytest.ini")) ||
    NodeFS.existsSync(NodePath.join(scopeRoot, "requirements.txt"))
  ) {
    return "python";
  }
  return "python";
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
    const runAll = typeof raw["runAll"] === "boolean" ? raw["runAll"] : false;
    const runAllReason = typeof raw["runAllReason"] === "string" ? raw["runAllReason"] : undefined;
    return { totalTests, selectedTests, skippedTests, executedCount, runAll, runAllReason };
  } catch {
    return undefined;
  }
}

function parseExtraArgs(raw: string | undefined): string[] {
  if (!raw?.trim()) return [];
  return raw.trim().split(/\s+/).filter(Boolean);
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
  "openat,open,stat,lstat,newfstatat,statx,readlink,readlinkat,getdents,getdents64,connect,sendto,recvfrom,execve,fork,vfork,clone";

function runPythonRecord(
  pythonBin: string,
  scopeRoot: string,
  gitRoot: string,
  graphPath: string,
  extraPytestArgs: string[],
): number {
  const baseEnv: Record<string, string | undefined> = {
    ...process.env,
    PYTHONDONTWRITEBYTECODE: "1",
    SFCI_GIT_ROOT: gitRoot,
    PYTHONPATH: [PY_ADAPTER_DIR, scopeRoot, process.env["PYTHONPATH"]].filter(Boolean).join(":"),
  };
  const pytestArgs = [
    "-m",
    "pytest",
    "-p",
    "sfci_py.pytest_sfci",
    `--sfci-record=${graphPath}`,
    ...extraPytestArgs,
  ];

  if (!isStraceUsable()) {
    const proc = spawnSync(pythonBin, pytestArgs, {
      cwd: scopeRoot,
      env: baseEnv,
      stdio: "inherit",
    });
    return proc.status ?? 1;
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
    if (rc === 0 && NodeFS.existsSync(graphPath) && NodeFS.existsSync(traceLog)) {
      spawnSync(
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
    }
    return rc;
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
      PYTHONPATH: [PY_ADAPTER_DIR, scopeRoot, process.env["PYTHONPATH"]].filter(Boolean).join(":"),
    };
    const args = hasValidGraph
      ? [
          "-m",
          "pytest",
          "-p",
          "sfci_py.pytest_sfci",
          `--sfci-select=${graphPath}`,
          `--sfci-canary-rate=${canaryRate}`,
          `--sfci-stats-out=${statsPath}`,
          ...extraPytestArgs,
        ]
      : ["-m", "pytest", ...extraPytestArgs];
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
    if (rawRc === 5 && stats && stats.totalTests > 0 && stats.selectedTests === 0) {
      exitCode = 0;
    } else if (rawRc === 0 && stats && stats.selectedTests > 0 && stats.executedCount === 0) {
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
  const canaryRate = Math.max(
    0,
    Math.min(1, Number(process.env["SFCI_INPUT_CANARY_RATE"] || "0") || 0),
  );

  const scopeRoot = NodePath.resolve(process.cwd(), scope);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(scopeRoot) ?? scopeRoot;
  const graphPath = NodePath.resolve(scopeRoot, graphRel);
  const lang = detectLanguage(scopeRoot, requestedLang);
  const mode = resolveMode(requestedMode);

  setOutput("mode", mode);
  setOutput("language", lang);

  if (mode === "record") {
    let rc = 0;
    let totalTests = 0;
    try {
      if (lang === "python") {
        const pyBin = resolvePythonBin(scopeRoot, gitRoot);
        rc = runPythonRecord(pyBin, scopeRoot, gitRoot, graphPath, extraPytestArgs);
        if (rc === 0 && NodeFS.existsSync(graphPath)) {
          const loaded = new JsonGraphStore().load(graphPath);
          totalTests = loaded ? loaded.tests.length : 0;
        }
      } else if (lang === "vitest") {
        const g = await recordVitestGraph(scopeRoot, graphPath, vitestConfig);
        totalTests = g.tests.length;
      } else {
        const g = await recordNodeTestGraph(scopeRoot, graphPath);
        totalTests = g.tests.length;
      }
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      rc = 1;
    }

    const wallS = ((performance.now() - t0) / 1000).toFixed(2);
    const shouldSave = rc === 0 && NodeFS.existsSync(graphPath) && isDefaultBranchPush();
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

  // Select mode: load and strictly validate graph, failing open on any error
  let graph: DependencyGraph | undefined;
  let loadFailureReason: string | undefined;
  try {
    graph = new JsonGraphStore().load(graphPath);
    if (!graph) loadFailureReason = `cache miss: ${graphRel} not found`;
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
    }
    writeSummary(summaryLines);
    process.exitCode = exitCode;
    return;
  }

  // Vitest or node-test selection
  const discovered =
    lang === "vitest"
      ? reconcileVitestTests(scopeRoot, gitRoot, graph)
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
  } else {
    const snapshot = buildWorkspaceSnapshot(graph, scopeRoot, discovered);
    const hasher = new CompositeAstHasher(scopeRoot);
    plan = await selectAffectedTests(graph, snapshot, hasher);
    plan = applyCanaryAudit(plan, discovered, canaryRate);
  }

  let rc = 0;
  let effectiveRunAll = plan.runAll;
  let effectiveReason = plan.runAllReason;

  if (lang === "vitest") {
    if (plan.runAll) {
      const res = runVitestFiles(scopeRoot, gitRoot, undefined, vitestConfig);
      rc = res.exitCode;
      if (rc === 0 && res.executedCount === 0 && discovered.length > 0) {
        process.stderr.write("sfci: Vitest executed 0 tests on full run; failing.\n");
        rc = 1;
      }
    } else if (plan.selected.length > 0) {
      // Execute whole selected test files WITHOUT -t (100% sound for describe() blocks)
      const selectedFiles = [...new Set(plan.selected.map((s) => s.file))].sort();
      const res = runVitestFiles(scopeRoot, gitRoot, selectedFiles, vitestConfig);
      if (res.exitCode === 0 && res.executedCount === 0) {
        process.stderr.write(
          "sfci: executed-count invariant violated (Vitest executed 0 tests for selected files); failing open to full suite.\n",
        );
        effectiveRunAll = true;
        effectiveReason = "executed-count invariant violated (0 tests executed)";
        const fallback = runVitestFiles(scopeRoot, gitRoot, undefined, vitestConfig);
        rc = fallback.exitCode === 0 && fallback.executedCount === 0 ? 1 : fallback.exitCode;
      } else {
        rc = res.exitCode;
      }
    }
  } else {
    // node-test
    if (discovered.length === 0) {
      // Never silently exit 0 when discovery finds 0 files; delegate to native node --test
      effectiveRunAll = true;
      effectiveReason = "0 test files discovered; falling back to native node --test";
      const res = runSelectedNodeTests(scopeRoot, gitRoot);
      rc = res.exitCode;
    } else if (plan.runAll) {
      const allFiles = [...new Set(discovered.map((t) => t.file))].sort();
      const res = runSelectedNodeTests(scopeRoot, gitRoot, allFiles);
      rc = res.exitCode;
    } else if (plan.selected.length > 0) {
      const selectedFiles = [...new Set(plan.selected.map((s) => s.file))].sort();
      const res = runSelectedNodeTests(scopeRoot, gitRoot, selectedFiles);
      if (res.exitCode === 0 && res.executedCount === 0) {
        process.stderr.write(
          "sfci: executed-count invariant violated (node --test executed 0 tests); failing open.\n",
        );
        effectiveRunAll = true;
        effectiveReason = "executed-count invariant violated (0 tests executed)";
        const fallback = runSelectedNodeTests(scopeRoot, gitRoot);
        rc = fallback.exitCode;
      } else {
        rc = res.exitCode;
      }
    }
  }

  const wallS = ((performance.now() - t0) / 1000).toFixed(2);
  const skipPct =
    plan.totalCount === 0 ? 0 : Math.round((plan.skippedCount / plan.totalCount) * 1000) / 10;

  setOutput("run-all", effectiveRunAll ? "true" : "false");
  setOutput("total-tests", String(plan.totalCount));
  setOutput("selected-tests", String(plan.selected.length));
  setOutput("skipped-tests", String(plan.skippedCount));
  setOutput("skip-pct", skipPct.toFixed(1));
  setOutput("wall-seconds", wallS);
  setOutput("should-save-cache", "false");

  const summaryLines = [
    "## sfci Summary",
    "",
    "| Mode | Language | Total Tests | Selected | Skipped | Wall Time |",
    "| --- | --- | ---: | ---: | ---: | ---: |",
    `| select | ${lang} | ${plan.totalCount} | ${plan.selected.length} | ${plan.skippedCount} (${skipPct.toFixed(1)}%) | ${wallS}s |`,
  ];
  if (effectiveRunAll && effectiveReason) {
    summaryLines.push("", `Fail-open reason: \`${effectiveReason}\``);
  } else if (plan.selected.length > 0) {
    const sampleReasons = plan.selected.slice(0, 5).map((s) => `${s.testId} (${s.why})`);
    summaryLines.push("", `Selected sample: ${sampleReasons.join("; ")}`);
  }
  writeSummary(summaryLines);
  process.exitCode = rc;
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
  process.exitCode = 1;
});
