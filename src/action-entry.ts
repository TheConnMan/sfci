#!/usr/bin/env node
/**
 * GitHub Action entry point for sfci.
 *
 * Designed for 100% drop-in execution on stock cold GitHub Actions runners (ubuntu-latest)
 * with standard actions/cache. Never saves caches on PRs or failed runs, fails open on
 * missing/corrupt/stale caches, supports optional canary audits, and writes a clear
 * GitHub Step Summary.
 */
import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { selectAffectedTests } from "./domain/selector.ts";
import type { DependencyGraph, DiscoveredTest, SelectionPlan } from "./domain/types.ts";
import { buildWorkspaceSnapshot, CompositeAstHasher } from "./adapters/shared/runtime.ts";
import { JsonGraphStore } from "./adapters/store/json-store.ts";
import {
  discoverNodeTestFiles,
  recordNodeTestGraph,
  runSelectedNodeTests,
} from "./adapters/ts/node-test-runner.ts";
import { discoverVitestTests, recordVitestGraph } from "./adapters/ts/vitest-runner.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const SFCI_ROOT = NodePath.resolve(THIS_DIR, "..");
const PY_ADAPTER_DIR = NodePath.join(THIS_DIR, "adapters/python");

type Lang = "python" | "vitest" | "node-test";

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
  // auto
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
  const eventName = process.env.GITHUB_EVENT_NAME ?? "";
  if (eventName === "pull_request" || eventName === "pull_request_target") {
    return "select";
  }
  return "record";
}

function setOutput(key: string, value: string): void {
  const outPath = process.env.GITHUB_OUTPUT;
  if (outPath) {
    NodeFS.appendFileSync(outPath, `${key}=${value}\n`, "utf-8");
  }
}

function writeSummary(lines: string[]): void {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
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
  // Deterministic-ish shuffle using Math.random
  const pool = [...skipped];
  const added = [];
  for (let i = 0; i < canaryCount; i++) {
    const idx = Math.floor(Math.random() * pool.length);
    const pick = pool.splice(idx, 1)[0]!;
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

function resolveVitestBin(repoRoot: string): string {
  const local = NodePath.join(repoRoot, "node_modules/.bin/vitest");
  if (NodeFS.existsSync(local)) return local;
  const bundled = NodePath.join(SFCI_ROOT, "node_modules/.bin/vitest");
  if (NodeFS.existsSync(bundled)) return bundled;
  return "vitest";
}

function runPythonRecord(repoRoot: string, graphPath: string): number {
  const env = {
    ...process.env,
    PYTHONDONTWRITEBYTECODE: "1",
    PYTHONPATH: [PY_ADAPTER_DIR, repoRoot, process.env.PYTHONPATH].filter(Boolean).join(":"),
  };
  const proc = spawnSync("python3", ["-m", "pytest", "-p", "pytest_sfci", `--sfci-record=${graphPath}`], {
    cwd: repoRoot,
    env,
    stdio: "inherit",
  });
  return proc.status ?? 1;
}

function runPythonSelect(repoRoot: string, graphPath: string, hasValidGraph: boolean): number {
  const env = {
    ...process.env,
    PYTHONDONTWRITEBYTECODE: "1",
    PYTHONPATH: [PY_ADAPTER_DIR, repoRoot, process.env.PYTHONPATH].filter(Boolean).join(":"),
  };
  const args = hasValidGraph
    ? ["-m", "pytest", "-p", "pytest_sfci", `--sfci-select=${graphPath}`]
    : ["-m", "pytest"];
  const proc = spawnSync("python3", args, {
    cwd: repoRoot,
    env,
    stdio: "inherit",
  });
  return proc.status ?? 1;
}

async function main(): Promise<void> {
  const t0 = performance.now();
  const requestedMode = process.env.SFCI_INPUT_MODE || "auto";
  const requestedLang = process.env.SFCI_INPUT_LANGUAGE || "auto";
  const scope = process.env.SFCI_INPUT_SCOPE || ".";
  const graphRel = process.env.SFCI_INPUT_GRAPH_PATH || ".sfci/graph.json";
  const canaryRate = Math.max(0, Math.min(1, Number(process.env.SFCI_INPUT_CANARY_RATE || "0") || 0));

  const repoRoot = NodePath.resolve(process.cwd(), scope);
  const graphPath = NodePath.resolve(repoRoot, graphRel);
  const lang = detectLanguage(repoRoot, requestedLang);
  const mode = resolveMode(requestedMode);

  setOutput("mode", mode);
  setOutput("language", lang);

  if (mode === "record") {
    let rc = 0;
    let totalTests = 0;
    try {
      if (lang === "python") {
        rc = runPythonRecord(repoRoot, graphPath);
        if (rc === 0 && NodeFS.existsSync(graphPath)) {
          const g = JSON.parse(NodeFS.readFileSync(graphPath, "utf-8")) as DependencyGraph;
          totalTests = g.tests.length;
        }
      } else if (lang === "vitest") {
        const g = await recordVitestGraph(repoRoot, graphPath);
        totalTests = g.tests.length;
      } else {
        const g = await recordNodeTestGraph(repoRoot, graphPath);
        totalTests = g.tests.length;
      }
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      rc = 1;
    }

    const wallS = ((performance.now() - t0) / 1000).toFixed(2);
    const shouldSave = rc === 0 && NodeFS.existsSync(graphPath);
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

  // Select mode: load graph with fail-open on missing or corrupt cache
  let graph: DependencyGraph | undefined;
  let loadFailureReason: string | undefined;
  try {
    graph = new JsonGraphStore().load(graphPath);
    if (!graph) loadFailureReason = `cache miss: ${graphRel} not found`;
  } catch (err) {
    loadFailureReason = `corrupt or incompatible cache: ${err instanceof Error ? err.message : String(err)}`;
  }

  if (lang === "python") {
    // Let pytest_sfci handle live discovery + selection via src/cli.ts (or fail open to full pytest)
    const rc = runPythonSelect(repoRoot, graphPath, Boolean(graph));
    const wallS = ((performance.now() - t0) / 1000).toFixed(2);
    setOutput("run-all", graph ? "false" : "true");
    setOutput("wall-seconds", wallS);
    setOutput("should-save-cache", "false");
    writeSummary([
      "## sfci Summary",
      "",
      `Mode: **select** (${lang}) | Wall time: **${wallS}s**${loadFailureReason ? ` | Fail-open: ${loadFailureReason}` : ""}`,
    ]);
    process.exitCode = rc;
    return;
  }

  // Vitest or node-test selection
  const discovered =
    lang === "vitest" ? discoverVitestTests(repoRoot) : discoverNodeTestFiles(repoRoot);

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
    const snapshot = buildWorkspaceSnapshot(graph, repoRoot, discovered);
    const hasher = new CompositeAstHasher(repoRoot);
    plan = await selectAffectedTests(graph, snapshot, hasher);
    plan = applyCanaryAudit(plan, discovered, canaryRate);
  }

  let rc = 0;
  if (plan.selected.length > 0) {
    if (lang === "vitest") {
      const vitestBin = resolveVitestBin(repoRoot);
      const args = ["run"];
      if (!plan.runAll) {
        const files = [...new Set(plan.selected.map((s) => s.file))];
        const pattern = plan.selected
          .map((s) => `^${s.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`)
          .join("|");
        args.push(...files, "-t", pattern);
      }
      const proc = spawnSync(vitestBin, args, { cwd: repoRoot, stdio: "inherit" });
      rc = proc.status ?? 1;
    } else {
      const files = [...new Set(plan.selected.map((s) => s.file))];
      rc = runSelectedNodeTests(repoRoot, files);
    }
  }

  const wallS = ((performance.now() - t0) / 1000).toFixed(2);
  const skipPct =
    plan.totalCount === 0 ? 0 : Math.round((plan.skippedCount / plan.totalCount) * 1000) / 10;

  setOutput("run-all", plan.runAll ? "true" : "false");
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
  if (plan.runAll && plan.runAllReason) {
    summaryLines.push("", `Fail-open reason: \`${plan.runAllReason}\``);
  } else if (plan.selected.length > 0) {
    const sampleReasons = plan.selected.slice(0, 5).map((s) => `${s.testId} (${s.why})`);
    summaryLines.push("", `Selected sample: ${sampleReasons.join("; ")}`);
  }
  writeSummary(summaryLines);
  process.exitCode = rc;
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exitCode = 1;
});
