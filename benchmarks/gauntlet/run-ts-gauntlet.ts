#!/usr/bin/env node
/**
 * sfci Adversarial Battle-Test Gauntlet (TypeScript + Vitest V8) - 8 cases.
 *
 * Verifies:
 *   1. Real Vitest V8 Profiler.startPreciseCoverage recording
 *   2. Ground truth actually fails on every bug case (no vacuous passes)
 *   3. Unified CLI selection catches 100% of failing tests
 *   4. Executing ONLY the selected subset in a fresh Vitest process reproduces the failure
 *   5. Precision floors enforce that "run everything" cannot pass
 */
import { execFileSync, spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const SFCI_ROOT = NodePath.resolve(THIS_DIR, "../..");
const CLI_PATH = NodePath.join(SFCI_ROOT, "src/cli.ts");
const VITEST_BIN = NodePath.join(SFCI_ROOT, "node_modules/.bin/vitest");

interface TsCase {
  name: string;
  expectFail: boolean;
  minSkipPct?: number;
  mutate: () => void;
}

function createTsBattleRepo(root: string): void {
  NodeFS.mkdirSync(NodePath.join(root, "src"), { recursive: true });
  NodeFS.writeFileSync(
    NodePath.join(root, "package.json"),
    JSON.stringify({ name: "sfci-ts-gauntlet", type: "module" }, null, 2),
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "tsconfig.json"),
    JSON.stringify(
      {
        compilerOptions: {
          target: "ES2022",
          module: "ESNext",
          useDefineForClassFields: true,
          experimentalDecorators: true,
          emitDecoratorMetadata: true,
        },
      },
      null,
      2,
    ),
  );

  const utilsFns = Array.from(
    { length: 6 },
    (_, i) => `export function util_${i}(x: number): number { return x + ${i}; }`,
  ).join("\n");

  NodeFS.writeFileSync(
    NodePath.join(root, "src/utils.ts"),
    `${utilsFns}\nexport function safeRead(obj: { b?: { c?: number } } | null) {\n  return obj?.b?.c ?? -1;\n}\n`,
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "src/ns.ts"),
    `export namespace Pricing {\n  export const tax = 10;\n}\nexport function getTax() { return Pricing.tax; }\n`,
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "src/fields.ts"),
    `export class Base {\n  x = 42;\n}\nexport class Child extends Base {\n  declare x: number;\n}\nexport function readChildX() { return new Child().x; }\n`,
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "src/decorators.ts"),
    `export const ROUTES: string[] = [];\nfunction route(path: string) {\n  return function (_target: unknown, _key: string) {\n    ROUTES.push(path);\n  };\n}\nexport class Api {\n  @route("/v1")\n  ping() { return "pong"; }\n}\n`,
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "src/suite.test.ts"),
    [
      'import { expect, test } from "vitest";',
      'import { util_0, util_1, util_2, util_3, util_4, util_5, safeRead } from "./utils.ts";',
      'import { getTax } from "./ns.ts";',
      'import { readChildX } from "./fields.ts";',
      'import { Api, ROUTES } from "./decorators.ts";',
      'test("util_0", () => { expect(util_0(10)).toBe(10); });',
      'test("util_1", () => { expect(util_1(10)).toBe(11); });',
      'test("util_2", () => { expect(util_2(10)).toBe(12); });',
      'test("util_3", () => { expect(util_3(10)).toBe(13); });',
      'test("util_4", () => { expect(util_4(10)).toBe(14); });',
      'test("util_5", () => { expect(util_5(10)).toBe(15); });',
      'test("optchain", () => { expect(safeRead(null)).toBe(-1); });',
      'test("namespace", () => { expect(getTax()).toBe(10); });',
      'test("declare_field", () => { expect(readChildX()).toBe(42); });',
      'test("decorator", () => { expect(new Api().ping()).toBe("pong"); expect(ROUTES).toContain("/v1"); });',
    ].join("\n") + "\n",
  );
}

function runVitest(root: string, testNames?: string[]): { ok: boolean; failedIds: string[] } {
  const args = ["run", "--reporter=json"];
  if (testNames && testNames.length > 0) {
    const pattern = testNames.map((n) => `^${n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`).join("|");
    args.push("-t", pattern);
  }
  const proc = spawnSync(VITEST_BIN, args, {
    cwd: root,
    encoding: "utf-8",
  });
  const stdout = proc.stdout || "";
  const jsonStart = stdout.indexOf("{");
  if (jsonStart === -1) {
    // Parse/compile error before test execution fails the whole suite
    return { ok: false, failedIds: ["<suite-load-error>"] };
  }
  try {
    const report = JSON.parse(stdout.slice(jsonStart)) as {
      success: boolean;
      testResults: Array<{
        name: string;
        status: string;
        assertionResults: Array<{ title: string; status: string }>;
      }>;
    };
    const failedIds: string[] = [];
    for (const fileRes of report.testResults ?? []) {
      const rel = NodePath.relative(root, fileRes.name).replaceAll("\\", "/");
      if (fileRes.status === "failed" && (fileRes.assertionResults?.length ?? 0) === 0) {
        failedIds.push(`${rel}::<load-error>`);
      }
      for (const ar of fileRes.assertionResults ?? []) {
        if (ar.status === "failed") {
          failedIds.push(`${rel}::${ar.title}`);
        }
      }
    }
    return { ok: report.success && proc.status === 0, failedIds };
  } catch {
    return { ok: false, failedIds: ["<suite-load-error>"] };
  }
}

function main(): number {
  const root = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-gauntlet-ts-"));
  try {
    createTsBattleRepo(root);
    execFileSync("git", ["init", "-q"], { cwd: root });
    execFileSync("git", ["config", "user.email", "sfci@example.com"], { cwd: root });
    execFileSync("git", ["config", "user.name", "sfci"], { cwd: root });
    execFileSync("git", ["add", "."], { cwd: root });
    execFileSync("git", ["commit", "-q", "-m", "baseline"], { cwd: root });

    const baselineRun = runVitest(root);
    if (!baselineRun.ok) {
      throw new Error(`TS baseline failed: ${JSON.stringify(baselineRun)}`);
    }

    const graphPath = NodePath.join(root, ".sfci/graph.json");
    execFileSync("node", [CLI_PATH, "record-vitest", "--repo", root, "--graph", graphPath], {
      encoding: "utf-8",
    });
    const graph = JSON.parse(NodeFS.readFileSync(graphPath, "utf-8")) as { tests: unknown[] };
    const totalTests = graph.tests.length;

    const snapshotFiles = new Map<string, Buffer>();
    const walk = (dir: string) => {
      for (const ent of NodeFS.readdirSync(dir, { withFileTypes: true })) {
        if (ent.name === ".git" || ent.name === ".sfci" || ent.name === "node_modules") continue;
        const full = NodePath.join(dir, ent.name);
        if (ent.isDirectory()) walk(full);
        else snapshotFiles.set(NodePath.relative(root, full), NodeFS.readFileSync(full));
      }
    };
    walk(root);

    const resetRepo = () => {
      for (const [rel, buf] of snapshotFiles.entries()) {
        NodeFS.writeFileSync(NodePath.join(root, rel), buf);
      }
    };

    const edit = (rel: string, oldStr: string, newStr: string) => {
      const p = NodePath.join(root, rel);
      const txt = NodeFS.readFileSync(p, "utf-8");
      if (!txt.includes(oldStr)) throw new Error(`Pattern not found in ${rel}: ${oldStr}`);
      NodeFS.writeFileSync(p, txt.replace(oldStr, newStr));
    };

    const cases: TsCase[] = [
      {
        name: "TS01. Comment + pure type annotation edit only",
        expectFail: false,
        minSkipPct: 90,
        mutate: () =>
          edit(
            "src/utils.ts",
            "export function util_0(x: number): number { return x + 0; }",
            "type Num = number;\n// benign comment\nexport function util_0(x: Num): Num { return x + 0; }",
          ),
      },
      {
        name: "TS02. Single function bug in 6-fn utils.ts (util_2)",
        expectFail: true,
        minSkipPct: 70,
        mutate: () => edit("src/utils.ts", "return x + 2;", "return x + 999;"),
      },
      {
        name: "TS03. Optional chaining a?.b?.c changed to a.b.c",
        expectFail: true,
        minSkipPct: 70,
        mutate: () => edit("src/utils.ts", "return obj?.b?.c ?? -1;", "return obj.b.c ?? -1;"),
      },
      {
        name: "TS04. Runtime namespace value mutated (Pricing.tax)",
        expectFail: true,
        mutate: () => edit("src/ns.ts", "export const tax = 10;", "export const tax = 99;"),
      },
      {
        name: "TS05. declare class field changed to runtime field",
        expectFail: true,
        mutate: () => edit("src/fields.ts", "declare x: number;", "x: number;"),
      },
      {
        name: "TS06. Decorator argument mutated (@route('/v1')->'/v2')",
        expectFail: true,
        mutate: () => edit("src/decorators.ts", '@route("/v1")', '@route("/v2")'),
      },
      {
        name: "TS07. Syntax/parse error in imported source file (fail open)",
        expectFail: true,
        mutate: () => edit("src/utils.ts", "return x + 1;", "return x + (((;"),
      },
    ];

    let failedCases = 0;
    let missedTotal = 0;
    let vacuousCases = 0;
    let precisionFailures = 0;

    for (const c of cases) {
      resetRepo();
      c.mutate();
      const gt = runVitest(root);
      if (c.expectFail && gt.ok) {
        vacuousCases++;
        failedCases++;
        console.log(`VACUOUS | expected TS failure but 0 failed | ${c.name}`);
        continue;
      }

      const selOut = execFileSync(
        "node",
        [CLI_PATH, "select", "--repo", root, "--graph", graphPath],
        { encoding: "utf-8" },
      );
      const plan = JSON.parse(selOut) as {
        selected: Array<{ testId: string; name: string }>;
      };
      const selectedIds = new Set(plan.selected.map((s) => s.testId));
      const skipPct = Math.round(((totalTests - selectedIds.size) / totalTests) * 1000) / 10;

      // For load-error cases (syntax error), any non-empty selection reproduces the failure
      const isLoadError = gt.failedIds.some((id) => id.includes("<load-error>") || id.includes("<suite-load-error>"));
      const missed = isLoadError
        ? selectedIds.size === 0
          ? gt.failedIds
          : []
        : gt.failedIds.filter((id) => !selectedIds.has(id));

      // Verify executing ONLY the selected subset actually reproduces the failure
      let subsetReproduced = true;
      if (c.expectFail) {
        if (selectedIds.size === 0) {
          subsetReproduced = false;
        } else {
          const subsetNames = plan.selected.map((s) => s.name);
          const subRun = runVitest(root, subsetNames);
          subsetReproduced = !subRun.ok;
        }
      }

      const precisionOk = c.minSkipPct === undefined || skipPct >= c.minSkipPct;
      if (!precisionOk) precisionFailures++;

      const casePassed = missed.length === 0 && subsetReproduced && precisionOk;
      if (!casePassed) {
        failedCases++;
        missedTotal += missed.length;
      }
      const status = casePassed
        ? "PASS"
        : !precisionOk
          ? `PREC(<${c.minSkipPct}%)`
          : !subsetReproduced
            ? "NO_REPRO"
            : `FAIL(${missed.join(",")})`;
      console.log(
        `${status.padEnd(10)} | fail=${String(gt.failedIds.length).padStart(2)} | sel=${String(selectedIds.size).padStart(2)}/${totalTests} (skip ${skipPct.toFixed(1).padStart(5)}%) | ${c.name}`,
      );
    }

    resetRepo();
    console.log(
      `\nTS SUMMARY: ${cases.length - failedCases}/${cases.length} cases passed (failed_cases=${failedCases}, missed_tests=${missedTotal}, vacuous=${vacuousCases}, precision_failures=${precisionFailures}).`,
    );
    return failedCases === 0 ? 0 : 1;
  } finally {
    NodeFS.rmSync(root, { recursive: true, force: true });
  }
}

process.exitCode = main();
