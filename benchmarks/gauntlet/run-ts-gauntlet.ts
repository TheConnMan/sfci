#!/usr/bin/env node
/**
 * sfci End-to-End Adversarial Battle-Test Gauntlet (TypeScript + Vitest V8) - 18 cases.
 *
 * Drives EVERY case through the REAL `src/action-entry.ts` pipeline (whole-file execution
 * without `-t`, fast git+fs reconciliation, executed-count invariant, monorepo scope,
 * syncBuiltinESMExports, corrupt-cache fail-open, and HMAC key non-leak check).
 */
import { execFileSync, spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const SFCI_ROOT = NodePath.resolve(THIS_DIR, "../..");
const ACTION_ENTRY = NodePath.join(SFCI_ROOT, "src/action-entry.ts");
const VITEST_BIN = NodePath.join(SFCI_ROOT, "node_modules/.bin/vitest");
const GAUNTLET_HMAC_KEY = "sfci-ts-gauntlet-hmac-key-never-leak";

interface TsCase {
  name: string;
  expectFail: boolean;
  minSkipPct?: number;
  mutate: () => void;
}

function createTsBattleRepo(root: string): void {
  NodeFS.mkdirSync(NodePath.join(root, "apps/web/src"), { recursive: true });
  NodeFS.mkdirSync(NodePath.join(root, "apps/web/config"), { recursive: true });
  NodeFS.mkdirSync(NodePath.join(root, "packages/shared"), { recursive: true });

  NodeFS.writeFileSync(
    NodePath.join(root, "package.json"),
    JSON.stringify({ name: "sfci-ts-monorepo", type: "module" }, null, 2),
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/package.json"),
    JSON.stringify({ name: "web", type: "module" }, null, 2),
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/tsconfig.json"),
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

  NodeFS.writeFileSync(
    NodePath.join(root, "packages/shared/lib.ts"),
    `export function sharedFactor() { return 7; }\n`,
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/config/rates.json"),
    JSON.stringify({ fee: 5 }),
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/utils.ts"),
    [
      "export function util_0(x: number): number { return x + 0; }",
      "export function util_1(x: number): number { return x + 1; }",
      "export function util_2(x: number): number { return x + 2; }",
      "export function safeRead(obj: { b?: { c?: number } } | null) { return obj?.b?.c ?? -1; }",
      "export function rawEscape() { return String.raw`\\n`; }",
      "export function dupA() { return 10; }",
      "export function dupB() { return 20; }",
      "export let mutableFlag = 1;",
    ].join("\n") + "\n",
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/exp.ts"),
    `export function greet() { return "hello"; }\n`,
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/café.mjs"),
    `export function espresso() { return "shot"; }\n`,
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/ns.ts"),
    `export namespace Pricing {\n  export const tax = 10;\n}\nexport function getTax() { return Pricing.tax; }\n`,
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/fields.ts"),
    `export class Base {\n  x = 42;\n}\nexport class Child extends Base {\n  declare x: number;\n}\nexport function readChildX() { return new Child().x; }\n`,
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/decorators.ts"),
    `export const ROUTES: string[] = [];\nfunction route(path: string) {\n  return function (_target: unknown, _key: string) {\n    ROUTES.push(path);\n  };\n}\nexport class Api {\n  @route("/v1")\n  ping() { return "pong"; }\n}\n`,
  );

  // Separate test files so function-level selection -> whole-file execution achieves high skip %
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/util0.test.ts"),
    `import { expect, test } from "vitest";\nimport { util_0 } from "./utils.ts";\ntest("u0", () => { expect(util_0(10)).toBe(10); });\n`,
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/util1.test.ts"),
    `import { expect, test } from "vitest";\nimport { util_1 } from "./utils.ts";\ntest("u1", () => { expect(util_1(10)).toBe(11); });\n`,
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/util2.test.ts"),
    `import { expect, test } from "vitest";\nimport { util_2 } from "./utils.ts";\ntest("u2", () => { expect(util_2(10)).toBe(12); });\n`,
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/optchain.test.ts"),
    `import { expect, test } from "vitest";\nimport { safeRead } from "./utils.ts";\ntest("opt", () => { expect(safeRead(null)).toBe(-1); });\n`,
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/raw.test.ts"),
    `import { expect, test } from "vitest";\nimport { rawEscape } from "./utils.ts";\ntest("raw", () => { expect(rawEscape()).toBe("\\\\n"); });\n`,
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/describe.test.ts"),
    [
      'import { describe, expect, it, test } from "vitest";',
      'import { dupA, dupB, mutableFlag } from "./utils.ts";',
      'import { sharedFactor } from "../../../packages/shared/lib.ts";',
      'import { greet } from "./exp.ts";',
      'import { espresso } from "./café.mjs";',
      'describe("outer", () => {',
      '  describe("inner", () => {',
      '    test("shared factor", () => { expect(sharedFactor()).toBe(7); });',
      '    test("same name", () => { expect(dupA()).toBe(10); });',
      '    test("same name", () => { expect(dupB()).toBe(20); });',
      '    it.each([[1, 1], [2, 2]])("param %i", (a, b) => { expect(a + mutableFlag).toBe(b + 1); });',
      '    test("named export", () => { expect(greet()).toBe("hello"); });',
      '    test("non-ascii", () => { expect(espresso()).toBe("shot"); });',
      "  });",
      "});",
    ].join("\n") + "\n",
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/ts-features.test.ts"),
    [
      'import { expect, test } from "vitest";',
      'import { getTax } from "./ns.ts";',
      'import { readChildX } from "./fields.ts";',
      'import { Api, ROUTES } from "./decorators.ts";',
      'test("namespace", () => { expect(getTax()).toBe(10); });',
      'test("declare_field", () => { expect(readChildX()).toBe(42); });',
      'test("decorator", () => { expect(new Api().ping()).toBe("pong"); expect(ROUTES).toContain("/v1"); });',
    ].join("\n") + "\n",
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/io.test.ts"),
    [
      'import { execSync } from "node:child_process";',
      'import { readFile } from "node:fs/promises";',
      'import * as NodePath from "node:path";',
      'import { expect, test } from "vitest";',
      'const cfgPath = NodePath.resolve(import.meta.dirname, "../config/rates.json");',
      'test("fs promises readFile", async () => {',
      '  const data = JSON.parse(await readFile(cfgPath, "utf-8"));',
      "  expect(data.fee).toBe(5);",
      "});",
      'test("child_process execSync", () => {',
      '  const out = execSync("echo ok", { encoding: "utf-8" }).trim();',
      '  expect(out).toBe("ok");',
      "});",
    ].join("\n") + "\n",
  );
}

function runActionEntry(
  scopeRoot: string,
  mode: "record" | "select",
): { exitCode: number; outputs: Record<string, string>; logs: string } {
  const ghOut = NodePath.join(
    NodeOS.tmpdir(),
    `sfci-ts-ghout-${process.pid}-${Math.random().toString(16).slice(2)}.txt`,
  );
  try {
    const proc = spawnSync("node", [ACTION_ENTRY], {
      cwd: SFCI_ROOT,
      encoding: "utf-8",
      env: {
        ...process.env,
        SFCI_INPUT_MODE: mode,
        SFCI_INPUT_LANGUAGE: "vitest",
        SFCI_INPUT_SCOPE: scopeRoot,
        SFCI_HMAC_KEY: GAUNTLET_HMAC_KEY,
        GITHUB_OUTPUT: ghOut,
      },
    });
    const outputs: Record<string, string> = {};
    if (NodeFS.existsSync(ghOut)) {
      for (const line of NodeFS.readFileSync(ghOut, "utf-8").split(/\r?\n/)) {
        const idx = line.indexOf("=");
        if (idx !== -1) outputs[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
    }
    return {
      exitCode: proc.status ?? 1,
      outputs,
      logs: `${proc.stdout ?? ""}\n${proc.stderr ?? ""}`,
    };
  } finally {
    NodeFS.rmSync(ghOut, { force: true });
  }
}

function runVitestGroundTruth(scopeRoot: string): boolean {
  const proc = spawnSync(VITEST_BIN, ["run"], { cwd: scopeRoot, encoding: "utf-8" });
  return proc.status === 0;
}

function main(): number {
  const root = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-gauntlet-ts-"));
  const scopeRoot = NodePath.join(root, "apps/web");
  try {
    createTsBattleRepo(root);
    execFileSync("git", ["init", "-q"], { cwd: root });
    execFileSync("git", ["config", "user.email", "sfci@example.com"], { cwd: root });
    execFileSync("git", ["config", "user.name", "sfci"], { cwd: root });
    execFileSync("git", ["add", "."], { cwd: root });
    execFileSync("git", ["commit", "-q", "-m", "baseline"], { cwd: root });

    if (!runVitestGroundTruth(scopeRoot)) {
      throw new Error("TS baseline failed!");
    }

    const rec = runActionEntry(scopeRoot, "record");
    if (rec.exitCode !== 0) {
      throw new Error(`TS action-entry record failed:\n${rec.logs}`);
    }

    const graphPath = NodePath.join(scopeRoot, ".sfci/graph.json");
    const rawGraphText = NodeFS.readFileSync(graphPath, "utf-8");

    // Plaintext HMAC key non-leak invariant
    if (rawGraphText.includes(GAUNTLET_HMAC_KEY) || rawGraphText.includes('"envHmacKey"')) {
      throw new Error("Plaintext SFCI_HMAC_KEY leaked into TS graph.json!");
    }

    // Verify nested describe() full ancestor chain + execSync unskippable recorded
    const graphObj = JSON.parse(rawGraphText) as {
      tests: Array<{ id: string; unskippable: boolean; assets: string[] }>;
    };
    const hasFullAncestor = graphObj.tests.some((t) =>
      t.id.includes("outer > inner > shared factor"),
    );
    if (!hasFullAncestor) {
      throw new Error("Full describe() ancestor chain not recorded in graph.json!");
    }
    const execTest = graphObj.tests.find((t) => t.id.includes("child_process execSync"));
    if (!execTest?.unskippable) {
      throw new Error("execSync test was not marked unskippable!");
    }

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
      const cleanup = (dir: string) => {
        for (const ent of NodeFS.readdirSync(dir, { withFileTypes: true })) {
          if (ent.name === ".git" || ent.name === ".sfci" || ent.name === "node_modules") continue;
          const full = NodePath.join(dir, ent.name);
          if (ent.isDirectory()) cleanup(full);
          else {
            const rel = NodePath.relative(root, full);
            if (!snapshotFiles.has(rel)) NodeFS.unlinkSync(full);
          }
        }
      };
      cleanup(root);
      for (const [rel, buf] of snapshotFiles.entries()) {
        const full = NodePath.join(root, rel);
        NodeFS.mkdirSync(NodePath.dirname(full), { recursive: true });
        NodeFS.writeFileSync(full, buf);
      }
      NodeFS.writeFileSync(graphPath, rawGraphText, "utf-8");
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
        minSkipPct: 80,
        mutate: () =>
          edit(
            "apps/web/src/utils.ts",
            "export function util_0(x: number): number { return x + 0; }",
            "type Num = number;\n// benign comment\nexport function util_0(x: Num): Num { return x + 0; }",
          ),
      },
      {
        name: "TS02. Single function bug in shared utils.ts (util_2)",
        expectFail: true,
        minSkipPct: 80,
        mutate: () => edit("apps/web/src/utils.ts", "return x + 2;", "return x + 999;"),
      },
      {
        name: "TS03. Optional chaining a?.b?.c changed to a.b.c",
        expectFail: true,
        minSkipPct: 80,
        mutate: () =>
          edit("apps/web/src/utils.ts", "return obj?.b?.c ?? -1;", "return obj.b.c ?? -1;"),
      },
      {
        name: "TS04. Runtime namespace value mutated (Pricing.tax)",
        expectFail: true,
        minSkipPct: 60,
        mutate: () => edit("apps/web/src/ns.ts", "export const tax = 10;", "export const tax = 99;"),
      },
      {
        name: "TS05. declare class field changed to runtime field",
        expectFail: true,
        minSkipPct: 60,
        mutate: () => edit("apps/web/src/fields.ts", "declare x: number;", "x: number;"),
      },
      {
        name: "TS06. Decorator argument mutated (@route('/v1')->'/v2')",
        expectFail: true,
        minSkipPct: 60,
        mutate: () => edit("apps/web/src/decorators.ts", '@route("/v1")', '@route("/v2")'),
      },
      {
        name: "TS07. Syntax/parse error in imported source file (fail open)",
        expectFail: true,
        mutate: () => edit("apps/web/src/utils.ts", "return x + 1;", "return x + (((;"),
      },
      {
        name: "TS08. Nested describe() block bug caught without -t",
        expectFail: true,
        minSkipPct: 50,
        mutate: () => edit("apps/web/src/utils.ts", "return 20;", "return 999;"),
      },
      {
        name: "TS09. Duplicate test names (1st duplicate dupA mutated)",
        expectFail: true,
        minSkipPct: 50,
        mutate: () => edit("apps/web/src/utils.ts", "return 10;", "return 888;"),
      },
      {
        name: "TS10. it.each parametrized test bug (mutableFlag)",
        expectFail: true,
        mutate: () => edit("apps/web/src/utils.ts", "export let mutableFlag = 1;", "export let mutableFlag = 9;"),
      },
      {
        name: "TS11. node:fs/promises readFile asset mutated (syncBuiltinESMExports)",
        expectFail: true,
        minSkipPct: 80,
        mutate: () =>
          NodeFS.writeFileSync(
            NodePath.join(root, "apps/web/config/rates.json"),
            JSON.stringify({ fee: 99 }),
          ),
      },
      {
        name: "TS12. node:child_process execSync test stays unskippable",
        expectFail: false,
        minSkipPct: 80,
        mutate: () =>
          edit("apps/web/src/utils.ts", "return x + 0;", "// comment\nreturn x + 0;"),
      },
      {
        name: "TS13. export default vs named export change",
        expectFail: true,
        minSkipPct: 50,
        mutate: () =>
          edit(
            "apps/web/src/exp.ts",
            'export function greet() { return "hello"; }',
            'export default function greet() { return "hello"; }',
          ),
      },
      {
        name: "TS14. let -> const change in module skeleton",
        expectFail: true,
        mutate: () =>
          edit(
            "apps/web/src/utils.ts",
            "export let mutableFlag = 1;",
            "export const mutableFlag = 2;",
          ),
      },
      {
        name: "TS15. String.raw template literal raw escape change",
        expectFail: true,
        minSkipPct: 80,
        mutate: () =>
          edit(
            "apps/web/src/utils.ts",
            "export function rawEscape() { return String.raw`\\n`; }",
            "export function rawEscape() { return String.raw`\\u000a`; }",
          ),
      },
      {
        name: "TS16. Monorepo scope apps/web cross-package edit (packages/shared/lib.ts)",
        expectFail: true,
        minSkipPct: 50,
        mutate: () => edit("packages/shared/lib.ts", "return 7;", "return 777;"),
      },
      {
        name: "TS17. Non-ASCII filename (café.mjs) edit",
        expectFail: true,
        minSkipPct: 50,
        mutate: () => edit("apps/web/src/café.mjs", 'return "shot";', 'return "decaf";'),
      },
      {
        name: "TS18. Unrecognized .snap file + corrupt {\"version\":2} cache fail open",
        expectFail: true,
        mutate: () => {
          NodeFS.writeFileSync(graphPath, '{"version": 2}', "utf-8");
          NodeFS.writeFileSync(NodePath.join(root, "apps/web/src/a.snap"), "snap v2\n");
          edit("apps/web/src/utils.ts", "return x + 0;", "return x + 42;");
        },
      },
    ];

    let failedCases = 0;
    let vacuousCases = 0;
    let precisionFailures = 0;

    for (const c of cases) {
      resetRepo();
      c.mutate();
      const gtOk = runVitestGroundTruth(scopeRoot);
      if (c.expectFail && gtOk) {
        vacuousCases++;
        failedCases++;
        console.log(`VACUOUS    | expected TS failure but 0 failed | ${c.name}`);
        continue;
      }

      const sel = runActionEntry(scopeRoot, "select");
      const totalCount = Number(sel.outputs["total-tests"] || 0);
      const selectedCount = Number(sel.outputs["selected-tests"] || 0);
      const skipPct = Number(sel.outputs["skip-pct"] || 0);

      const reproOk = c.expectFail ? sel.exitCode !== 0 : sel.exitCode === 0;
      const precisionOk = c.minSkipPct === undefined || skipPct >= c.minSkipPct;
      if (!precisionOk) precisionFailures++;

      const casePassed = reproOk && precisionOk;
      if (!casePassed) failedCases++;

      const status = casePassed
        ? "PASS"
        : !reproOk
          ? `FAIL(rc=${sel.exitCode})`
          : `PREC(<${c.minSkipPct}%)`;
      console.log(
        `${status.padEnd(10)} | rc=${sel.exitCode} | sel=${String(selectedCount).padStart(2)}/${String(totalCount).padStart(2)} (skip ${skipPct.toFixed(1).padStart(5)}%) | ${c.name}`,
      );
      if (!casePassed) {
        console.log(sel.logs.slice(-600));
      }
    }

    resetRepo();
    console.log(
      `\nTS SUMMARY: ${cases.length - failedCases}/${cases.length} cases passed (failed_cases=${failedCases}, vacuous=${vacuousCases}, precision_failures=${precisionFailures}).`,
    );
    return failedCases === 0 ? 0 : 1;
  } finally {
    NodeFS.rmSync(root, { recursive: true, force: true });
  }
}

process.exitCode = main();
