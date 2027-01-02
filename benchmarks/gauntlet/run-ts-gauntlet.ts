#!/usr/bin/env node
/**
 * sfci End-to-End Adversarial Battle-Test Gauntlet (TypeScript + Vitest V8 + Node).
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
import { JsonGraphStore } from "../../src/adapters/store/json-store.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const SFCI_ROOT = NodePath.resolve(THIS_DIR, "../..");
const ACTION_ENTRY = NodePath.join(SFCI_ROOT, "src/action-entry.ts");
const VITEST_BIN = NodePath.join(SFCI_ROOT, "node_modules/.bin/vitest");
const GAUNTLET_HMAC_KEY = "sfci-ts-gauntlet-hmac-key-never-leak";

interface TsCase {
  name: string;
  expectFail: boolean;
  expectRunAll?: boolean;
  expectExecutedTestSubstring?: string;
  minSkipPct?: number;
  mutate: () => void;
}

interface VitestJsonReport {
  testResults?: Array<{
    name?: string;
    status?: string;
    assertionResults?: Array<{
      fullName?: string;
      status?: string;
    }>;
  }>;
}

function parseVitestJsonReport(jsonPath: string): {
  failedIds: Set<string>;
  executedIds: Set<string>;
} {
  const failedIds = new Set<string>();
  const executedIds = new Set<string>();
  if (!NodeFS.existsSync(jsonPath)) return { failedIds, executedIds };
  try {
    const parsed = JSON.parse(NodeFS.readFileSync(jsonPath, "utf-8")) as VitestJsonReport;
    for (const suite of parsed.testResults ?? []) {
      const suiteName = suite.name ? NodePath.basename(suite.name) : "";
      const assertions = suite.assertionResults ?? [];
      let anyAssertionFailed = false;
      for (const a of assertions) {
        const id = `${suiteName}::${a.fullName ?? ""}`;
        if (a.status === "passed" || a.status === "failed") {
          executedIds.add(id);
        }
        if (a.status === "failed") {
          anyAssertionFailed = true;
          failedIds.add(id);
        }
      }
      if (suite.status === "failed" && !anyAssertionFailed) {
        failedIds.add(`${suiteName}::<suite-error>`);
      }
    }
  } catch {
    // ignore malformed json
  }
  return { failedIds, executedIds };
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
      "export function bumpFlag() { mutableFlag = mutableFlag + 0; return mutableFlag; }",
      "export const shadowedBar = function innerFoo(n: number) { return n + 5; };",
    ].join("\n") + "\n",
  );

  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/sym.ts"),
    [
      "const SYM = Symbol('calc');",
      "export class SymBox {",
      "  [SYM]() { return 42; }",
      "  run() { return this[SYM](); }",
      "}",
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
      'import { dupA, dupB, mutableFlag, bumpFlag } from "./utils.ts";',
      'import { sharedFactor } from "../../../packages/shared/lib.ts";',
      'import { greet } from "./exp.ts";',
      'import { espresso } from "./café.mjs";',
      'describe("outer", () => {',
      '  describe("inner", () => {',
      '    test("shared factor", () => { expect(sharedFactor()).toBe(7); });',
      '    test("same name", () => { expect(dupA()).toBe(10); });',
      '    test("same name", () => { expect(dupB()).toBe(20); });',
      '    it.each([[1, 1], [2, 2]])("param %i", (a, b) => { expect(a + mutableFlag).toBe(b + 1); });',
      '    test("bump let binding", () => { expect(bumpFlag()).toBe(1); });',
      '    test("named export", () => { expect(greet()).toBe("hello"); });',
      '    test("non-ascii", () => { expect(espresso()).toBe("shot"); });',
      "  });",
      "});",
    ].join("\n") + "\n",
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/v8-edge.test.ts"),
    [
      'import { expect, test } from "vitest";',
      'import { SymBox } from "./sym.ts";',
      'import { shadowedBar } from "./utils.ts";',
      'test("symbol anonymous method", () => { expect(new SymBox().run()).toBe(42); });',
      'test("named function expression", () => { expect(shadowedBar(5)).toBe(10); });',
    ].join("\n") + "\n",
  );
  NodeFS.writeFileSync(
    NodePath.join(root, "apps/web/src/open-sync.test.ts"),
    [
      'import { closeSync, openSync, readSync } from "node:fs";',
      'import * as NodePath from "node:path";',
      'import { expect, test } from "vitest";',
      'const cfgPath = NodePath.resolve(import.meta.dirname, "../config/rates.json");',
      'test("fs openSync read", () => {',
      '  const fd = openSync(cfgPath, "r");',
      "  const buf = Buffer.alloc(128);",
      "  const n = readSync(fd, buf, 0, 128, 0);",
      "  closeSync(fd);",
      '  expect(JSON.parse(buf.subarray(0, n).toString("utf-8")).fee).toBe(5);',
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
  extraEnv: Record<string, string> = {},
): {
  exitCode: number;
  outputs: Record<string, string>;
  logs: string;
  failedIds: Set<string>;
  executedIds: Set<string>;
} {
  const token = `${process.pid}-${Math.random().toString(16).slice(2)}`;
  const ghOut = NodePath.join(NodeOS.tmpdir(), `sfci-ts-ghout-${token}.txt`);
  const jsonOut = NodePath.join(NodeOS.tmpdir(), `sfci-ts-vjson-${token}.json`);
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
        SFCI_VITEST_JSON_OUT: jsonOut,
        ...extraEnv,
      },
    });
    const outputs: Record<string, string> = {};
    if (NodeFS.existsSync(ghOut)) {
      for (const line of NodeFS.readFileSync(ghOut, "utf-8").split(/\r?\n/)) {
        const idx = line.indexOf("=");
        if (idx !== -1) outputs[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
    }
    const { failedIds, executedIds } = parseVitestJsonReport(jsonOut);
    return {
      exitCode: proc.status ?? 1,
      outputs,
      logs: `${proc.stdout ?? ""}\n${proc.stderr ?? ""}`,
      failedIds,
      executedIds,
    };
  } finally {
    NodeFS.rmSync(ghOut, { force: true });
    NodeFS.rmSync(jsonOut, { force: true });
  }
}

function runVitestGroundTruth(scopeRoot: string): { ok: boolean; failedIds: Set<string> } {
  const jsonOut = NodePath.join(
    NodeOS.tmpdir(),
    `sfci-ts-gt-${process.pid}-${Math.random().toString(16).slice(2)}.json`,
  );
  try {
    const proc = spawnSync(
      VITEST_BIN,
      ["run", "--reporter=json", `--outputFile=${jsonOut}`],
      { cwd: scopeRoot, encoding: "utf-8" },
    );
    const { failedIds } = parseVitestJsonReport(jsonOut);
    return { ok: proc.status === 0, failedIds };
  } finally {
    NodeFS.rmSync(jsonOut, { force: true });
  }
}

function initGit(root: string): void {
  execFileSync("git", ["init", "-q"], { cwd: root });
  execFileSync("git", ["config", "user.email", "sfci@example.com"], { cwd: root });
  execFileSync("git", ["config", "user.name", "sfci"], { cwd: root });
  execFileSync("git", ["add", "."], { cwd: root });
  execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: root });
}

function runStandaloneTsCouncil3Cases(): number {
  let failures = 0;
  const report = (ok: boolean, label: string, detail = "") => {
    if (!ok) failures++;
    console.log(`${(ok ? "PASS" : "FAIL").padEnd(10)} | standalone       | ${label}`);
    if (!ok && detail) console.log(detail.slice(-500));
  };

  // TS20: custom vitest.config.ts include: ["**/*_test.ts"] + src/build/m.test.ts
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts20-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src/build"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "vitest.config.ts"),
        `export default { test: { include: ["**/*_test.ts", "**/*.test.ts"] } };\n`,
      );
      NodeFS.writeFileSync(NodePath.join(dir, "src/a.ts"), "export function fnA() { return 1; }\n");
      NodeFS.writeFileSync(NodePath.join(dir, "src/b.ts"), "export function fnB() { return 2; }\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/custom_test.ts"),
        `import { expect, test } from "vitest";\nimport { fnA } from "./a.ts";\ntest("a", () => { expect(fnA()).toBe(1); });\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/build/m.test.ts"),
        `import { expect, test } from "vitest";\nimport { fnB } from "../b.ts";\ntest("b", () => { expect(fnB()).toBe(2); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      NodeFS.writeFileSync(NodePath.join(dir, "src/a.ts"), "export function fnA() { return 9; }\n");
      const gtA = runVitestGroundTruth(dir);
      const selA = runActionEntry(dir, "select");
      const okA =
        gtA.failedIds.size > 0 &&
        selA.exitCode !== 0 &&
        [...gtA.failedIds].every((id) => selA.failedIds.has(id)) &&
        selA.outputs["selected-tests"] === "1";
      NodeFS.writeFileSync(NodePath.join(dir, "src/a.ts"), "export function fnA() { return 1; }\n");
      NodeFS.writeFileSync(NodePath.join(dir, "src/b.ts"), "export function fnB() { return 8; }\n");
      const gtB = runVitestGroundTruth(dir);
      const selB = runActionEntry(dir, "select");
      const okB =
        gtB.failedIds.size > 0 &&
        selB.exitCode !== 0 &&
        [...gtB.failedIds].every((id) => selB.failedIds.has(id)) &&
        selB.outputs["selected-tests"] === "1";
      report(
        rec.exitCode === 0 && okA && okB,
        "TS20. Custom vitest include (**/*_test.ts) + src/build/m.test.ts",
        selA.logs + selB.logs,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS21: user setupFiles order (unshift) captures env/asset read by user setupFile
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts21-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "boot.json"), JSON.stringify({ tag: "v1" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "user-setup.ts"),
        `import { readFileSync } from "node:fs";\nimport * as p from "node:path";\n(globalThis as Record<string, unknown>).__BOOT_TAG = JSON.parse(readFileSync(p.resolve(import.meta.dirname, "boot.json"), "utf-8")).tag;\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "vitest.config.ts"),
        `export default { test: { setupFiles: ["./user-setup.ts"] } };\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/boot.test.ts"),
        `import { expect, test } from "vitest";\ntest("boot tag", () => { expect((globalThis as Record<string, unknown>).__BOOT_TAG).toBe("v1"); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      NodeFS.writeFileSync(NodePath.join(dir, "boot.json"), JSON.stringify({ tag: "v2" }));
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      const ok =
        rec.exitCode === 0 &&
        gt.failedIds.size > 0 &&
        sel.exitCode !== 0 &&
        [...gt.failedIds].every((id) => sel.failedIds.has(id));
      report(ok, "TS21. User setupFiles order (unshift) captures boot asset", rec.logs + sel.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS22: Nested describe() beforeAll and afterAll IO/function deps
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts22-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "hook.json"), JSON.stringify({ ok: true }));
      NodeFS.writeFileSync(NodePath.join(dir, "src/h.ts"), "export function checkHook() { return 1; }\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/hooks.test.ts"),
        [
          'import { readFileSync } from "node:fs";',
          'import * as p from "node:path";',
          'import { afterAll, beforeAll, describe, expect, test } from "vitest";',
          'import { checkHook } from "./h.ts";',
          'describe("outer", () => {',
          "  let loaded = false;",
          '  describe("nested", () => {',
          '    beforeAll(() => { loaded = JSON.parse(readFileSync(p.resolve(import.meta.dirname, "../hook.json"), "utf-8")).ok; });',
          '    test("uses beforeAll", () => { expect(loaded).toBe(true); });',
          '    afterAll(() => { if (checkHook() !== 1) throw new Error("afterAll fail"); });',
          "  });",
          "});",
        ].join("\n") + "\n",
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      NodeFS.writeFileSync(NodePath.join(dir, "hook.json"), JSON.stringify({ ok: false }));
      const gt1 = runVitestGroundTruth(dir);
      const sel1 = runActionEntry(dir, "select");
      const ok1 =
        gt1.failedIds.size > 0 &&
        sel1.exitCode !== 0 &&
        [...gt1.failedIds].every((id) => sel1.failedIds.has(id));
      NodeFS.writeFileSync(NodePath.join(dir, "hook.json"), JSON.stringify({ ok: true }));
      NodeFS.writeFileSync(NodePath.join(dir, "src/h.ts"), "export function checkHook() { return 2; }\n");
      const gt2 = runVitestGroundTruth(dir);
      const sel2 = runActionEntry(dir, "select");
      const ok2 =
        gt2.failedIds.size > 0 &&
        sel2.exitCode !== 0 &&
        [...gt2.failedIds].every((id) => sel2.failedIds.has(id));
      report(
        rec.exitCode === 0 && ok1 && ok2,
        "TS22. Nested describe() beforeAll and afterAll deps captured",
        sel1.logs + sel2.logs,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS26: worker_threads.Worker marked unskippable
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts26-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/w.test.ts"),
        [
          'import { Worker } from "node:worker_threads";',
          'import { expect, test } from "vitest";',
          'test("spawns worker", async () => {',
          '  const val = await new Promise<number>((resolve, reject) => {',
          '    const w = new Worker("const { parentPort } = require(\'node:worker_threads\'); parentPort.postMessage(42);", { eval: true });',
          '    w.on("message", resolve);',
          '    w.on("error", reject);',
          "  });",
          "  expect(val).toBe(42);",
          "});",
        ].join("\n") + "\n",
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      const g = JSON.parse(NodeFS.readFileSync(NodePath.join(dir, ".sfci/graph.json"), "utf-8")) as {
        tests: Array<{ unskippable: boolean }>;
      };
      report(rec.exitCode === 0 && g.tests[0]?.unskippable === true, "TS26. worker_threads.Worker marked unskippable", rec.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS27: Gitignored core/dist/i.js monorepo dep mutation
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts27-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "core/dist"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "app/src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, ".gitignore"), "core/dist/\n");
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "core/dist/i.js"), "export function distVal() { return 10; }\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "app/src/dist.test.ts"),
        `import { expect, test } from "vitest";\nimport { distVal } from "../../core/dist/i.js";\ntest("dist", () => { expect(distVal()).toBe(10); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(NodePath.join(dir, "app"), "record");
      NodeFS.writeFileSync(NodePath.join(dir, "core/dist/i.js"), "export function distVal() { return 99; }\n");
      const gt = runVitestGroundTruth(NodePath.join(dir, "app"));
      const sel = runActionEntry(NodePath.join(dir, "app"), "select");
      const ok =
        rec.exitCode === 0 &&
        gt.failedIds.size > 0 &&
        sel.exitCode !== 0 &&
        [...gt.failedIds].every((id) => sel.failedIds.has(id));
      report(ok, "TS27. Gitignored core/dist/i.js monorepo dep mutation caught", rec.logs + sel.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS28: Unused side-effect import removed under node-test
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts28-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "side-effect.ts"),
        `export const unused = 1;\n(globalThis as Record<string, unknown>).__SE_LOADED = true;\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "entry.ts"),
        `import { unused } from "./side-effect.ts";\nexport function isLoaded() { return Boolean((globalThis as Record<string, unknown>).__SE_LOADED); }\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "entry.test.ts"),
        `import assert from "node:assert/strict";\nimport { test } from "node:test";\nimport { isLoaded } from "./entry.ts";\ntest("side effect", () => { assert.equal(isLoaded(), true); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(
        NodePath.join(dir, "entry.ts"),
        `export function isLoaded() { return Boolean((globalThis as Record<string, unknown>).__SE_LOADED); }\n`,
      );
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      report(rec.exitCode === 0 && sel.exitCode !== 0, "TS28. Unused side-effect import removed under node-test", rec.logs + sel.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS29: node-test full-run fallback executes dist/b.test.cjs
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts29-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "dist"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "dist/b.test.cjs"),
        `const { test } = require("node:test");\nconst assert = require("node:assert/strict");\ntest("dist cjs", () => { assert.equal(1, 2); });\n`,
      );
      initGit(dir);
      // Select with missing cache -> full-run fallback must execute unfiltered native `node --test` and catch dist/b.test.cjs
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      report(sel.exitCode !== 0 && sel.outputs["run-all"] === "true", "TS29. node-test full-run fallback executes dist/b.test.cjs", sel.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS30: graph-path: sfci-graph.json rejected (never caches '.')
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts30-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "a.test.ts"),
        `import { expect, test } from "vitest";\ntest("ok", () => { expect(1).toBe(1); });\n`,
      );
      initGit(dir);
      const res = runActionEntry(dir, "record", { SFCI_INPUT_GRAPH_PATH: "sfci-graph.json" });
      report(res.exitCode !== 0 && res.logs.includes("Invalid graph-path"), "TS30. graph-path: sfci-graph.json rejected (never caches '.')", res.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS31: Vitest config swap (PRICE=1 -> PRICE=2) fails open via config provenance
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts31-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "vitest.a.ts"),
        `export default { define: { __PRICE__: "1" } };\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "vitest.b.ts"),
        `export default { define: { __PRICE__: "2" } };\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "price.test.ts"),
        `import { expect, test } from "vitest";\ndeclare const __PRICE__: number;\ntest("price", () => { expect(__PRICE__).toBe(1); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_VITEST_CONFIG: "vitest.a.ts" });
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_VITEST_CONFIG: "vitest.b.ts" });
      report(rec.exitCode === 0 && sel.exitCode !== 0 && sel.outputs["run-all"] === "true", "TS31. Vitest config swap (PRICE=1->2) fails open via provenance", rec.logs + sel.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS32: language: auto on Python repo with prettier package.json (and error on dual-language repo)
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts32-"));
    try {
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "py-with-prettier", devDependencies: { prettier: "^3.0.0" } }),
      );
      NodeFS.writeFileSync(NodePath.join(dir, "test_py.py"), "def test_ok(): assert 1 == 1\n");
      initGit(dir);
      const venvPy = NodePath.join(SFCI_ROOT, ".venv/bin/python");
      const pyEnv: Record<string, string> = {
        SFCI_INPUT_LANGUAGE: "auto",
        SFCI_DISABLE_STRACE: "1",
        ...(NodeFS.existsSync(venvPy) ? { SFCI_INPUT_PYTHON_BIN: venvPy } : {}),
      };
      const pyOnly = runActionEntry(dir, "record", pyEnv);
      NodeFS.writeFileSync(
        NodePath.join(dir, "extra.test.ts"),
        `import { test } from "node:test"; test("x", () => {});\n`,
      );
      const dual = runActionEntry(dir, "record", pyEnv);
      report(
        pyOnly.exitCode === 0 &&
          pyOnly.outputs["language"] === "python" &&
          dual.exitCode !== 0 &&
          dual.logs.includes("Ambiguous language"),
        "TS32. language: auto picks python with prettier package.json and errors on dual-language",
        pyOnly.logs + dual.logs,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  return failures;
}

function runStandaloneTsCouncil4Cases(): number {
  let failures = 0;
  const report = (ok: boolean, label: string, detail = "") => {
    if (!ok) failures++;
    console.log(`${(ok ? "PASS" : "FAIL").padEnd(10)} | council4         | ${label}`);
    if (!ok && detail) console.log(detail.slice(-500));
  };

  // TS34: Vitest test.globalSetup transitive helper edit fails open (run-all=true)
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts34-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "gs-helper.ts"),
        `export function seedPort() { return "8080"; }\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "global-setup.ts"),
        `import { seedPort } from "./gs-helper.ts";\nexport function setup() { process.env.SFCI_GS_PORT = seedPort(); }\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "vitest.config.ts"),
        `export default { test: { globalSetup: ["./global-setup.ts"] } };\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/gs.test.ts"),
        `import { expect, test } from "vitest";\ntest("gs port", () => { expect(process.env.SFCI_GS_PORT).toBe("8080"); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      NodeFS.writeFileSync(
        NodePath.join(dir, "gs-helper.ts"),
        `export function seedPort() { return "9090"; }\n`,
      );
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      const ok =
        rec.exitCode === 0 &&
        gt.failedIds.size > 0 &&
        sel.exitCode !== 0 &&
        sel.outputs["run-all"] === "true" &&
        [...gt.failedIds].every((id) => sel.failedIds.has(id));
      report(ok, "TS34. Vitest test.globalSetup transitive helper edit fails open", rec.logs + sel.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS35: Vitest import-time Object.keys(process.env) skips when env unchanged AND catches new env var
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts35-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/env-enum.ts"),
        `export const KEYS = Object.keys(process.env).filter((k) => k.startsWith("APP_"));\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/enum.test.ts"),
        `import { expect, test } from "vitest";\nimport { KEYS } from "./env-enum.ts";\ntest("enum", () => { expect(KEYS.length).toBe(0); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      const selClean = runActionEntry(dir, "select");
      const selAdded = runActionEntry(dir, "select", { APP_BOOM: "1" });
      const ok =
        rec.exitCode === 0 &&
        selClean.exitCode === 0 &&
        selClean.outputs["selected-tests"] === "0" &&
        selAdded.exitCode !== 0 &&
        selAdded.failedIds.size > 0;
      report(
        ok,
        "TS35. Vitest import-time Object.keys(process.env) skips unchanged env and catches added key",
        rec.logs + selClean.logs + selAdded.logs,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS36: Vitest sequence.hooks: "list" afterAll mutation caught
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts36-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "vitest.config.ts"),
        `export default { test: { sequence: { hooks: "list" } } };\n`,
      );
      NodeFS.writeFileSync(NodePath.join(dir, "src/after.ts"), `export function check() { return 1; }\n`);
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/list.test.ts"),
        `import { afterAll, expect, test } from "vitest";\nimport { check } from "./after.ts";\ntest("ok", () => { expect(1).toBe(1); });\nafterAll(() => { if (check() !== 1) throw new Error("afterAll broke"); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      NodeFS.writeFileSync(NodePath.join(dir, "src/after.ts"), `export function check() { return 2; }\n`);
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      const ok =
        rec.exitCode === 0 &&
        gt.failedIds.size > 0 &&
        sel.exitCode !== 0 &&
        [...gt.failedIds].every((id) => sel.failedIds.has(id));
      report(ok, 'TS36. Vitest sequence.hooks: "list" afterAll mutation caught', rec.logs + sel.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS37: Vitest source-read-as-text (.ts read as raw asset catches comment edit)
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts37-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "src/app.ts"), `export const x = 1;\n`);
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/lint.test.ts"),
        `import { readFileSync } from "node:fs";\nimport * as p from "node:path";\nimport { expect, test } from "vitest";\ntest("no todo", () => { expect(readFileSync(p.resolve(import.meta.dirname, "app.ts"), "utf-8")).not.toContain("TODO"); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      NodeFS.writeFileSync(NodePath.join(dir, "src/app.ts"), `// TODO fix\nexport const x = 1;\n`);
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      const ok =
        rec.exitCode === 0 &&
        gt.failedIds.size > 0 &&
        sel.exitCode !== 0 &&
        [...gt.failedIds].every((id) => sel.failedIds.has(id));
      report(ok, "TS37. Vitest source-read-as-text (.ts raw asset catches comment edit)", rec.logs + sel.logs);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS38: Node node-test source-read-as-text (.ts read as raw asset catches comment edit)
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts38-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "app.ts"), `export const x = 1;\n`);
      NodeFS.writeFileSync(
        NodePath.join(dir, "lint.test.ts"),
        `import assert from "node:assert/strict";\nimport { readFileSync } from "node:fs";\nimport * as p from "node:path";\nimport { test } from "node:test";\ntest("no todo", () => { assert.equal(readFileSync(p.resolve(import.meta.dirname, "app.ts"), "utf-8").includes("TODO"), false); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(NodePath.join(dir, "app.ts"), `// TODO fix\nexport const x = 1;\n`);
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      report(
        rec.exitCode === 0 && sel.exitCode !== 0,
        "TS38. Node node-test source-read-as-text (.ts raw asset catches comment edit)",
        rec.logs + sel.logs,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS39: Symlink linkdir -> . graph-path rejected
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts39-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "a.test.ts"),
        `import { test } from "node:test"; test("ok", () => {});\n`,
      );
      NodeFS.symlinkSync(".", NodePath.join(dir, "linkdir"));
      initGit(dir);
      const res = runActionEntry(dir, "record", {
        SFCI_INPUT_LANGUAGE: "node-test",
        SFCI_INPUT_GRAPH_PATH: "linkdir/graph.json",
      });
      report(
        res.exitCode !== 0 && res.logs.includes("symlink"),
        "TS39. Symlink linkdir -> . graph-path rejected",
        res.logs,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS40: node-test .spec.cjs full-run fallback executes .spec.cjs
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts40-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "check.spec.cjs"),
        `const { test } = require("node:test");\nconst assert = require("node:assert/strict");\ntest("spec cjs", () => { assert.equal(1, 2); });\n`,
      );
      initGit(dir);
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      report(
        sel.exitCode !== 0 && sel.outputs["run-all"] === "true",
        "TS40. node-test .spec.cjs full-run fallback executes .spec.cjs",
        sel.logs,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS41: node-test recursive readdirSync nested .md addition + GITHUB_REF env read tracked
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts41-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "docs/sub"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "docs/sub/a.md"), "# a\n");
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "docs.test.ts"),
        [
          'import assert from "node:assert/strict";',
          'import { readdirSync } from "node:fs";',
          'import * as p from "node:path";',
          'import { test } from "node:test";',
          'test("docs count", () => {',
          '  const entries = readdirSync(p.resolve(import.meta.dirname, "docs"), { recursive: true });',
          '  assert.equal(entries.filter((e) => String(e).endsWith(".md")).length, 1);',
          "});",
        ].join("\n") + "\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "ref.test.ts"),
        [
          'import assert from "node:assert/strict";',
          'import { test } from "node:test";',
          'test("github ref", () => {',
          '  assert.equal(process.env.GITHUB_REF || "refs/heads/main", "refs/heads/main");',
          "});",
        ].join("\n") + "\n",
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", {
        SFCI_INPUT_LANGUAGE: "node-test",
        GITHUB_REF: "refs/heads/main",
      });
      NodeFS.writeFileSync(NodePath.join(dir, "docs/sub/b.md"), "# b\n");
      const sel1 = runActionEntry(dir, "select", {
        SFCI_INPUT_LANGUAGE: "node-test",
        GITHUB_REF: "refs/heads/main",
      });
      NodeFS.unlinkSync(NodePath.join(dir, "docs/sub/b.md"));
      const sel2 = runActionEntry(dir, "select", {
        SFCI_INPUT_LANGUAGE: "node-test",
        GITHUB_REF: "refs/heads/feature",
      });
      report(
        rec.exitCode === 0 && sel1.exitCode !== 0 && sel2.exitCode !== 0,
        "TS41. node-test recursive readdirSync nested .md + GITHUB_REF env read tracked",
        sel1.logs + sel2.logs,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS42: Vitest it.concurrent attribution catches dependency edit while skipping unrelated file
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts42-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "ts42", type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/math.ts"),
        [
          "export function addA(x: number): number { return x + 1; }",
          "export function addB(x: number): number { return x + 2; }",
        ].join("\n") + "\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/other.ts"),
        "export function otherVal(): number { return 7; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/concurrent.test.ts"),
        [
          'import { expect, it } from "vitest";',
          'import { addA, addB } from "./math.ts";',
          "const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));",
          'it.concurrent("conc A", async () => { await wait(20); expect(addA(10)).toBe(11); });',
          'it.concurrent("conc B", async () => { await wait(5); expect(addB(10)).toBe(12); });',
        ].join("\n") + "\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/unrelated.test.ts"),
        [
          'import { expect, test } from "vitest";',
          'import { otherVal } from "./other.ts";',
          'test("unrelated", () => { expect(otherVal()).toBe(7); });',
        ].join("\n") + "\n",
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/math.ts"),
        [
          "export function addA(x: number): number { return x + 99; }",
          "export function addB(x: number): number { return x + 2; }",
        ].join("\n") + "\n",
      );
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      const missed = [...gt.failedIds].filter((id) => !sel.failedIds.has(id));
      const skipPct = Number(sel.outputs["skip-pct"] || 0);
      report(
        rec.exitCode === 0 &&
          !gt.ok &&
          gt.failedIds.size > 0 &&
          sel.exitCode !== 0 &&
          missed.length === 0 &&
          sel.outputs["run-all"] !== "true" &&
          skipPct >= 25,
        "TS42. Vitest it.concurrent attribution catches dependency edit and skips unrelated test",
        `gt=${JSON.stringify([...gt.failedIds])} sel=${JSON.stringify([...sel.failedIds])} skipPct=${skipPct}\n${rec.logs}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS43: tsconfig.json paths alias (@/...) import mutation caught by sfci
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts43-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "ts43", type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "tsconfig.json"),
        JSON.stringify(
          {
            compilerOptions: {
              target: "ES2022",
              module: "ESNext",
              baseUrl: ".",
              paths: {
                "@/*": ["./src/*"],
              },
            },
          },
          null,
          2,
        ),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "vitest.config.ts"),
        [
          'import * as NodePath from "node:path";',
          'import * as NodeURL from "node:url";',
          "const here = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));",
          "export default {",
          "  resolve: {",
          '    alias: { "@": NodePath.join(here, "src") },',
          "  },",
          "};",
        ].join("\n") + "\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/aliased.ts"),
        "export function aliasedFn(): number { return 42; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/other.ts"),
        "export function otherFn(): number { return 1; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/alias.test.ts"),
        [
          'import { expect, test } from "vitest";',
          'import { aliasedFn } from "@/aliased";',
          'test("aliased", () => { expect(aliasedFn()).toBe(42); });',
        ].join("\n") + "\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/other.test.ts"),
        [
          'import { expect, test } from "vitest";',
          'import { otherFn } from "./other.ts";',
          'test("other", () => { expect(otherFn()).toBe(1); });',
        ].join("\n") + "\n",
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      const graphObj = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      const aliasRec = graphObj?.tests.find((t) => t.file === "src/alias.test.ts");
      const trackedAliasMod = Boolean(aliasRec?.modules.includes("src/aliased.ts"));

      NodeFS.writeFileSync(
        NodePath.join(dir, "src/aliased.ts"),
        "export function aliasedFn(): number { return 999; }\n",
      );
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      const missed = [...gt.failedIds].filter((id) => !sel.failedIds.has(id));
      const skipPct = Number(sel.outputs["skip-pct"] || 0);
      report(
        rec.exitCode === 0 &&
          trackedAliasMod &&
          !gt.ok &&
          gt.failedIds.size > 0 &&
          sel.exitCode !== 0 &&
          missed.length === 0 &&
          skipPct >= 40,
        "TS43. tsconfig.json paths alias (@/...) import mutation caught by sfci",
        `trackedAliasMod=${trackedAliasMod} skipPct=${skipPct} missed=${JSON.stringify(missed)}\n${rec.logs}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS44: process.dlopen native addon load auto-marks test unskippable and catches external bug
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts44-"));
    const extDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts44-ext-"));
    const extFlag = NodePath.join(extDir, "state.txt");
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
      NodeFS.writeFileSync(extFlag, "ok");
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "ts44", type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/native.test.ts"),
        [
          'import * as NodeFS from "node:fs";',
          'import * as NodePath from "node:path";',
          'import { expect, test } from "vitest";',
          'test("dlopen native addon", () => {',
          "  try {",
          `    process.dlopen({ exports: {} } as unknown as NodeModule, NodePath.join(import.meta.dirname, "custom.node"));`,
          "  } catch {",
          "    // expected ERR_DLOPEN_FAILED for dummy addon path",
          "  }",
          `  expect(NodeFS.readFileSync(${JSON.stringify(extFlag)}, "utf-8")).toBe("ok");`,
          "});",
        ].join("\n") + "\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "src/clean.test.ts"),
        'import { expect, test } from "vitest";\ntest("clean", () => { expect(1 + 1).toBe(2); });\n',
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      const graphObj = JSON.parse(
        NodeFS.readFileSync(NodePath.join(dir, ".sfci/graph.json"), "utf-8"),
      ) as { tests: Array<{ file: string; unskippable: boolean }> };
      const nativeRec = graphObj.tests.find((t) => t.file === "src/native.test.ts");
      const cleanRec = graphObj.tests.find((t) => t.file === "src/clean.test.ts");
      const markedUnskippable =
        nativeRec?.unskippable === true && cleanRec?.unskippable === false;

      // Mutate external file outside repo (zero repo files changed)
      NodeFS.writeFileSync(extFlag, "broken");
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      const missed = [...gt.failedIds].filter((id) => !sel.failedIds.has(id));
      const skipPct = Number(sel.outputs["skip-pct"] || 0);
      report(
        rec.exitCode === 0 &&
          markedUnskippable &&
          !gt.ok &&
          gt.failedIds.size > 0 &&
          sel.exitCode !== 0 &&
          missed.length === 0 &&
          skipPct >= 40,
        "TS44. process.dlopen native addon auto-marks unskippable and catches external failure",
        `markedUnskippable=${markedUnskippable} skipPct=${skipPct} missed=${JSON.stringify(missed)}\n${rec.logs}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
      NodeFS.rmSync(extDir, { recursive: true, force: true });
    }
  }

  // TS45: Vitest test.projects multi-project config records and selects cleanly
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts45-"));
    try {
      NodeFS.mkdirSync(NodePath.join(dir, "proj-a/src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(dir, "proj-b/src"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(dir, "package.json"),
        JSON.stringify({ name: "ts45", type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "vitest.config.ts"),
        [
          "export default {",
          "  test: {",
          "    projects: [",
          '      { test: { name: "proj-a", include: ["proj-a/**/*.test.ts"] } },',
          '      { test: { name: "proj-b", include: ["proj-b/**/*.test.ts"] } },',
          "    ],",
          "  },",
          "};",
        ].join("\n") + "\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "proj-a/src/a.ts"),
        "export function valA(): number { return 10; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "proj-a/a.test.ts"),
        'import { expect, test } from "vitest";\nimport { valA } from "./src/a.ts";\ntest("a", () => { expect(valA()).toBe(10); });\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "proj-b/src/b.ts"),
        "export function valB(): number { return 20; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "proj-b/b.test.ts"),
        'import { expect, test } from "vitest";\nimport { valB } from "./src/b.ts";\ntest("b", () => { expect(valB()).toBe(20); });\n',
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      const graphObj = JSON.parse(
        NodeFS.readFileSync(NodePath.join(dir, ".sfci/graph.json"), "utf-8"),
      ) as { tests: Array<{ file: string }> };
      const recordedBoth =
        graphObj.tests.some((t) => t.file === "proj-a/a.test.ts") &&
        graphObj.tests.some((t) => t.file === "proj-b/b.test.ts");

      NodeFS.writeFileSync(
        NodePath.join(dir, "proj-a/src/a.ts"),
        "export function valA(): number { return 99; }\n",
      );
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      const missed = [...gt.failedIds].filter((id) => !sel.failedIds.has(id));
      const skipPct = Number(sel.outputs["skip-pct"] || 0);
      report(
        rec.exitCode === 0 &&
          recordedBoth &&
          !gt.ok &&
          gt.failedIds.size > 0 &&
          sel.exitCode !== 0 &&
          missed.length === 0 &&
          skipPct >= 40,
        "TS45. Vitest test.projects multi-project config records and selects cleanly",
        `recordedBoth=${recordedBoth} skipPct=${skipPct} missed=${JSON.stringify(missed)}\n${rec.logs}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS46/TS47: the same IO recording hooks ship for Vitest and node-test, so drive both
  for (const language of ["vitest", "node-test"] as const) {
    const extraEnv = { SFCI_INPUT_LANGUAGE: language };
    const header =
      language === "vitest"
        ? 'import { test } from "vitest";'
        : 'import { test } from "node:test";';
    const writeUnrelated = (dir: string) =>
      NodeFS.writeFileSync(
        NodePath.join(dir, "unrelated.test.ts"),
        `${header}\ntest("unrelated", () => {});\n`,
      );
    const groundTruthFails = (dir: string): boolean =>
      language === "vitest"
        ? runVitestGroundTruth(dir).failedIds.size > 0
        : spawnSync("node", ["--test"], { cwd: dir, encoding: "utf-8" }).status !== 0;

    // TS46: replacing the symlink a test read (CLAUDE.md -> AGENTS.md) with a regular file
    {
      const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts46-"));
      try {
        NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
        NodeFS.writeFileSync(NodePath.join(dir, "AGENTS.md"), "shared rules\n");
        NodeFS.symlinkSync("AGENTS.md", NodePath.join(dir, "CLAUDE.md"));
        NodeFS.writeFileSync(
          NodePath.join(dir, "rules.test.ts"),
          [
            header,
            'import { readFileSync } from "node:fs";',
            'import * as p from "node:path";',
            'test("rules", () => {',
            '  const text = readFileSync(p.resolve(import.meta.dirname, "CLAUDE.md"), "utf-8");',
            '  if (text !== "shared rules\\n") throw new Error("rules diverged");',
            "});",
          ].join("\n") + "\n",
        );
        writeUnrelated(dir);
        initGit(dir);
        const rec = runActionEntry(dir, "record", extraEnv);
        const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
        const assets = graph?.tests.find((t) => t.file === "rules.test.ts")?.assets ?? [];

        NodeFS.unlinkSync(NodePath.join(dir, "CLAUDE.md"));
        NodeFS.writeFileSync(NodePath.join(dir, "CLAUDE.md"), "different rules\n");
        const gtFails = groundTruthFails(dir);
        const sel = runActionEntry(dir, "select", extraEnv);
        report(
          rec.exitCode === 0 &&
            assets.includes("CLAUDE.md") &&
            assets.includes("AGENTS.md") &&
            gtFails &&
            sel.exitCode !== 0 &&
            sel.outputs["run-all"] !== "true" &&
            sel.outputs["selected-tests"] === "1",
          `TS46. ${language}: symlinked asset replaced by a regular file caught`,
          `assets=${JSON.stringify(assets)} gtFails=${gtFails} out=${JSON.stringify(sel.outputs)}\n${sel.logs}`,
        );
      } finally {
        NodeFS.rmSync(dir, { recursive: true, force: true });
      }
    }

    // TS47: a repo whose own path contains "rollup" must not exempt its native addons, and a
    // workspace package linked into node_modules under a toolchain name must not either
    {
      const base = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts47-"));
      const dir = NodePath.join(base, "rollup-plugin-x");
      const extFlag = NodePath.join(base, "state.txt");
      try {
        NodeFS.mkdirSync(NodePath.join(dir, "packages/rollup"), { recursive: true });
        NodeFS.mkdirSync(NodePath.join(dir, "node_modules/esbuild"), { recursive: true });
        NodeFS.writeFileSync(extFlag, "ok");
        NodeFS.writeFileSync(NodePath.join(dir, ".gitignore"), "node_modules\n");
        NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
        for (const addon of [
          "native.node",
          "packages/rollup/native.node",
          "node_modules/esbuild/native.node",
        ]) {
          NodeFS.writeFileSync(NodePath.join(dir, addon), "not a real addon");
        }
        NodeFS.symlinkSync("../packages/rollup", NodePath.join(dir, "node_modules/rollup"));
        const writeAddonTest = (name: string, addon: string, readsFlag: boolean) =>
          NodeFS.writeFileSync(
            NodePath.join(dir, `${name}.test.ts`),
            [
              header,
              'import { readFileSync } from "node:fs";',
              'import * as p from "node:path";',
              `test("${name}", () => {`,
              "  try {",
              `    process.dlopen({ exports: {} } as unknown as NodeModule, p.join(import.meta.dirname, ${JSON.stringify(addon)}));`,
              "  } catch {",
              "    // the dummy addon never loads; only the dlopen call matters",
              "  }",
              readsFlag
                ? `  if (readFileSync(${JSON.stringify(extFlag)}, "utf-8") !== "ok") throw new Error("external state changed");`
                : "  void readFileSync;",
              "});",
            ].join("\n") + "\n",
          );
        writeAddonTest("own", "native.node", true);
        writeAddonTest("linked", "node_modules/rollup/native.node", true);
        writeAddonTest("toolchain", "node_modules/esbuild/native.node", false);
        initGit(dir);
        const rec = runActionEntry(dir, "record", extraEnv);
        const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
        const flags = Object.fromEntries(
          (graph?.tests ?? []).map((t) => [t.file.replace(".test.ts", ""), t.unskippable]),
        );

        NodeFS.writeFileSync(extFlag, "broken");
        const gtFails = groundTruthFails(dir);
        const sel = runActionEntry(dir, "select", extraEnv);
        report(
          rec.exitCode === 0 &&
            flags["own"] === true &&
            flags["linked"] === true &&
            flags["toolchain"] === false &&
            gtFails &&
            sel.exitCode !== 0 &&
            sel.outputs["selected-tests"] === "2",
          `TS47. ${language}: native addon in a rollup-named repo path is unskippable`,
          `flags=${JSON.stringify(flags)} gtFails=${gtFails} out=${JSON.stringify(sel.outputs)}\n${rec.logs}\n${sel.logs}`,
        );
      } finally {
        NodeFS.rmSync(base, { recursive: true, force: true });
      }
    }
  }

  // TS48: isolate: false runs several files in one worker; every file must be recorded, and a
  // module cached by the first file still belongs to the later ones
  for (const [mode, testConfig] of [
    [
      "test.isolate=false",
      '{ isolate: false, pool: "forks", poolOptions: { forks: { singleFork: true } } }',
    ],
    [
      "poolOptions.forks.isolate=false",
      '{ pool: "forks", poolOptions: { forks: { singleFork: true, isolate: false } } }',
    ],
  ] as const) {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts48-"));
    try {
      const names = ["a", "b", "c"];
      const cfgPath = NodePath.join(dir, "cfg.json");
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "vitest.config.ts"),
        `export default { test: ${testConfig} };\n`,
      );
      NodeFS.writeFileSync(cfgPath, JSON.stringify({ tag: "v1" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "shared.ts"),
        'import { readFileSync } from "node:fs";\nimport * as p from "node:path";\nexport const tag: string = JSON.parse(readFileSync(p.resolve(import.meta.dirname, "cfg.json"), "utf-8")).tag;\n',
      );
      for (const n of names) {
        NodeFS.writeFileSync(
          NodePath.join(dir, `${n}.ts`),
          `export function fn_${n}(): string { return "${n}"; }\n`,
        );
        NodeFS.writeFileSync(
          NodePath.join(dir, `${n}.test.ts`),
          `import { expect, test } from "vitest";\nimport { fn_${n} } from "./${n}.ts";\nimport { tag } from "./shared.ts";\ntest("${n}", () => { expect(fn_${n}()).toBe("${n}"); expect(tag).toBe("v1"); });\n`,
        );
      }
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      const graph = new JsonGraphStore().load(NodePath.join(dir, ".sfci/graph.json"));
      const recordedFiles = (graph?.tests ?? []).map((t) => t.file).sort();
      const allRecorded = recordedFiles.join() === names.map((n) => `${n}.test.ts`).join();

      const clean = runActionEntry(dir, "select");
      const cleanSkips =
        clean.exitCode === 0 &&
        clean.outputs["selected-tests"] === "0" &&
        clean.outputs["total-tests"] === "3";

      const caught = (minFailures: number): { ok: boolean; detail: string } => {
        const gt = runVitestGroundTruth(dir);
        const sel = runActionEntry(dir, "select");
        return {
          ok:
            gt.failedIds.size >= minFailures &&
            sel.exitCode !== 0 &&
            [...gt.failedIds].every((id) => sel.failedIds.has(id)),
          detail: `gt=${JSON.stringify([...gt.failedIds])} sel=${JSON.stringify([...sel.failedIds])}`,
        };
      };
      const perFile = names.map((n) => {
        const src = NodePath.join(dir, `${n}.ts`);
        const orig = NodeFS.readFileSync(src, "utf-8");
        NodeFS.writeFileSync(src, orig.replace(`return "${n}"`, 'return "broken"'));
        const res = caught(1);
        NodeFS.writeFileSync(src, orig);
        return res;
      });
      NodeFS.writeFileSync(cfgPath, JSON.stringify({ tag: "v2" }));
      const cachedImport = caught(3);
      report(
        rec.exitCode === 0 &&
          allRecorded &&
          cleanSkips &&
          perFile.every((r) => r.ok) &&
          cachedImport.ok,
        `TS48. Vitest ${mode} records, skips and catches all 3 files in one worker`,
        `recorded=${recordedFiles.join()} clean=${JSON.stringify(clean.outputs)} perFile=${JSON.stringify(perFile)} cachedImport=${JSON.stringify(cachedImport)}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS49: a cached graph whose function entry points at an asset string fails open
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts49-"));
    try {
      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "rates.json"), "{}\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "calc.ts"),
        "export function calc(): number { return 1; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "calc.test.ts"),
        'import { readFileSync } from "node:fs";\nimport * as p from "node:path";\nimport { expect, test } from "vitest";\nimport { calc } from "./calc.ts";\ntest("calc", () => { readFileSync(p.resolve(import.meta.dirname, "rates.json"), "utf-8"); expect(calc()).toBe(1); });\n',
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      const raw = JSON.parse(NodeFS.readFileSync(graphPath, "utf-8")) as {
        stringTable: string[];
        tests: Array<{ functions: number[] }>;
      };
      const assetIdx = raw.stringTable.indexOf("rates.json");
      const hadFunction = (raw.tests[0]?.functions.length ?? 0) > 0;
      for (const t of raw.tests) t.functions = [assetIdx];
      NodeFS.writeFileSync(graphPath, JSON.stringify(raw));

      NodeFS.writeFileSync(
        NodePath.join(dir, "calc.ts"),
        "export function calc(): number { return 2; }\n",
      );
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      report(
        rec.exitCode === 0 &&
          assetIdx >= 0 &&
          hadFunction &&
          gt.failedIds.size > 0 &&
          sel.exitCode !== 0 &&
          sel.outputs["run-all"] === "true" &&
          [...gt.failedIds].every((id) => sel.failedIds.has(id)),
        "TS49. Function entry pointing at an asset string fails open (run-all=true)",
        `assetIdx=${assetIdx} hadFunction=${hadFunction} out=${JSON.stringify(sel.outputs)}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS50: Vitest MASKED recordStat on .mjs file (statSync size regression while importer masks fallback)
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts50-"));
    try {
      const szSrc = "export const pluginTag = 'v1';\n";
      const szBytes = Buffer.byteLength(szSrc, "utf-8");
      NodeFS.mkdirSync(NodePath.join(dir, "plugins"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "plugins/sz.mjs"), szSrc);
      NodeFS.writeFileSync(
        NodePath.join(dir, "stat_size.test.ts"),
        `import { statSync } from "node:fs";\nimport * as p from "node:path";\nimport { expect, test } from "vitest";\ntest("statSync size", () => { expect(statSync(p.resolve(import.meta.dirname, "plugins/sz.mjs")).size).toBe(${szBytes}); });\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "stat_promisify.test.ts"),
        `import { stat } from "node:fs";\nimport * as p from "node:path";\nimport { promisify } from "node:util";\nimport { expect, test } from "vitest";\nconst statAsync = promisify(stat);\ntest("promisify stat size", async () => { const st = await statAsync(p.resolve(import.meta.dirname, "plugins/sz.mjs")); expect(st.size).toBe(${szBytes}); });\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "importer.test.ts"),
        `import { expect, test } from "vitest";\nimport { pluginTag } from "./plugins/sz.mjs";\ntest("imports sz", () => { expect(pluginTag).toBe("v1"); });\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "unrelated.test.ts"),
        `import { expect, test } from "vitest";\ntest("unrelated", () => { expect(1 + 1).toBe(2); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record");
      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      const raw = JSON.parse(NodeFS.readFileSync(graphPath, "utf-8")) as {
        stringTable: string[];
        tests: Array<{ id: string; assets: number[]; modules: number[] }>;
      };
      const szIdx = raw.stringTable.indexOf("plugins/sz.mjs");
      const tStat = raw.tests.find((t) => t.id.includes("stat_size.test.ts"));
      const tProm = raw.tests.find((t) => t.id.includes("stat_promisify.test.ts"));
      const tImp = raw.tests.find((t) => t.id.includes("importer.test.ts"));
      const statHasAsset = szIdx >= 0 && (tStat?.assets.includes(szIdx) ?? false);
      const promHasAsset = szIdx >= 0 && (tProm?.assets.includes(szIdx) ?? false);
      const impNoAsset = szIdx < 0 || !(tImp?.assets.includes(szIdx) ?? false);

      NodeFS.writeFileSync(NodePath.join(dir, "plugins/sz.mjs"), `${szSrc}// size changed\n`);
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select");
      const skippedUnrelated = ![...sel.executedIds].some((id) => id.includes("unrelated.test.ts"));
      report(
        rec.exitCode === 0 &&
          statHasAsset &&
          promHasAsset &&
          impNoAsset &&
          gt.failedIds.size >= 2 &&
          sel.exitCode !== 0 &&
          sel.outputs["run-all"] === "false" &&
          [...gt.failedIds].every((id) => sel.failedIds.has(id)) &&
          skippedUnrelated,
        "TS50. Vitest MASKED recordStat on .mjs file (statSync + promisify(fs.stat) size regression)",
        `statHasAsset=${statHasAsset} promHasAsset=${promHasAsset} impNoAsset=${impNoAsset} skippedUnrelated=${skippedUnrelated} gt=${JSON.stringify([...gt.failedIds])} sel=${JSON.stringify([...sel.failedIds])} out=${JSON.stringify(sel.outputs)}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS51: node-test MASKED recordStat on .mjs file (statSync size regression while importer masks fallback)
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts51-"));
    try {
      const szSrc = "export const pluginTag = 'v1';\n";
      const szBytes = Buffer.byteLength(szSrc, "utf-8");
      NodeFS.mkdirSync(NodePath.join(dir, "plugins"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "plugins/sz.mjs"), szSrc);
      NodeFS.writeFileSync(
        NodePath.join(dir, "stat_size.test.ts"),
        `import assert from "node:assert/strict";\nimport { statSync } from "node:fs";\nimport * as p from "node:path";\nimport { test } from "node:test";\ntest("statSync size", () => { assert.equal(statSync(p.resolve(import.meta.dirname, "plugins/sz.mjs")).size, ${szBytes}); });\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "stat_promisify.test.ts"),
        `import assert from "node:assert/strict";\nimport { stat } from "node:fs";\nimport * as p from "node:path";\nimport { test } from "node:test";\nimport { promisify } from "node:util";\nconst statAsync = promisify(stat);\ntest("promisify stat size", async () => { const st = await statAsync(p.resolve(import.meta.dirname, "plugins/sz.mjs")); assert.equal(st.size, ${szBytes}); });\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "importer.test.ts"),
        `import assert from "node:assert/strict";\nimport { test } from "node:test";\nimport { pluginTag } from "./plugins/sz.mjs";\ntest("imports sz", () => { assert.equal(pluginTag, "v1"); });\n`,
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "unrelated.test.ts"),
        `import assert from "node:assert/strict";\nimport { test } from "node:test";\ntest("unrelated", () => { assert.equal(1 + 1, 2); });\n`,
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      const graphPath = NodePath.join(dir, ".sfci/graph.json");
      const raw = JSON.parse(NodeFS.readFileSync(graphPath, "utf-8")) as {
        stringTable: string[];
        tests: Array<{ id: string; assets: number[]; modules: number[] }>;
      };
      const szIdx = raw.stringTable.indexOf("plugins/sz.mjs");
      const tStat = raw.tests.find((t) => t.id.includes("stat_size.test.ts"));
      const tProm = raw.tests.find((t) => t.id.includes("stat_promisify.test.ts"));
      const tImp = raw.tests.find((t) => t.id.includes("importer.test.ts"));
      const statHasAsset = szIdx >= 0 && (tStat?.assets.includes(szIdx) ?? false);
      const promHasAsset = szIdx >= 0 && (tProm?.assets.includes(szIdx) ?? false);
      const impNoAsset = szIdx < 0 || !(tImp?.assets.includes(szIdx) ?? false);

      NodeFS.writeFileSync(NodePath.join(dir, "plugins/sz.mjs"), `${szSrc}// size changed\n`);
      const gt = spawnSync(
        "node",
        ["--test", "stat_size.test.ts", "stat_promisify.test.ts", "importer.test.ts", "unrelated.test.ts"],
        {
          cwd: dir,
          encoding: "utf-8",
        },
      );
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      const ranBothStat =
        sel.logs.includes("stat_size.test.ts") && sel.logs.includes("stat_promisify.test.ts");
      report(
        rec.exitCode === 0 &&
          statHasAsset &&
          promHasAsset &&
          impNoAsset &&
          (gt.status ?? 0) !== 0 &&
          sel.exitCode !== 0 &&
          sel.outputs["run-all"] === "false" &&
          ranBothStat &&
          Number(sel.outputs["skipped-tests"] ?? 0) >= 1,
        "TS51. node-test MASKED recordStat on .mjs file (statSync + promisify(fs.stat) size regression)",
        `statHasAsset=${statHasAsset} promHasAsset=${promHasAsset} impNoAsset=${impNoAsset} ranBothStat=${ranBothStat} gtStatus=${gt.status} selStatus=${sel.exitCode} out=${JSON.stringify(sel.outputs)}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  return failures;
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

    if (!runVitestGroundTruth(scopeRoot).ok) {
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
        minSkipPct: 70,
        mutate: () =>
          NodeFS.writeFileSync(
            NodePath.join(root, "apps/web/config/rates.json"),
            JSON.stringify({ fee: 99 }),
          ),
      },
      {
        name: "TS12. node:child_process execSync test stays unskippable (actually executed)",
        expectFail: false,
        expectExecutedTestSubstring: "child_process execSync",
        minSkipPct: 75,
        mutate: () =>
          edit("apps/web/src/utils.ts", "return x + 0;", "// comment\nreturn x + 0;"),
      },
      {
        name: "TS13. export default vs named export change",
        expectFail: true,
        minSkipPct: 45,
        mutate: () =>
          edit(
            "apps/web/src/exp.ts",
            'export function greet() { return "hello"; }',
            'export default function greet() { return "hello"; }',
          ),
      },
      {
        name: "TS14. let -> const change alone in module skeleton (throws TypeError)",
        expectFail: true,
        mutate: () =>
          edit(
            "apps/web/src/utils.ts",
            "export let mutableFlag = 1;",
            "export const mutableFlag = 1;",
          ),
      },
      {
        name: "TS15. String.raw template literal raw escape change",
        expectFail: true,
        minSkipPct: 75,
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
        minSkipPct: 45,
        mutate: () => edit("packages/shared/lib.ts", "return 7;", "return 777;"),
      },
      {
        name: "TS17. Non-ASCII filename (café.mjs) edit",
        expectFail: true,
        minSkipPct: 45,
        mutate: () => edit("apps/web/src/café.mjs", 'return "shot";', 'return "decaf";'),
      },
      {
        name: "TS18. Unrecognized .snap file fails open (isolated, run-all=true)",
        expectFail: false,
        expectRunAll: true,
        mutate: () => {
          NodeFS.writeFileSync(NodePath.join(root, "apps/web/src/a.snap"), "snap v2\n");
        },
      },
      {
        name: "TS19. Corrupt {\"version\":2} cache fails open (isolated, run-all=true)",
        expectFail: false,
        expectRunAll: true,
        mutate: () => {
          NodeFS.writeFileSync(graphPath, '{"version": 2}', "utf-8");
        },
      },
      {
        name: "TS23. [Symbol()]() anonymous V8 class method mutated",
        expectFail: true,
        minSkipPct: 70,
        mutate: () => edit("apps/web/src/sym.ts", "[SYM]() { return 42; }", "[SYM]() { return 99; }"),
      },
      {
        name: "TS24. Named FunctionExpression shadowing (const shadowedBar = function innerFoo)",
        expectFail: true,
        minSkipPct: 70,
        mutate: () => edit("apps/web/src/utils.ts", "return n + 5;", "return n + 55;"),
      },
      {
        name: "TS25. fs.openSync asset read mutated",
        expectFail: true,
        minSkipPct: 70,
        mutate: () =>
          NodeFS.writeFileSync(
            NodePath.join(root, "apps/web/config/rates.json"),
            JSON.stringify({ fee: 77 }),
          ),
      },
      {
        name: "TS33. Edited native .so/.wasm binary fails open (isolated, run-all=true)",
        expectFail: false,
        expectRunAll: true,
        mutate: () => {
          NodeFS.writeFileSync(NodePath.join(root, "apps/web/src/native.wasm"), Buffer.from([0, 97, 115, 109]));
        },
      },
    ];

    let failedCases = 0;
    let vacuousCases = 0;
    let precisionFailures = 0;

    for (const c of cases) {
      resetRepo();
      c.mutate();
      const gt = runVitestGroundTruth(scopeRoot);
      if (c.expectFail && (gt.ok || gt.failedIds.size === 0)) {
        vacuousCases++;
        failedCases++;
        console.log(`VACUOUS    | expected TS failure but 0 failed | ${c.name}`);
        continue;
      }

      const sel = runActionEntry(scopeRoot, "select");
      const totalCount = Number(sel.outputs["total-tests"] || 0);
      const selectedCount = Number(sel.outputs["selected-tests"] || 0);
      const skipPct = Number(sel.outputs["skip-pct"] || 0);
      const runAllOut = sel.outputs["run-all"] === "true";

      const missed = c.expectFail
        ? [...gt.failedIds].filter((id) => !sel.failedIds.has(id))
        : [];
      const reproOk = c.expectFail
        ? sel.exitCode !== 0 && missed.length === 0
        : sel.exitCode === 0;
      const runAllOk = !c.expectRunAll || (runAllOut && selectedCount === totalCount);
      const execSubOk =
        !c.expectExecutedTestSubstring ||
        [...sel.executedIds].some((id) => id.includes(c.expectExecutedTestSubstring ?? ""));
      const precisionOk = c.minSkipPct === undefined || skipPct >= c.minSkipPct;
      if (!precisionOk) precisionFailures++;

      const casePassed = reproOk && runAllOk && execSubOk && precisionOk;
      if (!casePassed) failedCases++;

      const status = casePassed
        ? "PASS"
        : missed.length > 0
          ? `MISS(${missed.length})`
          : !runAllOk
            ? `NO_RUNALL(${sel.outputs["run-all"]})`
            : !execSubOk
              ? "NOT_EXEC"
              : !reproOk
                ? `FAIL(rc=${sel.exitCode})`
                : `PREC(<${c.minSkipPct}%)`;
      console.log(
        `${status.padEnd(10)} | rc=${sel.exitCode} | sel=${String(selectedCount).padStart(2)}/${String(totalCount).padStart(2)} (skip ${skipPct.toFixed(1).padStart(5)}%) | ${c.name}`,
      );
      if (!casePassed) {
        if (missed.length > 0) console.log(`  missed=${JSON.stringify(missed)}`);
        console.log(sel.logs.slice(-600));
      }
    }

    resetRepo();
    failedCases += runStandaloneTsCouncil3Cases();
    failedCases += runStandaloneTsCouncil4Cases();
    failedCases += runStandaloneTracingAndReuseCases();

    const totalTsCases = cases.length + 10 + 21 + 18;
    console.log(
      `\nTS SUMMARY: ${totalTsCases - failedCases}/${totalTsCases} cases passed (failed_cases=${failedCases}, vacuous=${vacuousCases}, precision_failures=${precisionFailures}).`,
    );
    return failedCases === 0 ? 0 : 1;
  } finally {
    NodeFS.rmSync(root, { recursive: true, force: true });
  }
}

function runStandaloneTracingAndReuseCases(): number {
  let failures = 0;
  const report = (ok: boolean, label: string, detail = "") => {
    if (!ok) failures++;
    console.log(`${(ok ? "PASS" : "FAIL").padEnd(10)} | tracing-reuse    | ${label}`);
    if (!ok && detail) console.log(detail.slice(-600));
  };

  // TS50: Vitest per-test execution & test-body hashing skips sibling tests, but helper edit runs all
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts50-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "math.ts"),
        "export function a(x: number) { return x + 1; }\nexport function b(x: number) { return x * 2; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "math.test.ts"),
        [
          'import { describe, expect, it } from "vitest";',
          'import { a, b } from "./math.ts";',
          "function helper(n: number) { return n + 10; }",
          'describe("math [ops]", () => {',
          '  it("test a (1)", () => { expect(a(1) + helper(0)).toBe(12); });',
          '  it("test b (2)", () => { expect(b(2) + helper(0)).toBe(14); });',
          '  it("test c (3)", () => { expect(helper(5)).toBe(15); });',
          "});",
          "",
        ].join("\n"),
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      // Edit ONLY test a's body -> must fail test a and skip test b & test c
      NodeFS.writeFileSync(
        NodePath.join(dir, "math.test.ts"),
        NodeFS.readFileSync(NodePath.join(dir, "math.test.ts"), "utf-8").replace("toBe(12)", "toBe(999)"),
      );
      const selBody = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "vitest" });
      // Restore and edit shared helper() -> must re-run all 3 tests in math.test.ts
      execFileSync("git", ["checkout", "--", "math.test.ts"], { cwd: dir });
      NodeFS.writeFileSync(
        NodePath.join(dir, "math.test.ts"),
        NodeFS.readFileSync(NodePath.join(dir, "math.test.ts"), "utf-8").replace("return n + 10", "return n + 20"),
      );
      const selHelper = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "vitest" });
      report(
        rec.exitCode === 0 &&
          selBody.exitCode !== 0 &&
          selBody.outputs["selected-tests"] === "1" &&
          selBody.outputs["skipped-tests"] === "2" &&
          selHelper.exitCode !== 0 &&
          selHelper.outputs["selected-tests"] === "3",
        "TS52. Vitest per-test execution and test-body hashing skips siblings and catches helper edits",
        selBody.logs + selHelper.logs,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS51: Vitest content-addressed closureDigest result cache hits on repeat push & misses on new runtime edge
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts51-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "calc.ts"),
        [
          "export function alpha(x: number) { return x + 1; }",
          "export function beta(x: number) { return x * 2; }",
          "export function gamma(x: number) { return x + 10; }",
          "",
        ].join("\n"),
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "calc.test.ts"),
        [
          'import { expect, it } from "vitest";',
          'import { alpha, beta } from "./calc.ts";',
          'it("alpha", () => { expect(alpha(2)).toBe(3); });',
          'it("beta", () => { expect(beta(3)).toBe(6); });',
          "",
        ].join("\n"),
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      // Passing edit to alpha() that introduces a NEW runtime call edge to gamma()
      NodeFS.writeFileSync(
        NodePath.join(dir, "calc.ts"),
        NodeFS.readFileSync(NodePath.join(dir, "calc.ts"), "utf-8").replace("return x + 1;", "return gamma(x) - 9;"),
      );
      const push1 = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "vitest" });
      // Repeat push (unrelated doc edit): alpha should hit result cache -> 0 tests executed!
      NodeFS.writeFileSync(NodePath.join(dir, "README.md"), "# repeat push\n");
      const push2 = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "vitest" });
      // Break gamma() (the NEW runtime edge added in push1): must MISS cache and catch failure!
      NodeFS.writeFileSync(
        NodePath.join(dir, "calc.ts"),
        NodeFS.readFileSync(NodePath.join(dir, "calc.ts"), "utf-8").replace("return x + 10;", "return x + 999;"),
      );
      const push3 = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "vitest" });
      report(
        rec.exitCode === 0 &&
          push1.exitCode === 0 &&
          push1.outputs["selected-tests"] === "1" &&
          push2.exitCode === 0 &&
          push2.outputs["selected-tests"] === "0" &&
          push2.outputs["cache-hit-tests"] === "1" &&
          push3.exitCode !== 0 &&
          push3.outputs["cache-hit-tests"] === "0",
        "TS53. Vitest closureDigest result cache hits on repeat push and misses on newly added runtime edge",
        `push1=${JSON.stringify(push1.outputs)} push2=${JSON.stringify(push2.outputs)} push3=${JSON.stringify(push3.outputs)}\n${push3.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS52: node --test per-test function tracing & execution skips unrelated test in SAME file
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts52-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "ops.mjs"),
        "export function add(a, b) { return a + b; }\nexport function mul(a, b) { return a * b; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "ops.test.mjs"),
        [
          'import assert from "node:assert/strict";',
          'import { describe, it } from "node:test";',
          'import { add, mul } from "./ops.mjs";',
          'describe("ops", () => {',
          '  it("adds", () => assert.equal(add(2, 3), 5));',
          '  it("muls", () => assert.equal(mul(2, 3), 6));',
          "});",
          "",
        ].join("\n"),
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(
        NodePath.join(dir, "ops.mjs"),
        NodeFS.readFileSync(NodePath.join(dir, "ops.mjs"), "utf-8").replace("a * b", "a * b + 1"),
      );
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      report(
        rec.exitCode === 0 &&
          rec.outputs["total-tests"] === "2" &&
          sel.exitCode !== 0 &&
          sel.outputs["selected-tests"] === "1" &&
          sel.outputs["skipped-tests"] === "1",
        "TS54. node --test per-test tracing isolates mul() failure and skips adds() in same file",
        `rec=${JSON.stringify(rec.outputs)} sel=${JSON.stringify(sel.outputs)}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS53: node --test test-body hashing + content-addressed result cache reuse
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts53-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "ops.mjs"),
        "export function add(a, b) { return a + b; }\nexport function mul(a, b) { return a * b; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "ops.test.mjs"),
        [
          'import assert from "node:assert/strict";',
          'import { describe, it } from "node:test";',
          'import { add, mul } from "./ops.mjs";',
          'describe("ops", () => {',
          '  it("adds", () => assert.equal(add(2, 3), 5));',
          '  it("muls", () => assert.equal(mul(2, 3), 6));',
          "});",
          "",
        ].join("\n"),
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      // Passing edit to adds test body -> skips muls!
      NodeFS.writeFileSync(
        NodePath.join(dir, "ops.test.mjs"),
        NodeFS.readFileSync(NodePath.join(dir, "ops.test.mjs"), "utf-8").replace("add(2, 3), 5", "add(3, 4), 7"),
      );
      const push1 = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      // Repeat push -> 100% result cache hit (0 tests executed)
      NodeFS.writeFileSync(NodePath.join(dir, "README.md"), "# note\n");
      const push2 = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      report(
        rec.exitCode === 0 &&
          push1.exitCode === 0 &&
          push1.outputs["selected-tests"] === "1" &&
          push1.outputs["skipped-tests"] === "1" &&
          push2.exitCode === 0 &&
          push2.outputs["selected-tests"] === "0" &&
          push2.outputs["cache-hit-tests"] === "1",
        "TS55. node --test test-body hashing skips sibling and reuses passing closure on repeat push",
        `push1=${JSON.stringify(push1.outputs)} push2=${JSON.stringify(push2.outputs)}\n${push1.logs}\n${push2.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS54: Incremental record on warm Vitest and node --test caches
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts54-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "lib.ts"),
        "export function f1(x: number) { return x + 1; }\nexport function f2(x: number) { return x * 2; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "lib.test.ts"),
        [
          'import { expect, it } from "vitest";',
          'import { f1, f2 } from "./lib.ts";',
          'it("f1", () => expect(f1(2)).toBe(3));',
          'it("f2", () => expect(f2(2)).toBe(4));',
          "",
        ].join("\n"),
      );
      initGit(dir);
      const rec1 = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      // Commit a passing edit to f1() -> incremental record should re-record ONLY f1 (1/2)
      NodeFS.writeFileSync(
        NodePath.join(dir, "lib.ts"),
        NodeFS.readFileSync(NodePath.join(dir, "lib.ts"), "utf-8").replace("return x + 1;", "return x + 1 + 0;"),
      );
      execFileSync("git", ["add", "lib.ts"], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "tweak f1"], { cwd: dir });
      const rec2 = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      // Now break f2() (which was KEPT from rec1!) -> select must STILL catch f2 failing!
      NodeFS.writeFileSync(
        NodePath.join(dir, "lib.ts"),
        NodeFS.readFileSync(NodePath.join(dir, "lib.ts"), "utf-8").replace("return x * 2;", "return x * 9;"),
      );
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "vitest" });
      report(
        rec1.exitCode === 0 &&
          rec2.exitCode === 0 &&
          rec2.outputs["run-all"] === "false" &&
          rec2.outputs["selected-tests"] === "1" &&
          rec2.outputs["skipped-tests"] === "1" &&
          sel.exitCode !== 0 &&
          sel.outputs["selected-tests"] === "1",
        "TS56. Incremental Vitest record updates only affected test and keeps sibling edges sound",
        `rec2=${JSON.stringify(rec2.outputs)} sel=${JSON.stringify(sel.outputs)}\n${rec2.logs}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS55. Vitest it.each() parameterized tests retain all expanded cases during per-test selection
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts55-vitest-each-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "ops.ts"),
        "export function double(x: number) { return x * 2; }\nexport function triple(x: number) { return x * 3; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "ops.test.ts"),
        [
          'import { describe, expect, it } from "vitest";',
          'import { double, triple } from "./ops.ts";',
          'describe("ops", () => {',
          '  it.each([1, 2, 3])("double(%i) works", (n) => expect(double(n)).toBe(n * 2));',
          '  it.each([1, 2])("triple(%i) works", (n) => expect(triple(n)).toBe(n * 3));',
          "});",
          "",
        ].join("\n"),
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(
        NodePath.join(dir, "ops.ts"),
        NodeFS.readFileSync(NodePath.join(dir, "ops.ts"), "utf-8").replace(
          "return x * 2;",
          "return x * 2 + 1;",
        ),
      );
      const gt = runVitestGroundTruth(dir);
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "vitest" });
      report(
        rec.exitCode === 0 &&
          gt.exitCode !== 0 &&
          sel.exitCode !== 0 &&
          sel.outputs["total-tests"] === "5" &&
          sel.outputs["selected-tests"] === "3" &&
          sel.outputs["skipped-tests"] === "2",
        "TS57. Vitest it.each() preserves all expanded cases and isolates only affected parameterized tests",
        `gt=${gt.exitCode} rec=${JSON.stringify(rec.outputs)} sel=${JSON.stringify(sel.outputs)}\n${sel.logs}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS56. Mutable `const` objects/arrays shared between sibling tests bail out of test-body isolation
  // in both Vitest and node --test so editing test a still runs and catches failing sibling test b
  {
    const dirV = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts56-mut-vitest-"));
    const dirN = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts56-mut-node-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dirV, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dirV, "shared.test.ts"),
        [
          'import { expect, it } from "vitest";',
          "export const box = { x: 0 };",
          'it("a", () => { box.x = 0; expect(box.x).toBe(0); });',
          'it("b", () => { expect(box.x).toBe(0); });',
          "",
        ].join("\n"),
      );
      initGit(dirV);
      const recV = runActionEntry(dirV, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(
        NodePath.join(dirV, "shared.test.ts"),
        NodeFS.readFileSync(NodePath.join(dirV, "shared.test.ts"), "utf-8").replace(
          "box.x = 0; expect(box.x).toBe(0);",
          "box.x = 1; expect(box.x).toBe(1);",
        ),
      );
      const gtV = runVitestGroundTruth(dirV);
      const selV = runActionEntry(dirV, "select", { SFCI_INPUT_LANGUAGE: "vitest" });

      NodeFS.writeFileSync(NodePath.join(dirN, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dirN, "shared.test.mjs"),
        [
          'import assert from "node:assert/strict";',
          'import { test } from "node:test";',
          "const seen = [];",
          'test("a", () => { assert.equal(seen.length, 0); });',
          'test("b", () => { assert.equal(seen.length, 0); });',
          "",
        ].join("\n"),
      );
      initGit(dirN);
      const recN = runActionEntry(dirN, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(
        NodePath.join(dirN, "shared.test.mjs"),
        NodeFS.readFileSync(NodePath.join(dirN, "shared.test.mjs"), "utf-8").replace(
          "assert.equal(seen.length, 0);",
          "seen.push(1); assert.equal(seen.length, 1);",
        ),
      );
      const gtN = spawnSync(process.execPath, ["--test", "shared.test.mjs"], {
        cwd: dirN,
        encoding: "utf-8",
      });
      const selN = runActionEntry(dirN, "select", { SFCI_INPUT_LANGUAGE: "node-test" });

      report(
        recV.exitCode === 0 &&
          gtV.exitCode !== 0 &&
          selV.exitCode !== 0 &&
          recN.exitCode === 0 &&
          (gtN.status ?? 0) !== 0 &&
          selN.exitCode !== 0,
        "TS58. Mutable const bindings shared across tests bail out of body isolation in Vitest and node --test",
        `vitest=(gt=${gtV.exitCode}, sel=${selV.exitCode}) node=(gt=${gtN.status}, sel=${selN.exitCode})`,
      );
    } finally {
      NodeFS.rmSync(dirV, { recursive: true, force: true });
      NodeFS.rmSync(dirN, { recursive: true, force: true });
    }
  }

  // TS57. node --test root after() teardown (including process.exit()) is captured/unskippable,
  // and runtime t.skip() is never admitted to the passing result cache
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts57-node-after-"));
    const dirExit = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts57-node-exit-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dir, "teardown.mjs"),
        "export function cleanup() { return 'ok'; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "suite.test.mjs"),
        [
          'import assert from "node:assert/strict";',
          'import { after, test } from "node:test";',
          'import { cleanup } from "./teardown.mjs";',
          'test("passes", () => { assert.equal(1, 1); });',
          'test("runtime_skip", (t) => { t.skip("deferred"); return; });',
          'after(() => { assert.equal(cleanup(), "ok"); });',
          "",
        ].join("\n"),
      );
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      const graph57 = JSON.parse(
        NodeFS.readFileSync(NodePath.join(dir, ".sfci/graph.json"), "utf-8"),
      );
      const skippedRec = (graph57.tests ?? []).find(
        (t: { id?: string; skipped?: boolean }) => t.id === "suite.test.mjs::runtime_skip",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "teardown.mjs"),
        "export function cleanup() { return 'broken'; }\n",
      );
      const gt = spawnSync(process.execPath, ["--test", "suite.test.mjs"], {
        cwd: dir,
        encoding: "utf-8",
      });
      const sel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });

      NodeFS.writeFileSync(
        NodePath.join(dirExit, "package.json"),
        JSON.stringify({ type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dirExit, "tear.mjs"),
        "export function check() { return 2; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dirExit, "exit.test.mjs"),
        [
          'import assert from "node:assert/strict";',
          'import { after, test } from "node:test";',
          'import { check } from "./tear.mjs";',
          'test("ok", () => { assert.equal(1, 1); });',
          "after(() => { process.exit(check() === 2 ? 0 : 1); });",
          "",
        ].join("\n"),
      );
      initGit(dirExit);
      const recExit = runActionEntry(dirExit, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(
        NodePath.join(dirExit, "tear.mjs"),
        "export function check() { return 9; }\n",
      );
      const gtExit = spawnSync(process.execPath, ["--test", "exit.test.mjs"], {
        cwd: dirExit,
        encoding: "utf-8",
      });
      const selExit = runActionEntry(dirExit, "select", { SFCI_INPUT_LANGUAGE: "node-test" });

      report(
        rec.exitCode === 0 &&
          skippedRec?.skipped === true &&
          (gt.status ?? 0) !== 0 &&
          sel.exitCode !== 0 &&
          recExit.exitCode === 0 &&
          (gtExit.status ?? 0) !== 0 &&
          selExit.exitCode !== 0,
        "TS59. node --test root after() (and process.exit()) caught and runtime t.skip() excluded from cache",
        `rec=${rec.exitCode} skippedRec=${JSON.stringify(skippedRec)} gt=${gt.status} sel=${sel.exitCode} exit=(rec=${recExit.exitCode},gt=${gtExit.status},sel=${selExit.exitCode})`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
      NodeFS.rmSync(dirExit, { recursive: true, force: true });
    }
  }

  // TS58. Incremental Vitest record keeps raw+body hashes atomic on revert, and canary-rate=1
  // executes unaffected tests even when warm result-cache entries exist
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts58-inc-canary-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "val.ts"), "export function val() { return 1; }\n");
      const origTest = [
        'import { expect, it } from "vitest";',
        'import { val } from "./val.ts";',
        'it("a", () => expect(val()).toBe(1));',
        'it("b", () => expect(2 + 2).toBe(4));',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dir, "val.test.ts"), origTest);
      initGit(dir);
      const rec1 = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      // Verify canary-rate=1 runs BOTH tests despite seeded result cache (0 cache hits)
      const canarySel = runActionEntry(dir, "select", {
        SFCI_INPUT_LANGUAGE: "vitest",
        SFCI_INPUT_CANARY_RATE: "1",
      });
      // Commit 2: bump val() and test a to 2, run incremental record
      NodeFS.writeFileSync(NodePath.join(dir, "val.ts"), "export function val() { return 2; }\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "val.test.ts"),
        origTest.replace(".toBe(1)", ".toBe(2)"),
      );
      execFileSync("git", ["add", "val.ts", "val.test.ts"], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "bump to 2"], { cwd: dir });
      const rec2 = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      // Revert ONLY val.test.ts to commit 1 -> test a must run and fail!
      NodeFS.writeFileSync(NodePath.join(dir, "val.test.ts"), origTest);
      const gt = runVitestGroundTruth(dir);
      const revSel = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "vitest" });

      report(
        rec1.exitCode === 0 &&
          canarySel.exitCode === 0 &&
          canarySel.outputs["selected-tests"] === "2" &&
          canarySel.outputs["cache-hit-tests"] === "0" &&
          rec2.exitCode === 0 &&
          rec2.outputs["run-all"] === "false" &&
          gt.exitCode !== 0 &&
          revSel.exitCode !== 0,
        "TS60. Incremental Vitest revert catches regression and canary-rate=1 is never bypassed by result cache",
        `canary=${JSON.stringify(canarySel.outputs)} rec2=${JSON.stringify(rec2.outputs)} gt=${gt.exitCode} rev=${JSON.stringify(revSel.outputs)}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS61. Warm result-cache entries never hide a newly added failing test in an existing file (Vitest + node-test)
  {
    const dirV = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts61-new-vitest-"));
    const dirN = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts61-new-node-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dirV, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirV, "m.ts"), "export function one() { return 1; }\n");
      const vTest = [
        'import { expect, it } from "vitest";',
        'import { one } from "./m.ts";',
        'it("existing", () => expect(one()).toBe(1));',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dirV, "m.test.ts"), vTest);
      initGit(dirV);
      const recV = runActionEntry(dirV, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(
        NodePath.join(dirV, "m.test.ts"),
        `${vTest}it("newly_added_fail", () => expect(one()).toBe(999));\n`,
      );
      const gtV = runVitestGroundTruth(dirV);
      const selV = runActionEntry(dirV, "select", { SFCI_INPUT_LANGUAGE: "vitest" });

      NodeFS.writeFileSync(NodePath.join(dirN, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirN, "m.mjs"), "export function one() { return 1; }\n");
      const nTest = [
        'import assert from "node:assert/strict";',
        'import { test } from "node:test";',
        'import { one } from "./m.mjs";',
        'test("existing", () => assert.equal(one(), 1));',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dirN, "m.test.mjs"), nTest);
      initGit(dirN);
      const recN = runActionEntry(dirN, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(
        NodePath.join(dirN, "m.test.mjs"),
        `${nTest}test("newly_added_fail", () => assert.equal(one(), 999));\n`,
      );
      const gtN = spawnSync(process.execPath, ["--test", "m.test.mjs"], {
        cwd: dirN,
        encoding: "utf-8",
      });
      const selN = runActionEntry(dirN, "select", { SFCI_INPUT_LANGUAGE: "node-test" });

      report(
        recV.exitCode === 0 &&
          gtV.exitCode !== 0 &&
          selV.exitCode !== 0 &&
          selV.outputs["cache-hit-tests"] === "0" &&
          recN.exitCode === 0 &&
          (gtN.status ?? 0) !== 0 &&
          selN.exitCode !== 0 &&
          selN.outputs["cache-hit-tests"] === "0",
        "TS61. Result-cache bypasses structurally changed test files so newly added tests execute in Vitest and node --test",
        `vitest=(gt=${gtV.exitCode}, sel=${selV.exitCode}, out=${JSON.stringify(selV.outputs)}) node=(gt=${gtN.status}, sel=${selN.exitCode}, out=${JSON.stringify(selN.outputs)})`,
      );
    } finally {
      NodeFS.rmSync(dirV, { recursive: true, force: true });
      NodeFS.rmSync(dirN, { recursive: true, force: true });
    }
  }

  // TS62. Memoized module state across sibling tests (cfg() memoizes parse() reading cfg.json)
  // catches both cfg.json edit and parse() edit in sibling test b for Vitest and node --test
  {
    const dirV = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts62-memo-vitest-"));
    const dirN = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts62-memo-node-"));
    try {
      const cfgCode = [
        'import fs from "node:fs";',
        'import path from "node:path";',
        "let cached;",
        "function parse() {",
        '  const raw = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, "cfg.json"), "utf-8"));',
        "  return { x: raw.x, y: raw.y + 0 };",
        "}",
        "export function cfg() {",
        "  if (!cached) cached = parse();",
        "  return cached;",
        "}",
        "",
      ].join("\n");

      NodeFS.writeFileSync(NodePath.join(dirV, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirV, "cfg.json"), JSON.stringify({ x: 1, y: 2 }));
      NodeFS.writeFileSync(NodePath.join(dirV, "cfg.mjs"), cfgCode);
      NodeFS.writeFileSync(
        NodePath.join(dirV, "cfg.test.mjs"),
        [
          'import { expect, it } from "vitest";',
          'import { cfg } from "./cfg.mjs";',
          'it("a", () => expect(cfg().x).toBe(1));',
          'it("b", () => expect(cfg().y).toBe(2));',
          "",
        ].join("\n"),
      );
      initGit(dirV);
      const recV = runActionEntry(dirV, "record", {
        SFCI_INPUT_LANGUAGE: "vitest",
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.writeFileSync(NodePath.join(dirV, "cfg.json"), JSON.stringify({ x: 1, y: 99 }));
      const gtVJson = runVitestGroundTruth(dirV);
      const selVJson = runActionEntry(dirV, "select", {
        SFCI_INPUT_LANGUAGE: "vitest",
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.writeFileSync(NodePath.join(dirV, "cfg.json"), JSON.stringify({ x: 1, y: 2 }));
      NodeFS.writeFileSync(NodePath.join(dirV, "cfg.mjs"), cfgCode.replace("raw.y + 0", "raw.y + 5"));
      const gtVFn = runVitestGroundTruth(dirV);
      const selVFn = runActionEntry(dirV, "select", {
        SFCI_INPUT_LANGUAGE: "vitest",
        SFCI_INPUT_RESULT_CACHE: "false",
      });

      NodeFS.writeFileSync(NodePath.join(dirN, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirN, "cfg.json"), JSON.stringify({ x: 1, y: 2 }));
      NodeFS.writeFileSync(NodePath.join(dirN, "cfg.mjs"), cfgCode);
      NodeFS.writeFileSync(
        NodePath.join(dirN, "cfg.test.mjs"),
        [
          'import assert from "node:assert/strict";',
          'import { test } from "node:test";',
          'import { cfg } from "./cfg.mjs";',
          'test("a", () => assert.equal(cfg().x, 1));',
          'test("b", () => assert.equal(cfg().y, 2));',
          "",
        ].join("\n"),
      );
      initGit(dirN);
      const recN = runActionEntry(dirN, "record", {
        SFCI_INPUT_LANGUAGE: "node-test",
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.writeFileSync(NodePath.join(dirN, "cfg.json"), JSON.stringify({ x: 1, y: 99 }));
      const gtNJson = spawnSync(process.execPath, ["--test", "cfg.test.mjs"], {
        cwd: dirN,
        encoding: "utf-8",
      });
      const selNJson = runActionEntry(dirN, "select", {
        SFCI_INPUT_LANGUAGE: "node-test",
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.writeFileSync(NodePath.join(dirN, "cfg.json"), JSON.stringify({ x: 1, y: 2 }));
      NodeFS.writeFileSync(NodePath.join(dirN, "cfg.mjs"), cfgCode.replace("raw.y + 0", "raw.y + 5"));
      const gtNFn = spawnSync(process.execPath, ["--test", "cfg.test.mjs"], {
        cwd: dirN,
        encoding: "utf-8",
      });
      const selNFn = runActionEntry(dirN, "select", {
        SFCI_INPUT_LANGUAGE: "node-test",
        SFCI_INPUT_RESULT_CACHE: "false",
      });

      report(
        recV.exitCode === 0 &&
          gtVJson.exitCode !== 0 &&
          selVJson.exitCode !== 0 &&
          gtVFn.exitCode !== 0 &&
          selVFn.exitCode !== 0 &&
          recN.exitCode === 0 &&
          (gtNJson.status ?? 0) !== 0 &&
          selNJson.exitCode !== 0 &&
          (gtNFn.status ?? 0) !== 0 &&
          selNFn.exitCode !== 0,
        "TS62. Per-test memoization inherits non-stateless edges in Vitest and node --test (cfg.json and parse() edits)",
        `vitest=(json:${gtVJson.exitCode}/${selVJson.exitCode}, fn:${gtVFn.exitCode}/${selVFn.exitCode}) node=(json:${gtNJson.status}/${selNJson.exitCode}, fn:${gtNFn.status}/${selNFn.exitCode})`,
      );
    } finally {
      NodeFS.rmSync(dirV, { recursive: true, force: true });
      NodeFS.rmSync(dirN, { recursive: true, force: true });
    }
  }

  // TS63. Imported mutable module mutation (put(1) -> put(5) in test a breaks sibling test b)
  // fails open to whole file in both Vitest and node --test (even with result cache disabled)
  {
    const dirV = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts63-imp-vitest-"));
    const dirN = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts63-imp-node-"));
    try {
      const storeCode = "let val = 0;\nexport function put(v) { val = v; }\nexport function get() { return val; }\n";
      NodeFS.writeFileSync(NodePath.join(dirV, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirV, "store.mjs"), storeCode);
      const vStoreTest = [
        'import { expect, it } from "vitest";',
        'import { get, put } from "./store.mjs";',
        'it("a", () => { put(1); expect(get()).toBe(1); });',
        'it("b", () => { expect(get()).toBe(1); });',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dirV, "store.test.mjs"), vStoreTest);
      initGit(dirV);
      const recV = runActionEntry(dirV, "record", {
        SFCI_INPUT_LANGUAGE: "vitest",
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.writeFileSync(
        NodePath.join(dirV, "store.test.mjs"),
        vStoreTest.replace("put(1); expect(get()).toBe(1);", "put(5); expect(get()).toBe(5);"),
      );
      const gtV = runVitestGroundTruth(dirV);
      const selV = runActionEntry(dirV, "select", {
        SFCI_INPUT_LANGUAGE: "vitest",
        SFCI_INPUT_RESULT_CACHE: "false",
      });

      NodeFS.writeFileSync(NodePath.join(dirN, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirN, "store.mjs"), storeCode);
      const nStoreTest = [
        'import assert from "node:assert/strict";',
        'import { test } from "node:test";',
        'import { get, put } from "./store.mjs";',
        'test("a", () => { put(1); assert.equal(get(), 1); });',
        'test("b", () => { assert.equal(get(), 1); });',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dirN, "store.test.mjs"), nStoreTest);
      initGit(dirN);
      const recN = runActionEntry(dirN, "record", {
        SFCI_INPUT_LANGUAGE: "node-test",
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      NodeFS.writeFileSync(
        NodePath.join(dirN, "store.test.mjs"),
        nStoreTest.replace("put(1); assert.equal(get(), 1);", "put(5); assert.equal(get(), 5);"),
      );
      const gtN = spawnSync(process.execPath, ["--test", "store.test.mjs"], {
        cwd: dirN,
        encoding: "utf-8",
      });
      const selN = runActionEntry(dirN, "select", {
        SFCI_INPUT_LANGUAGE: "node-test",
        SFCI_INPUT_RESULT_CACHE: "false",
      });

      report(
        recV.exitCode === 0 &&
          gtV.exitCode !== 0 &&
          selV.exitCode !== 0 &&
          recN.exitCode === 0 &&
          (gtN.status ?? 0) !== 0 &&
          selN.exitCode !== 0,
        "TS63. Imported mutable module mutation in test a fails open to catch broken sibling test b (Vitest + node --test)",
        `vitest=(gt=${gtV.exitCode}, sel=${selV.exitCode}) node=(gt=${gtN.status}, sel=${selN.exitCode})`,
      );
    } finally {
      NodeFS.rmSync(dirV, { recursive: true, force: true });
      NodeFS.rmSync(dirN, { recursive: true, force: true });
    }
  }

  // TS64. Cached passing result never overrides a current unskippable graph record,
  // and missing asset hashes fail open cleanly without cache hits
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts64-unskip-cache-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dir, "flag.txt"), "ok");
      NodeFS.writeFileSync(
        NodePath.join(dir, "svc.mjs"),
        "export function val() { return 1; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(dir, "svc.test.mjs"),
        [
          'import assert from "node:assert/strict";',
          'import { readFileSync } from "node:fs";',
          'import path from "node:path";',
          'import { test } from "node:test";',
          'import { val } from "./svc.mjs";',
          'test("uses_svc", () => {',
          '  assert.equal(val(), 1);',
          '  assert.equal(readFileSync(path.resolve(import.meta.dirname, "flag.txt"), "utf-8"), "ok");',
          "});",
          "",
        ].join("\n"),
      );
      initGit(dir);
      // Record seeds .sfci/results.sqlite with a passing closure for uses_svc
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      // Mark current graph record unskippable while keeping workspace identical (cached closure matches 100%):
      // select MUST NOT cache-hit and MUST execute the test!
      const gPath = NodePath.join(dir, ".sfci/graph.json");
      const g = new JsonGraphStore().load(gPath);
      if (!g || g.tests.length !== 1 || !g.tests[0]) {
        throw new Error(`Expected 1 recorded test in TS64 graph`);
      }
      g.tests[0].unskippable = true;
      new JsonGraphStore().save(gPath, g);
      const selUnskip = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });

      // Now delete flag.txt so asset hash is MISSING: ground truth fails and select fails with 0 cache hits
      NodeFS.unlinkSync(NodePath.join(dir, "flag.txt"));
      const gt = spawnSync(process.execPath, ["--test", "svc.test.mjs"], {
        cwd: dir,
        encoding: "utf-8",
      });
      const selMissing = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      report(
        rec.exitCode === 0 &&
          selUnskip.exitCode === 0 &&
          selUnskip.outputs["selected-tests"] === "1" &&
          selUnskip.outputs["cache-hit-tests"] === "0" &&
          (gt.status ?? 0) !== 0 &&
          selMissing.exitCode !== 0 &&
          selMissing.outputs["cache-hit-tests"] === "0",
        "TS64. Cached passing entry never overrides current unskippable record or missing asset hash",
        `rec=${rec.exitCode} unskip=${JSON.stringify(selUnskip.outputs)} gt=${gt.status} missing=${selMissing.exitCode}/${JSON.stringify(selMissing.outputs)}`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  }

  // TS65. Result-cache revert cycle on stateful module (Vitest + node-test):
  // record v0 (S.push(v) + put(1)), commit & record v1 (S.push(1) + put(2)), revert store to S.push(v)
  // -> sibling b MUST NOT cache-hit from v0 and MUST fail just like native!
  {
    const dirV = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts65-rev-vitest-"));
    const dirN = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts65-rev-node-"));
    try {
      const storeV0 =
        "const S = [];\nexport function put(v) { S.push(v); }\nexport function get() { return S[S.length - 1]; }\n";
      const storeV1 =
        "const S = [];\nexport function put(v) { S.push(1); }\nexport function get() { return S[S.length - 1]; }\n";

      NodeFS.writeFileSync(NodePath.join(dirV, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirV, "store.mjs"), storeV0);
      const vTest0 = [
        'import { expect, it } from "vitest";',
        'import { get, put } from "./store.mjs";',
        'it("a", () => { put(1); expect(get()).toBeGreaterThan(0); });',
        'it("b", () => { expect(get()).toBe(1); });',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dirV, "store.test.mjs"), vTest0);
      initGit(dirV);
      const recV0 = runActionEntry(dirV, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(NodePath.join(dirV, "store.mjs"), storeV1);
      NodeFS.writeFileSync(NodePath.join(dirV, "store.test.mjs"), vTest0.replace("put(1)", "put(2)"));
      execFileSync("git", ["add", "-A"], { cwd: dirV });
      execFileSync("git", ["commit", "-q", "-m", "v1"], { cwd: dirV });
      const recV1 = runActionEntry(dirV, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(NodePath.join(dirV, "store.mjs"), storeV0);
      const gtV = runVitestGroundTruth(dirV);
      const selV = runActionEntry(dirV, "select", { SFCI_INPUT_LANGUAGE: "vitest" });

      NodeFS.writeFileSync(NodePath.join(dirN, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirN, "store.mjs"), storeV0);
      const nTest0 = [
        'import assert from "node:assert/strict";',
        'import { test } from "node:test";',
        'import { get, put } from "./store.mjs";',
        'test("a", () => { put(1); assert.ok(get() > 0); });',
        'test("b", () => { assert.equal(get(), 1); });',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dirN, "store.test.mjs"), nTest0);
      initGit(dirN);
      const recN0 = runActionEntry(dirN, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(NodePath.join(dirN, "store.mjs"), storeV1);
      NodeFS.writeFileSync(NodePath.join(dirN, "store.test.mjs"), nTest0.replace("put(1)", "put(2)"));
      execFileSync("git", ["add", "-A"], { cwd: dirN });
      execFileSync("git", ["commit", "-q", "-m", "v1"], { cwd: dirN });
      const recN1 = runActionEntry(dirN, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(NodePath.join(dirN, "store.mjs"), storeV0);
      const gtN = spawnSync(process.execPath, ["--test", "store.test.mjs"], {
        cwd: dirN,
        encoding: "utf-8",
      });
      const selN = runActionEntry(dirN, "select", { SFCI_INPUT_LANGUAGE: "node-test" });

      report(
        recV0.exitCode === 0 &&
          recV1.exitCode === 0 &&
          gtV.exitCode !== 0 &&
          selV.exitCode !== 0 &&
          selV.outputs["cache-hit-tests"] === "0" &&
          recN0.exitCode === 0 &&
          recN1.exitCode === 0 &&
          (gtN.status ?? 0) !== 0 &&
          selN.exitCode !== 0 &&
          selN.outputs["cache-hit-tests"] === "0",
        "TS65. Result-cache revert cycle on stateful module never hides failing sibling (Vitest + node-test)",
        `vitest=(gt=${gtV.exitCode}, sel=${selV.exitCode}, out=${JSON.stringify(selV.outputs)}) node=(gt=${gtN.status}, sel=${selN.exitCode}, out=${JSON.stringify(selN.outputs)})`,
      );
    } finally {
      NodeFS.rmSync(dirV, { recursive: true, force: true });
      NodeFS.rmSync(dirN, { recursive: true, force: true });
    }
  }

  // TS66. Alias (const b = box; b.v = v) and default-parameter (b = box) stateless bypasses
  // fail closed and catch broken sibling tests across Vitest and node-test with result-cache enabled
  {
    const dirV = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts66-alias-vitest-"));
    const dirN = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts66-alias-node-"));
    try {
      const aliasMod =
        "function box() {}\nexport function put(v) { const b = box; b.v = v; }\nexport function get() { return box.v; }\n";
      const defMod =
        "function box() {}\nexport function put(v, b = box) { b.v = v; }\nexport function get() { return box.v; }\n";

      NodeFS.writeFileSync(NodePath.join(dirV, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirV, "alias.mjs"), aliasMod);
      NodeFS.writeFileSync(NodePath.join(dirV, "def.mjs"), defMod);
      const vAlias = [
        'import { expect, it } from "vitest";',
        'import { get, put } from "./alias.mjs";',
        'it("a", () => { put(1); expect(get()).toBe(1); });',
        'it("b", () => { expect(get()).toBe(1); });',
        "",
      ].join("\n");
      const vDef = vAlias.replace("./alias.mjs", "./def.mjs");
      NodeFS.writeFileSync(NodePath.join(dirV, "alias.test.mjs"), vAlias);
      NodeFS.writeFileSync(NodePath.join(dirV, "def.test.mjs"), vDef);
      initGit(dirV);
      const recV = runActionEntry(dirV, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(
        NodePath.join(dirV, "alias.test.mjs"),
        vAlias.replace("put(1); expect(get()).toBe(1);", "put(5); expect(get()).toBe(5);"),
      );
      const gtVA = runVitestGroundTruth(dirV);
      const selVA = runActionEntry(dirV, "select", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(NodePath.join(dirV, "alias.test.mjs"), vAlias);
      NodeFS.writeFileSync(
        NodePath.join(dirV, "def.test.mjs"),
        vDef.replace("put(1); expect(get()).toBe(1);", "put(5); expect(get()).toBe(5);"),
      );
      const gtVD = runVitestGroundTruth(dirV);
      const selVD = runActionEntry(dirV, "select", { SFCI_INPUT_LANGUAGE: "vitest" });

      NodeFS.writeFileSync(NodePath.join(dirN, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirN, "alias.mjs"), aliasMod);
      NodeFS.writeFileSync(NodePath.join(dirN, "def.mjs"), defMod);
      const nAlias = [
        'import assert from "node:assert/strict";',
        'import { test } from "node:test";',
        'import { get, put } from "./alias.mjs";',
        'test("a", () => { put(1); assert.equal(get(), 1); });',
        'test("b", () => { assert.equal(get(), 1); });',
        "",
      ].join("\n");
      const nDef = nAlias.replace("./alias.mjs", "./def.mjs");
      NodeFS.writeFileSync(NodePath.join(dirN, "alias.test.mjs"), nAlias);
      NodeFS.writeFileSync(NodePath.join(dirN, "def.test.mjs"), nDef);
      initGit(dirN);
      const recN = runActionEntry(dirN, "record", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(
        NodePath.join(dirN, "alias.test.mjs"),
        nAlias.replace("put(1); assert.equal(get(), 1);", "put(5); assert.equal(get(), 5);"),
      );
      const gtNA = spawnSync(process.execPath, ["--test", "alias.test.mjs"], {
        cwd: dirN,
        encoding: "utf-8",
      });
      const selNA = runActionEntry(dirN, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
      NodeFS.writeFileSync(NodePath.join(dirN, "alias.test.mjs"), nAlias);
      NodeFS.writeFileSync(
        NodePath.join(dirN, "def.test.mjs"),
        nDef.replace("put(1); assert.equal(get(), 1);", "put(5); assert.equal(get(), 5);"),
      );
      const gtND = spawnSync(process.execPath, ["--test", "def.test.mjs"], {
        cwd: dirN,
        encoding: "utf-8",
      });
      const selND = runActionEntry(dirN, "select", { SFCI_INPUT_LANGUAGE: "node-test" });

      report(
        recV.exitCode === 0 &&
          gtVA.exitCode !== 0 &&
          selVA.exitCode !== 0 &&
          gtVD.exitCode !== 0 &&
          selVD.exitCode !== 0 &&
          recN.exitCode === 0 &&
          (gtNA.status ?? 0) !== 0 &&
          selNA.exitCode !== 0 &&
          (gtND.status ?? 0) !== 0 &&
          selND.exitCode !== 0,
        "TS66. Alias and default-parameter stateless bypasses catch failing siblings (Vitest + node-test)",
        `vitest=(alias:${gtVA.exitCode}/${selVA.exitCode}, def:${gtVD.exitCode}/${selVD.exitCode}) node=(alias:${gtNA.status}/${selNA.exitCode}, def:${gtND.status}/${selND.exitCode})`,
      );
    } finally {
      NodeFS.rmSync(dirV, { recursive: true, force: true });
      NodeFS.rmSync(dirN, { recursive: true, force: true });
    }
  }

  // TS67. Vitest vi.setSystemTime body-level state fails open (cache off + cache on)
  // AND API_KEY=test saves graph cleanly without breaking skipping
  {
    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts67-vi-floor-"));
    const dirKey = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts67-apikey-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dir, "package.json"), JSON.stringify({ type: "module" }));
      const viTest = [
        'import { expect, it, vi } from "vitest";',
        'it("a", () => { vi.setSystemTime(1000); expect(Date.now()).toBe(1000); });',
        'it("b", () => { expect(Date.now()).toBe(1000); });',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dir, "clock.test.ts"), viTest);
      initGit(dir);
      const rec = runActionEntry(dir, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(
        NodePath.join(dir, "clock.test.ts"),
        viTest.replace(
          "vi.setSystemTime(1000); expect(Date.now()).toBe(1000);",
          "vi.setSystemTime(2000); expect(Date.now()).toBe(2000);",
        ),
      );
      const gt = runVitestGroundTruth(dir);
      const selOff = runActionEntry(dir, "select", {
        SFCI_INPUT_LANGUAGE: "vitest",
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      const selOn = runActionEntry(dir, "select", { SFCI_INPUT_LANGUAGE: "vitest" });

      NodeFS.writeFileSync(NodePath.join(dirKey, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirKey, "calc.ts"), "export function add(a: number, b: number) { return a + b; }\n");
      NodeFS.writeFileSync(
        NodePath.join(dirKey, "calc.test.ts"),
        'import { expect, it } from "vitest";\nimport { add } from "./calc.ts";\nit("adds", () => expect(add(1, 2)).toBe(3));\n',
      );
      initGit(dirKey);
      const recKey = runActionEntry(dirKey, "record", {
        SFCI_INPUT_LANGUAGE: "vitest",
        API_KEY: "test",
      });
      const graphExists = NodeFS.existsSync(NodePath.join(dirKey, ".sfci/graph.json"));
      const selKey = runActionEntry(dirKey, "select", {
        SFCI_INPUT_LANGUAGE: "vitest",
        API_KEY: "test",
      });

      report(
        rec.exitCode === 0 &&
          gt.exitCode !== 0 &&
          selOff.exitCode !== 0 &&
          selOn.exitCode !== 0 &&
          selOn.outputs["cache-hit-tests"] === "0" &&
          recKey.exitCode === 0 &&
          graphExists &&
          selKey.exitCode === 0 &&
          selKey.outputs["run-all"] === "false" &&
          selKey.outputs["selected-tests"] === "0",
        "TS67. Vitest vi.setSystemTime fails open (cache off/on) and API_KEY=test saves graph cleanly",
        `vi=(gt=${gt.exitCode}, off=${selOff.exitCode}, on=${selOn.exitCode}, out=${JSON.stringify(selOn.outputs)}) key=(rec=${recKey.exitCode}, saved=${graphExists}, sel=${JSON.stringify(selKey.outputs)})`,
      );
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
      NodeFS.rmSync(dirKey, { recursive: true, force: true });
    }
  }

  // TS68. Strict JS allowlist catches destructured Object.assign, for-of/for-in member targets,
  // history.pushState/location.pathname, and performance.mark across Vitest and node-test
  {
    const dirV = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts68-allow-vitest-"));
    const dirN = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts68-allow-node-"));
    try {
      const assignMod =
        "function box() {}\nexport function put(v) { const { assign } = Object; assign(box, { v }); }\nexport function get() { return box.v; }\n";
      const forOfMod =
        "function box() {}\nexport function put(v) { for (box.v of [v]) {} }\nexport function get() { return box.v; }\n";
      const forInMod =
        "function box() {}\nexport function put(v) { for (box.v in { [v]: 1 }) {} }\nexport function get() { return box.v; }\n";
      const perfMod =
        'export function put(v) { performance.mark("m" + v); }\nexport function get() { return performance.getEntriesByName("m1").length; }\n';
      const histMod =
        'export function put(v) { history.pushState(null, "", "/p" + v); }\nexport function get() { return location.pathname; }\n';

      // Vitest repo with minimal browser-like history/location setup (mimicking jsdom)
      NodeFS.writeFileSync(NodePath.join(dirV, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(
        NodePath.join(dirV, "vitest.config.ts"),
        'export default { test: { setupFiles: ["./dom-shim.ts"] } };\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(dirV, "dom-shim.ts"),
        [
          'const loc = { pathname: "/" };',
          "(globalThis as Record<string, unknown>).location = loc;",
          "(globalThis as Record<string, unknown>).history = {",
          "  pushState(_s: unknown, _t: string, url: string) { loc.pathname = String(url); },",
          "};",
          "",
        ].join("\n"),
      );
      NodeFS.writeFileSync(NodePath.join(dirV, "assign.mjs"), assignMod);
      NodeFS.writeFileSync(NodePath.join(dirV, "forof.mjs"), forOfMod);
      NodeFS.writeFileSync(NodePath.join(dirV, "forin.mjs"), forInMod);
      NodeFS.writeFileSync(NodePath.join(dirV, "perf.mjs"), perfMod);
      NodeFS.writeFileSync(NodePath.join(dirV, "hist.mjs"), histMod);

      const vAssign = [
        'import { expect, it } from "vitest";',
        'import { get, put } from "./assign.mjs";',
        'it("a", () => { put(1); expect(get()).toBe(1); });',
        'it("b", () => { expect(get()).toBe(1); });',
        "",
      ].join("\n");
      const vForOf = vAssign.replace("./assign.mjs", "./forof.mjs");
      const vForIn = [
        'import { expect, it } from "vitest";',
        'import { get, put } from "./forin.mjs";',
        'it("a", () => { put("k1"); expect(get()).toBe("k1"); });',
        'it("b", () => { expect(get()).toBe("k1"); });',
        "",
      ].join("\n");
      const vPerf = [
        'import { expect, it } from "vitest";',
        'import { get, put } from "./perf.mjs";',
        'it("a", () => { put(1); expect(get()).toBeGreaterThan(0); });',
        'it("b", () => { expect(get()).toBe(1); });',
        "",
      ].join("\n");
      const vHist = [
        'import { expect, it } from "vitest";',
        'import { get, put } from "./hist.mjs";',
        'it("a", () => { put(1); expect(get()).toBe("/p1"); });',
        'it("b", () => { expect(get()).toBe("/p1"); });',
        "",
      ].join("\n");

      NodeFS.writeFileSync(NodePath.join(dirV, "assign.test.mjs"), vAssign);
      NodeFS.writeFileSync(NodePath.join(dirV, "forof.test.mjs"), vForOf);
      NodeFS.writeFileSync(NodePath.join(dirV, "forin.test.mjs"), vForIn);
      NodeFS.writeFileSync(NodePath.join(dirV, "perf.test.mjs"), vPerf);
      NodeFS.writeFileSync(NodePath.join(dirV, "hist.test.mjs"), vHist);
      initGit(dirV);
      const recV = runActionEntry(dirV, "record", { SFCI_INPUT_LANGUAGE: "vitest" });

      const checkVitestProbe = (
        file: string,
        orig: string,
        from: string,
        to: string,
      ): { gt: number; off: number; on: number } => {
        NodeFS.writeFileSync(NodePath.join(dirV, file), orig.replace(from, to));
        const gt = runVitestGroundTruth(dirV);
        const off = runActionEntry(dirV, "select", {
          SFCI_INPUT_LANGUAGE: "vitest",
          SFCI_INPUT_RESULT_CACHE: "false",
        });
        const on = runActionEntry(dirV, "select", { SFCI_INPUT_LANGUAGE: "vitest" });
        NodeFS.writeFileSync(NodePath.join(dirV, file), orig);
        return { gt: gt.exitCode, off: off.exitCode, on: on.exitCode };
      };

      const pVAssign = checkVitestProbe(
        "assign.test.mjs",
        vAssign,
        "put(1); expect(get()).toBe(1);",
        "put(5); expect(get()).toBe(5);",
      );
      const pVForOf = checkVitestProbe(
        "forof.test.mjs",
        vForOf,
        "put(1); expect(get()).toBe(1);",
        "put(5); expect(get()).toBe(5);",
      );
      const pVForIn = checkVitestProbe(
        "forin.test.mjs",
        vForIn,
        'put("k1"); expect(get()).toBe("k1");',
        'put("k2"); expect(get()).toBe("k2");',
      );
      const pVPerf = checkVitestProbe(
        "perf.test.mjs",
        vPerf,
        "put(1); expect(get()).toBeGreaterThan(0);",
        "put(2); expect(get()).toBe(0);",
      );
      const pVHist = checkVitestProbe(
        "hist.test.mjs",
        vHist,
        'put(1); expect(get()).toBe("/p1");',
        'put(2); expect(get()).toBe("/p2");',
      );

      // Node --test repo for Object destructuring, for-of, for-in, and performance.mark
      NodeFS.writeFileSync(NodePath.join(dirN, "package.json"), JSON.stringify({ type: "module" }));
      NodeFS.writeFileSync(NodePath.join(dirN, "assign.mjs"), assignMod);
      NodeFS.writeFileSync(NodePath.join(dirN, "forof.mjs"), forOfMod);
      NodeFS.writeFileSync(NodePath.join(dirN, "forin.mjs"), forInMod);
      NodeFS.writeFileSync(NodePath.join(dirN, "perf.mjs"), perfMod);

      const nAssign = [
        'import assert from "node:assert/strict";',
        'import { test } from "node:test";',
        'import { get, put } from "./assign.mjs";',
        'test("a", () => { put(1); assert.equal(get(), 1); });',
        'test("b", () => { assert.equal(get(), 1); });',
        "",
      ].join("\n");
      const nForOf = nAssign.replace("./assign.mjs", "./forof.mjs");
      const nForIn = [
        'import assert from "node:assert/strict";',
        'import { test } from "node:test";',
        'import { get, put } from "./forin.mjs";',
        'test("a", () => { put("k1"); assert.equal(get(), "k1"); });',
        'test("b", () => { assert.equal(get(), "k1"); });',
        "",
      ].join("\n");
      const nPerf = [
        'import assert from "node:assert/strict";',
        'import { test } from "node:test";',
        'import { get, put } from "./perf.mjs";',
        'test("a", () => { put(1); assert.ok(get() > 0); });',
        'test("b", () => { assert.equal(get(), 1); });',
        "",
      ].join("\n");

      NodeFS.writeFileSync(NodePath.join(dirN, "assign.test.mjs"), nAssign);
      NodeFS.writeFileSync(NodePath.join(dirN, "forof.test.mjs"), nForOf);
      NodeFS.writeFileSync(NodePath.join(dirN, "forin.test.mjs"), nForIn);
      NodeFS.writeFileSync(NodePath.join(dirN, "perf.test.mjs"), nPerf);
      initGit(dirN);
      const recN = runActionEntry(dirN, "record", { SFCI_INPUT_LANGUAGE: "node-test" });

      const checkNodeProbe = (
        file: string,
        orig: string,
        from: string,
        to: string,
      ): { gt: number; off: number; on: number } => {
        NodeFS.writeFileSync(NodePath.join(dirN, file), orig.replace(from, to));
        const gt = spawnSync(process.execPath, ["--test", file], { cwd: dirN, encoding: "utf-8" });
        const off = runActionEntry(dirN, "select", {
          SFCI_INPUT_LANGUAGE: "node-test",
          SFCI_INPUT_RESULT_CACHE: "false",
        });
        const on = runActionEntry(dirN, "select", { SFCI_INPUT_LANGUAGE: "node-test" });
        NodeFS.writeFileSync(NodePath.join(dirN, file), orig);
        return { gt: gt.status ?? 0, off: off.exitCode, on: on.exitCode };
      };

      const pNAssign = checkNodeProbe(
        "assign.test.mjs",
        nAssign,
        "put(1); assert.equal(get(), 1);",
        "put(5); assert.equal(get(), 5);",
      );
      const pNForOf = checkNodeProbe(
        "forof.test.mjs",
        nForOf,
        "put(1); assert.equal(get(), 1);",
        "put(5); assert.equal(get(), 5);",
      );
      const pNForIn = checkNodeProbe(
        "forin.test.mjs",
        nForIn,
        'put("k1"); assert.equal(get(), "k1");',
        'put("k2"); assert.equal(get(), "k2");',
      );
      const pNPerf = checkNodeProbe(
        "perf.test.mjs",
        nPerf,
        "put(1); assert.ok(get() > 0);",
        "put(2); assert.equal(get(), 0);",
      );

      const allCaught = [
        pVAssign,
        pVForOf,
        pVForIn,
        pVPerf,
        pVHist,
        pNAssign,
        pNForOf,
        pNForIn,
        pNPerf,
      ].every((r) => r.gt !== 0 && r.off !== 0 && r.on !== 0);

      report(
        recV.exitCode === 0 && recN.exitCode === 0 && allCaught,
        "TS68. Strict JS allowlist catches Object destructure, for-of/for-in LHS, history.pushState, and performance.mark",
        JSON.stringify({
          recV: recV.exitCode,
          recN: recN.exitCode,
          pVAssign,
          pVForOf,
          pVForIn,
          pVPerf,
          pVHist,
          pNAssign,
          pNForOf,
          pNForIn,
          pNPerf,
        }),
      );
    } finally {
      NodeFS.rmSync(dirV, { recursive: true, force: true });
      NodeFS.rmSync(dirN, { recursive: true, force: true });
    }
  }

  // TS69. Vitest expect.extend inside test a bails out of testFileBodies to catch broken sibling b,
  // while pure expect asymmetric matchers + safe Object/Array/Math builtins keep sibling skip precision
  {
    const dirBad = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts69-expect-ext-"));
    const dirPure = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-ts69-pure-match-"));
    try {
      NodeFS.writeFileSync(NodePath.join(dirBad, "package.json"), JSON.stringify({ type: "module" }));
      const extTest = [
        'import { expect, it } from "vitest";',
        'it("a", () => {',
        "  expect.extend({",
        '    toBeOk(v: number) { return { pass: v === 1, message: () => "expected 1" }; },',
        "  });",
        "  (expect(1) as unknown as { toBeOk(): void }).toBeOk();",
        "});",
        'it("b", () => { (expect(1) as unknown as { toBeOk(): void }).toBeOk(); });',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dirBad, "matcher.test.ts"), extTest);
      initGit(dirBad);
      const recBad = runActionEntry(dirBad, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(
        NodePath.join(dirBad, "matcher.test.ts"),
        extTest
          .replace("pass: v === 1", "pass: v === 2")
          .replace(
            "(expect(1) as unknown as { toBeOk(): void }).toBeOk();",
            "(expect(2) as unknown as { toBeOk(): void }).toBeOk();",
          ),
      );
      const gtBad = runVitestGroundTruth(dirBad);
      const selBadOff = runActionEntry(dirBad, "select", {
        SFCI_INPUT_LANGUAGE: "vitest",
        SFCI_INPUT_RESULT_CACHE: "false",
      });
      const selBadOn = runActionEntry(dirBad, "select", { SFCI_INPUT_LANGUAGE: "vitest" });

      NodeFS.writeFileSync(
        NodePath.join(dirPure, "package.json"),
        JSON.stringify({ type: "module" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(dirPure, "calc.ts"),
        "export function score(obj: Record<string, number>, xs: number[]) { return Object.keys(obj).length + (Array.isArray(xs) ? Math.floor(xs.length) : 0); }\n",
      );
      const pureTest = [
        'import { expect, it } from "vitest";',
        'import { score } from "./calc.ts";',
        'it("a", () => { expect({ n: score({ k: 1 }, [1, 2]) }).toEqual(expect.objectContaining({ n: expect.any(Number) })); });',
        'it("b", () => { expect(score({ a: 1 }, [])).toBe(1); });',
        "",
      ].join("\n");
      NodeFS.writeFileSync(NodePath.join(dirPure, "calc.test.ts"), pureTest);
      initGit(dirPure);
      const recPure = runActionEntry(dirPure, "record", { SFCI_INPUT_LANGUAGE: "vitest" });
      NodeFS.writeFileSync(
        NodePath.join(dirPure, "calc.test.ts"),
        pureTest.replace("expect.any(Number)", "expect.any(String)"),
      );
      const selPure = runActionEntry(dirPure, "select", { SFCI_INPUT_LANGUAGE: "vitest" });

      report(
        recBad.exitCode === 0 &&
          gtBad.exitCode !== 0 &&
          selBadOff.exitCode !== 0 &&
          selBadOn.exitCode !== 0 &&
          selBadOn.outputs["cache-hit-tests"] === "0" &&
          recPure.exitCode === 0 &&
          selPure.exitCode !== 0 &&
          selPure.outputs["selected-tests"] === "1" &&
          selPure.outputs["skipped-tests"] === "1",
        "TS69. expect.extend fails open across siblings while pure asymmetric matchers keep body-isolation precision",
        `bad=(rec=${recBad.exitCode}, gt=${gtBad.exitCode}, off=${selBadOff.exitCode}, on=${selBadOn.exitCode}, out=${JSON.stringify(selBadOn.outputs)}) pure=(rec=${recPure.exitCode}, sel=${selPure.exitCode}, out=${JSON.stringify(selPure.outputs)})`,
      );
    } finally {
      NodeFS.rmSync(dirBad, { recursive: true, force: true });
      NodeFS.rmSync(dirPure, { recursive: true, force: true });
    }
  }

  return failures;
}

process.exitCode = main();
