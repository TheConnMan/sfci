import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import * as NodeURL from "node:url";
import { ambientEnvMaterial } from "./adapters/shared/crypto.ts";

const REPO_ROOT = NodePath.resolve(NodePath.dirname(NodeURL.fileURLToPath(import.meta.url)), "..");
const ACTION_ENTRY = NodePath.join(REPO_ROOT, "src/action-entry.ts");
const CLI = NodePath.join(REPO_ROOT, "src/cli.ts");
const ACTION_YML = NodePath.join(REPO_ROOT, "action.yml");

function parseGitHubOutput(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const eq = line.indexOf("=");
    if (eq > 0) out[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return out;
}

function runAction(
  cwd: string,
  envOverrides: Record<string, string>,
): { status: number; outputs: Record<string, string>; stdout: string; stderr: string } {
  const outDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-gh-out-"));
  const outputPath = NodePath.join(outDir, "github_output");
  const summaryPath = NodePath.join(outDir, "github_summary");
  NodeFS.writeFileSync(outputPath, "", "utf-8");
  NodeFS.writeFileSync(summaryPath, "", "utf-8");
  try {
    const cleanEnv = { ...process.env };
    delete cleanEnv["NODE_TEST_CONTEXT"];
    const proc = spawnSync(process.execPath, [ACTION_ENTRY], {
      cwd,
      encoding: "utf-8",
      env: {
        ...cleanEnv,
        GITHUB_OUTPUT: outputPath,
        GITHUB_STEP_SUMMARY: summaryPath,
        SFCI_NO_GIT_FETCH: "1",
        ...envOverrides,
      },
    });
    const outputs = parseGitHubOutput(NodeFS.readFileSync(outputPath, "utf-8"));
    return {
      status: proc.status ?? 1,
      outputs,
      stdout: proc.stdout ?? "",
      stderr: proc.stderr ?? "",
    };
  } finally {
    NodeFS.rmSync(outDir, { recursive: true, force: true });
  }
}

function createMiniNodeRepo(): string {
  const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-mq-test-"));
  execFileSync("git", ["init", "-q", "-b", "main"], { cwd: dir });
  execFileSync("git", ["config", "user.email", "ci@example.com"], { cwd: dir });
  execFileSync("git", ["config", "user.name", "ci"], { cwd: dir });
  NodeFS.writeFileSync(
    NodePath.join(dir, "package.json"),
    JSON.stringify({ name: "mini", type: "module", scripts: { test: "node --test" } }),
  );
  NodeFS.writeFileSync(
    NodePath.join(dir, "math.mjs"),
    "export function add(a, b) { return a + b; }\n",
  );
  NodeFS.writeFileSync(
    NodePath.join(dir, "str.mjs"),
    "export function upper(s) { return s.toUpperCase(); }\n",
  );
  NodeFS.writeFileSync(
    NodePath.join(dir, "math.test.mjs"),
    'import assert from "node:assert/strict";\nimport { test } from "node:test";\nimport { add } from "./math.mjs";\ntest("add", () => assert.equal(add(1, 2), 3));\n',
  );
  NodeFS.writeFileSync(
    NodePath.join(dir, "str.test.mjs"),
    'import assert from "node:assert/strict";\nimport { test } from "node:test";\nimport { upper } from "./str.mjs";\ntest("upper", () => assert.equal(upper("hi"), "HI"));\n',
  );
  execFileSync("git", ["add", "."], { cwd: dir });
  execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: dir });
  return dir;
}

describe("action-entry merge_group behavior", () => {
  it("resolves mode=auto on merge_group to audit without saving cache and still honors explicit mode=select", () => {
    const dir = createMiniNodeRepo();
    try {
      const rec = runAction(dir, {
        SFCI_INPUT_MODE: "auto",
        SFCI_INPUT_LANGUAGE: "node-test",
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.equal(rec.status, 0, rec.stderr);
      assert.equal(rec.outputs["mode"], "record");
      assert.equal(rec.outputs["should-save-cache"], "true");

      // Edit math.mjs on a merge_group commit and verify mode=auto runs audit
      NodeFS.writeFileSync(
        NodePath.join(dir, "math.mjs"),
        "export function add(a, b) { return a + b + 0; }\n",
      );
      execFileSync("git", ["add", "math.mjs"], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "touch math"], { cwd: dir });

      const graphBefore = NodeFS.readFileSync(NodePath.join(dir, ".sfci/graph.json"), "utf-8");

      const mqAuto = runAction(dir, {
        SFCI_INPUT_MODE: "auto",
        SFCI_INPUT_LANGUAGE: "node-test",
        GITHUB_EVENT_NAME: "merge_group",
        GITHUB_REF: "refs/heads/gh-readonly-queue/main/pr-1-abc",
      });
      assert.equal(mqAuto.status, 0, mqAuto.stderr);
      assert.equal(mqAuto.outputs["mode"], "audit");
      assert.equal(mqAuto.outputs["run-all"], "true");
      assert.equal(mqAuto.outputs["total-tests"], "2");
      assert.equal(mqAuto.outputs["selected-tests"], "2");
      assert.equal(mqAuto.outputs["should-save-cache"], "false");
      assert.equal(mqAuto.outputs["audit-escapes"], "0");
      assert.equal(mqAuto.outputs["audit-passed"], "true");
      assert.equal(
        NodeFS.readFileSync(NodePath.join(dir, ".sfci/graph.json"), "utf-8"),
        graphBefore,
        "audit mode must not overwrite the cached dependency graph",
      );

      // Explicit mode=select on merge_group still selects only affected tests
      const mqSelect = runAction(dir, {
        SFCI_INPUT_MODE: "select",
        SFCI_INPUT_LANGUAGE: "node-test",
        GITHUB_EVENT_NAME: "merge_group",
        GITHUB_REF: "refs/heads/gh-readonly-queue/main/pr-1-abc",
      });
      assert.equal(mqSelect.status, 0, mqSelect.stderr);
      assert.equal(mqSelect.outputs["mode"], "select");
      assert.equal(mqSelect.outputs["run-all"], "false");
      assert.equal(mqSelect.outputs["selected-tests"], "1");
      assert.equal(mqSelect.outputs["skipped-tests"], "1");
      assert.equal(mqSelect.outputs["should-save-cache"], "false");

      // Break math.mjs and verify merge_group auto-audit catches the failure with 0 escapes
      NodeFS.writeFileSync(
        NodePath.join(dir, "math.mjs"),
        "export function add(a, b) { return a - b; }\n",
      );
      const mqFail = runAction(dir, {
        SFCI_INPUT_MODE: "auto",
        SFCI_INPUT_LANGUAGE: "node-test",
        GITHUB_EVENT_NAME: "merge_group",
        GITHUB_REF: "refs/heads/gh-readonly-queue/main/pr-1-abc",
      });
      assert.notEqual(mqFail.status, 0);
      assert.equal(mqFail.outputs["mode"], "audit");
      assert.equal(mqFail.outputs["audit-escapes"], "0");
      assert.equal(mqFail.outputs["audit-passed"], "true");
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("action.yml restores cache using merge_group.base_sha before falling back to github.sha", () => {
    const yml = NodeFS.readFileSync(ACTION_YML, "utf-8");
    assert.match(
      yml,
      /github\.event\.pull_request\.base\.sha \|\| github\.event\.merge_group\.base_sha \|\| github\.sha/,
    );
  });

  it("action.yml checks existing Node before restoring private Node cache with actions/cache/restore@v4", () => {
    const yml = NodeFS.readFileSync(ACTION_YML, "utf-8");
    const probeIdx = yml.indexOf("id: node-probe");
    const restoreIdx = yml.indexOf("id: node-cache");
    assert.ok(probeIdx > 0 && restoreIdx > probeIdx, "node-probe must precede node-cache");
    const cacheBlock = yml.slice(restoreIdx, yml.indexOf("id: node-check"));
    assert.match(cacheBlock, /if: steps\.node-probe\.outputs\.need_private_node == 'true'/);
    assert.match(cacheBlock, /uses: actions\/cache\/restore@v4/);
    assert.doesNotMatch(cacheBlock, /uses: actions\/cache@v4/);
  });

  it("reports collected test counts (not 0 / 0 / 0) when a full Python record run fails", () => {
    const pyBin = NodeFS.existsSync(NodePath.join(REPO_ROOT, ".venv/bin/python"))
      ? NodePath.join(REPO_ROOT, ".venv/bin/python")
      : "python3";
    const probe = spawnSync(pyBin, ["-m", "pytest", "--version"], { stdio: "ignore" });
    if (probe.status !== 0) return;

    const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-py-fail-rec-"));
    try {
      execFileSync("git", ["init", "-q", "-b", "main"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "ci@example.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "ci"], { cwd: dir });
      NodeFS.writeFileSync(
        NodePath.join(dir, "test_sample.py"),
        "def test_ok_1():\n    assert 1 == 1\n\ndef test_ok_2():\n    assert 2 == 2\n\ndef test_boom():\n    assert 1 == 2\n",
      );
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: dir });

      const res = runAction(dir, {
        SFCI_INPUT_MODE: "record",
        SFCI_INPUT_LANGUAGE: "python",
        SFCI_INPUT_PYTHON_BIN: pyBin,
        GITHUB_EVENT_NAME: "push",
        GITHUB_REF: "refs/heads/main",
      });
      assert.notEqual(res.status, 0);
      assert.equal(res.outputs["total-tests"], "3");
      assert.equal(res.outputs["selected-tests"], "3");
      assert.equal(res.outputs["skipped-tests"], "0");
      assert.equal(res.outputs["should-save-cache"], "false");
      assert.match(res.stdout, /\| record \| python \| 3 \| 3 \| 0 \(0\.0%\) \|/);
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("trust-graph option", () => {
  it("reaches select, audit, and the CLI identically and only when explicitly true", () => {
    const dir = createMiniNodeRepo();
    try {
      // The recorder cannot see a module that fails to parse, so fixing it is a known escape
      NodeFS.writeFileSync(NodePath.join(dir, "broken.mjs"), "export const = 1;\n");
      NodeFS.writeFileSync(
        NodePath.join(dir, "broken.test.mjs"),
        'import assert from "node:assert/strict";\nimport { test } from "node:test";\ntest("rejects", () => assert.rejects(import("./broken.mjs")));\n',
      );
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-q", "-m", "broken"], { cwd: dir });
      const run = (mode: string, trustGraph?: string) =>
        runAction(dir, {
          SFCI_INPUT_MODE: mode,
          SFCI_INPUT_LANGUAGE: "node-test",
          ...(trustGraph === undefined ? {} : { SFCI_INPUT_TRUST_GRAPH: trustGraph }),
        });
      assert.equal(run("record").status, 0);
      NodeFS.writeFileSync(NodePath.join(dir, "broken.mjs"), "export const ok = 1;\n");

      for (const off of [undefined, "false", "yes"]) {
        const sel = run("select", off);
        assert.equal(sel.outputs["run-all"], "true", `trust-graph=${off}`);
        assert.notEqual(sel.status, 0, "the full run must catch the regression");
      }
      const trusted = run("select", "true");
      assert.equal(trusted.status, 0, trusted.stderr);
      assert.equal(trusted.outputs["run-all"], "false");
      assert.equal(trusted.outputs["skipped-tests"], "3");

      // Audit must judge the selection the same option would make
      const auditOff = run("audit");
      assert.notEqual(auditOff.status, 0);
      assert.equal(auditOff.outputs["audit-escapes"], "0");
      const auditOn = run("audit", "true");
      assert.notEqual(auditOn.status, 0);
      assert.equal(auditOn.outputs["audit-escapes"], "1");
      assert.equal(auditOn.outputs["audit-passed"], "false");

      for (const [flags, runAll] of [
        [[], true],
        [["--trust-graph", "false"], true],
        [["--trust-graph"], false],
        [["--trust-graph", "true"], false],
        [["--trust-graph", "--repo", "."], false],
      ] as const) {
        const out = execFileSync(
          process.execPath,
          [CLI, "select", "--graph", ".sfci/graph.json", ...flags],
          { cwd: dir, encoding: "utf-8" },
        );
        assert.equal(JSON.parse(out).runAll, runAll, flags.join(" "));
      }
    } finally {
      NodeFS.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("action.yml forwards trust-graph and defaults it to false", () => {
    const yml = NodeFS.readFileSync(ACTION_YML, "utf-8");
    assert.match(
      yml,
      /\n {2}trust-graph:\n {4}description: .+\n {4}required: false\n {4}default: "false"\n/,
    );
    assert.match(yml, /SFCI_INPUT_TRUST_GRAPH: \$\{\{ inputs\.trust-graph \}\}/);
  });
});

describe("Python adapter contracts shared with TypeScript", () => {
  // Node copies NODE_V8_COVERAGE into children even when spawn is given a custom env.
  // Keep that inherited value in the contract env so Python and TypeScript hash the same keys.
  const adapterChildEnv = (env: Record<string, string>): NodeJS.ProcessEnv => {
    const childEnv: NodeJS.ProcessEnv = {
      PATH: process.env["PATH"],
      PYTHONDONTWRITEBYTECODE: "1",
      ...env,
    };
    const coverage = process.env["NODE_V8_COVERAGE"];
    if (coverage !== undefined && childEnv["NODE_V8_COVERAGE"] === undefined) {
      childEnv["NODE_V8_COVERAGE"] = coverage;
    }
    return childEnv;
  };

  const runAdapter = (code: string, env: Record<string, string>): string =>
    execFileSync("python3", ["-c", code], {
      cwd: NodePath.join(REPO_ROOT, "src/adapters/python"),
      encoding: "utf-8",
      env: adapterChildEnv(env),
    });

  it("traces the syscalls the Python strace parser expects", () => {
    const spec = runAdapter(
      "from sfci_py.strace_tracer import SYSCALL_SPEC; print(SYSCALL_SPEC, end='')",
      {},
    );
    assert.ok(
      NodeFS.readFileSync(ACTION_ENTRY, "utf-8").includes(`"${spec}"`),
      "STRACE_SYSCALL_SPEC in action-entry.ts differs from SYSCALL_SPEC in strace_tracer.py",
    );
  });

  it("digests the ambient env identically and never includes a secret value", () => {
    const env = {
      MY_FLAG: "caf\u00e9 = 1",
      EMPTY: "",
      GITHUB_SHA: "abc",
      SFCI_HMAC_KEY: "k",
      ACTIONS_RUNTIME_TOKEN: "rotates",
      MY_API_TOKEN: "s3cret-value",
      LC_CTYPE: "C.UTF-8",
      PYTHONCOERCECLOCALE: "0",
    };
    const fromPython = runAdapter(
      "import sys; from sfci_py.runner import ambient_env_material as m; sys.stdout.buffer.write(m()[0].encode())",
      env,
    );
    const fromTs = ambientEnvMaterial(adapterChildEnv(env));
    assert.equal(fromPython, fromTs);
    assert.ok(fromTs.includes("MY_FLAG=caf\u00e9 = 1\0") && fromTs.includes("MY_API_TOKEN\0"));
    for (const hidden of ["s3cret-value", "rotates", "abc"]) assert.ok(!fromTs.includes(hidden));
  });

  it("ignores GitHub runner noise but classifies lookalike variables normally", () => {
    const noise = {
      AZURE_EXTENSION_DIR: "/opt/az/azcliextensions",
      XAUTHORITY: "/run/xauth",
      GITHUB_ARTIFACTS: "/runner/_work/_temp/artifacts",
      GITHUB_ARTIFACTS_LIST: "/runner/_work/_temp/artifacts_list",
      GITHUB_ARTIFACTS_DIR: "/runner/_work/_temp/artifacts_dir",
      GITHUB_PATH: "/runner/add_path",
      GITHUB_SHA: "abc",
      GITHUB_RUN_ID: "1",
      GITHUB_WORKFLOW_REF: "o/r/.github/workflows/ci.yml@refs/pull/1/merge",
      PYTEST_CURRENT_TEST: "t",
      PYTEST_XDIST_WORKER: "gw0",
    };
    const tainting = {
      AZURE_CLIENT_SECRET: "v",
      GITHUB_TOKEN: "v",
      PYTEST_APP_TOKEN: "v",
    };
    const tracked = { GITHUB_DEPLOY_TARGET: "prod", PYTEST_ADDOPTS: "-x" };
    const classify = (env: Record<string, string>): { material: string; secrets: string[] } => {
      const out: unknown = JSON.parse(
        runAdapter(
          "import json; from sfci_py.runner import ambient_env_material as m; r = m(); print(json.dumps({'material': r[0], 'secrets': r[1]}))",
          env,
        ),
      );
      return out as { material: string; secrets: string[] };
    };
    const base = classify({});
    assert.deepEqual(classify(noise), base);
    assert.deepEqual(base.secrets, []);

    const env = { ...noise, ...tainting, ...tracked };
    const got = classify(env);
    assert.deepEqual(got.secrets, Object.keys(tainting).sort());
    for (const [key, value] of Object.entries(tracked)) {
      assert.ok(got.material.includes(`${key}=${value}\0`), key);
    }
    const comparedEnv = { ...env, LC_CTYPE: "C.UTF-8" };
    const fromTs = ambientEnvMaterial(adapterChildEnv(comparedEnv));
    const fromPython = classify(comparedEnv).material;
    assert.equal(fromPython, fromTs);
  });
});
