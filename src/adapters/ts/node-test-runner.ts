import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import type { DependencyGraph, DiscoveredTest, TestRecord } from "../../domain/types.ts";
import {
  collectGlobalFileHashes,
  generateEnvHmacKey,
  hashDirListing,
  hashRawFile,
  hmacEnvValue,
  hmacKeyFingerprint,
} from "../shared/crypto.ts";
import { JsonGraphStore } from "../store/json-store.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";
import { OxcAstHasher } from "./oxc-hasher.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const PRELOAD_SCRIPT = NodePath.join(THIS_DIR, "node-test-preload.ts");

const NODE_GLOBAL_FILES = [
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "tsconfig.json",
];

const SKIP_DIRS = new Set(["node_modules", ".git", ".sfci", ".venv", "venv"]);

const NATIVE_TEST_FILENAME_RE = /(?:\.(?:test|spec)|[-_]test|^test[-_].*|^test)\.[cm]?[jt]s$/i;
const TEST_DIR_FILE_RE = /\.[cm]?[jt]s$/i;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === "string");
}

/**
 * Matches Node's native `node --test` discovery:
 * `*.test.*`, `*.spec.*`, `*-test.*`, `*_test.*`, `test-*.*`, `test.*`, and files under `test/`.
 */
export function discoverNodeTestFiles(scopeRoot: string, gitRoot?: string): DiscoveredTest[] {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot ?? scopeRoot);
  const out: DiscoveredTest[] = [];

  const walk = (dir: string, insideTestDir: boolean) => {
    if (!NodeFS.existsSync(dir)) return;
    for (const ent of NodeFS.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(ent.name)) continue;
      const full = NodePath.join(dir, ent.name);
      if (ent.isDirectory()) {
        const nextInTest = insideTestDir || ent.name === "test";
        walk(full, nextInTest);
      } else if (
        NATIVE_TEST_FILENAME_RE.test(ent.name) ||
        (insideTestDir && TEST_DIR_FILE_RE.test(ent.name))
      ) {
        const rel = NodePath.relative(absGit, full).replaceAll("\\", "/");
        if (!rel.startsWith("..")) {
          out.push({ id: rel, file: rel, name: rel });
        }
      }
    }
  };

  walk(absScope, false);
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

export class NodeTestFailureError extends Error {
  readonly exitCode: number;

  constructor(message: string, exitCode: number) {
    super(message);
    this.name = "NodeTestFailureError";
    this.exitCode = exitCode;
  }
}

export async function recordNodeTestGraph(
  scopeRoot: string,
  graphPath: string,
  extraNodeTestArgs: string[] = [],
): Promise<DependencyGraph> {
  const absScope = NodePath.resolve(scopeRoot);
  const vcs = new GitVcsAdapter();
  const gitRoot = vcs.getRepoRoot(absScope) ?? absScope;
  const scopeRel = NodePath.relative(gitRoot, absScope).replaceAll("\\", "/") || ".";

  const testFiles = discoverNodeTestFiles(absScope, gitRoot);
  if (testFiles.length === 0) {
    throw new Error(`No node --test files discovered in ${absScope}`);
  }

  const extraFlags = extraNodeTestArgs.filter((a) => a.startsWith("-"));
  const covBase = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-node-v8-"));
  const preloadUrl = NodeURL.pathToFileURL(PRELOAD_SCRIPT).href;

  try {
    const tests: TestRecord[] = [];
    const refSources = new Set<string>();
    const refAssets = new Set<string>();
    const refDirs = new Set<string>();
    const refEnv = new Set<string>();
    const refTestFiles = new Set<string>();

    for (const tf of testFiles) {
      const safeName = tf.file.replaceAll("/", "__");
      const covDir = NodePath.join(covBase, safeName);
      const ioOut = NodePath.join(covBase, `${safeName}.io.json`);
      NodeFS.mkdirSync(covDir, { recursive: true });
      const fileFull = NodePath.join(gitRoot, tf.file);
      const t0 = performance.now();
      const proc = spawnSync(
        process.execPath,
        ["--import", preloadUrl, "--test", ...extraFlags, fileFull],
        {
          cwd: absScope,
          encoding: "utf-8",
          env: {
            ...process.env,
            NODE_V8_COVERAGE: covDir,
            SFCI_NODE_IO_OUT: ioOut,
            SFCI_GIT_ROOT: gitRoot,
            SFCI_REPO_ROOT: absScope,
          },
        },
      );
      if (proc.status !== 0) {
        const combined = `${proc.stdout ?? ""}\n${proc.stderr ?? ""}`;
        if (/\bfail\s+[1-9]\d*/i.test(combined)) {
          throw new NodeTestFailureError(
            `node --test ${tf.file} failed:\n${combined}`,
            proc.status ?? 1,
          );
        }
        throw new Error(`node --test ${tf.file} failed:\n${combined}`);
      }
      const durationMs = Math.round((performance.now() - t0) * 100) / 100;

      const modules = new Set<string>();
      const funcs = new Set<string>();

      for (const fname of NodeFS.readdirSync(covDir)) {
        if (!fname.endsWith(".json")) continue;
        const data: unknown = JSON.parse(
          NodeFS.readFileSync(NodePath.join(covDir, fname), "utf-8"),
        );
        if (!isRecord(data) || !Array.isArray(data["result"])) continue;
        for (const script of data["result"]) {
          if (!isRecord(script) || typeof script["url"] !== "string") continue;
          if (!script["url"].startsWith("file://")) continue;
          let fsPath: string;
          try {
            fsPath = NodeURL.fileURLToPath(script["url"]);
          } catch {
            continue;
          }
          const resolved = NodePath.resolve(fsPath);
          if (!resolved.startsWith(gitRoot + NodePath.sep)) continue;
          const rel = resolved.slice(gitRoot.length + 1).replaceAll("\\", "/");
          if (
            rel === tf.file ||
            rel === "src/adapters/ts/node-test-preload.ts" ||
            rel.startsWith("node_modules/") ||
            rel.includes("/node_modules/") ||
            !/\.[cm]?[jt]sx?$/i.test(rel)
          ) {
            continue;
          }
          const fns = Array.isArray(script["functions"]) ? script["functions"] : [];
          let touched = false;
          for (let idx = 0; idx < fns.length; idx++) {
            const fn = fns[idx];
            if (!isRecord(fn) || !Array.isArray(fn["ranges"])) continue;
            const executed = fn["ranges"].some(
              (r) => isRecord(r) && typeof r["count"] === "number" && r["count"] > 0,
            );
            if (!executed) continue;
            touched = true;
            const fnName = typeof fn["functionName"] === "string" ? fn["functionName"] : "";
            if (fnName) {
              funcs.add(`${rel}::${fnName}`);
            } else if (idx > 0) {
              funcs.add(`${rel}::<anonymous>`);
            }
          }
          if (touched) modules.add(rel);
        }
      }

      let ioAssets: string[] = [];
      let ioDirs: string[] = [];
      let ioEnv: string[] = [];
      let ioUnskippable = false;
      if (NodeFS.existsSync(ioOut)) {
        try {
          const ioData: unknown = JSON.parse(NodeFS.readFileSync(ioOut, "utf-8"));
          if (isRecord(ioData)) {
            if (isStringArray(ioData["assets"])) ioAssets = ioData["assets"];
            if (isStringArray(ioData["dirReads"])) ioDirs = ioData["dirReads"];
            if (isStringArray(ioData["envKeys"])) ioEnv = ioData["envKeys"];
            if (typeof ioData["unskippable"] === "boolean") ioUnskippable = ioData["unskippable"];
          }
        } catch {
          ioUnskippable = true;
        }
      }

      refTestFiles.add(tf.file);
      for (const m of modules) refSources.add(m);
      for (const a of ioAssets) refAssets.add(a);
      for (const d of ioDirs) refDirs.add(d);
      for (const e of ioEnv) refEnv.add(e);

      tests.push({
        id: tf.id,
        file: tf.file,
        name: tf.name,
        durationMs,
        modules: [...modules].sort(),
        functions: [...funcs].sort(),
        assets: ioAssets,
        envKeys: ioEnv,
        dirReads: ioDirs,
        unskippable: ioUnskippable,
      });
    }

    const hasher = new OxcAstHasher(absScope);
    const fileHashes: DependencyGraph["fileHashes"] = {};
    for (const rel of [...refSources].sort()) {
      const full = NodePath.join(gitRoot, rel);
      if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        fileHashes[rel] = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
      }
    }

    const assetHashes: Record<string, string> = {};
    for (const rel of [...refAssets].sort()) {
      assetHashes[rel] = hashRawFile(NodePath.join(gitRoot, rel));
    }

    const dirHashes: Record<string, string> = {};
    for (const rel of [...refDirs].sort()) {
      dirHashes[rel] = hashDirListing(NodePath.join(gitRoot, rel));
    }

    const testFileHashes: Record<string, string> = {};
    for (const rel of [...refTestFiles].sort()) {
      testFileHashes[rel] = hashRawFile(NodePath.join(gitRoot, rel));
    }

    const envHmacKey = process.env["SFCI_HMAC_KEY"] || generateEnvHmacKey();
    const envSnapshot: Record<string, string | null> = {};
    for (const k of [...refEnv].sort()) {
      envSnapshot[k] = hmacEnvValue(envHmacKey, process.env[k]);
    }
    const keyFingerprint = refEnv.size > 0 ? hmacKeyFingerprint(envHmacKey) : "";

    const globalHashes: Record<string, string> = {
      ...collectGlobalFileHashes(gitRoot, absScope, NODE_GLOBAL_FILES),
      "config:node-test": extraNodeTestArgs.join(" ").trim(),
      "runtime:node": process.version,
      "runtime:os": process.platform,
      "runtime:arch": process.arch,
    };

    const graph: DependencyGraph = {
      version: 2,
      language: "node-test",
      baseCommit: vcs.getHeadCommit(gitRoot) ?? "NO_GIT_HEAD",
      hmacKeyFingerprint: keyFingerprint,
      meta: {
        scope: scopeRel,
        os: process.platform,
        arch: process.arch,
        runtimeVersion: `node-${process.version}`,
        adapterVersion: "0.4.0",
      },
      globalHashes,
      envSnapshot,
      dirHashes,
      fileHashes,
      assetHashes,
      testFileHashes,
      tests,
    };

    new JsonGraphStore().save(NodePath.resolve(graphPath), graph);
    return graph;
  } finally {
    NodeFS.rmSync(covBase, { recursive: true, force: true });
  }
}

export interface NodeTestRunResult {
  exitCode: number;
  executedCount: number;
  skippedCount: number;
}

export function runSelectedNodeTests(
  scopeRoot: string,
  gitRoot: string,
  files?: string[],
  extraNodeTestArgs: string[] = [],
): NodeTestRunResult {
  const absScope = NodePath.resolve(scopeRoot);
  const absGit = NodePath.resolve(gitRoot);
  const args = ["--test"];
  if (files && files.length > 0) {
    const extraFlags = extraNodeTestArgs.filter((a) => a.startsWith("-"));
    args.push(...extraFlags);
    for (const f of files) {
      args.push(NodePath.join(absGit, f));
    }
  } else if (extraNodeTestArgs.length > 0) {
    args.push(...extraNodeTestArgs);
  } else {
    // Pass discovered files explicitly on full runs so *.spec.cjs and other
    // discovered test files are never dropped by Node's narrower default globs.
    const discovered = discoverNodeTestFiles(absScope, absGit);
    for (const tf of discovered) {
      args.push(NodePath.join(absGit, tf.file));
    }
  }
  const proc = spawnSync(process.execPath, args, {
    cwd: absScope,
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (proc.stdout) process.stdout.write(proc.stdout);
  if (proc.stderr) process.stderr.write(proc.stderr);
  const combined = `${proc.stdout ?? ""}\n${proc.stderr ?? ""}`;
  const mPass = combined.match(/pass\s+(\d+)/i);
  const mFail = combined.match(/fail\s+(\d+)/i);
  const mSkip = combined.match(/skipped\s+(\d+)/i);
  const mTests = combined.match(/tests\s+(\d+)/i);
  const skippedCount = Number(mSkip?.[1] ?? 0);
  const executedCount =
    mPass || mFail ? Number(mPass?.[1] ?? 0) + Number(mFail?.[1] ?? 0) : Number(mTests?.[1] ?? 0);
  return { exitCode: proc.status ?? 1, executedCount, skippedCount };
}
