import { spawnSync } from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import type { DependencyGraph, DiscoveredTest, TestRecord } from "../../domain/types.ts";
import {
  generateEnvHmacKey,
  hashRawFile,
} from "../shared/crypto.ts";
import { JsonGraphStore } from "../store/json-store.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";
import { OxcAstHasher } from "./oxc-hasher.ts";

export function discoverNodeTestFiles(repoRoot: string): DiscoveredTest[] {
  const absRoot = NodePath.resolve(repoRoot);
  const out: DiscoveredTest[] = [];
  const walk = (dir: string) => {
    for (const ent of NodeFS.readdirSync(dir, { withFileTypes: true })) {
      if (
        ent.name === "node_modules" ||
        ent.name === ".git" ||
        ent.name === ".sfci" ||
        ent.name === "dist"
      ) {
        continue;
      }
      const full = NodePath.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (/\.test\.[cm]?[jt]s$/i.test(ent.name)) {
        const rel = NodePath.relative(absRoot, full).replaceAll("\\", "/");
        out.push({ id: rel, file: rel, name: rel });
      }
    }
  };
  walk(absRoot);
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

export async function recordNodeTestGraph(
  repoRoot: string,
  graphPath: string,
): Promise<DependencyGraph> {
  const absRoot = NodePath.resolve(repoRoot);
  const testFiles = discoverNodeTestFiles(absRoot);
  const covBase = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-node-v8-"));

  try {
    const tests: TestRecord[] = [];
    const refSources = new Set<string>();
    const refTestFiles = new Set<string>();

    for (const tf of testFiles) {
      const covDir = NodePath.join(covBase, tf.file.replaceAll("/", "__"));
      NodeFS.mkdirSync(covDir, { recursive: true });
      const t0 = performance.now();
      const proc = spawnSync(process.execPath, ["--test", tf.file], {
        cwd: absRoot,
        encoding: "utf-8",
        env: { ...process.env, NODE_V8_COVERAGE: covDir },
      });
      if (proc.status !== 0) {
        throw new Error(`node --test ${tf.file} failed:\n${proc.stdout}\n${proc.stderr}`);
      }
      const durationMs = Math.round((performance.now() - t0) * 100) / 100;

      const modules = new Set<string>();
      const funcs = new Set<string>();

      for (const fname of NodeFS.readdirSync(covDir)) {
        if (!fname.endsWith(".json")) continue;
        const data = JSON.parse(
          NodeFS.readFileSync(NodePath.join(covDir, fname), "utf-8"),
        ) as {
          result?: Array<{
            url?: string;
            functions?: Array<{
              functionName?: string;
              ranges?: Array<{ count: number }>;
            }>;
          }>;
        };
        for (const script of data.result ?? []) {
          if (!script.url || !script.url.startsWith("file://")) continue;
          let fsPath: string;
          try {
            fsPath = NodeURL.fileURLToPath(script.url);
          } catch {
            continue;
          }
          const resolved = NodePath.resolve(fsPath);
          if (!resolved.startsWith(absRoot + NodePath.sep)) continue;
          const rel = resolved.slice(absRoot.length + 1).replaceAll("\\", "/");
          if (
            rel === tf.file ||
            rel.startsWith("node_modules/") ||
            rel.includes("/node_modules/") ||
            !/\.[cm]?[jt]sx?$/i.test(rel)
          ) {
            continue;
          }
          let touched = false;
          for (const fn of script.functions ?? []) {
            if (!(fn.ranges ?? []).some((r) => r.count > 0)) continue;
            touched = true;
            if (fn.functionName) {
              funcs.add(`${rel}::${fn.functionName}`);
            }
          }
          if (touched) modules.add(rel);
        }
      }

      refTestFiles.add(tf.file);
      for (const m of modules) refSources.add(m);

      tests.push({
        id: tf.id,
        file: tf.file,
        name: tf.name,
        durationMs,
        modules: [...modules].sort(),
        functions: [...funcs].sort(),
        assets: [],
        envKeys: [],
        dirReads: [],
        unskippable: false,
      });
    }

    const hasher = new OxcAstHasher(absRoot);
    const fileHashes: DependencyGraph["fileHashes"] = {};
    for (const rel of [...refSources].sort()) {
      const full = NodePath.join(absRoot, rel);
      if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        fileHashes[rel] = await hasher.hashSource(rel, NodeFS.readFileSync(full, "utf-8"));
      }
    }

    const testFileHashes: Record<string, string> = {};
    for (const rel of [...refTestFiles].sort()) {
      testFileHashes[rel] = hashRawFile(NodePath.join(absRoot, rel));
    }

    const globalHashes: Record<string, string> = {};
    for (const cfg of ["package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "tsconfig.json"]) {
      const full = NodePath.join(absRoot, cfg);
      if (NodeFS.existsSync(full)) globalHashes[cfg] = hashRawFile(full);
    }

    const vcs = new GitVcsAdapter();
    const graph: DependencyGraph = {
      version: 2,
      language: "node-test",
      baseCommit: vcs.getHeadCommit(absRoot) ?? "NO_GIT_HEAD",
      envHmacKey: process.env.SFCI_HMAC_KEY || generateEnvHmacKey(),
      meta: {
        os: process.platform,
        arch: process.arch,
        runtimeVersion: `node-${process.version}`,
        adapterVersion: "0.2.0",
      },
      globalHashes,
      envSnapshot: {},
      dirHashes: {},
      fileHashes,
      assetHashes: {},
      testFileHashes,
      tests,
    };

    new JsonGraphStore().save(NodePath.resolve(graphPath), graph);
    return graph;
  } finally {
    NodeFS.rmSync(covBase, { recursive: true, force: true });
  }
}

export function runSelectedNodeTests(repoRoot: string, files: string[]): number {
  if (files.length === 0) return 0;
  const proc = spawnSync(process.execPath, ["--test", ...files], {
    cwd: NodePath.resolve(repoRoot),
    stdio: "inherit",
  });
  return proc.status ?? 1;
}
