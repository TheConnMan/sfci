/**
 * Vitest setupFile hook using V8 Profiler.startPreciseCoverage + Node IO/env hooks.
 *
 * Activated when SFCI_VITEST_SHARD_DIR is set in the environment.
 * Captures per-test executed V8 function edges, module imports, fs reads, dir listings,
 * env reads, and socket/process spawns, writing one shard JSON per worker on exit.
 */
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeInspector from "node:inspector/promises";
import { createRequire } from "node:module";
import * as NodeNet from "node:net";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach } from "vitest";
import { isSecretEnvKey } from "../../domain/selector.ts";

const cjsRequire = createRequire(import.meta.url);
const mutableFS = cjsRequire("node:fs") as typeof NodeFS;

interface RecordedShardTest {
  id: string;
  file: string;
  name: string;
  durationMs: number;
  modules: string[];
  functions: string[];
  assets: string[];
  envKeys: string[];
  dirReads: string[];
  unskippable: boolean;
}

const shardDir = process.env.SFCI_VITEST_SHARD_DIR;
const repoRoot = NodePath.resolve(process.env.SFCI_REPO_ROOT || process.cwd());

if (shardDir) {
  const session = new NodeInspector.Session();
  const recorded: RecordedShardTest[] = [];

  let active = false;
  let currentAssets = new Set<string>();
  let currentDirs = new Set<string>();
  let currentEnv = new Set<string>();
  let currentUnskippable = false;

  let importModules = new Set<string>();
  let importFuncs = new Set<string>();
  let importAssets = new Set<string>();
  let importDirs = new Set<string>();
  let importEnv = new Set<string>();
  let importUnskippable = false;
  let capturedImportBaseline = false;
  let testStartMs = 0;

  const toRepoRel = (rawPath: string): string | undefined => {
    let p = rawPath;
    if (p.startsWith("file://")) {
      try {
        p = NodeURL.fileURLToPath(p);
      } catch {
        return undefined;
      }
    }
    const resolved = NodePath.resolve(p);
    if (resolved === repoRoot) return ".";
    if (!resolved.startsWith(repoRoot + NodePath.sep)) return undefined;
    const rel = resolved.slice(repoRoot.length + 1).replaceAll("\\", "/");
    if (
      rel.startsWith("node_modules/") ||
      rel.includes("/node_modules/") ||
      rel.startsWith(".git/") ||
      rel.startsWith(".sfci/")
    ) {
      return undefined;
    }
    return rel;
  };

  // Patch lightweight fs & net hooks on the mutable CJS fs object
  const origReadFileSync = mutableFS.readFileSync;
  const origReaddirSync = mutableFS.readdirSync;
  const origExistsSync = mutableFS.existsSync;
  const origNetConnect = NodeNet.Socket.prototype.connect;

  const recordAsset = (p: NodeFS.PathOrFileDescriptor) => {
    if (!active || typeof p !== "string") return;
    const rel = toRepoRel(p);
    if (rel && rel !== "." && !/\.[cm]?[jt]sx?$/i.test(rel)) {
      currentAssets.add(rel);
    }
  };

  const recordDir = (p: NodeFS.PathLike) => {
    if (!active || typeof p !== "string") return;
    const rel = toRepoRel(p);
    if (rel) currentDirs.add(rel);
  };

  (mutableFS as unknown as Record<string, unknown>).readFileSync = function patchedReadFileSync(
    p: NodeFS.PathOrFileDescriptor,
    ...rest: unknown[]
  ) {
    recordAsset(p);
    return (origReadFileSync as (...a: unknown[]) => unknown).call(this, p, ...rest);
  };

  (mutableFS as unknown as Record<string, unknown>).readdirSync = function patchedReaddirSync(
    p: NodeFS.PathLike,
    ...rest: unknown[]
  ) {
    recordDir(p);
    return (origReaddirSync as (...a: unknown[]) => unknown).call(this, p, ...rest);
  };

  (mutableFS as unknown as Record<string, unknown>).existsSync = function patchedExistsSync(
    p: NodeFS.PathLike,
  ) {
    if (active && typeof p === "string") {
      const rel = toRepoRel(p);
      if (rel && rel !== "." && !/\.[cm]?[jt]sx?$/i.test(rel)) {
        currentAssets.add(rel);
        const parent = NodePath.dirname(rel).replaceAll("\\", "/");
        currentDirs.add(parent);
      }
    }
    return origExistsSync.call(this, p);
  };

  (NodeNet.Socket.prototype as unknown as Record<string, unknown>).connect = function patchedConnect(
    ...args: unknown[]
  ) {
    if (active) currentUnskippable = true;
    return (origNetConnect as (...a: unknown[]) => unknown).apply(this, args);
  };

  // Track process.env reads via a Proxy installed as a writable data descriptor
  // (Node rejects getter descriptors when tests mutate process.env or call vi.stubEnv)
  const rawEnv = process.env;
  const envProxy = new Proxy(rawEnv, {
    get(target, prop, receiver) {
      if (active && typeof prop === "string" && !prop.startsWith("SFCI_")) {
        if (isSecretEnvKey(prop)) {
          currentUnskippable = true;
        } else {
          currentEnv.add(prop);
        }
      }
      return Reflect.get(target, prop, receiver);
    },
    set(target, prop, value) {
      return Reflect.set(target, prop, value);
    },
    deleteProperty(target, prop) {
      return Reflect.deleteProperty(target, prop);
    },
    has(target, prop) {
      if (active && typeof prop === "string" && !prop.startsWith("SFCI_")) {
        if (isSecretEnvKey(prop)) currentUnskippable = true;
        else currentEnv.add(prop);
      }
      return Reflect.has(target, prop);
    },
    ownKeys(target) {
      if (active) currentUnskippable = true;
      return Reflect.ownKeys(target);
    },
  });
  Object.defineProperty(process, "env", {
    configurable: true,
    enumerable: true,
    writable: true,
    value: envProxy,
  });

  const extractCoverage = async (
    testFileRel: string,
  ): Promise<{ modules: Set<string>; funcs: Set<string> }> => {
    const res = (await session.post("Profiler.takePreciseCoverage")) as {
      result: Array<{
        url: string;
        functions: Array<{
          functionName: string;
          ranges: Array<{ startOffset: number; endOffset: number; count: number }>;
        }>;
      }>;
    };
    const modules = new Set<string>();
    const funcs = new Set<string>();
    for (const script of res.result ?? []) {
      if (!script.url) continue;
      // Strip Vite query params like ?v=123
      const cleanUrl = script.url.split("?")[0]!;
      const rel = toRepoRel(cleanUrl);
      if (!rel || rel === testFileRel || !/\.[cm]?[jt]sx?$/i.test(rel)) continue;
      let touched = false;
      for (const fn of script.functions) {
        const executed = fn.ranges.some((r) => r.count > 0);
        if (!executed) continue;
        touched = true;
        if (fn.functionName) {
          funcs.add(`${rel}::${fn.functionName}`);
        }
      }
      if (touched) modules.add(rel);
    }
    return { modules, funcs };
  };

  beforeAll(async () => {
    session.connect();
    await session.post("Profiler.enable");
    await session.post("Profiler.startPreciseCoverage", {
      callCount: true,
      detailed: true,
    });
  });

  beforeEach(async (ctx) => {
    const testFileRel = ctx.task.file?.filepath ? (toRepoRel(ctx.task.file.filepath) ?? ctx.task.file.name) : "";
    if (!capturedImportBaseline) {
      const imp = await extractCoverage(testFileRel);
      importModules = imp.modules;
      importFuncs = imp.funcs;
      importAssets = new Set(currentAssets);
      importDirs = new Set(currentDirs);
      importEnv = new Set(currentEnv);
      importUnskippable = currentUnskippable;
      capturedImportBaseline = true;
    } else {
      await session.post("Profiler.takePreciseCoverage");
    }

    currentAssets = new Set(importAssets);
    currentDirs = new Set(importDirs);
    currentEnv = new Set(importEnv);
    currentUnskippable = importUnskippable;
    testStartMs = performance.now();
    active = true;
  });

  afterEach(async (ctx) => {
    active = false;
    const durationMs = Math.round((performance.now() - testStartMs) * 100) / 100;
    const testFileRel = ctx.task.file?.filepath
      ? (toRepoRel(ctx.task.file.filepath) ?? ctx.task.file.name)
      : "";
    const cov = await extractCoverage(testFileRel);

    // Never record failed or skipped tests
    if (ctx.task.result?.state !== "pass") return;

    const fullName = ctx.task.suite?.name
      ? `${ctx.task.suite.name} > ${ctx.task.name}`
      : ctx.task.name;
    const id = `${testFileRel}::${fullName}`;

    const modules = new Set([...importModules, ...cov.modules]);
    modules.delete(testFileRel);
    const funcs = new Set([...importFuncs, ...cov.funcs]);

    recorded.push({
      id,
      file: testFileRel,
      name: fullName,
      durationMs,
      modules: [...modules].sort(),
      functions: [...funcs].sort(),
      assets: [...currentAssets].sort(),
      envKeys: [...currentEnv].sort(),
      dirReads: [...currentDirs].sort(),
      unskippable: currentUnskippable,
    });
  });

  afterAll(async () => {
    active = false;
    try {
      await session.post("Profiler.stopPreciseCoverage");
      await session.post("Profiler.disable");
      session.disconnect();
    } catch {
      // ignore disconnect errors
    }
    if (recorded.length > 0) {
      NodeFS.mkdirSync(shardDir, { recursive: true });
      const shardFile = NodePath.join(
        shardDir,
        `shard-${process.pid}-${NodeCrypto.randomBytes(4).toString("hex")}.json`,
      );
      NodeFS.writeFileSync(shardFile, JSON.stringify(recorded, null, 2), "utf-8");
    }
  });
}
