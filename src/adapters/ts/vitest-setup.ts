/**
 * Vitest setupFile hook using V8 Profiler.startPreciseCoverage + Node IO/env/process/net hooks.
 *
 * Activated immediately at setup load (before test module evaluation) when SFCI_VITEST_SHARD_DIR
 * is set. Patches node:fs, node:fs/promises, node:child_process, node:net + syncBuiltinESMExports(),
 * walks full describe() ancestor chains, merges between-test / nested beforeAll coverage, and
 * records static transitive JS/TS imports into modules.
 */
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeInspector from "node:inspector/promises";
import * as NodeModule from "node:module";
import * as NodeNet from "node:net";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { afterAll, afterEach, beforeEach } from "vitest";
import { isSecretEnvKey } from "../../domain/selector.ts";

const cjsRequire = NodeModule.createRequire(import.meta.url);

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

interface SuiteLike {
  name?: string | undefined;
  suite?: SuiteLike | undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function buildFullTestName(task: { name: string; suite?: SuiteLike | undefined }): string {
  const parts: string[] = [];
  let cur: SuiteLike | undefined = task.suite;
  while (cur) {
    if (cur.name) parts.unshift(cur.name);
    cur = cur.suite;
  }
  parts.push(task.name);
  return parts.join(" > ");
}

function patchMethod(
  obj: object,
  key: string,
  wrapper: (orig: (...args: unknown[]) => unknown) => (...args: unknown[]) => unknown,
): void {
  const current: unknown = Reflect.get(obj, key);
  if (typeof current !== "function") return;
  const origFn = (...args: unknown[]): unknown => Reflect.apply(current, obj, args);
  Reflect.set(obj, key, function patched(this: unknown, ...args: unknown[]): unknown {
    return Reflect.apply(wrapper(origFn), this, args);
  });
}

function patchProtoMethod(
  proto: object,
  key: string,
  wrapper: (
    orig: (this: unknown, ...args: unknown[]) => unknown,
  ) => (this: unknown, ...args: unknown[]) => unknown,
): void {
  const current: unknown = Reflect.get(proto, key);
  if (typeof current !== "function") return;
  const origFn = function callOrig(this: unknown, ...args: unknown[]): unknown {
    return Reflect.apply(current, this, args);
  };
  Reflect.set(proto, key, wrapper(origFn));
}

const JS_TS_EXTS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const IMPORT_RE =
  /(?:import|export)\s+(?:[^"'()]*?\s+from\s+)?["']([^"']+)["']|require\s*\(\s*["']([^"']+)["']\s*\)/g;

function computeStaticTransitiveImports(
  gitRoot: string,
  startRel: string,
): { modules: Set<string>; assets: Set<string> } {
  const visited = new Set<string>();
  const assets = new Set<string>();
  const queue = [startRel];

  const resolveRel = (fromRel: string, spec: string): string | undefined => {
    if (!spec.startsWith(".")) return undefined;
    const baseDir = NodePath.dirname(NodePath.join(gitRoot, fromRel));
    const rawTarget = NodePath.resolve(baseDir, spec);
    const candidates: string[] = [rawTarget];
    if (/\.[cm]?js$/i.test(rawTarget)) {
      candidates.push(rawTarget.replace(/\.js$/i, ".ts"), rawTarget.replace(/\.js$/i, ".tsx"));
      candidates.push(rawTarget.replace(/\.mjs$/i, ".mts"), rawTarget.replace(/\.cjs$/i, ".cts"));
    }
    for (const ext of JS_TS_EXTS) {
      candidates.push(`${rawTarget}${ext}`);
      candidates.push(NodePath.join(rawTarget, `index${ext}`));
    }
    for (const c of candidates) {
      if (NodeFS.existsSync(c) && NodeFS.statSync(c).isFile()) {
        const rel = NodePath.relative(gitRoot, c).replaceAll("\\", "/");
        if (
          !rel.startsWith("..") &&
          !rel.startsWith("node_modules/") &&
          !rel.includes("/node_modules/")
        ) {
          return rel;
        }
      }
    }
    return undefined;
  };

  while (queue.length > 0) {
    const rel = queue.pop();
    if (!rel || visited.has(rel)) continue;
    if (!/\.[cm]?[jt]sx?$/i.test(rel)) {
      assets.add(rel);
      continue;
    }
    visited.add(rel);
    const full = NodePath.join(gitRoot, rel);
    if (!NodeFS.existsSync(full) || !NodeFS.statSync(full).isFile()) continue;
    let src = "";
    try {
      src = NodeFS.readFileSync(full, "utf-8");
    } catch {
      continue;
    }
    for (const m of src.matchAll(IMPORT_RE)) {
      const spec = m[1] ?? m[2];
      if (!spec) continue;
      const target = resolveRel(rel, spec);
      if (target && !visited.has(target)) queue.push(target);
    }
  }

  visited.delete(startRel);
  return { modules: visited, assets };
}

const IGNORED_VITEST_ENV_KEYS = new Set([
  "FORCE_COLOR",
  "NO_COLOR",
  "COLORTERM",
  "TERM",
  "DEBUG",
  "NODE_V8_COVERAGE",
  "NODE_CLUSTER_SCHED_POLICY",
  "WATCH_REPORT_DEPENDENCIES",
  "VITEST",
  "VITEST_WORKER_ID",
  "VITEST_POOL_ID",
  "SFCI_HMAC_KEY",
  "SFCI_GIT_ROOT",
  "SFCI_REPO_ROOT",
  "SFCI_VITEST_SHARD_DIR",
  "SFCI_DISABLE_STRACE",
  "SFCI_DEFAULT_BRANCH",
]);

function isIgnoredEnvProp(prop: string): boolean {
  return (
    IGNORED_VITEST_ENV_KEYS.has(prop) ||
    prop.startsWith("SFCI_INPUT_") ||
    prop.startsWith("SFCI_VITEST_") ||
    prop.startsWith("VITEST_")
  );
}

const shardDir = process.env["SFCI_VITEST_SHARD_DIR"];
const gitRoot = NodePath.resolve(
  process.env["SFCI_GIT_ROOT"] || process.env["SFCI_REPO_ROOT"] || process.cwd(),
);

if (shardDir) {
  const session = new NodeInspector.Session();
  const recorded: RecordedShardTest[] = [];
  const transitiveCache = new Map<string, { modules: Set<string>; assets: Set<string> }>();

  // Active immediately at setup load so test module top-level IO/env/imports are captured
  let active = true;
  let currentAssets = new Set<string>();
  let currentDirs = new Set<string>();
  let currentEnv = new Set<string>();
  let currentUnskippable = false;

  const sharedModules = new Set<string>();
  const sharedFuncs = new Set<string>();
  const sharedAssets = new Set<string>();
  const sharedDirs = new Set<string>();
  const sharedEnv = new Set<string>();
  let sharedUnskippable = false;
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
    if (resolved === gitRoot) return ".";
    if (!resolved.startsWith(gitRoot + NodePath.sep)) return undefined;
    const rel = resolved.slice(gitRoot.length + 1).replaceAll("\\", "/");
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

  const pathToString = (p: unknown): string | undefined => {
    if (typeof p === "string") return p;
    if (p instanceof URL) return p.href;
    if (Buffer.isBuffer(p)) return p.toString("utf-8");
    return undefined;
  };

  const recordAsset = (p: unknown): void => {
    if (!active) return;
    const s = pathToString(p);
    if (!s) return;
    const rel = toRepoRel(s);
    if (rel && rel !== "." && !/\.[cm]?[jt]sx?$/i.test(rel)) {
      currentAssets.add(rel);
    }
  };

  const recordDirRecursive = (p: unknown, opts: unknown): void => {
    if (!active) return;
    const s = pathToString(p);
    if (!s) return;
    const rel = toRepoRel(s);
    if (!rel) return;
    currentDirs.add(rel);
    const recursive = isRecord(opts) && opts["recursive"] === true;
    if (recursive) {
      try {
        const abs = NodePath.resolve(s.startsWith("file://") ? NodeURL.fileURLToPath(s) : s);
        const stack = [abs];
        while (stack.length > 0) {
          const d = stack.pop();
          if (!d) continue;
          for (const ent of origReaddirSync(d, { withFileTypes: true })) {
            if (ent.isDirectory() && ent.name !== "node_modules" && ent.name !== ".git") {
              const sub = NodePath.join(d, ent.name);
              const subRel = toRepoRel(sub);
              if (subRel) {
                currentDirs.add(subRel);
                stack.push(sub);
              }
            }
          }
        }
      } catch {
        // ignore recursive walk errors
      }
    }
  };

  const recordStatOrExists = (p: unknown): void => {
    if (!active) return;
    const s = pathToString(p);
    if (!s) return;
    const rel = toRepoRel(s);
    if (rel && rel !== "." && !/\.[cm]?[jt]sx?$/i.test(rel)) {
      currentAssets.add(rel);
      const parent = NodePath.dirname(rel).replaceAll("\\", "/");
      if (parent !== ".") currentDirs.add(parent);
    }
  };

  const mutableFS: unknown = cjsRequire("node:fs");
  const mutableFSPromises: unknown = cjsRequire("node:fs/promises");
  const mutableChildProcess: unknown = cjsRequire("node:child_process");
  const origReaddirSync = NodeFS.readdirSync;

  if (isRecord(mutableFS)) {
    for (const fnName of ["readFileSync", "readFile", "createReadStream"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordAsset(p);
        return orig(p, ...rest);
      });
    }
    for (const fnName of ["readdirSync", "readdir"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, opts, ...rest) => {
        recordDirRecursive(p, opts);
        return orig(p, opts, ...rest);
      });
    }
    for (const fnName of [
      "existsSync",
      "statSync",
      "lstatSync",
      "readlinkSync",
      "stat",
      "lstat",
      "readlink",
    ]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordStatOrExists(p);
        return orig(p, ...rest);
      });
    }
  }

  if (isRecord(mutableFSPromises)) {
    patchMethod(mutableFSPromises, "readFile", (orig) => (p, ...rest) => {
      recordAsset(p);
      return orig(p, ...rest);
    });
    patchMethod(mutableFSPromises, "readdir", (orig) => (p, opts, ...rest) => {
      recordDirRecursive(p, opts);
      return orig(p, opts, ...rest);
    });
    for (const fnName of ["stat", "lstat", "readlink"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, ...rest) => {
        recordStatOrExists(p);
        return orig(p, ...rest);
      });
    }
  }

  if (isRecord(mutableChildProcess)) {
    for (const fnName of [
      "exec",
      "execSync",
      "execFile",
      "execFileSync",
      "spawn",
      "spawnSync",
      "fork",
    ]) {
      patchMethod(mutableChildProcess, fnName, (orig) => (...args) => {
        if (active) currentUnskippable = true;
        return orig(...args);
      });
    }
  }

  patchProtoMethod(
    NodeNet.Socket.prototype,
    "connect",
    (orig) =>
      function patchedConnect(this: unknown, ...args: unknown[]) {
        if (active) currentUnskippable = true;
        return orig.apply(this, args);
      },
  );

  NodeModule.syncBuiltinESMExports();

  // Track process.env reads via a Proxy installed as a writable data descriptor
  const rawEnv = process.env;
  const envProxy = new Proxy(rawEnv, {
    get(target, prop, receiver) {
      if (active && typeof prop === "string" && !isIgnoredEnvProp(prop)) {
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
      if (active && typeof prop === "string" && !isIgnoredEnvProp(prop)) {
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

  // Start V8 precise coverage immediately at setup load (before test module evaluation)
  session.connect();
  await session.post("Profiler.enable");
  await session.post("Profiler.startPreciseCoverage", {
    callCount: true,
    detailed: true,
  });

  const extractCoverage = async (
    testFileRel: string,
  ): Promise<{ modules: Set<string>; funcs: Set<string> }> => {
    const raw: unknown = await session.post("Profiler.takePreciseCoverage");
    const modules = new Set<string>();
    const funcs = new Set<string>();
    if (!isRecord(raw) || !Array.isArray(raw["result"])) return { modules, funcs };

    for (const script of raw["result"]) {
      if (!isRecord(script) || typeof script["url"] !== "string" || !script["url"]) continue;
      const cleanUrl = script["url"].split("?")[0] ?? "";
      const rel = toRepoRel(cleanUrl);
      if (!rel || rel === testFileRel || !/\.[cm]?[jt]sx?$/i.test(rel)) continue;
      const fns = Array.isArray(script["functions"]) ? script["functions"] : [];
      let touched = false;
      for (const fn of fns) {
        if (!isRecord(fn) || !Array.isArray(fn["ranges"])) continue;
        const executed = fn["ranges"].some(
          (r) => isRecord(r) && typeof r["count"] === "number" && r["count"] > 0,
        );
        if (!executed) continue;
        touched = true;
        if (typeof fn["functionName"] === "string" && fn["functionName"]) {
          funcs.add(`${rel}::${fn["functionName"]}`);
        }
      }
      if (touched) modules.add(rel);
    }
    return { modules, funcs };
  };

  beforeEach(async (ctx) => {
    const testFileRel = ctx.task.file?.filepath
      ? (toRepoRel(ctx.task.file.filepath) ?? ctx.task.file.name)
      : "";
    // Capture import-time OR between-test (e.g. nested describe beforeAll) coverage and MERGE it
    const between = await extractCoverage(testFileRel);
    for (const m of between.modules) sharedModules.add(m);
    for (const f of between.funcs) sharedFuncs.add(f);
    if (!capturedImportBaseline) {
      for (const a of currentAssets) sharedAssets.add(a);
      for (const d of currentDirs) sharedDirs.add(d);
      for (const e of currentEnv) sharedEnv.add(e);
      if (currentUnskippable) sharedUnskippable = true;
      capturedImportBaseline = true;
    }

    currentAssets = new Set(sharedAssets);
    currentDirs = new Set(sharedDirs);
    currentEnv = new Set(sharedEnv);
    currentUnskippable = sharedUnskippable;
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

    const fullName = buildFullTestName(ctx.task);
    const id = `${testFileRel}::${fullName}`;

    let staticDeps = transitiveCache.get(testFileRel);
    if (!staticDeps) {
      staticDeps = computeStaticTransitiveImports(gitRoot, testFileRel);
      transitiveCache.set(testFileRel, staticDeps);
    }

    const modules = new Set([...staticDeps.modules, ...sharedModules, ...cov.modules]);
    modules.delete(testFileRel);
    const funcs = new Set([...sharedFuncs, ...cov.funcs]);
    const assets = new Set([...staticDeps.assets, ...currentAssets]);

    recorded.push({
      id,
      file: testFileRel,
      name: fullName,
      durationMs,
      modules: [...modules].sort(),
      functions: [...funcs].sort(),
      assets: [...assets].sort(),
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
