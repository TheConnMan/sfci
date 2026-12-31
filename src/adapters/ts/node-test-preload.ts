/**
 * Node `--import` preload hook for `node --test` recording, traced select, and per-test verification.
 *
 * Modes (controlled by env vars):
 * 1. Per-test trace mode (`SFCI_NODE_TRACE_OUT`):
 *    Starts V8 `Profiler.startPreciseCoverage` via `node:inspector/promises`, patches `node:fs`,
 *    `node:fs/promises`, `node:child_process`, `node:worker_threads`, `node:net`, `process.dlopen`,
 *    and `process.env` with `AsyncLocalStorage` attribution, and hooks `node:test` `beforeEach` /
 *    `afterEach` so each test gets its exact executed functions, modules, assets, dirs, and env keys.
 * 2. Lightweight verification mode (`SFCI_NODE_VERIFY_OUT` without `SFCI_NODE_TRACE_OUT`):
 *    Hooks `node:test` `afterEach` to write the exact set of executed `ctx.fullName` values so
 *    per-test `--test-name-pattern` selection can prove zero silent skips.
 * 3. Legacy file-level IO mode (`SFCI_NODE_IO_OUT`):
 *    Maintained for backward-compatible file-level fallback when a file registers no per-test hooks.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import * as NodeFS from "node:fs";
import * as NodeInspector from "node:inspector/promises";
import * as NodeModule from "node:module";
import * as NodeNet from "node:net";
import * as NodePath from "node:path";
import { after, afterEach, beforeEach } from "node:test";
import * as NodeURL from "node:url";
import { isSecretEnvKey } from "../../domain/selector.ts";

const ioOutPath = process.env["SFCI_NODE_IO_OUT"];
const traceOutPath = process.env["SFCI_NODE_TRACE_OUT"];
const verifyOutPath = process.env["SFCI_NODE_VERIFY_OUT"];
const testFileRelEnv = process.env["SFCI_NODE_TEST_FILE"] ?? "";
const gitRoot = NodePath.resolve(
  process.env["SFCI_GIT_ROOT"] || process.env["SFCI_REPO_ROOT"] || process.cwd(),
);
const SFCI_ROOT = NodePath.resolve(
  NodePath.dirname(NodeURL.fileURLToPath(import.meta.url)),
  "../../..",
);
const SFCI_NODE_MODULES = NodePath.join(SFCI_ROOT, "node_modules").replaceAll("\\", "/");
const IGNORED_NATIVE_ADDON_RE =
  /\/node_modules\/(?:@oxc-[^/]+|oxc-parser|oxc-transform|fsevents|esbuild|@esbuild\/[^/]+|rollup|@rollup\/[^/]+|lightningcss|@lightningcss\/[^/]+)\//;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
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

const IGNORED_NODE_ENV_KEYS = new Set([
  "NODE_TEST_CONTEXT",
  "FORCE_COLOR",
  "NO_COLOR",
  "COLORTERM",
  "TERM",
  "WATCH_REPORT_DEPENDENCIES",
  "NODE_V8_COVERAGE",
]);

function isIgnoredNodeEnvKey(prop: string): boolean {
  if (prop.startsWith("SFCI_") || prop.startsWith("NAPI_RS_")) return true;
  if (isSecretEnvKey(prop)) return false;
  return IGNORED_NODE_ENV_KEYS.has(prop);
}

interface ActiveTestState {
  fullName: string;
  startMs: number;
  parent: ActiveTestState | undefined;
  modules: Set<string>;
  funcs: Set<string>;
  assets: Set<string>;
  dirs: Set<string>;
  env: Set<string>;
  unskippable: boolean;
  skipped: boolean;
}

interface RecordedNodeTest {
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
  skipped?: boolean | undefined;
}

if (verifyOutPath && !traceOutPath && !ioOutPath) {
  const origExistsSync = NodeFS.existsSync;
  const origWriteFileSync = NodeFS.writeFileSync;
  const origMkdirSync = NodeFS.mkdirSync;
  const executedNames = new Set<string>();

  afterEach((ctx) => {
    if (typeof ctx.fullName === "string" && ctx.fullName.length > 0) {
      executedNames.add(ctx.fullName);
    }
  });

  const flushVerify = (): void => {
    if (executedNames.size === 0 && origExistsSync(verifyOutPath)) return;
    try {
      origMkdirSync(NodePath.dirname(verifyOutPath), { recursive: true });
      origWriteFileSync(
        verifyOutPath,
        JSON.stringify({ executedNames: [...executedNames].sort() }),
        "utf-8",
      );
    } catch {
      // ignore flush errors
    }
  };
  after(() => flushVerify());
  process.on("exit", () => flushVerify());
}

if (ioOutPath || traceOutPath) {
  const cjsRequire = NodeModule.createRequire(import.meta.url);
  const origExistsSync = NodeFS.existsSync;
  const origRealpathSync = NodeFS.realpathSync;
  const origReaddirSync = NodeFS.readdirSync;
  const origStatSync = NodeFS.statSync;
  const origWriteFileSync = NodeFS.writeFileSync;
  const origMkdirSync = NodeFS.mkdirSync;

  let realGitRoot = gitRoot;
  try {
    if (origExistsSync(gitRoot)) realGitRoot = origRealpathSync(gitRoot);
  } catch {
    // keep lexical gitRoot
  }

  const fileAssets = new Set<string>();
  const fileDirs = new Set<string>();
  const fileEnv = new Set<string>();
  const fileModules = new Set<string>();
  const fileFuncs = new Set<string>();
  let fileUnskippable = false;

  const testStorage = new AsyncLocalStorage<ActiveTestState>();
  const activeTests = new Map<string, ActiveTestState>();
  const recordedTests: RecordedNodeTest[] = [];
  const executedNames = new Set<string>();
  let hasDuplicateNames = false;
  const seenRecordedNames = new Set<string>();

  const realpathOrSelf = (p: string): string => {
    try {
      if (origExistsSync(p)) return origRealpathSync(p);
    } catch {
      // keep lexical path
    }
    return p;
  };
  const realSfciNodeModules = realpathOrSelf(SFCI_NODE_MODULES).replaceAll("\\", "/");

  const isIgnoredNativeAddon = (rawPath: string): boolean => {
    const norm = realpathOrSelf(NodePath.resolve(rawPath)).replaceAll("\\", "/");
    return (
      norm.startsWith(`${SFCI_NODE_MODULES}/`) ||
      norm.startsWith(`${realSfciNodeModules}/`) ||
      IGNORED_NATIVE_ADDON_RE.test(norm)
    );
  };

  const toAbsolutePath = (rawPath: string): string | undefined => {
    if (!rawPath.startsWith("file://")) return NodePath.resolve(rawPath);
    try {
      return NodePath.resolve(NodeURL.fileURLToPath(rawPath));
    } catch {
      return undefined;
    }
  };

  const relInsideRepo = (abs: string): string | undefined => {
    if (abs === realGitRoot || abs === gitRoot) return ".";
    let rel: string | undefined;
    if (abs.startsWith(realGitRoot + NodePath.sep)) {
      rel = abs.slice(realGitRoot.length + 1).replaceAll("\\", "/");
    } else if (abs.startsWith(gitRoot + NodePath.sep)) {
      rel = abs.slice(gitRoot.length + 1).replaceAll("\\", "/");
    }
    if (!rel) return undefined;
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

  const toRepoRel = (rawPath: string): string | undefined => {
    const abs = toAbsolutePath(rawPath);
    return abs === undefined ? undefined : relInsideRepo(realpathOrSelf(abs));
  };

  const toLogicalRepoRel = (rawPath: string): string | undefined => {
    const abs = toAbsolutePath(rawPath);
    const rel = abs === undefined ? undefined : relInsideRepo(abs);
    return rel === "node_modules" || rel?.endsWith("/node_modules") ? undefined : rel;
  };

  const toRecordedRels = (rawPath: string): Set<string> => {
    const rels = new Set<string>();
    for (const rel of [toLogicalRepoRel(rawPath), toRepoRel(rawPath)]) {
      if (rel) rels.add(rel);
    }
    return rels;
  };

  const pathToString = (p: unknown): string | undefined => {
    if (typeof p === "string") return p;
    if (p instanceof URL) return p.href;
    if (Buffer.isBuffer(p)) return p.toString("utf-8");
    return undefined;
  };

  const gitRootUrl = NodeURL.pathToFileURL(realGitRoot).href;

  const callerIsRepoCode = (): boolean => {
    const stack = new Error().stack ?? "";
    for (const line of stack.split("\n").slice(2, 16)) {
      if (
        line.includes("node_modules") ||
        line.includes("node-test-preload.ts") ||
        line.includes("node:internal")
      ) {
        continue;
      }
      if (line.includes(gitRoot) || line.includes(gitRootUrl)) {
        return true;
      }
    }
    return false;
  };

  const currentTargets = (): ActiveTestState[] => {
    const store = testStorage.getStore();
    if (store) return [store];
    if (activeTests.size === 1) return [...activeTests.values()];
    if (activeTests.size > 1) return [...activeTests.values()];
    return [];
  };

  const addAsset = (rel: string): void => {
    const targets = currentTargets();
    if (targets.length === 0) fileAssets.add(rel);
    else for (const t of targets) t.assets.add(rel);
  };

  const addDir = (rel: string): void => {
    const targets = currentTargets();
    if (targets.length === 0) fileDirs.add(rel);
    else for (const t of targets) t.dirs.add(rel);
  };

  const addEnv = (key: string): void => {
    const targets = currentTargets();
    if (targets.length === 0) fileEnv.add(key);
    else for (const t of targets) t.env.add(key);
  };

  const markUnskippable = (): void => {
    const targets = currentTargets();
    if (targets.length === 0) fileUnskippable = true;
    else for (const t of targets) t.unskippable = true;
  };

  const recordAsset = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    for (const rel of toRecordedRels(s)) {
      if (rel === ".") continue;
      if (!/\.[cm]?[jt]sx?$/i.test(rel) || callerIsRepoCode()) addAsset(rel);
    }
  };

  const recordDirRecursive = (p: unknown, opts: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const rels = toRecordedRels(s);
    if (rels.size === 0) return;
    for (const rel of rels) addDir(rel);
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
              const subRels = toRecordedRels(sub);
              for (const subRel of subRels) addDir(subRel);
              if (subRels.size > 0) stack.push(sub);
            }
          }
        }
      } catch {
        // ignore recursive walk errors
      }
    }
  };

  const recordGlob = (pattern: unknown, opts: unknown): void => {
    const baseCwd =
      isRecord(opts) && opts["cwd"] !== undefined
        ? (pathToString(opts["cwd"]) ?? process.cwd())
        : process.cwd();
    const patterns = Array.isArray(pattern) ? pattern : [pattern];
    for (const pat of patterns) {
      const s = pathToString(pat);
      if (!s) continue;
      const wildcardIdx = s.search(/[*?[\]{}]/);
      const prefix = wildcardIdx === -1 ? s : s.slice(0, wildcardIdx);
      const dirCandidate = prefix ? NodePath.resolve(baseCwd, prefix) : NodePath.resolve(baseCwd);
      const targetDir =
        origExistsSync(dirCandidate) && origStatSync(dirCandidate).isDirectory()
          ? dirCandidate
          : NodePath.dirname(dirCandidate);
      recordDirRecursive(targetDir, { recursive: true });
    }
  };

  const recordStat = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    for (const rel of toRecordedRels(s)) {
      if (rel === "." || /\.[cm]?[jt]sx?$/i.test(rel)) continue;
      addAsset(rel);
      const parent = NodePath.dirname(rel).replaceAll("\\", "/");
      if (parent !== ".") addDir(parent);
    }
  };

  const mutableFS: unknown = cjsRequire("node:fs");
  const mutableFSPromises: unknown = cjsRequire("node:fs/promises");
  const mutableChildProcess: unknown = cjsRequire("node:child_process");
  const mutableWorkerThreads: unknown = cjsRequire("node:worker_threads");

  if (isRecord(mutableFS)) {
    for (const fnName of ["readFileSync", "readFile", "createReadStream", "openSync", "open"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordAsset(p);
        return orig(p, ...rest);
      });
    }
    for (const fnName of ["readdirSync", "readdir", "opendirSync", "opendir"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, opts, ...rest) => {
        recordDirRecursive(p, opts);
        return orig(p, opts, ...rest);
      });
    }
    for (const fnName of ["globSync", "glob"]) {
      patchMethod(mutableFS, fnName, (orig) => (pat, opts, ...rest) => {
        recordGlob(pat, opts);
        return orig(pat, opts, ...rest);
      });
    }
    for (const fnName of [
      "existsSync",
      "statSync",
      "lstatSync",
      "readlinkSync",
      "accessSync",
      "realpathSync",
      "stat",
      "lstat",
      "readlink",
      "access",
      "realpath",
    ]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordStat(p);
        return orig(p, ...rest);
      });
    }
  }

  if (isRecord(mutableFSPromises)) {
    for (const fnName of ["readFile", "open"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, ...rest) => {
        recordAsset(p);
        return orig(p, ...rest);
      });
    }
    for (const fnName of ["readdir", "opendir"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, opts, ...rest) => {
        recordDirRecursive(p, opts);
        return orig(p, opts, ...rest);
      });
    }
    patchMethod(mutableFSPromises, "glob", (orig) => (pat, opts, ...rest) => {
      recordGlob(pat, opts);
      return orig(pat, opts, ...rest);
    });
    for (const fnName of ["stat", "lstat", "readlink", "access", "realpath"]) {
      patchMethod(mutableFSPromises, fnName, (orig) => (p, ...rest) => {
        recordStat(p);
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
        markUnskippable();
        return orig(...args);
      });
    }
  }

  if (isRecord(mutableWorkerThreads)) {
    const origWorker = Reflect.get(mutableWorkerThreads, "Worker");
    if (typeof origWorker === "function") {
      const wrappedWorker = new Proxy(origWorker, {
        construct(target, args, newTarget) {
          markUnskippable();
          return Reflect.construct(target, args, newTarget);
        },
      });
      Reflect.set(mutableWorkerThreads, "Worker", wrappedWorker);
    }
  }

  patchProtoMethod(
    NodeNet.Socket.prototype,
    "connect",
    (orig) =>
      function patchedConnect(this: unknown, ...args: unknown[]) {
        markUnskippable();
        return orig.apply(this, args);
      },
  );

  patchMethod(process, "dlopen", (orig) => (mod, filename, ...rest) => {
    const s = pathToString(filename);
    if (!s || !isIgnoredNativeAddon(s)) {
      markUnskippable();
    }
    return orig(mod, filename, ...rest);
  });

  NodeModule.syncBuiltinESMExports();

  const rawEnv = process.env;
  const envProxy = new Proxy(rawEnv, {
    get(target, prop, receiver) {
      if (typeof prop === "string" && !isIgnoredNodeEnvKey(prop)) {
        if (isSecretEnvKey(prop)) markUnskippable();
        else addEnv(prop);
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
      if (typeof prop === "string" && !isIgnoredNodeEnvKey(prop)) {
        if (isSecretEnvKey(prop)) markUnskippable();
        else addEnv(prop);
      }
      return Reflect.has(target, prop);
    },
    ownKeys(target) {
      markUnskippable();
      return Reflect.ownKeys(target);
    },
  });
  Object.defineProperty(process, "env", {
    configurable: true,
    enumerable: true,
    writable: true,
    value: envProxy,
  });

  // Per-test V8 precise coverage via node:inspector/promises
  let session: NodeInspector.Session | undefined;
  let profilerStarted = false;

  const ensureProfiler = async (): Promise<void> => {
    if (!traceOutPath || profilerStarted) return;
    profilerStarted = true;
    session = new NodeInspector.Session();
    session.connect();
    await session.post("Profiler.enable");
    await session.post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
  };

  const takeCoverageDelta = async (): Promise<{ modules: Set<string>; funcs: Set<string> }> => {
    const modules = new Set<string>();
    const funcs = new Set<string>();
    if (!session) return { modules, funcs };
    try {
      const { result } = await session.post("Profiler.takePreciseCoverage");
      for (const script of result) {
        if (!script.url?.startsWith("file://")) continue;
        let fsPath: string;
        try {
          fsPath = NodeURL.fileURLToPath(script.url);
        } catch {
          continue;
        }
        const resolved = realpathOrSelf(NodePath.resolve(fsPath));
        const rel = relInsideRepo(resolved);
        if (
          !rel ||
          rel === "." ||
          rel === testFileRelEnv ||
          rel === "src/adapters/ts/node-test-preload.ts" ||
          !/\.[cm]?[jt]sx?$/i.test(rel)
        ) {
          continue;
        }
        let touched = false;
        for (let idx = 0; idx < script.functions.length; idx++) {
          const fn = script.functions[idx];
          if (!fn) continue;
          const executed = fn.ranges.some((r) => r.count > 0);
          if (!executed) continue;
          touched = true;
          if (fn.functionName) {
            funcs.add(`${rel}::${fn.functionName}`);
          } else if (idx > 0) {
            funcs.add(`${rel}::<anonymous>`);
          }
        }
        if (touched) modules.add(rel);
      }
    } catch {
      // ignore inspector errors
    }
    return { modules, funcs };
  };

  let beforeExitCompleted = false;

  if (traceOutPath) {
    await ensureProfiler();

    beforeEach(async (ctx) => {
      const cov = await takeCoverageDelta();
      const parent = testStorage.getStore();
      const state: ActiveTestState = {
        fullName: ctx.fullName,
        startMs: performance.now(),
        parent,
        modules: new Set<string>(),
        funcs: new Set<string>(),
        assets: new Set<string>(),
        dirs: new Set<string>(),
        env: new Set<string>(),
        unskippable: false,
        skipped: false,
      };
      // Hook runtime `t.skip()` and `t.todo()` because Node's `afterEach` reports `ctx.passed = true`
      // even when a test skipped itself early before running its assertions.
      const wrapSkipMethod = (method: "skip" | "todo"): void => {
        const orig: unknown = Reflect.get(ctx, method);
        if (typeof orig !== "function") return;
        Reflect.set(ctx, method, (...args: unknown[]): unknown => {
          state.skipped = true;
          return Reflect.apply(orig, ctx, args);
        });
      };
      wrapSkipMethod("skip");
      wrapSkipMethod("todo");
      if (activeTests.size === 0) {
        for (const m of cov.modules) fileModules.add(m);
        for (const f of cov.funcs) fileFuncs.add(f);
      } else {
        for (const active of activeTests.values()) {
          for (const m of cov.modules) active.modules.add(m);
          for (const f of cov.funcs) active.funcs.add(f);
        }
        for (const m of cov.modules) state.modules.add(m);
        for (const f of cov.funcs) state.funcs.add(f);
      }
      activeTests.set(ctx.fullName, state);
      testStorage.enterWith(state);
    });

    afterEach(async (ctx) => {
      const fullName = ctx.fullName;
      if (typeof fullName === "string" && fullName.length > 0) {
        executedNames.add(fullName);
      }
      const state = activeTests.get(fullName);
      if (!state) return;
      const cov = await takeCoverageDelta();
      if (activeTests.size > 1) {
        for (const active of activeTests.values()) {
          for (const m of cov.modules) active.modules.add(m);
          for (const f of cov.funcs) active.funcs.add(f);
        }
      } else {
        for (const m of cov.modules) state.modules.add(m);
        for (const f of cov.funcs) state.funcs.add(f);
      }
      activeTests.delete(fullName);

      // Roll nested t.test() subtest edges up into the enclosing parent test
      if (state.parent) {
        for (const m of state.modules) state.parent.modules.add(m);
        for (const f of state.funcs) state.parent.funcs.add(f);
        for (const a of state.assets) state.parent.assets.add(a);
        for (const d of state.dirs) state.parent.dirs.add(d);
        for (const e of state.env) state.parent.env.add(e);
        if (state.unskippable) state.parent.unskippable = true;
        return;
      }

      const passed = "passed" in ctx ? Boolean(ctx.passed) : false;
      if (!passed) return;
      if (seenRecordedNames.has(fullName)) {
        hasDuplicateNames = true;
      }
      seenRecordedNames.add(fullName);

      const durationMs = Math.round((performance.now() - state.startMs) * 100) / 100;
      recordedTests.push({
        id: `${testFileRelEnv}::${fullName}`,
        file: testFileRelEnv,
        name: fullName,
        durationMs,
        modules: [...state.modules].sort(),
        functions: [...state.funcs].sort(),
        assets: [...state.assets].sort(),
        envKeys: [...state.env].sort(),
        dirReads: [...state.dirs].sort(),
        unskippable: state.unskippable,
        ...(state.skipped ? { skipped: true } : {}),
      });
    });

    // Finalize coverage in `beforeExit` (NOT `after()`), because preload `after()` hooks run
    // BEFORE user-registered root `after()` hooks in `node:test`. Running on `beforeExit` ensures
    // every user teardown hook has completed and its coverage/IO edges merge into every test.
    // If `process.exit()` or `--test-force-exit` bypasses `beforeExit`, the `exit` handler marks
    // the file unskippable so teardown dependencies are never silently dropped.
    let finalizingBeforeExit = false;
    process.on("beforeExit", () => {
      if (finalizingBeforeExit || flushed) return;
      finalizingBeforeExit = true;
      void (async () => {
        try {
          const tail = await takeCoverageDelta();
          for (const m of tail.modules) fileModules.add(m);
          for (const f of tail.funcs) fileFuncs.add(f);
          if (session) {
            await session.post("Profiler.stopPreciseCoverage");
            await session.post("Profiler.disable");
            session.disconnect();
            session = undefined;
          }
          beforeExitCompleted = true;
        } catch {
          // leave beforeExitCompleted false so exit handler fails open
        }
        flushOutputs();
      })();
    });
  }

  let flushed = false;
  const flushOutputs = (): void => {
    if (flushed) return;
    flushed = true;

    const unionAssets = new Set(fileAssets);
    const unionDirs = new Set(fileDirs);
    const unionEnv = new Set(fileEnv);
    const unionModules = new Set(fileModules);
    const unionFuncs = new Set(fileFuncs);
    let unionUnskippable = fileUnskippable;

    const mergedTests = recordedTests.map((t) => {
      const mods = new Set([...t.modules, ...fileModules]);
      mods.delete(t.file);
      const fns = new Set([...t.functions, ...fileFuncs]);
      const assets = new Set([...t.assets, ...fileAssets]);
      const dirs = new Set([...t.dirReads, ...fileDirs]);
      const envKeys = new Set([...t.envKeys, ...fileEnv]);
      const unskippable = t.unskippable || fileUnskippable;

      for (const m of mods) unionModules.add(m);
      for (const f of fns) unionFuncs.add(f);
      for (const a of assets) unionAssets.add(a);
      for (const d of dirs) unionDirs.add(d);
      for (const e of envKeys) unionEnv.add(e);
      if (unskippable) unionUnskippable = true;

      return {
        ...t,
        modules: [...mods].sort(),
        functions: [...fns].sort(),
        assets: [...assets].sort(),
        envKeys: [...envKeys].sort(),
        dirReads: [...dirs].sort(),
        unskippable,
      };
    });

    const isEmptyCoordinator = recordedTests.length === 0 && executedNames.size === 0;

    if (traceOutPath && !(isEmptyCoordinator && origExistsSync(traceOutPath))) {
      try {
        origMkdirSync(NodePath.dirname(traceOutPath), { recursive: true });
        origWriteFileSync(
          traceOutPath,
          JSON.stringify({
            tests: mergedTests,
            hasDuplicateNames,
            executedNames: [...executedNames].sort(),
            fileSummary: {
              modules: [...unionModules].sort(),
              functions: [...unionFuncs].sort(),
              assets: [...unionAssets].sort(),
              envKeys: [...unionEnv].sort(),
              dirReads: [...unionDirs].sort(),
              unskippable: unionUnskippable,
            },
          }),
          "utf-8",
        );
      } catch {
        // ignore write errors
      }
    }

    if (verifyOutPath && !(isEmptyCoordinator && origExistsSync(verifyOutPath))) {
      try {
        origMkdirSync(NodePath.dirname(verifyOutPath), { recursive: true });
        origWriteFileSync(
          verifyOutPath,
          JSON.stringify({ executedNames: [...executedNames].sort() }),
          "utf-8",
        );
      } catch {
        // ignore write errors
      }
    }

    if (ioOutPath && !(isEmptyCoordinator && origExistsSync(ioOutPath))) {
      try {
        origMkdirSync(NodePath.dirname(ioOutPath), { recursive: true });
        origWriteFileSync(
          ioOutPath,
          JSON.stringify({
            assets: [...unionAssets].sort(),
            dirReads: [...unionDirs].sort(),
            envKeys: [...unionEnv].sort(),
            unskippable: unionUnskippable,
          }),
          "utf-8",
        );
      } catch {
        // ignore write errors
      }
    }
  };

  process.on("exit", () => {
    if (traceOutPath && !beforeExitCompleted) {
      fileUnskippable = true;
    }
    flushOutputs();
  });
}
