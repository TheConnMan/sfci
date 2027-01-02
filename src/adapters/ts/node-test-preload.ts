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
import {
  captureRawFs,
  createRepoPathMapper,
  installEnvProxy,
  installNodeFsHooks,
  installProcessAndWorkerHooks,
  NODE_INTERNAL_ONLY_ENV_KEYS,
  patchProtoMethod,
} from "../shared/node-io-hooks.ts";

const ioOutPath = process.env["SFCI_NODE_IO_OUT"];
const traceOutPath = process.env["SFCI_NODE_TRACE_OUT"];
const verifyOutPath = process.env["SFCI_NODE_VERIFY_OUT"];
const testFileRelEnv = process.env["SFCI_NODE_TEST_FILE"] ?? "";
const gitRoot = NodePath.resolve(
  process.env["SFCI_GIT_ROOT"] || process.env["SFCI_REPO_ROOT"] || process.cwd(),
);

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
  const rawFs = captureRawFs();
  const origWriteFileSync = NodeFS.writeFileSync;
  const mapper = createRepoPathMapper({ gitRoot, rawFs });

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

  const currentTargets = (): ActiveTestState[] => {
    const store = testStorage.getStore();
    if (store) return [store];
    if (activeTests.size > 0) return [...activeTests.values()];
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

  const sink = {
    onAssetRead: (rel: string) => {
      addAsset(rel);
    },
    onDirRead: (rel: string) => {
      addDir(rel);
    },
    onSubprocess: () => {
      markUnskippable();
    },
    onWorkerThread: () => {
      markUnskippable();
    },
    onDlopen: () => {
      markUnskippable();
    },
    onEnvRead: (prop: string) => {
      if (NODE_INTERNAL_ONLY_ENV_KEYS.has(prop) && !mapper.isDirectRepoCodeCaller()) return;
      if (isSecretEnvKey(prop)) markUnskippable();
      else addEnv(prop);
    },
    onFullEnvRead: () => {
      markUnskippable();
    },
  };

  installNodeFsHooks(sink, mapper, cjsRequire, rawFs);
  installProcessAndWorkerHooks(sink, mapper, cjsRequire);

  patchProtoMethod(
    NodeNet.Socket.prototype,
    "connect",
    (orig) =>
      function patchedConnect(this: unknown, ...args: unknown[]) {
        markUnskippable();
        return orig.apply(this, args);
      },
  );

  NodeModule.syncBuiltinESMExports();
  installEnvProxy(sink, process.env);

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
        const resolved = mapper.realpathOrSelf(NodePath.resolve(fsPath));
        const rel = mapper.relInsideRepo(resolved);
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
  let protoSkipPatched = false;
  const ensureProtoSkipPatched = (ctxObj: object): void => {
    if (protoSkipPatched) return;
    const proto: unknown = Object.getPrototypeOf(ctxObj);
    if (!proto || typeof proto !== "object") return;
    protoSkipPatched = true;
    for (const method of ["skip", "todo"] as const) {
      patchProtoMethod(
        proto,
        method,
        (orig) =>
          function patchedTestContextSkip(this: unknown, ...args: unknown[]) {
            const store = testStorage.getStore();
            if (store) {
              store.skipped = true;
            } else if (typeof this === "object" && this !== null) {
              const fn = Reflect.get(this, "fullName");
              if (typeof fn === "string") {
                const st = activeTests.get(fn);
                if (st) st.skipped = true;
              }
            }
            return orig.apply(this, args);
          },
      );
    }
  };

  if (traceOutPath) {
    await ensureProfiler();

    beforeEach(async (ctx) => {
      ensureProtoSkipPatched(ctx);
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
      const errVal = "error" in ctx ? Reflect.get(ctx, "error") : null;
      const hasError = errVal !== null && errVal !== undefined;
      if (!passed && !(state.skipped && !hasError)) return;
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

    // If a test called runtime t.skip() and Node's runner bypassed afterEach, record it as skipped.
    for (const state of activeTests.values()) {
      if (state.skipped && !state.parent && !seenRecordedNames.has(state.fullName)) {
        seenRecordedNames.add(state.fullName);
        recordedTests.push({
          id: `${testFileRelEnv}::${state.fullName}`,
          file: testFileRelEnv,
          name: state.fullName,
          durationMs: Math.round((performance.now() - state.startMs) * 100) / 100,
          modules: [...state.modules].sort(),
          functions: [...state.funcs].sort(),
          assets: [...state.assets].sort(),
          envKeys: [...state.env].sort(),
          dirReads: [...state.dirs].sort(),
          unskippable: state.unskippable,
          skipped: true,
        });
      }
    }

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

    if (traceOutPath && !(isEmptyCoordinator && rawFs.existsSync(traceOutPath))) {
      try {
        rawFs.mkdirSync(NodePath.dirname(traceOutPath), { recursive: true });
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

    if (verifyOutPath && !(isEmptyCoordinator && rawFs.existsSync(verifyOutPath))) {
      try {
        rawFs.mkdirSync(NodePath.dirname(verifyOutPath), { recursive: true });
        origWriteFileSync(
          verifyOutPath,
          JSON.stringify({ executedNames: [...executedNames].sort() }),
          "utf-8",
        );
      } catch {
        // ignore write errors
      }
    }

    if (ioOutPath && !(isEmptyCoordinator && rawFs.existsSync(ioOutPath))) {
      try {
        rawFs.mkdirSync(NodePath.dirname(ioOutPath), { recursive: true });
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
