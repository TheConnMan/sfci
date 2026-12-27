/**
 * Node `--import` preload hook for `node --test` recording.
 *
 * Captures fs, fs/promises, dir listings, stat/readlink, env reads (with secret detection),
 * child_process spawns, and outbound sockets for a single node-test file process, writing
 * an IO summary JSON on process exit when SFCI_NODE_IO_OUT is set.
 */
import * as NodeFS from "node:fs";
import * as NodeModule from "node:module";
import * as NodeNet from "node:net";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { isSecretEnvKey } from "../../domain/selector.ts";

const ioOutPath = process.env["SFCI_NODE_IO_OUT"];
const gitRoot = NodePath.resolve(
  process.env["SFCI_GIT_ROOT"] || process.env["SFCI_REPO_ROOT"] || process.cwd(),
);
const SFCI_ROOT = NodePath.resolve(
  NodePath.dirname(NodeURL.fileURLToPath(import.meta.url)),
  "../../..",
);
const SFCI_NODE_MODULES = NodePath.join(SFCI_ROOT, "node_modules").replaceAll("\\", "/");
// Toolchain addons, matched as exact package directories inside node_modules (including pnpm's
// node_modules/.pnpm/<id>/node_modules/<pkg>/ layout), never as substrings of a repo path.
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

if (ioOutPath) {
  const cjsRequire = NodeModule.createRequire(import.meta.url);
  const origExistsSync = NodeFS.existsSync;
  const origRealpathSync = NodeFS.realpathSync;
  const origReaddirSync = NodeFS.readdirSync;
  const origStatSync = NodeFS.statSync;
  let realGitRoot = gitRoot;
  try {
    if (origExistsSync(gitRoot)) realGitRoot = origRealpathSync(gitRoot);
  } catch {
    // keep lexical gitRoot
  }

  const assets = new Set<string>();
  const dirs = new Set<string>();
  const envKeys = new Set<string>();
  let unskippable = false;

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
    // Judge the real file, so a workspace package linked into node_modules is never exempt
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

  /** Repo path with symlinks resolved, so linked workspace packages map to their sources. */
  const toRepoRel = (rawPath: string): string | undefined => {
    const abs = toAbsolutePath(rawPath);
    return abs === undefined ? undefined : relInsideRepo(realpathOrSelf(abs));
  };

  /** Repo path exactly as the test named it, so replacing a symlink itself is seen. */
  const toLogicalRepoRel = (rawPath: string): string | undefined => {
    const abs = toAbsolutePath(rawPath);
    const rel = abs === undefined ? undefined : relInsideRepo(abs);
    // A linked install directory is not a repo asset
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

  const recordAsset = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    for (const rel of toRecordedRels(s)) {
      if (rel === ".") continue;
      if (!/\.[cm]?[jt]sx?$/i.test(rel) || callerIsRepoCode()) assets.add(rel);
    }
  };

  const recordDirRecursive = (p: unknown, opts: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const rels = toRecordedRels(s);
    if (rels.size === 0) return;
    for (const rel of rels) dirs.add(rel);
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
              for (const subRel of subRels) dirs.add(subRel);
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
      assets.add(rel);
      const parent = NodePath.dirname(rel).replaceAll("\\", "/");
      if (parent !== ".") dirs.add(parent);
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
        unskippable = true;
        return orig(...args);
      });
    }
  }

  if (isRecord(mutableWorkerThreads)) {
    const origWorker = Reflect.get(mutableWorkerThreads, "Worker");
    if (typeof origWorker === "function") {
      const wrappedWorker = new Proxy(origWorker, {
        construct(target, args, newTarget) {
          unskippable = true;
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
        unskippable = true;
        return orig.apply(this, args);
      },
  );

  patchMethod(process, "dlopen", (orig) => (mod, filename, ...rest) => {
    const s = pathToString(filename);
    if (!s || !isIgnoredNativeAddon(s)) {
      unskippable = true;
    }
    return orig(mod, filename, ...rest);
  });

  NodeModule.syncBuiltinESMExports();

  const rawEnv = process.env;
  const envProxy = new Proxy(rawEnv, {
    get(target, prop, receiver) {
      if (typeof prop === "string" && !isIgnoredNodeEnvKey(prop)) {
        if (isSecretEnvKey(prop)) unskippable = true;
        else envKeys.add(prop);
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
        if (isSecretEnvKey(prop)) unskippable = true;
        else envKeys.add(prop);
      }
      return Reflect.has(target, prop);
    },
    ownKeys(target) {
      unskippable = true;
      return Reflect.ownKeys(target);
    },
  });
  Object.defineProperty(process, "env", {
    configurable: true,
    enumerable: true,
    writable: true,
    value: envProxy,
  });

  process.on("exit", () => {
    try {
      NodeFS.writeFileSync(
        ioOutPath,
        JSON.stringify({
          assets: [...assets].sort(),
          dirReads: [...dirs].sort(),
          envKeys: [...envKeys].sort(),
          unskippable,
        }),
        "utf-8",
      );
    } catch {
      // ignore write errors on exit
    }
  });
}
