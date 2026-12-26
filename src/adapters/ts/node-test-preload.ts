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

if (ioOutPath) {
  const cjsRequire = NodeModule.createRequire(import.meta.url);
  const assets = new Set<string>();
  const dirs = new Set<string>();
  const envKeys = new Set<string>();
  let unskippable = false;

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
    const s = pathToString(p);
    if (!s) return;
    const rel = toRepoRel(s);
    if (rel && rel !== "." && !/\.[cm]?[jt]sx?$/i.test(rel)) assets.add(rel);
  };

  const recordDir = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const rel = toRepoRel(s);
    if (rel) dirs.add(rel);
  };

  const recordStat = (p: unknown): void => {
    const s = pathToString(p);
    if (!s) return;
    const rel = toRepoRel(s);
    if (rel && rel !== "." && !/\.[cm]?[jt]sx?$/i.test(rel)) {
      assets.add(rel);
      const parent = NodePath.dirname(rel).replaceAll("\\", "/");
      if (parent !== ".") dirs.add(parent);
    }
  };

  const mutableFS: unknown = cjsRequire("node:fs");
  const mutableFSPromises: unknown = cjsRequire("node:fs/promises");
  const mutableChildProcess: unknown = cjsRequire("node:child_process");

  if (isRecord(mutableFS)) {
    for (const fnName of ["readFileSync", "readFile", "createReadStream"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordAsset(p);
        return orig(p, ...rest);
      });
    }
    for (const fnName of ["readdirSync", "readdir"]) {
      patchMethod(mutableFS, fnName, (orig) => (p, ...rest) => {
        recordDir(p);
        return orig(p, ...rest);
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
        recordStat(p);
        return orig(p, ...rest);
      });
    }
  }

  if (isRecord(mutableFSPromises)) {
    patchMethod(mutableFSPromises, "readFile", (orig) => (p, ...rest) => {
      recordAsset(p);
      return orig(p, ...rest);
    });
    patchMethod(mutableFSPromises, "readdir", (orig) => (p, ...rest) => {
      recordDir(p);
      return orig(p, ...rest);
    });
    for (const fnName of ["stat", "lstat", "readlink"]) {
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

  patchProtoMethod(
    NodeNet.Socket.prototype,
    "connect",
    (orig) =>
      function patchedConnect(this: unknown, ...args: unknown[]) {
        unskippable = true;
        return orig.apply(this, args);
      },
  );

  NodeModule.syncBuiltinESMExports();

  const rawEnv = process.env;
  const envProxy = new Proxy(rawEnv, {
    get(target, prop, receiver) {
      if (typeof prop === "string" && !prop.startsWith("SFCI_") && prop !== "NODE_V8_COVERAGE") {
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
      if (typeof prop === "string" && !prop.startsWith("SFCI_") && prop !== "NODE_V8_COVERAGE") {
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
