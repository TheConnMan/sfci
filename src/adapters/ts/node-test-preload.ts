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
const gitRoot = NodePath.resolve(
  process.env["SFCI_GIT_ROOT"] || process.env["SFCI_REPO_ROOT"] || process.cwd(),
);

if (ioOutPath) {
  const cjsRequire = NodeModule.createRequire(import.meta.url);
  const rawFs = captureRawFs();
  const mapper = createRepoPathMapper({ gitRoot, rawFs });

  const assets = new Set<string>();
  const dirs = new Set<string>();
  const envKeys = new Set<string>();
  let unskippable = false;

  const sink = {
    onAssetRead: (rel: string) => {
      assets.add(rel);
    },
    onDirRead: (rel: string) => {
      dirs.add(rel);
    },
    onSubprocess: () => {
      unskippable = true;
    },
    onWorkerThread: () => {
      unskippable = true;
    },
    onDlopen: () => {
      unskippable = true;
    },
    onEnvRead: (prop: string) => {
      if (NODE_INTERNAL_ONLY_ENV_KEYS.has(prop) && !mapper.isDirectRepoCodeCaller()) return;
      if (isSecretEnvKey(prop)) unskippable = true;
      else envKeys.add(prop);
    },
    onFullEnvRead: () => {
      unskippable = true;
    },
  };

  installNodeFsHooks(sink, mapper, cjsRequire, rawFs);
  installProcessAndWorkerHooks(sink, mapper, cjsRequire);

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
  installEnvProxy(sink, process.env);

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
