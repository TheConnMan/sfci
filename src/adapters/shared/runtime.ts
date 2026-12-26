import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import type {
  AstHasherPort,
  DependencyGraph,
  DiscoveredTest,
  FileHashes,
  WorkspaceSnapshot,
} from "../../domain/types.ts";
import { PythonAstHasher } from "../python/py-hasher-port.ts";
import { OxcAstHasher } from "../ts/oxc-hasher.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";
import {
  hashDirListing,
  hashRawFile,
  hmacEnvValue,
  hmacKeyFingerprint,
  resolveCurrentRuntimeValue,
} from "./crypto.ts";

export class CompositeAstHasher implements AstHasherPort {
  private readonly pyHasher: PythonAstHasher;
  private readonly tsHasher: OxcAstHasher;

  constructor(repoRoot: string, pyPrecomputed?: Map<string, FileHashes>) {
    this.pyHasher = new PythonAstHasher(pyPrecomputed);
    this.tsHasher = new OxcAstHasher(repoRoot);
  }

  canHash(relPath: string): boolean {
    return this.pyHasher.canHash(relPath) || this.tsHasher.canHash(relPath);
  }

  async hashSource(relPath: string, code: string): Promise<FileHashes> {
    if (this.pyHasher.canHash(relPath)) return this.pyHasher.hashSource(relPath, code);
    if (this.tsHasher.canHash(relPath)) return this.tsHasher.hashSource(relPath, code);
    throw new Error(`No AST hasher registered for ${relPath}`);
  }
}

export function buildWorkspaceSnapshot(
  graph: DependencyGraph,
  scopeRoot: string,
  discoveredTests?: DiscoveredTest[],
): WorkspaceSnapshot {
  const vcs = new GitVcsAdapter();
  const absScope = NodePath.resolve(scopeRoot);
  const gitRoot = vcs.getRepoRoot(absScope) ?? absScope;

  let baseCommitValid = vcs.isCommitReachable(gitRoot, graph.baseCommit);
  let baseCommitError: string | undefined = baseCommitValid
    ? undefined
    : `baseCommit ${graph.baseCommit} is stale, unreachable, or not an ancestor of HEAD`;
  let changedFiles: string[] = [];

  if (baseCommitValid) {
    try {
      changedFiles = vcs.getChangedFilesSince(gitRoot, graph.baseCommit);
    } catch (err) {
      baseCommitValid = false;
      baseCommitError = err instanceof Error ? err.message : String(err);
      changedFiles = [];
    }
  }

  const globalHashes: Record<string, string> = {};
  for (const key of Object.keys(graph.globalHashes)) {
    globalHashes[key] = key.startsWith("runtime:")
      ? resolveCurrentRuntimeValue(key)
      : hashRawFile(NodePath.join(gitRoot, key));
  }

  const envKeys = Object.keys(graph.envSnapshot);
  const activeHmacKey = process.env["SFCI_HMAC_KEY"] ?? "";
  let envHmacValid = true;
  const currentEnv: Record<string, string | null> = {};

  if (envKeys.length > 0) {
    const expectedFp = graph.hmacKeyFingerprint;
    if (!activeHmacKey || !expectedFp || hmacKeyFingerprint(activeHmacKey) !== expectedFp) {
      envHmacValid = false;
    } else {
      for (const key of envKeys) {
        currentEnv[key] = hmacEnvValue(activeHmacKey, process.env[key]);
      }
    }
  }

  const currentDirHashes: Record<string, string> = {};
  for (const dir of Object.keys(graph.dirHashes)) {
    currentDirHashes[dir] = hashDirListing(NodePath.join(gitRoot, dir));
  }

  return {
    baseCommitValid,
    baseCommitError,
    changedFiles,
    globalHashes,
    envHmacValid,
    currentEnv,
    currentDirHashes,
    discoveredTests,
    readText: (relPath: string) => {
      const full = NodePath.join(gitRoot, relPath);
      if (!NodeFS.existsSync(full)) return undefined;
      try {
        return NodeFS.statSync(full).isFile() ? NodeFS.readFileSync(full, "utf-8") : undefined;
      } catch {
        return undefined;
      }
    },
    hashRawFile: (relPath: string) => hashRawFile(NodePath.join(gitRoot, relPath)),
  };
}
