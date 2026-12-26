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
import { hashDirListing, hashRawFile, hmacEnvValue } from "./crypto.ts";

export class CompositeAstHasher implements AstHasherPort {
  private readonly hashers: AstHasherPort[];
  constructor(repoRoot: string) {
    this.hashers = [new PythonAstHasher(), new OxcAstHasher(repoRoot)];
  }
  canHash(relPath: string): boolean {
    return this.hashers.some((h) => h.canHash(relPath));
  }
  async hashSource(relPath: string, code: string): Promise<FileHashes> {
    const match = this.hashers.find((h) => h.canHash(relPath));
    if (!match) throw new Error(`No AST hasher registered for ${relPath}`);
    return match.hashSource(relPath, code);
  }
}

export function buildWorkspaceSnapshot(
  graph: DependencyGraph,
  repoRoot: string,
  discoveredTests?: DiscoveredTest[],
): WorkspaceSnapshot {
  const vcs = new GitVcsAdapter();
  const baseCommitValid = vcs.isCommitReachable(repoRoot, graph.baseCommit);
  const changedFiles = baseCommitValid ? vcs.getChangedFilesSince(repoRoot, graph.baseCommit) : [];

  const globalHashes: Record<string, string> = {};
  for (const key of Object.keys(graph.globalHashes)) {
    globalHashes[key] = key.startsWith("runtime:")
      ? graph.globalHashes[key]!
      : hashRawFile(NodePath.join(repoRoot, key));
  }

  const hmacKey = process.env.SFCI_HMAC_KEY || graph.envHmacKey;
  const currentEnv: Record<string, string | null> = {};
  for (const key of Object.keys(graph.envSnapshot)) {
    currentEnv[key] = hmacEnvValue(hmacKey, process.env[key]);
  }

  const currentDirHashes: Record<string, string> = {};
  for (const dir of Object.keys(graph.dirHashes)) {
    currentDirHashes[dir] = hashDirListing(NodePath.join(repoRoot, dir));
  }

  return {
    baseCommitValid,
    baseCommitError: baseCommitValid
      ? undefined
      : `baseCommit ${graph.baseCommit} is stale, unreachable, or not an ancestor of HEAD`,
    changedFiles,
    globalHashes,
    currentEnv,
    currentDirHashes,
    discoveredTests,
    readText: (relPath: string) => {
      const full = NodePath.join(repoRoot, relPath);
      if (!NodeFS.existsSync(full)) return undefined;
      try {
        return NodeFS.statSync(full).isFile() ? NodeFS.readFileSync(full, "utf-8") : undefined;
      } catch {
        return undefined;
      }
    },
    hashRawFile: (relPath: string) => hashRawFile(NodePath.join(repoRoot, relPath)),
  };
}
