import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import type {
  AstHasherPort,
  DependencyGraph,
  DiscoveredTest,
  FileHashes,
  TestFileBodyHashes,
  WorkspaceSnapshot,
} from "../../domain/types.ts";
import { PythonAstHasher } from "../python/py-hasher-port.ts";
import { RustAstHasher } from "../rust/rust-hasher.ts";
import { OxcAstHasher } from "../ts/oxc-hasher.ts";
import { computeVitestConfigFingerprint } from "../ts/vitest-runner.ts";
import { GitVcsAdapter } from "../vcs/git-vcs.ts";
import {
  AMBIENT_ENV_SENTINEL,
  computePlaywrightConfigFingerprint,
  hashDirListing,
  hashRawFile,
  hmacEnvValue,
  hmacKeyFingerprint,
  resolveCurrentRuntimeValue,
  resolveEnvValueForHmac,
} from "./crypto.ts";

export const CURRENT_ADAPTER_VERSION = "0.7.0";

export function validateGraphProvenance(
  graph: DependencyGraph,
  expectedLang: string | undefined,
  scopeRel: string,
): string | undefined {
  if (expectedLang !== undefined && graph.language !== expectedLang) {
    return `graph language mismatch: cached ${graph.language}, expected ${expectedLang}`;
  }
  const graphScope = graph.meta.scope ?? ".";
  if (graphScope !== scopeRel) {
    return `graph scope mismatch: cached ${graphScope}, expected ${scopeRel}`;
  }
  if (graph.meta.adapterVersion !== CURRENT_ADAPTER_VERSION) {
    return `graph adapterVersion mismatch: cached ${graph.meta.adapterVersion}, expected ${CURRENT_ADAPTER_VERSION}`;
  }
  if (graph.meta.os !== process.platform) {
    return `graph OS mismatch: cached ${graph.meta.os}, expected ${process.platform}`;
  }
  if (graph.meta.arch && graph.meta.arch !== process.arch) {
    return `graph arch mismatch: cached ${graph.meta.arch}, expected ${process.arch}`;
  }
  return undefined;
}

export class CompositeAstHasher implements AstHasherPort {
  private readonly pyHasher: PythonAstHasher;
  private readonly tsHasher: OxcAstHasher;
  private readonly rustHasher: RustAstHasher;

  constructor(
    repoRoot: string,
    pyPrecomputed?: Map<string, FileHashes>,
    pyPrecomputedBodies?: Map<string, TestFileBodyHashes | null>,
  ) {
    this.pyHasher = new PythonAstHasher(pyPrecomputed, pyPrecomputedBodies, repoRoot);
    this.tsHasher = new OxcAstHasher(repoRoot);
    this.rustHasher = new RustAstHasher(repoRoot);
  }

  canHash(relPath: string): boolean {
    return (
      this.pyHasher.canHash(relPath) ||
      this.tsHasher.canHash(relPath) ||
      this.rustHasher.canHash(relPath)
    );
  }

  async hashSource(relPath: string, code: string): Promise<FileHashes> {
    if (this.pyHasher.canHash(relPath)) return this.pyHasher.hashSource(relPath, code);
    if (this.tsHasher.canHash(relPath)) return this.tsHasher.hashSource(relPath, code);
    if (this.rustHasher.canHash(relPath)) return this.rustHasher.hashSource(relPath, code);
    throw new Error(`No AST hasher registered for ${relPath}`);
  }

  async hashTestFile(relPath: string, code: string): Promise<TestFileBodyHashes | undefined> {
    if (this.pyHasher.canHash(relPath)) return this.pyHasher.hashTestFile(relPath, code);
    if (this.tsHasher.canHash(relPath)) return this.tsHasher.hashTestFile(relPath, code);
    if (this.rustHasher.canHash(relPath)) return this.rustHasher.hashTestFile(relPath, code);
    return undefined;
  }
}

/** Recorded paths are repo-relative, except inputs outside the repo, which are stored absolute. */
function resolveRecordedPath(gitRoot: string, recorded: string): string {
  return NodePath.isAbsolute(recorded) ? recorded : NodePath.join(gitRoot, recorded);
}

export function buildWorkspaceSnapshot(
  graph: DependencyGraph,
  scopeRoot: string,
  discoveredTests?: DiscoveredTest[],
  vitestConfig?: string,
  playwrightConfig?: string,
): WorkspaceSnapshot {
  const vcs = new GitVcsAdapter();
  const absScope = NodePath.resolve(scopeRoot);
  const gitRoot = vcs.getRepoRoot(absScope) ?? absScope;

  let baseCommitValid = vcs.isCommitReachable(gitRoot, graph.baseCommit);
  let baseCommitError: string | undefined = baseCommitValid
    ? undefined
    : `baseCommit ${graph.baseCommit} is stale, unreachable, or not an ancestor of HEAD`;
  let changedFiles: string[] = [];
  let addedOrDeletedFiles: string[] = [];
  let plainModifiedRegularFiles: string[] = [];

  if (baseCommitValid) {
    try {
      changedFiles = vcs.getChangedFilesSince(gitRoot, graph.baseCommit);
      addedOrDeletedFiles = vcs.getAddedOrDeletedFilesSince(gitRoot, graph.baseCommit);
      plainModifiedRegularFiles = vcs.getPlainModifiedRegularFilesSince(gitRoot, graph.baseCommit);

      // Unconditionally include any recorded fileHashes/testFileHashes that are gitignored
      // or untracked by git (e.g. monorepo core/dist/i.js or generated fixtures) so they are
      // always re-hashed against disk even when git diff omits them.
      const tracked = vcs.getTrackedFiles(gitRoot);
      const changedSet = new Set(changedFiles);
      for (const rel of Object.keys(graph.fileHashes)) {
        if (!tracked.has(rel)) changedSet.add(rel);
      }
      for (const rel of Object.keys(graph.testFileHashes)) {
        if (!tracked.has(rel)) changedSet.add(rel);
      }
      changedFiles = [...changedSet].sort();
    } catch (err) {
      baseCommitValid = false;
      baseCommitError = err instanceof Error ? err.message : String(err);
      changedFiles = [];
      addedOrDeletedFiles = [];
      plainModifiedRegularFiles = [];
    }
  }

  const globalHashes: Record<string, string> = {};
  for (const key of Object.keys(graph.globalHashes)) {
    if (key === "config:vitest") {
      globalHashes[key] = computeVitestConfigFingerprint(
        absScope,
        vitestConfig ?? (process.env["SFCI_INPUT_VITEST_CONFIG"] || undefined),
      );
    } else if (key === "config:playwright") {
      globalHashes[key] = computePlaywrightConfigFingerprint(
        absScope,
        playwrightConfig ?? (process.env["SFCI_INPUT_PLAYWRIGHT_CONFIG"] || undefined),
      );
    } else if (key.startsWith("runtime:") || key.startsWith("config:") || key.startsWith("env:")) {
      globalHashes[key] = resolveCurrentRuntimeValue(key);
    } else {
      globalHashes[key] = hashRawFile(NodePath.join(gitRoot, key));
    }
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
        // pytest hands over the digest of its startup env, before conftest edited os.environ
        const handedOver =
          key === AMBIENT_ENV_SENTINEL ? process.env["SFCI_AMBIENT_ENV_DIGEST"] : undefined;
        currentEnv[key] = handedOver || hmacEnvValue(activeHmacKey, resolveEnvValueForHmac(key));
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
    addedOrDeletedFiles,
    plainModifiedRegularFiles,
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
    hashRawFile: (recorded: string) => hashRawFile(resolveRecordedPath(gitRoot, recorded)),
  };
}
