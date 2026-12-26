export interface FileHashes {
  /** Hash of top-level runtime statements outside function bodies (constants, imports, class method tables). */
  module: string;
  /** Hash of the entire normalized runtime AST (used for fail-open fallback on unmapped runtime edges). */
  full: string;
  /** Map of canonical function or method name to its normalized runtime AST SHA-256 hash. */
  functions: Record<string, string>;
}

export interface DiscoveredTest {
  id: string;
  file: string;
  name: string;
}

export interface TestRecord {
  id: string;
  file: string;
  name: string;
  durationMs: number;
  /** Source files executed during this test (implies dependency on each file's <module> skeleton). */
  modules: string[];
  /** Executed symbol edges formatted as "<relPath>::<symbolName>". */
  functions: string[];
  /** Non-code files read during this test (JSON, YAML, SQL, fixtures). */
  assets: string[];
  /** Non-secret environment variable names read during this test. */
  envKeys: string[];
  /** Directory paths listed/globbed during this test (guards against negative dependencies). */
  dirReads: string[];
  /** True when the test opened an external socket, hit a DB/service, read secrets/full env, spawned a subprocess, or was pinned. */
  unskippable: boolean;
}

export interface GraphMetadata {
  scope?: string | undefined;
  os: string;
  arch?: string | undefined;
  runtimeVersion: string;
  adapterVersion: string;
}

export interface DependencyGraph {
  version: 2;
  language: string;
  baseCommit: string;
  /** Non-reversible SHA-256 fingerprint of the HMAC key used to digest envSnapshot. Never stores the key itself. */
  hmacKeyFingerprint: string;
  meta: GraphMetadata;
  /** Global invalidation hashes: lockfiles, runtime version, CI config. */
  globalHashes: Record<string, string>;
  /** Keyed HMAC digests for non-secret env keys observed by at least one test, with explicit null sentinel when unset. */
  envSnapshot: Record<string, string | null>;
  /** Recorded directory entry listings (sorted filenames hash) for directories observed via readdir/glob. */
  dirHashes: Record<string, string>;
  /** relPath -> FileHashes for every source file referenced by recorded tests. */
  fileHashes: Record<string, FileHashes>;
  /** relPath -> content SHA-256 for non-code assets read by tests. */
  assetHashes: Record<string, string>;
  /** relPath -> content SHA-256 for recorded test files. */
  testFileHashes: Record<string, string>;
  tests: TestRecord[];
}

export interface WorkspaceSnapshot {
  /** Whether graph.baseCommit is verified reachable in VCS and changedFiles was diffed strictly from it. */
  baseCommitValid: boolean;
  /** Reason baseCommit validation failed, when baseCommitValid is false. */
  baseCommitError?: string | undefined;
  changedFiles: string[];
  globalHashes: Record<string, string>;
  /** True when the active HMAC key matches graph.hmacKeyFingerprint (false marks env-reading tests affected). */
  envHmacValid?: boolean | undefined;
  /** Keyed HMAC digests for envSnapshot keys, with explicit null sentinel when unset. */
  currentEnv: Record<string, string | null>;
  currentDirHashes: Record<string, string>;
  /** Live test discovery from the framework, used to schedule newly added tests and drop deleted ones. */
  discoveredTests?: DiscoveredTest[] | undefined;
  readText: (relPath: string) => string | undefined;
  hashRawFile: (relPath: string) => string;
}

export interface AstHasherPort {
  canHash(relPath: string): boolean;
  hashSource(relPath: string, code: string): Promise<FileHashes>;
}

export interface VcsPort {
  getRepoRoot(cwd: string): string | undefined;
  getHeadCommit(repoRoot: string): string | undefined;
  isCommitReachable(repoRoot: string, commit: string): boolean;
  getChangedFilesSince(repoRoot: string, baseCommit: string): string[];
}

export interface GraphStorePort {
  load(path: string): DependencyGraph | undefined;
  save(path: string, graph: DependencyGraph): void;
}

export interface RuntimeTracerPort {
  readonly language: string;
  record(repoRoot: string, options?: Record<string, unknown>): Promise<DependencyGraph>;
}

export interface SelectionReason {
  testId: string;
  file: string;
  name: string;
  why: string;
}

export interface SelectionPlan {
  runAll: boolean;
  runAllReason?: string | undefined;
  changedSymbols: string[];
  selected: SelectionReason[];
  skippedCount: number;
  totalCount: number;
  fileLevelWouldRunCount: number;
}
