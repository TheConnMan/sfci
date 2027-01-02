export interface FileHashes {
  /** Hash of top-level runtime statements outside function bodies (constants, imports, class method tables). */
  module: string;
  /** Hash of the entire normalized runtime AST (used for fail-open fallback on unmapped runtime edges). */
  full: string;
  /** Map of canonical function or method name to its normalized runtime AST SHA-256 hash. */
  functions: Record<string, string>;
  /** True only when static analysis proved this module cannot retain or mutate shared state across tests. */
  stateless?: boolean | undefined;
}

export interface TestFileBodyHashes {
  /** Hash of everything in the test file except isolated individual test bodies. */
  skeleton: string;
  /** Map of canonical test name/symbol to its normalized AST hash. */
  bodies: Record<string, string>;
}

export interface DiscoveredTest {
  id: string;
  file: string;
  name: string;
}

export const UNSKIPPABLE_REASONS = [
  "incomplete-server-trace",
  "uninstrumented-server",
  "unattributed-request",
  "background-worker",
  "missing-sourcemap",
  "external-socket",
  "secret-env",
  "non-chromium",
  "unprofiled-target",
  "unhooked-db",
  "subprocess",
  "full-env",
  "pinned",
  "redacted-secret",
  "unknown",
] as const;

export type UnskippableReason = (typeof UNSKIPPABLE_REASONS)[number];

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
  /** Database table reads formatted as "<dbInstanceId>::<table>" or "<dbInstanceId>::*". */
  dbReads?: string[] | undefined;
  /** Database table writes formatted as "<dbInstanceId>::<table>" or "<dbInstanceId>::*". */
  dbWrites?: string[] | undefined;
  /** Shared state/cache/context mutation keys touched during this test. */
  mutates?: string[] | undefined;
  /** True when the test opened an external socket, hit a DB/service, read secrets/full env, spawned a subprocess, or was pinned. */
  unskippable: boolean;
  /** Typed machine-readable reason why this test was marked unskippable. */
  unskippableReason?: UnskippableReason | undefined;
  /** True when the test was skipped/ignored during recording (never eligible as a passing result-cache hit). */
  skipped?: boolean | undefined;
}

export interface GraphMetadata {
  scope?: string | undefined;
  os: string;
  arch?: string | undefined;
  runtimeVersion: string;
  adapterVersion: string;
  /** True when the graph was recorded in E2E mode (disables unreferenced non-test file skip relaxation). */
  e2eMode?: boolean | undefined;
}

export interface DependencyGraph {
  version: 3;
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
  /**
   * Optional sorted, unpruned repo-relative paths observed by kernel-level strace across the
   * entire recording (every process, scoped or unscoped, named and symlink-resolved).
   * Emitted only when strace succeeded; enables safe split-job skipping of plain-modified
   * unreferenced code/scripts strictly absent from this set.
   */
  observedRepoPaths?: string[] | undefined;
  /** Optional relPath -> per-test body hashes so editing one test body does not re-run sibling tests. */
  testFileBodies?: Record<string, TestFileBodyHashes> | undefined;
  tests: TestRecord[];
}

export interface WorkspaceSnapshot {
  /** Whether graph.baseCommit is verified reachable in VCS and changedFiles was diffed strictly from it. */
  baseCommitValid: boolean;
  /** Reason baseCommit validation failed, when baseCommitValid is false. */
  baseCommitError?: string | undefined;
  changedFiles: string[];
  /** Subset of changedFiles proven to be added or deleted (never modified existing files). */
  addedOrDeletedFiles?: string[] | undefined;
  /**
   * Subset of changedFiles proven via git raw diff to be content-only modifications (status M)
   * of existing regular files with unchanged mode (100644/100755; never symlinks, typechanges,
   * mode changes, additions, deletions, or untracked files).
   */
  plainModifiedRegularFiles?: string[] | undefined;
  globalHashes: Record<string, string>;
  /** True when the active HMAC key matches graph.hmacKeyFingerprint (false marks env-reading tests affected). */
  envHmacValid?: boolean | undefined;
  /** Keyed HMAC digests for envSnapshot keys, with explicit null sentinel when unset. */
  currentEnv: Record<string, string | null>;
  currentDirHashes: Record<string, string>;
  /** Live test discovery from the framework, used to schedule newly added tests and drop deleted ones. */
  discoveredTests?: DiscoveredTest[] | undefined;
  /**
   * Optional sibling test file paths proven via test discovery (never filename heuristics),
   * used to allow skipping unreferenced sibling test files when graph.meta.e2eMode is true.
   */
  provenSiblingTestFiles?: string[] | undefined;
  readText: (relPath: string) => string | undefined;
  hashRawFile: (relPath: string) => string;
}

export interface AstHasherPort {
  canHash(relPath: string): boolean;
  hashSource(relPath: string, code: string): Promise<FileHashes>;
  /** Optional per-test body decomposition for test files; returning undefined fails open to whole-file hashing. */
  hashTestFile?(relPath: string, code: string): Promise<TestFileBodyHashes | undefined>;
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

export interface ResultCacheEntry {
  /** Content-addressed SHA-256 digest of the test's complete traced closure. */
  closureDigest: string;
  language: string;
  scope: string;
  testId: string;
  file: string;
  name: string;
  /** Traced dependency record captured when this test passed (must never be unskippable). */
  record: TestRecord;
  /** Non-reversible fingerprint of HMAC key used when record.envKeys is non-empty. */
  hmacKeyFingerprint: string;
  meta: GraphMetadata;
  passedAt: string;
  durationMs: number;
}

export interface ResultCachePort {
  lookup(
    language: string,
    scope: string,
    testIds: readonly string[],
  ): Promise<Map<string, ResultCacheEntry[]>>;
  store(entries: readonly ResultCacheEntry[]): Promise<void>;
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
