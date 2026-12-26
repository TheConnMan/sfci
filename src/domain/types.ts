export interface FileHashes {
  /** Hash of top-level runtime statements outside function bodies (constants, imports, class method tables). */
  module: string;
  /** Hash of the entire normalized runtime AST (used for fail-open fallback on unmapped runtime edges). */
  full: string;
  /** Map of canonical function or method name to its normalized runtime AST SHA-256 hash. */
  functions: Record<string, string>;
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
  /** Environment variable names read during this test. */
  envKeys: string[];
  /** Directory paths listed/globbed during this test (guards against negative dependencies). */
  dirReads: string[];
  /** True when the test opened an external socket, hit a DB/service, or was explicitly marked unskippable. */
  unskippable: boolean;
}

export interface DependencyGraph {
  version: 1;
  language: string;
  baseCommit: string;
  /** Global invalidation hashes: lockfiles, runtime version, CI config. */
  globalHashes: Record<string, string>;
  /** Recorded environment variable values for keys observed by at least one test. */
  envSnapshot: Record<string, string | undefined>;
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
  changedFiles: string[];
  globalHashes: Record<string, string>;
  currentEnv: Record<string, string | undefined>;
  currentDirHashes: Record<string, string>;
  readText: (relPath: string) => string | undefined;
  hashRawFile: (relPath: string) => string;
}

export interface AstHasherPort {
  canHash(relPath: string): boolean;
  hashSource(relPath: string, code: string): Promise<FileHashes>;
}

export interface SelectionReason {
  testId: string;
  file: string;
  name: string;
  why: string;
}

export interface SelectionPlan {
  runAll: boolean;
  runAllReason?: string;
  changedSymbols: string[];
  selected: SelectionReason[];
  skippedCount: number;
  totalCount: number;
  fileLevelWouldRunCount: number;
}
