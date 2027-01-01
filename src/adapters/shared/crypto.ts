import { execFileSync, spawnSync } from "node:child_process";
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { isSecretEnvKey } from "../../domain/selector.ts";
import ambientNoise from "./ambient-env-noise.json" with { type: "json" };

export function sha16(data: string | Buffer): string {
  return NodeCrypto.createHash("sha256").update(data).digest("hex").slice(0, 16);
}

export const ENV_KEYS_SENTINEL = "__SFCI_ENV_KEYS__";

const ENV_KEYS_CHURN_EXACT = new Set([
  "PWD",
  "OLDPWD",
  "SHLVL",
  "_",
  "TERM",
  "COLUMNS",
  "LINES",
  "FORCE_COLOR",
  "NO_COLOR",
  "CLICOLOR",
  "CLICOLOR_FORCE",
  "CI",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "PATH",
  "LANG",
  "HOSTNAME",
  "HOSTTYPE",
  "TMPDIR",
  "TEMP",
  "TMP",
  "DEBIAN_FRONTEND",
  "INVOCATION_ID",
  "JOURNAL_STREAM",
  "ImageOS",
  "ImageVersion",
  "CHROMEWEBDRIVER",
  "EDGEWEBDRIVER",
  "GECKOWEBDRIVER",
  "SELENIUM_JAR_PATH",
  "CONDA",
  "SWIFT_PATH",
  "GRADLE_HOME",
  "M2_HOME",
  "ANT_HOME",
  "LEIN_HOME",
  "NVM_DIR",
  "CARGO_HOME",
  "RUSTUP_HOME",
  "ACCEPT_EULA",
  "DEPLOYMENT_BASEPATH",
  "PERFLOG_LOCATION_SETTING",
  "SGX_AESM_ADDR",
  "VIRTUAL_ENV",
  "NODE_TEST_CONTEXT",
  "WATCH_REPORT_DEPENDENCIES",
  "GITHUB_ACTIONS",
  "GITHUB_SHA",
  "GITHUB_REF",
  "GITHUB_REF_NAME",
  "GITHUB_REF_PROTECTED",
  "GITHUB_REF_TYPE",
  "GITHUB_HEAD_REF",
  "GITHUB_BASE_REF",
  "GITHUB_JOB",
  "GITHUB_ENV",
  "GITHUB_PATH",
  "GITHUB_OUTPUT",
  "GITHUB_STEP_SUMMARY",
  "GITHUB_STATE",
  "GITHUB_WORKSPACE",
  "GITHUB_REPOSITORY",
  "GITHUB_REPOSITORY_ID",
  "GITHUB_REPOSITORY_OWNER",
  "GITHUB_REPOSITORY_OWNER_ID",
  "GITHUB_RETENTION_DAYS",
  "GITHUB_SERVER_URL",
  "GITHUB_API_URL",
  "GITHUB_ARTIFACTS",
  "GITHUB_ARTIFACTS_LIST",
  "GITHUB_GRAPHQL_URL",
  "GITHUB_TRIGGERING_ACTOR",
  "GITHUB_ACTOR",
  "GITHUB_ACTOR_ID",
]);

const ENV_KEYS_CHURN_PREFIXES = [
  "SFCI_",
  "VITEST",
  "GITHUB_RUN_",
  "GITHUB_EVENT_",
  "GITHUB_WORKFLOW",
  "GITHUB_ACTION",
  "GITHUB_ARTIFACTS_",
  "RUNNER_",
  "ACTIONS_",
  "AGENT_",
  "AZURE_",
  "ANDROID_",
  "JAVA_HOME",
  "DOTNET_",
  "GOROOT",
  "HOMEBREW_",
  "VCPKG_",
  "POWERSHELL_",
  "PIPX_",
  "GHCUP_",
  "BOOTSTRAP_HASKELL_",
  "STATS_",
  "SYSTEMD_",
  "MEMORY_PRESSURE_",
  "XDG_",
  "DBUS_",
  "SSH_",
  "LC_",
  "npm_",
  "PNPM_",
  "UV_",
  "NAPI_RS_",
];

function isEnvKeysChurnName(name: string): boolean {
  if (ENV_KEYS_CHURN_EXACT.has(name)) return true;
  return ENV_KEYS_CHURN_PREFIXES.some((prefix) => name.startsWith(prefix));
}

/**
 * Synthetic env key carried by Python tests that ran an exec'd child process, which inherits
 * the whole environment without any observable read.
 */
export const AMBIENT_ENV_SENTINEL = "__SFCI_AMBIENT_ENV__";

const AMBIENT_NOISE_EXACT = new Set(ambientNoise.exact);

/**
 * Canonical non-secret ambient environment. Mirrors `ambient_env_material` in runner.py byte
 * for byte. Secret-like variables contribute only their names, never their values.
 */
export function ambientEnvMaterial(env: NodeJS.ProcessEnv): string {
  const parts: string[] = [];
  for (const key of Object.keys(env).sort()) {
    if (AMBIENT_NOISE_EXACT.has(key)) continue;
    if (ambientNoise.harnessPrefixes.some((prefix) => key.startsWith(prefix))) continue;
    if (isSecretEnvKey(key)) {
      parts.push(`${key}\0`);
    } else if (!ambientNoise.volatilePrefixes.some((prefix) => key.startsWith(prefix))) {
      parts.push(`${key}=${env[key] ?? ""}\0`);
    }
  }
  return parts.join("");
}

export function resolveEnvValueForHmac(key: string): string | undefined {
  if (key === AMBIENT_ENV_SENTINEL) return ambientEnvMaterial(process.env);
  if (key === ENV_KEYS_SENTINEL) {
    return Object.keys(process.env)
      .filter((k) => !isEnvKeysChurnName(k))
      .sort()
      .join("\n");
  }
  return process.env[key];
}

export function hmacEnvValue(hmacKey: string, value: string | undefined): string | null {
  if (value === undefined) return null;
  return NodeCrypto.createHmac("sha256", hmacKey).update(value, "utf-8").digest("hex").slice(0, 32);
}

/**
 * Non-reversible fingerprint of the HMAC key stored in graph.json.
 * Never reveals the key itself; only lets select mode check if SFCI_HMAC_KEY matches.
 */
export function hmacKeyFingerprint(hmacKey: string): string {
  if (!hmacKey) return "";
  return NodeCrypto.createHash("sha256")
    .update(`sfci-hmac-key-fingerprint:${hmacKey}`, "utf-8")
    .digest("hex")
    .slice(0, 16);
}

export function generateEnvHmacKey(): string {
  return NodeCrypto.randomBytes(16).toString("hex");
}

export function hashRawFile(filePath: string): string {
  try {
    const stat = NodeFS.lstatSync(filePath);
    if (stat.isSymbolicLink()) {
      const target = NodeFS.readlinkSync(filePath);
      let resolvedContent = "DANGLING";
      try {
        resolvedContent = sha16(NodeFS.readFileSync(filePath));
      } catch {
        // dangling symlink
      }
      return sha16(`SYMLINK:${target}:${resolvedContent}`);
    }
    if (!stat.isFile()) return "NOT_A_FILE";
    return sha16(NodeFS.readFileSync(filePath));
  } catch {
    return "MISSING";
  }
}

export const TEST_RUNNER_OUTPUT_DIRS = new Set([
  "test-results",
  "playwright-report",
  "blob-report",
]);

const IGNORED_DIR_ENTRIES = new Set([
  "__pycache__",
  ".pytest_cache",
  ".git",
  ".sfci",
  ...TEST_RUNNER_OUTPUT_DIRS,
]);

export const GITIGNORED_BUILD_DIR_NAMES = new Set([
  "dist",
  "build",
  ".vite",
  ".turbo",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".parcel-cache",
  ".output",
  ".astro",
  "out",
  "coverage",
  ".nyc_output",
  "storybook-static",
  ".cache",
]);

function findGitRootForDir(startAbs: string): string | undefined {
  let cur = NodePath.resolve(startAbs);
  while (true) {
    if (NodeFS.existsSync(NodePath.join(cur, ".git"))) return cur;
    const parent = NodePath.dirname(cur);
    if (parent === cur) return undefined;
    cur = parent;
  }
}

function realpathOrResolved(p: string): string {
  const abs = NodePath.resolve(p);
  try {
    return NodeFS.realpathSync(abs);
  } catch {
    return abs;
  }
}

function queryGitIgnoredDirRels(gitRootAbs: string, relDirs: readonly string[]): Set<string> {
  if (relDirs.length === 0) return new Set();
  const proc = spawnSync("git", ["check-ignore", "--stdin", "-z"], {
    cwd: gitRootAbs,
    input: `${relDirs.map((r) => `${r}/`).join("\0")}\0`,
    encoding: "utf-8",
    maxBuffer: 8 * 1024 * 1024,
  });
  // git check-ignore exits 0 when >=1 path is ignored, 1 when none are ignored, 128 on error.
  if (proc.status !== 0 || typeof proc.stdout !== "string" || proc.stdout.length === 0) {
    return new Set();
  }
  const ignored = new Set<string>();
  for (const entry of proc.stdout.split("\0")) {
    const clean = entry.replaceAll("\\", "/").replace(/\/+$/, "");
    if (clean) ignored.add(clean);
  }
  return ignored;
}

function hasAnyTrackedFilesUnder(
  gitRootAbs: string,
  relDirs: readonly string[],
  trackedFiles?: ReadonlySet<string>,
): Set<string> {
  const withTracked = new Set<string>();
  if (relDirs.length === 0) return withTracked;
  if (trackedFiles !== undefined) {
    for (const dirRel of relDirs) {
      const prefix = `${dirRel}/`;
      for (const f of trackedFiles) {
        if (f === dirRel || f.startsWith(prefix)) {
          withTracked.add(dirRel);
          break;
        }
      }
    }
    return withTracked;
  }
  const proc = spawnSync("git", ["ls-files", "-z", "--", ...relDirs], {
    cwd: gitRootAbs,
    encoding: "utf-8",
    maxBuffer: 16 * 1024 * 1024,
  });
  if (proc.status !== 0 || typeof proc.stdout !== "string") {
    // Fail safe: if git ls-files cannot run, assume tracked so we never ignore anything.
    for (const d of relDirs) withTracked.add(d);
    return withTracked;
  }
  for (const entry of proc.stdout.split("\0")) {
    const norm = entry.replaceAll("\\", "/");
    if (!norm) continue;
    for (const dirRel of relDirs) {
      if (norm === dirRel || norm.startsWith(`${dirRel}/`)) {
        withTracked.add(dirRel);
      }
    }
  }
  return withTracked;
}

/**
 * Returns true when `relDir` is (or sits inside) an untracked Playwright/test-runner
 * output directory or a gitignored build-output directory with zero tracked files.
 */
export function isEphemeralOutputDir(
  gitRoot: string,
  relDir: string,
  trackedFiles?: ReadonlySet<string>,
): boolean {
  const norm = relDir.replaceAll("\\", "/").replace(/^\/+|\/+$/g, "");
  if (!norm || norm === ".") return false;
  const parts = norm.split("/");
  const gitRootReal = realpathOrResolved(gitRoot);
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (seg === undefined) continue;
    if (TEST_RUNNER_OUTPUT_DIRS.has(seg)) {
      const prefix = parts.slice(0, i + 1).join("/");
      return hasAnyTrackedFilesUnder(gitRootReal, [prefix], trackedFiles).size === 0;
    }
    if (GITIGNORED_BUILD_DIR_NAMES.has(seg)) {
      const prefix = parts.slice(0, i + 1).join("/");
      const ignored = queryGitIgnoredDirRels(gitRootReal, [prefix]);
      if (!ignored.has(prefix)) continue;
      return hasAnyTrackedFilesUnder(gitRootReal, [prefix], trackedFiles).size === 0;
    }
  }
  return false;
}

export function hashDirListing(
  dirPath: string,
  gitRoot?: string,
  trackedFiles?: ReadonlySet<string>,
): string {
  try {
    const absDir = NodePath.resolve(dirPath);
    const stat = NodeFS.statSync(absDir);
    if (!stat.isDirectory()) return "MISSING";
    const dirents = NodeFS.readdirSync(absDir, { withFileTypes: true }).filter(
      (d) => !IGNORED_DIR_ENTRIES.has(d.name) && !d.name.endsWith(".pyc"),
    );

    const buildDirCandidates = dirents.filter(
      (d) => d.isDirectory() && GITIGNORED_BUILD_DIR_NAMES.has(d.name),
    );
    const excludedNames = new Set<string>();
    if (buildDirCandidates.length > 0) {
      const effectiveGitRoot = gitRoot ? NodePath.resolve(gitRoot) : findGitRootForDir(absDir);
      if (effectiveGitRoot !== undefined) {
        const realGitRoot = realpathOrResolved(effectiveGitRoot);
        const realAbsDir = realpathOrResolved(absDir);
        const dirRel = NodePath.relative(realGitRoot, realAbsDir).replaceAll("\\", "/");
        if (!dirRel.startsWith("..") && !NodePath.isAbsolute(dirRel)) {
          const relToName = new Map<string, string>();
          for (const d of buildDirCandidates) {
            const rel = dirRel === "" || dirRel === "." ? d.name : `${dirRel}/${d.name}`;
            relToName.set(rel, d.name);
          }
          const ignoredRels = queryGitIgnoredDirRels(realGitRoot, [...relToName.keys()]);
          if (ignoredRels.size > 0) {
            const trackedRels = hasAnyTrackedFilesUnder(
              realGitRoot,
              [...ignoredRels],
              trackedFiles,
            );
            for (const rel of ignoredRels) {
              if (!trackedRels.has(rel)) {
                const name = relToName.get(rel);
                if (name !== undefined) excludedNames.add(name);
              }
            }
          }
        }
      }
    }

    const entries = dirents
      .map((d) => d.name)
      .filter((name) => !excludedNames.has(name))
      .sort();
    return sha16(entries.join("\n"));
  } catch {
    return "MISSING";
  }
}

const cachedPythonVersions = new Map<string, string>();
let cachedRustcVersion: string | undefined;
let cachedCargoVersion: string | undefined;

function getCurrentRustToolVersion(bin: "rustc" | "cargo"): string {
  if (bin === "rustc" && cachedRustcVersion !== undefined) return cachedRustcVersion;
  if (bin === "cargo" && cachedCargoVersion !== undefined) return cachedCargoVersion;
  let resolved = "UNKNOWN";
  try {
    const out = execFileSync(bin, ["--version"], {
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (out) resolved = out;
  } catch {
    resolved = "UNKNOWN";
  }
  if (bin === "rustc") cachedRustcVersion = resolved;
  else cachedCargoVersion = resolved;
  return resolved;
}

function getCurrentPythonVersion(): string {
  const pyBin = process.env["SFCI_INPUT_PYTHON_BIN"] || "python3";
  const cached = cachedPythonVersions.get(pyBin);
  if (cached !== undefined) return cached;
  try {
    const out = execFileSync(
      pyBin,
      [
        "-c",
        "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')",
      ],
      { encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"] },
    ).trim();
    const resolved = out || "UNKNOWN";
    cachedPythonVersions.set(pyBin, resolved);
    return resolved;
  } catch {
    cachedPythonVersions.set(pyBin, "UNKNOWN");
    return "UNKNOWN";
  }
}

export function resolveCurrentRuntimeValue(key: string): string {
  if (key.startsWith("env:")) return sha16(process.env[key.slice(4)] ?? "<unset>");
  if (key === "runtime:node") return process.version;
  if (key === "runtime:os") return process.platform;
  if (key === "runtime:arch") return process.arch;
  if (key === "runtime:python") return getCurrentPythonVersion();
  if (key === "runtime:rustc") return getCurrentRustToolVersion("rustc");
  if (key === "runtime:cargo") return getCurrentRustToolVersion("cargo");
  if (key === "config:pytest") return (process.env["SFCI_INPUT_PYTEST_ARGS"] ?? "").trim();
  if (key === "config:vitest-args") return (process.env["SFCI_INPUT_VITEST_ARGS"] ?? "").trim();
  if (key === "config:playwright-args") {
    return (process.env["SFCI_INPUT_PLAYWRIGHT_ARGS"] ?? "").trim();
  }
  if (key === "config:node-test") return (process.env["SFCI_INPUT_NODE_TEST_ARGS"] ?? "").trim();
  if (key === "config:cargo") {
    const args = (process.env["SFCI_INPUT_CARGO_ARGS"] ?? "").trim();
    const runner = (process.env["SFCI_INPUT_CARGO_RUNNER"] ?? "").trim();
    return `${runner}:${args}`;
  }
  return "UNKNOWN_RUNTIME_KEY";
}

export const PLAYWRIGHT_CONFIG_CANDIDATES = [
  "playwright.config.ts",
  "playwright.config.js",
  "playwright.config.mjs",
  "playwright.config.mts",
  "playwright.config.cjs",
  "playwright.config.cts",
] as const;

export function hasPlaywrightConfig(scopeRoot: string): boolean {
  const absScope = NodePath.resolve(scopeRoot);
  for (const name of PLAYWRIGHT_CONFIG_CANDIDATES) {
    if (NodeFS.existsSync(NodePath.join(absScope, name))) return true;
  }
  return false;
}

export function findPlaywrightConfig(
  scopeRoot: string,
  explicitConfig?: string,
): string | undefined {
  const absScope = NodePath.resolve(scopeRoot);
  if (explicitConfig) return NodePath.resolve(absScope, explicitConfig);
  let cur = absScope;
  while (true) {
    for (const name of PLAYWRIGHT_CONFIG_CANDIDATES) {
      const full = NodePath.join(cur, name);
      if (NodeFS.existsSync(full)) return full;
    }
    if (NodeFS.existsSync(NodePath.join(cur, ".git"))) break;
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return undefined;
}

export function computePlaywrightConfigFingerprint(
  scopeRoot: string,
  explicitConfig?: string,
): string {
  const absScope = NodePath.resolve(scopeRoot);
  const resolved = findPlaywrightConfig(absScope, explicitConfig);
  if (!resolved) return explicitConfig ? `missing:${explicitConfig}` : "default";
  const rel = NodePath.relative(absScope, resolved).replaceAll("\\", "/");
  return `${rel}:${hashRawFile(resolved)}`;
}

/**
 * Collect global invalidation file hashes at both git root and package scope root,
 * keyed by repo-relative path from gitRoot.
 */
export function collectGlobalFileHashes(
  gitRoot: string,
  scopeRoot: string,
  fileNames: readonly string[],
): Record<string, string> {
  const absGit = NodePath.resolve(gitRoot);
  const absScope = NodePath.resolve(scopeRoot);
  const dirs = absGit === absScope ? [absGit] : [absGit, absScope];
  const out: Record<string, string> = {};
  for (const dir of dirs) {
    for (const name of fileNames) {
      const full = NodePath.join(dir, name);
      if (NodeFS.existsSync(full) && NodeFS.statSync(full).isFile()) {
        const rel = NodePath.relative(absGit, full).replaceAll("\\", "/");
        if (!rel.startsWith("..")) {
          out[rel] = hashRawFile(full);
        }
      }
    }
  }
  return out;
}
