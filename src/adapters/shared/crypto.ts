import { execFileSync } from "node:child_process";
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";

export function sha16(data: string | Buffer): string {
  return NodeCrypto.createHash("sha256").update(data).digest("hex").slice(0, 16);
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

const IGNORED_DIR_ENTRIES = new Set(["__pycache__", ".pytest_cache", ".git", ".sfci"]);

export function hashDirListing(dirPath: string): string {
  try {
    const stat = NodeFS.statSync(dirPath);
    if (!stat.isDirectory()) return "MISSING";
    const entries = NodeFS.readdirSync(dirPath)
      .filter((name) => !IGNORED_DIR_ENTRIES.has(name) && !name.endsWith(".pyc"))
      .sort();
    return sha16(entries.join("\n"));
  } catch {
    return "MISSING";
  }
}

const cachedPythonVersions = new Map<string, string>();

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
  if (key === "runtime:node") return process.version;
  if (key === "runtime:os") return process.platform;
  if (key === "runtime:arch") return process.arch;
  if (key === "runtime:python") return getCurrentPythonVersion();
  if (key === "config:pytest") return (process.env["SFCI_INPUT_PYTEST_ARGS"] ?? "").trim();
  if (key === "config:node-test") return (process.env["SFCI_INPUT_NODE_TEST_ARGS"] ?? "").trim();
  return "UNKNOWN_RUNTIME_KEY";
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
