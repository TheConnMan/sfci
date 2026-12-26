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

export function computeGlobalHashes(repoRoot: string, keys: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of keys) {
    if (key.startsWith("runtime:")) {
      // Runtime version keys are compared by exact string if present in env or omitted
      continue;
    }
    const full = NodePath.join(repoRoot, key);
    out[key] = hashRawFile(full);
  }
  return out;
}
