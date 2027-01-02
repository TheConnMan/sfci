import { execFileSync } from "node:child_process";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import type { AstHasherPort, FileHashes, TestFileBodyHashes } from "../../domain/types.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const HASHER_SCRIPT = NodePath.join(THIS_DIR, "sfci_py/hasher.py");

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseFileHashes(raw: unknown, label: string): FileHashes {
  if (!isRecord(raw)) throw new Error(`Invalid Python AST hash for ${label}`);
  const mod = raw["module"];
  const full = raw["full"];
  const fnsRaw = raw["functions"];
  if (typeof mod !== "string" || typeof full !== "string" || !isRecord(fnsRaw)) {
    throw new Error(`Malformed Python AST hash for ${label}`);
  }
  const functions: Record<string, string> = {};
  for (const [k, v] of Object.entries(fnsRaw)) {
    if (typeof v === "string") functions[k] = v;
  }
  const stateless = raw["stateless"];
  return {
    module: mod,
    full,
    functions,
    ...(typeof stateless === "boolean" ? { stateless } : {}),
  };
}

function parseTestFileBodies(raw: unknown): TestFileBodyHashes | undefined {
  if (raw === null || raw === undefined) return undefined;
  if (!isRecord(raw)) return undefined;
  const skeleton = raw["skeleton"];
  const bodiesRaw = raw["bodies"];
  if (typeof skeleton !== "string" || !isRecord(bodiesRaw)) return undefined;
  const bodies: Record<string, string> = {};
  for (const [k, v] of Object.entries(bodiesRaw)) {
    if (typeof v === "string") bodies[k] = v;
  }
  return { skeleton, bodies };
}

export class PythonAstHasher implements AstHasherPort {
  private readonly precomputed: Map<string, FileHashes> | undefined;
  private readonly precomputedBodies: Map<string, TestFileBodyHashes | null> | undefined;
  private readonly repoRoot: string | undefined;

  constructor(
    precomputed?: Map<string, FileHashes>,
    precomputedBodies?: Map<string, TestFileBodyHashes | null>,
    repoRoot?: string,
  ) {
    this.precomputed = precomputed;
    this.precomputedBodies = precomputedBodies;
    this.repoRoot = repoRoot;
  }

  canHash(relPath: string): boolean {
    return relPath.endsWith(".py");
  }

  async hashSource(relPath: string, code: string): Promise<FileHashes> {
    const cached = this.precomputed?.get(relPath);
    if (cached) return cached;
    const pyBin = process.env["SFCI_INPUT_PYTHON_BIN"] || "python3";
    const stdout = execFileSync(pyBin, [HASHER_SCRIPT, "--stdin", relPath], {
      input: code,
      encoding: "utf-8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    return parseFileHashes(JSON.parse(stdout), relPath);
  }

  async hashTestFile(relPath: string, code: string): Promise<TestFileBodyHashes | undefined> {
    if (!this.canHash(relPath)) return undefined;
    if (this.precomputedBodies?.has(relPath)) {
      return this.precomputedBodies.get(relPath) ?? undefined;
    }
    const pyBin = process.env["SFCI_INPUT_PYTHON_BIN"] || "python3";
    const args = [HASHER_SCRIPT, "--test-bodies", relPath];
    if (this.repoRoot) args.push(this.repoRoot);
    const stdout = execFileSync(pyBin, args, {
      input: code,
      encoding: "utf-8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    return parseTestFileBodies(JSON.parse(stdout));
  }

  static batchHashTestFiles(
    repoRoot: string,
    relPaths: string[],
  ): Map<string, TestFileBodyHashes | null> {
    const out = new Map<string, TestFileBodyHashes | null>();
    if (relPaths.length === 0) return out;
    const pyBin = process.env["SFCI_INPUT_PYTHON_BIN"] || "python3";
    try {
      const stdout = execFileSync(pyBin, [HASHER_SCRIPT, "--batch-test-bodies", repoRoot], {
        input: JSON.stringify(relPaths),
        encoding: "utf-8",
        maxBuffer: 32 * 1024 * 1024,
        stdio: ["pipe", "pipe", "pipe"],
      });
      const parsed: unknown = JSON.parse(stdout);
      if (isRecord(parsed)) {
        for (const [rel, val] of Object.entries(parsed)) {
          out.set(rel, parseTestFileBodies(val) ?? null);
        }
      }
    } catch {
      // fall back to individual hashTestFile calls
    }
    return out;
  }

  /**
   * Batch-hash multiple changed Python files in a single python3 subprocess call.
   * Files with syntax/IO errors are omitted so hashSource() fails open per-file.
   */
  static batchHashFiles(repoRoot: string, relPaths: string[]): Map<string, FileHashes> {
    const out = new Map<string, FileHashes>();
    if (relPaths.length === 0) return out;
    const pyBin = process.env["SFCI_INPUT_PYTHON_BIN"] || "python3";
    try {
      const stdout = execFileSync(pyBin, [HASHER_SCRIPT, "--batch", repoRoot], {
        input: JSON.stringify(relPaths),
        encoding: "utf-8",
        maxBuffer: 32 * 1024 * 1024,
        stdio: ["pipe", "pipe", "pipe"],
      });
      const parsed: unknown = JSON.parse(stdout);
      if (isRecord(parsed)) {
        for (const [rel, val] of Object.entries(parsed)) {
          if (val !== null) {
            try {
              out.set(rel, parseFileHashes(val, rel));
            } catch {
              // let individual hashSource fail open
            }
          }
        }
      }
    } catch {
      // fall back to individual hashSource calls
    }
    return out;
  }
}
