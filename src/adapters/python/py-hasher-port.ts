import { execFileSync } from "node:child_process";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import type { AstHasherPort, FileHashes } from "../../domain/types.ts";

const THIS_DIR = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const HASHER_SCRIPT = NodePath.join(THIS_DIR, "hasher.py");

export class PythonAstHasher implements AstHasherPort {
  canHash(relPath: string): boolean {
    return relPath.endsWith(".py");
  }

  async hashSource(relPath: string, code: string): Promise<FileHashes> {
    const stdout = execFileSync("python3", [HASHER_SCRIPT, "--stdin", relPath], {
      input: code,
      encoding: "utf-8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    return JSON.parse(stdout) as FileHashes;
  }
}
