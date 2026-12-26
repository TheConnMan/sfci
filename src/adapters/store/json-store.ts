import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { isSecretEnvKey } from "../../domain/selector.ts";
import type {
  DependencyGraph,
  FileHashes,
  GraphMetadata,
  GraphStorePort,
  TestRecord,
} from "../../domain/types.ts";
import { sha16 } from "../shared/crypto.ts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function parseStringRecord(value: unknown, label: string): Record<string, string> {
  if (!isRecord(value)) throw new Error(`Invalid ${label}: expected object`);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== "string") throw new Error(`Invalid ${label}[${k}]: expected string`);
    out[k] = v;
  }
  return out;
}

function parseEnvSnapshot(value: unknown): Record<string, string | null> {
  if (!isRecord(value)) throw new Error("Invalid envSnapshot: expected object");
  const out: Record<string, string | null> = {};
  for (const [k, v] of Object.entries(value)) {
    if (v !== null && typeof v !== "string") {
      throw new Error(`Invalid envSnapshot[${k}]: expected string or null`);
    }
    out[k] = v;
  }
  return out;
}

function parseFileHashesRecord(value: unknown): Record<string, FileHashes> {
  if (!isRecord(value)) throw new Error("Invalid fileHashes: expected object");
  const out: Record<string, FileHashes> = {};
  for (const [rel, entry] of Object.entries(value)) {
    if (!isRecord(entry)) throw new Error(`Invalid fileHashes[${rel}]: expected object`);
    if (typeof entry["module"] !== "string" || typeof entry["full"] !== "string") {
      throw new Error(`Invalid fileHashes[${rel}]: missing module or full hash`);
    }
    const functions = parseStringRecord(entry["functions"], `fileHashes[${rel}].functions`);
    out[rel] = {
      module: entry["module"],
      full: entry["full"],
      functions,
    };
  }
  return out;
}

function parseMetadata(value: unknown): GraphMetadata {
  if (!isRecord(value)) throw new Error("Invalid meta: expected object");
  const os = value["os"];
  const runtimeVersion = value["runtimeVersion"];
  const adapterVersion = value["adapterVersion"];
  if (
    typeof os !== "string" ||
    typeof runtimeVersion !== "string" ||
    typeof adapterVersion !== "string"
  ) {
    throw new Error("Invalid meta: os, runtimeVersion, and adapterVersion must be strings");
  }
  const scope = value["scope"];
  const arch = value["arch"];
  if (scope !== undefined && typeof scope !== "string") {
    throw new Error("Invalid meta.scope: expected string");
  }
  if (arch !== undefined && typeof arch !== "string") {
    throw new Error("Invalid meta.arch: expected string");
  }
  return { os, runtimeVersion, adapterVersion, scope, arch };
}

function parseTestRecords(value: unknown): TestRecord[] {
  if (!Array.isArray(value)) throw new Error("Invalid tests: expected array");
  const out: TestRecord[] = [];
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    if (!isRecord(item)) throw new Error(`Invalid tests[${i}]: expected object`);
    const id = item["id"];
    const file = item["file"];
    const name = item["name"];
    const durationMs = item["durationMs"];
    const modules = item["modules"];
    const functions = item["functions"];
    const assets = item["assets"];
    const envKeys = item["envKeys"];
    const dirReads = item["dirReads"];
    const unskippable = item["unskippable"];
    if (
      typeof id !== "string" ||
      typeof file !== "string" ||
      typeof name !== "string" ||
      typeof durationMs !== "number" ||
      !isStringArray(modules) ||
      !isStringArray(functions) ||
      !isStringArray(assets) ||
      !isStringArray(envKeys) ||
      !isStringArray(dirReads) ||
      typeof unskippable !== "boolean"
    ) {
      throw new Error(`Invalid tests[${i}]: malformed test record`);
    }
    out.push({
      id,
      file,
      name,
      durationMs,
      modules,
      functions,
      assets,
      envKeys,
      dirReads,
      unskippable,
    });
  }
  return out;
}

export function validateDependencyGraph(raw: unknown): DependencyGraph {
  if (!isRecord(raw)) throw new Error("Invalid sfci graph: expected JSON object");
  if (raw["version"] !== 2) {
    throw new Error(`Unsupported sfci graph version: ${String(raw["version"])}`);
  }
  if (Object.hasOwn(raw, "envHmacKey")) {
    throw new Error("Refusing graph with plaintext envHmacKey field");
  }
  const language = raw["language"];
  const baseCommit = raw["baseCommit"];
  const hmacKeyFingerprint = raw["hmacKeyFingerprint"];
  if (typeof language !== "string" || !language) {
    throw new Error("Invalid sfci graph: missing language");
  }
  if (typeof baseCommit !== "string" || !baseCommit) {
    throw new Error("Invalid sfci graph: missing baseCommit");
  }
  if (typeof hmacKeyFingerprint !== "string") {
    throw new Error("Invalid sfci graph: missing hmacKeyFingerprint");
  }

  return {
    version: 2,
    language,
    baseCommit,
    hmacKeyFingerprint,
    meta: parseMetadata(raw["meta"]),
    globalHashes: parseStringRecord(raw["globalHashes"], "globalHashes"),
    envSnapshot: parseEnvSnapshot(raw["envSnapshot"]),
    dirHashes: parseStringRecord(raw["dirHashes"], "dirHashes"),
    fileHashes: parseFileHashesRecord(raw["fileHashes"]),
    assetHashes: parseStringRecord(raw["assetHashes"], "assetHashes"),
    testFileHashes: parseStringRecord(raw["testFileHashes"], "testFileHashes"),
    tests: parseTestRecords(raw["tests"]),
  };
}

function scrubSecretValues(graph: DependencyGraph): DependencyGraph {
  const secretVals: string[] = [];
  for (const [k, v] of Object.entries(process.env)) {
    if (!v || v.length < 6) continue;
    if (k === "SFCI_HMAC_KEY" || isSecretEnvKey(k)) {
      secretVals.push(v);
    }
  }
  if (secretVals.length === 0) return graph;
  const uniqueSecrets = [...new Set(secretVals)].sort((a, b) => b.length - a.length);

  const redact = (text: string): { value: string; changed: boolean } => {
    let out = text;
    let changed = false;
    for (const sv of uniqueSecrets) {
      if (out.includes(sv)) {
        out = out.replaceAll(sv, `<redacted:${sha16(sv).slice(0, 8)}>`);
        changed = true;
      }
    }
    return { value: out, changed };
  };

  const scrubbedTests = graph.tests.map((t) => {
    const rId = redact(t.id);
    const rName = redact(t.name);
    if (!rId.changed && !rName.changed) return t;
    return { ...t, id: rId.value, name: rName.value, unskippable: true };
  });

  const result: DependencyGraph = { ...graph, tests: scrubbedTests };
  const serialized = JSON.stringify(result);
  for (const sv of uniqueSecrets) {
    if (serialized.includes(sv)) {
      throw new Error("Refusing to persist sfci graph containing plaintext secret env value");
    }
  }
  return result;
}

export class JsonGraphStore implements GraphStorePort {
  load(path: string): DependencyGraph | undefined {
    if (!NodeFS.existsSync(path)) return undefined;
    const raw = NodeFS.readFileSync(path, "utf-8");
    const parsed: unknown = JSON.parse(raw);
    return validateDependencyGraph(parsed);
  }

  save(path: string, graph: DependencyGraph): void {
    const safeGraph = scrubSecretValues(validateDependencyGraph(graph));
    NodeFS.mkdirSync(NodePath.dirname(path), { recursive: true });
    NodeFS.writeFileSync(path, `${JSON.stringify(safeGraph, null, 2)}\n`, "utf-8");
  }
}
