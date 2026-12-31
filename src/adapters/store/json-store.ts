import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { isSecretEnvKey } from "../../domain/selector.ts";
import {
  type DependencyGraph,
  type FileHashes,
  type GraphMetadata,
  type GraphStorePort,
  type TestRecord,
  UNSKIPPABLE_REASONS,
  type UnskippableReason,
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
  const e2eMode = value["e2eMode"];
  if (scope !== undefined && typeof scope !== "string") {
    throw new Error("Invalid meta.scope: expected string");
  }
  if (arch !== undefined && typeof arch !== "string") {
    throw new Error("Invalid meta.arch: expected string");
  }
  if (e2eMode !== undefined && typeof e2eMode !== "boolean") {
    throw new Error("Invalid meta.e2eMode: expected boolean");
  }
  return {
    os,
    runtimeVersion,
    adapterVersion,
    ...(scope !== undefined ? { scope } : {}),
    ...(arch !== undefined ? { arch } : {}),
    ...(e2eMode !== undefined ? { e2eMode } : {}),
  };
}

function parseUnskippableReason(value: unknown, label: string): UnskippableReason | undefined {
  if (value === undefined) return undefined;
  if (typeof value === "string") {
    for (const allowed of UNSKIPPABLE_REASONS) {
      if (allowed === value) return allowed;
    }
  }
  throw new Error(`Invalid ${label}: unsupported unskippableReason`);
}

function parseStringOrInternedArray(
  value: unknown,
  stringTable: readonly string[] | undefined,
): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string") {
      out.push(item);
    } else if (
      stringTable !== undefined &&
      typeof item === "number" &&
      Number.isInteger(item) &&
      item >= 0 &&
      item < stringTable.length
    ) {
      const resolved = stringTable[item];
      if (resolved === undefined) return undefined;
      out.push(resolved);
    } else {
      return undefined;
    }
  }
  return out;
}

function parseTestRecords(
  value: unknown,
  stringTable: readonly string[] | undefined,
): TestRecord[] {
  if (!Array.isArray(value)) throw new Error("Invalid tests: expected array");
  const out: TestRecord[] = [];
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    if (!isRecord(item)) throw new Error(`Invalid tests[${i}]: expected object`);
    const id = item["id"];
    const file = item["file"];
    const name = item["name"];
    const durationMs = item["durationMs"];
    const modules = parseStringOrInternedArray(item["modules"], stringTable);
    const functions = parseStringOrInternedArray(item["functions"], stringTable);
    const assets = parseStringOrInternedArray(item["assets"], stringTable);
    const envKeys = parseStringOrInternedArray(item["envKeys"], stringTable);
    const dirReads = parseStringOrInternedArray(item["dirReads"], stringTable);
    const dbReads =
      item["dbReads"] !== undefined
        ? parseStringOrInternedArray(item["dbReads"], stringTable)
        : undefined;
    const dbWrites =
      item["dbWrites"] !== undefined
        ? parseStringOrInternedArray(item["dbWrites"], stringTable)
        : undefined;
    const mutates =
      item["mutates"] !== undefined
        ? parseStringOrInternedArray(item["mutates"], stringTable)
        : undefined;
    const unskippable = item["unskippable"];
    const unskippableReason = parseUnskippableReason(
      item["unskippableReason"],
      `tests[${i}].unskippableReason`,
    );
    if (
      typeof id !== "string" ||
      typeof file !== "string" ||
      typeof name !== "string" ||
      typeof durationMs !== "number" ||
      modules === undefined ||
      functions === undefined ||
      assets === undefined ||
      envKeys === undefined ||
      dirReads === undefined ||
      (item["dbReads"] !== undefined && dbReads === undefined) ||
      (item["dbWrites"] !== undefined && dbWrites === undefined) ||
      (item["mutates"] !== undefined && mutates === undefined) ||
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
      ...(dbReads !== undefined ? { dbReads } : {}),
      ...(dbWrites !== undefined ? { dbWrites } : {}),
      ...(mutates !== undefined ? { mutates } : {}),
      unskippable,
      ...(unskippableReason !== undefined ? { unskippableReason } : {}),
    });
  }
  return out;
}

/**
 * True when `ref` is `<hashed file>::<symbol>`. Rust symbols contain `::` themselves
 * (`src/lib.rs::Calc::add`), so any separator whose prefix is a hashed file is accepted.
 */
function isHashedFunctionRef(ref: string, fileHashes: Record<string, FileHashes>): boolean {
  for (let sep = ref.lastIndexOf("::"); sep > 0; sep = ref.lastIndexOf("::", sep - 1)) {
    if (sep + 2 < ref.length && Object.hasOwn(fileHashes, ref.slice(0, sep))) return true;
  }
  return false;
}

export function validateDependencyGraph(raw: unknown): DependencyGraph {
  if (!isRecord(raw)) throw new Error("Invalid sfci graph: expected JSON object");
  if (raw["version"] !== 3) {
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

  let stringTable: string[] | undefined;
  if (raw["stringTable"] !== undefined) {
    if (!isStringArray(raw["stringTable"])) {
      throw new Error("Invalid sfci graph: stringTable must be a string array");
    }
    stringTable = raw["stringTable"];
  }

  const meta = parseMetadata(raw["meta"]);
  const globalHashes = parseStringRecord(raw["globalHashes"], "globalHashes");
  const envSnapshot = parseEnvSnapshot(raw["envSnapshot"]);
  const dirHashes = parseStringRecord(raw["dirHashes"], "dirHashes");
  const fileHashes = parseFileHashesRecord(raw["fileHashes"]);
  const assetHashes = parseStringRecord(raw["assetHashes"], "assetHashes");
  const testFileHashes = parseStringRecord(raw["testFileHashes"], "testFileHashes");
  const tests = parseTestRecords(raw["tests"], stringTable);

  // Enforce cross-reference integrity so stripped or tampered graphs fail open
  for (const t of tests) {
    if (t.unskippable) continue;
    if (!Object.hasOwn(testFileHashes, t.file)) {
      throw new Error(`Graph integrity error: test file "${t.file}" missing from testFileHashes`);
    }
    for (const k of t.envKeys) {
      if (!Object.hasOwn(envSnapshot, k)) {
        throw new Error(`Graph integrity error: envKey "${k}" on ${t.id} missing from envSnapshot`);
      }
    }
    for (const a of t.assets) {
      if (!Object.hasOwn(assetHashes, a)) {
        throw new Error(`Graph integrity error: asset "${a}" on ${t.id} missing from assetHashes`);
      }
    }
    for (const d of t.dirReads) {
      if (!Object.hasOwn(dirHashes, d)) {
        throw new Error(`Graph integrity error: dirRead "${d}" on ${t.id} missing from dirHashes`);
      }
    }
    for (const m of t.modules) {
      if (!Object.hasOwn(fileHashes, m) && !Object.hasOwn(assetHashes, m)) {
        throw new Error(`Graph integrity error: module "${m}" on ${t.id} missing from fileHashes`);
      }
    }
    for (const fn of t.functions) {
      if (!isHashedFunctionRef(fn, fileHashes)) {
        throw new Error(
          `Graph integrity error: function "${fn}" on ${t.id} does not resolve to a file in fileHashes`,
        );
      }
    }
  }

  const rawObserved = raw["observedRepoPaths"];
  if (rawObserved !== undefined && !isStringArray(rawObserved)) {
    throw new Error("Invalid observedRepoPaths: expected string[]");
  }

  return {
    version: 3,
    language,
    baseCommit,
    hmacKeyFingerprint,
    meta,
    globalHashes,
    envSnapshot,
    dirHashes,
    fileHashes,
    assetHashes,
    testFileHashes,
    ...(rawObserved !== undefined ? { observedRepoPaths: rawObserved } : {}),
    tests,
  };
}

const URL_CRED_RE = /:\/\/[^/\s@"'\\]+:[^/\s@"'\\]+@/g;

function collectSecretNeedles(): Array<{ needle: string; envKey: string }> {
  const map = new Map<string, string>();
  for (const [k, v] of Object.entries(process.env)) {
    if (!v) continue;
    const isHmac = k === "SFCI_HMAC_KEY";
    if (!isHmac && !isSecretEnvKey(k)) continue;
    const minLen = isHmac ? 1 : 6;
    if (v.length < minLen) continue;

    const addVariants = (raw: string) => {
      const jsonEsc = JSON.stringify(raw).slice(1, -1);
      for (const cand of [raw, jsonEsc]) {
        if (cand.length >= minLen && !map.has(cand)) {
          map.set(cand, k);
        }
      }
    };

    addVariants(v);
    if (v.includes("\n") || v.includes("\r")) {
      for (const line of v.split(/\r?\n/)) {
        const stripped = line.trim();
        if (stripped.length >= 8) {
          addVariants(stripped);
        }
      }
    }
  }
  return [...map.entries()]
    .map(([needle, envKey]) => ({ needle, envKey }))
    .sort((a, b) => b.needle.length - a.needle.length);
}

function scrubSecretValues(graph: DependencyGraph): {
  graph: DependencyGraph;
  needles: Array<{ needle: string; envKey: string }>;
} {
  const needles = collectSecretNeedles();

  const redact = (text: string): { value: string; changed: boolean } => {
    let out = text;
    let changed = false;
    for (const { needle } of needles) {
      if (out.includes(needle)) {
        out = out.replaceAll(needle, `<redacted:${sha16(needle).slice(0, 8)}>`);
        changed = true;
      }
    }
    if (URL_CRED_RE.test(out)) {
      URL_CRED_RE.lastIndex = 0;
      out = out.replace(URL_CRED_RE, "://<redacted>@");
      changed = true;
    }
    URL_CRED_RE.lastIndex = 0;
    return { value: out, changed };
  };

  const redactArray = (
    items: string[] | undefined,
  ): { value: string[] | undefined; changed: boolean } => {
    if (items === undefined) return { value: undefined, changed: false };
    let changed = false;
    const out = items.map((item) => {
      const r = redact(item);
      if (r.changed) changed = true;
      return r.value;
    });
    return { value: out, changed };
  };

  const scrubbedTests = graph.tests.map((t) => {
    const rId = redact(t.id);
    const rName = redact(t.name);
    const rFile = redact(t.file);
    const rModules = redactArray(t.modules);
    const rFunctions = redactArray(t.functions);
    const rAssets = redactArray(t.assets);
    const rEnvKeys = redactArray(t.envKeys);
    const rDirReads = redactArray(t.dirReads);
    const rDbReads = redactArray(t.dbReads);
    const rDbWrites = redactArray(t.dbWrites);
    const rMutates = redactArray(t.mutates);
    const anyChanged =
      rId.changed ||
      rName.changed ||
      rFile.changed ||
      rModules.changed ||
      rFunctions.changed ||
      rAssets.changed ||
      rEnvKeys.changed ||
      rDirReads.changed ||
      rDbReads.changed ||
      rDbWrites.changed ||
      rMutates.changed;
    if (!anyChanged) return t;
    return {
      ...t,
      id: rId.value,
      name: rName.value,
      file: rFile.value,
      modules: rModules.value ?? t.modules,
      functions: rFunctions.value ?? t.functions,
      assets: rAssets.value ?? t.assets,
      envKeys: rEnvKeys.value ?? t.envKeys,
      dirReads: rDirReads.value ?? t.dirReads,
      ...(rDbReads.value !== undefined ? { dbReads: rDbReads.value } : {}),
      ...(rDbWrites.value !== undefined ? { dbWrites: rDbWrites.value } : {}),
      ...(rMutates.value !== undefined ? { mutates: rMutates.value } : {}),
      unskippable: true,
    };
  });

  const scrubbedGlobalHashes: Record<string, string> = {};
  for (const [gk, gv] of Object.entries(graph.globalHashes)) {
    scrubbedGlobalHashes[redact(gk).value] = redact(gv).value;
  }

  const scrubbedObserved = redactArray(graph.observedRepoPaths).value;

  const scrubbedMeta: GraphMetadata = {
    os: redact(graph.meta.os).value,
    runtimeVersion: redact(graph.meta.runtimeVersion).value,
    adapterVersion: redact(graph.meta.adapterVersion).value,
    ...(graph.meta.scope !== undefined ? { scope: redact(graph.meta.scope).value } : {}),
    ...(graph.meta.arch !== undefined ? { arch: redact(graph.meta.arch).value } : {}),
    ...(graph.meta.e2eMode !== undefined ? { e2eMode: graph.meta.e2eMode } : {}),
  };

  return {
    graph: {
      ...graph,
      meta: scrubbedMeta,
      globalHashes: scrubbedGlobalHashes,
      ...(scrubbedObserved !== undefined ? { observedRepoPaths: scrubbedObserved } : {}),
      tests: scrubbedTests,
    },
    needles,
  };
}

function findLeakedSecretInJson(
  serialized: string,
  needles: Array<{ needle: string; envKey: string }>,
): string | undefined {
  URL_CRED_RE.lastIndex = 0;
  if (URL_CRED_RE.test(serialized)) {
    URL_CRED_RE.lastIndex = 0;
    return "URL_CREDENTIALS";
  }
  for (const { needle, envKey } of needles) {
    if (serialized.includes(needle)) return envKey;
  }
  return undefined;
}

function encodeInternedGraph(graph: DependencyGraph): Record<string, unknown> {
  const stringTable: string[] = [];
  const indexMap = new Map<string, number>();
  const intern = (s: string): number => {
    const existing = indexMap.get(s);
    if (existing !== undefined) return existing;
    const idx = stringTable.length;
    stringTable.push(s);
    indexMap.set(s, idx);
    return idx;
  };
  const encodedTests = graph.tests.map((t) => ({
    id: t.id,
    file: t.file,
    name: t.name,
    durationMs: t.durationMs,
    modules: t.modules.map(intern),
    functions: t.functions.map(intern),
    assets: t.assets.map(intern),
    envKeys: t.envKeys.map(intern),
    dirReads: t.dirReads.map(intern),
    ...(t.dbReads !== undefined ? { dbReads: t.dbReads.map(intern) } : {}),
    ...(t.dbWrites !== undefined ? { dbWrites: t.dbWrites.map(intern) } : {}),
    ...(t.mutates !== undefined ? { mutates: t.mutates.map(intern) } : {}),
    unskippable: t.unskippable,
    ...(t.unskippableReason !== undefined ? { unskippableReason: t.unskippableReason } : {}),
  }));
  return {
    version: graph.version,
    language: graph.language,
    baseCommit: graph.baseCommit,
    hmacKeyFingerprint: graph.hmacKeyFingerprint,
    meta: graph.meta,
    globalHashes: graph.globalHashes,
    envSnapshot: graph.envSnapshot,
    dirHashes: graph.dirHashes,
    fileHashes: graph.fileHashes,
    assetHashes: graph.assetHashes,
    testFileHashes: graph.testFileHashes,
    ...(graph.observedRepoPaths !== undefined
      ? { observedRepoPaths: graph.observedRepoPaths }
      : {}),
    stringTable,
    tests: encodedTests,
  };
}

export class JsonGraphStore implements GraphStorePort {
  load(path: string): DependencyGraph | undefined {
    if (!NodeFS.existsSync(path)) return undefined;
    const raw = NodeFS.readFileSync(path, "utf-8");
    const parsed: unknown = JSON.parse(raw);
    return validateDependencyGraph(parsed);
  }

  save(path: string, graph: DependencyGraph): void {
    const validated = validateDependencyGraph(graph);
    const { graph: safeGraph, needles } = scrubSecretValues(validated);
    const payload = `${JSON.stringify(encodeInternedGraph(safeGraph))}\n`;
    const leakedKey = findLeakedSecretInJson(payload, needles);
    if (leakedKey !== undefined) {
      process.stderr.write(
        `sfci: warning: serialized graph matched secret-like env value (${leakedKey}); skipping cache save to prevent secret leakage.\n`,
      );
      NodeFS.rmSync(path, { force: true });
      return;
    }
    NodeFS.mkdirSync(NodePath.dirname(path), { recursive: true });
    NodeFS.writeFileSync(path, payload, "utf-8");
  }
}
