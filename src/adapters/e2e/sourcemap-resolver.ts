import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { OxcAstHasher } from "../ts/oxc-hasher.ts";

/** Sentinel function symbol for a file whose chunk membership is proven but whose executed ranges cannot be mapped. The selector fails open on unmapped symbols, so any full-AST change to such a file schedules the test. */
export const UNMAPPED_SYMBOL = "<unmapped>";

export interface ExecutedRange {
  /** UTF-16 code-unit offset into the generated bundle code. */
  startOffset: number;
  /** UTF-16 code-unit offset into the generated bundle code. */
  endOffset: number;
  /** V8 function name when known (for example `<instance_members_initializer>`). */
  functionName?: string | undefined;
}

export interface SourceMapResolution {
  /** Repo-relative source files proven to be in the bundle; every `sources[]` entry (or bound chunk input) appears here. */
  modules: string[];
  /** Executed symbol edges formatted as `<relPath>::<symbolName>`. */
  functions: string[];
  /** True when inputs cannot be proven; callers must fail open (`missing-sourcemap`). */
  missingSourcemap: boolean;
  diagnostics: string[];
}

export interface ResolveSourceMapRequest {
  bundleCode: string;
  bundlePath?: string | undefined;
  sourceMapText?: string | undefined;
  sourceMapPath?: string | undefined;
  executedRanges?: ExecutedRange[] | undefined;
  metafileText?: string | undefined;
  outputPath?: string | undefined;
  moduleGraphText?: string | undefined;
  servedUrl?: string | undefined;
  servedSha256?: string | undefined;
}

export interface SourceMapResolverPort {
  resolve(req: ResolveSourceMapRequest): SourceMapResolution;
}

interface MapSegment {
  genCol: number;
  sourceIdx?: number | undefined;
  origLine?: number | undefined;
  origCol?: number | undefined;
  nameIdx?: number | undefined;
}

export interface ParsedSourceMap {
  sources: string[];
  sourceRoot: string | undefined;
  names: string[];
  lines: MapSegment[][];
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Decode one base64-VLQ segment into signed integers. Throws on malformed input. */
export function decodeVlqValues(segment: string): number[] {
  const out: number[] = [];
  let shift = 0;
  let value = 0;
  let pending = false;
  for (const ch of segment) {
    const digit = B64.indexOf(ch);
    if (digit === -1) throw new Error(`invalid base64 VLQ character: ${ch}`);
    pending = true;
    const continuation = (digit & 32) !== 0;
    value += (digit & 31) * 2 ** shift;
    if (continuation) {
      shift += 5;
      continue;
    }
    const negative = value % 2 === 1;
    const magnitude = Math.floor(value / 2);
    out.push(negative ? -magnitude : magnitude);
    value = 0;
    shift = 0;
    pending = false;
  }
  if (pending) throw new Error("unterminated base64 VLQ value");
  return out;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Parse a source map v3 JSON document and decode its VLQ mappings. Throws on malformed input. */
export function parseSourceMapText(text: string): ParsedSourceMap {
  const parsed: unknown = JSON.parse(text);
  if (!isRecord(parsed)) throw new Error("source map is not a JSON object");
  const sourcesRaw = parsed["sources"];
  const mappingsRaw = parsed["mappings"];
  if (!Array.isArray(sourcesRaw) || !sourcesRaw.every((s) => typeof s === "string")) {
    throw new Error("source map sources must be a string array");
  }
  if (typeof mappingsRaw !== "string") throw new Error("source map mappings must be a string");
  const namesRaw = parsed["names"];
  const names: string[] =
    Array.isArray(namesRaw) && namesRaw.every((n) => typeof n === "string") ? [...namesRaw] : [];
  const sourceRootRaw = parsed["sourceRoot"];
  const sourceRoot =
    typeof sourceRootRaw === "string" && sourceRootRaw.length > 0 ? sourceRootRaw : undefined;
  const sources = [...sourcesRaw];

  const lines: MapSegment[][] = [];
  let sourceIdx = 0;
  let origLine = 0;
  let origCol = 0;
  let nameIdx = 0;
  for (const lineText of mappingsRaw.split(";")) {
    const segments: MapSegment[] = [];
    let genCol = 0;
    if (lineText.length > 0) {
      for (const segText of lineText.split(",")) {
        if (segText.length === 0) throw new Error("empty source map segment");
        const fields = decodeVlqValues(segText);
        genCol += fields[0] ?? 0;
        if (genCol < 0) throw new Error("negative generated column in source map");
        if (fields.length === 1) {
          segments.push({ genCol });
          continue;
        }
        if (fields.length !== 4 && fields.length !== 5) {
          throw new Error(`unsupported source map segment field count: ${fields.length}`);
        }
        sourceIdx += fields[1] ?? 0;
        origLine += fields[2] ?? 0;
        origCol += fields[3] ?? 0;
        if (sourceIdx < 0 || sourceIdx >= sources.length) {
          throw new Error("source map source index out of range");
        }
        if (origLine < 0 || origCol < 0)
          throw new Error("negative original position in source map");
        const seg: MapSegment = { genCol, sourceIdx, origLine, origCol };
        if (fields.length === 5) {
          nameIdx += fields[4] ?? 0;
          if (nameIdx < 0 || nameIdx >= names.length)
            throw new Error("source map name index out of range");
          seg.nameIdx = nameIdx;
        }
        segments.push(seg);
      }
    }
    lines.push(segments);
  }
  return { sources, sourceRoot, names, lines };
}

function computeLineStarts(code: string): number[] {
  const starts = [0];
  for (let i = 0; i < code.length; i++) {
    if (code.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function offsetToLineCol(
  lineStarts: readonly number[],
  codeLength: number,
  offset: number,
): { line: number; col: number } {
  const clamped = Math.max(0, Math.min(offset, codeLength));
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo < hi) {
    const mid = Math.floor((lo + hi + 1) / 2);
    if ((lineStarts[mid] ?? 0) <= clamped) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo, col: clamped - (lineStarts[lo] ?? 0) };
}

function lineColToOffset(
  lineStarts: readonly number[],
  code: string,
  line: number,
  col: number,
): number {
  if (line < 0) return 0;
  if (line >= lineStarts.length) return code.length;
  const start = lineStarts[line] ?? 0;
  const nextStart =
    line + 1 < lineStarts.length ? (lineStarts[line + 1] ?? code.length) : code.length;
  const lineEnd = Math.max(start, nextStart - 1);
  return Math.min(start + Math.max(0, col), lineEnd, code.length);
}

function findSegment(map: ParsedSourceMap, line: number, col: number): MapSegment | undefined {
  const segments = map.lines[line];
  if (segments === undefined || segments.length === 0) return undefined;
  let lo = 0;
  let hi = segments.length - 1;
  let candidate = -1;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const seg = segments[mid];
    if (seg === undefined) break;
    if (seg.genCol <= col) {
      candidate = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  for (let i = candidate; i >= 0; i--) {
    const seg = segments[i];
    if (seg !== undefined && seg.sourceIdx !== undefined) return seg;
  }
  return undefined;
}

/** Extract the last `sourceMappingURL` reference (line or block comment form). */
export function extractSourceMappingUrl(bundleCode: string): string | undefined {
  const patterns = [
    /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/g,
    /\/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*\//g,
  ];
  let best: { index: number; url: string } | undefined;
  for (const re of patterns) {
    for (const match of bundleCode.matchAll(re)) {
      const url = match[1];
      if (url !== undefined && (best === undefined || (match.index ?? 0) >= best.index)) {
        best = { index: match.index ?? 0, url };
      }
    }
  }
  return best?.url;
}

function decodeDataUriMap(url: string): string | undefined {
  const comma = url.indexOf(",");
  if (comma === -1) return undefined;
  const header = url.slice(0, comma);
  const data = url.slice(comma + 1);
  try {
    if (header.includes(";base64")) {
      return Buffer.from(data, "base64").toString("utf-8");
    }
    return decodeURIComponent(data);
  } catch {
    return undefined;
  }
}

function stripSchemeAuthority(path: string): string {
  const schemeEnd = path.indexOf("://");
  if (schemeEnd === -1) return path;
  const rest = path.slice(schemeEnd + 3);
  const slash = rest.indexOf("/");
  return slash === -1 ? rest : rest.slice(slash + 1);
}

function toPosixRelative(repoAbs: string, absPath: string): string {
  return NodePath.relative(repoAbs, absPath).replaceAll("\\", "/");
}

function isUsableRepoRel(rel: string): boolean {
  if (rel === "" || rel === "." || rel.startsWith("../") || rel === "..") return false;
  if (NodePath.isAbsolute(rel) || rel.startsWith("/")) return false;
  if (rel.split("/").includes("node_modules")) return false;
  return true;
}

function sha256Hex(text: string): string {
  return NodeCrypto.createHash("sha256").update(text, "utf-8").digest("hex");
}

export interface VlqSourceMapResolverOptions {
  hasher?: OxcAstHasher | undefined;
  readText?: ((relPath: string) => string | undefined) | undefined;
}

/**
 * Pure-TS source map resolver with zero heavy dependencies.
 *
 * Provenance order (first proven source wins):
 * 1. Source map from `sourceMapText`, an inline data URI, an external
 *    `sourceMappingURL` file, or `sourceMapPath`. Every repo file in
 *    `sources[]` becomes a module edge (inlined constants and unexecuted
 *    module init are never missed), and executed V8 UTF-16 ranges map through
 *    VLQ segments to original positions resolved by
 *    `OxcAstHasher.resolveSymbolAtRange`.
 * 2. esbuild metafile bound by exact output path and byte length.
 * 3. Vite dev moduleGraph bound by the SHA-256 of the served chunk for the
 *    exact requested URL.
 *
 * Unproven `manifest.json` shapes and dist-hash guesses are dropped. When
 * nothing is proven the result is `missingSourcemap: true` (fail open).
 */
export class VlqSourceMapResolver implements SourceMapResolverPort {
  private readonly repoAbs: string;
  private readonly hasher: OxcAstHasher;
  private readonly injectedReadText: ((relPath: string) => string | undefined) | undefined;
  private readonly originalCache = new Map<string, string | undefined>();

  constructor(repoRoot: string, options: VlqSourceMapResolverOptions = {}) {
    this.repoAbs = NodePath.resolve(repoRoot);
    this.hasher = options.hasher ?? new OxcAstHasher(this.repoAbs);
    this.injectedReadText = options.readText;
  }

  private readOriginal(relPath: string): string | undefined {
    const cached = this.originalCache.get(relPath);
    if (cached !== undefined || this.originalCache.has(relPath)) return cached;
    let text: string | undefined;
    if (this.injectedReadText !== undefined) {
      text = this.injectedReadText(relPath);
    } else {
      try {
        const abs = NodePath.join(this.repoAbs, relPath);
        const rel = toPosixRelative(this.repoAbs, abs);
        if (isUsableRepoRel(rel) && NodeFS.statSync(abs).isFile()) {
          text = NodeFS.readFileSync(abs, "utf-8");
        }
      } catch {
        text = undefined;
      }
    }
    this.originalCache.set(relPath, text);
    return text;
  }

  private normalizeSource(
    rawSource: string,
    sourceRoot: string | undefined,
    mapDirAbs: string,
  ): string | undefined {
    let s = rawSource.trim();
    const queryIdx = s.indexOf("?");
    if (queryIdx > 0) s = s.slice(0, queryIdx);
    if (s.includes("://")) s = stripSchemeAuthority(s);
    try {
      s = decodeURIComponent(s);
    } catch {
      // keep the raw form
    }
    if (sourceRoot !== undefined && s.length > 0 && !s.startsWith("/") && !s.startsWith(".")) {
      const root = stripSchemeAuthority(sourceRoot).replace(/\/+$/, "");
      if (root.length > 0 && !root.startsWith("..")) {
        s = `${root}/${s}`;
      }
    }
    if (s === "" || s.includes(" ")) return undefined;

    const candidates: string[] = [];
    const pushCandidate = (cand: string): void => {
      const posix = cand.replaceAll("\\", "/");
      if (!candidates.includes(posix)) candidates.push(posix);
    };
    if (NodePath.isAbsolute(s)) {
      pushCandidate(toPosixRelative(this.repoAbs, s));
    }
    pushCandidate(toPosixRelative(this.repoAbs, NodePath.resolve(mapDirAbs, s)));
    if (!NodePath.isAbsolute(s)) {
      pushCandidate(NodePath.posix.normalize(s));
    }

    const usable = candidates.filter((c) => isUsableRepoRel(c));
    if (usable.length === 0) return undefined;
    for (const cand of usable) {
      if (this.readOriginal(cand) !== undefined) return cand;
    }
    return usable[0];
  }

  private normalizeRepoRelInput(input: string): string | undefined {
    let s = input.trim();
    const queryIdx = s.indexOf("?");
    if (queryIdx > 0) s = s.slice(0, queryIdx);
    if (s.includes("://")) s = stripSchemeAuthority(s);
    while (s.startsWith("/")) s = s.slice(1);
    while (s.startsWith("./")) s = s.slice(2);
    if (s === "") return undefined;
    const normalized = NodePath.posix.normalize(s);
    return isUsableRepoRel(normalized) ? normalized : undefined;
  }

  private resolveOnDiskPath(pathValue: string): string {
    return NodePath.isAbsolute(pathValue) ? pathValue : NodePath.resolve(this.repoAbs, pathValue);
  }

  private loadSourceMapText(
    req: ResolveSourceMapRequest,
    diagnostics: string[],
  ): { text: string; mapDirAbs: string } | undefined {
    if (req.sourceMapText !== undefined) {
      const mapDirAbs =
        req.sourceMapPath !== undefined
          ? NodePath.dirname(this.resolveOnDiskPath(req.sourceMapPath))
          : this.repoAbs;
      return { text: req.sourceMapText, mapDirAbs };
    }
    if (req.sourceMapPath !== undefined) {
      const abs = this.resolveOnDiskPath(req.sourceMapPath);
      try {
        return { text: NodeFS.readFileSync(abs, "utf-8"), mapDirAbs: NodePath.dirname(abs) };
      } catch {
        diagnostics.push("source map file unreadable");
        return undefined;
      }
    }
    const url = extractSourceMappingUrl(req.bundleCode);
    if (url === undefined) return undefined;
    if (url.startsWith("data:")) {
      const text = decodeDataUriMap(url);
      if (text === undefined) {
        diagnostics.push("inline source map data URI could not be decoded");
        return undefined;
      }
      const bundleDirAbs =
        req.bundlePath !== undefined
          ? NodePath.dirname(this.resolveOnDiskPath(req.bundlePath))
          : this.repoAbs;
      return { text, mapDirAbs: bundleDirAbs };
    }
    const external = url.split("?")[0] ?? url;
    const bundleDirAbs =
      req.bundlePath !== undefined
        ? NodePath.dirname(this.resolveOnDiskPath(req.bundlePath))
        : this.repoAbs;
    const abs = NodePath.resolve(bundleDirAbs, external);
    try {
      return { text: NodeFS.readFileSync(abs, "utf-8"), mapDirAbs: NodePath.dirname(abs) };
    } catch {
      diagnostics.push("external source map file unreadable");
      return undefined;
    }
  }

  resolve(req: ResolveSourceMapRequest): SourceMapResolution {
    const diagnostics: string[] = [];
    const loaded = this.loadSourceMapText(req, diagnostics);
    if (loaded !== undefined) {
      try {
        const map = parseSourceMapText(loaded.text);
        return this.resolveWithMap(req, map, loaded.mapDirAbs, diagnostics);
      } catch (err) {
        diagnostics.push(
          `source map could not be decoded (${err instanceof Error ? err.message : "unknown error"})`,
        );
      }
    }

    if (req.metafileText !== undefined) {
      const viaMetafile = this.resolveWithMetafile(req, diagnostics);
      if (viaMetafile !== undefined) return viaMetafile;
    }
    if (req.moduleGraphText !== undefined) {
      const viaGraph = this.resolveWithModuleGraph(req, diagnostics);
      if (viaGraph !== undefined) return viaGraph;
    }

    diagnostics.push(
      "no proven source map: provide a .js.map or a byte-bound esbuild metafile/Vite moduleGraph",
    );
    return { modules: [], functions: [], missingSourcemap: true, diagnostics };
  }

  private resolveWithMap(
    req: ResolveSourceMapRequest,
    map: ParsedSourceMap,
    mapDirAbs: string,
    diagnostics: string[],
  ): SourceMapResolution {
    const sourceRels: Array<string | undefined> = map.sources.map((raw) =>
      this.normalizeSource(raw, map.sourceRoot, mapDirAbs),
    );
    const modules = sortUnique(sourceRels.filter((r): r is string => r !== undefined));
    const functions = new Set<string>();
    let missingSourcemap = false;

    const bundleStarts = computeLineStarts(req.bundleCode);
    const origStarts = new Map<string, number[]>();
    const startsFor = (rel: string, code: string): number[] => {
      let starts = origStarts.get(rel);
      if (starts === undefined) {
        starts = computeLineStarts(code);
        origStarts.set(rel, starts);
      }
      return starts;
    };

    for (const range of req.executedRanges ?? []) {
      const startPos = offsetToLineCol(bundleStarts, req.bundleCode.length, range.startOffset);
      const segStart = findSegment(map, startPos.line, startPos.col);
      if (segStart?.sourceIdx === undefined) {
        missingSourcemap = true;
        diagnostics.push("executed range has no source map segment");
        continue;
      }
      const rel = sourceRels[segStart.sourceIdx];
      if (rel === undefined) {
        missingSourcemap = true;
        diagnostics.push("executed range maps to a non-repository source");
        continue;
      }
      const origCode = this.readOriginal(rel);
      if (origCode === undefined) {
        functions.add(`${rel}::${UNMAPPED_SYMBOL}`);
        diagnostics.push(`${rel}: original source unreadable; failing open per file`);
        continue;
      }
      const starts = startsFor(rel, origCode);
      const origStart = lineColToOffset(
        starts,
        origCode,
        segStart.origLine ?? 0,
        segStart.origCol ?? 0,
      );

      let origEnd = origStart + 1;
      const endPos = offsetToLineCol(bundleStarts, req.bundleCode.length, range.endOffset);
      const segEnd = findSegment(map, endPos.line, endPos.col);
      if (
        segEnd?.sourceIdx !== undefined &&
        segEnd.sourceIdx === segStart.sourceIdx &&
        segEnd.origLine !== undefined &&
        segEnd.origCol !== undefined
      ) {
        origEnd = lineColToOffset(starts, origCode, segEnd.origLine, segEnd.origCol);
      }
      const clampedEnd = Math.max(origStart, Math.min(origEnd, origCode.length));
      const effectiveEnd =
        clampedEnd > origStart ? clampedEnd : Math.min(origStart + 1, origCode.length);
      const symbol = this.hasher.resolveSymbolAtRange(
        origCode,
        origStart,
        effectiveEnd,
        rel,
        range.functionName,
      );
      if (symbol !== "<module>") {
        functions.add(`${rel}::${symbol}`);
      }
    }

    return {
      modules,
      functions: [...functions].sort(),
      missingSourcemap,
      diagnostics,
    };
  }

  private resolveWithMetafile(
    req: ResolveSourceMapRequest,
    diagnostics: string[],
  ): SourceMapResolution | undefined {
    let parsed: unknown;
    try {
      parsed = JSON.parse(req.metafileText ?? "");
    } catch {
      diagnostics.push("esbuild metafile is not valid JSON");
      return undefined;
    }
    if (!isRecord(parsed) || !isRecord(parsed["outputs"])) {
      diagnostics.push("esbuild metafile has no outputs; inputs unproven");
      return undefined;
    }
    const outputs = parsed["outputs"];
    const bundleBytes = Buffer.byteLength(req.bundleCode, "utf-8");
    const wantedName =
      req.outputPath !== undefined
        ? req.outputPath
        : req.bundlePath !== undefined
          ? NodePath.posix.basename(req.bundlePath.replaceAll("\\", "/"))
          : undefined;

    type OutputEntry = { key: string; bytes: number; inputs: string[] };
    const entries: OutputEntry[] = [];
    for (const [key, value] of Object.entries(outputs)) {
      if (!isRecord(value)) continue;
      const bytes = value["bytes"];
      const inputsRaw = value["inputs"];
      const inputs = isRecord(inputsRaw) ? Object.keys(inputsRaw) : [];
      entries.push({ key, bytes: typeof bytes === "number" ? bytes : -1, inputs });
    }

    let bound: OutputEntry | undefined;
    if (req.outputPath !== undefined) {
      bound = entries.find((e) => e.key === req.outputPath && e.bytes === bundleBytes);
    } else if (wantedName !== undefined) {
      bound = entries.find(
        (e) =>
          NodePath.posix.basename(e.key.replaceAll("\\", "/")) === wantedName &&
          e.bytes === bundleBytes,
      );
    } else {
      const byBytes = entries.filter((e) => e.bytes === bundleBytes);
      if (byBytes.length === 1) bound = byBytes[0];
    }
    if (bound === undefined) {
      diagnostics.push("esbuild metafile does not bind to the served chunk bytes");
      return undefined;
    }

    const modules: string[] = [];
    for (const input of bound.inputs) {
      const rel =
        this.normalizeRepoRelInput(input) ?? this.normalizeSource(input, undefined, this.repoAbs);
      if (rel !== undefined && !modules.includes(rel)) modules.push(rel);
    }
    modules.sort();
    return {
      modules,
      functions: modules.map((rel) => `${rel}::${UNMAPPED_SYMBOL}`),
      missingSourcemap: false,
      diagnostics,
    };
  }

  private resolveWithModuleGraph(
    req: ResolveSourceMapRequest,
    diagnostics: string[],
  ): SourceMapResolution | undefined {
    if (req.servedUrl === undefined) {
      diagnostics.push("Vite moduleGraph binding requires the served URL");
      return undefined;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(req.moduleGraphText ?? "");
    } catch {
      diagnostics.push("Vite moduleGraph is not valid JSON");
      return undefined;
    }
    interface GraphEntry {
      servedSha256: string | undefined;
      imports: string[];
    }
    const readEntry = (value: unknown): GraphEntry | undefined => {
      if (!isRecord(value)) return undefined;
      const sha = value["servedSha256"];
      const importsRaw = value["imports"];
      return {
        servedSha256: typeof sha === "string" ? sha : undefined,
        imports:
          Array.isArray(importsRaw) && importsRaw.every((i) => typeof i === "string")
            ? [...importsRaw]
            : [],
      };
    };
    let entry: GraphEntry | undefined;
    if (isRecord(parsed) && Array.isArray(parsed["modules"])) {
      for (const item of parsed["modules"]) {
        if (isRecord(item) && item["url"] === req.servedUrl) {
          entry = readEntry(item);
          break;
        }
      }
    } else if (isRecord(parsed)) {
      entry = readEntry(parsed[req.servedUrl]);
    }
    const bundleHash = sha256Hex(req.bundleCode);
    if (
      entry === undefined ||
      entry.servedSha256 !== bundleHash ||
      (req.servedSha256 !== undefined && req.servedSha256 !== bundleHash)
    ) {
      diagnostics.push("Vite moduleGraph does not bind to the served chunk hash");
      return undefined;
    }

    const modules: string[] = [];
    for (const input of entry.imports) {
      const rel =
        this.normalizeRepoRelInput(input) ?? this.normalizeSource(input, undefined, this.repoAbs);
      if (rel !== undefined && !modules.includes(rel)) modules.push(rel);
    }
    modules.sort();
    return {
      modules,
      functions: modules.map((rel) => `${rel}::${UNMAPPED_SYMBOL}`),
      missingSourcemap: false,
      diagnostics,
    };
  }
}

function sortUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort();
}

export type FakeSourceMapResolverInput =
  | SourceMapResolution
  | ReadonlyMap<string, SourceMapResolution>
  | ((req: ResolveSourceMapRequest) => SourceMapResolution);

/**
 * In-memory fake: returns a canned resolution (single value, per-bundle map,
 * or handler) as a deep copy and records every request for assertions.
 * An unconfigured bundle fails open with `missingSourcemap: true`.
 */
export class FakeSourceMapResolver implements SourceMapResolverPort {
  readonly calls: ResolveSourceMapRequest[] = [];
  private readonly single: SourceMapResolution | undefined;
  private readonly byBundle: ReadonlyMap<string, SourceMapResolution> | undefined;
  private readonly handler: ((req: ResolveSourceMapRequest) => SourceMapResolution) | undefined;

  constructor(canned?: FakeSourceMapResolverInput) {
    if (typeof canned === "function") {
      this.handler = canned;
      this.single = undefined;
      this.byBundle = undefined;
    } else if (canned instanceof Map) {
      this.handler = undefined;
      this.single = undefined;
      this.byBundle = canned;
    } else if (canned !== undefined && "missingSourcemap" in canned) {
      this.handler = undefined;
      this.single = canned;
      this.byBundle = undefined;
    } else {
      this.handler = undefined;
      this.single = undefined;
      this.byBundle = undefined;
    }
  }

  resolve(req: ResolveSourceMapRequest): SourceMapResolution {
    this.calls.push(req);
    let result: SourceMapResolution | undefined;
    if (this.handler !== undefined) {
      result = this.handler(req);
    } else if (this.byBundle !== undefined) {
      result = this.byBundle.get(req.bundlePath ?? "");
    } else {
      result = this.single;
    }
    if (result === undefined) {
      return {
        modules: [],
        functions: [],
        missingSourcemap: true,
        diagnostics: ["fake resolver has no canned resolution for this bundle"],
      };
    }
    return {
      modules: [...result.modules],
      functions: [...result.functions],
      missingSourcemap: result.missingSourcemap,
      diagnostics: [...result.diagnostics],
    };
  }
}
