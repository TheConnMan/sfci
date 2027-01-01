import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeModule from "node:module";
import * as NodePath from "node:path";
import { parseSync } from "oxc-parser";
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
  /** True when this sub-range starts right after a subtracted narrower/count=0 range; never walk backwards across the boundary into that excluded range. */
  skipGoverningSegment?: boolean | undefined;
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
  lineSorted?: boolean[] | undefined;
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
  const lineSorted: boolean[] = [];
  let sourceIdx = 0;
  let origLine = 0;
  let origCol = 0;
  let nameIdx = 0;
  for (const lineText of mappingsRaw.split(";")) {
    const segments: MapSegment[] = [];
    let genCol = 0;
    let prevGenCol = -1;
    let isSorted = true;
    if (lineText.length > 0) {
      for (const segText of lineText.split(",")) {
        if (segText.length === 0) throw new Error("empty source map segment");
        const fields = decodeVlqValues(segText);
        genCol += fields[0] ?? 0;
        if (genCol < 0) throw new Error("negative generated column in source map");
        if (genCol < prevGenCol) isSorted = false;
        prevGenCol = genCol;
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
    lineSorted.push(isSorted);
  }
  return { sources, sourceRoot, names, lines, lineSorted };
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

interface LineCol {
  line: number;
  col: number;
}

function comparePos(a: LineCol, b: LineCol): number {
  if (a.line !== b.line) return a.line - b.line;
  return a.col - b.col;
}

function lowerBoundSegment(
  segments: readonly MapSegment[],
  col: number,
  strictGreater: boolean,
): number {
  let lo = 0;
  let hi = segments.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const seg = segments[mid];
    if (seg === undefined) break;
    if (strictGreater ? seg.genCol <= col : seg.genCol < col) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

/**
 * All segments governing an executed range: the segment active at the range
 * start plus every segment starting strictly inside `(start, end)`. The end
 * offset is exclusive, so a segment starting exactly at `end` belongs to the
 * next function and is not attributed to this range.
 */
function segmentsInRange(
  map: ParsedSourceMap,
  start: LineCol,
  end: LineCol,
  skipGoverning = false,
): MapSegment[] {
  const out: MapSegment[] = [];
  const seen = new Set<MapSegment>();
  if (!skipGoverning) {
    const governing = findSegment(map, start.line, start.col);
    if (governing !== undefined) {
      out.push(governing);
      seen.add(governing);
    }
  }
  const lastLine = Math.min(end.line, map.lines.length - 1);
  for (let line = start.line; line <= lastLine; line++) {
    const segs = map.lines[line];
    if (segs === undefined || segs.length === 0) continue;
    const isSorted = map.lineSorted?.[line] !== false;
    if (isSorted) {
      const startIdx = line === start.line ? lowerBoundSegment(segs, start.col, !skipGoverning) : 0;
      const isEndLine = line === end.line;
      for (let i = startIdx; i < segs.length; i++) {
        const seg = segs[i];
        if (seg === undefined) break;
        if (isEndLine && seg.genCol >= end.col) break;
        if (!seen.has(seg)) {
          seen.add(seg);
          out.push(seg);
        }
      }
    } else {
      for (const seg of segs) {
        const pos: LineCol = { line, col: seg.genCol };
        const afterStart = skipGoverning ? comparePos(pos, start) >= 0 : comparePos(pos, start) > 0;
        if (afterStart && comparePos(pos, end) < 0 && !seen.has(seg)) {
          seen.add(seg);
          out.push(seg);
        }
      }
    }
  }
  return out;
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

function hasNodeModulesSegment(path: string): boolean {
  return path.replaceAll("\\", "/").split("/").includes("node_modules");
}

function isInsideRepoRel(rel: string): boolean {
  if (rel === "" || rel === "." || rel.startsWith("../") || rel === "..") return false;
  if (NodePath.isAbsolute(rel) || rel.startsWith("/")) return false;
  return true;
}

function isUsableRepoRel(rel: string): boolean {
  return isInsideRepoRel(rel) && !hasNodeModulesSegment(rel);
}

type SourceClassification =
  { kind: "repo"; rel: string } | { kind: "external" } | { kind: "unprovable" };

function sha256Hex(text: string): string {
  return NodeCrypto.createHash("sha256").update(text, "utf-8").digest("hex");
}

const SKIP_AST_KEYS = new Set([
  "start",
  "end",
  "span",
  "loc",
  "range",
  "trailingComments",
  "leadingComments",
  "comments",
]);

const STATIC_EXT_PROBES = [
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".json",
  ".css",
];

const INDEX_EXT_PROBES = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];

const SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:/;
const WIN_DRIVE_RE = /^[A-Za-z]:[\\/]/;

function isExternalScheme(spec: string): boolean {
  return SCHEME_RE.test(spec) && !WIN_DRIVE_RE.test(spec);
}

function readStaticStringNode(node: unknown): string | undefined {
  if (!isRecord(node)) return undefined;
  if (node["type"] === "Literal" && typeof node["value"] === "string") {
    return node["value"];
  }
  if (
    node["type"] === "TemplateLiteral" &&
    Array.isArray(node["expressions"]) &&
    node["expressions"].length === 0 &&
    Array.isArray(node["quasis"]) &&
    node["quasis"].length === 1
  ) {
    const q0 = node["quasis"][0];
    if (isRecord(q0) && isRecord(q0["value"])) {
      const cooked = q0["value"]["cooked"];
      if (typeof cooked === "string") return cooked;
      const raw = q0["value"]["raw"];
      if (typeof raw === "string") return raw;
    }
  }
  return undefined;
}

/**
 * Extract all static runtime import specifiers from a JS/TS file using Oxc AST parsing:
 * ESM `import ... from`, `export ... from`, dynamic `import("...")`, and CJS `require("...")`.
 * Skips pure TypeScript type-only imports/exports (`import type`, `export type`).
 * Flags non-static dynamic `import(expr)` / `require(expr)` and `import.meta.glob(...)`
 * via `hasDynamicImport: true` so callers fail open instead of silently dropping imports.
 */
export function extractJsTsStaticImports(
  relPath: string,
  code: string,
): { imports: string[]; parseError: boolean; hasDynamicImport: boolean } {
  let parsed = parseSync(relPath, code);
  if (parsed.errors && parsed.errors.length > 0 && !/\.[cm]?tsx?$/i.test(relPath)) {
    parsed = parseSync("module.tsx", code);
  }
  if (parsed.errors && parsed.errors.length > 0) {
    return { imports: [], parseError: true, hasDynamicImport: false };
  }
  const imports: string[] = [];
  const seen = new Set<string>();
  let hasDynamicImport = false;
  const add = (spec: string | undefined): void => {
    if (spec !== undefined && spec.length > 0 && !seen.has(spec)) {
      seen.add(spec);
      imports.push(spec);
    }
  };

  const walk = (node: unknown): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (!isRecord(node)) return;
    const t = node["type"];
    if (t === "ImportDeclaration") {
      if (node["importKind"] !== "type") {
        add(readStaticStringNode(node["source"]));
      }
      return;
    }
    if (t === "ExportNamedDeclaration" || t === "ExportAllDeclaration") {
      if (
        node["exportKind"] !== "type" &&
        node["source"] !== null &&
        node["source"] !== undefined
      ) {
        add(readStaticStringNode(node["source"]));
      }
      if (t === "ExportAllDeclaration") return;
    } else if (t === "ImportExpression") {
      const staticSpec = readStaticStringNode(node["source"]);
      if (staticSpec !== undefined) add(staticSpec);
      else hasDynamicImport = true;
    } else if (t === "CallExpression") {
      const callee = node["callee"];
      if (
        isRecord(callee) &&
        callee["type"] === "Identifier" &&
        callee["name"] === "require" &&
        Array.isArray(node["arguments"]) &&
        node["arguments"].length > 0
      ) {
        const staticSpec = readStaticStringNode(node["arguments"][0]);
        if (staticSpec !== undefined) add(staticSpec);
        else hasDynamicImport = true;
      } else if (isRecord(callee) && callee["type"] === "MemberExpression") {
        const obj = callee["object"];
        const prop = callee["property"];
        const propName =
          callee["computed"] === true
            ? readStaticStringNode(prop)
            : isRecord(prop) && prop["type"] === "Identifier" && typeof prop["name"] === "string"
              ? prop["name"]
              : undefined;
        if (
          isRecord(obj) &&
          obj["type"] === "MetaProperty" &&
          (propName === "glob" || propName === "globEager")
        ) {
          hasDynamicImport = true;
        }
      }
    }
    for (const [k, v] of Object.entries(node)) {
      if (SKIP_AST_KEYS.has(k)) continue;
      if (v && typeof v === "object") walk(v);
    }
  };

  walk(parsed.program);
  return { imports, parseError: false, hasDynamicImport };
}

function stripCssComments(css: string, stripLineComments = false): string {
  let out = "";
  let inStr: string | undefined;
  for (let i = 0; i < css.length; i++) {
    const ch = css[i] ?? "";
    const next = css[i + 1];
    if (inStr !== undefined) {
      out += ch;
      if (ch === "\\" && next !== undefined) {
        out += next;
        i += 1;
      } else if (ch === inStr) {
        inStr = undefined;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = ch;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < css.length && !(css[i] === "*" && css[i + 1] === "/")) i += 1;
      i += 1;
      out += " ";
      continue;
    }
    if (stripLineComments && ch === "/" && next === "/" && (i === 0 || css[i - 1] !== ":")) {
      while (i < css.length && css[i] !== "\n") i += 1;
      out += "\n";
      continue;
    }
    out += ch;
  }
  return out;
}

/**
 * Extract local stylesheet dependencies from CSS / SCSS / SASS:
 * - `@import"..."` / `@import "..."` / `@import url(...)` (no required whitespace)
 * - `url(...)` local asset URLs (ignoring `data:`, `http(s):`, `//`, and `#` fragments)
 * - CSS Modules `composes: ... from "..."`
 * - SCSS / SASS `@use "..."` and `@forward "..."`
 */
export function extractCssImports(cssText: string, isSass = false): string[] {
  const cleaned = stripCssComments(cssText, isSass);
  const out: string[] = [];
  const seen = new Set<string>();
  const addTarget = (rawVal: string | undefined): void => {
    const raw = (rawVal ?? "").trim();
    if (!raw || raw.startsWith("//") || raw.startsWith("#") || isExternalScheme(raw)) return;
    if (!seen.has(raw)) {
      seen.add(raw);
      out.push(raw);
    }
  };

  // 1. @import (with or without whitespace before quote/url)
  const importRe =
    /@import(?![A-Za-z0-9_-])\s*(?:url\(\s*(?:"([^"]+)"|'([^']+)'|([^)\s'"]+))\s*\)|"([^"]+)"|'([^']+)')/gi;
  for (const m of cleaned.matchAll(importRe)) {
    addTarget(m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5]);
  }

  // 2. Local url(...) asset references
  const urlRe = /(?<![A-Za-z0-9_-])url\(\s*(?:"([^"]+)"|'([^']+)'|([^)\s'"]+))\s*\)/gi;
  for (const m of cleaned.matchAll(urlRe)) {
    addTarget(m[1] ?? m[2] ?? m[3]);
  }

  // 3. CSS Modules composes: ... from "..."
  const composesRuleRe = /\bcomposes\s*:[^;{}]+/gi;
  const fromRe = /\bfrom\s+(?:"([^"]+)"|'([^']+)')/gi;
  for (const ruleMatch of cleaned.matchAll(composesRuleRe)) {
    for (const fm of ruleMatch[0].matchAll(fromRe)) {
      addTarget(fm[1] ?? fm[2]);
    }
  }

  // 4. SCSS / SASS @use and @forward
  const sassRe = /@(?:use|forward)(?![A-Za-z0-9_-])\s*(?:"([^"]+)"|'([^']+)')/gi;
  for (const m of cleaned.matchAll(sassRe)) {
    addTarget(m[1] ?? m[2]);
  }

  return out;
}

function stripJsonComments(text: string): string {
  let out = "";
  let inStr = false;
  let quote = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? "";
    const next = text[i + 1];
    if (inStr) {
      out += ch;
      if (ch === "\\" && next !== undefined) {
        out += next;
        i += 1;
      } else if (ch === quote) {
        inStr = false;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = true;
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n") i += 1;
      out += "\n";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i += 1;
      i += 1;
      continue;
    }
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, "$1");
}

interface TsConfigPathTarget {
  target: string;
  baseDirAbs: string;
}

interface TsConfigPathRule {
  pattern: string;
  targets: TsConfigPathTarget[];
}

interface ResolvedTsConfigPaths {
  configDirAbs: string;
  baseUrlAbsList: string[];
  rules: TsConfigPathRule[];
}

function resolveTsConfigReferenceFile(fromFileAbs: string, refPath: string): string | undefined {
  const dir = NodePath.dirname(fromFileAbs);
  const base = NodePath.resolve(dir, refPath);
  try {
    if (NodeFS.existsSync(base)) {
      const st = NodeFS.statSync(base);
      if (st.isFile()) return base;
      if (st.isDirectory()) {
        const nested = NodePath.join(base, "tsconfig.json");
        if (NodeFS.existsSync(nested) && NodeFS.statSync(nested).isFile()) return nested;
      }
    }
    if (NodeFS.existsSync(`${base}.json`) && NodeFS.statSync(`${base}.json`).isFile()) {
      return `${base}.json`;
    }
  } catch {
    // ignore
  }
  return undefined;
}

function resolveTsConfigExtendsFile(fromFileAbs: string, ext: string): string | undefined {
  const dir = NodePath.dirname(fromFileAbs);
  if (ext.startsWith(".") || NodePath.isAbsolute(ext)) {
    const base = NodePath.resolve(dir, ext);
    if (NodeFS.existsSync(base) && NodeFS.statSync(base).isFile()) return base;
    if (NodeFS.existsSync(`${base}.json`) && NodeFS.statSync(`${base}.json`).isFile()) {
      return `${base}.json`;
    }
    const nested = NodePath.join(base, "tsconfig.json");
    if (NodeFS.existsSync(nested) && NodeFS.statSync(nested).isFile()) return nested;
    return undefined;
  }
  let cur = dir;
  while (true) {
    const nm = NodePath.join(cur, "node_modules", ext);
    if (NodeFS.existsSync(nm) && NodeFS.statSync(nm).isFile()) return nm;
    if (NodeFS.existsSync(`${nm}.json`) && NodeFS.statSync(`${nm}.json`).isFile()) {
      return `${nm}.json`;
    }
    const pkgCfg = NodePath.join(nm, "tsconfig.json");
    if (NodeFS.existsSync(pkgCfg) && NodeFS.statSync(pkgCfg).isFile()) return pkgCfg;
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return undefined;
}

function mergeTsConfigRule(
  dest: Map<string, TsConfigPathRule>,
  rule: TsConfigPathRule,
  overrideExisting: boolean,
): void {
  const existing = dest.get(rule.pattern);
  if (!existing || overrideExisting) {
    dest.set(rule.pattern, { pattern: rule.pattern, targets: [...rule.targets] });
    return;
  }
  for (const t of rule.targets) {
    if (!existing.targets.some((e) => e.target === t.target && e.baseDirAbs === t.baseDirAbs)) {
      existing.targets.push(t);
    }
  }
}

function loadTsConfigPathsChain(
  fileAbs: string,
  seen: Set<string>,
): {
  baseUrlAbs: string | undefined;
  extraBaseUrls: string[];
  rulesByPattern: Map<string, TsConfigPathRule>;
} {
  const abs = NodePath.resolve(fileAbs);
  const rulesByPattern = new Map<string, TsConfigPathRule>();
  const extraBaseUrls: string[] = [];
  if (seen.has(abs) || !NodeFS.existsSync(abs)) {
    return { baseUrlAbs: undefined, extraBaseUrls, rulesByPattern };
  }
  seen.add(abs);
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripJsonComments(NodeFS.readFileSync(abs, "utf-8")));
  } catch {
    return { baseUrlAbs: undefined, extraBaseUrls, rulesByPattern };
  }
  if (!isRecord(parsed)) return { baseUrlAbs: undefined, extraBaseUrls, rulesByPattern };

  const dirAbs = NodePath.dirname(abs);
  let inheritedBaseUrl: string | undefined;
  const rawExt = parsed["extends"];
  const extList =
    typeof rawExt === "string"
      ? [rawExt]
      : Array.isArray(rawExt)
        ? rawExt.filter((e): e is string => typeof e === "string")
        : [];
  for (const ext of extList) {
    const parentFile = resolveTsConfigExtendsFile(abs, ext);
    if (!parentFile) continue;
    const parent = loadTsConfigPathsChain(parentFile, seen);
    if (parent.baseUrlAbs !== undefined) inheritedBaseUrl = parent.baseUrlAbs;
    for (const u of parent.extraBaseUrls) {
      if (!extraBaseUrls.includes(u)) extraBaseUrls.push(u);
    }
    for (const rule of parent.rulesByPattern.values()) {
      mergeTsConfigRule(rulesByPattern, rule, true);
    }
  }

  // Load TypeScript project `references` (e.g. `tsconfig.app.json`, `tsconfig.node.json`)
  const rawRefs = parsed["references"];
  if (Array.isArray(rawRefs)) {
    for (const refItem of rawRefs) {
      if (!isRecord(refItem) || typeof refItem["path"] !== "string" || !refItem["path"]) continue;
      const refFile = resolveTsConfigReferenceFile(abs, refItem["path"]);
      if (!refFile) continue;
      const child = loadTsConfigPathsChain(refFile, seen);
      if (child.baseUrlAbs && !extraBaseUrls.includes(child.baseUrlAbs)) {
        extraBaseUrls.push(child.baseUrlAbs);
      }
      for (const u of child.extraBaseUrls) {
        if (!extraBaseUrls.includes(u)) extraBaseUrls.push(u);
      }
      for (const rule of child.rulesByPattern.values()) {
        mergeTsConfigRule(rulesByPattern, rule, false);
      }
    }
  }

  const configDirPlaceholder = `${"$"}{configDir}`;
  const co = isRecord(parsed["compilerOptions"]) ? parsed["compilerOptions"] : undefined;
  let baseUrlAbs = inheritedBaseUrl;
  if (co && typeof co["baseUrl"] === "string" && co["baseUrl"].length > 0) {
    const expanded = co["baseUrl"].replaceAll(configDirPlaceholder, dirAbs);
    baseUrlAbs = NodePath.resolve(dirAbs, expanded);
  }
  if (co && isRecord(co["paths"])) {
    const ruleBase = baseUrlAbs ?? dirAbs;
    for (const [pattern, rawTargets] of Object.entries(co["paths"])) {
      if (!Array.isArray(rawTargets)) continue;
      const targets = rawTargets
        .filter((t): t is string => typeof t === "string" && t.length > 0)
        .map((t) => ({
          target: t.replaceAll(configDirPlaceholder, dirAbs),
          baseDirAbs: ruleBase,
        }));
      if (targets.length > 0) {
        mergeTsConfigRule(rulesByPattern, { pattern, targets }, true);
      }
    }
  }
  return { baseUrlAbs, extraBaseUrls, rulesByPattern };
}

function matchTsConfigPathRules(
  spec: string,
  rules: readonly TsConfigPathRule[],
): { matched: boolean; candidateAbsBases: string[] } {
  let bestRule: TsConfigPathRule | undefined;
  let bestStar = "";
  let bestPrefixLen = -1;
  let exactMatch = false;

  for (const rule of rules) {
    const starIdx = rule.pattern.indexOf("*");
    if (starIdx === -1) {
      if (rule.pattern === spec) {
        bestRule = rule;
        bestStar = "";
        exactMatch = true;
        break;
      }
      continue;
    }
    const prefix = rule.pattern.slice(0, starIdx);
    const suffix = rule.pattern.slice(starIdx + 1);
    if (
      spec.length >= prefix.length + suffix.length &&
      spec.startsWith(prefix) &&
      spec.endsWith(suffix)
    ) {
      if (!exactMatch && prefix.length > bestPrefixLen) {
        bestRule = rule;
        bestStar = spec.slice(prefix.length, spec.length - suffix.length);
        bestPrefixLen = prefix.length;
      }
    }
  }

  if (!bestRule) return { matched: false, candidateAbsBases: [] };
  const bases: string[] = [];
  for (const t of bestRule.targets) {
    const replaced = t.target.includes("*") ? t.target.replace("*", bestStar) : t.target;
    const abs = NodePath.resolve(t.baseDirAbs, replaced);
    if (!bases.includes(abs)) bases.push(abs);
  }
  return { matched: true, candidateAbsBases: bases };
}

function collectPackageConditionTargets(val: unknown, out: string[], skipTypes = false): void {
  if (typeof val === "string") {
    if (val.length > 0 && (!skipTypes || !/\.d\.[cm]?ts$/i.test(val)) && !out.includes(val)) {
      out.push(val);
    }
    return;
  }
  if (Array.isArray(val)) {
    for (const item of val) collectPackageConditionTargets(item, out, skipTypes);
    return;
  }
  if (isRecord(val)) {
    const priority = ["import", "browser", "module", "default", "node", "require"];
    for (const k of priority) {
      if (k in val) collectPackageConditionTargets(val[k], out, skipTypes);
    }
    for (const [k, v] of Object.entries(val)) {
      if ((skipTypes && k === "types") || priority.includes(k)) continue;
      collectPackageConditionTargets(v, out, skipTypes);
    }
  }
}

function matchPackageSubpathPattern(
  map: Record<string, unknown>,
  keyPrefix: string,
  target: string,
): { key: string; star: string } | undefined {
  let bestKey: string | undefined;
  let bestStar = "";
  let bestPrefixLen = -1;
  let exact = false;
  for (const key of Object.keys(map)) {
    if (!key.startsWith(keyPrefix)) continue;
    const starIdx = key.indexOf("*");
    if (starIdx === -1) {
      if (key === target) {
        bestKey = key;
        bestStar = "";
        exact = true;
        break;
      }
    } else {
      const prefix = key.slice(0, starIdx);
      const suffix = key.slice(starIdx + 1);
      if (
        target.length >= prefix.length + suffix.length &&
        target.startsWith(prefix) &&
        target.endsWith(suffix)
      ) {
        if (!exact && prefix.length > bestPrefixLen) {
          bestKey = key;
          bestStar = target.slice(prefix.length, target.length - suffix.length);
          bestPrefixLen = prefix.length;
        }
      }
    }
  }
  return bestKey === undefined ? undefined : { key: bestKey, star: bestStar };
}

function matchPackageExportSubpath(
  exportsField: unknown,
  subpath: string,
): { matched: boolean; targets: string[] } {
  if (typeof exportsField === "string" || Array.isArray(exportsField)) {
    if (subpath !== ".") return { matched: false, targets: [] };
    const targets: string[] = [];
    collectPackageConditionTargets(exportsField, targets, true);
    return { matched: true, targets };
  }
  if (!isRecord(exportsField)) return { matched: false, targets: [] };
  const isSubpathMap = Object.keys(exportsField).some((k) => k.startsWith("."));
  if (!isSubpathMap) {
    if (subpath !== ".") return { matched: false, targets: [] };
    const targets: string[] = [];
    collectPackageConditionTargets(exportsField, targets, true);
    return { matched: true, targets };
  }
  const hit = matchPackageSubpathPattern(exportsField, ".", subpath);
  if (!hit) return { matched: false, targets: [] };
  const rawTargets: string[] = [];
  collectPackageConditionTargets(exportsField[hit.key], rawTargets, true);
  const targets = rawTargets.map((t) => (t.includes("*") ? t.replaceAll("*", hit.star) : t));
  return { matched: true, targets };
}

const PURE_LEAF_ASSET_EXT_RE =
  /\.(?:json|txt|svg|png|jpe?g|gif|webp|avif|ico|bmp|woff2?|ttf|otf|eot|mp3|mp4|webm|ogg|wav|pdf|wasm|csv|html?)$/i;
const STYLESHEET_EXT_RE = /\.(?:css|scss|sass)$/i;
const SASS_EXT_RE = /\.(?:scss|sass)$/i;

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
interface CachedRangeResolution {
  anyMappedSegment: boolean;
  touchedModules: string[];
  functions: string[];
  diagnostics: string[];
}

interface CachedPreparedMap {
  mapText: string;
  map: ParsedSourceMap;
  sourceRels: Array<string | undefined>;
  sourceRelSet: ReadonlySet<string>;
  modules: string[];
  missingSourcemapBase: boolean;
  mapHasSourceSegments: boolean;
  unsegmentedFunctionSources: string[];
  baseDiagnostics: string[];
  rangeCache: Map<string, CachedRangeResolution>;
  seedClosureCache: Map<string, string[]>;
  specTargetCache: Map<string, string[]>;
}

type ModuleImportBinding =
  | { kind: "named"; specifier: string; importedName: string }
  | { kind: "default"; specifier: string }
  | { kind: "namespace"; specifier: string };

type ModuleExportTarget =
  | { kind: "local"; localName: string }
  | { kind: "reexport"; specifier: string; importedName: string }
  | { kind: "namespaceReexport"; specifier: string };

interface LocalSymbolInfo {
  symbolNames: string[];
  refs: Set<string>;
  memberRefs: Array<{ obj: string; prop: string }>;
  directValueRefs: Set<string>;
}

interface ModuleSymbolIndex {
  code: string;
  parseError: boolean;
  hasFunctions: boolean;
  imports: Map<string, ModuleImportBinding>;
  exports: Map<string, ModuleExportTarget>;
  starReexports: string[];
  symbols: Map<string, LocalSymbolInfo>;
}

function makeLocalSymbolInfo(symbolNames: string[] = []): LocalSymbolInfo {
  return {
    symbolNames,
    refs: new Set<string>(),
    memberRefs: [],
    directValueRefs: new Set<string>(),
  };
}

function astIdentOrStringName(node: unknown): string | undefined {
  if (!isRecord(node)) return undefined;
  if (node["type"] === "Identifier" && typeof node["name"] === "string") return node["name"];
  if (node["type"] === "Literal" && typeof node["value"] === "string") return node["value"];
  return undefined;
}

function astPropertyKeyName(key: unknown): string | undefined {
  if (!isRecord(key)) return undefined;
  if (key["type"] === "Identifier" && typeof key["name"] === "string") return key["name"];
  if (key["type"] === "PrivateIdentifier" && typeof key["name"] === "string") {
    return `#${key["name"]}`;
  }
  if (
    key["type"] === "Literal" &&
    (typeof key["value"] === "string" || typeof key["value"] === "number")
  ) {
    return String(key["value"]);
  }
  return undefined;
}

function isAstFunctionLike(node: unknown): boolean {
  if (!isRecord(node)) return false;
  const t = node["type"];
  return (
    t === "FunctionExpression" || t === "ArrowFunctionExpression" || t === "FunctionDeclaration"
  );
}

const RUNTIME_TS_WRAPPER_TYPES = new Set([
  "TSAsExpression",
  "TSSatisfiesExpression",
  "TSTypeAssertion",
  "TSNonNullExpression",
  "TSInstantiationExpression",
]);

function collectPatternDefaultRefs(pattern: unknown, out: LocalSymbolInfo): void {
  if (!pattern || typeof pattern !== "object") return;
  if (Array.isArray(pattern)) {
    for (const item of pattern) collectPatternDefaultRefs(item, out);
    return;
  }
  if (!isRecord(pattern)) return;
  const t = pattern["type"];
  if (t === "AssignmentPattern") {
    collectPatternDefaultRefs(pattern["left"], out);
    collectAstIdentifierRefs(pattern["right"], out);
    return;
  }
  if (t === "RestElement") {
    collectPatternDefaultRefs(pattern["argument"], out);
    return;
  }
  if (t === "ArrayPattern" && Array.isArray(pattern["elements"])) {
    for (const el of pattern["elements"]) collectPatternDefaultRefs(el, out);
    return;
  }
  if (t === "ObjectPattern" && Array.isArray(pattern["properties"])) {
    for (const prop of pattern["properties"]) {
      if (!isRecord(prop)) continue;
      if (prop["computed"] === true) collectAstIdentifierRefs(prop["key"], out);
      collectPatternDefaultRefs(prop["value"] ?? prop["argument"], out);
    }
  }
}

function collectJsxNameRefs(node: unknown, out: LocalSymbolInfo): void {
  if (!isRecord(node)) return;
  if (node["type"] === "JSXIdentifier" && typeof node["name"] === "string") {
    const name = node["name"];
    if (/^[A-Z_$]/.test(name)) {
      out.refs.add(name);
      out.directValueRefs.add(name);
    }
    return;
  }
  if (node["type"] === "JSXMemberExpression") {
    const obj = node["object"];
    const prop = node["property"];
    if (
      isRecord(obj) &&
      obj["type"] === "JSXIdentifier" &&
      typeof obj["name"] === "string" &&
      isRecord(prop) &&
      prop["type"] === "JSXIdentifier" &&
      typeof prop["name"] === "string"
    ) {
      out.refs.add(obj["name"]);
      out.memberRefs.push({ obj: obj["name"], prop: prop["name"] });
      return;
    }
    let cur: unknown = obj;
    while (isRecord(cur) && cur["type"] === "JSXMemberExpression") {
      cur = cur["object"];
    }
    if (isRecord(cur) && cur["type"] === "JSXIdentifier" && typeof cur["name"] === "string") {
      out.refs.add(cur["name"]);
      out.directValueRefs.add(cur["name"]);
    }
  }
}

function collectAstIdentifierRefs(node: unknown, out: LocalSymbolInfo): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectAstIdentifierRefs(item, out);
    return;
  }
  if (!isRecord(node)) return;
  const t = typeof node["type"] === "string" ? node["type"] : "";
  if (t.startsWith("TS")) {
    if (RUNTIME_TS_WRAPPER_TYPES.has(t)) {
      collectAstIdentifierRefs(node["expression"], out);
    }
    return;
  }
  if (t === "Identifier") {
    if (typeof node["name"] === "string") {
      out.refs.add(node["name"]);
      out.directValueRefs.add(node["name"]);
    }
    return;
  }
  if (t === "MemberExpression") {
    const obj = node["object"];
    const prop = node["property"];
    if (node["computed"] !== true) {
      if (
        isRecord(obj) &&
        obj["type"] === "Identifier" &&
        typeof obj["name"] === "string" &&
        isRecord(prop) &&
        prop["type"] === "Identifier" &&
        typeof prop["name"] === "string"
      ) {
        out.refs.add(obj["name"]);
        out.memberRefs.push({ obj: obj["name"], prop: prop["name"] });
        return;
      }
      collectAstIdentifierRefs(obj, out);
      return;
    }
    collectAstIdentifierRefs(obj, out);
    collectAstIdentifierRefs(prop, out);
    return;
  }
  if (t === "Property") {
    if (node["computed"] === true) collectAstIdentifierRefs(node["key"], out);
    collectAstIdentifierRefs(node["value"], out);
    return;
  }
  if (t === "VariableDeclarator") {
    collectPatternDefaultRefs(node["id"], out);
    collectAstIdentifierRefs(node["init"], out);
    return;
  }
  if (
    t === "FunctionDeclaration" ||
    t === "FunctionExpression" ||
    t === "ArrowFunctionExpression"
  ) {
    collectPatternDefaultRefs(node["params"], out);
    collectAstIdentifierRefs(node["body"], out);
    return;
  }
  if (t === "ClassDeclaration" || t === "ClassExpression") {
    collectAstIdentifierRefs(node["decorators"], out);
    collectAstIdentifierRefs(node["superClass"], out);
    collectAstIdentifierRefs(node["body"], out);
    return;
  }
  if (t === "MethodDefinition" || t === "PropertyDefinition") {
    collectAstIdentifierRefs(node["decorators"], out);
    if (node["computed"] === true) collectAstIdentifierRefs(node["key"], out);
    collectAstIdentifierRefs(node["value"], out);
    return;
  }
  if (t === "CatchClause") {
    collectPatternDefaultRefs(node["param"], out);
    collectAstIdentifierRefs(node["body"], out);
    return;
  }
  if (t === "JSXOpeningElement") {
    collectJsxNameRefs(node["name"], out);
    collectAstIdentifierRefs(node["attributes"], out);
    return;
  }
  if (t === "JSXClosingElement" || t === "JSXAttribute") {
    if (t === "JSXAttribute") collectAstIdentifierRefs(node["value"], out);
    return;
  }
  if (t === "LabeledStatement" || t === "BreakStatement" || t === "ContinueStatement") {
    if (t === "LabeledStatement") collectAstIdentifierRefs(node["body"], out);
    return;
  }
  for (const [k, v] of Object.entries(node)) {
    if (k === "type" || k === "start" || k === "end" || k === "loc" || k === "span") continue;
    if (v && typeof v === "object") collectAstIdentifierRefs(v, out);
  }
}

interface LocalAliasTargets {
  idents: Set<string>;
  members: Array<{ obj: string; prop: string }>;
}

function unwrapRuntimeExpr(expr: unknown): unknown {
  let cur = expr;
  while (
    isRecord(cur) &&
    (cur["type"] === "ParenthesizedExpression" ||
      cur["type"] === "ChainExpression" ||
      (typeof cur["type"] === "string" && RUNTIME_TS_WRAPPER_TYPES.has(cur["type"])))
  ) {
    cur = cur["expression"];
  }
  return cur;
}

function extractMemberPropName(node: Record<string, unknown>): string | undefined {
  const prop = node["property"];
  if (!isRecord(prop)) return undefined;
  if (node["computed"] !== true) {
    return prop["type"] === "Identifier" && typeof prop["name"] === "string"
      ? prop["name"]
      : undefined;
  }
  return prop["type"] === "Literal" && typeof prop["value"] === "string"
    ? prop["value"]
    : undefined;
}

function collectAliasTargetsFromExpr(expr: unknown, target: LocalAliasTargets): void {
  const cur = unwrapRuntimeExpr(expr);
  if (!isRecord(cur)) return;
  const t = typeof cur["type"] === "string" ? cur["type"] : "";
  if (t === "Identifier") {
    if (typeof cur["name"] === "string") target.idents.add(cur["name"]);
    return;
  }
  if (t === "MemberExpression") {
    const propName = extractMemberPropName(cur);
    if (propName !== undefined) {
      const objTargets: LocalAliasTargets = { idents: new Set(), members: [] };
      collectAliasTargetsFromExpr(cur["object"], objTargets);
      for (const objName of objTargets.idents) {
        target.members.push({ obj: objName, prop: propName });
      }
      for (const mem of objTargets.members) {
        target.members.push(mem);
      }
      return;
    }
    collectAliasTargetsFromExpr(cur["object"], target);
    return;
  }
  if (t === "ConditionalExpression") {
    collectAliasTargetsFromExpr(cur["consequent"], target);
    collectAliasTargetsFromExpr(cur["alternate"], target);
    return;
  }
  if (t === "LogicalExpression") {
    if (cur["operator"] === "&&") {
      collectAliasTargetsFromExpr(cur["right"], target);
    } else {
      collectAliasTargetsFromExpr(cur["left"], target);
      collectAliasTargetsFromExpr(cur["right"], target);
    }
    return;
  }
  if (t === "SequenceExpression") {
    const exprs = cur["expressions"];
    if (Array.isArray(exprs) && exprs.length > 0) {
      collectAliasTargetsFromExpr(exprs[exprs.length - 1], target);
    }
    return;
  }
  if (t === "AssignmentExpression") {
    collectAliasTargetsFromExpr(cur["right"], target);
  }
}

function mergeAliasTargets(
  aliases: Map<string, LocalAliasTargets>,
  name: string,
  incoming: LocalAliasTargets,
): void {
  if (incoming.idents.size === 0 && incoming.members.length === 0) return;
  let existing = aliases.get(name);
  if (!existing) {
    existing = { idents: new Set(), members: [] };
    aliases.set(name, existing);
  }
  for (const id of incoming.idents) existing.idents.add(id);
  for (const mem of incoming.members) {
    if (!existing.members.some((m) => m.obj === mem.obj && m.prop === mem.prop)) {
      existing.members.push(mem);
    }
  }
}

function expandAliasIdentNames(
  name: string,
  localAliases?: ReadonlyMap<string, LocalAliasTargets>,
): Set<string> {
  const seen = new Set<string>([name]);
  if (!localAliases) return seen;
  const queue = [name];
  while (queue.length > 0) {
    const cur = queue.pop();
    if (!cur) continue;
    const targets = localAliases.get(cur);
    if (!targets) continue;
    for (const tgt of targets.idents) {
      if (!seen.has(tgt)) {
        seen.add(tgt);
        queue.push(tgt);
      }
    }
  }
  return seen;
}

function recordIdentCalleeTarget(
  name: string,
  out: LocalSymbolInfo,
  localAliases?: ReadonlyMap<string, LocalAliasTargets>,
): void {
  out.refs.add(name);
  out.directValueRefs.add(name);
  if (!localAliases) return;
  const seen = new Set<string>([name]);
  const queue = [name];
  while (queue.length > 0) {
    const cur = queue.pop();
    if (!cur) continue;
    const targets = localAliases.get(cur);
    if (!targets) continue;
    for (const tgt of targets.idents) {
      out.refs.add(tgt);
      out.directValueRefs.add(tgt);
      if (!seen.has(tgt)) {
        seen.add(tgt);
        queue.push(tgt);
      }
    }
    for (const mem of targets.members) {
      for (const objAlias of expandAliasIdentNames(mem.obj, localAliases)) {
        out.refs.add(objAlias);
        out.memberRefs.push({ obj: objAlias, prop: mem.prop });
      }
    }
  }
}

function collectModuleCalleeRef(
  callee: unknown,
  out: LocalSymbolInfo,
  localAliases?: ReadonlyMap<string, LocalAliasTargets>,
): void {
  if (!isRecord(callee)) return;
  const t = typeof callee["type"] === "string" ? callee["type"] : "";
  if (t.startsWith("TS")) {
    if (RUNTIME_TS_WRAPPER_TYPES.has(t)) {
      collectModuleCalleeRef(callee["expression"], out, localAliases);
    }
    return;
  }
  if (t === "ParenthesizedExpression" || t === "ChainExpression") {
    collectModuleCalleeRef(callee["expression"], out, localAliases);
    return;
  }
  if (t === "Identifier") {
    if (typeof callee["name"] === "string") {
      recordIdentCalleeTarget(callee["name"], out, localAliases);
    }
    return;
  }
  if (t === "SequenceExpression") {
    const exprs = callee["expressions"];
    if (Array.isArray(exprs) && exprs.length > 0) {
      for (let i = 0; i < exprs.length - 1; i++) {
        collectInvokedRefs(exprs[i], out, false, localAliases);
      }
      collectModuleCalleeRef(exprs[exprs.length - 1], out, localAliases);
    }
    return;
  }
  if (t === "ConditionalExpression") {
    collectInvokedRefs(callee["test"], out, false, localAliases);
    collectModuleCalleeRef(callee["consequent"], out, localAliases);
    collectModuleCalleeRef(callee["alternate"], out, localAliases);
    return;
  }
  if (t === "LogicalExpression") {
    if (callee["operator"] === "&&") {
      collectInvokedRefs(callee["left"], out, false, localAliases);
      collectModuleCalleeRef(callee["right"], out, localAliases);
    } else {
      collectModuleCalleeRef(callee["left"], out, localAliases);
      collectModuleCalleeRef(callee["right"], out, localAliases);
    }
    return;
  }
  if (t === "AssignmentExpression") {
    collectModuleCalleeRef(callee["right"], out, localAliases);
    return;
  }
  if (t === "MemberExpression") {
    const obj = callee["object"];
    const prop = callee["property"];
    const propName = extractMemberPropName(callee);
    if (propName !== undefined) {
      const objTargets: LocalAliasTargets = { idents: new Set(), members: [] };
      collectAliasTargetsFromExpr(obj, objTargets);
      if (objTargets.idents.size > 0 || objTargets.members.length > 0) {
        for (const objName of objTargets.idents) {
          for (const aliasObj of expandAliasIdentNames(objName, localAliases)) {
            out.refs.add(aliasObj);
            out.memberRefs.push({ obj: aliasObj, prop: propName });
          }
        }
        for (const mem of objTargets.members) {
          for (const aliasObj of expandAliasIdentNames(mem.obj, localAliases)) {
            out.refs.add(aliasObj);
            out.memberRefs.push({ obj: aliasObj, prop: mem.prop });
          }
        }
        collectInvokedRefs(obj, out, false, localAliases);
        return;
      }
      collectModuleCalleeRef(obj, out, localAliases);
      return;
    }
    collectModuleCalleeRef(obj, out, localAliases);
    collectInvokedRefs(prop, out, false, localAliases);
    return;
  }
  collectInvokedRefs(callee, out, false, localAliases);
}

function collectLocalAliases(
  node: unknown,
  aliases: Map<string, LocalAliasTargets>,
  skipNestedFunctions = false,
): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectLocalAliases(item, aliases, skipNestedFunctions);
    return;
  }
  if (!isRecord(node)) return;
  const t = typeof node["type"] === "string" ? node["type"] : "";
  if (t.startsWith("TS") && !RUNTIME_TS_WRAPPER_TYPES.has(t)) return;
  if (
    skipNestedFunctions &&
    (t === "FunctionDeclaration" ||
      t === "FunctionExpression" ||
      t === "ArrowFunctionExpression" ||
      t === "ClassDeclaration" ||
      t === "ClassExpression")
  ) {
    return;
  }
  if (t === "VariableDeclarator") {
    const idNode = node["id"];
    const id = astIdentOrStringName(idNode);
    if (id) {
      const targets: LocalAliasTargets = { idents: new Set(), members: [] };
      collectAliasTargetsFromExpr(node["init"], targets);
      mergeAliasTargets(aliases, id, targets);
    } else if (
      isRecord(idNode) &&
      idNode["type"] === "ObjectPattern" &&
      Array.isArray(idNode["properties"])
    ) {
      const initTargets: LocalAliasTargets = { idents: new Set(), members: [] };
      collectAliasTargetsFromExpr(node["init"], initTargets);
      if (initTargets.idents.size > 0) {
        for (const prop of idNode["properties"]) {
          if (!isRecord(prop) || prop["type"] !== "Property" || prop["computed"] === true) continue;
          const propName = astPropertyKeyName(prop["key"]);
          const localName = astIdentOrStringName(prop["value"]);
          if (!propName || !localName) continue;
          const destructured: LocalAliasTargets = { idents: new Set(), members: [] };
          for (const objName of initTargets.idents) {
            destructured.members.push({ obj: objName, prop: propName });
          }
          mergeAliasTargets(aliases, localName, destructured);
        }
      }
    }
  } else if (t === "AssignmentExpression") {
    const left = node["left"];
    if (isRecord(left) && left["type"] === "Identifier" && typeof left["name"] === "string") {
      const targets: LocalAliasTargets = { idents: new Set(), members: [] };
      collectAliasTargetsFromExpr(node["right"], targets);
      mergeAliasTargets(aliases, left["name"], targets);
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (k === "type" || k === "start" || k === "end" || k === "loc" || k === "span") continue;
    if (v && typeof v === "object") collectLocalAliases(v, aliases, skipNestedFunctions);
  }
}

function collectInvokedRefs(
  node: unknown,
  out: LocalSymbolInfo,
  skipNestedFunctions: boolean,
  localAliases?: ReadonlyMap<string, LocalAliasTargets>,
): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectInvokedRefs(item, out, skipNestedFunctions, localAliases);
    return;
  }
  if (!isRecord(node)) return;
  const t = typeof node["type"] === "string" ? node["type"] : "";
  if (t.startsWith("TS")) {
    if (RUNTIME_TS_WRAPPER_TYPES.has(t)) {
      collectInvokedRefs(node["expression"], out, skipNestedFunctions, localAliases);
    }
    return;
  }
  if (
    skipNestedFunctions &&
    (t === "FunctionDeclaration" ||
      t === "FunctionExpression" ||
      t === "ArrowFunctionExpression" ||
      t === "ClassDeclaration" ||
      t === "ClassExpression")
  ) {
    return;
  }
  if (t === "CallExpression" || t === "NewExpression") {
    collectModuleCalleeRef(node["callee"], out, localAliases);
    collectInvokedRefs(node["arguments"], out, skipNestedFunctions, localAliases);
    return;
  }
  if (t === "TaggedTemplateExpression") {
    collectModuleCalleeRef(node["tag"], out, localAliases);
    collectInvokedRefs(node["quasi"], out, skipNestedFunctions, localAliases);
    return;
  }
  if (t === "JSXOpeningElement") {
    collectJsxNameRefs(node["name"], out);
    collectInvokedRefs(node["attributes"], out, skipNestedFunctions, localAliases);
    return;
  }
  for (const [k, v] of Object.entries(node)) {
    if (k === "type" || k === "start" || k === "end" || k === "loc" || k === "span") continue;
    if (v && typeof v === "object") {
      collectInvokedRefs(v, out, skipNestedFunctions, localAliases);
    }
  }
}

function collectFunctionInvokedRefs(node: unknown, out: LocalSymbolInfo): void {
  const aliases = new Map<string, LocalAliasTargets>();
  collectLocalAliases(node, aliases, false);
  collectInvokedRefs(node, out, false, aliases.size > 0 ? aliases : undefined);
}

function collectModuleInvokedRefs(
  node: unknown,
  out: LocalSymbolInfo,
  moduleAliases?: ReadonlyMap<string, LocalAliasTargets>,
): void {
  collectInvokedRefs(node, out, true, moduleAliases);
}

function collectNestedFunctionNames(node: unknown, out: Set<string>): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectNestedFunctionNames(item, out);
    return;
  }
  if (!isRecord(node)) return;
  const t = typeof node["type"] === "string" ? node["type"] : "";
  if (t.startsWith("TS") && !RUNTIME_TS_WRAPPER_TYPES.has(t)) return;
  if (t === "FunctionDeclaration") {
    const name = astIdentOrStringName(node["id"]);
    if (name) out.add(name);
  } else if (t === "FunctionExpression") {
    const name = astIdentOrStringName(node["id"]);
    if (name) out.add(name);
  } else if (t === "VariableDeclarator" && isAstFunctionLike(node["init"])) {
    const name = astIdentOrStringName(node["id"]);
    if (name) out.add(name);
  } else if (t === "MethodDefinition") {
    const name = astPropertyKeyName(node["key"]);
    if (name && node["value"]) out.add(name);
  } else if (t === "Property" && isAstFunctionLike(node["value"])) {
    const name = astPropertyKeyName(node["key"]);
    if (name) out.add(name);
  }
  for (const [k, v] of Object.entries(node)) {
    if (k === "type" || k === "start" || k === "end" || k === "loc" || k === "span") continue;
    if (v && typeof v === "object") collectNestedFunctionNames(v, out);
  }
}

function buildModuleSymbolIndex(relPath: string, code: string): ModuleSymbolIndex {
  const imports = new Map<string, ModuleImportBinding>();
  const exports = new Map<string, ModuleExportTarget>();
  const starReexports: string[] = [];
  const symbols = new Map<string, LocalSymbolInfo>();
  const moduleEntry = makeLocalSymbolInfo();
  symbols.set("<module>", moduleEntry);

  let parsed = parseSync(relPath, code);
  if (parsed.errors && parsed.errors.length > 0 && !/\.(?:[cm]?tsx?|jsx)$/i.test(relPath)) {
    parsed = parseSync("module.tsx", code);
  }
  if (parsed.errors && parsed.errors.length > 0) {
    return {
      code,
      parseError: true,
      hasFunctions: true,
      imports,
      exports,
      starReexports,
      symbols,
    };
  }

  let hasFunctions = false;
  const program: unknown = parsed.program;
  const body = isRecord(program) && Array.isArray(program["body"]) ? program["body"] : [];
  const moduleAliases = new Map<string, LocalAliasTargets>();
  collectLocalAliases(body, moduleAliases, true);
  const effectiveModuleAliases = moduleAliases.size > 0 ? moduleAliases : undefined;

  const registerSymbol = (key: string, info: LocalSymbolInfo): void => {
    const prev = symbols.get(key);
    if (!prev) {
      symbols.set(key, info);
      return;
    }
    for (const sn of info.symbolNames) {
      if (!prev.symbolNames.includes(sn)) prev.symbolNames.push(sn);
    }
    for (const r of info.refs) prev.refs.add(r);
    for (const m of info.memberRefs) prev.memberRefs.push(m);
    for (const d of info.directValueRefs) prev.directValueRefs.add(d);
  };

  const registerDeclaration = (
    stmt: Record<string, unknown>,
    exportKind: "none" | "named" | "default",
  ): void => {
    const t = stmt["type"];
    if (t === "FunctionDeclaration" || (exportKind === "default" && isAstFunctionLike(stmt))) {
      hasFunctions = true;
      const explicitName = astIdentOrStringName(stmt["id"]);
      const canonical = explicitName ?? "default";
      const info = makeLocalSymbolInfo([canonical]);
      collectFunctionInvokedRefs(stmt, info);
      registerSymbol(canonical, info);
      if (exportKind === "default") {
        exports.set("default", { kind: "local", localName: canonical });
        if (canonical !== "default") {
          registerSymbol("default", info);
        }
      } else if (exportKind === "named" && explicitName) {
        exports.set(explicitName, { kind: "local", localName: explicitName });
      }
      return;
    }

    if (t === "VariableDeclaration" && Array.isArray(stmt["declarations"])) {
      for (const d of stmt["declarations"]) {
        if (!isRecord(d)) continue;
        const idName = astIdentOrStringName(d["id"]);
        const init = d["init"];
        if (idName && isRecord(init) && isAstFunctionLike(init)) {
          hasFunctions = true;
          const info = makeLocalSymbolInfo([idName]);
          collectFunctionInvokedRefs(init, info);
          registerSymbol(idName, info);
          if (exportKind === "named") {
            exports.set(idName, { kind: "local", localName: idName });
          }
          continue;
        }
        const nested = new Set<string>();
        collectNestedFunctionNames(init, nested);
        if (nested.size > 0) hasFunctions = true;
        collectModuleInvokedRefs(d["id"], moduleEntry, effectiveModuleAliases);
        collectModuleInvokedRefs(init, moduleEntry, effectiveModuleAliases);
        if (idName) {
          const unwrappedInit = unwrapRuntimeExpr(init);
          const initType = isRecord(unwrappedInit) ? unwrappedInit["type"] : undefined;
          if (
            initType === "Identifier" ||
            initType === "MemberExpression" ||
            initType === "ConditionalExpression" ||
            initType === "LogicalExpression" ||
            initType === "SequenceExpression"
          ) {
            const info = makeLocalSymbolInfo();
            collectModuleCalleeRef(unwrappedInit, info, effectiveModuleAliases);
            registerSymbol(idName, info);
          } else if (initType === "ObjectExpression") {
            const info = makeLocalSymbolInfo([...nested]);
            collectFunctionInvokedRefs(unwrappedInit, info);
            registerSymbol(idName, info);
          } else {
            const info = makeLocalSymbolInfo();
            collectModuleInvokedRefs(unwrappedInit, info, effectiveModuleAliases);
            registerSymbol(idName, info);
          }
          if (exportKind === "named") {
            exports.set(idName, { kind: "local", localName: idName });
          }
        } else if (
          isRecord(d["id"]) &&
          d["id"]["type"] === "ObjectPattern" &&
          Array.isArray(d["id"]["properties"])
        ) {
          const initTargets: LocalAliasTargets = { idents: new Set(), members: [] };
          collectAliasTargetsFromExpr(init, initTargets);
          for (const prop of d["id"]["properties"]) {
            if (!isRecord(prop) || prop["type"] !== "Property" || prop["computed"] === true) {
              continue;
            }
            const propName = astPropertyKeyName(prop["key"]);
            const localName = astIdentOrStringName(prop["value"]);
            if (!propName || !localName) continue;
            const info = makeLocalSymbolInfo();
            for (const objName of initTargets.idents) {
              for (const objAlias of expandAliasIdentNames(objName, effectiveModuleAliases)) {
                info.refs.add(objAlias);
                info.memberRefs.push({ obj: objAlias, prop: propName });
              }
            }
            if (info.refs.size > 0) registerSymbol(localName, info);
            if (exportKind === "named") {
              exports.set(localName, { kind: "local", localName });
            }
          }
        }
      }
      return;
    }

    if (t === "ClassDeclaration" || (exportKind === "default" && t === "ClassExpression")) {
      const explicitName = astIdentOrStringName(stmt["id"]);
      const className = explicitName ?? "default";
      const classBodyNode = stmt["body"];
      const members =
        isRecord(classBodyNode) && Array.isArray(classBodyNode["body"])
          ? classBodyNode["body"]
          : [];
      const classInfo = makeLocalSymbolInfo();
      collectAstIdentifierRefs(stmt["decorators"], moduleEntry);
      collectAstIdentifierRefs(stmt["superClass"], moduleEntry);
      collectAstIdentifierRefs(stmt["superClass"], classInfo);
      for (const member of members) {
        if (!isRecord(member)) continue;
        if (member["type"] === "MethodDefinition") {
          const mname = astPropertyKeyName(member["key"]);
          if (mname && member["value"]) {
            hasFunctions = true;
            const fullName = `${className}.${mname}`;
            const methodInfo = makeLocalSymbolInfo([fullName]);
            collectFunctionInvokedRefs(member, methodInfo);
            registerSymbol(fullName, methodInfo);
            if (!classInfo.symbolNames.includes(fullName)) classInfo.symbolNames.push(fullName);
            for (const r of methodInfo.refs) classInfo.refs.add(r);
            for (const m of methodInfo.memberRefs) classInfo.memberRefs.push(m);
            for (const d of methodInfo.directValueRefs) classInfo.directValueRefs.add(d);
            continue;
          }
        }
        const nested = new Set<string>();
        collectNestedFunctionNames(member, nested);
        if (nested.size > 0) hasFunctions = true;
        collectAstIdentifierRefs(member, classInfo);
        if (member["static"] === true) {
          collectModuleInvokedRefs(member, moduleEntry, effectiveModuleAliases);
        }
      }
      registerSymbol(className, classInfo);
      if (exportKind === "default") {
        exports.set("default", { kind: "local", localName: className });
      } else if (exportKind === "named" && explicitName) {
        exports.set(explicitName, { kind: "local", localName: explicitName });
      }
      return;
    }

    if (exportKind === "default") {
      if (t === "Identifier" && typeof stmt["name"] === "string") {
        exports.set("default", { kind: "local", localName: stmt["name"] });
        return;
      }
      const nested = new Set<string>();
      collectNestedFunctionNames(stmt, nested);
      if (nested.size > 0) hasFunctions = true;
      const info = makeLocalSymbolInfo([...nested]);
      collectAstIdentifierRefs(stmt, info);
      collectModuleInvokedRefs(stmt, moduleEntry, effectiveModuleAliases);
      registerSymbol("default", info);
      exports.set("default", { kind: "local", localName: "default" });
      return;
    }

    const nested = new Set<string>();
    collectNestedFunctionNames(stmt, nested);
    if (nested.size > 0) hasFunctions = true;
    collectModuleInvokedRefs(stmt, moduleEntry, effectiveModuleAliases);
  };

  for (const rawItem of body) {
    if (!isRecord(rawItem)) continue;
    const t = rawItem["type"];
    if (t === "ImportDeclaration") {
      if (rawItem["importKind"] === "type") continue;
      const src = rawItem["source"];
      const spec = isRecord(src) && typeof src["value"] === "string" ? src["value"] : undefined;
      if (!spec) continue;
      const specs = Array.isArray(rawItem["specifiers"]) ? rawItem["specifiers"] : [];
      for (const sp of specs) {
        if (!isRecord(sp) || sp["importKind"] === "type") continue;
        const localName = astIdentOrStringName(sp["local"]);
        if (!localName) continue;
        if (sp["type"] === "ImportSpecifier") {
          const importedName = astIdentOrStringName(sp["imported"]);
          if (importedName) {
            imports.set(localName, { kind: "named", specifier: spec, importedName });
          }
        } else if (sp["type"] === "ImportDefaultSpecifier") {
          imports.set(localName, { kind: "default", specifier: spec });
        } else if (sp["type"] === "ImportNamespaceSpecifier") {
          imports.set(localName, { kind: "namespace", specifier: spec });
        }
      }
      continue;
    }

    if (t === "ExportAllDeclaration") {
      if (rawItem["exportKind"] === "type") continue;
      const src = rawItem["source"];
      const spec = isRecord(src) && typeof src["value"] === "string" ? src["value"] : undefined;
      if (!spec) continue;
      const exportedName = astIdentOrStringName(rawItem["exported"]);
      if (exportedName) {
        exports.set(exportedName, { kind: "namespaceReexport", specifier: spec });
      } else if (!starReexports.includes(spec)) {
        starReexports.push(spec);
      }
      continue;
    }

    if (t === "ExportNamedDeclaration") {
      if (rawItem["exportKind"] === "type") continue;
      const src = rawItem["source"];
      const sourceSpec =
        isRecord(src) && typeof src["value"] === "string" ? src["value"] : undefined;
      if (sourceSpec) {
        const specs = Array.isArray(rawItem["specifiers"]) ? rawItem["specifiers"] : [];
        for (const sp of specs) {
          if (!isRecord(sp) || sp["exportKind"] === "type") continue;
          const localName = astIdentOrStringName(sp["local"]);
          const exportedName = astIdentOrStringName(sp["exported"]);
          if (localName && exportedName) {
            exports.set(exportedName, {
              kind: "reexport",
              specifier: sourceSpec,
              importedName: localName,
            });
          }
        }
        continue;
      }
      if (isRecord(rawItem["declaration"])) {
        registerDeclaration(rawItem["declaration"], "named");
        continue;
      }
      const specs = Array.isArray(rawItem["specifiers"]) ? rawItem["specifiers"] : [];
      for (const sp of specs) {
        if (!isRecord(sp) || sp["exportKind"] === "type") continue;
        const localName = astIdentOrStringName(sp["local"]);
        const exportedName = astIdentOrStringName(sp["exported"]);
        if (localName && exportedName) {
          exports.set(exportedName, { kind: "local", localName });
        }
      }
      continue;
    }

    if (t === "ExportDefaultDeclaration") {
      if (isRecord(rawItem["declaration"])) {
        registerDeclaration(rawItem["declaration"], "default");
      }
      continue;
    }

    registerDeclaration(rawItem, "none");
  }

  return {
    code,
    parseError: false,
    hasFunctions,
    imports,
    exports,
    starReexports,
    symbols,
  };
}

export class VlqSourceMapResolver implements SourceMapResolverPort {
  private readonly repoAbs: string;
  private readonly hasher: OxcAstHasher;
  private readonly injectedReadText: ((relPath: string) => string | undefined) | undefined;
  private readonly originalCache = new Map<string, string | undefined>();
  private readonly tsConfigCache = new Map<string, ResolvedTsConfigPaths | null>();
  private readonly preparedMapByDir = new Map<string, Map<string, CachedPreparedMap>>();
  private preparedMapCount = 0;
  private readonly origLineStartsCache = new Map<string, { code: string; starts: number[] }>();
  private readonly resolvePointCache = new Map<
    string,
    { code: string; entries: Map<string, string> }
  >();
  private readonly bundleMetaCache = new Map<
    string,
    { id: number; starts: number[]; hasExternalImports: boolean }
  >();
  private nextBundleId = 0;
  private readonly fileStaticImportsCache = new Map<
    string,
    { code: string; specs: string[]; unresolvable: boolean; diagnostics: string[] }
  >();
  private readonly moduleSymbolIndexCache = new Map<string, ModuleSymbolIndex>();

  constructor(repoRoot: string, options: VlqSourceMapResolverOptions = {}) {
    this.repoAbs = NodePath.resolve(repoRoot);
    this.hasher = options.hasher ?? new OxcAstHasher(this.repoAbs);
    this.injectedReadText = options.readText;
  }

  private getTsConfigForDir(dirAbs: string): ResolvedTsConfigPaths | null {
    let cur = NodePath.resolve(dirAbs);
    const visited: string[] = [];
    while (true) {
      const cached = this.tsConfigCache.get(cur);
      if (cached !== undefined) {
        for (const v of visited) this.tsConfigCache.set(v, cached);
        return cached;
      }
      visited.push(cur);
      for (const name of ["tsconfig.json", "jsconfig.json"]) {
        const cand = NodePath.join(cur, name);
        if (NodeFS.existsSync(cand) && NodeFS.statSync(cand).isFile()) {
          const loaded = loadTsConfigPathsChain(cand, new Set());
          const baseUrlAbsList: string[] = [];
          if (loaded.baseUrlAbs) baseUrlAbsList.push(loaded.baseUrlAbs);
          for (const u of loaded.extraBaseUrls) {
            if (!baseUrlAbsList.includes(u)) baseUrlAbsList.push(u);
          }
          const result: ResolvedTsConfigPaths = {
            configDirAbs: cur,
            baseUrlAbsList,
            rules: [...loaded.rulesByPattern.values()],
          };
          for (const v of visited) this.tsConfigCache.set(v, result);
          return result;
        }
      }
      if (cur === this.repoAbs) break;
      const parent = NodePath.dirname(cur);
      if (parent === cur) break;
      const relParent = toPosixRelative(this.repoAbs, parent);
      if (relParent.startsWith("..") || NodePath.isAbsolute(relParent)) break;
      cur = parent;
    }
    for (const v of visited) this.tsConfigCache.set(v, null);
    return null;
  }

  private fileExistsInRepo(rel: string): boolean {
    if (!isUsableRepoRel(rel)) return false;
    if (this.readOriginal(rel) !== undefined) return true;
    if (this.injectedReadText !== undefined) return false;
    try {
      const abs = NodePath.join(this.repoAbs, rel);
      return NodeFS.existsSync(abs) && NodeFS.statSync(abs).isFile();
    } catch {
      return false;
    }
  }

  private tryResolveCandidateBase(
    baseAbs: string,
    isStylesheet = false,
  ): { kind: "repo"; rel: string } | { kind: "external" } | undefined {
    const probes: string[] = [];
    const push = (p: string): void => {
      if (!probes.includes(p)) probes.push(p);
    };
    // Always probe the exact requested path FIRST (so `./b.js` resolves to `b.js`
    // when both `b.js` and `b.ts` exist on disk, before falling back to TypeScript `.ts`).
    push(baseAbs);
    if (isStylesheet) {
      for (const ext of [".css", ".scss", ".sass"]) push(`${baseAbs}${ext}`);
      const dir = NodePath.dirname(baseAbs);
      const baseName = NodePath.basename(baseAbs);
      if (!baseName.startsWith("_")) {
        const partialBase = NodePath.join(dir, `_${baseName}`);
        push(partialBase);
        for (const ext of [".scss", ".sass", ".css"]) push(`${partialBase}${ext}`);
      }
      for (const idx of [
        "_index.scss",
        "index.scss",
        "_index.sass",
        "index.sass",
        "_index.css",
        "index.css",
      ]) {
        push(NodePath.join(baseAbs, idx));
      }
    } else {
      if (/\.[cm]?jsx?$/i.test(baseAbs)) {
        if (/\.js$/i.test(baseAbs)) {
          push(baseAbs.replace(/\.js$/i, ".ts"));
          push(baseAbs.replace(/\.js$/i, ".tsx"));
        } else if (/\.jsx$/i.test(baseAbs)) {
          push(baseAbs.replace(/\.jsx$/i, ".tsx"));
        } else if (/\.mjs$/i.test(baseAbs)) {
          push(baseAbs.replace(/\.mjs$/i, ".mts"));
        } else if (/\.cjs$/i.test(baseAbs)) {
          push(baseAbs.replace(/\.cjs$/i, ".cts"));
        }
      }
      for (const ext of STATIC_EXT_PROBES) push(`${baseAbs}${ext}`);
      for (const ext of INDEX_EXT_PROBES) push(NodePath.join(baseAbs, `index${ext}`));
    }

    let sawExternal = false;
    for (const candAbs of probes) {
      if (hasNodeModulesSegment(candAbs)) {
        try {
          if (NodeFS.existsSync(candAbs) && NodeFS.statSync(candAbs).isFile()) {
            sawExternal = true;
          }
        } catch {
          // ignore
        }
        continue;
      }
      const rel = toPosixRelative(this.repoAbs, candAbs);
      if (this.fileExistsInRepo(rel)) {
        return { kind: "repo", rel };
      }
    }
    return sawExternal ? { kind: "external" } : undefined;
  }

  private resolveWorkspacePackage(
    pkgDirAbs: string,
    subpath: string,
    isStylesheet: boolean,
  ): { kind: "repo_multi"; rels: string[] } | { kind: "unresolvable" } {
    const resolvedRels: string[] = [];
    const addRel = (rel: string): void => {
      if (isUsableRepoRel(rel) && !resolvedRels.includes(rel)) {
        resolvedRels.push(rel);
      }
    };
    const tryTarget = (rawTarget: string): void => {
      const hit = this.tryResolveCandidateBase(
        NodePath.resolve(pkgDirAbs, rawTarget),
        isStylesheet,
      );
      if (hit?.kind === "repo") addRel(hit.rel);
    };

    const pkgPath = NodePath.join(pkgDirAbs, "package.json");
    let pkgJson: Record<string, unknown> | undefined;
    try {
      if (NodeFS.existsSync(pkgPath) && NodeFS.statSync(pkgPath).isFile()) {
        const parsed: unknown = JSON.parse(NodeFS.readFileSync(pkgPath, "utf-8"));
        if (isRecord(parsed)) pkgJson = parsed;
      }
    } catch {
      // ignore malformed workspace package.json; fall through to unresolvable if nothing resolves
    }

    if (pkgJson && "exports" in pkgJson && pkgJson["exports"] !== undefined) {
      const matched = matchPackageExportSubpath(pkgJson["exports"], subpath);
      if (matched.matched) {
        for (const t of matched.targets) {
          if (t.startsWith("./") || t.startsWith("../")) {
            tryTarget(t);
          }
        }
      }
    } else if (subpath === ".") {
      if (pkgJson) {
        for (const field of ["browser", "module", "main"]) {
          const val = pkgJson[field];
          if (typeof val === "string" && val.length > 0) tryTarget(val);
        }
      }
      tryTarget("./index");
    } else {
      tryTarget(subpath);
    }

    return resolvedRels.length === 0
      ? { kind: "unresolvable" }
      : { kind: "repo_multi", rels: resolvedRels };
  }

  private resolveInstalledNodeModule(
    fromDirAbs: string,
    spec: string,
    isStylesheet = false,
  ):
    | { kind: "external" }
    | { kind: "repo"; rel: string }
    | { kind: "repo_multi"; rels: string[] }
    | { kind: "unresolvable" } {
    if (spec.startsWith("node:") || NodeModule.isBuiltin(spec)) {
      return { kind: "external" };
    }
    const parts = spec.split("/");
    let pkgName: string;
    if (spec.startsWith("@")) {
      if (parts.length < 2 || !parts[0] || parts[0].length < 2 || !parts[1]) {
        return { kind: "unresolvable" };
      }
      pkgName = `${parts[0]}/${parts[1]}`;
    } else {
      if (!parts[0]) return { kind: "unresolvable" };
      pkgName = parts[0];
    }
    let realRepoAbs = this.repoAbs;
    try {
      if (NodeFS.existsSync(this.repoAbs)) realRepoAbs = NodeFS.realpathSync(this.repoAbs);
    } catch {
      // keep lexical repoAbs
    }

    let cur = NodePath.resolve(fromDirAbs);
    while (true) {
      const pkgBase = NodePath.join(cur, "node_modules", pkgName);
      for (const cand of [pkgBase, `${pkgBase}.js`, `${pkgBase}.cjs`, `${pkgBase}.mjs`]) {
        try {
          if (!NodeFS.existsSync(cand)) continue;
          const realCand = NodeFS.realpathSync(cand);
          const relFromRepo = toPosixRelative(realRepoAbs, realCand);
          // A workspace symlink pointing back into repo source outside node_modules is NOT external:
          // resolve its package.json exports/module/main so monorepo workspace imports stay sound
          // without forcing false `missing-sourcemap` fail-opens.
          if (isUsableRepoRel(relFromRepo)) {
            const st = NodeFS.statSync(realCand);
            if (st.isDirectory()) {
              const rest = spec.slice(pkgName.length);
              const subpath =
                rest.length === 0 ? "." : `.${rest.startsWith("/") ? rest : `/${rest}`}`;
              return this.resolveWorkspacePackage(
                NodePath.join(this.repoAbs, relFromRepo),
                subpath,
                isStylesheet,
              );
            }
            if (st.isFile() && spec === pkgName) {
              return { kind: "repo", rel: relFromRepo };
            }
            return { kind: "unresolvable" };
          }
          if (hasNodeModulesSegment(cand)) {
            return { kind: "external" };
          }
        } catch {
          // ignore unreadable candidate
        }
      }
      const parent = NodePath.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
    return { kind: "unresolvable" };
  }

  private resolvePackageSubpathImport(
    fromDirAbs: string,
    spec: string,
    isStylesheet: boolean,
  ):
    | { kind: "repo"; rel: string }
    | { kind: "repo_multi"; rels: string[] }
    | { kind: "external" }
    | undefined {
    let cur = NodePath.resolve(fromDirAbs);
    while (true) {
      const pkgPath = NodePath.join(cur, "package.json");
      if (NodeFS.existsSync(pkgPath) && NodeFS.statSync(pkgPath).isFile()) {
        try {
          const parsed: unknown = JSON.parse(NodeFS.readFileSync(pkgPath, "utf-8"));
          if (isRecord(parsed) && isRecord(parsed["imports"])) {
            const importsMap = parsed["imports"];
            const matched = matchPackageSubpathPattern(importsMap, "#", spec);
            if (matched !== undefined) {
              const rawTargets: string[] = [];
              collectPackageConditionTargets(importsMap[matched.key], rawTargets, false);
              for (const rawTarget of rawTargets) {
                const target = rawTarget.includes("*")
                  ? rawTarget.replaceAll("*", matched.star)
                  : rawTarget;
                if (target.startsWith("./") || target.startsWith("../")) {
                  const hit = this.tryResolveCandidateBase(
                    NodePath.resolve(cur, target),
                    isStylesheet,
                  );
                  if (hit) return hit;
                } else {
                  const ext = this.resolveInstalledNodeModule(cur, target, isStylesheet);
                  if (ext.kind !== "unresolvable") return ext;
                }
              }
            }
          }
        } catch {
          // ignore malformed package.json
        }
        break;
      }
      if (cur === this.repoAbs) break;
      const parent = NodePath.dirname(cur);
      if (parent === cur) break;
      const relParent = toPosixRelative(this.repoAbs, parent);
      if (relParent.startsWith("..") || NodePath.isAbsolute(relParent)) break;
      cur = parent;
    }
    return undefined;
  }

  private resolveStaticImport(
    fromRel: string,
    rawSpec: string,
    isStylesheet: boolean,
  ):
    | { kind: "repo"; rel: string }
    | { kind: "repo_multi"; rels: string[] }
    | { kind: "external" }
    | { kind: "unresolvable" } {
    const trimmed = rawSpec.trim();
    if (!trimmed || trimmed.startsWith("//") || isExternalScheme(trimmed)) {
      return { kind: "external" };
    }
    // Preserve leading `#` for Node.js package.json subpath imports (`#lib/c`)!
    const clean = trimmed.startsWith("#")
      ? (trimmed.split("?")[0] ?? "")
      : (trimmed.split(/[?#]/)[0] ?? "");
    if (!clean) return { kind: "external" };

    const fromAbs = NodePath.join(this.repoAbs, fromRel);
    const fromDirAbs = NodePath.dirname(fromAbs);

    // 1. Relative specifier (`./...`, `../...`)
    if (clean.startsWith("./") || clean.startsWith("../") || clean === "." || clean === "..") {
      const hit = this.tryResolveCandidateBase(NodePath.resolve(fromDirAbs, clean), isStylesheet);
      return hit ?? { kind: "unresolvable" };
    }

    // 2. Root-relative specifier (`/src/...`, `/@fs/...`, `/@vite/...`)
    if (clean.startsWith("/")) {
      if (
        clean.startsWith("/@vite/") ||
        clean.startsWith("/@react-refresh") ||
        clean.startsWith("/node_modules/") ||
        clean.includes("/.vite/deps/")
      ) {
        return { kind: "external" };
      }
      if (clean.startsWith("/@fs/")) {
        const fsPath = clean.slice("/@fs".length);
        if (hasNodeModulesSegment(fsPath)) return { kind: "external" };
        const hit = this.tryResolveCandidateBase(NodePath.resolve(fsPath), isStylesheet);
        return hit ?? { kind: "unresolvable" };
      }
      const relPart = clean.replace(/^\/+/, "");
      const rootCandidates: string[] = [this.repoAbs];
      let cur = fromDirAbs;
      while (cur !== this.repoAbs) {
        rootCandidates.push(cur);
        const parent = NodePath.dirname(cur);
        if (parent === cur) break;
        cur = parent;
      }
      const tsCfg = this.getTsConfigForDir(fromDirAbs);
      if (tsCfg) {
        if (!rootCandidates.includes(tsCfg.configDirAbs)) rootCandidates.push(tsCfg.configDirAbs);
        for (const bu of tsCfg.baseUrlAbsList) {
          if (!rootCandidates.includes(bu)) rootCandidates.push(bu);
        }
      }
      for (const rootDir of rootCandidates) {
        const hit = this.tryResolveCandidateBase(NodePath.resolve(rootDir, relPart), isStylesheet);
        if (hit) return hit;
      }
      return { kind: "unresolvable" };
    }

    // 3. CSS/SCSS bare `@import "tokens.css"` / `@use "vars"` resolves relative to the importing stylesheet first
    if (isStylesheet) {
      const relHit = this.tryResolveCandidateBase(
        NodePath.resolve(fromDirAbs, clean),
        isStylesheet,
      );
      if (relHit) return relHit;
    }

    // 4. Node.js `package.json` `#` subpath imports (`#lib/c`)
    if (clean.startsWith("#")) {
      const pkgHit = this.resolvePackageSubpathImport(fromDirAbs, clean, isStylesheet);
      if (pkgHit) return pkgHit;
    }

    // 5. tsconfig.json `paths` aliases (including `extends` and `references`; must resolve or fail open!)
    const tsCfg = this.getTsConfigForDir(fromDirAbs);
    if (tsCfg && tsCfg.rules.length > 0) {
      const matched = matchTsConfigPathRules(clean, tsCfg.rules);
      if (matched.matched) {
        for (const baseAbs of matched.candidateAbsBases) {
          const hit = this.tryResolveCandidateBase(baseAbs, isStylesheet);
          if (hit) return hit;
        }
        return { kind: "unresolvable" };
      }
    }

    // 6. tsconfig.json `baseUrl` resolution (only claim if file exists inside repo)
    if (tsCfg) {
      for (const bu of tsCfg.baseUrlAbsList) {
        const hit = this.tryResolveCandidateBase(NodePath.resolve(bu, clean), isStylesheet);
        if (hit) return hit;
      }
    }

    // 7. Only treat a bare specifier as external if it is a Node builtin OR resolves
    //    to an actual installed package under `node_modules/` outside repo source;
    //    workspace symlinks into the repo resolve via package.json exports/module/main;
    //    otherwise fail open (`unresolvable`).
    if (clean.startsWith("#")) return { kind: "unresolvable" };
    return this.resolveInstalledNodeModule(fromDirAbs, clean, isStylesheet);
  }

  /**
   * Compute the transitive static import closure (ESM import/export-from/import(),
   * CJS require(), and CSS/SCSS @import/@use/@forward/url()/composes) from seed repo files.
   */
  collectStaticImportClosure(
    seedRels: Iterable<string>,
    diagnostics: string[],
  ): { modules: string[]; unresolvable: boolean } {
    const visited = new Set<string>();
    const queue: string[] = [];
    for (const rel of seedRels) {
      if (!visited.has(rel)) {
        visited.add(rel);
        queue.push(rel);
      }
    }
    let unresolvable = false;

    while (queue.length > 0) {
      const curRel = queue.pop();
      if (!curRel) continue;

      const isStylesheet = STYLESHEET_EXT_RE.test(curRel);
      const isJsTs = /\.[cm]?[jt]sx?$/i.test(curRel);
      if (!isJsTs && !isStylesheet) {
        if (!PURE_LEAF_ASSET_EXT_RE.test(curRel)) {
          unresolvable = true;
          diagnostics.push(
            `${curRel}: unparsed SFC or non-JS/CSS module cannot have its static imports verified; failing open`,
          );
        }
        continue;
      }

      const code = this.readOriginal(curRel);
      if (code === undefined) continue;

      let specs: string[];
      const cachedImports = this.fileStaticImportsCache.get(curRel);
      if (cachedImports !== undefined && cachedImports.code === code) {
        if (cachedImports.unresolvable) unresolvable = true;
        for (const d of cachedImports.diagnostics) diagnostics.push(d);
        specs = cachedImports.specs;
      } else {
        let fileUnresolvable = false;
        const fileDiags: string[] = [];
        if (isJsTs) {
          const extracted = extractJsTsStaticImports(curRel, code);
          if (extracted.parseError) {
            fileUnresolvable = true;
            fileDiags.push(`${curRel}: failed to parse imports; failing open`);
            specs = [];
          } else {
            if (extracted.hasDynamicImport) {
              fileUnresolvable = true;
              fileDiags.push(
                `${curRel}: dynamic import/require or import.meta.glob detected; failing open`,
              );
            }
            specs = extracted.imports;
          }
        } else {
          specs = extractCssImports(code, SASS_EXT_RE.test(curRel));
        }
        if (this.fileStaticImportsCache.size >= 4000) this.fileStaticImportsCache.clear();
        this.fileStaticImportsCache.set(curRel, {
          code,
          specs,
          unresolvable: fileUnresolvable,
          diagnostics: fileDiags,
        });
        if (fileUnresolvable) unresolvable = true;
        for (const d of fileDiags) diagnostics.push(d);
      }

      for (const spec of specs) {
        const resolved = this.resolveStaticImport(curRel, spec, isStylesheet);
        if (resolved.kind === "repo") {
          if (!visited.has(resolved.rel)) {
            visited.add(resolved.rel);
            queue.push(resolved.rel);
          }
        } else if (resolved.kind === "repo_multi") {
          for (const rel of resolved.rels) {
            if (!visited.has(rel)) {
              visited.add(rel);
              queue.push(rel);
            }
          }
        } else if (resolved.kind === "unresolvable") {
          unresolvable = true;
          diagnostics.push(`${curRel}: static import "${spec}" could not be resolved`);
        }
      }
    }

    return { modules: [...visited].sort(), unresolvable };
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

  /**
   * Classify a bundle source or chunk input as a repository file, a recognizably
   * external file (node_modules, webpack externals, virtual modules), or
   * unprovable. Unprovable entries must fail open instead of being dropped or
   * fabricated into a wrong repository path.
   */
  private classifySource(
    rawSource: string,
    sourceRoot: string | undefined,
    mapDirAbs: string,
  ): SourceClassification {
    let s = rawSource.trim();
    const queryIdx = s.indexOf("?");
    if (queryIdx > 0) s = s.slice(0, queryIdx);
    if (s.includes("://")) s = stripSchemeAuthority(s);
    try {
      s = decodeURIComponent(s);
    } catch {
      // keep the raw form
    }
    if (s === "") return { kind: "unprovable" };
    if (
      s.includes('"') ||
      s.startsWith("<") ||
      s.charCodeAt(0) === 0 ||
      s.toLowerCase().startsWith("external")
    ) {
      return { kind: "external" };
    }
    // Scheme-prefixed virtual modules (virtual:app-config, node:fs, ...) are
    // not repository files. Windows drive paths (C:/ or C:\) stay absolute.
    if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(s) && !/^[A-Za-z]:[\\/]/.test(s)) {
      return { kind: "external" };
    }
    if (sourceRoot !== undefined && s.length > 0 && !s.startsWith("/") && !s.startsWith(".")) {
      const root = stripSchemeAuthority(sourceRoot).replace(/\/+$/, "");
      if (root.length > 0) {
        s = `${root}/${s}`;
      }
    }

    const resolvedAbs = NodePath.resolve(mapDirAbs, s);
    const sawNodeModules = hasNodeModulesSegment(resolvedAbs) || hasNodeModulesSegment(s);

    const candidates: string[] = [];
    const pushCandidate = (cand: string): void => {
      const posix = cand.replaceAll("\\", "/");
      if (!candidates.includes(posix)) candidates.push(posix);
    };
    if (NodePath.isAbsolute(s)) {
      pushCandidate(toPosixRelative(this.repoAbs, s));
    }
    pushCandidate(toPosixRelative(this.repoAbs, resolvedAbs));
    if (s.startsWith("/")) {
      const strippedLeading = NodePath.posix.normalize(s.replace(/^\/+/, ""));
      pushCandidate(strippedLeading);
      // Vite dev/build with a subdirectory root (e.g. `root: "web"`) can emit leading-slash
      // source paths like `/src/alpha.ts` while `mapDirAbs` is `<repo>/web/src`. Probe ancestor
      // directories of `mapDirAbs` inside the repo before falling back to an unverified path.
      let anc = NodePath.resolve(mapDirAbs);
      while (anc !== this.repoAbs) {
        const relAnc = toPosixRelative(this.repoAbs, anc);
        if (!isInsideRepoRel(relAnc)) break;
        pushCandidate(NodePath.posix.normalize(`${relAnc}/${strippedLeading}`));
        const parent = NodePath.dirname(anc);
        if (parent === anc) break;
        anc = parent;
      }
    }
    if (!NodePath.isAbsolute(s)) {
      pushCandidate(NodePath.posix.normalize(s));
    }

    const usable = candidates.filter((c) => isUsableRepoRel(c));
    for (const cand of usable) {
      if (this.readOriginal(cand) !== undefined) return { kind: "repo", rel: cand };
    }
    // Vite's worker Rollup sub-build (and HTTP-fetched maps whose disk directory depth is
    // unknown) can emit relative sources like `../web/src/worker.ts` relative to `dist/`
    // instead of `dist/assets/`. Accept the repo-relative suffix ONLY when that exact file
    // genuinely exists on disk inside the repository.
    if (!NodePath.isAbsolute(s) && /^(?:\.\.\/)+/.test(s)) {
      const stripped = NodePath.posix.normalize(s.replace(/^(?:\.\.\/)+/, ""));
      if (isUsableRepoRel(stripped) && this.readOriginal(stripped) !== undefined) {
        return { kind: "repo", rel: stripped };
      }
    }
    if (usable.length > 0) {
      const first = usable[0];
      if (first !== undefined) return { kind: "repo", rel: first };
    }
    if (sawNodeModules) return { kind: "external" };
    return { kind: "unprovable" };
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
    const external = url.split(/[?#]/)[0] ?? url;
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

  private getModuleSymbolIndex(rel: string): ModuleSymbolIndex | undefined {
    const code = this.readOriginal(rel);
    if (code === undefined) return undefined;
    const cached = this.moduleSymbolIndexCache.get(rel);
    if (cached !== undefined && cached.code === code) {
      return cached;
    }
    const built = buildModuleSymbolIndex(rel, code);
    if (this.moduleSymbolIndexCache.size >= 2000) {
      this.moduleSymbolIndexCache.clear();
    }
    this.moduleSymbolIndexCache.set(rel, built);
    return built;
  }

  private getPreparedMap(mapText: string, mapDirAbs: string): CachedPreparedMap {
    const byText = this.preparedMapByDir.get(mapDirAbs);
    const cached = byText?.get(mapText);
    if (cached !== undefined) {
      return cached;
    }
    const map = parseSourceMapText(mapText);
    const baseDiagnostics: string[] = [];
    const classified = map.sources.map((raw) =>
      this.classifySource(raw, map.sourceRoot, mapDirAbs),
    );
    const sourceRels: Array<string | undefined> = classified.map((c) =>
      c.kind === "repo" ? c.rel : undefined,
    );
    const seedModules = sortUnique(sourceRels.filter((r): r is string => r !== undefined));
    const closure = this.collectStaticImportClosure(seedModules, baseDiagnostics);
    const modules = closure.modules;
    let missingSourcemapBase = closure.unresolvable;
    if (map.sources.length === 0) {
      missingSourcemapBase = true;
      baseDiagnostics.push("source map lists no sources; inputs unproven");
    }
    if (classified.some((c) => c.kind === "unprovable")) {
      missingSourcemapBase = true;
      baseDiagnostics.push("source map lists a source that cannot be proven inside the repository");
    }
    const segmentedSourceIndices = new Set<number>();
    for (const line of map.lines) {
      for (const seg of line) {
        if (seg.sourceIdx === undefined) continue;
        segmentedSourceIndices.add(seg.sourceIdx);
      }
    }
    const sourceRelSet = new Set<string>(seedModules);
    const mapHasSourceSegments = segmentedSourceIndices.size > 0;
    const unsegmentedFunctionSources: string[] = [];
    for (let idx = 0; idx < sourceRels.length; idx++) {
      if (segmentedSourceIndices.has(idx)) continue;
      const rel = sourceRels[idx];
      if (rel === undefined || !/\.[cm]?[jt]sx?$/i.test(rel)) continue;
      const symIdx = this.getModuleSymbolIndex(rel);
      if (symIdx === undefined || symIdx.parseError || symIdx.hasFunctions) {
        if (!unsegmentedFunctionSources.includes(rel)) unsegmentedFunctionSources.push(rel);
      }
    }
    const prepared: CachedPreparedMap = {
      mapText,
      map,
      sourceRels,
      sourceRelSet,
      modules,
      missingSourcemapBase,
      mapHasSourceSegments,
      unsegmentedFunctionSources,
      baseDiagnostics,
      rangeCache: new Map(),
      seedClosureCache: new Map(),
      specTargetCache: new Map(),
    };
    if (this.preparedMapCount >= 256) {
      this.preparedMapByDir.clear();
      this.preparedMapCount = 0;
    }
    let dirMap = this.preparedMapByDir.get(mapDirAbs);
    if (dirMap === undefined) {
      dirMap = new Map();
      this.preparedMapByDir.set(mapDirAbs, dirMap);
    }
    dirMap.set(mapText, prepared);
    this.preparedMapCount += 1;
    return prepared;
  }

  private getBundleMeta(bundleCode: string): {
    id: number;
    starts: number[];
    hasExternalImports: boolean;
  } {
    const cached = this.bundleMetaCache.get(bundleCode);
    if (cached !== undefined) {
      return cached;
    }
    const starts = computeLineStarts(bundleCode);
    const hasExternalImports = /(?:^|[;}\n])\s*import(?:\s+|[{*"'])/.test(bundleCode);
    if (this.bundleMetaCache.size >= 256) {
      this.bundleMetaCache.clear();
    }
    this.nextBundleId += 1;
    const entry = { id: this.nextBundleId, starts, hasExternalImports };
    this.bundleMetaCache.set(bundleCode, entry);
    return entry;
  }

  private getOrigLineStarts(rel: string, code: string): number[] {
    const cached = this.origLineStartsCache.get(rel);
    if (cached !== undefined && cached.code === code) {
      return cached.starts;
    }
    const starts = computeLineStarts(code);
    if (this.origLineStartsCache.size >= 2000) {
      this.origLineStartsCache.clear();
    }
    this.origLineStartsCache.set(rel, { code, starts });
    return starts;
  }

  resolve(req: ResolveSourceMapRequest): SourceMapResolution {
    const diagnostics: string[] = [];
    const loaded = this.loadSourceMapText(req, diagnostics);
    if (loaded !== undefined) {
      try {
        const prepared = this.getPreparedMap(loaded.text, loaded.mapDirAbs);
        return this.resolveWithPreparedMap(req, prepared, diagnostics);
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

  private resolveWithPreparedMap(
    req: ResolveSourceMapRequest,
    prepared: CachedPreparedMap,
    diagnostics: string[],
  ): SourceMapResolution {
    const { map, sourceRels, modules, mapHasSourceSegments } = prepared;
    for (const d of prepared.baseDiagnostics) diagnostics.push(d);
    const functions = new Set<string>();
    let missingSourcemap = prepared.missingSourcemapBase;

    const bundleMeta = this.getBundleMeta(req.bundleCode);
    const bundleStarts = bundleMeta.starts;
    const startsFor = (rel: string, code: string): number[] => this.getOrigLineStarts(rel, code);

    const resolvePoint = (
      origCode: string,
      offset: number,
      rel: string,
      v8FunctionName: string | undefined,
      skipBackwardProbe: boolean,
    ): string => {
      let relCache = this.resolvePointCache.get(rel);
      if (relCache === undefined || relCache.code !== origCode) {
        if (this.resolvePointCache.size >= 2000) this.resolvePointCache.clear();
        relCache = { code: origCode, entries: new Map() };
        this.resolvePointCache.set(rel, relCache);
      }
      const cacheKey = `${offset}\0${v8FunctionName ?? ""}\0${skipBackwardProbe ? 1 : 0}`;
      const hit = relCache.entries.get(cacheKey);
      if (hit !== undefined) return hit;

      const compute = (): string => {
        const clamped = Math.max(0, Math.min(offset, origCode.length));
        const forwardEnd = Math.min(clamped + 1, origCode.length);
        const forward =
          forwardEnd > clamped
            ? this.hasher.resolveSymbolAtRange(origCode, clamped, forwardEnd, rel, v8FunctionName)
            : "<module>";
        if (forward !== "<module>") return forward;
        if (v8FunctionName === "<instance_members_initializer>") return forward;
        // Never probe backward across a boundary immediately following a subtracted
        // zero-count range (`afterHole === true`), because `offset - 1` can land on
        // the closing brace of the preceding unexecuted function.
        if (!skipBackwardProbe && clamped > 0) {
          const backward = this.hasher.resolveSymbolAtRange(
            origCode,
            clamped - 1,
            clamped,
            rel,
            undefined,
          );
          if (backward !== "<module>") return backward;
        }
        // Governing segments often point at the `export` keyword (col 0) before
        // the declaration span begins. Probe word starts later on the same line
        // (for example `function` in `export function add`) only for named/non-top-level
        // executed ranges so top-level `const unused = () => {}` bindings never probe
        // into an unexecuted function body whose count=0 range was subtracted out.
        if (v8FunctionName === "") return "<module>";
        const newlineIdx = origCode.indexOf("\n", clamped);
        const lineEnd = newlineIdx === -1 ? origCode.length : newlineIdx;
        let probes = 0;
        for (let i = clamped + 1; i < lineEnd && probes < 8; i++) {
          const ch = origCode[i] ?? "";
          const isWordStart =
            /[A-Za-z_$]/.test(ch) && !/[A-Za-z0-9_$]/.test(origCode[i - 1] ?? " ");
          if (!isWordStart) continue;
          probes += 1;
          const probed = this.hasher.resolveSymbolAtRange(origCode, i, i + 1, rel, undefined);
          if (probed !== "<module>") return probed;
        }
        return "<module>";
      };

      const resolved = compute();
      relCache.entries.set(cacheKey, resolved);
      return resolved;
    };

    const ranges = req.executedRanges ?? [];
    let anyMappedSegment = false;
    const touchedModules = new Set<string>();
    for (const range of ranges) {
      if (
        range.startOffset < 0 ||
        range.endOffset < range.startOffset ||
        range.startOffset > req.bundleCode.length
      ) {
        missingSourcemap = true;
        diagnostics.push("executed range lies outside the bundle; inputs unproven");
        continue;
      }
      const rangeKey = `${bundleMeta.id}:${range.startOffset}:${range.endOffset}:${range.functionName ?? ""}:${range.skipGoverningSegment === true ? 1 : 0}`;
      let cachedRange = prepared.rangeCache.get(rangeKey);
      if (cachedRange === undefined) {
        let effStart = range.startOffset;
        let effEnd = Math.min(range.endOffset, req.bundleCode.length);
        // Trim leading/trailing whitespace so indentation-only gaps between functions
        // (where bundlers like esbuild emit a col-0 segment for the next function's line)
        // never falsely attribute an adjacent count=0 function.
        while (effStart < effEnd && /\s/.test(req.bundleCode[effStart] ?? "")) effStart += 1;
        while (effEnd > effStart && /\s/.test(req.bundleCode[effEnd - 1] ?? "")) effEnd -= 1;
        const rangeTouched = new Set<string>();
        const rangeFuncs = new Set<string>();
        const rangeDiags: string[] = [];
        let rangeMapped = false;
        if (effStart < effEnd) {
          const startPos = offsetToLineCol(bundleStarts, req.bundleCode.length, effStart);
          const endPos = offsetToLineCol(bundleStarts, req.bundleCode.length, effEnd);
          // Unmapped wrapper ranges and ranges into external (node_modules)
          // sources prove nothing about repository code and never force fail-open
          // on their own; repository segments inside real ranges still resolve.
          const seenOffsets = new Set<string>();
          for (const seg of segmentsInRange(
            map,
            startPos,
            endPos,
            range.skipGoverningSegment === true,
          )) {
            if (seg.sourceIdx === undefined) continue;
            rangeMapped = true;
            const rel = sourceRels[seg.sourceIdx];
            if (rel === undefined) continue;
            rangeTouched.add(rel);
            const origCode = this.readOriginal(rel);
            if (origCode === undefined) {
              rangeFuncs.add(`${rel}::${UNMAPPED_SYMBOL}`);
              rangeDiags.push(`${rel}: original source unreadable; failing open per file`);
              continue;
            }
            const starts = startsFor(rel, origCode);
            const origOffset = lineColToOffset(
              starts,
              origCode,
              seg.origLine ?? 0,
              seg.origCol ?? 0,
            );
            const posKey = `${seg.sourceIdx}:${origOffset}`;
            if (seenOffsets.has(posKey)) continue;
            seenOffsets.add(posKey);
            const symbol = resolvePoint(
              origCode,
              origOffset,
              rel,
              range.functionName,
              range.skipGoverningSegment === true,
            );
            if (symbol !== "<module>") {
              rangeFuncs.add(`${rel}::${symbol}`);
            } else if (
              range.functionName !== undefined &&
              range.functionName !== "" &&
              range.functionName !== "<instance_members_initializer>"
            ) {
              // A named executed function whose segment still cannot pin to a
              // canonical symbol must fail open per file instead of dropping.
              rangeFuncs.add(`${rel}::${UNMAPPED_SYMBOL}`);
              rangeDiags.push(
                `${rel}: executed segment could not pin a symbol; failing open per file`,
              );
            }
          }
        }
        cachedRange = {
          anyMappedSegment: rangeMapped,
          touchedModules: [...rangeTouched],
          functions: [...rangeFuncs],
          diagnostics: rangeDiags,
        };
        if (prepared.rangeCache.size >= 50_000) prepared.rangeCache.clear();
        prepared.rangeCache.set(rangeKey, cachedRange);
      }
      if (cachedRange.anyMappedSegment) anyMappedSegment = true;
      for (const rel of cachedRange.touchedModules) touchedModules.add(rel);
      for (const fn of cachedRange.functions) functions.add(fn);
      for (const d of cachedRange.diagnostics) diagnostics.push(d);
    }
    if (ranges.length > 0 && !anyMappedSegment && !mapHasSourceSegments) {
      missingSourcemap = true;
      diagnostics.push("source map has no source segments; executed ranges unprovable");
    }

    if (ranges.length > 0) {
      // Bundlers such as Rolldown (Vite 8) and esbuild can inline a function completely
      // into its caller so the callee file appears in sources[] with zero VLQ segments,
      // or inline one direct call site while retaining an uninlined copy for a value
      // reference elsewhere in the chunk. Fail open per file for any unsegmented repo
      // source that defines functions, AND compute the transitive static symbol-call
      // closure from executed symbols across symbols tracked in this chunk.
      for (const unsegRel of prepared.unsegmentedFunctionSources) {
        functions.add(`${unsegRel}::${UNMAPPED_SYMBOL}`);
      }
      this.expandStaticSymbolClosure(
        functions,
        touchedModules,
        prepared,
        bundleMeta.hasExternalImports,
      );
    }

    return {
      modules,
      functions: [...functions].sort(),
      missingSourcemap,
      diagnostics,
    };
  }

  private expandStaticSymbolClosure(
    functions: Set<string>,
    touchedModules: ReadonlySet<string>,
    prepared: CachedPreparedMap,
    bundleHasExternalImports: boolean,
  ): void {
    const isTrackedInThisChunk = (rel: string): boolean =>
      prepared.sourceRelSet.has(rel) || !bundleHasExternalImports;

    const resolveRepoTargets = (fromRel: string, spec: string): string[] => {
      const ck = `${fromRel}\0${spec}`;
      const hit = prepared.specTargetCache.get(ck);
      if (hit !== undefined) return hit;
      const res = this.resolveStaticImport(fromRel, spec, false);
      const out = res.kind === "repo" ? [res.rel] : res.kind === "repo_multi" ? res.rels : [];
      prepared.specTargetCache.set(ck, out);
      return out;
    };

    const computeSingleSeedClosure = (seedRel: string, seedSymKey: string): string[] => {
      const cacheKey = `${bundleHasExternalImports ? 1 : 0}\0${seedRel}\0${seedSymKey}`;
      const cached = prepared.seedClosureCache.get(cacheKey);
      if (cached !== undefined) return cached;

      const added = new Set<string>();
      const work: Array<{ rel: string; symKey: string }> = [{ rel: seedRel, symKey: seedSymKey }];
      const visited = new Set<string>([`${seedRel}\0${seedSymKey}`]);
      const enqueue = (rel: string, symKey: string): void => {
        const k = `${rel}\0${symKey}`;
        if (visited.has(k)) return;
        visited.add(k);
        work.push({ rel, symKey });
      };

      const resolveExportedSymbol = (
        targetRel: string,
        exportName: string,
        exportSeen: Set<string>,
      ): boolean => {
        const ek = `${targetRel}\0${exportName}`;
        if (exportSeen.has(ek)) return true;
        exportSeen.add(ek);

        const tIdx = this.getModuleSymbolIndex(targetRel);
        if (tIdx === undefined || tIdx.parseError) {
          if (isTrackedInThisChunk(targetRel)) added.add(`${targetRel}::${UNMAPPED_SYMBOL}`);
          return true;
        }

        const exp = tIdx.exports.get(exportName);
        if (exp !== undefined) {
          if (exp.kind === "local") {
            const sym = tIdx.symbols.get(exp.localName);
            if (sym !== undefined) {
              if (sym.symbolNames.length === 0) {
                enqueue(targetRel, exp.localName);
                enqueue(targetRel, "<module>");
              } else if (isTrackedInThisChunk(targetRel)) {
                for (const sn of sym.symbolNames) {
                  added.add(`${targetRel}::${sn}`);
                }
                enqueue(targetRel, exp.localName);
                enqueue(targetRel, "<module>");
              }
              return true;
            }
            const imported = tIdx.imports.get(exp.localName);
            if (imported !== undefined) {
              followImportBinding(targetRel, imported, undefined, true, exportSeen);
              return true;
            }
            if (tIdx.hasFunctions && isTrackedInThisChunk(targetRel)) {
              added.add(`${targetRel}::${UNMAPPED_SYMBOL}`);
            }
            return true;
          }
          if (exp.kind === "reexport") {
            let resolvedAny = false;
            for (const nextRel of resolveRepoTargets(targetRel, exp.specifier)) {
              if (resolveExportedSymbol(nextRel, exp.importedName, exportSeen)) {
                resolvedAny = true;
              }
            }
            return resolvedAny;
          }
          // namespaceReexport (`export * as ns from "./sub"`)
          for (const nextRel of resolveRepoTargets(targetRel, exp.specifier)) {
            if (isTrackedInThisChunk(nextRel)) added.add(`${nextRel}::${UNMAPPED_SYMBOL}`);
          }
          return true;
        }

        for (const starSpec of tIdx.starReexports) {
          for (const nextRel of resolveRepoTargets(targetRel, starSpec)) {
            if (resolveExportedSymbol(nextRel, exportName, exportSeen)) {
              return true;
            }
          }
        }

        // CommonJS / dynamic export fallback: fail open per file if the target defines functions
        // inside this chunk.
        if (tIdx.hasFunctions && isTrackedInThisChunk(targetRel)) {
          added.add(`${targetRel}::${UNMAPPED_SYMBOL}`);
        }
        return false;
      };

      const followImportBinding = (
        fromRel: string,
        binding: ModuleImportBinding,
        memberProps: readonly string[] | undefined,
        escapedNamespace: boolean,
        exportSeen: Set<string>,
      ): void => {
        const targetRels = resolveRepoTargets(fromRel, binding.specifier);
        if (targetRels.length === 0) return;
        if (binding.kind === "named") {
          for (const tr of targetRels) {
            resolveExportedSymbol(tr, binding.importedName, exportSeen);
          }
          return;
        }
        if (binding.kind === "default") {
          for (const tr of targetRels) {
            resolveExportedSymbol(tr, "default", exportSeen);
          }
          return;
        }
        // Namespace import (`import * as ns from "..."`)
        if (escapedNamespace || !memberProps || memberProps.length === 0) {
          for (const tr of targetRels) {
            if (!isTrackedInThisChunk(tr)) continue;
            const tIdx = this.getModuleSymbolIndex(tr);
            if (tIdx === undefined || tIdx.parseError || tIdx.hasFunctions) {
              added.add(`${tr}::${UNMAPPED_SYMBOL}`);
            }
          }
          return;
        }
        for (const tr of targetRels) {
          for (const prop of memberProps) {
            resolveExportedSymbol(tr, prop, exportSeen);
          }
        }
      };

      while (work.length > 0) {
        const item = work.pop();
        if (!item) continue;
        if (!/\.[cm]?[jt]sx?$/i.test(item.rel)) continue;
        const idx = this.getModuleSymbolIndex(item.rel);
        if (idx === undefined || idx.parseError) {
          if (isTrackedInThisChunk(item.rel)) added.add(`${item.rel}::${UNMAPPED_SYMBOL}`);
          continue;
        }
        const entry = idx.symbols.get(item.symKey);
        if (entry === undefined) continue;

        for (const refName of entry.refs) {
          const imported = idx.imports.get(refName);
          if (imported !== undefined) {
            const props =
              imported.kind === "namespace"
                ? entry.memberRefs.filter((m) => m.obj === refName).map((m) => m.prop)
                : undefined;
            followImportBinding(
              item.rel,
              imported,
              props,
              entry.directValueRefs.has(refName),
              new Set<string>(),
            );
            continue;
          }
          const localSym = idx.symbols.get(refName);
          if (localSym !== undefined) {
            if (localSym.symbolNames.length === 0) {
              enqueue(item.rel, refName);
            } else if (isTrackedInThisChunk(item.rel)) {
              for (const sn of localSym.symbolNames) {
                added.add(`${item.rel}::${sn}`);
              }
              enqueue(item.rel, refName);
            }
          }
        }
      }

      const out = [...added];
      if (prepared.seedClosureCache.size >= 20_000) prepared.seedClosureCache.clear();
      prepared.seedClosureCache.set(cacheKey, out);
      return out;
    };

    const seeds: Array<{ rel: string; symKey: string }> = [];
    for (const edge of functions) {
      const sep = edge.lastIndexOf("::");
      if (sep <= 0) continue;
      const rel = edge.slice(0, sep);
      const sym = edge.slice(sep + 2);
      if (sym === UNMAPPED_SYMBOL) continue;
      seeds.push({ rel, symKey: sym });
    }
    for (const rel of touchedModules) {
      seeds.push({ rel, symKey: "<module>" });
    }

    for (const { rel, symKey } of seeds) {
      for (const edge of computeSingleSeedClosure(rel, symKey)) {
        functions.add(edge);
      }
    }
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
    const bundleHash = sha256Hex(req.bundleCode);
    if (req.servedSha256 !== undefined && req.servedSha256 !== bundleHash) {
      diagnostics.push("esbuild metafile does not bind to the served chunk hash");
      return undefined;
    }
    const toRepoKey = (value: string): string => {
      const posix = value.replaceAll("\\", "/");
      if (NodePath.isAbsolute(value)) {
        const rel = toPosixRelative(this.repoAbs, value);
        return isInsideRepoRel(rel) ? rel : posix;
      }
      return NodePath.posix.normalize(posix.replace(/^\.\//, ""));
    };
    const rawWanted = req.outputPath ?? req.bundlePath;
    const wantedKey = rawWanted !== undefined ? toRepoKey(rawWanted) : undefined;
    const wantedBase = wantedKey !== undefined ? NodePath.posix.basename(wantedKey) : undefined;
    const wantedIsRel =
      wantedKey !== undefined &&
      isInsideRepoRel(wantedKey) &&
      !wantedKey.startsWith("/") &&
      wantedKey.includes("/");

    type OutputEntry = {
      key: string;
      bytes: number;
      inputs: string[];
      entryPoint: string | undefined;
      sha256: string | undefined;
    };
    const entries: OutputEntry[] = [];
    for (const [key, value] of Object.entries(outputs)) {
      if (!isRecord(value)) continue;
      const bytes = value["bytes"];
      const inputsRaw = value["inputs"];
      const inputs = isRecord(inputsRaw) ? Object.keys(inputsRaw) : [];
      const entryPointRaw = value["entryPoint"];
      const entryPoint = typeof entryPointRaw === "string" ? entryPointRaw : undefined;
      const shaRaw = value["sha256"];
      const sha256 = typeof shaRaw === "string" ? shaRaw : shaRaw === undefined ? undefined : "";
      entries.push({
        key: toRepoKey(key),
        bytes: typeof bytes === "number" ? bytes : -1,
        inputs,
        entryPoint,
        sha256,
      });
    }
    const hashMatches = (e: OutputEntry): boolean =>
      e.sha256 === undefined || e.sha256 === bundleHash;

    // Bind by normalized repository-relative output path first. Basename-only
    // matching is accepted solely when the wanted path itself has no usable
    // relative form, and only when it is unambiguous.
    let pool: OutputEntry[];
    if (wantedIsRel && wantedKey !== undefined) {
      pool = entries.filter(
        (e) => e.key === wantedKey && e.bytes === bundleBytes && hashMatches(e),
      );
    } else if (wantedBase !== undefined) {
      pool = entries.filter(
        (e) =>
          NodePath.posix.basename(e.key) === wantedBase &&
          e.bytes === bundleBytes &&
          hashMatches(e),
      );
    } else {
      pool = entries.filter((e) => e.bytes === bundleBytes && hashMatches(e));
    }
    if (pool.length !== 1) {
      diagnostics.push(
        pool.length === 0
          ? "esbuild metafile does not bind to the served chunk bytes"
          : "esbuild metafile binding is ambiguous for the served chunk",
      );
      return undefined;
    }
    const bound = pool[0];
    if (bound === undefined) return undefined;
    if (bound.inputs.length === 0) {
      diagnostics.push("esbuild metafile chunk lists no inputs; inputs unproven");
      return { modules: [], functions: [], missingSourcemap: true, diagnostics };
    }

    // Build lookup over metafile.inputs so we transitively walk `inputs[file].imports`
    // and capture 100%-inlined constants/modules omitted from `outputs[chunk].inputs`.
    const metaInputImports = new Map<string, Array<{ path: string; external: boolean }>>();
    const metaInputsRaw = parsed["inputs"];
    if (isRecord(metaInputsRaw)) {
      for (const [inKey, inVal] of Object.entries(metaInputsRaw)) {
        if (!isRecord(inVal) || !Array.isArray(inVal["imports"])) continue;
        const list: Array<{ path: string; external: boolean }> = [];
        for (const imp of inVal["imports"]) {
          if (isRecord(imp) && typeof imp["path"] === "string" && imp["path"].length > 0) {
            list.push({ path: imp["path"], external: imp["external"] === true });
          }
        }
        if (list.length > 0) {
          metaInputImports.set(inKey, list);
          const normKey = toRepoKey(inKey);
          if (!metaInputImports.has(normKey)) metaInputImports.set(normKey, list);
        }
      }
    }

    const moduleSet = new Set<string>();
    const visitedInputs = new Set<string>();
    const queue: string[] = [...bound.inputs];
    if (bound.entryPoint !== undefined && !queue.includes(bound.entryPoint)) {
      queue.push(bound.entryPoint);
    }
    let missingSourcemap = false;

    while (queue.length > 0) {
      const input = queue.pop();
      if (input === undefined) continue;
      const normInput = toRepoKey(input);
      if (visitedInputs.has(normInput)) continue;
      visitedInputs.add(normInput);

      const classified = this.classifySource(input, undefined, this.repoAbs);
      if (classified.kind === "repo") {
        moduleSet.add(classified.rel);
      } else if (classified.kind === "unprovable") {
        missingSourcemap = true;
        diagnostics.push("esbuild metafile lists an input outside the repository");
      }

      // Continue BFS across `metafile.inputs[path].imports` even through external /
      // `node_modules` intermediaries so all transitively reachable repo source files
      // (including inlined constants absent from `outputs[].inputs`) are recorded.
      const nextImports =
        metaInputImports.get(input) ??
        metaInputImports.get(normInput) ??
        (classified.kind === "repo" ? metaInputImports.get(classified.rel) : undefined);
      if (nextImports) {
        for (const imp of nextImports) {
          const nextNorm = toRepoKey(imp.path);
          if (visitedInputs.has(nextNorm)) continue;
          if (imp.external) {
            const hasGraphNode = metaInputImports.has(imp.path) || metaInputImports.has(nextNorm);
            if (!hasGraphNode) {
              const impClass = this.classifySource(imp.path, undefined, this.repoAbs);
              if (impClass.kind !== "repo" || !this.fileExistsInRepo(impClass.rel)) continue;
            }
          }
          queue.push(imp.path);
        }
      }
    }

    const cssClosure = this.collectStaticImportClosure(
      [...moduleSet].filter((m) => STYLESHEET_EXT_RE.test(m)),
      diagnostics,
    );
    for (const m of cssClosure.modules) moduleSet.add(m);
    if (cssClosure.unresolvable) missingSourcemap = true;

    const modules = [...moduleSet].sort();
    return {
      modules,
      functions: modules.map((rel) => `${rel}::${UNMAPPED_SYMBOL}`),
      missingSourcemap,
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
      imports: string[] | undefined;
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
            : undefined,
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

    if (entry.imports === undefined) {
      diagnostics.push("Vite moduleGraph entry has no valid imports list");
      return undefined;
    }

    const modules: string[] = [];
    let missingSourcemap = false;
    const servedClassified = this.classifySource(req.servedUrl, undefined, this.repoAbs);
    if (servedClassified.kind === "repo") {
      modules.push(servedClassified.rel);
    } else if (servedClassified.kind === "unprovable") {
      missingSourcemap = true;
      diagnostics.push("Vite served module cannot be proven inside the repository");
    }
    for (const input of entry.imports) {
      const classified = this.classifySource(input, undefined, this.repoAbs);
      if (classified.kind === "repo") {
        if (!modules.includes(classified.rel)) modules.push(classified.rel);
      } else if (classified.kind === "unprovable") {
        missingSourcemap = true;
        diagnostics.push("Vite moduleGraph lists an import outside the repository");
      }
    }
    modules.sort();
    if (modules.length === 0) missingSourcemap = true;
    return {
      modules,
      functions: modules.map((rel) => `${rel}::${UNMAPPED_SYMBOL}`),
      missingSourcemap,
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
