import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { parseSync } from "oxc-parser";
import { transform as oxcTransform } from "oxc-transform";
import type { AstHasherPort, FileHashes, TestFileBodyHashes } from "../../domain/types.ts";

interface TsConfigCompilerOptions {
  experimentalDecorators?: boolean | undefined;
  emitDecoratorMetadata?: boolean | undefined;
  useDefineForClassFields?: boolean | undefined;
  verbatimModuleSyntax?: boolean | undefined;
  importsNotUsedAsValues?: string | undefined;
  jsx?: string | undefined;
  jsxFactory?: string | undefined;
  jsxFragmentFactory?: string | undefined;
  jsxImportSource?: string | undefined;
}

/**
 * Only strip source-location and comment metadata from post-transform JavaScript ASTs.
 * Never strip semantic JS fields like `optional` (`a?.b?.c`), `static`, `computed`,
 * `async`, `generator`, `decorators`, or `TemplateElement.value.raw`.
 */
const SKIP_KEYS = new Set([
  "start",
  "end",
  "span",
  "loc",
  "range",
  "trailingComments",
  "leadingComments",
  "comments",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readString(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  return typeof v === "string" ? v : undefined;
}

function readBoolean(obj: Record<string, unknown>, key: string): boolean | undefined {
  const v = obj[key];
  return typeof v === "boolean" ? v : undefined;
}

function readNumber(obj: Record<string, unknown>, key: string): number | undefined {
  const v = obj[key];
  return typeof v === "number" ? v : undefined;
}

/**
 * Convert a UTF-16 code-unit offset (JavaScript string index / V8 coverage offset)
 * into a UTF-8 byte offset in the encoded source string.
 */
export function utf16ToUtf8Offset(code: string, utf16Offset: number): number {
  const clamped = Math.max(0, Math.min(utf16Offset, code.length));
  let bytes = 0;
  for (let i = 0; i < clamped; i++) {
    const cu = code.charCodeAt(i);
    if (cu <= 0x7f) {
      bytes += 1;
    } else if (cu <= 0x7ff) {
      bytes += 2;
    } else if (cu >= 0xd800 && cu <= 0xdbff && i + 1 < clamped) {
      const next = code.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i++;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/**
 * Convert a UTF-8 byte offset into a UTF-16 code-unit offset (JavaScript string index).
 */
export function utf8ToUtf16Offset(code: string, utf8Offset: number): number {
  if (utf8Offset <= 0) return 0;
  let bytes = 0;
  let i = 0;
  while (i < code.length && bytes < utf8Offset) {
    const cu = code.charCodeAt(i);
    if (cu <= 0x7f) {
      bytes += 1;
      i += 1;
    } else if (cu <= 0x7ff) {
      bytes += 2;
      i += 1;
    } else if (cu >= 0xd800 && cu <= 0xdbff && i + 1 < code.length) {
      const next = code.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 2;
      } else {
        bytes += 3;
        i += 1;
      }
    } else {
      bytes += 3;
      i += 1;
    }
  }
  return i;
}

export interface IndexedSymbolSpan {
  name: string;
  start: number;
  end: number;
  isClassInitializer: boolean;
}

export function collectSymbolSpans(program: unknown): IndexedSymbolSpan[] {
  const spans: IndexedSymbolSpan[] = [];
  const rawBody = isRecord(program) && Array.isArray(program["body"]) ? program["body"] : [];

  const pushSpan = (
    name: string,
    node: Record<string, unknown>,
    isClassInitializer = false,
  ): void => {
    const start = readNumber(node, "start");
    const end = readNumber(node, "end");
    if (start === undefined || end === undefined || end < start) return;
    spans.push({ name, start, end, isClassInitializer });
  };

  const walkNested = (node: unknown): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) walkNested(item);
      return;
    }
    if (!isRecord(node)) return;

    if (node["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(node["id"]);
      if (name) pushSpan(name, node);
    } else if (node["type"] === "FunctionExpression") {
      const innerName = getIdentifierName(node["id"]);
      if (innerName) pushSpan(innerName, node);
    } else if (node["type"] === "VariableDeclarator" && isFunctionLike(node["init"])) {
      const name = getIdentifierName(node["id"]);
      if (name && isRecord(node["init"])) {
        pushSpan(name, node["init"]);
      }
    } else if (node["type"] === "ClassDeclaration" || node["type"] === "ClassExpression") {
      walkClass(node, false);
      return;
    } else if (node["type"] === "MethodDefinition") {
      const mname = getPropertyKeyName(node["key"]);
      if (mname) {
        pushSpan(mname, node);
        if (isRecord(node["value"])) pushSpan(mname, node["value"]);
      }
    } else if (node["type"] === "Property" && isFunctionLike(node["value"])) {
      const pname = getPropertyKeyName(node["key"]);
      if (pname && isRecord(node["value"])) pushSpan(pname, node["value"]);
    }

    for (const [k, v] of Object.entries(node)) {
      if (SKIP_KEYS.has(k)) continue;
      if (v && typeof v === "object") walkNested(v);
    }
  };

  const walkClass = (clsNode: Record<string, unknown>, isDefaultExport: boolean): void => {
    const className = getIdentifierName(clsNode["id"]) ?? (isDefaultExport ? "default" : undefined);
    const bodyNode = clsNode["body"];
    const classBody = isRecord(bodyNode) && Array.isArray(bodyNode["body"]) ? bodyNode["body"] : [];
    let hasConstructor = false;
    for (const member of classBody) {
      if (!isRecord(member)) continue;
      if (
        member["type"] === "MethodDefinition" &&
        getPropertyKeyName(member["key"]) === "constructor"
      ) {
        hasConstructor = true;
        break;
      }
    }
    const initTarget = hasConstructor && className ? `${className}.constructor` : "<module>";
    pushSpan(initTarget, clsNode, true);

    for (const member of classBody) {
      if (!isRecord(member)) continue;
      if (member["type"] === "MethodDefinition") {
        const mname = getPropertyKeyName(member["key"]);
        if (mname) {
          const sym = className ? `${className}.${mname}` : mname;
          pushSpan(sym, member);
          if (isRecord(member["value"])) {
            pushSpan(sym, member["value"]);
            walkNested(member["value"]["body"]);
          }
          continue;
        }
      } else if (member["type"] === "PropertyDefinition" || member["type"] === "StaticBlock") {
        pushSpan(initTarget, member, true);
        continue;
      }
      walkNested(member);
    }
  };

  for (const rawItem of rawBody) {
    if (!isRecord(rawItem)) continue;
    const isDefault = rawItem["type"] === "ExportDefaultDeclaration";
    const isNamed = rawItem["type"] === "ExportNamedDeclaration";
    const decl = rawItem["declaration"];
    const stmt = (isDefault || isNamed) && isRecord(decl) ? decl : rawItem;

    if (isDefault && isFunctionLike(stmt)) {
      const explicitName = getIdentifierName(stmt["id"]);
      pushSpan(explicitName ?? "default", stmt);
      walkNested(stmt["body"]);
      continue;
    }

    if (stmt["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(stmt["id"]) ?? "default";
      pushSpan(name, stmt);
      walkNested(stmt["body"]);
      continue;
    }

    if (stmt["type"] === "ClassDeclaration" || (isDefault && stmt["type"] === "ClassExpression")) {
      walkClass(stmt, isDefault);
      continue;
    }

    walkNested(rawItem);
  }

  return spans;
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
        i++;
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
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i++;
      continue;
    }
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, "$1");
}

function resolveExtendsPath(fromFile: string, ext: string): string | undefined {
  const dir = NodePath.dirname(fromFile);
  if (ext.startsWith(".") || NodePath.isAbsolute(ext)) {
    const base = NodePath.resolve(dir, ext);
    if (NodeFS.existsSync(base) && NodeFS.statSync(base).isFile()) return base;
    if (NodeFS.existsSync(`${base}.json`)) return `${base}.json`;
    const nested = NodePath.join(base, "tsconfig.json");
    if (NodeFS.existsSync(nested)) return nested;
    return undefined;
  }
  // Walk up node_modules for package-based extends
  let cur = dir;
  while (true) {
    const nm = NodePath.join(cur, "node_modules", ext);
    if (NodeFS.existsSync(nm) && NodeFS.statSync(nm).isFile()) return nm;
    if (NodeFS.existsSync(`${nm}.json`)) return `${nm}.json`;
    const pkgTsconfig = NodePath.join(nm, "tsconfig.json");
    if (NodeFS.existsSync(pkgTsconfig)) return pkgTsconfig;
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return undefined;
}

function extractCompilerOptions(raw: unknown): TsConfigCompilerOptions {
  if (!isRecord(raw)) return {};
  return {
    experimentalDecorators: readBoolean(raw, "experimentalDecorators"),
    emitDecoratorMetadata: readBoolean(raw, "emitDecoratorMetadata"),
    useDefineForClassFields: readBoolean(raw, "useDefineForClassFields"),
    verbatimModuleSyntax: readBoolean(raw, "verbatimModuleSyntax"),
    importsNotUsedAsValues: readString(raw, "importsNotUsedAsValues"),
    jsx: readString(raw, "jsx"),
    jsxFactory: readString(raw, "jsxFactory"),
    jsxFragmentFactory: readString(raw, "jsxFragmentFactory"),
    jsxImportSource: readString(raw, "jsxImportSource"),
  };
}

function mergeDefinedOptions(
  parent: TsConfigCompilerOptions,
  child: TsConfigCompilerOptions,
): TsConfigCompilerOptions {
  return {
    experimentalDecorators: child.experimentalDecorators ?? parent.experimentalDecorators,
    emitDecoratorMetadata: child.emitDecoratorMetadata ?? parent.emitDecoratorMetadata,
    useDefineForClassFields: child.useDefineForClassFields ?? parent.useDefineForClassFields,
    verbatimModuleSyntax: child.verbatimModuleSyntax ?? parent.verbatimModuleSyntax,
    importsNotUsedAsValues: child.importsNotUsedAsValues ?? parent.importsNotUsedAsValues,
    jsx: child.jsx ?? parent.jsx,
    jsxFactory: child.jsxFactory ?? parent.jsxFactory,
    jsxFragmentFactory: child.jsxFragmentFactory ?? parent.jsxFragmentFactory,
    jsxImportSource: child.jsxImportSource ?? parent.jsxImportSource,
  };
}

function loadTsConfigFile(filePath: string, seen: Set<string>): TsConfigCompilerOptions {
  const abs = NodePath.resolve(filePath);
  if (seen.has(abs) || !NodeFS.existsSync(abs)) return {};
  seen.add(abs);
  try {
    const rawText = NodeFS.readFileSync(abs, "utf-8");
    const parsed: unknown = JSON.parse(stripJsonComments(rawText));
    if (!isRecord(parsed)) return {};

    let inherited: TsConfigCompilerOptions = {};
    const ext = parsed["extends"];
    const extList = typeof ext === "string" ? [ext] : Array.isArray(ext) ? ext : [];
    for (const item of extList) {
      if (typeof item !== "string") continue;
      const target = resolveExtendsPath(abs, item);
      if (target) {
        inherited = mergeDefinedOptions(inherited, loadTsConfigFile(target, seen));
      }
    }

    const own = extractCompilerOptions(parsed["compilerOptions"]);
    return mergeDefinedOptions(inherited, own);
  } catch {
    return {};
  }
}

function loadTsConfig(repoRoot: string): TsConfigCompilerOptions {
  let cur = NodePath.resolve(repoRoot);
  while (true) {
    const tsconfigPath = NodePath.join(cur, "tsconfig.json");
    if (NodeFS.existsSync(tsconfigPath)) {
      return loadTsConfigFile(tsconfigPath, new Set());
    }
    if (NodeFS.existsSync(NodePath.join(cur, ".git"))) break;
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return {};
}

function canonicalize(value: unknown): unknown {
  if (typeof value === "bigint") return `${value}n`;
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value) {
      if (isRecord(item) && item["type"] === "EmptyStatement") continue;
      out.push(canonicalize(item));
    }
    return out;
  }
  if (!isRecord(value)) return value;
  const isLiteral = value["type"] === "Literal";
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value).sort()) {
    if (SKIP_KEYS.has(key)) continue;
    // Strip raw quote formatting on Literal nodes only; preserve TemplateElement.value.raw!
    if (key === "raw" && isLiteral) continue;
    const v = value[key];
    if (v === undefined || v === null) continue;
    out[key] = canonicalize(v);
  }
  return out;
}

function sha16(str: string): string {
  return NodeCrypto.createHash("sha256").update(str).digest("hex").slice(0, 16);
}

function isFunctionLike(node: unknown): boolean {
  if (!isRecord(node)) return false;
  const t = node["type"];
  return (
    t === "FunctionExpression" || t === "ArrowFunctionExpression" || t === "FunctionDeclaration"
  );
}

function getIdentifierName(node: unknown): string | undefined {
  if (!isRecord(node)) return undefined;
  return node["type"] === "Identifier" && typeof node["name"] === "string"
    ? node["name"]
    : undefined;
}

function getPropertyKeyName(key: unknown): string | undefined {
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

function isTypeScriptOrJsx(relPath: string): boolean {
  return /\.(?:[cm]?tsx?|jsx)$/i.test(relPath);
}

function postTransformFilename(relPath: string): string {
  return relPath
    .replace(/\.mts$/i, ".mjs")
    .replace(/\.cts$/i, ".cjs")
    .replace(/\.tsx?$/i, ".js")
    .replace(/\.jsx$/i, ".js");
}

function isProvablyImmutablePrimitiveJs(node: unknown): boolean {
  if (!isRecord(node)) return false;
  const t = node["type"];
  if (t === "Literal") {
    // RegExp literals have mutable `.lastIndex` state under /g and /y flags
    return node["regex"] === undefined;
  }
  if (t === "TemplateLiteral") {
    return Array.isArray(node["expressions"]) && node["expressions"].length === 0;
  }
  if (t === "Identifier") {
    return node["name"] === "undefined";
  }
  if (t === "UnaryExpression") {
    const op = node["operator"];
    return (
      (op === "-" || op === "+" || op === "!" || op === "~" || op === "void") &&
      isProvablyImmutablePrimitiveJs(node["argument"])
    );
  }
  return false;
}

function isProvablyImmutableJsInit(node: unknown): boolean {
  return isProvablyImmutablePrimitiveJs(node) || isFunctionLike(node);
}

function isFreshLiteralContainerJs(node: unknown): boolean {
  if (!isRecord(node)) return false;
  const t = node["type"];
  if (t === "ObjectExpression") {
    const props = node["properties"];
    if (!Array.isArray(props)) return false;
    for (const prop of props) {
      if (!isRecord(prop) || prop["type"] !== "Property" || prop["kind"] !== "init") {
        return false;
      }
      if (prop["computed"] === true && !isProvablyImmutablePrimitiveJs(prop["key"])) {
        return false;
      }
      const val = prop["value"];
      if (!isProvablyImmutablePrimitiveJs(val) && !isFreshLiteralContainerJs(val)) {
        return false;
      }
    }
    return true;
  }
  if (t === "ArrayExpression") {
    const els = node["elements"];
    if (!Array.isArray(els)) return false;
    for (const el of els) {
      if (el === null) continue;
      if (!isRecord(el) || el["type"] === "SpreadElement") return false;
      if (!isProvablyImmutablePrimitiveJs(el) && !isFreshLiteralContainerJs(el)) {
        return false;
      }
    }
    return true;
  }
  if (t === "NewExpression") {
    const callee = node["callee"];
    const args = node["arguments"];
    return (
      isRecord(callee) &&
      callee["type"] === "Identifier" &&
      (callee["name"] === "Map" || callee["name"] === "Set") &&
      Array.isArray(args) &&
      args.length === 0
    );
  }
  return false;
}

const PURE_JS_FREE_IDENTS = new Set([
  "undefined",
  "NaN",
  "Infinity",
  "Number",
  "String",
  "Boolean",
  "BigInt",
  "Symbol",
  "JSON",
  "TypeError",
  "RangeError",
  "SyntaxError",
  "URIError",
  "EvalError",
  "ReferenceError",
  "Map",
  "Set",
  "Promise",
  "parseInt",
  "parseFloat",
  "isNaN",
  "isFinite",
  "encodeURI",
  "encodeURIComponent",
  "decodeURI",
  "decodeURIComponent",
]);

const SAFE_ARRAY_STATIC_METHODS = new Set(["isArray", "from", "of"]);

const SAFE_OBJECT_STATIC_METHODS = new Set([
  "keys",
  "values",
  "entries",
  "fromEntries",
  "hasOwn",
  "is",
]);

const ALLOWED_EXPECT_STATIC_PROPS = new Set([
  "any",
  "anything",
  "arrayContaining",
  "objectContaining",
  "stringContaining",
  "stringMatching",
  "closeTo",
  "not",
  "assertions",
  "hasAssertions",
]);

const JS_MUTATING_METHODS = new Set([
  "push",
  "pop",
  "shift",
  "unshift",
  "splice",
  "sort",
  "reverse",
  "fill",
  "copyWithin",
  "set",
  "delete",
  "clear",
  "add",
  "append",
  "prepend",
  "insert",
  "remove",
  "write",
  "writeFile",
  "writeFileSync",
  "appendFile",
  "appendFileSync",
  "mkdir",
  "mkdirSync",
  "rm",
  "rmSync",
  "unlink",
  "unlinkSync",
  "rename",
  "renameSync",
  "emit",
  "dispatchEvent",
  "setItem",
  "removeItem",
  "setPrototypeOf",
  "defineProperty",
  "defineProperties",
  "deleteProperty",
  "assign",
  "freeze",
  "seal",
  "preventExtensions",
  "setTime",
  "setFullYear",
  "setMonth",
  "setDate",
  "setHours",
  "setMinutes",
  "setSeconds",
  "setMilliseconds",
  "setUTCFullYear",
  "setUTCMonth",
  "setUTCDate",
  "setUTCHours",
  "setUTCMinutes",
  "setUTCSeconds",
  "setUTCMilliseconds",
  "setSystemTime",
  "useFakeTimers",
  "useRealTimers",
  "spyOn",
  "stubEnv",
  "stubGlobal",
  "unstubAllEnvs",
  "unstubAllGlobals",
  "mock",
  "doMock",
  "unmock",
  "doUnmock",
  "resetModules",
  "restoreAllMocks",
  "clearAllMocks",
  "resetAllMocks",
]);

const ALLOWED_VITEST_TEST_IMPORTS = new Set([
  "describe",
  "suite",
  "it",
  "test",
  "expect",
  "assert",
]);

const ALLOWED_NODE_TEST_IMPORTS = new Set(["describe", "suite", "it", "test"]);

const STRUCTURAL_TEST_IMPORTS = new Set(["describe", "suite", "it", "test"]);

const ALLOWED_NODE_ASSERT_SOURCES = new Set(["node:assert", "node:assert/strict"]);

function isSafeAssignmentTargetJs(
  target: unknown,
  visibleLocalVars: ReadonlySet<string>,
  freshMutableLocals: ReadonlySet<string>,
): boolean {
  if (!isRecord(target)) return false;
  if (target["type"] === "MemberExpression") {
    return isDirectFreshIdentJs(target["object"], freshMutableLocals);
  }
  if (target["type"] === "Identifier") {
    const nm = typeof target["name"] === "string" ? target["name"] : "";
    return nm.length > 0 && visibleLocalVars.has(nm);
  }
  return false;
}

function collectImportLocalNamesJs(stmt: Record<string, unknown>, out: Set<string>): void {
  const specs = stmt["specifiers"];
  if (!Array.isArray(specs)) return;
  for (const spec of specs) {
    if (!isRecord(spec)) continue;
    const local = spec["local"];
    if (isRecord(local) && local["type"] === "Identifier" && typeof local["name"] === "string") {
      out.add(local["name"]);
    }
  }
}

interface JsStatelessCheckContext {
  /** Read-only top-level/suite declarations and explicitly allowed non-expect import bindings. */
  allowedOuterBindings: ReadonlySet<string>;
  /** Local bindings for Vitest `expect` (direct calls + pure asymmetric matcher props only). */
  expectBindings?: ReadonlySet<string> | undefined;
}

function collectPatternNamesJs(pat: unknown, out: Set<string>): void {
  if (!isRecord(pat)) return;
  const t = pat["type"];
  if (t === "Identifier" && typeof pat["name"] === "string") {
    out.add(pat["name"]);
  } else if (t === "AssignmentPattern") {
    collectPatternNamesJs(pat["left"], out);
  } else if (t === "RestElement") {
    collectPatternNamesJs(pat["argument"], out);
  } else if (t === "ArrayPattern" && Array.isArray(pat["elements"])) {
    for (const el of pat["elements"]) collectPatternNamesJs(el, out);
  } else if (t === "ObjectPattern" && Array.isArray(pat["properties"])) {
    for (const prop of pat["properties"]) {
      if (!isRecord(prop)) continue;
      if (prop["type"] === "RestElement") collectPatternNamesJs(prop["argument"], out);
      else collectPatternNamesJs(prop["value"], out);
    }
  }
}

function patternHasUnsafeDefaultJs(pat: unknown): boolean {
  if (!isRecord(pat)) return true;
  const t = pat["type"];
  if (t === "Identifier") return false;
  if (t === "AssignmentPattern") {
    if (!isProvablyImmutablePrimitiveJs(pat["right"])) return true;
    return patternHasUnsafeDefaultJs(pat["left"]);
  }
  if (t === "RestElement") {
    return patternHasUnsafeDefaultJs(pat["argument"]);
  }
  if (t === "ArrayPattern") {
    const els = pat["elements"];
    if (!Array.isArray(els)) return true;
    for (const el of els) {
      if (el !== null && patternHasUnsafeDefaultJs(el)) return true;
    }
    return false;
  }
  if (t === "ObjectPattern") {
    const props = pat["properties"];
    if (!Array.isArray(props)) return true;
    for (const prop of props) {
      if (!isRecord(prop)) return true;
      if (prop["type"] === "RestElement") {
        if (patternHasUnsafeDefaultJs(prop["argument"])) return true;
      } else {
        if (prop["computed"] === true && !isProvablyImmutablePrimitiveJs(prop["key"])) return true;
        if (patternHasUnsafeDefaultJs(prop["value"])) return true;
      }
    }
    return false;
  }
  return true;
}

function isDirectFreshIdentJs(node: unknown, freshMutableLocals: ReadonlySet<string>): boolean {
  return (
    isRecord(node) &&
    node["type"] === "Identifier" &&
    typeof node["name"] === "string" &&
    freshMutableLocals.has(node["name"])
  );
}

function jsFnHasStatefulOp(
  fnNode: Record<string, unknown>,
  ctx: JsStatelessCheckContext,
  enclosingLocalVars: ReadonlySet<string> = new Set(),
): boolean {
  const params = fnNode["params"];
  if (!Array.isArray(params)) return true;

  const ownLocals = new Set<string>();
  const freshCandidates = new Set<string>();
  const disqualified = new Set<string>();

  if (
    isRecord(fnNode["id"]) &&
    fnNode["id"]["type"] === "Identifier" &&
    typeof fnNode["id"]["name"] === "string"
  ) {
    ownLocals.add(fnNode["id"]["name"]);
    disqualified.add(fnNode["id"]["name"]);
  }
  if (fnNode["type"] !== "ArrowFunctionExpression") {
    ownLocals.add("arguments");
    disqualified.add("arguments");
  }

  for (const p of params) {
    if (patternHasUnsafeDefaultJs(p)) return true;
    collectPatternNamesJs(p, ownLocals);
    collectPatternNamesJs(p, disqualified);
  }

  // Collect declarations in THIS function's scope (stopping at nested function bodies)
  const collectOwnDecls = (node: unknown): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) collectOwnDecls(item);
      return;
    }
    if (!isRecord(node)) return;
    if (isFunctionLike(node) && node !== fnNode) {
      if (
        node["type"] === "FunctionDeclaration" &&
        isRecord(node["id"]) &&
        typeof node["id"]["name"] === "string"
      ) {
        ownLocals.add(node["id"]["name"]);
        disqualified.add(node["id"]["name"]);
      }
      return;
    }
    const t = node["type"];
    if (t === "VariableDeclarator") {
      const id = node["id"];
      collectPatternNamesJs(id, ownLocals);
      if (isRecord(id) && id["type"] === "Identifier" && typeof id["name"] === "string") {
        if (isFreshLiteralContainerJs(node["init"])) {
          freshCandidates.add(id["name"]);
        } else {
          disqualified.add(id["name"]);
        }
      } else {
        collectPatternNamesJs(id, disqualified);
      }
    } else if (
      t === "ClassDeclaration" &&
      isRecord(node["id"]) &&
      typeof node["id"]["name"] === "string"
    ) {
      ownLocals.add(node["id"]["name"]);
      disqualified.add(node["id"]["name"]);
    } else if (t === "CatchClause") {
      collectPatternNamesJs(node["param"], ownLocals);
      collectPatternNamesJs(node["param"], disqualified);
    } else if (t === "ForInStatement" || t === "ForOfStatement") {
      const left = node["left"];
      if (
        isRecord(left) &&
        left["type"] === "VariableDeclaration" &&
        Array.isArray(left["declarations"])
      ) {
        for (const d of left["declarations"]) {
          if (isRecord(d)) {
            collectPatternNamesJs(d["id"], ownLocals);
            collectPatternNamesJs(d["id"], disqualified);
          }
        }
      } else {
        collectPatternNamesJs(left, disqualified);
      }
    }
    for (const [k, v] of Object.entries(node)) {
      if (k === "start" || k === "end" || k === "loc") continue;
      collectOwnDecls(v);
    }
  };
  collectOwnDecls(fnNode["body"]);

  // Disqualify any fresh candidate that is reassigned (anywhere, including nested closures)
  // to a non-fresh expression or updated via compound/update/for-in/for-of targets.
  const collectDisqualifyingWrites = (node: unknown): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) collectDisqualifyingWrites(item);
      return;
    }
    if (!isRecord(node)) return;
    const t = node["type"];
    if (t === "AssignmentExpression") {
      const left = node["left"];
      if (isRecord(left) && left["type"] === "Identifier" && typeof left["name"] === "string") {
        if (node["operator"] !== "=" || !isFreshLiteralContainerJs(node["right"])) {
          disqualified.add(left["name"]);
        }
      } else {
        collectPatternNamesJs(left, disqualified);
      }
    } else if (t === "UpdateExpression") {
      const arg = node["argument"];
      if (isRecord(arg) && arg["type"] === "Identifier" && typeof arg["name"] === "string") {
        disqualified.add(arg["name"]);
      }
    } else if (t === "ForInStatement" || t === "ForOfStatement") {
      const left = node["left"];
      if (isRecord(left) && left["type"] !== "VariableDeclaration") {
        collectPatternNamesJs(left, disqualified);
      }
    }
    for (const [k, v] of Object.entries(node)) {
      if (k === "start" || k === "end" || k === "loc") continue;
      collectDisqualifyingWrites(v);
    }
  };
  collectDisqualifyingWrites(fnNode["body"]);

  const freshMutableLocals = new Set<string>();
  for (const nm of freshCandidates) {
    if (!disqualified.has(nm)) freshMutableLocals.add(nm);
  }
  const visibleLocalVars = new Set<string>([...enclosingLocalVars, ...ownLocals]);

  const isAllowedSpecialBuiltin = (
    name: string,
    parentKey: string | undefined,
    parentNode: Record<string, unknown> | undefined,
    grandParentKey: string | undefined,
    grandParentNode: Record<string, unknown> | undefined,
  ): boolean => {
    const parentProp =
      parentKey === "object" &&
      parentNode?.["type"] === "MemberExpression" &&
      parentNode["computed"] !== true &&
      isRecord(parentNode["property"])
        ? parentNode["property"]
        : undefined;
    const memberProp =
      parentProp?.["type"] === "Identifier" && typeof parentProp["name"] === "string"
        ? parentProp["name"]
        : undefined;
    const isDirectStaticCall =
      memberProp !== undefined &&
      grandParentKey === "callee" &&
      grandParentNode?.["type"] === "CallExpression";

    if (name === "Math") {
      return memberProp !== undefined && memberProp !== "random";
    }
    if (name === "Array") {
      if (parentKey === "callee" && parentNode?.["type"] === "NewExpression") {
        return true;
      }
      return (
        isDirectStaticCall && memberProp !== undefined && SAFE_ARRAY_STATIC_METHODS.has(memberProp)
      );
    }
    if (name === "Object") {
      return (
        isDirectStaticCall && memberProp !== undefined && SAFE_OBJECT_STATIC_METHODS.has(memberProp)
      );
    }
    if (name === "RegExp" || name === "Error") {
      // Allow constructing, calling, instanceof, or passing as a matcher/assertion arg
      // (`expect.any(RegExp)`, `toThrow(Error)`), while blocking stateful static properties
      // (`RegExp.$1`, `RegExp.lastMatch`, `Error.captureStackTrace`, `Error.prepareStackTrace`)
      // and destructuring aliases (`const { $1 } = RegExp`, `const { captureStackTrace } = Error`).
      if (
        parentKey === "callee" &&
        (parentNode?.["type"] === "NewExpression" || parentNode?.["type"] === "CallExpression")
      ) {
        return true;
      }
      if (
        parentKey === "right" &&
        parentNode?.["type"] === "BinaryExpression" &&
        parentNode["operator"] === "instanceof"
      ) {
        return true;
      }
      if (parentKey === "arguments" && parentNode?.["type"] === "CallExpression") {
        return true;
      }
      return false;
    }
    if (ctx.expectBindings?.has(name)) {
      if (parentKey === "callee" && parentNode?.["type"] === "CallExpression") {
        return true;
      }
      return memberProp !== undefined && ALLOWED_EXPECT_STATIC_PROPS.has(memberProp);
    }
    return false;
  };

  let unsafe = false;
  const scan = (
    node: unknown,
    parentKey?: string,
    parentNode?: Record<string, unknown>,
    grandParentKey?: string,
    grandParentNode?: Record<string, unknown>,
  ): void => {
    if (unsafe || !node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) {
        scan(item, parentKey, parentNode, grandParentKey, grandParentNode);
      }
      return;
    }
    if (!isRecord(node)) return;
    if (isFunctionLike(node) && node !== fnNode) {
      if (jsFnHasStatefulOp(node, ctx, visibleLocalVars)) {
        unsafe = true;
      }
      return;
    }
    const t = node["type"];
    if (t === "ImportExpression" || t === "WithStatement") {
      unsafe = true;
      return;
    }
    if (t === "MetaProperty") {
      const metaName = isRecord(node["meta"]) ? node["meta"]["name"] : undefined;
      if (metaName !== "new") {
        unsafe = true;
      }
      return;
    }
    if (t === "Identifier" && typeof node["name"] === "string") {
      const parentType = parentNode ? parentNode["type"] : undefined;
      const isNonComputedProp =
        parentKey === "property" &&
        parentType === "MemberExpression" &&
        parentNode?.["computed"] !== true;
      const isNonComputedKey =
        parentKey === "key" &&
        (parentType === "Property" ||
          parentType === "MethodDefinition" ||
          parentType === "PropertyDefinition") &&
        parentNode?.["computed"] !== true;
      const isLabel =
        parentKey === "label" &&
        (parentType === "LabeledStatement" ||
          parentType === "BreakStatement" ||
          parentType === "ContinueStatement");
      const isDeclId =
        parentKey === "id" &&
        (parentType === "FunctionDeclaration" ||
          parentType === "FunctionExpression" ||
          parentType === "ClassDeclaration" ||
          parentType === "ClassExpression");
      if (!isNonComputedProp && !isNonComputedKey && !isLabel && !isDeclId) {
        const name = node["name"];
        if (
          !visibleLocalVars.has(name) &&
          !ctx.allowedOuterBindings.has(name) &&
          !PURE_JS_FREE_IDENTS.has(name) &&
          !isAllowedSpecialBuiltin(name, parentKey, parentNode, grandParentKey, grandParentNode)
        ) {
          unsafe = true;
          return;
        }
      }
    }
    if (t === "MemberExpression") {
      const prop = node["property"];
      const propName =
        isRecord(prop) && prop["type"] === "Identifier" && node["computed"] !== true
          ? prop["name"]
          : isRecord(prop) && prop["type"] === "Literal" && typeof prop["value"] === "string"
            ? prop["value"]
            : undefined;
      if (
        propName === "prototype" ||
        propName === "__proto__" ||
        propName === "constructor" ||
        propName === "__defineGetter__" ||
        propName === "__defineSetter__"
      ) {
        unsafe = true;
        return;
      }
    }
    if (t === "AssignmentExpression") {
      if (!isSafeAssignmentTargetJs(node["left"], visibleLocalVars, freshMutableLocals)) {
        unsafe = true;
        return;
      }
    } else if (t === "UpdateExpression") {
      if (!isSafeAssignmentTargetJs(node["argument"], visibleLocalVars, freshMutableLocals)) {
        unsafe = true;
        return;
      }
    } else if (t === "ForInStatement" || t === "ForOfStatement") {
      const left = node["left"];
      if (!isRecord(left)) {
        unsafe = true;
        return;
      }
      if (
        left["type"] !== "VariableDeclaration" &&
        !isSafeAssignmentTargetJs(left, visibleLocalVars, freshMutableLocals)
      ) {
        unsafe = true;
        return;
      }
    } else if (t === "UnaryExpression" && node["operator"] === "delete") {
      const arg = node["argument"];
      if (
        !isRecord(arg) ||
        arg["type"] !== "MemberExpression" ||
        !isDirectFreshIdentJs(arg["object"], freshMutableLocals)
      ) {
        unsafe = true;
        return;
      }
    } else if (t === "CallExpression" && isRecord(node["callee"])) {
      const callee = node["callee"];
      if (callee["type"] === "MemberExpression") {
        if (callee["computed"] === true) {
          if (!isDirectFreshIdentJs(callee["object"], freshMutableLocals)) {
            unsafe = true;
            return;
          }
        } else if (
          isRecord(callee["property"]) &&
          callee["property"]["type"] === "Identifier" &&
          typeof callee["property"]["name"] === "string"
        ) {
          const prop = callee["property"]["name"];
          if (prop === "call" || prop === "apply") {
            if (isRecord(callee["object"]) && callee["object"]["type"] === "MemberExpression") {
              unsafe = true;
              return;
            }
          }
          if (JS_MUTATING_METHODS.has(prop)) {
            if (!isDirectFreshIdentJs(callee["object"], freshMutableLocals)) {
              unsafe = true;
              return;
            }
          }
        }
      }
    }
    for (const [k, v] of Object.entries(node)) {
      if (k === "start" || k === "end" || k === "loc") continue;
      scan(v, k, node, parentKey, parentNode);
    }
  };
  scan(fnNode["body"]);
  return unsafe;
}

function isJsModuleLocallyStateless(program: unknown): boolean {
  if (!isRecord(program) || !Array.isArray(program["body"])) return false;
  const topLevelBindings = new Set<string>();
  const fnsToCheck: Record<string, unknown>[] = [];

  for (const rawStmt of program["body"]) {
    if (!isRecord(rawStmt) || rawStmt["type"] === "EmptyStatement") continue;
    let stmt = rawStmt;
    if (rawStmt["type"] === "ExportNamedDeclaration") {
      if (isRecord(rawStmt["declaration"])) {
        stmt = rawStmt["declaration"];
      } else if (rawStmt["source"] === null || rawStmt["source"] === undefined) {
        continue;
      } else {
        const src = isRecord(rawStmt["source"]) ? rawStmt["source"]["value"] : undefined;
        if (typeof src === "string" && (src.startsWith("./") || src.startsWith("../"))) {
          if (/\.[cm]?[jt]sx?$/i.test(src) || !/\.[a-z0-9]+$/i.test(src)) continue;
        }
        return false;
      }
    } else if (rawStmt["type"] === "ExportDefaultDeclaration") {
      const decl = rawStmt["declaration"];
      if (isFunctionLike(decl) || isProvablyImmutableJsInit(decl)) {
        if (isRecord(decl) && isFunctionLike(decl)) {
          if (
            isRecord(decl["id"]) &&
            decl["id"]["type"] === "Identifier" &&
            typeof decl["id"]["name"] === "string"
          ) {
            topLevelBindings.add(decl["id"]["name"]);
          }
          fnsToCheck.push(decl);
        }
        continue;
      }
      return false;
    }

    if (stmt["type"] === "ImportDeclaration") {
      const specs = stmt["specifiers"];
      if (!Array.isArray(specs) || specs.length === 0) return false;
      const src = isRecord(stmt["source"]) ? stmt["source"]["value"] : undefined;
      if (
        typeof src === "string" &&
        (src.startsWith("./") || src.startsWith("../")) &&
        (/\.[cm]?[jt]sx?$/i.test(src) || !/\.[a-z0-9]+$/i.test(src))
      ) {
        collectImportLocalNamesJs(stmt, topLevelBindings);
        continue;
      }
      return false;
    }
    if (
      stmt["type"] === "ExpressionStatement" &&
      isRecord(stmt["expression"]) &&
      stmt["expression"]["type"] === "Literal" &&
      stmt["expression"]["value"] === "use strict"
    ) {
      continue;
    }
    if (stmt["type"] === "FunctionDeclaration") {
      if (
        isRecord(stmt["id"]) &&
        stmt["id"]["type"] === "Identifier" &&
        typeof stmt["id"]["name"] === "string"
      ) {
        topLevelBindings.add(stmt["id"]["name"]);
      }
      fnsToCheck.push(stmt);
      continue;
    }
    if (stmt["type"] === "VariableDeclaration") {
      if (stmt["kind"] !== "const" || !Array.isArray(stmt["declarations"])) return false;
      for (const decl of stmt["declarations"]) {
        if (!isRecord(decl) || !isProvablyImmutableJsInit(decl["init"])) return false;
        collectPatternNamesJs(decl["id"], topLevelBindings);
        if (isRecord(decl["init"]) && isFunctionLike(decl["init"])) {
          fnsToCheck.push(decl["init"]);
        }
      }
      continue;
    }
    return false;
  }

  for (const fn of fnsToCheck) {
    if (jsFnHasStatefulOp(fn, { allowedOuterBindings: topLevelBindings })) return false;
  }
  return true;
}

function collectAllowedTestImportBindingsJs(
  stmt: Record<string, unknown>,
  allowedOuterBindings: Set<string>,
  expectBindings: Set<string>,
): boolean {
  const specs = stmt["specifiers"];
  if (!Array.isArray(specs) || specs.length === 0) return false;
  const src = isRecord(stmt["source"]) ? stmt["source"]["value"] : undefined;
  if (typeof src !== "string") return false;

  if (src.startsWith("./") || src.startsWith("../")) {
    if (/\.[cm]?[jt]sx?$/i.test(src) || !/\.[a-z0-9]+$/i.test(src)) {
      collectImportLocalNamesJs(stmt, allowedOuterBindings);
      return true;
    }
    return false;
  }
  if (ALLOWED_NODE_ASSERT_SOURCES.has(src)) {
    collectImportLocalNamesJs(stmt, allowedOuterBindings);
    return true;
  }
  if (src === "vitest" || src === "node:test") {
    const allowed = src === "vitest" ? ALLOWED_VITEST_TEST_IMPORTS : ALLOWED_NODE_TEST_IMPORTS;
    for (const spec of specs) {
      if (!isRecord(spec) || spec["type"] !== "ImportSpecifier") return false;
      const imported = spec["imported"];
      const importedName =
        isRecord(imported) &&
        imported["type"] === "Identifier" &&
        typeof imported["name"] === "string"
          ? imported["name"]
          : isRecord(imported) &&
              imported["type"] === "Literal" &&
              typeof imported["value"] === "string"
            ? imported["value"]
            : undefined;
      if (!importedName || !allowed.has(importedName)) return false;
      const local = spec["local"];
      const localName =
        isRecord(local) && local["type"] === "Identifier" && typeof local["name"] === "string"
          ? local["name"]
          : undefined;
      if (!localName) return false;
      if (src === "vitest" && importedName === "expect") {
        expectBindings.add(localName);
      } else if (!STRUCTURAL_TEST_IMPORTS.has(importedName)) {
        allowedOuterBindings.add(localName);
      }
    }
    return true;
  }
  return false;
}

/**
 * TypeScript / JavaScript AST hasher backed by oxc-transform + oxc-parser.
 *
 * Transforms TS/TSX/JSX to runtime JavaScript honoring the repo's tsconfig.json
 * (including extends chains), fails open on any transform or parse error, and
 * hashes the emitted JavaScript AST.
 */
export class OxcAstHasher implements AstHasherPort {
  private readonly repoRoot: string;
  private tsconfigCache: TsConfigCompilerOptions | undefined;
  private readonly symbolSpansCache = new Map<
    string,
    { code: string; spans: IndexedSymbolSpan[] | undefined }
  >();

  constructor(repoRoot: string) {
    this.repoRoot = repoRoot;
  }

  canHash(relPath: string): boolean {
    return /\.[cm]?[jt]sx?$/i.test(relPath);
  }

  private getTsConfig(): TsConfigCompilerOptions {
    if (!this.tsconfigCache) {
      this.tsconfigCache = loadTsConfig(this.repoRoot);
    }
    return this.tsconfigCache;
  }

  private emitRuntimeJs(relPath: string, code: string): { filename: string; code: string } {
    if (!isTypeScriptOrJsx(relPath)) {
      return { filename: relPath, code };
    }
    const opts = this.getTsConfig();
    const res = oxcTransform(relPath, code, {
      typescript: {
        allowNamespaces: true,
        allowDeclareFields: opts.useDefineForClassFields !== false,
        // Always preserve non-type value imports so removing unused side-effect imports
        // (executed by Node strip-types and verbatimModuleSyntax) invalidates <module>.
        onlyRemoveTypeImports: true,
      },
      decorator: {
        legacy: opts.experimentalDecorators === true,
        emitDecoratorMetadata: opts.emitDecoratorMetadata === true,
      },
      ...(opts.jsx
        ? {
            jsx: {
              runtime: opts.jsx === "react" ? ("classic" as const) : ("automatic" as const),
              ...(opts.jsxFactory ? { pragma: opts.jsxFactory } : {}),
              ...(opts.jsxFragmentFactory ? { pragmaFrag: opts.jsxFragmentFactory } : {}),
              ...(opts.jsxImportSource ? { importSource: opts.jsxImportSource } : {}),
            },
          }
        : {}),
    });
    const fatalErrors = (res.errors ?? []).filter((e) => e.severity === "Error" || !e.severity);
    if (fatalErrors.length > 0) {
      throw new Error(
        `oxc-transform failed for ${relPath}: ${fatalErrors.map((e) => e.message).join("; ")}`,
      );
    }
    return { filename: postTransformFilename(relPath), code: res.code };
  }

  async hashSource(relPath: string, code: string): Promise<FileHashes> {
    return this.hashSourceSync(relPath, code);
  }

  hashSourceSync(relPath: string, code: string): FileHashes {
    const emitted = this.emitRuntimeJs(relPath, code);
    const parsed = parseSync(emitted.filename, emitted.code);
    if (parsed.errors && parsed.errors.length > 0) {
      throw new Error(
        `oxc-parser failed for ${relPath}: ${parsed.errors.map((e) => e.message).join("; ")}`,
      );
    }

    const program: unknown = parsed.program;
    const rawBody = isRecord(program) && Array.isArray(program["body"]) ? program["body"] : [];

    const fnBuckets = new Map<string, string[]>();
    const addFn = (name: string, astObj: unknown) => {
      const h = sha16(JSON.stringify(canonicalize(astObj)));
      const arr = fnBuckets.get(name);
      if (arr) {
        arr.push(h);
      } else {
        fnBuckets.set(name, [h]);
      }
    };

    const collectNested = (node: unknown) => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) collectNested(item);
        return;
      }
      if (!isRecord(node)) return;
      if (node["type"] === "FunctionDeclaration") {
        const name = getIdentifierName(node["id"]);
        if (name) addFn(name, node);
      } else if (node["type"] === "FunctionExpression") {
        const innerName = getIdentifierName(node["id"]);
        if (innerName) addFn(innerName, node);
      } else if (node["type"] === "VariableDeclarator" && isFunctionLike(node["init"])) {
        const name = getIdentifierName(node["id"]);
        if (name) addFn(name, node["init"]);
        if (isRecord(node["init"]) && node["init"]["type"] === "FunctionExpression") {
          const innerName = getIdentifierName(node["init"]["id"]);
          if (innerName && innerName !== name) addFn(innerName, node["init"]);
        }
      } else if (node["type"] === "MethodDefinition") {
        const mname = getPropertyKeyName(node["key"]);
        if (mname && node["value"]) addFn(mname, node);
      } else if (node["type"] === "Property" && isFunctionLike(node["value"])) {
        const pname = getPropertyKeyName(node["key"]);
        if (pname) addFn(pname, node["value"]);
      }
      for (const [k, v] of Object.entries(node)) {
        if (SKIP_KEYS.has(k)) continue;
        if (v && typeof v === "object") collectNested(v);
      }
    };

    const moduleSkeleton: unknown[] = [];

    for (const rawItem of rawBody) {
      if (!isRecord(rawItem)) continue;
      if (rawItem["type"] === "EmptyStatement") continue;

      const exportKind =
        rawItem["type"] === "ExportDefaultDeclaration"
          ? "default"
          : rawItem["type"] === "ExportNamedDeclaration"
            ? "named"
            : "none";

      const decl = rawItem["declaration"];
      const stmt = exportKind !== "none" && isRecord(decl) ? decl : rawItem;

      if (
        stmt["type"] === "FunctionDeclaration" ||
        (exportKind === "default" && isFunctionLike(stmt))
      ) {
        const explicitName = getIdentifierName(stmt["id"]);
        const name = explicitName ?? "default";
        if (exportKind === "default") {
          addFn("default", stmt);
          if (explicitName && explicitName !== "default") {
            addFn(explicitName, stmt);
          }
        } else {
          addFn(name, stmt);
        }
        collectNested(stmt["body"]);
        moduleSkeleton.push({
          kind: "fn",
          exportKind,
          name,
          async: Boolean(stmt["async"]),
          generator: Boolean(stmt["generator"]),
          params: canonicalize(stmt["params"]),
        });
        continue;
      }

      if (stmt["type"] === "VariableDeclaration" && Array.isArray(stmt["declarations"])) {
        const declSkeletons: unknown[] = [];
        for (const d of stmt["declarations"]) {
          if (!isRecord(d)) continue;
          const idName = getIdentifierName(d["id"]);
          const init = d["init"];
          if (idName && isRecord(init) && isFunctionLike(init)) {
            addFn(idName, init);
            if (init["type"] === "FunctionExpression") {
              const innerName = getIdentifierName(init["id"]);
              if (innerName && innerName !== idName) addFn(innerName, init);
            }
            collectNested(init);
            declSkeletons.push({
              kind: "fn-var",
              name: idName,
              async: Boolean(init["async"]),
              generator: Boolean(init["generator"]),
              params: canonicalize(init["params"]),
            });
          } else {
            declSkeletons.push(canonicalize(d));
            collectNested(init);
          }
        }
        moduleSkeleton.push({
          kind: "var",
          varKind: typeof stmt["kind"] === "string" ? stmt["kind"] : "var",
          exportKind,
          decls: declSkeletons,
        });
        continue;
      }

      if (stmt["type"] === "ClassDeclaration") {
        const className = getIdentifierName(stmt["id"]) ?? "default";
        const bodyNode = stmt["body"];
        const classBody =
          isRecord(bodyNode) && Array.isArray(bodyNode["body"]) ? bodyNode["body"] : [];
        const classSkeleton: unknown[] = [];
        for (const member of classBody) {
          if (!isRecord(member)) continue;
          if (member["type"] === "MethodDefinition") {
            const mname = getPropertyKeyName(member["key"]);
            if (mname) {
              addFn(mname, member);
              addFn(`${className}.${mname}`, member);
              collectNested(member["value"]);
              const memberVal = member["value"];
              classSkeleton.push({
                kind: "method",
                name: mname,
                static: Boolean(member["static"]),
                computed: Boolean(member["computed"]),
                mkind: member["kind"],
                decorators: canonicalize(member["decorators"]),
                params: isRecord(memberVal) ? canonicalize(memberVal["params"]) : undefined,
              });
              continue;
            }
          }
          classSkeleton.push(canonicalize(member));
          collectNested(member);
        }
        moduleSkeleton.push({
          kind: "class",
          exportKind,
          name: className,
          decorators: canonicalize(stmt["decorators"]),
          superClass: canonicalize(stmt["superClass"]),
          members: classSkeleton,
        });
        continue;
      }

      moduleSkeleton.push(canonicalize(rawItem));
      collectNested(rawItem);
    }

    // Preserve duplicate-definition order (do not sort buckets)
    const functions: Record<string, string> = {};
    for (const [name, hashes] of fnBuckets.entries()) {
      const first = hashes[0];
      if (first !== undefined) {
        functions[name] = hashes.length === 1 ? first : sha16(hashes.join("|"));
      }
    }

    return {
      module: sha16(JSON.stringify(moduleSkeleton)),
      full: sha16(JSON.stringify(canonicalize(program))),
      functions,
      stateless: isJsModuleLocallyStateless(program),
    };
  }

  /**
   * Resolve a V8 UTF-16 code-unit coverage span `[startUtf16, endUtf16]` in `code`
   * to the canonical sfci symbol name (or `"<module>"` for top-level / unmapped spans).
   *
   * Handles multi-byte UTF-8 / UTF-16 surrogate-pair offsets, anonymous default exports
   * (`"default"`), and V8 `<instance_members_initializer>` spans mapped to class
   * `ClassName.constructor` or `"<module>"`.
   */
  resolveSymbolAtRange(
    code: string,
    startUtf16: number,
    endUtf16: number,
    relPath = "module.js",
    v8FunctionName?: string,
  ): string {
    const start = Math.max(0, Math.min(startUtf16, code.length));
    const end = Math.max(start, Math.min(endUtf16, code.length));

    let spans: IndexedSymbolSpan[] | undefined;
    const cached = this.symbolSpansCache.get(relPath);
    if (cached !== undefined && cached.code === code) {
      spans = cached.spans;
    } else {
      let parsed = parseSync(relPath, code);
      if (parsed.errors && parsed.errors.length > 0 && !isTypeScriptOrJsx(relPath)) {
        parsed = parseSync("module.tsx", code);
      }
      spans =
        parsed.errors && parsed.errors.length > 0 ? undefined : collectSymbolSpans(parsed.program);
      if (this.symbolSpansCache.size >= 2000) {
        this.symbolSpansCache.clear();
      }
      this.symbolSpansCache.set(relPath, { code, spans });
    }
    if (spans === undefined) {
      return "<module>";
    }
    if (v8FunctionName === "<instance_members_initializer>") {
      let bestInit: IndexedSymbolSpan | undefined;
      for (const s of spans) {
        if (!s.isClassInitializer) continue;
        const contains = s.start <= start && end <= s.end;
        const overlaps = s.start <= end && start <= s.end;
        if (!contains && !overlaps) continue;
        if (!bestInit || s.end - s.start < bestInit.end - bestInit.start) {
          bestInit = s;
        }
      }
      return bestInit ? bestInit.name : "<module>";
    }

    let best: IndexedSymbolSpan | undefined;
    for (const s of spans) {
      if (s.start <= start && end <= s.end) {
        if (!best || s.end - s.start < best.end - best.start) {
          best = s;
        }
      }
    }
    return best ? best.name : "<module>";
  }

  /**
   * Decompose a JS/TS test file into a shared `skeleton` (imports, helpers, hooks, constants,
   * suite structure, and test-case placeholders) plus per-test normalized AST `bodies`.
   *
   * Soundness fail-open: returns `undefined` whenever the file contains top-level or
   * suite-level mutable `let`/`var` bindings, `beforeAll`/`afterAll` hooks, duplicate test
   * names, or zero statically-named tests.
   */
  async hashTestFile(relPath: string, code: string): Promise<TestFileBodyHashes | undefined> {
    if (!this.canHash(relPath)) return undefined;
    const emitted = this.emitRuntimeJs(relPath, code);
    const parsed = parseSync(emitted.filename, emitted.code);
    if (parsed.errors && parsed.errors.length > 0) {
      throw new Error(
        `oxc-parser failed for ${relPath}: ${parsed.errors.map((e) => e.message).join("; ")}`,
      );
    }

    const program: unknown = parsed.program;
    if (!isRecord(program) || !Array.isArray(program["body"])) {
      return undefined;
    }

    const bodies: Record<string, string> = {};
    const expectBindings = new Set<string>();
    const fnsToVerify: Array<{
      fnNode: Record<string, unknown>;
      allowedOuterBindings: ReadonlySet<string>;
    }> = [];
    let bailOut = false;

    const extractStaticString = (node: unknown): string | undefined => {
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
        const q = node["quasis"][0];
        if (isRecord(q) && isRecord(q["value"]) && typeof q["value"]["cooked"] === "string") {
          return q["value"]["cooked"];
        }
      }
      return undefined;
    };

    const isProvablyImmutableInit = (node: unknown): boolean => {
      return isProvablyImmutableJsInit(node);
    };

    const isSafeTestOpts = (optsArg: unknown): boolean => {
      return (
        optsArg === undefined ||
        isProvablyImmutablePrimitiveJs(optsArg) ||
        isFreshLiteralContainerJs(optsArg)
      );
    };

    const walkStatements = (
      stmts: readonly unknown[],
      suitePrefix: readonly string[],
      outerBindings: ReadonlySet<string>,
    ): unknown[] => {
      const scopeBindings = new Set<string>(outerBindings);

      // First collect all declarations and imports at this scope level so hoisted functions
      // and helpers declared later in the block are visible to every sibling function/test.
      for (const rawStmt of stmts) {
        if (!isRecord(rawStmt)) continue;
        let stmt = rawStmt;
        if (rawStmt["type"] === "ExportNamedDeclaration" && isRecord(rawStmt["declaration"])) {
          stmt = rawStmt["declaration"];
        }
        if (stmt["type"] === "ImportDeclaration" && suitePrefix.length === 0) {
          if (!collectAllowedTestImportBindingsJs(stmt, scopeBindings, expectBindings)) {
            bailOut = true;
            return [];
          }
        } else if (
          stmt["type"] === "FunctionDeclaration" &&
          isRecord(stmt["id"]) &&
          stmt["id"]["type"] === "Identifier" &&
          typeof stmt["id"]["name"] === "string"
        ) {
          scopeBindings.add(stmt["id"]["name"]);
        } else if (
          stmt["type"] === "VariableDeclaration" &&
          stmt["kind"] === "const" &&
          Array.isArray(stmt["declarations"])
        ) {
          for (const decl of stmt["declarations"]) {
            if (isRecord(decl)) collectPatternNamesJs(decl["id"], scopeBindings);
          }
        }
      }

      const skel: unknown[] = [];
      for (const rawStmt of stmts) {
        if (bailOut) return skel;
        if (!isRecord(rawStmt) || rawStmt["type"] === "EmptyStatement") continue;

        // Strict statement allowlist at top-level and suite-level: unwrap `export` declarations
        // and reject classes, control-flow blocks, arbitrary expressions (`fn.x = 0`,
        // `globalThis.S = {}`), `let`/`var`, and non-primitive `const` initializers.
        let stmt = rawStmt;
        let exported = false;
        if (rawStmt["type"] === "ExportNamedDeclaration") {
          if (rawStmt["declaration"] && isRecord(rawStmt["declaration"])) {
            stmt = rawStmt["declaration"];
            exported = true;
          } else if (
            rawStmt["source"] !== null &&
            rawStmt["source"] !== undefined &&
            Array.isArray(rawStmt["specifiers"])
          ) {
            const src = isRecord(rawStmt["source"]) ? rawStmt["source"]["value"] : undefined;
            if (
              typeof src !== "string" ||
              !(src.startsWith("./") || src.startsWith("../")) ||
              !(/\.[cm]?[jt]sx?$/i.test(src) || !/\.[a-z0-9]+$/i.test(src))
            ) {
              bailOut = true;
              return skel;
            }
            skel.push(canonicalize(rawStmt));
            continue;
          } else {
            bailOut = true;
            return skel;
          }
        }

        if (stmt["type"] === "ImportDeclaration") {
          if (suitePrefix.length !== 0) {
            bailOut = true;
            return skel;
          }
          skel.push(canonicalize(rawStmt));
          continue;
        }

        if (stmt["type"] === "FunctionDeclaration") {
          fnsToVerify.push({ fnNode: stmt, allowedOuterBindings: scopeBindings });
          skel.push(canonicalize(rawStmt));
          continue;
        }

        if (stmt["type"] === "VariableDeclaration") {
          const kind = stmt["kind"];
          if (kind !== "const" || !Array.isArray(stmt["declarations"])) {
            bailOut = true;
            return skel;
          }
          // Even `const` objects, arrays, Maps, Sets, and instances are mutable across sibling tests.
          // Only allow provably immutable primitive literals and function helpers.
          for (const decl of stmt["declarations"]) {
            if (!isRecord(decl) || !isProvablyImmutableInit(decl["init"])) {
              bailOut = true;
              return skel;
            }
            if (isRecord(decl["init"]) && isFunctionLike(decl["init"])) {
              fnsToVerify.push({ fnNode: decl["init"], allowedOuterBindings: scopeBindings });
            }
          }
          skel.push(canonicalize(rawStmt));
          continue;
        }

        if (!exported && stmt["type"] === "ExpressionStatement" && isRecord(stmt["expression"])) {
          const expr = stmt["expression"];
          // Allow `"use strict"` directive
          if (expr["type"] === "Literal" && expr["value"] === "use strict") {
            skel.push(canonicalize(rawStmt));
            continue;
          }
          if (
            expr["type"] === "CallExpression" &&
            isRecord(expr["callee"]) &&
            expr["callee"]["type"] === "Identifier" &&
            Array.isArray(expr["arguments"])
          ) {
            const calleeName = expr["callee"]["name"];
            const args = expr["arguments"];
            if (
              (calleeName === "describe" || calleeName === "suite") &&
              args.length >= 2 &&
              args.length <= 3
            ) {
              const title = extractStaticString(args[0]);
              const fnArg = args[args.length - 1];
              const optsArg = args.length === 3 ? args[1] : undefined;
              if (
                title !== undefined &&
                isSafeTestOpts(optsArg) &&
                isRecord(fnArg) &&
                isFunctionLike(fnArg) &&
                (!Array.isArray(fnArg["params"]) || fnArg["params"].length === 0) &&
                isRecord(fnArg["body"]) &&
                fnArg["body"]["type"] === "BlockStatement" &&
                Array.isArray(fnArg["body"]["body"])
              ) {
                const inner = walkStatements(
                  fnArg["body"]["body"],
                  [...suitePrefix, title],
                  scopeBindings,
                );
                skel.push({
                  kind: "suite",
                  callee: calleeName,
                  title,
                  options: optsArg !== undefined ? canonicalize(optsArg) : null,
                  body: inner,
                });
                continue;
              }
            }
            if (
              (calleeName === "it" || calleeName === "test") &&
              args.length >= 2 &&
              args.length <= 3
            ) {
              const title = extractStaticString(args[0]);
              const fnArg = args[args.length - 1];
              const optsArg = args.length === 3 ? args[1] : undefined;
              if (
                title !== undefined &&
                isSafeTestOpts(optsArg) &&
                isRecord(fnArg) &&
                isFunctionLike(fnArg)
              ) {
                // Reject test callbacks that take context parameters (e.g. node:test `(t) => t.mock...`
                // or Vitest test context fixtures) since they can mutate timers/mocks/globals.
                if (Array.isArray(fnArg["params"]) && fnArg["params"].length > 0) {
                  bailOut = true;
                  return skel;
                }
                const fullName = [...suitePrefix, title].join(" > ");
                if (Object.hasOwn(bodies, fullName)) {
                  bailOut = true;
                  return skel;
                }
                fnsToVerify.push({ fnNode: fnArg, allowedOuterBindings: scopeBindings });
                bodies[fullName] = sha16(JSON.stringify(canonicalize(fnArg)));
                skel.push({
                  kind: "test-case",
                  callee: calleeName,
                  fullName,
                  options: optsArg !== undefined ? canonicalize(optsArg) : null,
                });
                continue;
              }
            }
          }
        }

        // Any other statement type (hooks, classes, blocks, assignments, dynamic calls) fails open
        bailOut = true;
        return skel;
      }
      return skel;
    };

    const skeleton = walkStatements(program["body"], [], new Set());
    if (bailOut || Object.keys(bodies).length === 0) return undefined;

    // In Vitest globals mode, `expect` may be used without an explicit import; always constrain
    // unshadowed `expect` to direct calls + pure read-only asymmetric matchers.
    expectBindings.add("expect");

    for (const entry of fnsToVerify) {
      if (
        jsFnHasStatefulOp(entry.fnNode, {
          allowedOuterBindings: entry.allowedOuterBindings,
          expectBindings,
        })
      ) {
        return undefined;
      }
    }

    return {
      skeleton: sha16(JSON.stringify(skeleton)),
      bodies,
    };
  }
}
