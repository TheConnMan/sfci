/**
 * Oxc AST analysis for Node E2E server preload:
 * - Reuses `collectSymbolSpans` from `src/adapters/ts/oxc-hasher.ts` (single source of truth).
 * - Tracks per-binding state mutations AND state reads (`<relPath>::<binding>` or
 *   `__global__::*`) across module-level variables, imported singletons, object-literal
 *   singletons, class methods/arrow fields, and top-level inline callbacks so mutators
 *   propagate to every reader without smearing unrelated routes in the same file.
 * - Tracks non-call value imports so imported mutable consts and lazy const modules link
 *   cleanly without pulling in uncalled router branches.
 * - Resolves V8 coverage function ranges safely, detecting transpiled offset shifts
 *   (e.g. tsx/esbuild) instead of misattributing shifted offsets to the wrong function.
 */
import * as NodeModule from "node:module";
import * as NodePath from "node:path";
import { parseSync } from "oxc-parser";
import { isRecord, type RawFsSnapshot, type RepoPathMapper } from "../shared/node-io-hooks.ts";
import { collectSymbolSpans, type IndexedSymbolSpan } from "../ts/oxc-hasher.ts";

const MUTATOR_METHOD_NAMES = new Set([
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
  "add",
  "delete",
  "clear",
]);

const OBJECT_MUTATOR_STATICS = new Set([
  "assign",
  "defineProperty",
  "defineProperties",
  "setPrototypeOf",
]);

const REFLECT_MUTATOR_STATICS = new Set(["set", "deleteProperty", "defineProperty"]);

const PURE_GLOBAL_FUNCS = new Set([
  "String",
  "Number",
  "Boolean",
  "BigInt",
  "Symbol",
  "parseInt",
  "parseFloat",
  "isNaN",
  "isFinite",
  "encodeURI",
  "encodeURIComponent",
  "decodeURI",
  "decodeURIComponent",
  "structuredClone",
]);

const PURE_STATIC_METHODS: Readonly<Record<string, ReadonlySet<string>>> = {
  JSON: new Set(["stringify", "parse"]),
  Object: new Set([
    "keys",
    "values",
    "entries",
    "hasOwn",
    "getOwnPropertyNames",
    "getOwnPropertySymbols",
    "getOwnPropertyDescriptor",
    "getOwnPropertyDescriptors",
    "getPrototypeOf",
    "is",
    "isFrozen",
    "isSealed",
    "isExtensible",
    "fromEntries",
  ]),
  Array: new Set(["isArray"]),
  Reflect: new Set([
    "get",
    "has",
    "ownKeys",
    "getOwnPropertyDescriptor",
    "getPrototypeOf",
    "isExtensible",
  ]),
  Buffer: new Set(["from", "isBuffer", "byteLength"]),
  Promise: new Set(["resolve"]),
};

const PURE_STATIC_NAMESPACES = new Set(["Math", "Number", "console"]);

const READONLY_LOOKUP_METHODS = new Set(["get", "has", "includes", "indexOf", "lastIndexOf", "at"]);

const ITERATION_CALLBACK_METHODS = new Set([
  "forEach",
  "map",
  "filter",
  "find",
  "findIndex",
  "some",
  "every",
  "flatMap",
  "reduce",
  "reduceRight",
]);

function iterationItemParamIndex(propName: string): number {
  // forEach/map/... pass the item as callback parameter 0, while
  // reduce/reduceRight pass the accumulator at 0 and the item at 1.
  return propName === "reduce" || propName === "reduceRight" ? 1 : 0;
}

const HTTP_RESPONSE_NAMES = new Set(["res", "reply", "response"]);
const HTTP_RESPONSE_SINK_METHODS = new Set([
  "end",
  "write",
  "send",
  "json",
  "status",
  "setHeader",
  "appendHeader",
  "writeHead",
]);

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

export interface StateTarget {
  readonly moduleSpec: string;
  readonly binding: string;
}

interface DeferredGetterRef {
  readonly source: string;
  readonly calleeName: string;
}

interface DeferredCallArgMutation {
  readonly source: string;
  readonly calleeName: string;
  readonly argIdx: number;
  readonly targets: readonly StateTarget[];
}

export interface StateSpanRange {
  readonly start: number;
  readonly end: number;
  readonly stateKeys: ReadonlySet<string>;
  readonly moduleTargets: ReadonlySet<string>;
}

export interface AnalyzedModuleAst {
  readonly sourceLength: number;
  readonly spans: readonly IndexedSymbolSpan[];
  /** Canonical symbol -> mutated module repo-relative paths (for `mutates: ["node-mod:<rel>"]`). */
  readonly mutators: ReadonlyMap<string, ReadonlySet<string>>;
  /** Canonical symbol -> per-binding mutated state keys (`"<rel>::<binding>"` or `"__global__::*"`). */
  readonly mutatorStateKeys: ReadonlyMap<string, ReadonlySet<string>>;
  /** Canonical symbol -> per-binding state keys READ by that symbol. */
  readonly readerStateKeys: ReadonlyMap<string, ReadonlySet<string>>;
  readonly anonymousMutatorRanges: readonly StateSpanRange[];
  readonly anonymousReaderRanges: readonly StateSpanRange[];
  /** Repo-local modules whose non-call value bindings are referenced at top level or per symbol. */
  readonly topLevelValueImports: readonly string[];
  readonly symbolValueImports: ReadonlyMap<string, readonly string[]>;
  readonly staticImports: readonly string[];
  /** Cross-file interprocedural summaries for imported getters and helper parameter mutations. */
  readonly analyzedFunctions: ReadonlySet<string>;
  readonly getterReturns: ReadonlyMap<string, readonly { stateKey: string; modTarget: string }[]>;
  readonly mutatedParamIndices: ReadonlyMap<string, ReadonlySet<number>>;
}

function readString(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  return typeof v === "string" ? v : undefined;
}

function readNumber(obj: Record<string, unknown>, key: string): number | undefined {
  const v = obj[key];
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function getIdentifierName(node: unknown): string | undefined {
  if (!isRecord(node) || node["type"] !== "Identifier") return undefined;
  return readString(node, "name");
}

function getPropertyKeyName(node: unknown): string | undefined {
  if (!isRecord(node)) return undefined;
  if (node["type"] === "Identifier") return readString(node, "name");
  if (node["type"] === "Literal") {
    const v = node["value"];
    return typeof v === "string" || typeof v === "number" ? String(v) : undefined;
  }
  return undefined;
}

function isFunctionLike(node: unknown): boolean {
  if (!isRecord(node)) return false;
  const t = node["type"];
  return (
    t === "FunctionDeclaration" || t === "FunctionExpression" || t === "ArrowFunctionExpression"
  );
}

function collectPatternIdentifiers(node: unknown, out: Set<string>): void {
  if (!isRecord(node)) return;
  const t = node["type"];
  if (t === "Identifier") {
    const name = readString(node, "name");
    if (name) out.add(name);
    return;
  }
  if (t === "AssignmentPattern") {
    collectPatternIdentifiers(node["left"], out);
    return;
  }
  if (t === "RestElement") {
    collectPatternIdentifiers(node["argument"], out);
    return;
  }
  if (t === "ArrayPattern" && Array.isArray(node["elements"])) {
    for (const el of node["elements"]) collectPatternIdentifiers(el, out);
    return;
  }
  if (t === "ObjectPattern" && Array.isArray(node["properties"])) {
    for (const prop of node["properties"]) {
      if (!isRecord(prop)) continue;
      if (prop["type"] === "RestElement") {
        collectPatternIdentifiers(prop["argument"], out);
      } else {
        collectPatternIdentifiers(prop["value"], out);
      }
    }
  }
}

function unwrapExpr(node: unknown): unknown {
  let cur = node;
  while (isRecord(cur)) {
    const t = cur["type"];
    if (
      t === "TSAsExpression" ||
      t === "TSNonNullExpression" ||
      t === "TSSatisfiesExpression" ||
      t === "ParenthesizedExpression" ||
      t === "ChainExpression"
    ) {
      cur = cur["expression"];
      continue;
    }
    if (t === "AwaitExpression") {
      cur = cur["argument"];
      continue;
    }
    break;
  }
  return cur;
}

function getStaticMemberProp(memberNode: Record<string, unknown>): string | undefined {
  if (memberNode["computed"] === true) {
    const prop = memberNode["property"];
    if (isRecord(prop) && prop["type"] === "Literal") {
      const v = prop["value"];
      if (typeof v === "string" || typeof v === "number") return String(v);
    }
    return undefined;
  }
  return getPropertyKeyName(memberNode["property"]);
}

const PRIMITIVE_RETURNING_FUNCS = new Set([
  "String",
  "Number",
  "Boolean",
  "BigInt",
  "Symbol",
  "parseInt",
  "parseFloat",
  "isNaN",
  "isFinite",
  "encodeURI",
  "encodeURIComponent",
  "decodeURI",
  "decodeURIComponent",
]);

interface NodeBuiltinBinding {
  module: string;
  member: string;
}

function normalizeBuiltinModule(spec: string): string {
  return spec.startsWith("node:") ? spec.slice(5) : spec;
}

const PURE_PRIMITIVE_PATH_FUNCS = new Set([
  "join",
  "resolve",
  "dirname",
  "basename",
  "extname",
  "relative",
  "normalize",
  "format",
]);

const PURE_PRIMITIVE_BUILTIN_FUNCS: Readonly<Record<string, ReadonlySet<string>>> = {
  path: PURE_PRIMITIVE_PATH_FUNCS,
  "path/posix": PURE_PRIMITIVE_PATH_FUNCS,
  "path/win32": PURE_PRIMITIVE_PATH_FUNCS,
  url: new Set(["fileURLToPath"]),
  os: new Set(["tmpdir", "homedir", "hostname", "platform", "arch"]),
};

const READONLY_PATH_FUNCS = new Set([
  "join",
  "resolve",
  "dirname",
  "basename",
  "extname",
  "relative",
  "normalize",
  "format",
  "parse",
  "isAbsolute",
  "toNamespacedPath",
]);

const READONLY_NODE_BUILTIN_FUNCS: Readonly<Record<string, ReadonlySet<string>>> = {
  path: READONLY_PATH_FUNCS,
  "path/posix": READONLY_PATH_FUNCS,
  "path/win32": READONLY_PATH_FUNCS,
  fs: new Set([
    "readFile",
    "readFileSync",
    "stat",
    "statSync",
    "lstat",
    "lstatSync",
    "existsSync",
    "readdir",
    "readdirSync",
    "realpath",
    "realpathSync",
    "access",
    "accessSync",
    "readlink",
    "readlinkSync",
    "createReadStream",
  ]),
  "fs/promises": new Set([
    "readFile",
    "stat",
    "lstat",
    "readdir",
    "realpath",
    "access",
    "readlink",
  ]),
  url: new Set(["fileURLToPath", "pathToFileURL", "format"]),
  os: new Set(["tmpdir", "homedir", "hostname", "platform", "arch", "type", "release"]),
};

const PRIMITIVE_STRING_METHODS = new Set([
  "trim",
  "trimStart",
  "trimEnd",
  "toLowerCase",
  "toUpperCase",
  "slice",
  "substring",
  "replace",
  "replaceAll",
  "toString",
  "startsWith",
  "endsWith",
  "includes",
  "indexOf",
  "lastIndexOf",
  "charAt",
  "charCodeAt",
  "padStart",
  "padEnd",
  "repeat",
  "concat",
]);

const URL_PRIMITIVE_PROPS = new Set([
  "pathname",
  "href",
  "origin",
  "host",
  "hostname",
  "port",
  "protocol",
  "search",
  "hash",
]);

function isNodeBuiltinSpecifier(spec: string): boolean {
  return spec.startsWith("node:") || NodeModule.isBuiltin(spec);
}

function getMemberChainParts(node: Record<string, unknown>): {
  rootName: string | undefined;
  props: string[];
} {
  const props: string[] = [];
  let cur: unknown = node;
  while (isRecord(cur) && cur["type"] === "MemberExpression") {
    const p = getStaticMemberProp(cur);
    if (p === undefined) return { rootName: undefined, props: [] };
    props.unshift(p);
    cur = unwrapExpr(cur["object"]);
  }
  return { rootName: getIdentifierName(cur), props };
}

function resolveBuiltinMemberCall(
  callee: Record<string, unknown>,
  nodeBuiltinBindings?: ReadonlyMap<string, NodeBuiltinBinding>,
): { module: string; func: string } | undefined {
  if (!nodeBuiltinBindings) return undefined;
  if (callee["type"] === "Identifier") {
    const name = readString(callee, "name");
    if (!name) return undefined;
    const b = nodeBuiltinBindings.get(name);
    if (b && b.member !== "*") return { module: b.module, func: b.member };
    return undefined;
  }
  if (callee["type"] === "MemberExpression") {
    const { rootName, props } = getMemberChainParts(callee);
    if (!rootName || props.length === 0) return undefined;
    const b = nodeBuiltinBindings.get(rootName);
    if (b?.member !== "*") return undefined;
    if (props.length === 1 && props[0]) {
      return { module: b.module, func: props[0] };
    }
    if (props.length === 2 && props[0] && props[1]) {
      if (b.module === "fs" && props[0] === "promises") {
        return { module: "fs/promises", func: props[1] };
      }
      if (b.module === "path" && (props[0] === "posix" || props[0] === "win32")) {
        return { module: `path/${props[0]}`, func: props[1] };
      }
    }
  }
  return undefined;
}

function isImmutablePrimitiveExpr(
  node: unknown,
  nodeBuiltinBindings?: ReadonlyMap<string, NodeBuiltinBinding>,
  immutableBindings?: ReadonlySet<string>,
): boolean {
  const unwrapped = unwrapExpr(node);
  if (!isRecord(unwrapped)) return false;
  const t = unwrapped["type"];
  if (t === "Literal") {
    // RegExp literals (`/x/g`) are mutable objects (`.lastIndex`), NOT immutable primitives!
    if ("regex" in unwrapped && unwrapped["regex"] !== undefined) return false;
    if (unwrapped["value"] instanceof RegExp) return false;
    return true;
  }
  if (t === "TemplateLiteral") return true;
  if (t === "Identifier") {
    const name = readString(unwrapped, "name");
    if (
      name === "undefined" ||
      name === "__dirname" ||
      name === "__filename" ||
      (name !== undefined && immutableBindings?.has(name))
    ) {
      return true;
    }
    return false;
  }
  if (t === "UnaryExpression") {
    const op = readString(unwrapped, "operator");
    return op === "-" || op === "+" || op === "!" || op === "~" || op === "typeof" || op === "void";
  }
  if (t === "BinaryExpression") return true;
  if (t === "ConditionalExpression") {
    return (
      isImmutablePrimitiveExpr(unwrapped["consequent"], nodeBuiltinBindings, immutableBindings) &&
      isImmutablePrimitiveExpr(unwrapped["alternate"], nodeBuiltinBindings, immutableBindings)
    );
  }
  if (t === "LogicalExpression") {
    return (
      isImmutablePrimitiveExpr(unwrapped["left"], nodeBuiltinBindings, immutableBindings) &&
      isImmutablePrimitiveExpr(unwrapped["right"], nodeBuiltinBindings, immutableBindings)
    );
  }
  if (t === "MemberExpression") {
    const obj = unwrapExpr(unwrapped["object"]);
    const propName = getStaticMemberProp(unwrapped);
    // `import.meta.url` / `import.meta.dirname` / `import.meta.filename`
    if (
      isRecord(obj) &&
      obj["type"] === "MetaProperty" &&
      (propName === "url" || propName === "dirname" || propName === "filename")
    ) {
      return true;
    }
    // `process.platform` / `process.arch` / `process.version`
    const objName = getIdentifierName(obj);
    if (
      objName === "process" &&
      (propName === "platform" || propName === "arch" || propName === "version")
    ) {
      return true;
    }
    // `process.env.FOO` / `process.env["FOO"]` / `process.argv[2]`
    if (isRecord(obj) && obj["type"] === "MemberExpression") {
      const innerObj = getIdentifierName(unwrapExpr(obj["object"]));
      const innerProp = getStaticMemberProp(obj);
      if (innerObj === "process" && (innerProp === "env" || innerProp === "argv")) {
        return true;
      }
    }
    // `new URL(...).pathname` / `.href` / etc.
    if (
      isRecord(obj) &&
      obj["type"] === "NewExpression" &&
      getIdentifierName(unwrapExpr(obj["callee"])) === "URL" &&
      propName !== undefined &&
      URL_PRIMITIVE_PROPS.has(propName)
    ) {
      return true;
    }
    return false;
  }
  if (t === "CallExpression") {
    const callee = unwrapExpr(unwrapped["callee"]);
    const argsList = Array.isArray(unwrapped["arguments"]) ? unwrapped["arguments"] : [];
    if (isRecord(callee)) {
      const builtinCall = resolveBuiltinMemberCall(callee, nodeBuiltinBindings);
      if (builtinCall && PURE_PRIMITIVE_BUILTIN_FUNCS[builtinCall.module]?.has(builtinCall.func)) {
        return argsList.every((arg) =>
          isImmutablePrimitiveExpr(arg, nodeBuiltinBindings, immutableBindings),
        );
      }
    }
    if (isRecord(callee) && callee["type"] === "Identifier") {
      const name = readString(callee, "name");
      if (name && PRIMITIVE_RETURNING_FUNCS.has(name)) return true;
    }
    if (isRecord(callee) && callee["type"] === "MemberExpression") {
      const { rootName, props } = getMemberChainParts(callee);
      const lastProp = props[props.length - 1];
      if (rootName === "JSON" && lastProp === "stringify") return true;
      if (rootName === "Math" || rootName === "Number") return true;
      if (rootName === "Date" && lastProp === "now") return true;
      if (rootName === "process" && lastProp === "cwd") return true;
      if (lastProp !== undefined && PRIMITIVE_STRING_METHODS.has(lastProp)) {
        const obj = unwrapExpr(callee["object"]);
        if (
          isImmutablePrimitiveExpr(obj, nodeBuiltinBindings, immutableBindings) ||
          (isRecord(obj) &&
            obj["type"] === "NewExpression" &&
            getIdentifierName(unwrapExpr(obj["callee"])) === "URL")
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

function isArg0OnlyMutatorStatic(callee: unknown, locals: ReadonlySet<string>): boolean {
  const c = unwrapExpr(callee);
  if (!isRecord(c) || c["type"] !== "MemberExpression") return false;
  const objName = getIdentifierName(unwrapExpr(c["object"]));
  const propName = getStaticMemberProp(c);
  if (!objName || !propName || locals.has(objName)) return false;
  if (objName === "Object" && OBJECT_MUTATOR_STATICS.has(propName)) return true;
  if (objName === "Reflect" && REFLECT_MUTATOR_STATICS.has(propName)) return true;
  return false;
}

function isPureReadonlyCall(
  callee: unknown,
  locals: ReadonlySet<string>,
  argCount: number,
  stateAliasLocals?: ReadonlySet<string>,
): boolean {
  const c = unwrapExpr(callee);
  if (!isRecord(c)) return false;
  if (c["type"] === "Identifier") {
    const name = readString(c, "name");
    return name !== undefined && !locals.has(name) && PURE_GLOBAL_FUNCS.has(name);
  }
  if (c["type"] === "MemberExpression") {
    const objName = getIdentifierName(unwrapExpr(c["object"]));
    const propName = getStaticMemberProp(c);
    if (!objName || !propName) return false;
    if (!locals.has(objName)) {
      if (PURE_STATIC_NAMESPACES.has(objName)) return true;
      const methods = PURE_STATIC_METHODS[objName];
      if (methods?.has(propName)) return true;
      if (objName === "Array" && propName === "from" && argCount <= 1) return true;
    } else if (
      HTTP_RESPONSE_NAMES.has(objName) &&
      HTTP_RESPONSE_SINK_METHODS.has(propName) &&
      !stateAliasLocals?.has(objName)
    ) {
      return true;
    }
  }
  return false;
}

function collectLocalDecls(node: unknown, locals: Set<string>): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectLocalDecls(item, locals);
    return;
  }
  if (!isRecord(node)) return;
  const t = node["type"];
  if (isFunctionLike(node) || t === "ClassDeclaration" || t === "ClassExpression") {
    const id = getIdentifierName(node["id"]);
    if (id) locals.add(id);
    return;
  }
  if (t === "VariableDeclaration" && Array.isArray(node["declarations"])) {
    for (const decl of node["declarations"]) {
      if (isRecord(decl)) collectPatternIdentifiers(decl["id"], locals);
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (SKIP_AST_KEYS.has(k)) continue;
    if (v && typeof v === "object") collectLocalDecls(v, locals);
  }
}

function parseProgramForAnalysis(relPath: string, code: string): unknown {
  let parsed = parseSync(relPath, code);
  if (parsed.errors && parsed.errors.length > 0 && !/\.[cm]?tsx?$/i.test(relPath)) {
    parsed = parseSync("module.tsx", code);
  }
  if (parsed.errors && parsed.errors.length > 0) return undefined;
  return parsed.program;
}

function readRequireSpecifier(init: unknown): string | undefined {
  if (!isRecord(init) || init["type"] !== "CallExpression") return undefined;
  if (getIdentifierName(init["callee"]) !== "require") return undefined;
  const args = init["arguments"];
  if (!Array.isArray(args) || !isRecord(args[0])) return undefined;
  if (args[0]["type"] === "Literal" && typeof args[0]["value"] === "string") {
    return args[0]["value"];
  }
  return undefined;
}

interface RawStateRange {
  start: number;
  end: number;
  targets: StateTarget[];
  deferredGetters?: DeferredGetterRef[] | undefined;
  deferredCallArgs?: DeferredCallArgMutation[] | undefined;
}

interface ReExportInfo {
  named: Map<string, { source: string; importedName: string }>;
  wildcardSources: string[];
  exportedNames: Set<string>;
}

interface RawAnalysis {
  program: unknown;
  mutators: Map<string, Set<string>>;
  mutatorTargets: Map<string, StateTarget[]>;
  readerTargets: Map<string, StateTarget[]>;
  anonymousMutatorRanges: RawStateRange[];
  anonymousReaderRanges: RawStateRange[];
  topLevelValueImports: Set<string>;
  symbolValueImports: Map<string, Set<string>>;
  staticImports: string[];
  analyzedFunctions: Set<string>;
  getterReturns: Map<string, StateTarget[]>;
  mutatedParamIndices: Map<string, Set<number>>;
  deferredGetterMutations: Map<string, DeferredGetterRef[]>;
  deferredCallArgMutations: Map<string, DeferredCallArgMutation[]>;
  reExportInfo: ReExportInfo;
}

interface ExprResolution {
  targets: StateTarget[];
  paramIndices: Set<number>;
  nsSource?: string | undefined;
  deferredGetters: DeferredGetterRef[];
}

function mergeUniqueTargets(dest: StateTarget[], src: readonly StateTarget[]): boolean {
  let changed = false;
  for (const t of src) {
    if (!dest.some((e) => e.moduleSpec === t.moduleSpec && e.binding === t.binding)) {
      dest.push(t);
      changed = true;
    }
  }
  return changed;
}

function mergeUniqueGetters(dest: DeferredGetterRef[], src: readonly DeferredGetterRef[]): boolean {
  let changed = false;
  for (const g of src) {
    if (!dest.some((e) => e.source === g.source && e.calleeName === g.calleeName)) {
      dest.push(g);
      changed = true;
    }
  }
  return changed;
}

function analyzeProgramInternal(relPath: string, code: string): RawAnalysis {
  const program = parseProgramForAnalysis(relPath, code);
  const mutators = new Map<string, Set<string>>();
  const mutatorTargets = new Map<string, StateTarget[]>();
  const readerTargets = new Map<string, StateTarget[]>();
  const anonymousMutatorRanges: RawStateRange[] = [];
  const anonymousReaderRanges: RawStateRange[] = [];
  const topLevelValueImports = new Set<string>();
  const symbolValueImports = new Map<string, Set<string>>();
  const staticImportSet = new Set<string>();
  const analyzedFunctions = new Set<string>();
  const getterReturns = new Map<string, StateTarget[]>();
  const mutatedParamIndices = new Map<string, Set<number>>();
  const deferredGetterMutations = new Map<string, DeferredGetterRef[]>();
  const deferredCallArgMutations = new Map<string, DeferredCallArgMutation[]>();

  if (!isRecord(program) || !Array.isArray(program["body"])) {
    return {
      program,
      mutators,
      mutatorTargets,
      readerTargets,
      anonymousMutatorRanges,
      anonymousReaderRanges,
      topLevelValueImports,
      symbolValueImports,
      staticImports: [],
      analyzedFunctions,
      getterReturns,
      mutatedParamIndices,
      deferredGetterMutations,
      deferredCallArgMutations,
      reExportInfo: { named: new Map(), wildcardSources: [], exportedNames: new Set() },
    };
  }

  const moduleBindings = new Set<string>();
  const localFunctionBindings = new Set<string>();
  const immutablePrimitiveBindings = new Set<string>();
  const nodeBuiltinBindings = new Map<string, NodeBuiltinBinding>();
  const moduleBuiltinAliases = new Map<string, StateTarget>();
  const importBindings = new Map<
    string,
    { source: string; importedName: string; isNamespace: boolean }
  >();
  const localExportAliases = new Map<string, Set<string>>();
  const reExportNamed = new Map<string, { source: string; importedName: string }>();
  const reWildcardSources: string[] = [];
  const exportedNames = new Set<string>();
  const localFunctions = new Map<
    string,
    { fnNode: Record<string, unknown>; thisBinding: string | undefined }
  >();

  const addExportAlias = (localName: string, exportedName: string): void => {
    if (localName === exportedName) return;
    let set = localExportAliases.get(localName);
    if (!set) {
      set = new Set<string>();
      localExportAliases.set(localName, set);
    }
    set.add(exportedName);
  };

  const registerLocalFunc = (
    name: string,
    fnNode: Record<string, unknown>,
    thisBinding: string | undefined,
  ): void => {
    localFunctions.set(name, { fnNode, thisBinding });
    analyzedFunctions.add(name);
    const aliases = localExportAliases.get(name);
    if (aliases) {
      for (const a of aliases) analyzedFunctions.add(a);
    }
  };

  const registerClassMethods = (clsNode: Record<string, unknown>, isDefault: boolean): void => {
    const className = getIdentifierName(clsNode["id"]) ?? (isDefault ? "default" : undefined);
    const thisKey = className ?? "*";
    const bodyNode = clsNode["body"];
    const members = isRecord(bodyNode) && Array.isArray(bodyNode["body"]) ? bodyNode["body"] : [];
    for (const member of members) {
      if (!isRecord(member)) continue;
      if (
        (member["type"] === "MethodDefinition" || member["type"] === "PropertyDefinition") &&
        isRecord(member["value"]) &&
        isFunctionLike(member["value"])
      ) {
        const mname = getPropertyKeyName(member["key"]);
        if (!mname) continue;
        const tb =
          member["type"] === "MethodDefinition" && mname === "constructor" ? undefined : thisKey;
        if (className) registerLocalFunc(`${className}.${mname}`, member["value"], tb);
      }
    }
  };

  const registerObjectSingletonMethods = (
    objName: string | undefined,
    objNode: Record<string, unknown>,
  ): void => {
    if (!Array.isArray(objNode["properties"])) return;
    const thisKey = objName ?? "*";
    for (const prop of objNode["properties"]) {
      if (!isRecord(prop) || prop["type"] !== "Property") continue;
      if (!isRecord(prop["value"]) || !isFunctionLike(prop["value"])) continue;
      const mname = getPropertyKeyName(prop["key"]);
      if (!mname) continue;
      if (objName) registerLocalFunc(`${objName}.${mname}`, prop["value"], thisKey);
    }
  };

  for (const rawItem of program["body"]) {
    if (!isRecord(rawItem)) continue;
    if (rawItem["type"] === "ImportDeclaration") {
      const src = isRecord(rawItem["source"]) ? readString(rawItem["source"], "value") : undefined;
      if (src) {
        staticImportSet.add(src);
        if (Array.isArray(rawItem["specifiers"])) {
          for (const spec of rawItem["specifiers"]) {
            if (!isRecord(spec)) continue;
            const localName = getIdentifierName(spec["local"]);
            if (!localName) continue;
            let importedName = localName;
            let isNamespace = false;
            if (spec["type"] === "ImportDefaultSpecifier") {
              importedName = "default";
            } else if (spec["type"] === "ImportNamespaceSpecifier") {
              importedName = "*";
              isNamespace = true;
            } else if (spec["type"] === "ImportSpecifier") {
              importedName = getPropertyKeyName(spec["imported"]) ?? localName;
            }
            importBindings.set(localName, { source: src, importedName, isNamespace });
            if (isNodeBuiltinSpecifier(src)) {
              nodeBuiltinBindings.set(localName, {
                module: normalizeBuiltinModule(src),
                member: isNamespace || importedName === "default" ? "*" : importedName,
              });
            }
          }
        }
      }
      continue;
    }
    if (
      (rawItem["type"] === "ExportNamedDeclaration" ||
        rawItem["type"] === "ExportAllDeclaration") &&
      isRecord(rawItem["source"])
    ) {
      const src = readString(rawItem["source"], "value");
      if (src) staticImportSet.add(src);
    }
    if (rawItem["type"] === "ExportAllDeclaration" && isRecord(rawItem["source"])) {
      const allSrc = readString(rawItem["source"], "value");
      if (allSrc) {
        const exportedAll =
          rawItem["exported"] !== null && rawItem["exported"] !== undefined
            ? getPropertyKeyName(rawItem["exported"])
            : undefined;
        if (exportedAll) {
          reExportNamed.set(exportedAll, { source: allSrc, importedName: "*" });
          exportedNames.add(exportedAll);
        } else {
          reWildcardSources.push(allSrc);
        }
      }
    }
    if (rawItem["type"] === "ExportNamedDeclaration") {
      const namedSrc = isRecord(rawItem["source"])
        ? readString(rawItem["source"], "value")
        : undefined;
      if (namedSrc && Array.isArray(rawItem["specifiers"])) {
        for (const spec of rawItem["specifiers"]) {
          if (!isRecord(spec)) continue;
          const expName = getPropertyKeyName(spec["exported"]);
          if (expName) {
            reExportNamed.set(expName, {
              source: namedSrc,
              importedName: getPropertyKeyName(spec["local"]) ?? "*",
            });
            exportedNames.add(expName);
          }
        }
      } else if (!namedSrc) {
        if (Array.isArray(rawItem["specifiers"])) {
          for (const spec of rawItem["specifiers"]) {
            if (!isRecord(spec)) continue;
            const expName = getPropertyKeyName(spec["exported"]);
            if (expName) exportedNames.add(expName);
          }
        }
        const declNode = rawItem["declaration"];
        if (isRecord(declNode)) {
          if (
            declNode["type"] === "VariableDeclaration" &&
            Array.isArray(declNode["declarations"])
          ) {
            for (const d of declNode["declarations"]) {
              if (!isRecord(d)) continue;
              const ids = new Set<string>();
              collectPatternIdentifiers(d["id"], ids);
              for (const id of ids) exportedNames.add(id);
            }
          } else if (
            declNode["type"] === "FunctionDeclaration" ||
            declNode["type"] === "ClassDeclaration"
          ) {
            const declName = getIdentifierName(declNode["id"]);
            if (declName) exportedNames.add(declName);
          }
        }
      }
    }
    if (rawItem["type"] === "ExportDefaultDeclaration") {
      exportedNames.add("default");
    }
    if (rawItem["type"] === "ExportDefaultDeclaration") {
      const defId = getIdentifierName(rawItem["declaration"]);
      if (defId) addExportAlias(defId, "default");
    } else if (
      rawItem["type"] === "ExportNamedDeclaration" &&
      Array.isArray(rawItem["specifiers"])
    ) {
      for (const spec of rawItem["specifiers"]) {
        if (!isRecord(spec)) continue;
        const loc = getIdentifierName(spec["local"]);
        const exp = getPropertyKeyName(spec["exported"]);
        if (loc && exp) addExportAlias(loc, exp);
      }
    }
    const isDefault = rawItem["type"] === "ExportDefaultDeclaration";
    const decl =
      rawItem["type"] === "ExportNamedDeclaration" || isDefault ? rawItem["declaration"] : rawItem;
    if (!isRecord(decl)) continue;
    if (decl["type"] === "VariableDeclaration" && Array.isArray(decl["declarations"])) {
      const isConst = decl["kind"] === "const";
      for (const d of decl["declarations"]) {
        if (!isRecord(d)) continue;
        const reqSpec = readRequireSpecifier(d["init"]);
        if (reqSpec) {
          staticImportSet.add(reqSpec);
          const spec = reqSpec;
          const bindRequire = (id: string, importedName: string, isNamespace: boolean): void => {
            importBindings.set(id, { source: spec, importedName, isNamespace });
            if (isNodeBuiltinSpecifier(spec)) {
              nodeBuiltinBindings.set(id, {
                module: normalizeBuiltinModule(spec),
                member: isNamespace || importedName === "default" ? "*" : importedName,
              });
            }
          };
          const pat = d["id"];
          if (isRecord(pat) && pat["type"] === "Identifier") {
            // Whole-object require (`const state = require("./state.ts")`)
            // binds like a namespace import so `state.count` resolves to the
            // defining module's `count` binding.
            const id = getIdentifierName(pat);
            if (id) bindRequire(id, "*", true);
          } else if (
            isRecord(pat) &&
            pat["type"] === "ObjectPattern" &&
            Array.isArray(pat["properties"])
          ) {
            for (const prop of pat["properties"]) {
              if (!isRecord(prop)) continue;
              const propIds = new Set<string>();
              if (prop["type"] === "RestElement") {
                collectPatternIdentifiers(prop["argument"], propIds);
                for (const id of propIds) bindRequire(id, "*", true);
              } else {
                const propName =
                  prop["computed"] === true ? undefined : getPropertyKeyName(prop["key"]);
                collectPatternIdentifiers(prop["value"], propIds);
                for (const id of propIds) {
                  bindRequire(id, propName ?? "*", propName === undefined);
                }
              }
            }
          } else {
            const reqIds = new Set<string>();
            collectPatternIdentifiers(pat, reqIds);
            for (const id of reqIds) bindRequire(id, "*", true);
          }
        } else {
          const initUnwrapped = unwrapExpr(d["init"]);
          // Handle ONLY pure/read-only builtin namespace aliases (`const fsp = fs.promises`,
          // `const { readFile } = fs.promises`, `const { join: myJoin } = path`).
          // NEVER treat mutable builtin singletons (`http.globalAgent`, `process.env`) as
          // read-only builtin aliases: keep them in `moduleBindings` AND alias to `builtin:*`.
          const resolveReadonlyBuiltinSource = ():
            | { module: string; member: string }
            | undefined => {
            if (!isConst || !isRecord(initUnwrapped)) return undefined;
            if (initUnwrapped["type"] === "Identifier") {
              const n = readString(initUnwrapped, "name");
              const b = n ? nodeBuiltinBindings.get(n) : undefined;
              return b ? { module: b.module, member: b.member } : undefined;
            }
            if (initUnwrapped["type"] === "MemberExpression") {
              const { rootName, props } = getMemberChainParts(initUnwrapped);
              if (!rootName || props.length === 0) return undefined;
              const b = nodeBuiltinBindings.get(rootName);
              if (b?.member !== "*") return undefined;
              if (props.length === 1 && props[0]) {
                if (b.module === "fs" && props[0] === "promises") {
                  return { module: "fs/promises", member: "*" };
                }
                if (b.module === "path" && (props[0] === "posix" || props[0] === "win32")) {
                  return { module: `path/${props[0]}`, member: "*" };
                }
                if (READONLY_NODE_BUILTIN_FUNCS[b.module]?.has(props[0])) {
                  return { module: b.module, member: props[0] };
                }
              } else if (props.length === 2 && props[0] && props[1]) {
                if (
                  b.module === "fs" &&
                  props[0] === "promises" &&
                  READONLY_NODE_BUILTIN_FUNCS["fs/promises"]?.has(props[1])
                ) {
                  return { module: "fs/promises", member: props[1] };
                }
                if (
                  b.module === "path" &&
                  (props[0] === "posix" || props[0] === "win32") &&
                  READONLY_NODE_BUILTIN_FUNCS[`path/${props[0]}`]?.has(props[1])
                ) {
                  return { module: `path/${props[0]}`, member: props[1] };
                }
              }
            }
            return undefined;
          };

          const readonlyBuiltinSrc = resolveReadonlyBuiltinSource();
          let handledAsReadonlyBuiltin = false;
          if (readonlyBuiltinSrc) {
            const pat = d["id"];
            if (isRecord(pat) && pat["type"] === "Identifier") {
              const id = getIdentifierName(pat);
              if (id) {
                nodeBuiltinBindings.set(id, readonlyBuiltinSrc);
                handledAsReadonlyBuiltin = true;
              }
            } else if (
              readonlyBuiltinSrc.member === "*" &&
              isRecord(pat) &&
              pat["type"] === "ObjectPattern" &&
              Array.isArray(pat["properties"])
            ) {
              handledAsReadonlyBuiltin = true;
              for (const prop of pat["properties"]) {
                if (!isRecord(prop) || prop["type"] === "RestElement") {
                  handledAsReadonlyBuiltin = false;
                  break;
                }
                const propName =
                  prop["computed"] === true ? undefined : getPropertyKeyName(prop["key"]);
                const localId = getIdentifierName(prop["value"]);
                if (
                  !propName ||
                  !localId ||
                  !READONLY_NODE_BUILTIN_FUNCS[readonlyBuiltinSrc.module]?.has(propName)
                ) {
                  handledAsReadonlyBuiltin = false;
                  break;
                }
              }
              if (handledAsReadonlyBuiltin) {
                for (const prop of pat["properties"]) {
                  if (!isRecord(prop)) continue;
                  const propName = getPropertyKeyName(prop["key"]);
                  const localId = getIdentifierName(prop["value"]);
                  if (propName && localId) {
                    nodeBuiltinBindings.set(localId, {
                      module: readonlyBuiltinSrc.module,
                      member: propName,
                    });
                  }
                }
              }
            }
          }

          if (!handledAsReadonlyBuiltin) {
            collectPatternIdentifiers(d["id"], moduleBindings);
            const idName = getIdentifierName(d["id"]);
            if (idName) {
              // Record mutable builtin singleton aliases (e.g. `const agent = http.globalAgent`,
              // `const env = proc.env`) so mutations propagate across readers of that singleton.
              if (isRecord(initUnwrapped) && initUnwrapped["type"] === "MemberExpression") {
                const { rootName, props } = getMemberChainParts(initUnwrapped);
                if (rootName && props.length >= 1 && props[0]) {
                  const b = nodeBuiltinBindings.get(rootName);
                  if (b && b.member === "*") {
                    moduleBuiltinAliases.set(idName, {
                      moduleSpec: `builtin:${b.module}`,
                      binding: props[0],
                    });
                  } else if (rootName === "process") {
                    moduleBuiltinAliases.set(idName, {
                      moduleSpec: "builtin:process",
                      binding: props[0],
                    });
                  }
                }
              }
              if (isRecord(d["init"]) && isFunctionLike(d["init"])) {
                if (isConst) localFunctionBindings.add(idName);
                registerLocalFunc(idName, d["init"], undefined);
              } else if (
                isConst &&
                isImmutablePrimitiveExpr(d["init"], nodeBuiltinBindings, immutablePrimitiveBindings)
              ) {
                immutablePrimitiveBindings.add(idName);
              } else if (isRecord(d["init"]) && d["init"]["type"] === "ObjectExpression") {
                registerObjectSingletonMethods(idName, d["init"]);
              }
            }
          }
        }
      }
    } else if (decl["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(decl["id"]) ?? (isDefault ? "default" : undefined);
      if (name) {
        moduleBindings.add(name);
        localFunctionBindings.add(name);
        registerLocalFunc(name, decl, undefined);
      }
    } else if (
      decl["type"] === "ClassDeclaration" ||
      (isDefault && decl["type"] === "ClassExpression")
    ) {
      const name = getIdentifierName(decl["id"]);
      if (name) {
        moduleBindings.add(name);
        localFunctionBindings.add(name);
      }
      registerClassMethods(decl, isDefault);
    } else if (isDefault && isFunctionLike(decl)) {
      registerLocalFunc("default", decl, undefined);
    } else if (isDefault && decl["type"] === "ObjectExpression") {
      registerObjectSingletonMethods("default", decl);
    }
  }

  // Propagate export aliases into analyzedFunctions
  for (const [loc, aliases] of localExportAliases.entries()) {
    if (analyzedFunctions.has(loc)) {
      for (const a of aliases) analyzedFunctions.add(a);
    }
  }

  const expandTargetAliases = (target: StateTarget): StateTarget[] => {
    if (target.moduleSpec !== relPath) return [target];
    const aliases = localExportAliases.get(target.binding);
    if (!aliases || aliases.size === 0) return [target];
    const out: StateTarget[] = [target];
    for (const alias of aliases) {
      out.push({ moduleSpec: relPath, binding: alias });
    }
    return out;
  };

  const isNodeBuiltinCall = (callee: unknown, locals: ReadonlySet<string>): boolean => {
    const c = unwrapExpr(callee);
    if (!isRecord(c)) return false;
    if (c["type"] === "Identifier") {
      const name = readString(c, "name");
      if (!name || locals.has(name)) return false;
    } else if (c["type"] === "MemberExpression") {
      const { rootName } = getMemberChainParts(c);
      if (!rootName || locals.has(rootName)) return false;
    } else {
      return false;
    }
    const call = resolveBuiltinMemberCall(c, nodeBuiltinBindings);
    if (!call) return false;
    return READONLY_NODE_BUILTIN_FUNCS[call.module]?.has(call.func) === true;
  };

  const isMutableArgTarget = (target: StateTarget): boolean => {
    if (target.moduleSpec === relPath) {
      if (
        localFunctionBindings.has(target.binding) ||
        immutablePrimitiveBindings.has(target.binding)
      ) {
        return false;
      }
    }
    return true;
  };

  const recordMutation = (symbol: string, target: StateTarget): void => {
    const modKey = target.moduleSpec === "__global__" ? relPath : target.moduleSpec;
    let modSet = mutators.get(symbol);
    if (!modSet) {
      modSet = new Set<string>();
      mutators.set(symbol, modSet);
    }
    modSet.add(modKey);

    let list = mutatorTargets.get(symbol);
    if (!list) {
      list = [];
      mutatorTargets.set(symbol, list);
    }
    for (const t of expandTargetAliases(target)) list.push(t);
  };

  const recordDeferredGetterMutation = (symbol: string, ref: DeferredGetterRef): void => {
    let list = deferredGetterMutations.get(symbol);
    if (!list) {
      list = [];
      deferredGetterMutations.set(symbol, list);
    }
    list.push(ref);
  };

  const recordDeferredCallArgMutation = (symbol: string, item: DeferredCallArgMutation): void => {
    let list = deferredCallArgMutations.get(symbol);
    if (!list) {
      list = [];
      deferredCallArgMutations.set(symbol, list);
    }
    list.push(item);
  };

  const recordReadTarget = (symbol: string, target: StateTarget): void => {
    let list = readerTargets.get(symbol);
    if (!list) {
      list = [];
      readerTargets.set(symbol, list);
    }
    for (const t of expandTargetAliases(target)) list.push(t);
  };

  const recordSymbolValueImport = (symbols: readonly string[], spec: string): void => {
    for (const sym of symbols) {
      let set = symbolValueImports.get(sym);
      if (!set) {
        set = new Set<string>();
        symbolValueImports.set(sym, set);
      }
      set.add(spec);
    }
  };

  interface FunctionAliasEnv {
    locals: Set<string>;
    localAliases: Map<string, StateTarget[]>;
    localParamAliases: Map<string, Set<number>>;
    localNsAliases: Map<string, string>;
    localDeferredGetters: Map<string, DeferredGetterRef[]>;
    resolveExpr: (node: unknown, includeContainers?: boolean) => ExprResolution;
  }

  const buildFunctionAliasEnv = (
    fnNode: Record<string, unknown>,
    thisBinding: string | undefined,
    inheritedLocals: ReadonlySet<string>,
    inheritedAliases?: ReadonlyMap<string, StateTarget[]>,
    inheritedNsAliases?: ReadonlyMap<string, string>,
    inheritedDeferredGetters?: ReadonlyMap<string, DeferredGetterRef[]>,
    extraParamAliasTargets?: readonly StateTarget[],
    extraParamAliasIdx = 0,
  ): FunctionAliasEnv => {
    const locals = new Set<string>(inheritedLocals);
    const localAliases = new Map<string, StateTarget[]>();
    const localParamAliases = new Map<string, Set<number>>();
    const localNsAliases = new Map<string, string>();
    const localDeferredGetters = new Map<string, DeferredGetterRef[]>();

    if (inheritedAliases) {
      for (const [k, v] of inheritedAliases.entries()) localAliases.set(k, [...v]);
    }
    if (inheritedNsAliases) {
      for (const [k, v] of inheritedNsAliases.entries()) localNsAliases.set(k, v);
    }
    if (inheritedDeferredGetters) {
      for (const [k, v] of inheritedDeferredGetters.entries()) localDeferredGetters.set(k, [...v]);
    }

    if (Array.isArray(fnNode["params"])) {
      for (let idx = 0; idx < fnNode["params"].length; idx++) {
        const p = fnNode["params"][idx];
        const pIds = new Set<string>();
        collectPatternIdentifiers(p, pIds);
        for (const id of pIds) {
          locals.add(id);
          // Shadow inherited aliases when param redeclares the same identifier
          localAliases.delete(id);
          localNsAliases.delete(id);
          localDeferredGetters.delete(id);
          let set = localParamAliases.get(id);
          if (!set) {
            set = new Set<number>();
            localParamAliases.set(id, set);
          }
          set.add(idx);
          if (
            idx === extraParamAliasIdx &&
            extraParamAliasTargets &&
            extraParamAliasTargets.length > 0
          ) {
            localAliases.set(id, [...extraParamAliasTargets]);
          }
        }
      }
    }

    const ownLocals = new Set<string>();
    collectLocalDecls(fnNode["body"], ownLocals);
    for (const id of ownLocals) {
      locals.add(id);
      localAliases.delete(id);
      localNsAliases.delete(id);
      localDeferredGetters.delete(id);
    }

    const resolveExpr = (rawNode: unknown, includeContainers = false): ExprResolution => {
      const node = unwrapExpr(rawNode);
      const empty = (): ExprResolution => ({
        targets: [],
        paramIndices: new Set<number>(),
        deferredGetters: [],
      });
      if (!isRecord(node)) return empty();
      const t = node["type"];

      if (t === "ThisExpression") {
        const res = empty();
        if (thisBinding !== undefined) {
          res.targets.push({ moduleSpec: relPath, binding: thisBinding });
        }
        return res;
      }

      if (t === "Identifier") {
        const name = readString(node, "name");
        if (!name) return empty();
        if (localNsAliases.has(name)) {
          return {
            targets: [],
            paramIndices: new Set<number>(),
            nsSource: localNsAliases.get(name),
            deferredGetters: [],
          };
        }
        if (
          localAliases.has(name) ||
          localParamAliases.has(name) ||
          localDeferredGetters.has(name)
        ) {
          return {
            targets: [...(localAliases.get(name) ?? [])],
            paramIndices: new Set<number>(localParamAliases.get(name) ?? []),
            deferredGetters: [...(localDeferredGetters.get(name) ?? [])],
          };
        }
        if (locals.has(name)) return empty();
        if (name === "globalThis" || name === "global") {
          return {
            targets: [{ moduleSpec: "__global__", binding: "*" }],
            paramIndices: new Set<number>(),
            deferredGetters: [],
          };
        }
        if (name === "process" && !importBindings.has(name) && !moduleBindings.has(name)) {
          return {
            targets: [],
            paramIndices: new Set<number>(),
            nsSource: "builtin:process",
            deferredGetters: [],
          };
        }
        if (moduleBindings.has(name)) {
          const targets: StateTarget[] = [{ moduleSpec: relPath, binding: name }];
          const builtinAlias = moduleBuiltinAliases.get(name);
          if (builtinAlias) targets.push(builtinAlias);
          return {
            targets,
            paramIndices: new Set<number>(),
            deferredGetters: [],
          };
        }
        const imp = importBindings.get(name);
        if (imp !== undefined) {
          if (isNodeBuiltinSpecifier(imp.source)) {
            const builtinSpec = `builtin:${normalizeBuiltinModule(imp.source)}`;
            if (imp.isNamespace || imp.importedName === "default") {
              return {
                targets: [],
                paramIndices: new Set<number>(),
                nsSource: builtinSpec,
                deferredGetters: [],
              };
            }
            return {
              targets: [{ moduleSpec: builtinSpec, binding: imp.importedName }],
              paramIndices: new Set<number>(),
              deferredGetters: [],
            };
          }
          if (imp.isNamespace) {
            return {
              targets: [],
              paramIndices: new Set<number>(),
              nsSource: imp.source,
              deferredGetters: [],
            };
          }
          return {
            targets: [{ moduleSpec: imp.source, binding: imp.importedName }],
            paramIndices: new Set<number>(),
            deferredGetters: [],
          };
        }
        return empty();
      }

      if (t === "MemberExpression") {
        const objRes = resolveExpr(node["object"], false);
        if (objRes.nsSource !== undefined) {
          const staticProp = getStaticMemberProp(node);
          return {
            targets: [
              {
                moduleSpec: objRes.nsSource,
                binding: staticProp ?? "*",
              },
            ],
            paramIndices: new Set<number>(),
            deferredGetters: [],
          };
        }
        return objRes;
      }

      if (t === "CallExpression") {
        const callee = unwrapExpr(node["callee"]);
        const args = Array.isArray(node["arguments"]) ? node["arguments"] : [];
        if (isRecord(callee) && callee["type"] === "Identifier") {
          const fnName = readString(callee, "name");
          if (fnName && !locals.has(fnName)) {
            const ret = getterReturns.get(fnName);
            if (ret && ret.length > 0) {
              return {
                targets: [...ret],
                paramIndices: new Set<number>(),
                deferredGetters: [],
              };
            }
            const imp = importBindings.get(fnName);
            if (imp && !imp.isNamespace && imp.source.startsWith(".")) {
              return {
                targets: [],
                paramIndices: new Set<number>(),
                deferredGetters: [{ source: imp.source, calleeName: imp.importedName }],
              };
            }
          }
          return empty();
        }
        if (isRecord(callee) && callee["type"] === "MemberExpression") {
          const objNode = unwrapExpr(callee["object"]);
          const objName = getIdentifierName(objNode);
          const staticProp = getStaticMemberProp(callee);

          if (
            objName === "Object" &&
            !locals.has("Object") &&
            (staticProp === "values" || staticProp === "entries") &&
            args[0] !== undefined
          ) {
            return resolveExpr(args[0], false);
          }
          if (isPureReadonlyCall(callee, locals, args.length)) {
            return empty();
          }
          const objRes = resolveExpr(objNode, false);
          if (objRes.nsSource !== undefined && staticProp !== undefined) {
            if (objRes.nsSource.startsWith(".")) {
              return {
                targets: [],
                paramIndices: new Set<number>(),
                deferredGetters: [{ source: objRes.nsSource, calleeName: staticProp }],
              };
            }
            return empty();
          }
          if (objName && staticProp) {
            const methodRet = getterReturns.get(`${objName}.${staticProp}`);
            if (methodRet && methodRet.length > 0) {
              return {
                targets: [...methodRet],
                paramIndices: new Set<number>(),
                deferredGetters: [],
              };
            }
          }
          // Method call on a state target/param (e.g. `cache.get(k)`, `store.getItems()`, `this.getItems()`)
          if (
            objRes.targets.length > 0 ||
            objRes.paramIndices.size > 0 ||
            objRes.deferredGetters.length > 0
          ) {
            return objRes;
          }
        }
        return empty();
      }

      if (t === "ConditionalExpression") {
        const res = empty();
        for (const branch of [node["consequent"], node["alternate"]]) {
          const br = resolveExpr(branch, includeContainers);
          mergeUniqueTargets(res.targets, br.targets);
          for (const p of br.paramIndices) res.paramIndices.add(p);
          mergeUniqueGetters(res.deferredGetters, br.deferredGetters);
        }
        return res;
      }

      if (t === "LogicalExpression") {
        const res = empty();
        for (const branch of [node["left"], node["right"]]) {
          const br = resolveExpr(branch, includeContainers);
          mergeUniqueTargets(res.targets, br.targets);
          for (const p of br.paramIndices) res.paramIndices.add(p);
          mergeUniqueGetters(res.deferredGetters, br.deferredGetters);
        }
        return res;
      }

      if (t === "SequenceExpression" && Array.isArray(node["expressions"])) {
        const last = node["expressions"][node["expressions"].length - 1];
        return resolveExpr(last, includeContainers);
      }

      if (includeContainers) {
        if (t === "ObjectExpression" && Array.isArray(node["properties"])) {
          const res = empty();
          for (const prop of node["properties"]) {
            if (!isRecord(prop)) continue;
            const valNode = prop["type"] === "SpreadElement" ? prop["argument"] : prop["value"];
            const sub = resolveExpr(valNode, true);
            if (sub.nsSource !== undefined) {
              mergeUniqueTargets(res.targets, [{ moduleSpec: sub.nsSource, binding: "*" }]);
            }
            mergeUniqueTargets(res.targets, sub.targets);
            for (const p of sub.paramIndices) res.paramIndices.add(p);
            mergeUniqueGetters(res.deferredGetters, sub.deferredGetters);
          }
          return res;
        }
        if (t === "ArrayExpression" && Array.isArray(node["elements"])) {
          const res = empty();
          for (const el of node["elements"]) {
            if (!isRecord(el)) continue;
            const valNode = el["type"] === "SpreadElement" ? el["argument"] : el;
            const sub = resolveExpr(valNode, true);
            if (sub.nsSource !== undefined) {
              mergeUniqueTargets(res.targets, [{ moduleSpec: sub.nsSource, binding: "*" }]);
            }
            mergeUniqueTargets(res.targets, sub.targets);
            for (const p of sub.paramIndices) res.paramIndices.add(p);
            mergeUniqueGetters(res.deferredGetters, sub.deferredGetters);
          }
          return res;
        }
      }

      return empty();
    };

    const bindAliasResult = (id: string, res: ExprResolution): boolean => {
      let changed = false;
      if (res.nsSource !== undefined && localNsAliases.get(id) !== res.nsSource) {
        localNsAliases.set(id, res.nsSource);
        changed = true;
      }
      if (res.targets.length > 0) {
        let arr = localAliases.get(id);
        if (!arr) {
          arr = [];
          localAliases.set(id, arr);
        }
        if (mergeUniqueTargets(arr, res.targets)) changed = true;
      }
      if (res.paramIndices.size > 0) {
        let set = localParamAliases.get(id);
        if (!set) {
          set = new Set<number>();
          localParamAliases.set(id, set);
        }
        for (const p of res.paramIndices) {
          if (!set.has(p)) {
            set.add(p);
            changed = true;
          }
        }
      }
      if (res.deferredGetters.length > 0) {
        let arr = localDeferredGetters.get(id);
        if (!arr) {
          arr = [];
          localDeferredGetters.set(id, arr);
        }
        if (mergeUniqueGetters(arr, res.deferredGetters)) changed = true;
      }
      return changed;
    };

    const bindPatternFromInit = (pat: unknown, init: unknown): boolean => {
      if (!isRecord(pat)) return false;
      const reqSpec = readRequireSpecifier(init);
      const initRes: ExprResolution =
        reqSpec !== undefined
          ? { targets: [], paramIndices: new Set<number>(), nsSource: reqSpec, deferredGetters: [] }
          : resolveExpr(init, false);
      if (pat["type"] === "Identifier") {
        const id = readString(pat, "name");
        return id && locals.has(id) ? bindAliasResult(id, initRes) : false;
      }
      if (pat["type"] === "ObjectPattern" && initRes.nsSource !== undefined) {
        let changed = false;
        const props = Array.isArray(pat["properties"]) ? pat["properties"] : [];
        for (const prop of props) {
          if (!isRecord(prop)) continue;
          const ids = new Set<string>();
          if (prop["type"] === "RestElement") {
            collectPatternIdentifiers(prop["argument"], ids);
            for (const id of ids) {
              if (
                locals.has(id) &&
                bindAliasResult(id, {
                  targets: [{ moduleSpec: initRes.nsSource, binding: "*" }],
                  paramIndices: new Set<number>(),
                  deferredGetters: [],
                })
              ) {
                changed = true;
              }
            }
          } else {
            const propName =
              prop["computed"] === true ? undefined : getPropertyKeyName(prop["key"]);
            collectPatternIdentifiers(prop["value"], ids);
            for (const id of ids) {
              if (
                locals.has(id) &&
                bindAliasResult(id, {
                  targets: [{ moduleSpec: initRes.nsSource, binding: propName ?? "*" }],
                  paramIndices: new Set<number>(),
                  deferredGetters: [],
                })
              ) {
                changed = true;
              }
            }
          }
        }
        return changed;
      }
      if (pat["type"] === "ObjectPattern" || pat["type"] === "ArrayPattern") {
        const ids = new Set<string>();
        collectPatternIdentifiers(pat, ids);
        let changed = false;
        for (const id of ids) {
          if (locals.has(id) && bindAliasResult(id, initRes)) changed = true;
        }
        return changed;
      }
      return false;
    };

    const collectAliasesPass = (node: unknown): boolean => {
      if (!node || typeof node !== "object") return false;
      if (Array.isArray(node)) {
        let changed = false;
        for (const item of node) {
          if (collectAliasesPass(item)) changed = true;
        }
        return changed;
      }
      if (!isRecord(node)) return false;
      const t = node["type"];
      if (isFunctionLike(node) || t === "ClassDeclaration" || t === "ClassExpression") {
        return false;
      }
      let changed = false;
      if (t === "VariableDeclarator" && node["init"] !== null && node["init"] !== undefined) {
        if (bindPatternFromInit(node["id"], node["init"])) changed = true;
      } else if (t === "AssignmentExpression" && node["operator"] === "=") {
        if (bindPatternFromInit(node["left"], node["right"])) changed = true;
      } else if (t === "ForOfStatement") {
        const left = node["left"];
        const pat =
          isRecord(left) &&
          left["type"] === "VariableDeclaration" &&
          Array.isArray(left["declarations"]) &&
          isRecord(left["declarations"][0])
            ? left["declarations"][0]["id"]
            : left;
        if (bindPatternFromInit(pat, node["right"])) changed = true;
      }
      for (const [k, v] of Object.entries(node)) {
        if (SKIP_AST_KEYS.has(k)) continue;
        if (v && typeof v === "object") {
          if (collectAliasesPass(v)) changed = true;
        }
      }
      return changed;
    };

    for (let iter = 0; iter < 4; iter++) {
      if (!collectAliasesPass(fnNode["body"])) break;
    }

    return {
      locals,
      localAliases,
      localParamAliases,
      localNsAliases,
      localDeferredGetters,
      resolveExpr,
    };
  };

  // Pass 1: Fixed-point computation of same-file getter return targets (`function getState() { return state; }`).
  const collectReturnedTargets = (
    node: unknown,
    resolveExpr: FunctionAliasEnv["resolveExpr"],
    out: StateTarget[],
  ): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) collectReturnedTargets(item, resolveExpr, out);
      return;
    }
    if (!isRecord(node)) return;
    const t = node["type"];
    if (isFunctionLike(node) || t === "ClassDeclaration" || t === "ClassExpression") return;
    if (t === "ReturnStatement" && node["argument"]) {
      const res = resolveExpr(node["argument"], false);
      mergeUniqueTargets(out, res.targets);
      if (res.nsSource !== undefined) {
        mergeUniqueTargets(out, [{ moduleSpec: res.nsSource, binding: "*" }]);
      }
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (SKIP_AST_KEYS.has(k)) continue;
      if (v && typeof v === "object") collectReturnedTargets(v, resolveExpr, out);
    }
  };

  for (let iter = 0; iter < 4; iter++) {
    let changed = false;
    for (const [fnName, { fnNode, thisBinding }] of localFunctions.entries()) {
      const env = buildFunctionAliasEnv(fnNode, thisBinding, new Set());
      const body = fnNode["body"];
      const found: StateTarget[] = [];
      if (isRecord(body) && body["type"] !== "BlockStatement") {
        // Concise arrow function `() => state`
        const res = env.resolveExpr(body, false);
        mergeUniqueTargets(found, res.targets);
        if (res.nsSource !== undefined) {
          mergeUniqueTargets(found, [{ moduleSpec: res.nsSource, binding: "*" }]);
        }
      } else {
        collectReturnedTargets(body, env.resolveExpr, found);
      }
      if (found.length > 0) {
        let existing = getterReturns.get(fnName);
        if (!existing) {
          existing = [];
          getterReturns.set(fnName, existing);
        }
        if (mergeUniqueTargets(existing, found)) changed = true;
      }
    }
    if (!changed) break;
  }

  // Pass 2: Fixed-point computation of which parameter indices each same-file function mutates.
  const collectParamMutationsInFn = (
    fnNode: Record<string, unknown>,
    thisBinding: string | undefined,
    out: Set<number>,
  ): boolean => {
    const env = buildFunctionAliasEnv(fnNode, thisBinding, new Set());
    let changed = false;
    const markParams = (indices: ReadonlySet<number>): void => {
      for (const idx of indices) {
        if (!out.has(idx)) {
          out.add(idx);
          changed = true;
        }
      }
    };
    const stateAliasNames = new Set<string>([
      ...env.localAliases.keys(),
      ...env.localParamAliases.keys(),
    ]);

    // Decide whether an iteration callback (inline, named same-file, or
    // unknown/imported) mutates the item parameter that receives each
    // collection element. Unknown callbacks fail open as mutating.
    const cbMutatesItemParam = (cbNode: unknown, itemIdx: number): boolean => {
      const c = unwrapExpr(cbNode);
      if (c === undefined || c === null) return false;
      if (!isRecord(c)) return true;
      if (isFunctionLike(c)) {
        const innerMutated = new Set<number>();
        collectParamMutationsInFn(c, undefined, innerMutated);
        return innerMutated.has(itemIdx);
      }
      if (c["type"] === "Identifier") {
        const name = getIdentifierName(c);
        if (!name || env.locals.has(name)) return true;
        if (localFunctions.has(name)) {
          return mutatedParamIndices.get(name)?.has(itemIdx) === true;
        }
        return true;
      }
      if (c["type"] === "MemberExpression") {
        const prop = getStaticMemberProp(c);
        const objId = getIdentifierName(unwrapExpr(c["object"]));
        if (objId && prop && !env.locals.has(objId)) {
          const key = `${objId}.${prop}`;
          if (localFunctions.has(key)) {
            return mutatedParamIndices.get(key)?.has(itemIdx) === true;
          }
        }
        return true;
      }
      return true;
    };

    const walk = (node: unknown): void => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) walk(item);
        return;
      }
      if (!isRecord(node)) return;
      const t = node["type"];
      if (t === "ClassDeclaration" || t === "ClassExpression") return;
      if (isFunctionLike(node) && node !== fnNode) {
        // Walk inner callbacks sharing outer params
        walk(node["body"]);
        return;
      }

      if (t === "AssignmentExpression") {
        const left = node["left"];
        if (isRecord(left) && left["type"] === "MemberExpression") {
          markParams(env.resolveExpr(left, false).paramIndices);
        }
      } else if (t === "UpdateExpression") {
        const arg = node["argument"];
        if (isRecord(arg) && arg["type"] === "MemberExpression") {
          markParams(env.resolveExpr(arg, false).paramIndices);
        }
      } else if (t === "UnaryExpression" && node["operator"] === "delete") {
        const arg = node["argument"];
        if (isRecord(arg) && arg["type"] === "MemberExpression") {
          markParams(env.resolveExpr(arg, false).paramIndices);
        }
      } else if (t === "CallExpression") {
        const callee = unwrapExpr(node["callee"]);
        const argsList = Array.isArray(node["arguments"]) ? node["arguments"] : [];
        if (isRecord(callee) && callee["type"] === "MemberExpression") {
          const propName = getStaticMemberProp(callee);
          if (isArg0OnlyMutatorStatic(callee, env.locals)) {
            if (argsList[0] !== undefined) {
              markParams(env.resolveExpr(argsList[0], false).paramIndices);
            }
          } else if (propName && MUTATOR_METHOD_NAMES.has(propName)) {
            markParams(env.resolveExpr(callee["object"], false).paramIndices);
          } else if (propName && ITERATION_CALLBACK_METHODS.has(propName)) {
            const objParams = env.resolveExpr(callee["object"], false).paramIndices;
            if (
              objParams.size > 0 &&
              cbMutatesItemParam(argsList[0], iterationItemParamIndex(propName))
            ) {
              markParams(objParams);
            }
          } else if (
            !isPureReadonlyCall(callee, env.locals, argsList.length, stateAliasNames) &&
            !isNodeBuiltinCall(callee, env.locals) &&
            !(propName && READONLY_LOOKUP_METHODS.has(propName)) &&
            !(propName && ITERATION_CALLBACK_METHODS.has(propName))
          ) {
            const objName = getIdentifierName(unwrapExpr(callee["object"]));
            const localMethodKey = objName && propName ? `${objName}.${propName}` : undefined;
            for (let idx = 0; idx < argsList.length; idx++) {
              const argRes = env.resolveExpr(argsList[idx], true);
              if (argRes.paramIndices.size === 0) continue;
              if (localMethodKey && localFunctions.has(localMethodKey)) {
                if (mutatedParamIndices.get(localMethodKey)?.has(idx)) {
                  markParams(argRes.paramIndices);
                }
              } else {
                markParams(argRes.paramIndices);
              }
            }
          }
        } else if (
          !isPureReadonlyCall(callee, env.locals, argsList.length, stateAliasNames) &&
          !isNodeBuiltinCall(callee, env.locals)
        ) {
          const calleeName = getIdentifierName(callee);
          for (let idx = 0; idx < argsList.length; idx++) {
            const argRes = env.resolveExpr(argsList[idx], true);
            if (argRes.paramIndices.size === 0) continue;
            if (calleeName && !env.locals.has(calleeName) && localFunctions.has(calleeName)) {
              if (mutatedParamIndices.get(calleeName)?.has(idx)) {
                markParams(argRes.paramIndices);
              }
            } else {
              markParams(argRes.paramIndices);
            }
          }
        }
      }

      for (const [k, v] of Object.entries(node)) {
        if (SKIP_AST_KEYS.has(k)) continue;
        if (v && typeof v === "object") walk(v);
      }
    };

    walk(fnNode["body"]);
    return changed;
  };

  for (let iter = 0; iter < 4; iter++) {
    let changed = false;
    for (const [fnName, { fnNode, thisBinding }] of localFunctions.entries()) {
      let set = mutatedParamIndices.get(fnName);
      if (!set) {
        set = new Set<number>();
        mutatedParamIndices.set(fnName, set);
      }
      if (collectParamMutationsInFn(fnNode, thisBinding, set)) changed = true;
    }
    if (!changed) break;
  }

  // Copy local export aliases for getterReturns & mutatedParamIndices
  for (const [loc, aliases] of localExportAliases.entries()) {
    const gr = getterReturns.get(loc);
    if (gr) {
      for (const a of aliases) getterReturns.set(a, [...gr]);
    }
    const mp = mutatedParamIndices.get(loc);
    if (mp) {
      for (const a of aliases) mutatedParamIndices.set(a, new Set(mp));
    }
  }

  /**
   * Collect non-call value references to module bindings, imported bindings (with exact
   * MemberExpression property precision for `import * as ns` namespace imports), `globalThis`,
   * and singleton `this` while ignoring unexecuted direct function call references (`routeB()`
   * or `ns.routeB()`) in router switchboards.
   */
  const collectValueAndStateReads = (
    node: unknown,
    locals: ReadonlySet<string>,
    localNsAliases: ReadonlyMap<string, string>,
    thisBinding: string | undefined,
    onImportSpec: (spec: string) => void,
    onStateRead?: (target: StateTarget) => void,
    isDirectCallCallee = false,
  ): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) {
        collectValueAndStateReads(
          item,
          locals,
          localNsAliases,
          thisBinding,
          onImportSpec,
          onStateRead,
          false,
        );
      }
      return;
    }
    if (!isRecord(node)) return;
    const t = node["type"];
    if (isFunctionLike(node) || t === "ClassDeclaration" || t === "ClassExpression") {
      return;
    }

    const resolveNsIdent = (expr: unknown): string | undefined => {
      const idName = getIdentifierName(unwrapExpr(expr));
      if (!idName) return undefined;
      if (localNsAliases.has(idName)) return localNsAliases.get(idName);
      if (locals.has(idName)) return undefined;
      const imp = importBindings.get(idName);
      return imp?.isNamespace ? imp.source : undefined;
    };

    // Local alias or static destructuring of a namespace import (`const s = ns` / `const { a } = ns`):
    // do not treat the RHS namespace identifier as an escaping whole-object read.
    if (t === "VariableDeclarator" && node["init"] !== null && node["init"] !== undefined) {
      const nsSrc = resolveNsIdent(node["init"]);
      if (nsSrc !== undefined) {
        const id = node["id"];
        if (isRecord(id) && id["type"] === "Identifier") {
          return;
        }
        if (isRecord(id) && id["type"] === "ObjectPattern" && Array.isArray(id["properties"])) {
          onImportSpec(nsSrc);
          for (const prop of id["properties"]) {
            if (!isRecord(prop)) continue;
            if (prop["type"] === "RestElement") {
              if (onStateRead) onStateRead({ moduleSpec: nsSrc, binding: "*" });
            } else {
              const propName =
                prop["computed"] === true ? undefined : getPropertyKeyName(prop["key"]);
              if (onStateRead) {
                onStateRead({ moduleSpec: nsSrc, binding: propName ?? "*" });
              }
            }
          }
          return;
        }
      }
    }

    if (t === "ThisExpression") {
      if (thisBinding !== undefined && onStateRead) {
        onStateRead({ moduleSpec: relPath, binding: thisBinding });
      }
      return;
    }
    if (t === "Identifier") {
      if (!isDirectCallCallee) {
        const name = readString(node, "name");
        if (name) {
          const localNs = localNsAliases.get(name);
          if (localNs !== undefined) {
            onImportSpec(localNs);
            if (onStateRead) onStateRead({ moduleSpec: localNs, binding: "*" });
            return;
          }
          if (!locals.has(name)) {
            const imp = importBindings.get(name);
            if (imp) {
              onImportSpec(imp.source);
              if (onStateRead) onStateRead({ moduleSpec: imp.source, binding: imp.importedName });
            } else if (moduleBindings.has(name) && onStateRead) {
              onStateRead({ moduleSpec: relPath, binding: name });
            } else if ((name === "globalThis" || name === "global") && onStateRead) {
              onStateRead({ moduleSpec: "__global__", binding: "*" });
            }
          }
        }
      }
      return;
    }
    if (t === "CallExpression") {
      collectValueAndStateReads(
        node["callee"],
        locals,
        localNsAliases,
        thisBinding,
        onImportSpec,
        onStateRead,
        true,
      );
      collectValueAndStateReads(
        node["arguments"],
        locals,
        localNsAliases,
        thisBinding,
        onImportSpec,
        onStateRead,
        false,
      );
      return;
    }
    if (t === "MemberExpression") {
      const nsSrc = resolveNsIdent(node["object"]);
      if (nsSrc !== undefined) {
        const staticProp = getStaticMemberProp(node);
        if (staticProp !== undefined) {
          if (!isDirectCallCallee) {
            onImportSpec(nsSrc);
            if (onStateRead) onStateRead({ moduleSpec: nsSrc, binding: staticProp });
          }
          return;
        }
        // Computed/dynamic property on namespace (`ns[k]`) -> fall back to `<rel>::*`
        onImportSpec(nsSrc);
        if (onStateRead) onStateRead({ moduleSpec: nsSrc, binding: "*" });
        collectValueAndStateReads(
          node["property"],
          locals,
          localNsAliases,
          thisBinding,
          onImportSpec,
          onStateRead,
          false,
        );
        return;
      }
      collectValueAndStateReads(
        node["object"],
        locals,
        localNsAliases,
        thisBinding,
        onImportSpec,
        onStateRead,
        false,
      );
      if (node["computed"] === true) {
        collectValueAndStateReads(
          node["property"],
          locals,
          localNsAliases,
          thisBinding,
          onImportSpec,
          onStateRead,
          false,
        );
      }
      return;
    }
    if (t === "Property") {
      if (node["computed"] === true) {
        collectValueAndStateReads(
          node["key"],
          locals,
          localNsAliases,
          thisBinding,
          onImportSpec,
          onStateRead,
          false,
        );
      }
      collectValueAndStateReads(
        node["value"],
        locals,
        localNsAliases,
        thisBinding,
        onImportSpec,
        onStateRead,
        false,
      );
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (SKIP_AST_KEYS.has(k)) continue;
      if (v && typeof v === "object") {
        collectValueAndStateReads(
          v,
          locals,
          localNsAliases,
          thisBinding,
          onImportSpec,
          onStateRead,
          false,
        );
      }
    }
  };

  const inspectFnBody = (
    symbols: readonly string[],
    fnNode: Record<string, unknown>,
    thisBinding: string | undefined,
    inheritedLocals: ReadonlySet<string>,
    mutRangeCollector?: StateTarget[],
    readRangeCollector?: StateTarget[],
    inheritedAliases?: ReadonlyMap<string, StateTarget[]>,
    inheritedNsAliases?: ReadonlyMap<string, string>,
    inheritedDeferredGetters?: ReadonlyMap<string, DeferredGetterRef[]>,
    extraParamAliasTargets?: readonly StateTarget[],
    deferredGetterRangeCollector?: DeferredGetterRef[],
    deferredCallArgRangeCollector?: DeferredCallArgMutation[],
    extraParamAliasIdx = 0,
  ): void => {
    const env = buildFunctionAliasEnv(
      fnNode,
      thisBinding,
      inheritedLocals,
      inheritedAliases,
      inheritedNsAliases,
      inheritedDeferredGetters,
      extraParamAliasTargets,
      extraParamAliasIdx,
    );
    const { locals, localAliases, localNsAliases, localDeferredGetters, resolveExpr } = env;
    const stateAliasNames = new Set<string>([
      ...localAliases.keys(),
      ...localDeferredGetters.keys(),
    ]);

    collectValueAndStateReads(
      fnNode["body"],
      locals,
      localNsAliases,
      thisBinding,
      (spec) => recordSymbolValueImport(symbols, spec),
      (target) => {
        for (const sym of symbols) recordReadTarget(sym, target);
        if (readRangeCollector) readRangeCollector.push(target);
      },
    );

    const hitTarget = (target: StateTarget): void => {
      for (const sym of symbols) recordMutation(sym, target);
      if (mutRangeCollector) mutRangeCollector.push(target);
    };

    const hitDeferredGetter = (ref: DeferredGetterRef): void => {
      for (const sym of symbols) recordDeferredGetterMutation(sym, ref);
      if (deferredGetterRangeCollector) deferredGetterRangeCollector.push(ref);
    };

    const hitDeferredCallArg = (item: DeferredCallArgMutation): void => {
      for (const sym of symbols) recordDeferredCallArgMutation(sym, item);
      if (deferredCallArgRangeCollector) deferredCallArgRangeCollector.push(item);
    };

    const hitResolution = (res: ExprResolution): void => {
      for (const target of res.targets) hitTarget(target);
      if (res.nsSource !== undefined) {
        hitTarget({ moduleSpec: res.nsSource, binding: "*" });
      }
      for (const dg of res.deferredGetters) hitDeferredGetter(dg);
    };

    const resolveDirectBinding = (name: string): StateTarget | undefined => {
      if (!name || locals.has(name)) return undefined;
      if (name === "globalThis" || name === "global") {
        return { moduleSpec: "__global__", binding: "*" };
      }
      if (moduleBindings.has(name)) {
        return { moduleSpec: relPath, binding: name };
      }
      const imp = importBindings.get(name);
      if (imp !== undefined) {
        return { moduleSpec: imp.source, binding: imp.importedName };
      }
      return undefined;
    };

    const walk = (node: unknown): void => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) walk(item);
        return;
      }
      if (!isRecord(node)) return;
      const t = node["type"];

      if (t === "ClassDeclaration" || t === "ClassExpression") {
        analyzeClass(node, false);
        return;
      }
      if (t === "FunctionDeclaration") {
        const innerName = getIdentifierName(node["id"]);
        if (innerName) {
          inspectFnBody(
            [innerName],
            node,
            undefined,
            locals,
            undefined,
            undefined,
            localAliases,
            localNsAliases,
            localDeferredGetters,
          );
          return;
        }
      }
      if (t === "VariableDeclarator" && isRecord(node["init"]) && isFunctionLike(node["init"])) {
        const innerName = getIdentifierName(node["id"]);
        if (innerName) {
          inspectFnBody(
            [innerName],
            node["init"],
            undefined,
            locals,
            undefined,
            undefined,
            localAliases,
            localNsAliases,
            localDeferredGetters,
          );
          return;
        }
      }
      if (isFunctionLike(node) && node !== fnNode) {
        if (mutRangeCollector !== undefined) {
          // Keep nested callbacks inside top-level inline handlers (for example
          // `req.on("end", () => { seedData = ... })` inside `http.createServer((req, res) => ...)`)
          // scoped to their own AST range so unrelated routes (like `/health`) in the same
          // `http.createServer` callback are not falsely marked as mutating state.
          const innerMutTargets: StateTarget[] = [];
          const innerReadTargets: StateTarget[] = [];
          const innerDefGetters: DeferredGetterRef[] = [];
          const innerDefCallArgs: DeferredCallArgMutation[] = [];
          inspectFnBody(
            symbols,
            node,
            thisBinding,
            locals,
            innerMutTargets,
            innerReadTargets,
            localAliases,
            localNsAliases,
            localDeferredGetters,
            undefined,
            innerDefGetters,
            innerDefCallArgs,
          );
          const innerStart = readNumber(node, "start");
          const innerEnd = readNumber(node, "end");
          if (innerStart !== undefined && innerEnd !== undefined) {
            if (
              innerMutTargets.length > 0 ||
              innerDefGetters.length > 0 ||
              innerDefCallArgs.length > 0
            ) {
              anonymousMutatorRanges.push({
                start: innerStart,
                end: innerEnd,
                targets: innerMutTargets,
                ...(innerDefGetters.length > 0 ? { deferredGetters: innerDefGetters } : {}),
                ...(innerDefCallArgs.length > 0 ? { deferredCallArgs: innerDefCallArgs } : {}),
              });
            }
            if (innerReadTargets.length > 0) {
              anonymousReaderRanges.push({
                start: innerStart,
                end: innerEnd,
                targets: innerReadTargets,
              });
            }
          }
          return;
        }
        inspectFnBody(
          symbols,
          node,
          thisBinding,
          locals,
          mutRangeCollector,
          readRangeCollector,
          localAliases,
          localNsAliases,
          localDeferredGetters,
          undefined,
          deferredGetterRangeCollector,
          deferredCallArgRangeCollector,
        );
        return;
      }

      if (t === "AssignmentExpression") {
        const left = node["left"];
        if (isRecord(left) && left["type"] === "Identifier") {
          const target = resolveDirectBinding(readString(left, "name") ?? "");
          if (target) hitTarget(target);
        } else if (isRecord(left) && left["type"] === "MemberExpression") {
          hitResolution(resolveExpr(left, false));
        } else if (
          isRecord(left) &&
          (left["type"] === "ArrayPattern" || left["type"] === "ObjectPattern")
        ) {
          const ids = new Set<string>();
          collectPatternIdentifiers(left, ids);
          for (const id of ids) {
            const target = resolveDirectBinding(id);
            if (target) hitTarget(target);
          }
        }
      } else if (t === "UpdateExpression") {
        const arg = node["argument"];
        if (isRecord(arg) && arg["type"] === "Identifier") {
          const target = resolveDirectBinding(readString(arg, "name") ?? "");
          if (target) hitTarget(target);
        } else if (isRecord(arg) && arg["type"] === "MemberExpression") {
          hitResolution(resolveExpr(arg, false));
        }
      } else if (t === "UnaryExpression" && node["operator"] === "delete") {
        const arg = node["argument"];
        if (isRecord(arg) && arg["type"] === "MemberExpression") {
          hitResolution(resolveExpr(arg, false));
        }
      } else if (t === "CallExpression") {
        const callee = unwrapExpr(node["callee"]);
        const argsList = Array.isArray(node["arguments"]) ? node["arguments"] : [];

        let handledSpecializedCall = false;
        if (isRecord(callee) && callee["type"] === "MemberExpression") {
          const propName = getStaticMemberProp(callee);
          const obj = callee["object"];
          if (isArg0OnlyMutatorStatic(callee, locals)) {
            if (argsList[0] !== undefined) {
              hitResolution(resolveExpr(argsList[0], false));
            }
            handledSpecializedCall = true;
          } else if (propName && MUTATOR_METHOD_NAMES.has(propName)) {
            hitResolution(resolveExpr(obj, false));
            handledSpecializedCall = true;
          } else if (propName && ITERATION_CALLBACK_METHODS.has(propName)) {
            // `items.forEach(item => { item.done = true; })`: bind the callback
            // item parameter to the collection targets. Named callbacks are
            // resolved through same-file summaries or deferred cross-file
            // checks instead of being silently skipped.
            const itemParamIdx = iterationItemParamIndex(propName);
            const objRes = resolveExpr(obj, false);
            const objTargets: StateTarget[] = objRes.targets.filter(isMutableArgTarget);
            if (objRes.nsSource !== undefined) {
              objTargets.push({ moduleSpec: objRes.nsSource, binding: "*" });
            }
            const cb = argsList[0];
            if (isRecord(cb) && isFunctionLike(cb) && objTargets.length > 0) {
              inspectFnBody(
                symbols,
                cb,
                thisBinding,
                locals,
                mutRangeCollector,
                readRangeCollector,
                localAliases,
                localNsAliases,
                localDeferredGetters,
                objTargets,
                deferredGetterRangeCollector,
                deferredCallArgRangeCollector,
                itemParamIdx,
              );
              // Walk callee and any remaining args, skipping cb (already walked)
              walk(callee);
              for (let i = 1; i < argsList.length; i++) walk(argsList[i]);
              return;
            }
            if (cb !== undefined && (objTargets.length > 0 || objRes.deferredGetters.length > 0)) {
              const applyHit = (): void => {
                for (const target of objTargets) hitTarget(target);
                for (const dg of objRes.deferredGetters) hitDeferredGetter(dg);
              };
              const applyDeferred = (source: string, calleeName: string): void => {
                if (objTargets.length > 0) {
                  hitDeferredCallArg({
                    source,
                    calleeName,
                    argIdx: itemParamIdx,
                    targets: objTargets,
                  });
                }
                for (const dg of objRes.deferredGetters) hitDeferredGetter(dg);
              };
              const cbNode = unwrapExpr(cb);
              let handledNamed = false;
              if (isRecord(cbNode) && cbNode["type"] === "Identifier") {
                const cbName = getIdentifierName(cbNode);
                if (cbName && !locals.has(cbName)) {
                  if (localFunctions.has(cbName)) {
                    if (mutatedParamIndices.get(cbName)?.has(itemParamIdx)) applyHit();
                    handledNamed = true;
                  } else {
                    const imp = importBindings.get(cbName);
                    if (imp && !imp.isNamespace && imp.source.startsWith(".")) {
                      applyDeferred(imp.source, imp.importedName);
                      handledNamed = true;
                    }
                  }
                }
              } else if (isRecord(cbNode) && cbNode["type"] === "MemberExpression") {
                const cbProp = getStaticMemberProp(cbNode);
                const cbObjNode = unwrapExpr(cbNode["object"]);
                const cbObjId = getIdentifierName(cbObjNode);
                if (cbObjId && cbProp && !locals.has(cbObjId)) {
                  const key = `${cbObjId}.${cbProp}`;
                  if (localFunctions.has(key)) {
                    if (mutatedParamIndices.get(key)?.has(itemParamIdx)) applyHit();
                    handledNamed = true;
                  }
                }
                if (!handledNamed && cbProp !== undefined) {
                  const cbObjRes = resolveExpr(cbObjNode, false);
                  const cbNs = cbObjRes.nsSource;
                  if (cbNs?.startsWith(".")) {
                    applyDeferred(cbNs, cbProp);
                    handledNamed = true;
                  }
                }
              }
              if (!handledNamed) {
                // Inline callbacks over a parameter or fresh local collection
                // are covered by the parameter-mutation summary pass. Every
                // other callback shape is unknown, so fail open by recording
                // a mutation of the collection targets.
                const isInlineFn = isRecord(cbNode) && isFunctionLike(cbNode);
                if (!isInlineFn) applyHit();
              }
            }
            handledSpecializedCall = true;
          } else if (propName && READONLY_LOOKUP_METHODS.has(propName)) {
            handledSpecializedCall = true;
          }
        }

        if (
          !handledSpecializedCall &&
          !isPureReadonlyCall(callee, locals, argsList.length, stateAliasNames) &&
          !isNodeBuiltinCall(callee, locals)
        ) {
          // Check module bindings passed as arguments (`mutate(state)`, `helper({ s: state })`)
          const calleeIdName = getIdentifierName(callee);
          const calleeImp =
            calleeIdName && !locals.has(calleeIdName)
              ? importBindings.get(calleeIdName)
              : undefined;
          let nsCallee: { source: string; prop: string } | undefined;
          let localMethodKey: string | undefined;
          if (isRecord(callee) && callee["type"] === "MemberExpression") {
            const objNode = unwrapExpr(callee["object"]);
            const propName = getStaticMemberProp(callee);
            const objRes = resolveExpr(objNode, false);
            if (objRes.nsSource !== undefined && propName !== undefined) {
              nsCallee = { source: objRes.nsSource, prop: propName };
            }
            const objId = getIdentifierName(objNode);
            if (objId && propName && !locals.has(objId)) {
              localMethodKey = `${objId}.${propName}`;
            }
          }

          for (let idx = 0; idx < argsList.length; idx++) {
            const argRes = resolveExpr(argsList[idx], true);
            const argTargets = argRes.targets.filter(isMutableArgTarget);
            if (argRes.nsSource !== undefined) {
              argTargets.push({ moduleSpec: argRes.nsSource, binding: "*" });
            }
            if (argTargets.length === 0 && argRes.deferredGetters.length === 0) continue;

            // Same-file function or singleton method: consult computed parameter mutation summary
            if (calleeIdName && !locals.has(calleeIdName) && localFunctions.has(calleeIdName)) {
              if (mutatedParamIndices.get(calleeIdName)?.has(idx)) {
                for (const target of argTargets) hitTarget(target);
                for (const dg of argRes.deferredGetters) hitDeferredGetter(dg);
              }
              continue;
            }
            if (localMethodKey && localFunctions.has(localMethodKey)) {
              if (mutatedParamIndices.get(localMethodKey)?.has(idx)) {
                for (const target of argTargets) hitTarget(target);
                for (const dg of argRes.deferredGetters) hitDeferredGetter(dg);
              }
              continue;
            }
            // Imported repo-local helper: defer exact param check to ModuleAnalysisCache
            if (calleeImp && !calleeImp.isNamespace && calleeImp.source.startsWith(".")) {
              if (argTargets.length > 0) {
                hitDeferredCallArg({
                  source: calleeImp.source,
                  calleeName: calleeImp.importedName,
                  argIdx: idx,
                  targets: argTargets,
                });
              }
              for (const dg of argRes.deferredGetters) hitDeferredGetter(dg);
              continue;
            }
            if (nsCallee?.source.startsWith(".")) {
              if (argTargets.length > 0) {
                hitDeferredCallArg({
                  source: nsCallee.source,
                  calleeName: nsCallee.prop,
                  argIdx: idx,
                  targets: argTargets,
                });
              }
              for (const dg of argRes.deferredGetters) hitDeferredGetter(dg);
              continue;
            }
            // Unknown callee -> conservatively record mutation on passed state targets
            for (const target of argTargets) hitTarget(target);
            for (const dg of argRes.deferredGetters) hitDeferredGetter(dg);
          }
        }
      }

      for (const [k, v] of Object.entries(node)) {
        if (SKIP_AST_KEYS.has(k)) continue;
        if (v && typeof v === "object") walk(v);
      }
    };

    walk(fnNode["body"]);
  };

  const analyzeClass = (clsNode: Record<string, unknown>, isDefault: boolean): void => {
    const className = getIdentifierName(clsNode["id"]) ?? (isDefault ? "default" : undefined);
    const thisKey = className ?? "*";
    const bodyNode = clsNode["body"];
    const members = isRecord(bodyNode) && Array.isArray(bodyNode["body"]) ? bodyNode["body"] : [];
    for (const member of members) {
      if (!isRecord(member)) continue;
      if (
        member["type"] === "MethodDefinition" &&
        isRecord(member["value"]) &&
        isFunctionLike(member["value"])
      ) {
        const mname = getPropertyKeyName(member["key"]);
        if (!mname) continue;
        const syms = className ? [`${className}.${mname}`, mname] : [mname];
        inspectFnBody(
          syms,
          member["value"],
          mname !== "constructor" ? thisKey : undefined,
          new Set(),
        );
      } else if (
        member["type"] === "PropertyDefinition" &&
        isRecord(member["value"]) &&
        isFunctionLike(member["value"])
      ) {
        const fname = getPropertyKeyName(member["key"]);
        if (!fname) continue;
        const syms = className ? [`${className}.${fname}`, fname] : [fname];
        inspectFnBody(syms, member["value"], thisKey, new Set());
      }
    }
  };

  const analyzeObjectSingleton = (
    objName: string | undefined,
    objNode: Record<string, unknown>,
  ): void => {
    if (!Array.isArray(objNode["properties"])) return;
    const thisKey = objName ?? "*";
    for (const prop of objNode["properties"]) {
      if (!isRecord(prop) || prop["type"] !== "Property") continue;
      if (!isRecord(prop["value"]) || !isFunctionLike(prop["value"])) continue;
      const mname = getPropertyKeyName(prop["key"]);
      if (!mname) continue;
      const syms = objName ? [`${objName}.${mname}`, mname] : [mname];
      inspectFnBody(syms, prop["value"], thisKey, new Set());
    }
  };

  const walkTopLevelExprForCallbacks = (node: unknown): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) walkTopLevelExprForCallbacks(item);
      return;
    }
    if (!isRecord(node)) return;
    if (isFunctionLike(node)) {
      const explicitName = getIdentifierName(node["id"]);
      const syms = explicitName ? [explicitName, "<module>"] : ["<module>"];
      const mutTargets: StateTarget[] = [];
      const readTargets: StateTarget[] = [];
      const defGetters: DeferredGetterRef[] = [];
      const defCallArgs: DeferredCallArgMutation[] = [];
      inspectFnBody(
        syms,
        node,
        undefined,
        new Set(),
        mutTargets,
        readTargets,
        undefined,
        undefined,
        undefined,
        undefined,
        defGetters,
        defCallArgs,
      );
      const start = readNumber(node, "start");
      const end = readNumber(node, "end");
      if (start !== undefined && end !== undefined) {
        if (mutTargets.length > 0 || defGetters.length > 0 || defCallArgs.length > 0) {
          anonymousMutatorRanges.push({
            start,
            end,
            targets: mutTargets,
            ...(defGetters.length > 0 ? { deferredGetters: defGetters } : {}),
            ...(defCallArgs.length > 0 ? { deferredCallArgs: defCallArgs } : {}),
          });
        }
        if (readTargets.length > 0) {
          anonymousReaderRanges.push({ start, end, targets: readTargets });
        }
      }
      return;
    }
    if (node["type"] === "ClassDeclaration" || node["type"] === "ClassExpression") {
      analyzeClass(node, false);
      return;
    }
    if (node["type"] === "ObjectExpression") {
      analyzeObjectSingleton(undefined, node);
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (SKIP_AST_KEYS.has(k)) continue;
      if (v && typeof v === "object") walkTopLevelExprForCallbacks(v);
    }
  };

  const emptyNsMap = new Map<string, string>();
  for (const rawItem of program["body"]) {
    if (!isRecord(rawItem)) continue;
    if (rawItem["type"] === "ImportDeclaration") continue;
    const isDefault = rawItem["type"] === "ExportDefaultDeclaration";
    const isNamed = rawItem["type"] === "ExportNamedDeclaration";
    const decl = rawItem["declaration"];
    const stmt = (isDefault || isNamed) && isRecord(decl) ? decl : rawItem;

    if (isDefault && isFunctionLike(stmt)) {
      const explicitName = getIdentifierName(stmt["id"]);
      const syms =
        explicitName && explicitName !== "default" ? ["default", explicitName] : ["default"];
      inspectFnBody(syms, stmt, undefined, new Set());
      continue;
    }
    if (isDefault && stmt["type"] === "ObjectExpression") {
      analyzeObjectSingleton("default", stmt);
      continue;
    }
    if (stmt["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(stmt["id"]) ?? "default";
      inspectFnBody([name], stmt, undefined, new Set());
      continue;
    }
    if (stmt["type"] === "ClassDeclaration" || (isDefault && stmt["type"] === "ClassExpression")) {
      analyzeClass(stmt, isDefault);
      continue;
    }
    if (stmt["type"] === "VariableDeclaration" && Array.isArray(stmt["declarations"])) {
      for (const d of stmt["declarations"]) {
        if (!isRecord(d)) continue;
        const name = getIdentifierName(d["id"]);
        const init = d["init"];
        if (name && isRecord(init) && isFunctionLike(init)) {
          inspectFnBody([name], init, undefined, new Set());
        } else if (isRecord(init) && init["type"] === "ObjectExpression") {
          analyzeObjectSingleton(name, init);
          collectValueAndStateReads(init, new Set(), emptyNsMap, undefined, (spec) =>
            topLevelValueImports.add(spec),
          );
        } else if (isRecord(init)) {
          collectValueAndStateReads(init, new Set(), emptyNsMap, undefined, (spec) =>
            topLevelValueImports.add(spec),
          );
          walkTopLevelExprForCallbacks(init);
        }
      }
      continue;
    }
    collectValueAndStateReads(stmt, new Set(), emptyNsMap, undefined, (spec) =>
      topLevelValueImports.add(spec),
    );
    walkTopLevelExprForCallbacks(stmt);
  }

  return {
    program,
    mutators,
    mutatorTargets,
    readerTargets,
    anonymousMutatorRanges,
    anonymousReaderRanges,
    topLevelValueImports,
    symbolValueImports,
    staticImports: [...staticImportSet],
    analyzedFunctions,
    getterReturns,
    mutatedParamIndices,
    deferredGetterMutations,
    deferredCallArgMutations,
    reExportInfo: { named: reExportNamed, wildcardSources: reWildcardSources, exportedNames },
  };
}

export function findModuleMutators(relPath: string, code: string): Map<string, Set<string>> {
  const analyzed = analyzeProgramInternal(relPath, code);
  const out = new Map<string, Set<string>>();
  for (const [sym, set] of analyzed.mutators.entries()) {
    out.set(sym, new Set(set));
  }
  const addMod = (sym: string, modKey: string): void => {
    let set = out.get(sym);
    if (!set) {
      set = new Set<string>();
      out.set(sym, set);
    }
    set.add(modKey);
  };
  for (const [sym, refs] of analyzed.deferredGetterMutations.entries()) {
    for (const ref of refs) addMod(sym, ref.source);
  }
  for (const [sym, calls] of analyzed.deferredCallArgMutations.entries()) {
    for (const c of calls) {
      for (const t of c.targets) {
        addMod(sym, t.moduleSpec === "__global__" ? relPath : t.moduleSpec);
      }
    }
  }
  return out;
}

function resolveSpanByOffset(
  spans: readonly IndexedSymbolSpan[],
  start: number,
  end: number,
  v8FunctionName: string,
): string {
  if (v8FunctionName === "<instance_members_initializer>") {
    let bestInit: IndexedSymbolSpan | undefined;
    for (const s of spans) {
      if (!s.isClassInitializer) continue;
      if (!(s.start <= end && start <= s.end)) continue;
      if (!bestInit || s.end - s.start < bestInit.end - bestInit.start) {
        bestInit = s;
      }
    }
    return bestInit ? bestInit.name : "<module>";
  }
  let best: IndexedSymbolSpan | undefined;
  for (const s of spans) {
    if (s.isClassInitializer) continue;
    if (s.start <= start && end <= s.end) {
      if (!best || s.end - s.start < best.end - best.start) {
        best = s;
      }
    }
  }
  return best ? best.name : "<module>";
}

function nameMatchesSymbol(symbol: string, v8Name: string): boolean {
  return symbol === v8Name || symbol.endsWith(`.${v8Name}`);
}

export function resolveV8FunctionSymbols(
  meta: AnalyzedModuleAst,
  start: number,
  end: number,
  v8FunctionName: string,
  scriptLength?: number,
): string[] {
  const isNamedV8 =
    v8FunctionName.length > 0 &&
    v8FunctionName !== "<instance_members_initializer>" &&
    !v8FunctionName.startsWith("(");

  const offsetsShifted =
    (scriptLength !== undefined && scriptLength !== meta.sourceLength) ||
    start > meta.sourceLength ||
    end > meta.sourceLength;

  if (!offsetsShifted) {
    const byOffset = resolveSpanByOffset(meta.spans, start, end, v8FunctionName);
    if (byOffset !== "<module>") {
      if (!isNamedV8 || nameMatchesSymbol(byOffset, v8FunctionName) || byOffset === "default") {
        return [byOffset];
      }
    } else if (!isNamedV8) {
      return [];
    }
  }

  if (isNamedV8) {
    const matches = new Set<string>();
    for (const s of meta.spans) {
      if (s.isClassInitializer) continue;
      if (nameMatchesSymbol(s.name, v8FunctionName)) {
        matches.add(s.name);
      }
    }
    if (matches.size > 0) return [...matches];
    return [v8FunctionName];
  }

  return ["<unmapped>"];
}

export interface ModuleAnalysisCache {
  getModuleAst: (rel: string) => AnalyzedModuleAst | null;
  getTransitiveTopLevelValueImports: (rel: string) => readonly string[];
  getReferencedValueImportsForSymbol: (rel: string, symbol: string) => readonly string[];
  getAnonymousMutatorHits: (
    meta: AnalyzedModuleAst,
    start: number,
    end: number,
    scriptLength?: number,
  ) => { stateKeys: readonly string[]; moduleTargets: readonly string[] };
  getAnonymousReaderStateKeys: (
    meta: AnalyzedModuleAst,
    start: number,
    end: number,
    scriptLength?: number,
  ) => readonly string[];
}

export function createModuleAnalysisCache(
  mapper: RepoPathMapper,
  rawFs: RawFsSnapshot,
): ModuleAnalysisCache {
  const astCache = new Map<string, AnalyzedModuleAst | null>();
  const transitiveTopLevelCache = new Map<string, readonly string[]>();
  const resolvingModules = new Set<string>();
  const reExportInfoCache = new Map<string, ReExportInfo>();

  const resolveLocalImportRel = (fromRel: string, specifier: string): string | undefined => {
    if (!specifier.startsWith(".")) return undefined;
    const baseDir = NodePath.dirname(NodePath.join(mapper.realGitRoot, fromRel));
    const candidate = NodePath.resolve(baseDir, specifier);
    const tries = [
      candidate,
      `${candidate}.ts`,
      `${candidate}.tsx`,
      `${candidate}.mts`,
      `${candidate}.cts`,
      `${candidate}.js`,
      `${candidate}.mjs`,
      `${candidate}.cjs`,
      NodePath.join(candidate, "index.ts"),
      NodePath.join(candidate, "index.tsx"),
      NodePath.join(candidate, "index.js"),
      NodePath.join(candidate, "index.mjs"),
    ];
    for (const t of tries) {
      if (rawFs.existsSync(t)) {
        const rel = mapper.relInsideRepo(mapper.realpathOrSelf(t));
        if (rel && rel !== ".") return rel;
      }
    }
    return undefined;
  };

  function ensureReExportInfo(modRel: string): ReExportInfo | undefined {
    const cached = reExportInfoCache.get(modRel);
    if (cached) return cached;
    if (resolvingModules.has(modRel)) return undefined;
    getModuleAst(modRel);
    return reExportInfoCache.get(modRel);
  }

  function moduleExportsBinding(modRel: string, binding: string, visited: Set<string>): boolean {
    const key = `${modRel}::${binding}`;
    if (visited.has(key)) return false;
    visited.add(key);
    const info = ensureReExportInfo(modRel);
    if (!info) return false;
    if (binding === "*") return true;
    if (info.named.has(binding) || info.exportedNames.has(binding)) return true;
    for (const src of info.wildcardSources) {
      const next = resolveLocalImportRel(modRel, src);
      if (next && moduleExportsBinding(next, binding, visited)) return true;
    }
    return false;
  }

  function chaseReExport(
    modRel: string,
    binding: string,
    visited: Set<string>,
  ): { modRel: string; binding: string } {
    const key = `${modRel}::${binding}`;
    if (visited.has(key)) return { modRel, binding };
    visited.add(key);
    const info = ensureReExportInfo(modRel);
    if (!info) return { modRel, binding };
    if (binding === "*") {
      const onlyWildcard = info.wildcardSources.length === 1 ? info.wildcardSources[0] : undefined;
      if (onlyWildcard) {
        const next = resolveLocalImportRel(modRel, onlyWildcard);
        if (next) return chaseReExport(next, "*", visited);
      }
      return { modRel, binding };
    }
    const named = info.named.get(binding);
    if (named) {
      const next = resolveLocalImportRel(modRel, named.source);
      if (next) return chaseReExport(next, named.importedName, visited);
      return { modRel, binding };
    }
    if (info.exportedNames.has(binding)) return { modRel, binding };
    for (const src of info.wildcardSources) {
      const next = resolveLocalImportRel(modRel, src);
      if (!next) continue;
      if (moduleExportsBinding(next, binding, new Set(visited))) {
        return chaseReExport(next, binding, visited);
      }
    }
    return { modRel, binding };
  }

  const getModuleAst = (rel: string): AnalyzedModuleAst | null => {
    const cached = astCache.get(rel);
    if (cached !== undefined) return cached;
    if (resolvingModules.has(rel)) return null;
    resolvingModules.add(rel);
    try {
      const full = NodePath.join(mapper.realGitRoot, rel);
      const code = rawFs.readFileSync(full, "utf-8");
      const analyzed = analyzeProgramInternal(rel, code);
      reExportInfoCache.set(rel, analyzed.reExportInfo);
      if (!analyzed.program) {
        astCache.set(rel, null);
        return null;
      }
      const spans = collectSymbolSpans(analyzed.program);

      const resolveStateTarget = (
        t: StateTarget,
      ): { stateKey: string; modTarget: string } | undefined => {
        if (t.moduleSpec === "__global__") {
          return { stateKey: "__global__::*", modTarget: rel };
        }
        if (t.moduleSpec === rel) {
          return { stateKey: `${rel}::${t.binding}`, modTarget: rel };
        }
        if (t.moduleSpec.startsWith(".")) {
          const resolvedMod = resolveLocalImportRel(rel, t.moduleSpec);
          if (!resolvedMod) return undefined;
          const chased = chaseReExport(resolvedMod, t.binding, new Set<string>());
          return { stateKey: `${chased.modRel}::${chased.binding}`, modTarget: chased.modRel };
        }
        if (t.moduleSpec.startsWith("builtin:")) {
          return { stateKey: `${t.moduleSpec}::${t.binding}`, modTarget: rel };
        }
        // Unnormalized Node builtins (`import * as net from "node:net"`) normalize to `builtin:*`.
        if (isNodeBuiltinSpecifier(t.moduleSpec)) {
          return {
            stateKey: `builtin:${normalizeBuiltinModule(t.moduleSpec)}::${t.binding}`,
            modTarget: rel,
          };
        }
        return { stateKey: `pkg:${t.moduleSpec}::${t.binding}`, modTarget: rel };
      };

      const resolveDeferredGetter = (
        ref: DeferredGetterRef,
      ): Array<{ stateKey: string; modTarget: string }> => {
        const targetMod = resolveLocalImportRel(rel, ref.source);
        if (!targetMod) return [];
        const calleeMeta = getModuleAst(targetMod);
        if (calleeMeta) {
          const returned = calleeMeta.getterReturns.get(ref.calleeName);
          if (returned && returned.length > 0) return [...returned];
          if (calleeMeta.analyzedFunctions.has(ref.calleeName)) {
            return [];
          }
        }
        return [{ stateKey: `${targetMod}::*`, modTarget: targetMod }];
      };

      const shouldEmitDeferredCallArg = (item: DeferredCallArgMutation): boolean => {
        const targetMod = resolveLocalImportRel(rel, item.source);
        if (!targetMod) return true;
        const calleeMeta = getModuleAst(targetMod);
        if (!calleeMeta?.analyzedFunctions.has(item.calleeName)) {
          return true;
        }
        return calleeMeta.mutatedParamIndices.get(item.calleeName)?.has(item.argIdx) === true;
      };

      const resolvedMutators = new Map<string, Set<string>>();
      const resolvedMutatorKeys = new Map<string, Set<string>>();
      const addResolvedMutation = (
        sym: string,
        resolved: { stateKey: string; modTarget: string },
      ): void => {
        let modSet = resolvedMutators.get(sym);
        if (!modSet) {
          modSet = new Set<string>();
          resolvedMutators.set(sym, modSet);
        }
        modSet.add(resolved.modTarget);
        let keySet = resolvedMutatorKeys.get(sym);
        if (!keySet) {
          keySet = new Set<string>();
          resolvedMutatorKeys.set(sym, keySet);
        }
        keySet.add(resolved.stateKey);
      };

      for (const [sym, targets] of analyzed.mutatorTargets.entries()) {
        for (const t of targets) {
          const r = resolveStateTarget(t);
          if (r) addResolvedMutation(sym, r);
        }
      }
      for (const [sym, refs] of analyzed.deferredGetterMutations.entries()) {
        for (const ref of refs) {
          for (const r of resolveDeferredGetter(ref)) addResolvedMutation(sym, r);
        }
      }
      for (const [sym, calls] of analyzed.deferredCallArgMutations.entries()) {
        for (const item of calls) {
          if (!shouldEmitDeferredCallArg(item)) continue;
          for (const t of item.targets) {
            const r = resolveStateTarget(t);
            if (r) addResolvedMutation(sym, r);
          }
        }
      }

      const resolvedReaderKeys = new Map<string, Set<string>>();
      for (const [sym, targets] of analyzed.readerTargets.entries()) {
        const keySet = new Set<string>();
        for (const t of targets) {
          const r = resolveStateTarget(t);
          if (r) keySet.add(r.stateKey);
        }
        if (keySet.size > 0) resolvedReaderKeys.set(sym, keySet);
      }

      const resolvedGetterReturns = new Map<
        string,
        readonly { stateKey: string; modTarget: string }[]
      >();
      for (const [fnName, targets] of analyzed.getterReturns.entries()) {
        const out: Array<{ stateKey: string; modTarget: string }> = [];
        for (const t of targets) {
          const r = resolveStateTarget(t);
          if (r && !out.some((e) => e.stateKey === r.stateKey)) out.push(r);
        }
        if (out.length > 0) resolvedGetterReturns.set(fnName, out);
      }

      const mapRanges = (rawRanges: readonly RawStateRange[]): StateSpanRange[] => {
        const out: StateSpanRange[] = [];
        for (const r of rawRanges) {
          const stateKeys = new Set<string>();
          const moduleTargets = new Set<string>();
          for (const t of r.targets) {
            const res = resolveStateTarget(t);
            if (!res) continue;
            stateKeys.add(res.stateKey);
            moduleTargets.add(res.modTarget);
          }
          if (r.deferredGetters) {
            for (const dg of r.deferredGetters) {
              for (const res of resolveDeferredGetter(dg)) {
                stateKeys.add(res.stateKey);
                moduleTargets.add(res.modTarget);
              }
            }
          }
          if (r.deferredCallArgs) {
            for (const item of r.deferredCallArgs) {
              if (!shouldEmitDeferredCallArg(item)) continue;
              for (const t of item.targets) {
                const res = resolveStateTarget(t);
                if (!res) continue;
                stateKeys.add(res.stateKey);
                moduleTargets.add(res.modTarget);
              }
            }
          }
          if (stateKeys.size > 0) {
            out.push({ start: r.start, end: r.end, stateKeys, moduleTargets });
          }
        }
        return out;
      };

      const resolveSpecList = (specs: Iterable<string>): string[] => {
        const out = new Set<string>();
        for (const spec of specs) {
          const imp = resolveLocalImportRel(rel, spec);
          if (imp) out.add(imp);
        }
        return [...out];
      };

      const resolvedSymbolValImports = new Map<string, readonly string[]>();
      for (const [sym, specs] of analyzed.symbolValueImports.entries()) {
        const list = resolveSpecList(specs);
        if (list.length > 0) resolvedSymbolValImports.set(sym, list);
      }

      const meta: AnalyzedModuleAst = {
        sourceLength: code.length,
        spans,
        mutators: resolvedMutators,
        mutatorStateKeys: resolvedMutatorKeys,
        readerStateKeys: resolvedReaderKeys,
        anonymousMutatorRanges: mapRanges(analyzed.anonymousMutatorRanges),
        anonymousReaderRanges: mapRanges(analyzed.anonymousReaderRanges),
        topLevelValueImports: resolveSpecList(analyzed.topLevelValueImports),
        symbolValueImports: resolvedSymbolValImports,
        staticImports: resolveSpecList(analyzed.staticImports),
        analyzedFunctions: analyzed.analyzedFunctions,
        getterReturns: resolvedGetterReturns,
        mutatedParamIndices: analyzed.mutatedParamIndices,
      };
      astCache.set(rel, meta);
      return meta;
    } catch {
      astCache.set(rel, null);
      return null;
    } finally {
      resolvingModules.delete(rel);
    }
  };

  const getTransitiveTopLevelValueImports = (rel: string): readonly string[] => {
    const cached = transitiveTopLevelCache.get(rel);
    if (cached !== undefined) return cached;
    const visited = new Set<string>();
    const stack = [rel];
    while (stack.length > 0) {
      const cur = stack.pop();
      if (!cur || visited.has(cur)) continue;
      visited.add(cur);
      const meta = getModuleAst(cur);
      if (!meta) continue;
      for (const imp of meta.topLevelValueImports) {
        if (!visited.has(imp)) stack.push(imp);
      }
    }
    visited.delete(rel);
    const out = [...visited];
    transitiveTopLevelCache.set(rel, out);
    return out;
  };

  const getReferencedValueImportsForSymbol = (rel: string, symbol: string): readonly string[] => {
    const meta = getModuleAst(rel);
    if (!meta) return [];
    const direct = meta.symbolValueImports.get(symbol);
    if (!direct || direct.length === 0) return [];
    const out = new Set<string>();
    for (const imp of direct) {
      out.add(imp);
      for (const trans of getTransitiveTopLevelValueImports(imp)) {
        out.add(trans);
      }
    }
    return [...out];
  };

  const getAnonymousMutatorHits = (
    meta: AnalyzedModuleAst,
    start: number,
    end: number,
    scriptLength?: number,
  ): { stateKeys: readonly string[]; moduleTargets: readonly string[] } => {
    if (meta.anonymousMutatorRanges.length === 0) {
      return { stateKeys: [], moduleTargets: [] };
    }
    const offsetsShifted = scriptLength !== undefined && scriptLength !== meta.sourceLength;
    const stateKeys = new Set<string>();
    const moduleTargets = new Set<string>();
    for (const r of meta.anonymousMutatorRanges) {
      if (offsetsShifted || (r.start <= start && end <= r.end)) {
        for (const k of r.stateKeys) stateKeys.add(k);
        for (const m of r.moduleTargets) moduleTargets.add(m);
      }
    }
    return { stateKeys: [...stateKeys], moduleTargets: [...moduleTargets] };
  };

  const getAnonymousReaderStateKeys = (
    meta: AnalyzedModuleAst,
    start: number,
    end: number,
    scriptLength?: number,
  ): readonly string[] => {
    if (meta.anonymousReaderRanges.length === 0) return [];
    const offsetsShifted = scriptLength !== undefined && scriptLength !== meta.sourceLength;
    const out = new Set<string>();
    for (const r of meta.anonymousReaderRanges) {
      if (offsetsShifted || (r.start <= start && end <= r.end)) {
        for (const k of r.stateKeys) out.add(k);
      }
    }
    return [...out];
  };

  return {
    getModuleAst,
    getTransitiveTopLevelValueImports,
    getReferencedValueImportsForSymbol,
    getAnonymousMutatorHits,
    getAnonymousReaderStateKeys,
  };
}
