/**
 * Oxc AST analysis for Node E2E server preload:
 * - Reuses `collectSymbolSpans` from `src/adapters/ts/oxc-hasher.ts` (single source of truth).
 * - Detects module-level, imported-singleton, object-literal singleton method, class
 *   method / class arrow field, and top-level inline callback mutators.
 * - Extracts static repo import specifiers so transitive const-only and imported-state
 *   dependencies propagate across requests and lazy imports.
 * - Resolves V8 coverage function ranges safely, detecting transpiled offset shifts
 *   (e.g. tsx/esbuild) instead of misattributing shifted offsets to the wrong function.
 */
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

export interface MutatorSpanRange {
  readonly start: number;
  readonly end: number;
  readonly targets: ReadonlySet<string>;
}

export interface AnalyzedModuleAst {
  readonly sourceLength: number;
  readonly spans: readonly IndexedSymbolSpan[];
  readonly mutators: ReadonlyMap<string, ReadonlySet<string>>;
  readonly anonymousMutatorRanges: readonly MutatorSpanRange[];
  /** Repo-local modules whose non-call value bindings are referenced at top level or per symbol. */
  readonly topLevelValueImports: readonly string[];
  readonly symbolValueImports: ReadonlyMap<string, readonly string[]>;
  readonly staticImports: readonly string[];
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

function rootIdentifierOfExpr(
  node: unknown,
): { kind: "id"; name: string } | { kind: "this" } | undefined {
  let cur: unknown = node;
  while (isRecord(cur)) {
    const t = cur["type"];
    if (t === "Identifier") {
      const name = readString(cur, "name");
      return name ? { kind: "id", name } : undefined;
    }
    if (t === "ThisExpression") {
      return { kind: "this" };
    }
    if (t === "MemberExpression" || t === "ChainExpression") {
      cur = t === "ChainExpression" ? cur["expression"] : cur["object"];
      continue;
    }
    if (
      t === "TSAsExpression" ||
      t === "TSNonNullExpression" ||
      t === "TSSatisfiesExpression" ||
      t === "ParenthesizedExpression"
    ) {
      cur = cur["expression"];
      continue;
    }
    break;
  }
  return undefined;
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

function analyzeProgramInternal(
  relPath: string,
  code: string,
): {
  program: unknown;
  mutators: Map<string, Set<string>>;
  anonymousMutatorRanges: MutatorSpanRange[];
  topLevelValueImports: Set<string>;
  symbolValueImports: Map<string, Set<string>>;
  staticImports: string[];
} {
  const program = parseProgramForAnalysis(relPath, code);
  const mutators = new Map<string, Set<string>>();
  const anonymousMutatorRanges: MutatorSpanRange[] = [];
  const topLevelValueImports = new Set<string>();
  const symbolValueImports = new Map<string, Set<string>>();
  const staticImportSet = new Set<string>();
  if (!isRecord(program) || !Array.isArray(program["body"])) {
    return {
      program,
      mutators,
      anonymousMutatorRanges,
      topLevelValueImports,
      symbolValueImports,
      staticImports: [],
    };
  }

  const moduleBindings = new Set<string>();
  const importBindings = new Map<string, string>();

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
            if (localName) importBindings.set(localName, src);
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
    const decl =
      rawItem["type"] === "ExportNamedDeclaration" || rawItem["type"] === "ExportDefaultDeclaration"
        ? rawItem["declaration"]
        : rawItem;
    if (!isRecord(decl)) continue;
    if (decl["type"] === "VariableDeclaration" && Array.isArray(decl["declarations"])) {
      for (const d of decl["declarations"]) {
        if (!isRecord(d)) continue;
        const reqSpec = readRequireSpecifier(d["init"]);
        if (reqSpec) {
          staticImportSet.add(reqSpec);
          const reqIds = new Set<string>();
          collectPatternIdentifiers(d["id"], reqIds);
          for (const id of reqIds) importBindings.set(id, reqSpec);
        } else {
          collectPatternIdentifiers(d["id"], moduleBindings);
        }
      }
    } else if (decl["type"] === "ClassDeclaration" || decl["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(decl["id"]);
      if (name) moduleBindings.add(name);
    }
  }

  const recordMutation = (symbol: string, target: string): void => {
    let set = mutators.get(symbol);
    if (!set) {
      set = new Set<string>();
      mutators.set(symbol, set);
    }
    set.add(target);
  };

  const resolveRootTarget = (
    root: { kind: "id"; name: string } | { kind: "this" } | undefined,
    locals: ReadonlySet<string>,
    allowThisMutation: boolean,
  ): string | undefined => {
    if (!root) return undefined;
    if (root.kind === "this") {
      return allowThisMutation ? relPath : undefined;
    }
    if (locals.has(root.name)) return undefined;
    if (root.name === "globalThis" || root.name === "global") return relPath;
    if (moduleBindings.has(root.name)) return relPath;
    const importedFrom = importBindings.get(root.name);
    if (importedFrom !== undefined) return importedFrom;
    return undefined;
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

  /**
   * Collect imported specifiers referenced as non-call values (e.g. `RATE`, `state.items`,
   * `store.inc()` where `store` is a member-expression base) while ignoring unexecuted
   * direct function call references (`routeB()`) in router switchboards.
   */
  const collectValueImportRefs = (
    node: unknown,
    locals: ReadonlySet<string>,
    onSpec: (spec: string) => void,
    isDirectCallCallee = false,
  ): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) collectValueImportRefs(item, locals, onSpec, false);
      return;
    }
    if (!isRecord(node)) return;
    const t = node["type"];
    if (isFunctionLike(node) || t === "ClassDeclaration" || t === "ClassExpression") {
      return;
    }
    if (t === "Identifier") {
      if (!isDirectCallCallee) {
        const name = readString(node, "name");
        if (name && !locals.has(name)) {
          const spec = importBindings.get(name);
          if (spec) onSpec(spec);
        }
      }
      return;
    }
    if (t === "CallExpression") {
      collectValueImportRefs(node["callee"], locals, onSpec, true);
      collectValueImportRefs(node["arguments"], locals, onSpec, false);
      return;
    }
    if (t === "MemberExpression") {
      collectValueImportRefs(node["object"], locals, onSpec, false);
      if (node["computed"] === true) {
        collectValueImportRefs(node["property"], locals, onSpec, false);
      }
      return;
    }
    if (t === "Property") {
      if (node["computed"] === true) collectValueImportRefs(node["key"], locals, onSpec, false);
      collectValueImportRefs(node["value"], locals, onSpec, false);
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (SKIP_AST_KEYS.has(k)) continue;
      if (v && typeof v === "object") collectValueImportRefs(v, locals, onSpec, false);
    }
  };

  const inspectFnBody = (
    symbols: readonly string[],
    fnNode: Record<string, unknown>,
    allowThisMutation: boolean,
    inheritedLocals: ReadonlySet<string>,
    rangeCollector?: Set<string>,
  ): void => {
    const locals = new Set<string>(inheritedLocals);
    if (Array.isArray(fnNode["params"])) {
      for (const p of fnNode["params"]) collectPatternIdentifiers(p, locals);
    }
    collectLocalDecls(fnNode["body"], locals);
    collectValueImportRefs(fnNode["body"], locals, (spec) =>
      recordSymbolValueImport(symbols, spec),
    );

    const hitTarget = (target: string): void => {
      for (const sym of symbols) recordMutation(sym, target);
      if (rangeCollector) rangeCollector.add(target);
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
          inspectFnBody([innerName], node, false, locals);
          return;
        }
      }
      if (t === "VariableDeclarator" && isRecord(node["init"]) && isFunctionLike(node["init"])) {
        const innerName = getIdentifierName(node["id"]);
        if (innerName) {
          inspectFnBody([innerName], node["init"], false, locals);
          return;
        }
      }
      if (isFunctionLike(node) && node !== fnNode) {
        const cbLocals = new Set<string>(locals);
        if (Array.isArray(node["params"])) {
          for (const p of node["params"]) collectPatternIdentifiers(p, cbLocals);
        }
        collectLocalDecls(node["body"], cbLocals);
        inspectFnBody(symbols, node, allowThisMutation, cbLocals, rangeCollector);
        return;
      }

      if (t === "AssignmentExpression") {
        const left = node["left"];
        if (isRecord(left) && left["type"] === "Identifier") {
          const target = resolveRootTarget(
            { kind: "id", name: readString(left, "name") ?? "" },
            locals,
            allowThisMutation,
          );
          if (target) hitTarget(target);
        } else if (isRecord(left) && left["type"] === "MemberExpression") {
          const target = resolveRootTarget(rootIdentifierOfExpr(left), locals, allowThisMutation);
          if (target) hitTarget(target);
        } else if (
          isRecord(left) &&
          (left["type"] === "ArrayPattern" || left["type"] === "ObjectPattern")
        ) {
          const ids = new Set<string>();
          collectPatternIdentifiers(left, ids);
          for (const id of ids) {
            const target = resolveRootTarget({ kind: "id", name: id }, locals, allowThisMutation);
            if (target) hitTarget(target);
          }
        }
      } else if (t === "UpdateExpression") {
        const target = resolveRootTarget(
          rootIdentifierOfExpr(node["argument"]),
          locals,
          allowThisMutation,
        );
        if (target) hitTarget(target);
      } else if (t === "UnaryExpression" && node["operator"] === "delete") {
        const arg = node["argument"];
        if (isRecord(arg) && arg["type"] === "MemberExpression") {
          const target = resolveRootTarget(rootIdentifierOfExpr(arg), locals, allowThisMutation);
          if (target) hitTarget(target);
        }
      } else if (t === "CallExpression") {
        const callee = node["callee"];
        if (isRecord(callee) && callee["type"] === "MemberExpression") {
          const propName = getPropertyKeyName(callee["property"]);
          const obj = callee["object"];
          const objName = getIdentifierName(obj);
          const argsList = node["arguments"];
          if (
            objName === "Object" &&
            propName &&
            OBJECT_MUTATOR_STATICS.has(propName) &&
            Array.isArray(argsList)
          ) {
            const target = resolveRootTarget(
              rootIdentifierOfExpr(argsList[0]),
              locals,
              allowThisMutation,
            );
            if (target) hitTarget(target);
          } else if (
            objName === "Reflect" &&
            propName &&
            REFLECT_MUTATOR_STATICS.has(propName) &&
            Array.isArray(argsList)
          ) {
            const target = resolveRootTarget(
              rootIdentifierOfExpr(argsList[0]),
              locals,
              allowThisMutation,
            );
            if (target) hitTarget(target);
          } else if (propName && MUTATOR_METHOD_NAMES.has(propName)) {
            const target = resolveRootTarget(rootIdentifierOfExpr(obj), locals, allowThisMutation);
            if (target) hitTarget(target);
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
        inspectFnBody(syms, member["value"], mname !== "constructor", new Set());
      } else if (
        member["type"] === "PropertyDefinition" &&
        isRecord(member["value"]) &&
        isFunctionLike(member["value"])
      ) {
        // Class arrow / function fields: `add = (x) => { this.items.push(x); }`
        const fname = getPropertyKeyName(member["key"]);
        if (!fname) continue;
        const syms = className ? [`${className}.${fname}`, fname] : [fname];
        inspectFnBody(syms, member["value"], true, new Set());
      }
    }
  };

  const analyzeObjectSingleton = (
    objName: string | undefined,
    objNode: Record<string, unknown>,
  ): void => {
    if (!Array.isArray(objNode["properties"])) return;
    for (const prop of objNode["properties"]) {
      if (!isRecord(prop) || prop["type"] !== "Property") continue;
      if (!isRecord(prop["value"]) || !isFunctionLike(prop["value"])) continue;
      const mname = getPropertyKeyName(prop["key"]);
      if (!mname) continue;
      const syms = objName ? [`${objName}.${mname}`, mname] : [mname];
      inspectFnBody(syms, prop["value"], true, new Set());
    }
  };

  // Walk top-level expressions (e.g. `app.post('/add', (req, res) => { items.push(1); })`,
  // `server.on('request', ...)`) to catch inline route/event callbacks mutating module state.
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
      const rangeTargets = new Set<string>();
      inspectFnBody(syms, node, false, new Set(), rangeTargets);
      const start = readNumber(node, "start");
      const end = readNumber(node, "end");
      if (rangeTargets.size > 0 && start !== undefined && end !== undefined) {
        anonymousMutatorRanges.push({ start, end, targets: rangeTargets });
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
      inspectFnBody(syms, stmt, false, new Set());
      continue;
    }
    if (isDefault && stmt["type"] === "ObjectExpression") {
      analyzeObjectSingleton("default", stmt);
      continue;
    }
    if (stmt["type"] === "FunctionDeclaration") {
      const name = getIdentifierName(stmt["id"]) ?? "default";
      inspectFnBody([name], stmt, false, new Set());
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
          inspectFnBody([name], init, false, new Set());
        } else if (isRecord(init) && init["type"] === "ObjectExpression") {
          analyzeObjectSingleton(name, init);
          collectValueImportRefs(init, new Set(), (spec) => topLevelValueImports.add(spec));
        } else if (isRecord(init)) {
          collectValueImportRefs(init, new Set(), (spec) => topLevelValueImports.add(spec));
          walkTopLevelExprForCallbacks(init);
        }
      }
      continue;
    }
    collectValueImportRefs(stmt, new Set(), (spec) => topLevelValueImports.add(spec));
    walkTopLevelExprForCallbacks(stmt);
  }

  return {
    program,
    mutators,
    anonymousMutatorRanges,
    topLevelValueImports,
    symbolValueImports,
    staticImports: [...staticImportSet],
  };
}

/**
 * Detect functions, class methods, class arrow fields, object-literal singleton methods,
 * and top-level inline callbacks in `code` that mutate module-level, imported, `globalThis`,
 * or singleton `this.*` state.
 */
export function findModuleMutators(relPath: string, code: string): Map<string, Set<string>> {
  return analyzeProgramInternal(relPath, code).mutators;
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

/**
 * Resolve an executed V8 function range against the parsed original-source AST.
 *
 * When the runtime executed transpiled code (detected by `scriptLength !== meta.sourceLength`
 * or when the resolved AST span disagrees with V8's explicit `v8FunctionName`), never
 * attribute a shifted offset to an unrelated function in disk source: resolve by exact
 * AST symbol name when present, or fail open with `"<unmapped>"` so any change in the
 * module triggers the test.
 */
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

  // Offsets shifted (e.g. tsx/esbuild) or offset span disagreed with V8's explicit name.
  if (isNamedV8) {
    const matches = new Set<string>();
    for (const s of meta.spans) {
      if (s.isClassInitializer) continue;
      if (nameMatchesSymbol(s.name, v8FunctionName)) {
        matches.add(s.name);
      }
    }
    if (matches.size > 0) return [...matches];
    // Preserve V8 name so selector triggers unmapped-symbol fail-open if absent from hashes.
    return [v8FunctionName];
  }

  // Anonymous function in transpiled code cannot be safely mapped by raw offset: fail open.
  return ["<unmapped>"];
}

export interface ModuleAnalysisCache {
  getModuleAst: (rel: string) => AnalyzedModuleAst | null;
  getTransitiveTopLevelValueImports: (rel: string) => readonly string[];
  getReferencedValueImportsForSymbol: (rel: string, symbol: string) => readonly string[];
  getMutatorTargetsForRange: (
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

  const getModuleAst = (rel: string): AnalyzedModuleAst | null => {
    const cached = astCache.get(rel);
    if (cached !== undefined) return cached;
    try {
      const full = NodePath.join(mapper.realGitRoot, rel);
      const code = rawFs.readFileSync(full, "utf-8");
      const analyzed = analyzeProgramInternal(rel, code);
      if (!analyzed.program) {
        astCache.set(rel, null);
        return null;
      }
      const spans = collectSymbolSpans(analyzed.program);
      const resolveTargets = (rawTargets: ReadonlySet<string>): Set<string> => {
        const out = new Set<string>();
        for (const t of rawTargets) {
          if (t === rel) {
            out.add(rel);
          } else {
            const imp = resolveLocalImportRel(rel, t);
            out.add(imp ?? rel);
          }
        }
        return out;
      };

      const resolvedMutators = new Map<string, Set<string>>();
      for (const [sym, targets] of analyzed.mutators.entries()) {
        resolvedMutators.set(sym, resolveTargets(targets));
      }
      const resolvedRanges: MutatorSpanRange[] = analyzed.anonymousMutatorRanges.map((r) => ({
        start: r.start,
        end: r.end,
        targets: resolveTargets(r.targets),
      }));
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
        anonymousMutatorRanges: resolvedRanges,
        topLevelValueImports: resolveSpecList(analyzed.topLevelValueImports),
        symbolValueImports: resolvedSymbolValImports,
        staticImports: resolveSpecList(analyzed.staticImports),
      };
      astCache.set(rel, meta);
      return meta;
    } catch {
      astCache.set(rel, null);
      return null;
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

  const getMutatorTargetsForRange = (
    meta: AnalyzedModuleAst,
    start: number,
    end: number,
    scriptLength?: number,
  ): readonly string[] => {
    if (meta.anonymousMutatorRanges.length === 0) return [];
    const offsetsShifted = scriptLength !== undefined && scriptLength !== meta.sourceLength;
    const out = new Set<string>();
    for (const r of meta.anonymousMutatorRanges) {
      if (offsetsShifted || (r.start <= start && end <= r.end)) {
        for (const t of r.targets) out.add(t);
      }
    }
    return [...out];
  };

  return {
    getModuleAst,
    getTransitiveTopLevelValueImports,
    getReferencedValueImportsForSymbol,
    getMutatorTargetsForRange,
  };
}
