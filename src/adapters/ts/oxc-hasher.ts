import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { parseSync } from "oxc-parser";
import { transform as oxcTransform } from "oxc-transform";
import type { AstHasherPort, FileHashes } from "../../domain/types.ts";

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
}
