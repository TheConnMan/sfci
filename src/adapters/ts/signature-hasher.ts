import * as NodeCrypto from "node:crypto";
import { parseSync } from "oxc-parser";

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

const HASHABLE_EXT_RE = /\.(?:[cm]?[jt]sx?|d\.ts)$/i;

export interface ModuleImportInfo {
  specifiers: string[];
  reexportAll: string[];
  hasDynamicImport: boolean;
  unresolvedDynamicImport: boolean;
  parseError: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sha16(str: string): string {
  return NodeCrypto.createHash("sha256").update(str).digest("hex").slice(0, 16);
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
    if (key === "raw" && isLiteral) continue;
    const v = value[key];
    if (v === undefined || v === null) continue;
    out[key] = canonicalize(v);
  }
  return out;
}

function isFunctionLike(node: unknown): boolean {
  if (!isRecord(node)) return false;
  const t = node["type"];
  return (
    t === "FunctionExpression" ||
    t === "ArrowFunctionExpression" ||
    t === "FunctionDeclaration" ||
    t === "TSEmptyBodyFunctionExpression"
  );
}

function hasField(node: unknown, key: string): boolean {
  return isRecord(node) && node[key] !== undefined && node[key] !== null;
}

function stripFunctionBodies(node: unknown, allowStripThisBody = false): unknown {
  if (node === null || typeof node !== "object") return node;
  if (Array.isArray(node)) return node.map((item) => stripFunctionBodies(item, false));
  if (!isRecord(node)) return node;
  const type = node["type"];
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(node)) {
    if (key === "body" && isFunctionLike(node)) {
      const shouldStrip = allowStripThisBody || hasField(node, "returnType");
      out[key] = shouldStrip ? "<stripped-body>" : stripFunctionBodies(value, false);
      continue;
    }
    if (type === "VariableDeclarator" && key === "init") {
      const idNode = node["id"];
      const declaratorTyped = isRecord(idNode) && hasField(idNode, "typeAnnotation");
      out[key] = stripFunctionBodies(value, declaratorTyped);
      continue;
    }
    if (type === "PropertyDefinition" && key === "value") {
      out[key] = stripFunctionBodies(value, hasField(node, "typeAnnotation"));
      continue;
    }
    if (type === "MethodDefinition" && key === "value") {
      out[key] = stripFunctionBodies(value, node["kind"] === "constructor");
      continue;
    }
    out[key] = stripFunctionBodies(value, false);
  }
  return out;
}

function declaratorIsInferred(decl: unknown): boolean {
  if (!isRecord(decl)) return false;
  const idNode = decl["id"];
  if (isRecord(idNode) && hasField(idNode, "typeAnnotation")) return false;
  const init = decl["init"];
  if (init === undefined || init === null) return true;
  if (isFunctionLike(init)) return !hasField(init, "returnType");
  return true;
}

function classIsInferred(decl: Record<string, unknown>): boolean {
  const body = decl["body"];
  if (!isRecord(body) || !Array.isArray(body["body"])) return false;
  for (const member of body["body"]) {
    if (!isRecord(member)) continue;
    if (member["type"] === "PropertyDefinition" && !hasField(member, "typeAnnotation")) {
      return true;
    }
    if (member["type"] === "MethodDefinition" && member["kind"] !== "constructor") {
      const value = member["value"];
      if (isFunctionLike(value) && !hasField(value, "returnType")) return true;
    }
  }
  return false;
}

function declarationIsInferred(decl: unknown): boolean {
  if (!isRecord(decl)) return false;
  const type = decl["type"];
  if (type === "FunctionDeclaration" || type === "TSDeclareFunction") {
    return !hasField(decl, "returnType");
  }
  if (type === "VariableDeclaration" && Array.isArray(decl["declarations"])) {
    return decl["declarations"].some((item) => declaratorIsInferred(item));
  }
  if (type === "ClassDeclaration" || type === "ClassExpression") {
    return classIsInferred(decl);
  }
  if (isTypeDeclaration(decl)) return false;
  if (isFunctionLike(decl)) return !hasField(decl, "returnType");
  return true;
}

function moduleHasInferredExport(body: unknown[], exportedNames: Set<string>): boolean {
  const localByName = new Map<string, Record<string, unknown>>();
  for (const stmt of body) {
    if (!isRecord(stmt)) continue;
    const name = declarationName(stmt);
    if (name) localByName.set(name, stmt);
    if (stmt["type"] === "VariableDeclaration" && Array.isArray(stmt["declarations"])) {
      for (const item of stmt["declarations"]) {
        if (!isRecord(item)) continue;
        const idName = identifierName(item["id"]);
        if (idName) localByName.set(idName, item);
      }
    }
  }
  for (const stmt of body) {
    if (!isRecord(stmt)) continue;
    const type = stmt["type"];
    if (type === "ExportNamedDeclaration" || type === "ExportDefaultDeclaration") {
      const decl = stmt["declaration"];
      if (decl !== undefined && decl !== null && declarationIsInferred(decl)) return true;
      const specifiers = stmt["specifiers"];
      if (Array.isArray(specifiers)) {
        for (const spec of specifiers) {
          if (!isRecord(spec)) continue;
          const localName = identifierName(spec["local"]);
          if (!localName) continue;
          const local = localByName.get(localName);
          if (!local) return true;
          if (local["type"] === "VariableDeclarator") {
            if (declaratorIsInferred(local)) return true;
          } else if (declarationIsInferred(local)) {
            return true;
          }
        }
      }
      continue;
    }
    const name = declarationName(stmt);
    if (name && exportedNames.has(name) && declarationIsInferred(stmt)) return true;
    if (
      type === "VariableDeclaration" &&
      Array.isArray(stmt["declarations"]) &&
      stmt["declarations"].some((item) => {
        if (!isRecord(item)) return false;
        const idName = identifierName(item["id"]);
        return idName !== undefined && exportedNames.has(idName) && declaratorIsInferred(item);
      })
    ) {
      return true;
    }
  }
  return false;
}

function identifierName(node: unknown): string | undefined {
  if (!isRecord(node)) return undefined;
  return node["type"] === "Identifier" && typeof node["name"] === "string"
    ? node["name"]
    : undefined;
}

function declarationName(decl: unknown): string | undefined {
  if (!isRecord(decl)) return undefined;
  return identifierName(decl["id"]);
}

function collectExportNames(stmt: Record<string, unknown>, names: Set<string>): void {
  if (stmt["type"] === "ExportDefaultDeclaration") {
    names.add("default");
    const decl = stmt["declaration"];
    const name = declarationName(decl);
    if (name) names.add(name);
    return;
  }
  if (stmt["type"] === "ExportAllDeclaration") {
    names.add("*");
    return;
  }
  if (stmt["type"] !== "ExportNamedDeclaration") return;
  const decl = stmt["declaration"];
  if (isRecord(decl)) {
    if (decl["type"] === "VariableDeclaration" && Array.isArray(decl["declarations"])) {
      for (const item of decl["declarations"]) {
        if (!isRecord(item)) continue;
        const name = identifierName(item["id"]);
        if (name) names.add(name);
      }
    } else {
      const name = declarationName(decl);
      if (name) names.add(name);
    }
  }
  const specifiers = stmt["specifiers"];
  if (!Array.isArray(specifiers)) return;
  for (const spec of specifiers) {
    if (!isRecord(spec)) continue;
    const exported = spec["exported"];
    const local = spec["local"];
    const exportedName =
      identifierName(exported) ??
      (isRecord(exported) && typeof exported["value"] === "string" ? exported["value"] : undefined);
    const localName = identifierName(local);
    if (exportedName) names.add(exportedName);
    if (localName) names.add(localName);
  }
}

function isTypeDeclaration(node: unknown): boolean {
  if (!isRecord(node)) return false;
  const t = node["type"];
  return (
    t === "TSInterfaceDeclaration" ||
    t === "TSTypeAliasDeclaration" ||
    t === "TSEnumDeclaration" ||
    t === "TSModuleDeclaration" ||
    t === "TSImportEqualsDeclaration"
  );
}

function signatureSurface(
  stmt: unknown,
  exportedNames: Set<string>,
  hasInferredExport = false,
): unknown {
  if (!isRecord(stmt)) return canonicalize(stmt);
  const type = stmt["type"];

  if (type === "ImportDeclaration" || type === "ExportAllDeclaration") {
    return canonicalize(stmt);
  }

  if (type === "ExportNamedDeclaration" || type === "ExportDefaultDeclaration") {
    const decl = stmt["declaration"];
    return {
      type,
      exportKind: stmt["exportKind"],
      source: canonicalize(stmt["source"]),
      specifiers: canonicalize(stmt["specifiers"]),
      declaration:
        decl === undefined || decl === null
          ? undefined
          : signatureSurface(decl, exportedNames, hasInferredExport),
    };
  }

  if (isTypeDeclaration(stmt)) {
    return canonicalize(stripFunctionBodies(stmt));
  }

  const name = declarationName(stmt);
  const exported =
    (name !== undefined && exportedNames.has(name)) ||
    (type === "VariableDeclaration" &&
      Array.isArray(stmt["declarations"]) &&
      stmt["declarations"].some((item) => {
        if (!isRecord(item)) return false;
        const idName = identifierName(item["id"]);
        return idName !== undefined && exportedNames.has(idName);
      }));

  if (type === "ClassDeclaration") {
    return canonicalize(stripFunctionBodies(stmt));
  }

  if (!exported && !hasInferredExport) {
    if (type === "FunctionDeclaration" || type === "VariableDeclaration") {
      return undefined;
    }
  }

  return canonicalize(stripFunctionBodies(stmt));
}

function parseProgram(relPath: string, code: string): { program: unknown; errors: unknown[] } {
  const parsed = parseSync(relPath, code);
  return { program: parsed.program, errors: parsed.errors ?? [] };
}

export function canHashSignature(relPath: string): boolean {
  return HASHABLE_EXT_RE.test(relPath);
}

/**
 * Hash the exported type/value signature surface of a TS/JS file.
 * Internal function bodies and comments are excluded so body-only edits keep the same hash.
 * Throws on parse errors so callers can fail open.
 */
export function hashExportedSignature(relPath: string, code: string): string {
  const parsed = parseProgram(relPath, code);
  if (parsed.errors.length > 0) {
    throw new Error(`signature parse error for ${relPath}`);
  }
  const program = parsed.program;
  const body = isRecord(program) && Array.isArray(program["body"]) ? program["body"] : [];
  const exportedNames = new Set<string>();
  for (const stmt of body) {
    if (isRecord(stmt)) collectExportNames(stmt, exportedNames);
  }
  const hasInferredExport = moduleHasInferredExport(body, exportedNames);

  const surface: unknown[] = [];
  for (const stmt of body) {
    if (!isRecord(stmt) || stmt["type"] === "EmptyStatement") continue;
    const piece = signatureSurface(stmt, exportedNames, hasInferredExport);
    if (piece !== undefined) surface.push(piece);
  }
  return sha16(JSON.stringify(surface));
}

/**
 * True when code contains a `declare global` block or a
 * `declare module "..."` augmentation (TSModuleDeclaration).
 */
export function hasAmbientDeclaration(relPath: string, code: string): boolean {
  try {
    const parsed = parseSync(relPath, code);
    let found = false;
    const visit = (node: unknown): void => {
      if (found || node === null || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) visit(item);
        return;
      }
      if (!isRecord(node)) return;
      if (node["type"] === "TSModuleDeclaration") {
        const idNode = node["id"];
        if (
          node["global"] === true ||
          node["kind"] === "global" ||
          identifierName(idNode) === "global" ||
          (isRecord(idNode) && idNode["type"] === "Literal")
        ) {
          found = true;
          return;
        }
      }
      for (const [key, value] of Object.entries(node)) {
        if (SKIP_KEYS.has(key)) continue;
        if (value && typeof value === "object") visit(value);
      }
    };
    visit(parsed.program);
    return found;
  } catch {
    return false;
  }
}

function literalSpecifier(node: unknown): string | undefined {
  if (!isRecord(node)) return undefined;
  if (typeof node["value"] === "string") return node["value"];
  return undefined;
}

/**
 * Collect static import/re-export specifiers and dynamic-import flags for graph building.
 */
export function collectModuleImports(relPath: string, code: string): ModuleImportInfo {
  try {
    const parsed = parseSync(relPath, code);
    const errors = parsed.errors ?? [];
    if (errors.length > 0) {
      return {
        specifiers: [],
        reexportAll: [],
        hasDynamicImport: false,
        unresolvedDynamicImport: false,
        parseError: true,
      };
    }

    const specifiers: string[] = [];
    const reexportAll: string[] = [];
    const program = parsed.program;
    const body = isRecord(program) && Array.isArray(program.body) ? program.body : [];
    for (const stmt of body) {
      if (!isRecord(stmt)) continue;
      if (stmt["type"] === "ImportDeclaration") {
        const spec = literalSpecifier(stmt["source"]);
        if (spec) specifiers.push(spec);
      }
      if (stmt["type"] === "ExportNamedDeclaration" || stmt["type"] === "ExportAllDeclaration") {
        const spec = literalSpecifier(stmt["source"]);
        if (spec) {
          specifiers.push(spec);
          if (stmt["type"] === "ExportAllDeclaration") reexportAll.push(spec);
        }
      }
    }

    let hasDynamicImport = false;
    let unresolvedDynamicImport = false;
    const dynamicImports = parsed.module?.dynamicImports ?? [];
    if (dynamicImports.length > 0) hasDynamicImport = true;

    const visitDynamic = (node: unknown): void => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) visitDynamic(item);
        return;
      }
      if (!isRecord(node)) return;
      if (node["type"] === "ImportExpression") {
        hasDynamicImport = true;
        const source = node["source"];
        const lit = literalSpecifier(source);
        if (lit) specifiers.push(lit);
        else unresolvedDynamicImport = true;
      }
      for (const [k, v] of Object.entries(node)) {
        if (SKIP_KEYS.has(k)) continue;
        if (v && typeof v === "object") visitDynamic(v);
      }
    };
    visitDynamic(program);

    return {
      specifiers: [...new Set(specifiers)].sort(),
      reexportAll: [...new Set(reexportAll)].sort(),
      hasDynamicImport,
      unresolvedDynamicImport,
      parseError: false,
    };
  } catch {
    return {
      specifiers: [],
      reexportAll: [],
      hasDynamicImport: false,
      unresolvedDynamicImport: false,
      parseError: true,
    };
  }
}
