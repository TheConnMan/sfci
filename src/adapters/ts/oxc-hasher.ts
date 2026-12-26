import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import type { AstHasherPort, FileHashes } from "../../domain/types.ts";

interface AstNode {
  type?: string;
  [key: string]: unknown;
}

type ParseSync = (filename: string, code: string) => { program: AstNode; errors: unknown[] };

const SKIP_KEYS = new Set([
  "start",
  "end",
  "span",
  "loc",
  "range",
  "raw",
  "typeAnnotation",
  "returnType",
  "typeParameters",
  "typeArguments",
  "definite",
  "optional",
  "override",
  "accessibility",
  "readonly",
  "declare",
  "implements",
  "superTypeArguments",
  "trailingComments",
  "leadingComments",
  "comments",
]);

const TYPE_ONLY_NODES = new Set([
  "TSInterfaceDeclaration",
  "TSTypeAliasDeclaration",
  "TSDeclareFunction",
  "TSModuleDeclaration",
  "TSImportEqualsDeclaration",
  "TSExportAssignment",
  "EmptyStatement",
]);

const UNWRAP_TS_EXPRESSIONS = new Set([
  "TSAsExpression",
  "TSSatisfiesExpression",
  "TSNonNullExpression",
  "TSTypeAssertion",
  "TSInstantiationExpression",
]);

function isTypeOnlyNode(node: unknown): boolean {
  if (!node || typeof node !== "object") return false;
  const n = node as AstNode;
  if (!n.type) return false;
  if (TYPE_ONLY_NODES.has(n.type)) return true;
  if (n.type === "ImportDeclaration" && n.importKind === "type") return true;
  if (n.type === "ExportNamedDeclaration" && n.exportKind === "type") return true;
  if (n.type === "ExportAllDeclaration" && n.exportKind === "type") return true;
  if (n.type === "ExportNamedDeclaration" && n.declaration && isTypeOnlyNode(n.declaration)) {
    return true;
  }
  return false;
}

function canonicalize(value: unknown): unknown {
  if (typeof value === "bigint") return `${value}n`;
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value) {
      if (isTypeOnlyNode(item)) continue;
      out.push(canonicalize(item));
    }
    return out;
  }
  const node = value as AstNode;
  if (node.type && UNWRAP_TS_EXPRESSIONS.has(node.type) && "expression" in node) {
    return canonicalize(node.expression);
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(node).sort()) {
    if (SKIP_KEYS.has(key)) continue;
    const v = node[key];
    if (v === undefined || v === null) continue;
    if (key === "specifiers" && Array.isArray(v)) {
      const runtimeSpecs = v.filter(
        (s) =>
          !(
            s &&
            typeof s === "object" &&
            ((s as AstNode).importKind === "type" || (s as AstNode).exportKind === "type")
          ),
      );
      out[key] = runtimeSpecs.map(canonicalize);
      continue;
    }
    out[key] = canonicalize(v);
  }
  return out;
}

function sha16(str: string): string {
  return NodeCrypto.createHash("sha256").update(str).digest("hex").slice(0, 16);
}

function isFunctionLike(node: unknown): boolean {
  if (!node || typeof node !== "object") return false;
  const t = (node as AstNode).type;
  return (
    t === "FunctionExpression" ||
    t === "ArrowFunctionExpression" ||
    t === "FunctionDeclaration"
  );
}

function getPropertyKeyName(key: unknown): string | undefined {
  if (!key || typeof key !== "object") return undefined;
  const k = key as AstNode;
  if (k.type === "Identifier" && typeof k.name === "string") return k.name;
  if (k.type === "Literal" && (typeof k.value === "string" || typeof k.value === "number")) {
    return String(k.value);
  }
  return undefined;
}

/**
 * TypeScript / JavaScript AST hasher backed by oxc-parser.
 * Strips comments, whitespace, locations, and static type annotations while preserving
 * a <module> runtime skeleton (constants, imports, class method tables).
 */
export class OxcAstHasher implements AstHasherPort {
  private readonly repoRoot: string;
  private parseSyncPromise?: Promise<ParseSync>;

  constructor(repoRoot: string) {
    this.repoRoot = repoRoot;
  }

  canHash(relPath: string): boolean {
    return /\.[cm]?[jt]sx?$/.test(relPath);
  }

  private async getParseSync(): Promise<ParseSync> {
    if (!this.parseSyncPromise) {
      this.parseSyncPromise = (async () => {
        try {
          const mod = (await import("oxc-parser")) as { parseSync: ParseSync };
          return mod.parseSync;
        } catch {
          const pnpmPath = NodePath.join(
            this.repoRoot,
            "node_modules/.pnpm/node_modules/oxc-parser/src-js/index.js",
          );
          if (NodeFS.existsSync(pnpmPath)) {
            const mod = (await import(NodeURL.pathToFileURL(pnpmPath).href)) as {
              parseSync: ParseSync;
            };
            return mod.parseSync;
          }
          throw new Error("oxc-parser not found; install oxc-parser in the workspace");
        }
      })();
    }
    return this.parseSyncPromise;
  }

  async hashSource(relPath: string, code: string): Promise<FileHashes> {
    const parseSync = await this.getParseSync();
    const parsed = parseSync(relPath, code);
    const body = Array.isArray(parsed.program.body) ? (parsed.program.body as AstNode[]) : [];

    const fnBuckets = new Map<string, string[]>();
    const addFn = (name: string, astObj: unknown) => {
      const h = sha16(JSON.stringify(canonicalize(astObj)));
      let arr = fnBuckets.get(name);
      if (!arr) {
        arr = [];
        fnBuckets.set(name, arr);
      }
      arr.push(h);
    };

    const collectNested = (node: unknown) => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) collectNested(item);
        return;
      }
      const n = node as AstNode;
      if (n.type === "FunctionDeclaration" && n.id && typeof (n.id as AstNode).name === "string") {
        addFn((n.id as AstNode).name as string, n);
      } else if (
        n.type === "VariableDeclarator" &&
        n.id &&
        (n.id as AstNode).type === "Identifier" &&
        isFunctionLike(n.init)
      ) {
        addFn((n.id as AstNode).name as string, n.init);
      } else if (n.type === "MethodDefinition") {
        const mname = getPropertyKeyName(n.key);
        if (mname && n.value) addFn(mname, n);
      } else if (n.type === "Property" && isFunctionLike(n.value)) {
        const pname = getPropertyKeyName(n.key);
        if (pname) addFn(pname, n.value);
      }
      for (const [k, v] of Object.entries(n)) {
        if (SKIP_KEYS.has(k)) continue;
        if (v && typeof v === "object") collectNested(v);
      }
    };

    const moduleSkeleton: unknown[] = [];

    for (const rawStmt of body) {
      if (isTypeOnlyNode(rawStmt)) continue;
      const isExport =
        rawStmt.type === "ExportNamedDeclaration" || rawStmt.type === "ExportDefaultDeclaration";
      const stmt =
        isExport && rawStmt.declaration && typeof rawStmt.declaration === "object"
          ? (rawStmt.declaration as AstNode)
          : rawStmt;

      if (stmt.type === "FunctionDeclaration") {
        const name =
          stmt.id && typeof (stmt.id as AstNode).name === "string"
            ? ((stmt.id as AstNode).name as string)
            : "default";
        addFn(name, stmt);
        collectNested(stmt.body);
        moduleSkeleton.push({
          kind: "fn",
          export: isExport,
          name,
          async: Boolean(stmt.async),
          generator: Boolean(stmt.generator),
        });
        continue;
      }

      if (stmt.type === "VariableDeclaration" && Array.isArray(stmt.declarations)) {
        const declSkeletons: unknown[] = [];
        for (const d of stmt.declarations as AstNode[]) {
          if (d.id && (d.id as AstNode).type === "Identifier" && isFunctionLike(d.init)) {
            const name = (d.id as AstNode).name as string;
            addFn(name, d.init);
            collectNested(d.init);
            declSkeletons.push({ kind: "fn-var", name });
          } else {
            declSkeletons.push(canonicalize(d));
            collectNested(d.init);
          }
        }
        moduleSkeleton.push({ kind: "var", export: isExport, decls: declSkeletons });
        continue;
      }

      if (stmt.type === "ClassDeclaration") {
        const className =
          stmt.id && typeof (stmt.id as AstNode).name === "string"
            ? ((stmt.id as AstNode).name as string)
            : "default";
        const classBody = (stmt.body as AstNode | undefined)?.body;
        const classSkeleton: unknown[] = [];
        if (Array.isArray(classBody)) {
          for (const member of classBody as AstNode[]) {
            if (member.type === "MethodDefinition") {
              const mname = getPropertyKeyName(member.key);
              if (mname) {
                addFn(mname, member);
                addFn(`${className}.${mname}`, member);
                collectNested(member.value);
                classSkeleton.push({
                  kind: "method",
                  name: mname,
                  static: Boolean(member.static),
                  mkind: member.kind,
                });
                continue;
              }
            }
            classSkeleton.push(canonicalize(member));
            collectNested(member);
          }
        }
        moduleSkeleton.push({
          kind: "class",
          export: isExport,
          name: className,
          superClass: canonicalize(stmt.superClass),
          members: classSkeleton,
        });
        continue;
      }

      moduleSkeleton.push(canonicalize(rawStmt));
      collectNested(rawStmt);
    }

    const functions: Record<string, string> = {};
    for (const [name, hashes] of fnBuckets.entries()) {
      functions[name] = hashes.length === 1 ? hashes[0]! : sha16(hashes.sort().join("|"));
    }

    return {
      module: sha16(JSON.stringify(moduleSkeleton)),
      full: sha16(JSON.stringify(canonicalize(parsed.program))),
      functions,
    };
  }
}
