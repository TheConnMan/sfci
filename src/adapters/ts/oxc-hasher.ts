import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { parseSync } from "oxc-parser";
import { transform as oxcTransform } from "oxc-transform";
import type { AstHasherPort, FileHashes } from "../../domain/types.ts";

interface AstNode {
  type?: string;
  [key: string]: unknown;
}

interface TsConfigCompilerOptions {
  experimentalDecorators?: boolean;
  emitDecoratorMetadata?: boolean;
  useDefineForClassFields?: boolean;
  verbatimModuleSyntax?: boolean;
  importsNotUsedAsValues?: string;
  jsx?: string;
  jsxFactory?: string;
  jsxFragmentFactory?: string;
  jsxImportSource?: string;
}

/**
 * Only strip source-location and comment metadata from post-transform JavaScript ASTs.
 * Never strip semantic JS fields like `optional` (optional chaining `a?.b?.c`), `static`,
 * `computed`, `async`, `generator`, or `decorators`.
 */
const SKIP_KEYS = new Set([
  "start",
  "end",
  "span",
  "loc",
  "range",
  "raw",
  "trailingComments",
  "leadingComments",
  "comments",
]);

function stripJsonComments(text: string): string {
  // Remove // and /* */ comments while preserving string literals
  let out = "";
  let inStr = false;
  let quote = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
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

function loadTsConfig(repoRoot: string): TsConfigCompilerOptions {
  const tsconfigPath = NodePath.join(repoRoot, "tsconfig.json");
  if (!NodeFS.existsSync(tsconfigPath)) return {};
  try {
    const raw = NodeFS.readFileSync(tsconfigPath, "utf-8");
    const parsed = JSON.parse(stripJsonComments(raw)) as {
      compilerOptions?: TsConfigCompilerOptions;
    };
    return parsed.compilerOptions ?? {};
  } catch {
    return {};
  }
}

function canonicalize(value: unknown): unknown {
  if (typeof value === "bigint") return `${value}n`;
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value) {
      if (item && typeof item === "object" && (item as AstNode).type === "EmptyStatement") {
        continue;
      }
      out.push(canonicalize(item));
    }
    return out;
  }
  const node = value as AstNode;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(node).sort()) {
    if (SKIP_KEYS.has(key)) continue;
    const v = node[key];
    if (v === undefined || v === null) continue;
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
  if (k.type === "PrivateIdentifier" && typeof k.name === "string") return `#${k.name}`;
  if (k.type === "Literal" && (typeof k.value === "string" || typeof k.value === "number")) {
    return String(k.value);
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
 * Transforms TS/TSX/JSX to runtime JavaScript honoring the repo's tsconfig.json flags
 * (useDefineForClassFields, experimentalDecorators, emitDecoratorMetadata, verbatimModuleSyntax,
 * jsx), fails open on any transform or parse error, and hashes the emitted JavaScript AST.
 */
export class OxcAstHasher implements AstHasherPort {
  private readonly repoRoot: string;
  private tsconfigCache?: TsConfigCompilerOptions;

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
        removeClassFieldsWithoutInitializer: opts.useDefineForClassFields === false,
        onlyRemoveTypeImports:
          opts.verbatimModuleSyntax === true || opts.importsNotUsedAsValues === "preserve",
      },
      decorator: {
        legacy: opts.experimentalDecorators !== false,
        emitDecoratorMetadata: opts.emitDecoratorMetadata === true,
      },
      jsx: opts.jsx
        ? {
            runtime: opts.jsx === "react" ? "classic" : "automatic",
            pragma: opts.jsxFactory,
            pragmaFrag: opts.jsxFragmentFactory,
            importSource: opts.jsxImportSource,
          }
        : undefined,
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

    const program = parsed.program as unknown as AstNode;
    const body = Array.isArray(program.body) ? (program.body as AstNode[]) : [];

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
      if (rawStmt.type === "EmptyStatement") continue;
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
          params: canonicalize(stmt.params),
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
            declSkeletons.push({
              kind: "fn-var",
              name,
              async: Boolean((d.init as AstNode).async),
              generator: Boolean((d.init as AstNode).generator),
              params: canonicalize((d.init as AstNode).params),
            });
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
                  computed: Boolean(member.computed),
                  mkind: member.kind,
                  decorators: canonicalize(member.decorators),
                  params: canonicalize((member.value as AstNode | undefined)?.params),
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
          decorators: canonicalize(stmt.decorators),
          superClass: canonicalize(stmt.superClass),
          members: classSkeleton,
        });
        continue;
      }

      moduleSkeleton.push(canonicalize(rawStmt));
      collectNested(rawStmt);
    }

    // Preserve duplicate-definition order (do not sort buckets)
    const functions: Record<string, string> = {};
    for (const [name, hashes] of fnBuckets.entries()) {
      functions[name] = hashes.length === 1 ? hashes[0]! : sha16(hashes.join("|"));
    }

    return {
      module: sha16(JSON.stringify(moduleSkeleton)),
      full: sha16(JSON.stringify(canonicalize(program))),
      functions,
    };
  }
}
