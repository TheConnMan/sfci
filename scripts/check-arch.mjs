#!/usr/bin/env node
/**
 * TypeScript AST architectural boundary and anti-slop checker for sfci.
 * Uses `oxc-parser` (full TypeScript AST + comment tokens, zero regex hacks).
 *
 * Enforces:
 * 1. Strict allowlist in src/domain/: only domain-internal relative imports (zero node:*,
 *    adapter imports, or external packages).
 * 2. No dynamic import(), require(), process.*, or global fetch() inside src/domain/.
 * 3. No `as` casts (except `as const`) or `<T>x` assertions inside non-test src/.
 * 4. No `any` keyword and no suppression directives (@ts-ignore, @ts-nocheck,
 *    @ts-expect-error, biome-ignore, eslint-disable) inside src/ or tests/.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { parseSync } from "oxc-parser";

const args = process.argv.slice(2);
let rootDir = process.cwd();

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--root" && args[i + 1]) {
    rootDir = resolve(args[++i]);
  }
}

const srcDir = join(rootDir, "src");
const domainDir = join(srcDir, "domain");
const testsDir = join(rootDir, "tests");

const BANNED_DIRECTIVES = [
  "@ts-ignore",
  "@ts-nocheck",
  "@ts-expect-error",
  "biome-ignore",
  "eslint-disable",
];

function walk(dir) {
  if (!existsSync(dir)) return [];
  const files = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      files.push(...walk(full));
    } else if (full.endsWith(".ts") || full.endsWith(".tsx")) {
      files.push(full);
    }
  }
  return files;
}

function lineAt(text, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isAllowedDomainSpecifier(filePath, spec) {
  if (!spec.startsWith(".")) return false;
  const target = resolve(dirname(filePath), spec);
  const relToDomain = relative(domainDir, target);
  return relToDomain !== "" && !relToDomain.startsWith("..") && !relToDomain.startsWith("/");
}

function checkFile(filePath, scope, errors) {
  const rel = relative(rootDir, filePath).replaceAll("\\", "/");
  const text = readFileSync(filePath, "utf8");
  const parsed = parseSync(filePath, text);
  if (parsed.errors && parsed.errors.length > 0) {
    errors.push(`${rel}: parse error: ${parsed.errors[0].message}`);
    return;
  }

  const inDomain = scope === "domain";
  const inSrc = scope === "domain" || scope === "src";

  for (const c of parsed.comments ?? []) {
    const val = c.value ?? "";
    for (const dir of BANNED_DIRECTIVES) {
      if (val.includes(dir)) {
        errors.push(`${rel}:${lineAt(text, c.start ?? 0)}: banned suppression directive (${dir})`);
      }
    }
  }

  function visit(node, parent, parentKey) {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item, parent, parentKey);
      return;
    }

    const t = node.type;
    const pos = typeof node.start === "number" ? node.start : 0;

    if (t === "TSAnyKeyword") {
      errors.push(`${rel}:${lineAt(text, pos)}: banned explicit any`);
    }

    if (inSrc && t === "TSAsExpression") {
      const ta = node.typeAnnotation;
      const isConst =
        ta &&
        ta.type === "TSTypeReference" &&
        ta.typeName &&
        ta.typeName.type === "Identifier" &&
        ta.typeName.name === "const";
      if (!isConst) {
        errors.push(`${rel}:${lineAt(text, pos)}: banned type assertion (as) in src/`);
      }
    }

    if (inSrc && t === "TSTypeAssertion") {
      errors.push(`${rel}:${lineAt(text, pos)}: banned angle-bracket type assertion`);
    }

    if (inDomain) {
      if (
        (t === "ImportDeclaration" ||
          t === "ExportNamedDeclaration" ||
          t === "ExportAllDeclaration") &&
        node.source &&
        typeof node.source.value === "string"
      ) {
        const spec = node.source.value;
        if (!isAllowedDomainSpecifier(filePath, spec)) {
          errors.push(`${rel}:${lineAt(text, pos)}: src/domain/ cannot import "${spec}"`);
        }
      }

      if (t === "ImportExpression") {
        errors.push(`${rel}:${lineAt(text, pos)}: dynamic import() is banned in src/domain/`);
      }

      if (t === "CallExpression" && node.callee && node.callee.type === "Identifier") {
        if (node.callee.name === "require") {
          errors.push(`${rel}:${lineAt(text, pos)}: require() is banned in src/domain/`);
        }
        if (node.callee.name === "fetch") {
          errors.push(`${rel}:${lineAt(text, pos)}: global fetch() is banned in src/domain/`);
        }
      }

      if (t === "Identifier" && node.name === "process") {
        const isPropName =
          (parent?.type === "MemberExpression" && parentKey === "property" && !parent.computed) ||
          (parent?.type === "Property" && parentKey === "key" && !parent.computed) ||
          (parent?.type === "PropertyDefinition" && parentKey === "key" && !parent.computed) ||
          (parent?.type === "TSPropertySignature" && parentKey === "key" && !parent.computed) ||
          (parent?.type === "MethodDefinition" && parentKey === "key" && !parent.computed);
        if (!isPropName) {
          errors.push(`${rel}:${lineAt(text, pos)}: process access is banned in src/domain/`);
        }
      }
    }

    for (const [k, v] of Object.entries(node)) {
      if (k === "start" || k === "end" || k === "type") continue;
      if (v && typeof v === "object") visit(v, node, k);
    }
  }

  visit(parsed.program, null, "");
}

const errors = [];
for (const file of walk(srcDir)) {
  if (file.endsWith(".test.ts") || file.endsWith(".test.tsx")) {
    checkFile(file, "tests", errors);
    continue;
  }
  const relToDomain = relative(domainDir, file);
  const isDomain = !relToDomain.startsWith("..") && !relToDomain.startsWith("/");
  checkFile(file, isDomain ? "domain" : "src", errors);
}
for (const file of walk(testsDir)) {
  checkFile(file, "tests", errors);
}

if (errors.length > 0) {
  console.error(`Architecture check failed (${errors.length}):\n${errors.join("\n")}`);
  process.exit(1);
}
console.log("Architecture check passed.");
