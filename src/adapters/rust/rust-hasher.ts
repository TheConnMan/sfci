import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import type { AstHasherPort, FileHashes, TestFileBodyHashes } from "../../domain/types.ts";

type TokenKind = "ident" | "string" | "char" | "number" | "lifetime" | "doc" | "punct" | "delim";

interface Token {
  kind: TokenKind;
  value: string;
  line: number;
  start: number;
  end: number;
}

export interface RustStaticSignals {
  includePaths: string[];
  envKeys: string[];
  hasDynamicEnv: boolean;
  hasDynamicInclude: boolean;
}

function sha16(data: string): string {
  return NodeCrypto.createHash("sha256").update(data).digest("hex").slice(0, 16);
}

function isIdentStart(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c >= 128;
}

function isIdentContinue(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95 || c >= 128
  );
}

function isDigit(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return c >= 48 && c <= 57;
}

const MULTI_CHAR_PUNCTS = [
  "..=",
  "...",
  "<<=",
  ">>=",
  "::",
  "->",
  "=>",
  "..",
  "==",
  "!=",
  "<=",
  ">=",
  "&&",
  "||",
  "<<",
  ">>",
  "+=",
  "-=",
  "*=",
  "/=",
  "%=",
  "^=",
  "&=",
  "|=",
] as const;

const SINGLE_CHAR_PUNCTS = new Set([
  "+",
  "-",
  "*",
  "/",
  "%",
  "^",
  "!",
  "&",
  "|",
  "@",
  ".",
  ",",
  ";",
  ":",
  "#",
  "$",
  "?",
  "=",
  "<",
  ">",
  "~",
]);

const OPEN_TO_CLOSE: Record<string, string> = {
  "(": ")",
  "[": "]",
  "{": "}",
};

/**
 * Strict Rust lexer that strips regular comments (`//`, `/* ... * /`) while preserving
 * ALL doc comments (`///`, `//!`, `/**`, `/*!`) as semantic `doc` tokens so doctest
 * edits are never silently skipped. Throws on unclosed strings, comments, or delimiters.
 */
function tokenizeRust(relPath: string, code: string): Token[] {
  const tokens: Token[] = [];
  const delimStack: Array<{ ch: string; line: number }> = [];
  const n = code.length;
  let i = 0;
  let line = 1;

  const advanceLine = (ch: string) => {
    if (ch === "\n") line++;
  };

  while (i < n) {
    const ch = code[i] ?? "";

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      advanceLine(ch);
      i++;
      continue;
    }

    // Line comments: // vs /// (outer doc) vs //! (inner doc) vs //// (regular)
    if (ch === "/" && code[i + 1] === "/") {
      const start = i;
      const third = code[i + 2];
      const fourth = code[i + 3];
      const isOuterDoc = third === "/" && fourth !== "/";
      const isInnerDoc = third === "!";
      i += 2;
      while (i < n && code[i] !== "\n") i++;
      if (isOuterDoc || isInnerDoc) {
        const text = code.slice(start, i).replace(/\r$/, "");
        tokens.push({ kind: "doc", value: text, line, start, end: i });
      }
      continue;
    }

    // Block comments (nested in Rust): /* ... */ vs /** ... */ vs /*! ... */
    if (ch === "/" && code[i + 1] === "*") {
      const start = i;
      const startLine = line;
      const third = code[i + 2];
      const fourth = code[i + 3];
      const isOuterDoc = third === "*" && fourth !== "*" && fourth !== "/";
      const isInnerDoc = third === "!";
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (code[i] === "/" && code[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (code[i] === "*" && code[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          advanceLine(code[i] ?? "");
          i++;
        }
      }
      if (depth !== 0) {
        throw new Error(`Rust parse error in ${relPath}:${startLine}: unclosed block comment`);
      }
      if (isOuterDoc || isInnerDoc) {
        tokens.push({ kind: "doc", value: code.slice(start, i), line: startLine, start, end: i });
      }
      continue;
    }

    // Raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
    if (ch === "r" || ((ch === "b" || ch === "c") && code[i + 1] === "r")) {
      let j = ch === "r" ? i + 1 : i + 2;
      let hashes = 0;
      while (j < n && code[j] === "#") {
        hashes++;
        j++;
      }
      if (code[j] === '"') {
        const start = i;
        const startLine = line;
        i = j + 1;
        let closed = false;
        while (i < n) {
          const c = code[i] ?? "";
          advanceLine(c);
          if (c === '"') {
            let k = 0;
            while (k < hashes && code[i + 1 + k] === "#") k++;
            if (k === hashes) {
              i = i + 1 + hashes;
              closed = true;
              break;
            }
          }
          i++;
        }
        if (!closed) {
          throw new Error(`Rust parse error in ${relPath}:${startLine}: unclosed raw string`);
        }
        tokens.push({
          kind: "string",
          value: code.slice(start, i),
          line: startLine,
          start,
          end: i,
        });
        continue;
      }
    }

    // Byte/C string literals: b"...", c"..."
    if ((ch === "b" || ch === "c") && code[i + 1] === '"') {
      const start = i;
      const startLine = line;
      i += 2;
      let closed = false;
      while (i < n) {
        const c = code[i] ?? "";
        if (c === "\\" && i + 1 < n) {
          advanceLine(code[i + 1] ?? "");
          i += 2;
          continue;
        }
        advanceLine(c);
        if (c === '"') {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        throw new Error(`Rust parse error in ${relPath}:${startLine}: unclosed string literal`);
      }
      tokens.push({ kind: "string", value: code.slice(start, i), line: startLine, start, end: i });
      continue;
    }

    // Byte char literal: b'...'
    if (ch === "b" && code[i + 1] === "'") {
      const start = i;
      const startLine = line;
      i += 2;
      if (i < n && code[i] === "\\") {
        i += 2;
        if (i < n && code[i - 1] === "x") {
          while (i < n && code[i] !== "'" && code[i] !== "\n") i++;
        }
      } else if (i < n && code[i] !== "\n") {
        i++;
      }
      if (code[i] !== "'") {
        throw new Error(`Rust parse error in ${relPath}:${startLine}: unclosed byte char literal`);
      }
      i++;
      tokens.push({ kind: "char", value: code.slice(start, i), line: startLine, start, end: i });
      continue;
    }

    // Normal string literal: "..."
    if (ch === '"') {
      const start = i;
      const startLine = line;
      i++;
      let closed = false;
      while (i < n) {
        const c = code[i] ?? "";
        if (c === "\\" && i + 1 < n) {
          advanceLine(code[i + 1] ?? "");
          i += 2;
          continue;
        }
        advanceLine(c);
        if (c === '"') {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        throw new Error(`Rust parse error in ${relPath}:${startLine}: unclosed string literal`);
      }
      tokens.push({ kind: "string", value: code.slice(start, i), line: startLine, start, end: i });
      continue;
    }

    // Char literal vs lifetime: 'a' / '\n' / '\u{1234}' vs 'a / 'static / '_
    if (ch === "'") {
      const start = i;
      const startLine = line;
      const next = code[i + 1];
      if (next === "\\") {
        // Escaped char literal: '\'', '\\', '\n', '\x7f', '\u{1234}'
        i += 2;
        if (i < n && code[i] !== "\n") i++;
        while (i < n && code[i] !== "'" && code[i] !== "\n") i++;
        if (code[i] !== "'") {
          throw new Error(`Rust parse error in ${relPath}:${startLine}: unclosed char literal`);
        }
        i++;
        tokens.push({ kind: "char", value: code.slice(start, i), line: startLine, start, end: i });
        continue;
      }
      // Single-codepoint char literal: 'x'
      const cp = code.codePointAt(i + 1);
      if (cp !== undefined) {
        const cpLen = cp > 0xffff ? 2 : 1;
        if (code[i + 1 + cpLen] === "'" && code[i + 1] !== "\n" && code[i + 1] !== "'") {
          i = i + 2 + cpLen;
          tokens.push({
            kind: "char",
            value: code.slice(start, i),
            line: startLine,
            start,
            end: i,
          });
          continue;
        }
      }
      // Lifetime: 'ident or '_
      if (next !== undefined && isIdentStart(next)) {
        i++;
        while (i < n && isIdentContinue(code[i] ?? "")) i++;
        tokens.push({
          kind: "lifetime",
          value: code.slice(start, i),
          line: startLine,
          start,
          end: i,
        });
        continue;
      }
      throw new Error(`Rust parse error in ${relPath}:${startLine}: invalid char or lifetime`);
    }

    // Raw identifier: r#ident
    if (ch === "r" && code[i + 1] === "#" && i + 2 < n && isIdentStart(code[i + 2] ?? "")) {
      const start = i;
      i += 2;
      while (i < n && isIdentContinue(code[i] ?? "")) i++;
      tokens.push({ kind: "ident", value: code.slice(start, i), line, start, end: i });
      continue;
    }

    // Identifier or keyword
    if (isIdentStart(ch)) {
      const start = i;
      i++;
      while (i < n && isIdentContinue(code[i] ?? "")) i++;
      tokens.push({ kind: "ident", value: code.slice(start, i), line, start, end: i });
      continue;
    }

    // Number literal
    if (isDigit(ch)) {
      const start = i;
      i++;
      while (i < n) {
        const c = code[i] ?? "";
        if (isIdentContinue(c)) {
          i++;
        } else if ((c === "+" || c === "-") && (code[i - 1] === "e" || code[i - 1] === "E")) {
          i++;
        } else if (c === "." && code[i + 1] !== "." && !isIdentStart(code[i + 1] ?? "")) {
          i++;
        } else {
          break;
        }
      }
      tokens.push({ kind: "number", value: code.slice(start, i), line, start, end: i });
      continue;
    }

    // Delimiters with strict balance checking
    if (ch === "(" || ch === "[" || ch === "{") {
      delimStack.push({ ch, line });
      tokens.push({ kind: "delim", value: ch, line, start: i, end: i + 1 });
      i++;
      continue;
    }
    if (ch === ")" || ch === "]" || ch === "}") {
      const top = delimStack.pop();
      if (!top || OPEN_TO_CLOSE[top.ch] !== ch) {
        throw new Error(
          `Rust parse error in ${relPath}:${line}: mismatched closing delimiter "${ch}"`,
        );
      }
      tokens.push({ kind: "delim", value: ch, line, start: i, end: i + 1 });
      i++;
      continue;
    }

    // Multi-character punctuation
    let matchedMulti = false;
    for (const p of MULTI_CHAR_PUNCTS) {
      if (code.startsWith(p, i)) {
        tokens.push({ kind: "punct", value: p, line, start: i, end: i + p.length });
        i += p.length;
        matchedMulti = true;
        break;
      }
    }
    if (matchedMulti) continue;

    // Single-character punctuation
    if (SINGLE_CHAR_PUNCTS.has(ch)) {
      tokens.push({ kind: "punct", value: ch, line, start: i, end: i + 1 });
      i++;
      continue;
    }

    throw new Error(`Rust parse error in ${relPath}:${line}: unexpected character "${ch}"`);
  }

  if (delimStack.length > 0) {
    const unclosed = delimStack[delimStack.length - 1];
    throw new Error(
      `Rust parse error in ${relPath}:${unclosed?.line ?? line}: unclosed delimiter "${unclosed?.ch ?? ""}"`,
    );
  }

  return tokens;
}

function findMatchingDelim(tokens: readonly Token[], openIdx: number): number {
  const open = tokens[openIdx]?.value;
  if (!open) return -1;
  const close = OPEN_TO_CLOSE[open];
  if (!close) return -1;
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i++) {
    const t = tokens[i];
    if (t?.kind !== "delim") continue;
    if (t.value === open) depth++;
    else if (t.value === close) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findMatchingOpenDelim(tokens: readonly Token[], closeIdx: number): number {
  const close = tokens[closeIdx]?.value;
  const open = close === ")" ? "(" : close === "]" ? "[" : close === "}" ? "{" : undefined;
  if (!open || !close) return -1;
  let depth = 0;
  for (let i = closeIdx; i >= 0; i--) {
    const t = tokens[i];
    if (t?.kind !== "delim") continue;
    if (t.value === close) depth++;
    else if (t.value === open) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * True ONLY when a `>` (or `>>`) token provably closes a balanced generic `<...>` parameter list
 * or qualified `<T as Trait>` bracket, with no whitespace/comparison ambiguity.
 *
 * Used to decide whether `>::ident` is a path continuation (e.g. `Vec::<u8>::new()` or
 * `<Foo as Bar>::baz()`) or a comparison followed by a leading absolute crate root
 * (e.g. `2 > ::colored::control::set_override(false)`). When in doubt, returns false so the
 * caller validates the identifier after `::` against the strict crate-root allowlist.
 */
function isGenericOrQualifiedClose(tokens: readonly Token[], closeIdx: number): boolean {
  const closeTok = tokens[closeIdx];
  if (closeTok?.kind !== "punct" || (closeTok.value !== ">" && closeTok.value !== ">>")) {
    return false;
  }
  let depth = closeTok.value === ">>" ? 2 : 1;
  let openIdx = -1;
  for (let j = closeIdx - 1; j >= 0; j--) {
    const t = tokens[j];
    if (!t) return false;
    if (t.kind === "punct") {
      if (t.value === ">") {
        depth++;
        continue;
      }
      if (t.value === ">>") {
        depth += 2;
        continue;
      }
      if (t.value === "<") {
        depth--;
        if (depth === 0) {
          openIdx = j;
          break;
        }
        continue;
      }
      if (
        t.value === ";" ||
        t.value === "=>" ||
        t.value === "==" ||
        t.value === "!=" ||
        t.value === "<=" ||
        t.value === ">=" ||
        t.value === "&&" ||
        t.value === "||" ||
        t.value === "="
      ) {
        return false;
      }
      continue;
    }
    if (t.kind === "delim") {
      if (t.value === ")" || t.value === "]" || t.value === "}") {
        const openDelim = findMatchingOpenDelim(tokens, j);
        if (openDelim === -1) return false;
        j = openDelim;
        continue;
      }
      // Reached an opening delimiter without seeing its close: we crossed out of the angle list.
      return false;
    }
  }
  if (openIdx === -1) return false;
  const openTok = tokens[openIdx];
  const firstInside = tokens[openIdx + 1];
  const beforeClose = tokens[closeIdx - 1];
  if (!openTok || !firstInside || !beforeClose) return false;
  if (openIdx + 1 >= closeIdx) return false;
  // No whitespace directly inside the generic brackets (`<T>`), and none before the closing `>`.
  if (openTok.end !== firstInside.start) return false;
  if (beforeClose.end !== closeTok.start) return false;

  // A space between an identifier/type/angle-close and `<` is ambiguous with comparison (`a < b`).
  const beforeOpen = tokens[openIdx - 1];
  if (
    beforeOpen &&
    (beforeOpen.kind === "ident" ||
      beforeOpen.kind === "number" ||
      beforeOpen.kind === "string" ||
      beforeOpen.kind === "char" ||
      beforeOpen.kind === "lifetime" ||
      beforeOpen.kind === "delim" ||
      (beforeOpen.kind === "punct" && (beforeOpen.value === ">" || beforeOpen.value === ">>")))
  ) {
    if (
      beforeOpen.kind === "number" ||
      beforeOpen.kind === "string" ||
      beforeOpen.kind === "char"
    ) {
      return false;
    }
    if (beforeOpen.end !== openTok.start) return false;
  }

  return true;
}

function serializeTokens(tokens: readonly Token[], start = 0, end = tokens.length): string {
  const parts: string[] = [];
  for (let i = start; i < end; i++) {
    const t = tokens[i];
    if (!t) continue;
    parts.push(`${t.kind}:${t.value}`);
  }
  return parts.join("\x1f");
}

function parseRustStringValue(raw: string): string | undefined {
  // Normal string "..."
  if (raw.startsWith('"') && raw.endsWith('"')) {
    try {
      const parsed: unknown = JSON.parse(raw);
      return typeof parsed === "string" ? parsed : undefined;
    } catch {
      return raw.slice(1, -1);
    }
  }
  // Raw string r"..." or r#"..."#
  if (raw.startsWith("r")) {
    let i = 1;
    while (i < raw.length && raw[i] === "#") i++;
    if (raw[i] === '"') {
      const hashes = i - 1;
      return raw.slice(i + 1, raw.length - 1 - hashes);
    }
  }
  return undefined;
}

/**
 * Validates basic Rust token structure inside a parsed file so obvious syntax errors
 * (e.g. `let x = ;`, `fn () {}`, empty `fn` without params, stray tokens) throw and fail open.
 */
function validateTokenStructure(relPath: string, tokens: readonly Token[]): void {
  for (let i = 0; i < tokens.length; i++) {
    const cur = tokens[i];
    const next = tokens[i + 1];
    if (!cur) continue;
    // Skip macro_rules! definition token trees (which legitimately contain metavariables like `fn $name`).
    if (
      cur.kind === "ident" &&
      cur.value === "macro_rules" &&
      next?.kind === "punct" &&
      next.value === "!" &&
      tokens[i + 2]?.kind === "ident" &&
      tokens[i + 3]?.kind === "delim" &&
      (tokens[i + 3]?.value === "{" || tokens[i + 3]?.value === "(" || tokens[i + 3]?.value === "[")
    ) {
      const close = findMatchingDelim(tokens, i + 3);
      if (close !== -1) {
        i = close;
        continue;
      }
    }
    if (cur.kind === "punct" && cur.value === "=" && next?.kind === "punct" && next.value === ";") {
      throw new Error(`Rust parse error in ${relPath}:${cur.line}: missing expression after "="`);
    }
    if (cur.kind === "ident" && cur.value === "fn") {
      // Allow function pointer types: `fn(...)` or `fn<...>(...)`, and macro metavariables: `fn $name(...)`
      if (next?.kind === "delim" && next.value === "(") continue;
      if (next?.kind === "punct" && next.value === "$") continue;
      if (next?.kind === "ident") {
        // Must have `(` after optional generics `<...>`
        let j = i + 2;
        if (tokens[j]?.kind === "punct" && tokens[j]?.value === "<") {
          let angleDepth = 0;
          while (j < tokens.length) {
            const tj = tokens[j];
            if (tj?.kind === "punct" && tj.value === "<") angleDepth++;
            else if (tj?.kind === "punct" && tj.value === ">") {
              angleDepth--;
              if (angleDepth === 0) {
                j++;
                break;
              }
            } else if (tj?.kind === "punct" && tj.value === ">>") {
              angleDepth -= 2;
              if (angleDepth <= 0) {
                j++;
                break;
              }
            }
            j++;
          }
        }
        if (tokens[j]?.kind !== "delim" || tokens[j]?.value !== "(") {
          throw new Error(
            `Rust parse error in ${relPath}:${cur.line}: expected "(" after fn ${next.value}`,
          );
        }
      } else {
        throw new Error(
          `Rust parse error in ${relPath}:${cur.line}: expected function name or "("`,
        );
      }
    }
  }
}

interface ParsedItemContext {
  moduleSkeleton: string[];
  fnBuckets: Map<string, string[]>;
  prefix: string;
}

function addFnHash(ctx: ParsedItemContext, name: string, hash: string): void {
  const arr = ctx.fnBuckets.get(name);
  if (arr) arr.push(hash);
  else ctx.fnBuckets.set(name, [hash]);
}

function skipModifiers(tokens: readonly Token[], start: number, end: number): number {
  let i = start;
  while (i < end) {
    const t = tokens[i];
    if (!t) break;
    if (t.kind === "ident" && t.value === "pub") {
      i++;
      if (i < end && tokens[i]?.kind === "delim" && tokens[i]?.value === "(") {
        const close = findMatchingDelim(tokens, i);
        if (close === -1 || close >= end) break;
        i = close + 1;
      }
      continue;
    }
    if (
      t.kind === "ident" &&
      (t.value === "default" || t.value === "const" || t.value === "async" || t.value === "unsafe")
    ) {
      // Distinguish `const fn` from `const X: ...`
      if (t.value === "const") {
        const next = tokens[i + 1];
        if (
          next?.kind === "ident" &&
          (next.value === "fn" || next.value === "unsafe" || next.value === "extern")
        ) {
          i++;
          continue;
        }
        break;
      }
      i++;
      continue;
    }
    if (t.kind === "ident" && t.value === "extern") {
      i++;
      if (i < end && tokens[i]?.kind === "string") i++;
      continue;
    }
    break;
  }
  return i;
}

function extractImplTargetName(tokens: readonly Token[], start: number, braceIdx: number): string {
  // Look for `for Type` in trait impls, otherwise the type right after `impl[<...>]`
  let forIdx = -1;
  let depth = 0;
  for (let i = start; i < braceIdx; i++) {
    const t = tokens[i];
    if (!t) continue;
    if (t.kind === "delim" && (t.value === "(" || t.value === "[")) depth++;
    else if (t.kind === "delim" && (t.value === ")" || t.value === "]")) depth--;
    else if (depth === 0 && t.kind === "ident" && t.value === "for") {
      forIdx = i;
      break;
    }
  }
  const searchStart = forIdx !== -1 ? forIdx + 1 : start + 1;
  // Skip generics after `impl`
  let i = searchStart;
  if (forIdx === -1 && tokens[i]?.kind === "punct" && tokens[i]?.value === "<") {
    let angle = 0;
    while (i < braceIdx) {
      const t = tokens[i];
      if (t?.kind === "punct" && t.value === "<") angle++;
      else if (t?.kind === "punct" && t.value === ">") {
        angle--;
        if (angle === 0) {
          i++;
          break;
        }
      }
      i++;
    }
  }
  // Collect first identifier segment of target type
  for (; i < braceIdx; i++) {
    const t = tokens[i];
    if (t?.kind === "ident" && t.value !== "where" && t.value !== "dyn") {
      return t.value;
    }
  }
  return "impl";
}

function findItemEnd(tokens: readonly Token[], start: number, end: number): number {
  let i = start;
  while (i < end) {
    const t = tokens[i];
    if (!t) break;
    if (t.kind === "delim" && (t.value === "(" || t.value === "[" || t.value === "{")) {
      const close = findMatchingDelim(tokens, i);
      if (close === -1 || close >= end) return end;
      if (t.value === "{") {
        // Items ending in `{ ... }` generally finish at `}` (except `const X = { ... };`)
        // Check if next token is `;`
        if (tokens[close + 1]?.kind === "punct" && tokens[close + 1]?.value === ";") {
          return close + 2;
        }
        return close + 1;
      }
      i = close + 1;
      continue;
    }
    if (t.kind === "punct" && t.value === ";") {
      return i + 1;
    }
    i++;
  }
  return end;
}

function parseItemBlock(
  relPath: string,
  tokens: readonly Token[],
  start: number,
  end: number,
  ctx: ParsedItemContext,
): void {
  let i = start;
  while (i < end) {
    const itemStart = i;

    // Collect leading doc comments and outer attributes `#[...]` or inner `#![...]`
    while (i < end) {
      const t = tokens[i];
      if (!t) break;
      if (t.kind === "doc") {
        i++;
        continue;
      }
      if (t.kind === "punct" && t.value === "#") {
        const next = tokens[i + 1];
        if (next?.kind === "punct" && next.value === "!" && tokens[i + 2]?.value === "[") {
          const close = findMatchingDelim(tokens, i + 2);
          if (close === -1 || close >= end) {
            throw new Error(`Rust parse error in ${relPath}:${t.line}: malformed inner attribute`);
          }
          // Inner attribute belongs directly to the enclosing module skeleton
          ctx.moduleSkeleton.push(serializeTokens(tokens, itemStart, close + 1));
          i = close + 1;
          break;
        }
        if (next?.kind === "delim" && next.value === "[") {
          const close = findMatchingDelim(tokens, i + 1);
          if (close === -1 || close >= end) {
            throw new Error(`Rust parse error in ${relPath}:${t.line}: malformed outer attribute`);
          }
          i = close + 1;
          continue;
        }
      }
      break;
    }

    // If we just consumed an inner attribute above, continue loop
    if (
      i > itemStart &&
      tokens[i - 1]?.value === "]" &&
      tokens[itemStart]?.value === "#" &&
      tokens[itemStart + 1]?.value === "!"
    ) {
      continue;
    }
    if (i >= end) {
      // Trailing doc comments or attributes at end of block
      if (i > itemStart) {
        ctx.moduleSkeleton.push(serializeTokens(tokens, itemStart, i));
      }
      break;
    }

    const kwIdx = skipModifiers(tokens, i, end);
    const kw = tokens[kwIdx];

    // Function item: `[attrs/docs] [mods] fn name ... { body }` or `;`
    if (kw?.kind === "ident" && kw.value === "fn") {
      const nameTok = tokens[kwIdx + 1];
      if (nameTok?.kind !== "ident") {
        throw new Error(`Rust parse error in ${relPath}:${kw.line}: expected function identifier`);
      }
      const fnName = nameTok.value;
      // Find `{` (body) or `;` (trait method declaration without default body)
      let cursor = kwIdx + 2;
      let bodyOpen = -1;
      let semiIdx = -1;
      while (cursor < end) {
        const t = tokens[cursor];
        if (!t) break;
        if (t.kind === "delim" && (t.value === "(" || t.value === "[")) {
          const close = findMatchingDelim(tokens, cursor);
          if (close === -1 || close >= end) {
            throw new Error(`Rust parse error in ${relPath}:${t.line}: unclosed fn signature`);
          }
          cursor = close + 1;
          continue;
        }
        if (t.kind === "delim" && t.value === "{") {
          bodyOpen = cursor;
          break;
        }
        if (t.kind === "punct" && t.value === ";") {
          semiIdx = cursor;
          break;
        }
        cursor++;
      }

      if (bodyOpen !== -1) {
        const bodyClose = findMatchingDelim(tokens, bodyOpen);
        if (bodyClose === -1 || bodyClose >= end) {
          throw new Error(`Rust parse error in ${relPath}:${kw.line}: unclosed fn body`);
        }
        // `const fn` can be evaluated purely at compile time with zero runtime coverage counters,
        // so include its full body in the module skeleton as well as functions.
        let isConstFn = false;
        for (let q = itemStart; q < kwIdx; q++) {
          const qt = tokens[q];
          if (qt?.kind === "ident" && qt.value === "const") {
            isConstFn = true;
            break;
          }
        }
        if (isConstFn) {
          ctx.moduleSkeleton.push(`const_fn:${serializeTokens(tokens, itemStart, bodyClose + 1)}`);
        } else {
          // Signature + attributes + doc comments go into module skeleton
          ctx.moduleSkeleton.push(`fn_sig:${serializeTokens(tokens, itemStart, bodyOpen)}`);
        }
        // Full function (including attributes, doc comments, signature, and body) goes into functions
        const fnHash = sha16(serializeTokens(tokens, itemStart, bodyClose + 1));
        addFnHash(ctx, fnName, fnHash);
        if (ctx.prefix) {
          addFnHash(ctx, `${ctx.prefix}::${fnName}`, fnHash);
        }
        i = bodyClose + 1;
        continue;
      }
      if (semiIdx !== -1) {
        ctx.moduleSkeleton.push(serializeTokens(tokens, itemStart, semiIdx + 1));
        i = semiIdx + 1;
        continue;
      }
      throw new Error(
        `Rust parse error in ${relPath}:${kw.line}: expected "{" or ";" after fn ${fnName}`,
      );
    }

    // Inline module: `[attrs/docs] [pub] mod name { ... }`
    if (kw?.kind === "ident" && kw.value === "mod") {
      const modName = tokens[kwIdx + 1];
      const next = tokens[kwIdx + 2];
      if (modName?.kind === "ident" && next?.kind === "delim" && next.value === "{") {
        const close = findMatchingDelim(tokens, kwIdx + 2);
        if (close === -1 || close >= end) {
          throw new Error(`Rust parse error in ${relPath}:${kw.line}: unclosed mod block`);
        }
        ctx.moduleSkeleton.push(`mod_open:${serializeTokens(tokens, itemStart, kwIdx + 2)}`);
        const nextPrefix = ctx.prefix ? `${ctx.prefix}::${modName.value}` : modName.value;
        parseItemBlock(relPath, tokens, kwIdx + 3, close, {
          moduleSkeleton: ctx.moduleSkeleton,
          fnBuckets: ctx.fnBuckets,
          prefix: nextPrefix,
        });
        ctx.moduleSkeleton.push(`mod_close:${modName.value}`);
        i = close + 1;
        continue;
      }
    }

    // Impl block: `[attrs/docs] [unsafe] impl ... { ... }`
    if (kw?.kind === "ident" && kw.value === "impl") {
      let cursor = kwIdx + 1;
      let braceOpen = -1;
      while (cursor < end) {
        const t = tokens[cursor];
        if (!t) break;
        if (t.kind === "delim" && (t.value === "(" || t.value === "[")) {
          const close = findMatchingDelim(tokens, cursor);
          if (close === -1 || close >= end) break;
          cursor = close + 1;
          continue;
        }
        if (t.kind === "delim" && t.value === "{") {
          braceOpen = cursor;
          break;
        }
        cursor++;
      }
      if (braceOpen !== -1) {
        const close = findMatchingDelim(tokens, braceOpen);
        if (close === -1 || close >= end) {
          throw new Error(`Rust parse error in ${relPath}:${kw.line}: unclosed impl block`);
        }
        const targetName = extractImplTargetName(tokens, kwIdx, braceOpen);
        ctx.moduleSkeleton.push(`impl_open:${serializeTokens(tokens, itemStart, braceOpen)}`);
        const nextPrefix = ctx.prefix ? `${ctx.prefix}::${targetName}` : targetName;
        parseItemBlock(relPath, tokens, braceOpen + 1, close, {
          moduleSkeleton: ctx.moduleSkeleton,
          fnBuckets: ctx.fnBuckets,
          prefix: nextPrefix,
        });
        ctx.moduleSkeleton.push(`impl_close:${targetName}`);
        i = close + 1;
        continue;
      }
    }

    // All other items (`const`, `static`, `struct`, `enum`, `trait`, `type`, `use`,
    // `macro_rules!`, macro invocations, `mod foo;`, etc.) go directly into module skeleton.
    const itemEnd = findItemEnd(tokens, kwIdx, end);
    ctx.moduleSkeleton.push(serializeTokens(tokens, itemStart, itemEnd));
    i = itemEnd > itemStart ? itemEnd : i + 1;
  }
}

/**
 * Extract static compile-time and runtime IO signals from a Rust source file:
 * - `include_str!("...")` / `include_bytes!("...")` asset paths
 * - `env!("...")` / `option_env!("...")` / `env::var("...")` / `env::var_os("...")` env keys
 * - Dynamic env reads (`env::vars()`, `env::vars_os()`, non-literal `env::var(x)`)
 */
export function extractRustStaticSignals(relPath: string, code: string): RustStaticSignals {
  const tokens = tokenizeRust(relPath, code);
  const includePaths = new Set<string>();
  const envKeys = new Set<string>();
  let hasDynamicEnv = false;
  let hasDynamicInclude = false;

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t?.kind !== "ident") continue;

    // include_str!(...) / include_bytes!(...)
    if (
      (t.value === "include_str" || t.value === "include_bytes") &&
      tokens[i + 1]?.kind === "punct" &&
      tokens[i + 1]?.value === "!" &&
      tokens[i + 2]?.kind === "delim"
    ) {
      const close = findMatchingDelim(tokens, i + 2);
      if (close !== -1) {
        const innerCount = close - (i + 3);
        const arg = tokens[i + 3];
        if (innerCount === 1 && arg?.kind === "string") {
          const val = parseRustStringValue(arg.value);
          if (val) includePaths.add(val);
          else hasDynamicInclude = true;
        } else {
          hasDynamicInclude = true;
        }
      }
      continue;
    }

    // env!("KEY") / option_env!("KEY")
    if (
      (t.value === "env" || t.value === "option_env") &&
      tokens[i + 1]?.kind === "punct" &&
      tokens[i + 1]?.value === "!" &&
      tokens[i + 2]?.kind === "delim"
    ) {
      const close = findMatchingDelim(tokens, i + 2);
      if (close !== -1) {
        const arg = tokens[i + 3];
        if (arg?.kind === "string") {
          const val = parseRustStringValue(arg.value);
          if (val) envKeys.add(val);
          else hasDynamicEnv = true;
        } else {
          hasDynamicEnv = true;
        }
      }
      continue;
    }

    // env::var("KEY") / env::var_os("KEY") / env::vars() / env::vars_os()
    if (t.value === "var" || t.value === "var_os") {
      const prev = tokens[i - 1];
      const next = tokens[i + 1];
      if (next?.kind === "delim" && next.value === "(") {
        const isEnvQualified =
          prev?.kind === "punct" &&
          prev.value === "::" &&
          tokens[i - 2]?.kind === "ident" &&
          tokens[i - 2]?.value === "env";
        // Also catch `use std::env::var; var("KEY")` conservatively if string literal follows
        if (isEnvQualified) {
          const close = findMatchingDelim(tokens, i + 1);
          if (close !== -1) {
            const innerCount = close - (i + 2);
            const arg = tokens[i + 2];
            if (innerCount === 1 && arg?.kind === "string") {
              const val = parseRustStringValue(arg.value);
              if (val) envKeys.add(val);
              else hasDynamicEnv = true;
            } else {
              hasDynamicEnv = true;
            }
          }
        }
      }
      continue;
    }

    if (
      (t.value === "vars" || t.value === "vars_os") &&
      tokens[i - 1]?.kind === "punct" &&
      tokens[i - 1]?.value === "::" &&
      tokens[i - 2]?.kind === "ident" &&
      tokens[i - 2]?.value === "env" &&
      tokens[i + 1]?.kind === "delim" &&
      tokens[i + 1]?.value === "("
    ) {
      hasDynamicEnv = true;
    }
  }

  return {
    includePaths: [...includePaths].sort(),
    envKeys: [...envKeys].sort(),
    hasDynamicEnv,
    hasDynamicInclude,
  };
}

const RUST_STATEFUL_IDENTS = new Set([
  "static",
  "unsafe",
  "thread_local",
  "extern",
  "OnceLock",
  "OnceCell",
  "LazyLock",
  "Lazy",
  "Mutex",
  "RwLock",
  "RefCell",
  "Cell",
  "UnsafeCell",
  "ManuallyDrop",
  "MaybeUninit",
  "LocalKey",
  "Command",
  "File",
  "SystemTime",
  "Instant",
  "ThreadId",
  "include_str",
  "include_bytes",
  "option_env",
  "lazy_static",
  "once_cell",
  "parking_lot",
  "dashmap",
  "crossbeam",
  "rayon",
  "tokio",
  "async_std",
  "rand",
  "tempfile",
  "log",
  "tracing",
  "env_logger",
  "atomic",
]);

const RUST_STATEFUL_MODULES = new Set([
  "fs",
  "env",
  "net",
  "process",
  "io",
  "sync",
  "thread",
  "time",
  "ffi",
  "os",
  "path",
  "cell",
  "rc",
  "ptr",
  "atomic",
  "panic",
  "intrinsics",
  "arch",
  "rand",
  "log",
  "tracing",
]);

const ALWAYS_ALLOWED_RUST_PATH_ROOTS = new Set(["crate", "self", "super", "Self"]);

const PURE_RUST_PRELUDE_TYPES = new Set([
  "Option",
  "Result",
  "Vec",
  "String",
  "Box",
  "BTreeMap",
  "BTreeSet",
  "HashMap",
  "HashSet",
  "u8",
  "u16",
  "u32",
  "u64",
  "u128",
  "usize",
  "i8",
  "i16",
  "i32",
  "i64",
  "i128",
  "isize",
  "f32",
  "f64",
  "char",
  "str",
  "bool",
]);

const PURE_RUST_STD_SUBMODULES = new Set([
  "cmp",
  "collections",
  "convert",
  "default",
  "fmt",
  "hash",
  "iter",
  "marker",
  "mem",
  "num",
  "ops",
  "option",
  "primitive",
  "result",
  "slice",
  "str",
  "string",
  "vec",
]);

const RUST_STD_CRATE_ROOTS = new Set(["core", "alloc", "std"]);

export interface RustAstHasherOptions {
  repoRoot?: string | undefined;
  workspaceCrateNames?: ReadonlySet<string> | undefined;
}

function normalizeRustCrateIdent(name: string): string {
  return name.trim().replaceAll("-", "_");
}

function stripTomlComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i] ?? "";
    if (inDouble) {
      if (ch === "\\" && i + 1 < line.length) {
        i++;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === "#") return line.slice(0, i);
  }
  return line;
}

function extractTomlStringArray(rawValue: string): string[] {
  const out: string[] = [];
  const re = /"((?:[^"\\]|\\.)*)"|'([^']*)'/g;
  for (const m of rawValue.matchAll(re)) {
    const val = m[1] ?? m[2];
    if (val !== undefined) out.push(val);
  }
  return out;
}

function parseCargoTomlSections(content: string): {
  packageName?: string | undefined;
  libName?: string | undefined;
  isProcMacro: boolean;
  hasWorkspace: boolean;
  members: string[];
  exclude: string[];
} {
  let section = "";
  let packageName: string | undefined;
  let libName: string | undefined;
  let isProcMacro = false;
  let hasWorkspace = false;
  const members: string[] = [];
  const exclude: string[] = [];

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const cleaned = stripTomlComment(lines[i] ?? "").trim();
    if (!cleaned) continue;
    const secMatch = /^\[([^\]]+)\]$/.exec(cleaned);
    if (secMatch?.[1]) {
      section = secMatch[1].trim();
      if (section === "workspace") hasWorkspace = true;
      continue;
    }
    const kvMatch = /^([A-Za-z0-9_-]+)\s*=\s*(.*)$/.exec(cleaned);
    if (!kvMatch?.[1]) continue;
    const key = kvMatch[1];
    let val = kvMatch[2]?.trim() ?? "";

    if (val.startsWith("[") && !val.includes("]")) {
      while (i + 1 < lines.length && !val.includes("]")) {
        i++;
        val += ` ${stripTomlComment(lines[i] ?? "").trim()}`;
      }
    }

    if (section === "package" && key === "name") {
      const strs = extractTomlStringArray(val);
      if (strs[0]) packageName = strs[0];
    } else if (section === "lib" && key === "name") {
      const strs = extractTomlStringArray(val);
      if (strs[0]) libName = strs[0];
    } else if (section === "lib" && (key === "proc-macro" || key === "proc_macro")) {
      if (val === "true") isProcMacro = true;
    } else if (section === "workspace" && key === "members") {
      members.push(...extractTomlStringArray(val));
    } else if (section === "workspace" && key === "exclude") {
      exclude.push(...extractTomlStringArray(val));
    }
  }

  return { packageName, libName, isProcMacro, hasWorkspace, members, exclude };
}

function matchGlobSegment(pattern: string, name: string): boolean {
  if (pattern === "*") return true;
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replaceAll("*", ".*")
    .replaceAll("?", ".");
  return new RegExp(`^${escaped}$`).test(name);
}

function expandWorkspaceMemberPattern(rootDir: string, pattern: string): string[] {
  const norm = pattern.replaceAll("\\", "/").replace(/\/+$/, "");
  if (!norm || norm === ".") return [rootDir];
  const segments = norm.split("/").filter(Boolean);
  let frontier = [rootDir];
  for (const seg of segments) {
    const next: string[] = [];
    const hasWildcard = seg.includes("*") || seg.includes("?");
    for (const dir of frontier) {
      if (!hasWildcard) {
        const candidate = NodePath.join(dir, seg);
        if (NodeFS.existsSync(candidate) && NodeFS.statSync(candidate).isDirectory()) {
          next.push(candidate);
        }
        continue;
      }
      let entries: NodeFS.Dirent[];
      try {
        entries = NodeFS.readdirSync(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const ent of entries) {
        if (!ent.isDirectory() || ent.name === "target" || ent.name === ".git") continue;
        if (matchGlobSegment(seg, ent.name)) {
          next.push(NodePath.join(dir, ent.name));
        }
      }
    }
    frontier = next;
    if (frontier.length === 0) break;
  }
  return frontier;
}

/**
 * Resolve workspace-local crate identifiers (package & `[lib]` names normalized with `-` -> `_`)
 * from the enclosing `Cargo.toml` workspace members without spawning `cargo`.
 * External `[dependencies]` / `[dev-dependencies]` are NEVER included.
 */
export function discoverWorkspaceRustCrateNames(repoRoot: string): Set<string> {
  const out = new Set<string>();
  let cur = NodePath.resolve(repoRoot);
  let cargoRootDir: string | undefined;

  while (true) {
    const candidate = NodePath.join(cur, "Cargo.toml");
    if (NodeFS.existsSync(candidate) && NodeFS.statSync(candidate).isFile()) {
      if (!cargoRootDir) cargoRootDir = cur;
      try {
        const parsed = parseCargoTomlSections(NodeFS.readFileSync(candidate, "utf-8"));
        if (parsed.hasWorkspace) {
          cargoRootDir = cur;
          break;
        }
      } catch {
        // ignore unreadable manifest
      }
    }
    if (NodeFS.existsSync(NodePath.join(cur, ".git"))) break;
    const parent = NodePath.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }

  if (!cargoRootDir) return out;

  const absorbManifest = (
    dirAbs: string,
  ): ReturnType<typeof parseCargoTomlSections> | undefined => {
    const manifestPath = NodePath.join(dirAbs, "Cargo.toml");
    if (!NodeFS.existsSync(manifestPath)) return undefined;
    try {
      const parsed = parseCargoTomlSections(NodeFS.readFileSync(manifestPath, "utf-8"));
      if (!parsed.isProcMacro) {
        if (parsed.packageName) out.add(normalizeRustCrateIdent(parsed.packageName));
        if (parsed.libName) out.add(normalizeRustCrateIdent(parsed.libName));
      }
      return parsed;
    } catch {
      return undefined;
    }
  };

  const rootParsed = absorbManifest(cargoRootDir);
  if (!rootParsed?.hasWorkspace) return out;

  const excludedDirs = new Set<string>();
  for (const ex of rootParsed.exclude) {
    for (const d of expandWorkspaceMemberPattern(cargoRootDir, ex)) {
      excludedDirs.add(NodePath.resolve(d));
    }
  }
  for (const mem of rootParsed.members) {
    for (const d of expandWorkspaceMemberPattern(cargoRootDir, mem)) {
      const resolved = NodePath.resolve(d);
      if (!excludedDirs.has(resolved)) {
        absorbManifest(resolved);
      }
    }
  }
  return out;
}

function collectGenericParamNames(
  tokens: readonly Token[],
  openAngleIdx: number,
  out: Set<string>,
): void {
  if (tokens[openAngleIdx]?.kind !== "punct" || tokens[openAngleIdx]?.value !== "<") return;
  let depth = 0;
  let expectParam = true;
  for (let i = openAngleIdx; i < tokens.length; i++) {
    const t = tokens[i];
    if (!t) break;
    if (t.kind === "punct" && t.value === "<") {
      depth++;
      if (depth === 1) expectParam = true;
      continue;
    }
    if (t.kind === "punct" && t.value === ">") {
      depth--;
      if (depth <= 0) return;
      continue;
    }
    if (t.kind === "punct" && t.value === ">>") {
      depth -= 2;
      if (depth <= 0) return;
      continue;
    }
    if (t.kind === "delim" && (t.value === "(" || t.value === "[" || t.value === "{")) {
      const close = findMatchingDelim(tokens, i);
      if (close === -1) return;
      i = close;
      continue;
    }
    if (depth !== 1) continue;
    if (t.kind === "punct" && t.value === ",") {
      expectParam = true;
      continue;
    }
    if (!expectParam) continue;
    if (t.kind === "lifetime") {
      expectParam = false;
      continue;
    }
    if (t.kind === "ident" && t.value === "const") {
      continue;
    }
    if (t.kind === "ident") {
      const next = tokens[i + 1];
      if (
        next?.kind === "punct" &&
        (next.value === "," ||
          next.value === ">" ||
          next.value === ">>" ||
          next.value === ":" ||
          next.value === "=")
      ) {
        out.add(t.value);
      }
      expectParam = false;
    } else {
      expectParam = false;
    }
  }
}

function collectLocalRustDeclaredNames(tokens: readonly Token[]): Set<string> {
  const out = new Set<string>();
  const DECL_KEYWORDS = new Set(["mod", "struct", "enum", "union", "trait", "type"]);

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t?.kind !== "ident") continue;
    const prev = tokens[i - 1];
    if (prev?.kind === "punct" && (prev.value === "::" || prev.value === ".")) continue;

    if (DECL_KEYWORDS.has(t.value)) {
      const nameTok = tokens[i + 1];
      if (nameTok?.kind === "ident") {
        out.add(nameTok.value);
        if (tokens[i + 2]?.kind === "punct" && tokens[i + 2]?.value === "<") {
          collectGenericParamNames(tokens, i + 2, out);
        }
      }
      continue;
    }
    if (t.value === "fn") {
      const nameTok = tokens[i + 1];
      if (
        nameTok?.kind === "ident" &&
        tokens[i + 2]?.kind === "punct" &&
        tokens[i + 2]?.value === "<"
      ) {
        collectGenericParamNames(tokens, i + 2, out);
      }
      continue;
    }
    if (t.value === "impl") {
      if (tokens[i + 1]?.kind === "punct" && tokens[i + 1]?.value === "<") {
        collectGenericParamNames(tokens, i + 1, out);
      }
    }
  }
  return out;
}

function isRustUsePathAllowed(
  fullPath: readonly string[],
  isLeadingColonColon: boolean,
  localDeclaredNames: ReadonlySet<string>,
  workspaceCrateNames: ReadonlySet<string>,
): boolean {
  if (fullPath.length === 0) return false;
  for (const seg of fullPath) {
    if (
      RUST_STATEFUL_IDENTS.has(seg) ||
      seg.startsWith("Atomic") ||
      RUST_STATEFUL_MODULES.has(seg)
    ) {
      return false;
    }
  }
  const root = fullPath[0];
  if (!root) return false;
  if (RUST_STD_CRATE_ROOTS.has(root)) {
    const sub = fullPath[1];
    return sub !== undefined && PURE_RUST_STD_SUBMODULES.has(sub);
  }
  if (workspaceCrateNames.has(root)) return true;
  if (isLeadingColonColon) return false;
  if (ALWAYS_ALLOWED_RUST_PATH_ROOTS.has(root)) return true;
  if (localDeclaredNames.has(root)) return true;
  return false;
}

function validateUseTree(
  tokens: readonly Token[],
  start: number,
  end: number,
  prefix: readonly string[],
  isLeadingColonColon: boolean,
  localDeclaredNames: ReadonlySet<string>,
  workspaceCrateNames: ReadonlySet<string>,
  validatedUseBindings: Set<string>,
): boolean {
  let i = start;
  while (i < end) {
    if (tokens[i]?.kind === "punct" && tokens[i]?.value === ",") {
      i++;
      continue;
    }
    let branchLeading = isLeadingColonColon;
    if (prefix.length === 0 && tokens[i]?.kind === "punct" && tokens[i]?.value === "::") {
      branchLeading = true;
      i++;
    }
    if (i >= end) return false;

    // Brace group at start of branch (e.g. `use {a::b, c::d};` or `use std::{fmt, cmp::Ordering};`)
    if (tokens[i]?.kind === "delim" && tokens[i]?.value === "{") {
      const close = findMatchingDelim(tokens, i);
      if (close === -1 || close >= end) return false;
      if (
        !validateUseTree(
          tokens,
          i + 1,
          close,
          prefix,
          branchLeading,
          localDeclaredNames,
          workspaceCrateNames,
          validatedUseBindings,
        )
      ) {
        return false;
      }
      i = close + 1;
      if (i < end && tokens[i]?.kind === "punct" && tokens[i]?.value === ",") i++;
      continue;
    }

    // Wildcard `*`
    if (tokens[i]?.kind === "punct" && tokens[i]?.value === "*") {
      if (!isRustUsePathAllowed(prefix, branchLeading, localDeclaredNames, workspaceCrateNames)) {
        return false;
      }
      i++;
      if (i < end && tokens[i]?.kind === "punct" && tokens[i]?.value === ",") i++;
      continue;
    }

    const segs: string[] = [];
    while (i < end) {
      const cur = tokens[i];
      if (cur?.kind !== "ident") return false;
      segs.push(cur.value);
      i++;
      if (i < end && tokens[i]?.kind === "punct" && tokens[i]?.value === "::") {
        i++;
        if (i < end && tokens[i]?.kind === "delim" && tokens[i]?.value === "{") {
          const close = findMatchingDelim(tokens, i);
          if (close === -1 || close >= end) return false;
          if (
            !validateUseTree(
              tokens,
              i + 1,
              close,
              [...prefix, ...segs],
              branchLeading,
              localDeclaredNames,
              workspaceCrateNames,
              validatedUseBindings,
            )
          ) {
            return false;
          }
          i = close + 1;
          segs.length = 0;
          break;
        }
        if (i < end && tokens[i]?.kind === "punct" && tokens[i]?.value === "*") {
          if (
            !isRustUsePathAllowed(
              [...prefix, ...segs],
              branchLeading,
              localDeclaredNames,
              workspaceCrateNames,
            )
          ) {
            return false;
          }
          i++;
          segs.length = 0;
          break;
        }
        continue;
      }
      break;
    }

    if (segs.length > 0) {
      const fullPath = [...prefix, ...segs];
      let boundName = fullPath[fullPath.length - 1];
      if (boundName === "self") {
        boundName = fullPath.length >= 2 ? fullPath[fullPath.length - 2] : undefined;
      }
      if (i < end && tokens[i]?.kind === "ident" && tokens[i]?.value === "as") {
        const aliasTok = tokens[i + 1];
        if (aliasTok?.kind !== "ident") return false;
        boundName = aliasTok.value === "_" ? undefined : aliasTok.value;
        i += 2;
      }
      if (!isRustUsePathAllowed(fullPath, branchLeading, localDeclaredNames, workspaceCrateNames)) {
        return false;
      }
      if (boundName && !ALWAYS_ALLOWED_RUST_PATH_ROOTS.has(boundName)) {
        validatedUseBindings.add(boundName);
      }
    }

    if (i < end) {
      if (tokens[i]?.kind === "punct" && tokens[i]?.value === ",") {
        i++;
      } else {
        return false;
      }
    }
  }
  return true;
}

function isRustModuleStateless(
  tokens: readonly Token[],
  workspaceCrateNames: ReadonlySet<string> = new Set(),
): boolean {
  const localDeclaredNames = collectLocalRustDeclaredNames(tokens);
  const validatedUseBindings = new Set<string>();
  const useSpans: Array<{ start: number; end: number }> = [];

  // Pass 1: fail closed on stateful keywords/idents/macros and validate every `use ...;` statement.
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t?.kind !== "ident") continue;
    if (RUST_STATEFUL_IDENTS.has(t.value) || t.value.startsWith("Atomic")) return false;
    if (
      (t.value === "env" || t.value === "include") &&
      tokens[i + 1]?.kind === "punct" &&
      tokens[i + 1]?.value === "!"
    ) {
      return false;
    }

    const prev = tokens[i - 1];
    if (
      t.value === "use" &&
      !(prev?.kind === "punct" && (prev.value === "::" || prev.value === ".")) &&
      !(tokens[i + 1]?.kind === "punct" && tokens[i + 1]?.value === "<")
    ) {
      let semi = i + 1;
      while (semi < tokens.length) {
        const st = tokens[semi];
        if (!st) break;
        if (st.kind === "delim" && (st.value === "(" || st.value === "[" || st.value === "{")) {
          const close = findMatchingDelim(tokens, semi);
          if (close === -1) return false;
          semi = close + 1;
          continue;
        }
        if (st.kind === "punct" && st.value === ";") break;
        semi++;
      }
      if (semi >= tokens.length || tokens[semi]?.value !== ";") return false;
      if (
        !validateUseTree(
          tokens,
          i + 1,
          semi,
          [],
          false,
          localDeclaredNames,
          workspaceCrateNames,
          validatedUseBindings,
        )
      ) {
        return false;
      }
      useSpans.push({ start: i, end: semi });
      i = semi;
    }
  }

  // Pass 2: enforce strict `::` path-root allowlist on EVERY path outside validated `use` trees
  // (including function bodies, attributes, macros, and `::root::...` absolute paths).
  let spanIdx = 0;
  for (let i = 0; i < tokens.length; i++) {
    while (spanIdx < useSpans.length && (useSpans[spanIdx]?.end ?? -1) < i) {
      spanIdx++;
    }
    const activeSpan = useSpans[spanIdx];
    if (activeSpan && i >= activeSpan.start && i <= activeSpan.end) {
      i = activeSpan.end;
      continue;
    }

    const t = tokens[i];
    if (t?.kind !== "ident") continue;

    if (RUST_STATEFUL_MODULES.has(t.value)) {
      const prev = tokens[i - 1];
      const next = tokens[i + 1];
      if (
        (prev?.kind === "punct" && prev.value === "::") ||
        (next?.kind === "punct" && next.value === "::")
      ) {
        return false;
      }
    }

    // Check every `root::segment` (including leading `::root::segment`)
    if (tokens[i + 1]?.kind === "punct" && tokens[i + 1]?.value === "::") {
      const nextAfter = tokens[i + 2];
      // Skip turbofish `ident::<T>()` (not a module/crate path)
      if (nextAfter?.kind !== "ident") continue;

      const prev = tokens[i - 1];
      let isLeadingColonColon = false;
      if (prev?.kind === "punct" && prev.value === "::") {
        const beforeColon = tokens[i - 2];
        let isContinuation = false;
        if (beforeColon?.kind === "ident") {
          isContinuation = true;
        } else if (
          beforeColon?.kind === "punct" &&
          (beforeColon.value === ">" || beforeColon.value === ">>")
        ) {
          // `>::ident` is a continuation ONLY for a matched generic/qualified bracket with no
          // whitespace between `>` and `::`; otherwise it is a comparison before `::crate::...`.
          isContinuation =
            beforeColon.end === prev.start && isGenericOrQualifiedClose(tokens, i - 2);
        }
        // `)` and `]` NEVER precede a `::` path continuation in Rust: `)::` / `]::` always starts
        // an absolute crate root and must be validated against the allowlist below.
        if (isContinuation) continue;
        isLeadingColonColon = true;
      } else if (prev?.kind === "punct" && prev.value === ".") {
        continue;
      }

      const root = t.value;
      const second = nextAfter.value;

      if (RUST_STD_CRATE_ROOTS.has(root)) {
        if (!PURE_RUST_STD_SUBMODULES.has(second)) return false;
        continue;
      }
      if (workspaceCrateNames.has(root)) {
        continue;
      }
      if (isLeadingColonColon) {
        // Leading `::root::...` ALWAYS references a crate root, never a local or prelude type.
        return false;
      }
      if (
        ALWAYS_ALLOWED_RUST_PATH_ROOTS.has(root) ||
        PURE_RUST_PRELUDE_TYPES.has(root) ||
        localDeclaredNames.has(root) ||
        validatedUseBindings.has(root)
      ) {
        continue;
      }
      return false;
    }
  }
  return true;
}

/**
 * Zero-dependency Rust AST hasher implementing AstHasherPort.
 *
 * Strips regular comments (`//`, `/* ... * /`) while preserving doc comments (`///`, `//!`,
 * `/**`, `/*!`), attributes, `macro_rules!`, `const`/`static`, `impl` blocks, traits,
 * generics/lifetimes, and `unsafe` blocks. Throws on parse errors so the selector fails open.
 */
export class RustAstHasher implements AstHasherPort {
  private readonly repoRoot: string | undefined;
  private readonly explicitWorkspaceCrates: ReadonlySet<string> | undefined;
  private workspaceCratesCache: Set<string> | undefined;

  constructor(repoRootOrOpts?: string | RustAstHasherOptions) {
    if (typeof repoRootOrOpts === "string") {
      this.repoRoot = repoRootOrOpts;
    } else if (repoRootOrOpts) {
      this.repoRoot = repoRootOrOpts.repoRoot;
      if (repoRootOrOpts.workspaceCrateNames) {
        const normalized = new Set<string>();
        for (const name of repoRootOrOpts.workspaceCrateNames) {
          normalized.add(normalizeRustCrateIdent(name));
        }
        this.explicitWorkspaceCrates = normalized;
      }
    }
  }

  private getWorkspaceCrateNames(): ReadonlySet<string> {
    if (this.explicitWorkspaceCrates) return this.explicitWorkspaceCrates;
    if (!this.repoRoot) return new Set();
    if (!this.workspaceCratesCache) {
      this.workspaceCratesCache = discoverWorkspaceRustCrateNames(this.repoRoot);
    }
    return this.workspaceCratesCache;
  }

  canHash(relPath: string): boolean {
    return /\.rs$/i.test(relPath);
  }

  async hashSource(relPath: string, code: string): Promise<FileHashes> {
    const tokens = tokenizeRust(relPath, code);
    validateTokenStructure(relPath, tokens);

    const ctx: ParsedItemContext = {
      moduleSkeleton: [],
      fnBuckets: new Map(),
      prefix: "",
    };

    parseItemBlock(relPath, tokens, 0, tokens.length, ctx);

    const functions: Record<string, string> = {};
    for (const [name, hashes] of ctx.fnBuckets.entries()) {
      const first = hashes[0];
      if (first !== undefined) {
        functions[name] = hashes.length === 1 ? first : sha16(hashes.join("|"));
      }
    }

    return {
      module: sha16(ctx.moduleSkeleton.join("\x1e")),
      full: sha16(serializeTokens(tokens)),
      functions,
      stateless: isRustModuleStateless(tokens, this.getWorkspaceCrateNames()),
    };
  }

  /**
   * Decompose a Rust integration test file (`tests/*.rs`) into a shared `skeleton` (all imports,
   * helper functions, structs, constants, macros, and `#[test]` headers) plus per-test normalized
   * token `bodies` keyed by canonical test path (`test_foo` or `submod::test_foo`).
   */
  async hashTestFile(relPath: string, code: string): Promise<TestFileBodyHashes | undefined> {
    if (!this.canHash(relPath)) return undefined;
    const tokens = tokenizeRust(relPath, code);
    validateTokenStructure(relPath, tokens);
    if (!isRustModuleStateless(tokens, this.getWorkspaceCrateNames())) {
      return undefined;
    }

    const skeleton: string[] = [];
    const bodies: Record<string, string> = {};
    let duplicate = false;

    const hasTestAttribute = (startIdx: number, kwIdx: number): boolean => {
      for (let p = startIdx; p < kwIdx; p++) {
        const t = tokens[p];
        if (t?.kind === "punct" && t.value === "#" && tokens[p + 1]?.value === "[") {
          const close = findMatchingDelim(tokens, p + 1);
          if (close !== -1 && close <= kwIdx) {
            const inner = serializeTokens(tokens, p + 2, close);
            if (
              inner === "ident:test" ||
              inner.endsWith("punct:::\x1fident:test") ||
              inner.startsWith("ident:rstest")
            ) {
              return true;
            }
            p = close;
          }
        }
      }
      return false;
    };

    const walkTests = (start: number, end: number, prefix: string): void => {
      let i = start;
      while (i < end && !duplicate) {
        const itemStart = i;
        while (i < end) {
          const t = tokens[i];
          if (!t) break;
          if (t.kind === "doc") {
            i++;
            continue;
          }
          if (t.kind === "punct" && t.value === "#") {
            const next = tokens[i + 1];
            const bracketIdx = next?.kind === "punct" && next.value === "!" ? i + 2 : i + 1;
            if (tokens[bracketIdx]?.kind === "delim" && tokens[bracketIdx]?.value === "[") {
              const close = findMatchingDelim(tokens, bracketIdx);
              if (close === -1 || close >= end) {
                throw new Error(`Rust parse error in ${relPath}:${t.line}: unclosed attribute`);
              }
              i = close + 1;
              continue;
            }
          }
          break;
        }
        if (i >= end) {
          if (i > itemStart) skeleton.push(serializeTokens(tokens, itemStart, i));
          break;
        }

        let kwIdx = i;
        while (kwIdx < end) {
          const t = tokens[kwIdx];
          if (t?.kind !== "ident") break;
          if (t.value === "pub") {
            kwIdx++;
            if (tokens[kwIdx]?.kind === "delim" && tokens[kwIdx]?.value === "(") {
              const close = findMatchingDelim(tokens, kwIdx);
              if (close === -1 || close >= end) break;
              kwIdx = close + 1;
            }
            continue;
          }
          if (
            t.value === "default" ||
            t.value === "const" ||
            t.value === "async" ||
            t.value === "unsafe"
          ) {
            kwIdx++;
            continue;
          }
          if (t.value === "extern") {
            kwIdx++;
            if (tokens[kwIdx]?.kind === "string") kwIdx++;
            continue;
          }
          break;
        }

        const kw = tokens[kwIdx];
        if (kw?.kind === "ident" && kw.value === "fn" && hasTestAttribute(itemStart, kwIdx)) {
          const nameTok = tokens[kwIdx + 1];
          const fnName = nameTok?.kind === "ident" ? nameTok.value : "";
          let cursor = kwIdx + 2;
          let bodyOpen = -1;
          while (cursor < end) {
            const t = tokens[cursor];
            if (!t) break;
            if (t.kind === "delim" && (t.value === "(" || t.value === "[")) {
              const close = findMatchingDelim(tokens, cursor);
              if (close === -1 || close >= end) break;
              cursor = close + 1;
              continue;
            }
            if (t.kind === "delim" && t.value === "{") {
              bodyOpen = cursor;
              break;
            }
            if (t.kind === "punct" && t.value === ";") break;
            cursor++;
          }
          if (bodyOpen !== -1 && fnName) {
            const bodyClose = findMatchingDelim(tokens, bodyOpen);
            if (bodyClose === -1 || bodyClose >= end) {
              throw new Error(`Rust parse error in ${relPath}:${kw.line}: unclosed fn body`);
            }
            const qualName = prefix ? `${prefix}::${fnName}` : fnName;
            if (Object.hasOwn(bodies, qualName)) {
              duplicate = true;
              return;
            }
            skeleton.push(`test_fn_hdr:${serializeTokens(tokens, itemStart, bodyOpen)}`);
            bodies[qualName] = sha16(serializeTokens(tokens, itemStart, bodyClose + 1));
            i = bodyClose + 1;
            continue;
          }
        }

        if (kw?.kind === "ident" && kw.value === "mod") {
          const modName = tokens[kwIdx + 1];
          const next = tokens[kwIdx + 2];
          if (modName?.kind === "ident" && next?.kind === "delim" && next.value === "{") {
            const close = findMatchingDelim(tokens, kwIdx + 2);
            if (close === -1 || close >= end) {
              throw new Error(`Rust parse error in ${relPath}:${kw.line}: unclosed mod block`);
            }
            skeleton.push(`mod_open:${serializeTokens(tokens, itemStart, kwIdx + 2)}`);
            const nextPrefix = prefix ? `${prefix}::${modName.value}` : modName.value;
            walkTests(kwIdx + 3, close, nextPrefix);
            skeleton.push(`mod_close:${modName.value}`);
            i = close + 1;
            continue;
          }
        }

        const itemEnd = findItemEnd(tokens, kwIdx, end);
        skeleton.push(serializeTokens(tokens, itemStart, itemEnd));
        i = itemEnd > itemStart ? itemEnd : i + 1;
      }
    };

    walkTests(0, tokens.length, "");
    if (duplicate || Object.keys(bodies).length === 0) return undefined;
    return { skeleton: sha16(skeleton.join("\x1e")), bodies };
  }
}
