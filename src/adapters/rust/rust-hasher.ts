import * as NodeCrypto from "node:crypto";
import type { AstHasherPort, FileHashes, TestFileBodyHashes } from "../../domain/types.ts";

type TokenKind = "ident" | "string" | "char" | "number" | "lifetime" | "doc" | "punct" | "delim";

interface Token {
  kind: TokenKind;
  value: string;
  line: number;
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
        tokens.push({ kind: "doc", value: text, line });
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
        tokens.push({ kind: "doc", value: code.slice(start, i), line: startLine });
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
        tokens.push({ kind: "string", value: code.slice(start, i), line: startLine });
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
      tokens.push({ kind: "string", value: code.slice(start, i), line: startLine });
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
      tokens.push({ kind: "char", value: code.slice(start, i), line: startLine });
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
      tokens.push({ kind: "string", value: code.slice(start, i), line: startLine });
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
        tokens.push({ kind: "char", value: code.slice(start, i), line: startLine });
        continue;
      }
      // Single-codepoint char literal: 'x'
      const cp = code.codePointAt(i + 1);
      if (cp !== undefined) {
        const cpLen = cp > 0xffff ? 2 : 1;
        if (code[i + 1 + cpLen] === "'" && code[i + 1] !== "\n" && code[i + 1] !== "'") {
          i = i + 2 + cpLen;
          tokens.push({ kind: "char", value: code.slice(start, i), line: startLine });
          continue;
        }
      }
      // Lifetime: 'ident or '_
      if (next !== undefined && isIdentStart(next)) {
        i++;
        while (i < n && isIdentContinue(code[i] ?? "")) i++;
        tokens.push({ kind: "lifetime", value: code.slice(start, i), line: startLine });
        continue;
      }
      throw new Error(`Rust parse error in ${relPath}:${startLine}: invalid char or lifetime`);
    }

    // Raw identifier: r#ident
    if (ch === "r" && code[i + 1] === "#" && i + 2 < n && isIdentStart(code[i + 2] ?? "")) {
      const start = i;
      i += 2;
      while (i < n && isIdentContinue(code[i] ?? "")) i++;
      tokens.push({ kind: "ident", value: code.slice(start, i), line });
      continue;
    }

    // Identifier or keyword
    if (isIdentStart(ch)) {
      const start = i;
      i++;
      while (i < n && isIdentContinue(code[i] ?? "")) i++;
      tokens.push({ kind: "ident", value: code.slice(start, i), line });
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
      tokens.push({ kind: "number", value: code.slice(start, i), line });
      continue;
    }

    // Delimiters with strict balance checking
    if (ch === "(" || ch === "[" || ch === "{") {
      delimStack.push({ ch, line });
      tokens.push({ kind: "delim", value: ch, line });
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
      tokens.push({ kind: "delim", value: ch, line });
      i++;
      continue;
    }

    // Multi-character punctuation
    let matchedMulti = false;
    for (const p of MULTI_CHAR_PUNCTS) {
      if (code.startsWith(p, i)) {
        tokens.push({ kind: "punct", value: p, line });
        i += p.length;
        matchedMulti = true;
        break;
      }
    }
    if (matchedMulti) continue;

    // Single-character punctuation
    if (SINGLE_CHAR_PUNCTS.has(ch)) {
      tokens.push({ kind: "punct", value: ch, line });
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
  "ptr",
  "atomic",
  "panic",
  "intrinsics",
  "arch",
  "rand",
  "log",
  "tracing",
]);

const PURE_RUST_STD_SUBMODULES = new Set([
  "collections",
  "cmp",
  "convert",
  "fmt",
  "iter",
  "marker",
  "mem",
  "num",
  "ops",
  "option",
  "result",
  "slice",
  "str",
  "string",
  "vec",
  "char",
  "f32",
  "f64",
  "i8",
  "i16",
  "i32",
  "i64",
  "i128",
  "isize",
  "u8",
  "u16",
  "u32",
  "u64",
  "u128",
  "usize",
  "primitive",
  "prelude",
  "default",
  "clone",
  "hash",
  "borrow",
]);

const LOCAL_RUST_USE_ROOTS = new Set(["crate", "self", "super", "core", "alloc", "std"]);

function isRustModuleStateless(
  tokens: readonly Token[],
  opts: { allowExternalCrateUse?: boolean } = {},
): boolean {
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t?.kind !== "ident") continue;
    if (RUST_STATEFUL_IDENTS.has(t.value) || t.value.startsWith("Atomic")) return false;
    if (t.value === "env" && tokens[i + 1]?.kind === "punct" && tokens[i + 1]?.value === "!") {
      return false;
    }
    if (
      (t.value === "std" || t.value === "core" || t.value === "alloc") &&
      tokens[i + 1]?.kind === "punct" &&
      tokens[i + 1]?.value === "::"
    ) {
      const sub = tokens[i + 2];
      if (sub?.kind !== "ident" || !PURE_RUST_STD_SUBMODULES.has(sub.value)) {
        return false;
      }
    }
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
    if (!opts.allowExternalCrateUse && t.value === "use") {
      let nextIdx = i + 1;
      if (tokens[nextIdx]?.kind === "punct" && tokens[nextIdx]?.value === "::") {
        nextIdx++;
      }
      const root = tokens[nextIdx];
      if (root?.kind === "ident" && !LOCAL_RUST_USE_ROOTS.has(root.value)) {
        return false;
      }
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
      stateless: isRustModuleStateless(tokens),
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
    if (!isRustModuleStateless(tokens, { allowExternalCrateUse: true })) {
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
