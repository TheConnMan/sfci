/**
 * Pure TypeScript SQL table extractor and PostgreSQL catalog expansion helpers.
 *
 * Zero Node/FS/network/process imports. Used by Node E2E server DB hooks for
 * better-sqlite3, node:sqlite, pg, postgres, and mysql2.
 *
 * Covers:
 * - Structured lexer + recursive-descent parser for SELECT, INSERT, REPLACE,
 *   UPDATE (including multi-table), DELETE, MERGE, JOIN, WITH CTEs (including
 *   data-modifying CTEs), TABLE, VALUES, subqueries, TRUNCATE, DROP SCHEMA CASCADE,
 *   and transaction control.
 * - Fail-open wildcard '*' on DDL, CALL, DO, EXECUTE, UDFs, unknown statements,
 *   and lex/parse errors.
 * - Pure PgCatalogMetadata expansion for pg_views, pg_trigger, and FK cascades/parents.
 */

type TokenKind = "WORD" | "QUOTED" | "STRING" | "NUMBER" | "PUNCT" | "OP" | "PARAM";

interface SqlToken {
  readonly kind: TokenKind;
  readonly value: string;
  readonly lower: string;
}

export type SqlResetKind = "drop_schema_cascade" | "truncate" | "fresh_schema";

export interface SqlResetEvent {
  readonly kind: SqlResetKind;
  readonly tables: string[];
}

export type SqlTxControl = "begin" | "commit" | "rollback";

export interface SqlParseResult {
  readonly reads: string[];
  readonly writes: string[];
  readonly resets: SqlResetEvent[];
  readonly wildcardRead: boolean;
  readonly wildcardWrite: boolean;
  readonly isDdl: boolean;
  readonly txControl?: SqlTxControl | undefined;
}

interface MutableParseResult {
  reads: Set<string>;
  writes: Set<string>;
  resets: SqlResetEvent[];
  wildcardRead: boolean;
  wildcardWrite: boolean;
  isDdl: boolean;
  txControl: SqlTxControl | undefined;
}

class SqlLexError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SqlLexError";
  }
}

const PUNCT_CHARS = new Set(["(", ")", ",", ";", "."]);

/**
 * Pure built-in SQL functions (Postgres, SQLite, MySQL) that cannot read or mutate
 * database tables. Any other function call fails open with wildcard '*'.
 */
const SAFE_BUILTIN_FUNCS = new Set([
  // Aggregates & window
  "count",
  "sum",
  "avg",
  "min",
  "max",
  "array_agg",
  "string_agg",
  "bool_and",
  "bool_or",
  "bit_and",
  "bit_or",
  "json_agg",
  "jsonb_agg",
  "json_object_agg",
  "jsonb_object_agg",
  "json_arrayagg",
  "json_objectagg",
  "row_number",
  "rank",
  "dense_rank",
  "ntile",
  "lag",
  "lead",
  "first_value",
  "last_value",
  "nth_value",
  "percent_rank",
  "cume_dist",
  "every",
  "group_concat",
  "total",
  // Null / conditional / casting
  "coalesce",
  "nullif",
  "greatest",
  "least",
  "cast",
  "try_cast",
  "convert",
  "if",
  "ifnull",
  "isnull",
  "iif",
  "typeof",
  "pg_typeof",
  // String
  "lower",
  "upper",
  "lcase",
  "ucase",
  "initcap",
  "length",
  "char_length",
  "character_length",
  "octet_length",
  "bit_length",
  "trim",
  "ltrim",
  "rtrim",
  "btrim",
  "substr",
  "substring",
  "substring_index",
  "left",
  "right",
  "concat",
  "concat_ws",
  "replace",
  "translate",
  "reverse",
  "repeat",
  "lpad",
  "rpad",
  "position",
  "strpos",
  "instr",
  "locate",
  "split_part",
  "regexp_replace",
  "regexp_match",
  "regexp_matches",
  "regexp_like",
  "regexp_substr",
  "format",
  "printf",
  "md5",
  "sha1",
  "sha2",
  "crc32",
  "hex",
  "unhex",
  "encode",
  "decode",
  "ascii",
  "chr",
  "char",
  "unicode",
  "zeroblob",
  "quote_ident",
  "quote_literal",
  "quote_nullable",
  "to_char",
  "to_number",
  "to_date",
  "to_timestamp",
  "overlay",
  "starts_with",
  "glob",
  "like",
  "binary",
  // Math
  "abs",
  "ceil",
  "ceiling",
  "floor",
  "round",
  "trunc",
  "truncate",
  "mod",
  "power",
  "pow",
  "sqrt",
  "cbrt",
  "exp",
  "ln",
  "log",
  "log2",
  "log10",
  "sign",
  "random",
  "rand",
  "div",
  "gcd",
  "lcm",
  "pi",
  "sin",
  "cos",
  "tan",
  "asin",
  "acos",
  "atan",
  "atan2",
  "degrees",
  "radians",
  "width_bucket",
  // Date / time
  "now",
  "curdate",
  "curtime",
  "sysdate",
  "utc_timestamp",
  "utc_date",
  "utc_time",
  "current_date",
  "current_time",
  "current_timestamp",
  "localtime",
  "localtimestamp",
  "clock_timestamp",
  "statement_timestamp",
  "transaction_timestamp",
  "date_trunc",
  "date_part",
  "date_format",
  "str_to_date",
  "date_add",
  "date_sub",
  "datediff",
  "timestampdiff",
  "timestampadd",
  "unix_timestamp",
  "from_unixtime",
  "extract",
  "age",
  "year",
  "month",
  "day",
  "hour",
  "minute",
  "second",
  "make_date",
  "make_time",
  "make_timestamp",
  "make_timestamptz",
  "make_interval",
  "isfinite",
  "justify_days",
  "justify_hours",
  "justify_interval",
  "strftime",
  "datetime",
  "date",
  "time",
  "julianday",
  "unixepoch",
  // JSON / array / misc
  "json_build_object",
  "jsonb_build_object",
  "json_build_array",
  "jsonb_build_array",
  "to_json",
  "to_jsonb",
  "row_to_json",
  "array_to_json",
  "json_extract_path",
  "json_extract_path_text",
  "jsonb_extract_path",
  "jsonb_extract_path_text",
  "json_typeof",
  "jsonb_typeof",
  "json_array_length",
  "jsonb_array_length",
  "json_length",
  "jsonb_set",
  "jsonb_insert",
  "json_set",
  "json_insert",
  "json_replace",
  "json_remove",
  "json_unquote",
  "jsonb_strip_nulls",
  "json_strip_nulls",
  "json_extract",
  "json",
  "json_object",
  "json_array",
  "json_type",
  "json_valid",
  "json_contains",
  "json_quote",
  "json_patch",
  "json_group_array",
  "json_group_object",
  "json_keys",
  "json_value",
  "json_pretty",
  "json_merge_patch",
  "json_merge_preserve",
  "json_array_append",
  "json_array_insert",
  "jsonb",
  "jsonb_object",
  "jsonb_array",
  "jsonb_extract",
  "jsonb_replace",
  "jsonb_remove",
  "jsonb_type",
  "jsonb_valid",
  "jsonb_patch",
  "jsonb_group_array",
  "jsonb_group_object",
  "jsonb_pretty",
  "quote",
  "randomblob",
  "timediff",
  "date_bin",
  "timezone",
  "adddate",
  "subdate",
  "dayname",
  "monthname",
  "dayofweek",
  "dayofmonth",
  "dayofyear",
  "week",
  "quarter",
  "last_day",
  "sha256",
  "sha512",
  "to_base64",
  "from_base64",
  "uuid_to_bin",
  "bin_to_uuid",
  "any_value",
  "num_nonnulls",
  "num_nulls",
  "likely",
  "unlikely",
  "likelihood",
  "array_length",
  "array_upper",
  "array_lower",
  "array_ndims",
  "cardinality",
  "array_append",
  "array_prepend",
  "array_cat",
  "array_remove",
  "array_replace",
  "array_position",
  "array_positions",
  "array_to_string",
  "string_to_array",
  "unnest",
  "generate_series",
  "generate_subscripts",
  "json_each",
  "jsonb_each",
  "json_each_text",
  "jsonb_each_text",
  "json_array_elements",
  "jsonb_array_elements",
  "json_array_elements_text",
  "jsonb_array_elements_text",
  "json_object_keys",
  "jsonb_object_keys",
  "json_to_record",
  "jsonb_to_record",
  "json_to_recordset",
  "jsonb_to_recordset",
  "string_to_table",
  "regexp_split_to_table",
  "gen_random_uuid",
  "uuid_generate_v4",
  "uuid",
  "exists",
  "any",
  "some",
  "all",
  "values",
  "inet_client_addr",
  "version",
  "sqlite_version",
  "database",
  "schema",
  "user",
  "current_schema",
  "current_schemas",
  "current_database",
  "current_user",
  "session_user",
  "last_insert_id",
  "last_insert_rowid",
  "changes",
  "total_changes",
  "found_rows",
  "row_count",
]);

const NON_FUNC_KEYWORDS = new Set([
  "select",
  "from",
  "where",
  "and",
  "or",
  "not",
  "in",
  "as",
  "on",
  "using",
  "join",
  "inner",
  "left",
  "right",
  "full",
  "outer",
  "cross",
  "natural",
  "having",
  "group",
  "order",
  "by",
  "limit",
  "offset",
  "union",
  "intersect",
  "except",
  "all",
  "distinct",
  "case",
  "when",
  "then",
  "else",
  "end",
  "between",
  "like",
  "ilike",
  "similar",
  "is",
  "null",
  "true",
  "false",
  "values",
  "set",
  "into",
  "table",
  "only",
  "returning",
  "conflict",
  "do",
  "with",
  "recursive",
  "materialized",
  "lateral",
  "over",
  "partition",
  "filter",
  "within",
  "check",
  "constraint",
  "primary",
  "foreign",
  "key",
  "references",
  "unique",
  "index",
  "default",
  "cast",
  "extract",
  "overlay",
  "substring",
  "trim",
  "position",
  "any",
  "some",
  "exists",
  "array",
  "row",
  "interval",
  "timestamp",
  "timestamptz",
  "varchar",
  "char",
  "character",
  "numeric",
  "decimal",
  "integer",
  "int",
  "bigint",
  "smallint",
  "tinyint",
  "boolean",
  "bool",
  "text",
  "bytea",
  "blob",
  "json",
  "jsonb",
  "uuid",
  "float",
  "double",
  "precision",
  "real",
  "time",
  "timetz",
  "bit",
  "varbit",
  "unsigned",
  "signed",
  "insert",
  "update",
  "delete",
  "replace",
  "varying",
  "grouping",
  "sets",
  "rollup",
  "cube",
  "nvarchar",
  "nchar",
  "varbinary",
  "mediumint",
]);

const CLAUSE_STOP_KEYWORDS = new Set([
  "where",
  "group",
  "having",
  "order",
  "limit",
  "offset",
  "fetch",
  "for",
  "union",
  "intersect",
  "except",
  "window",
  "returning",
  "set",
  "values",
  "on",
  "using",
  "join",
  "inner",
  "left",
  "right",
  "full",
  "cross",
  "natural",
  "outer",
  "straight_join",
  "into",
  "when",
  "then",
  "else",
  "end",
  "do",
]);

const JOIN_START_KEYWORDS = new Set([
  "join",
  "inner",
  "left",
  "right",
  "full",
  "cross",
  "natural",
  "straight_join",
]);

const SAFE_SET_RETURNING_FUNCS = new Set([
  "unnest",
  "generate_series",
  "generate_subscripts",
  "json_each",
  "jsonb_each",
  "json_each_text",
  "jsonb_each_text",
  "json_array_elements",
  "jsonb_array_elements",
  "json_array_elements_text",
  "jsonb_array_elements_text",
  "json_object_keys",
  "jsonb_object_keys",
  "json_to_record",
  "jsonb_to_record",
  "json_to_recordset",
  "jsonb_to_recordset",
  "string_to_table",
  "regexp_split_to_table",
  "values",
]);

const SAFE_SQLITE_PRAGMAS = new Set([
  "foreign_keys",
  "journal_mode",
  "synchronous",
  "busy_timeout",
  "cache_size",
  "temp_store",
  "wal_checkpoint",
  "wal_autocheckpoint",
  "mmap_size",
  "locking_mode",
  "encoding",
  "page_size",
  "table_info",
  "table_xinfo",
  "table_list",
  "index_list",
  "index_info",
  "foreign_key_list",
  "database_list",
  "user_version",
  "application_id",
  "compile_options",
  "integrity_check",
  "quick_check",
]);

function isWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v";
}

function isDigit(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return code >= 48 && code <= 57;
}

function isAlpha(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAlnum(ch: string): boolean {
  return isAlpha(ch) || isDigit(ch);
}

function normalizeTableName(parts: readonly string[]): string {
  const cleaned = parts.map((p) => p.trim()).filter((p) => p.length > 0);
  const firstLower = cleaned[0]?.toLowerCase();
  if (cleaned.length === 2 && (firstLower === "public" || firstLower === "main")) {
    return cleaned[1] ?? "";
  }
  return cleaned.join(".");
}

function tokenizeSql(sql: string): SqlToken[] {
  const tokens: SqlToken[] = [];
  const n = sql.length;
  let i = 0;

  while (i < n) {
    const ch = sql[i] ?? "";

    if (isWhitespace(ch)) {
      i += 1;
      continue;
    }

    // SQL line comment: -- ...
    if (ch === "-" && i + 1 < n && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
      continue;
    }

    // MySQL line comment: # ...
    if (ch === "#") {
      const nl = sql.indexOf("\n", i + 1);
      i = nl === -1 ? n : nl + 1;
      continue;
    }

    // Block comment (supports PostgreSQL nesting): /* ... */
    if (ch === "/" && i + 1 < n && sql[i + 1] === "*") {
      // MySQL executable conditional comment /*!50000 ... */ -> fail open
      if (i + 2 < n && sql[i + 2] === "!") {
        throw new SqlLexError("MySQL conditional comment requires fail-open");
      }
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (sql[i] === "/" && i + 1 < n && sql[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (sql[i] === "*" && i + 1 < n && sql[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      if (depth !== 0) {
        throw new SqlLexError("unterminated block comment");
      }
      continue;
    }

    // PostgreSQL E'...', B'...', X'...', U'...' string literal
    if (
      (ch === "E" ||
        ch === "e" ||
        ch === "B" ||
        ch === "b" ||
        ch === "X" ||
        ch === "x" ||
        ch === "U" ||
        ch === "u") &&
      i + 1 < n &&
      sql[i + 1] === "'"
    ) {
      const isEscape = ch === "E" || ch === "e";
      i += 2;
      let buf = "";
      let closed = false;
      while (i < n) {
        const c = sql[i] ?? "";
        if (isEscape && c === "\\" && i + 1 < n) {
          buf += sql[i + 1] ?? "";
          i += 2;
        } else if (c === "'") {
          if (i + 1 < n && sql[i + 1] === "'") {
            buf += "'";
            i += 2;
          } else {
            i += 1;
            closed = true;
            break;
          }
        } else {
          buf += c;
          i += 1;
        }
      }
      if (!closed) throw new SqlLexError("unterminated string literal");
      tokens.push({ kind: "STRING", value: buf, lower: buf.toLowerCase() });
      continue;
    }

    // Single-quoted string literal
    if (ch === "'") {
      i += 1;
      let buf = "";
      let closed = false;
      while (i < n) {
        const c = sql[i] ?? "";
        if (c === "'") {
          if (i + 1 < n && sql[i + 1] === "'") {
            buf += "'";
            i += 2;
          } else {
            i += 1;
            closed = true;
            break;
          }
        } else {
          buf += c;
          i += 1;
        }
      }
      if (!closed) throw new SqlLexError("unterminated string literal");
      tokens.push({ kind: "STRING", value: buf, lower: buf.toLowerCase() });
      continue;
    }

    // Double-quoted identifier
    if (ch === '"') {
      i += 1;
      let buf = "";
      let closed = false;
      while (i < n) {
        const c = sql[i] ?? "";
        if (c === '"') {
          if (i + 1 < n && sql[i + 1] === '"') {
            buf += '"';
            i += 2;
          } else {
            i += 1;
            closed = true;
            break;
          }
        } else {
          buf += c;
          i += 1;
        }
      }
      if (!closed) throw new SqlLexError("unterminated double-quoted identifier");
      tokens.push({ kind: "QUOTED", value: buf, lower: buf.toLowerCase() });
      continue;
    }

    // Backtick-quoted identifier (MySQL / SQLite)
    if (ch === "`") {
      i += 1;
      let buf = "";
      let closed = false;
      while (i < n) {
        const c = sql[i] ?? "";
        if (c === "`") {
          if (i + 1 < n && sql[i + 1] === "`") {
            buf += "`";
            i += 2;
          } else {
            i += 1;
            closed = true;
            break;
          }
        } else {
          buf += c;
          i += 1;
        }
      }
      if (!closed) throw new SqlLexError("unterminated backtick identifier");
      tokens.push({ kind: "QUOTED", value: buf, lower: buf.toLowerCase() });
      continue;
    }

    // PostgreSQL $tag$...$tag$ dollar-quoted string or positional param $1
    if (ch === "$") {
      let j = i + 1;
      if (j < n && isDigit(sql[j] ?? "")) {
        while (j < n && isDigit(sql[j] ?? "")) j += 1;
        const val = sql.slice(i, j);
        tokens.push({ kind: "PARAM", value: val, lower: val });
        i = j;
        continue;
      }
      if (j < n && (sql[j] === "$" || isAlpha(sql[j] ?? "") || sql[j] === "_")) {
        while (j < n && (isAlnum(sql[j] ?? "") || sql[j] === "_")) j += 1;
        if (j < n && sql[j] === "$") {
          const tag = sql.slice(i, j + 1);
          const end = sql.indexOf(tag, j + 1);
          if (end === -1) throw new SqlLexError("unterminated dollar-quoted string");
          const body = sql.slice(j + 1, end);
          tokens.push({ kind: "STRING", value: body, lower: body.toLowerCase() });
          i = end + tag.length;
          continue;
        }
      }
      tokens.push({ kind: "OP", value: "$", lower: "$" });
      i += 1;
      continue;
    }

    if (PUNCT_CHARS.has(ch)) {
      tokens.push({ kind: "PUNCT", value: ch, lower: ch });
      i += 1;
      continue;
    }

    if (ch === "?") {
      tokens.push({ kind: "PARAM", value: "?", lower: "?" });
      i += 1;
      continue;
    }

    // Named param :name / @name or Postgres cast ::
    if (ch === ":") {
      if (i + 1 < n && sql[i + 1] === ":") {
        tokens.push({ kind: "OP", value: "::", lower: "::" });
        i += 2;
        continue;
      }
      if (i + 1 < n && (isAlpha(sql[i + 1] ?? "") || sql[i + 1] === "_")) {
        let j = i + 2;
        while (j < n && (isAlnum(sql[j] ?? "") || sql[j] === "_")) j += 1;
        const val = sql.slice(i, j);
        tokens.push({ kind: "PARAM", value: val, lower: val });
        i = j;
        continue;
      }
    }

    if (ch === "@" && i + 1 < n && (isAlpha(sql[i + 1] ?? "") || sql[i + 1] === "_")) {
      let j = i + 2;
      while (j < n && (isAlnum(sql[j] ?? "") || sql[j] === "_")) j += 1;
      const val = sql.slice(i, j);
      tokens.push({ kind: "PARAM", value: val, lower: val });
      i = j;
      continue;
    }

    if (isDigit(ch)) {
      let j = i + 1;
      while (j < n && (isAlnum(sql[j] ?? "") || sql[j] === ".")) j += 1;
      const val = sql.slice(i, j);
      tokens.push({ kind: "NUMBER", value: val, lower: val });
      i = j;
      continue;
    }

    if (isAlpha(ch) || ch === "_") {
      let j = i + 1;
      while (j < n && (isAlnum(sql[j] ?? "") || sql[j] === "_" || sql[j] === "$")) j += 1;
      const val = sql.slice(i, j);
      tokens.push({ kind: "WORD", value: val, lower: val.toLowerCase() });
      i = j;
      continue;
    }

    tokens.push({ kind: "OP", value: ch, lower: ch });
    i += 1;
  }

  return tokens;
}

function emptyMutableResult(): MutableParseResult {
  return {
    reads: new Set<string>(),
    writes: new Set<string>(),
    resets: [],
    wildcardRead: false,
    wildcardWrite: false,
    isDdl: false,
    txControl: undefined,
  };
}

function freezeResult(m: MutableParseResult): SqlParseResult {
  return {
    reads: [...m.reads].sort(),
    writes: [...m.writes].sort(),
    resets: m.resets,
    wildcardRead: m.wildcardRead,
    wildcardWrite: m.wildcardWrite,
    isDdl: m.isDdl,
    ...(m.txControl !== undefined ? { txControl: m.txControl } : {}),
  };
}

class SqlParser {
  private readonly tokens: readonly SqlToken[];
  private pos = 0;
  private readonly n: number;
  readonly result: MutableParseResult = emptyMutableResult();

  constructor(tokens: readonly SqlToken[]) {
    this.tokens = tokens;
    this.n = tokens.length;
  }

  private peek(offset = 0): SqlToken | undefined {
    const idx = this.pos + offset;
    return idx >= 0 && idx < this.n ? this.tokens[idx] : undefined;
  }

  private next(): SqlToken | undefined {
    const tok = this.peek();
    if (tok !== undefined) this.pos += 1;
    return tok;
  }

  private atWord(word: string, offset = 0): boolean {
    const tok = this.peek(offset);
    return tok !== undefined && tok.kind === "WORD" && tok.lower === word;
  }

  private atPunct(ch: string, offset = 0): boolean {
    const tok = this.peek(offset);
    return tok !== undefined && tok.kind === "PUNCT" && tok.value === ch;
  }

  private matchWord(word: string): boolean {
    if (this.atWord(word)) {
      this.pos += 1;
      return true;
    }
    return false;
  }

  private matchPunct(ch: string): boolean {
    if (this.atPunct(ch)) {
      this.pos += 1;
      return true;
    }
    return false;
  }

  private isIdent(tok: SqlToken | undefined): tok is SqlToken {
    return tok !== undefined && (tok.kind === "WORD" || tok.kind === "QUOTED");
  }

  private markWildcard(): void {
    this.result.wildcardRead = true;
    this.result.wildcardWrite = true;
  }

  private readTableName(): string | undefined {
    const tok = this.peek();
    if (!this.isIdent(tok)) return undefined;
    if (tok.kind === "WORD" && CLAUSE_STOP_KEYWORDS.has(tok.lower)) return undefined;
    // Preserve exact case for quoted identifiers ("MixedCase" / `MixedCase`); fold unquoted words.
    const parts: string[] = [tok.kind === "QUOTED" ? tok.value : tok.lower];
    this.pos += 1;
    while (this.atPunct(".") && this.isIdent(this.peek(1))) {
      this.pos += 1;
      const nxt = this.next();
      if (nxt) parts.push(nxt.kind === "QUOTED" ? nxt.value : nxt.lower);
    }
    return normalizeTableName(parts);
  }

  private extractBalancedParens(): SqlToken[] | undefined {
    if (!this.matchPunct("(")) return undefined;
    let depth = 1;
    const inner: SqlToken[] = [];
    while (this.pos < this.n) {
      const tok = this.next();
      if (!tok) break;
      if (tok.kind === "PUNCT" && tok.value === "(") {
        depth += 1;
        inner.push(tok);
      } else if (tok.kind === "PUNCT" && tok.value === ")") {
        depth -= 1;
        if (depth === 0) return inner;
        inner.push(tok);
      } else {
        inner.push(tok);
      }
    }
    this.markWildcard();
    return undefined;
  }

  private recordRead(name: string, ctes: ReadonlySet<string>): void {
    if (name && !ctes.has(name)) {
      this.result.reads.add(name);
    }
  }

  private recordWrite(name: string): void {
    if (name) {
      this.result.writes.add(name);
    }
  }

  private mergeResult(other: MutableParseResult): void {
    for (const r of other.reads) this.result.reads.add(r);
    for (const w of other.writes) this.result.writes.add(w);
    for (const rst of other.resets) this.result.resets.push(rst);
    if (other.wildcardRead) this.result.wildcardRead = true;
    if (other.wildcardWrite) this.result.wildcardWrite = true;
    if (other.isDdl) this.result.isDdl = true;
    if (other.txControl !== undefined) this.result.txControl = other.txControl;
  }

  parseStatements(): MutableParseResult[] {
    const results: MutableParseResult[] = [];
    while (this.pos < this.n) {
      while (this.matchPunct(";")) {
        // skip empty statements
      }
      if (this.pos >= this.n) break;
      const stmtTokens: SqlToken[] = [];
      let depth = 0;
      while (this.pos < this.n) {
        const tok = this.next();
        if (!tok) break;
        if (tok.kind === "PUNCT" && tok.value === "(") {
          depth += 1;
        } else if (tok.kind === "PUNCT" && tok.value === ")") {
          depth = Math.max(0, depth - 1);
        } else if (tok.kind === "PUNCT" && tok.value === ";" && depth === 0) {
          break;
        }
        stmtTokens.push(tok);
      }
      if (stmtTokens.length > 0) {
        const sub = new SqlParser(stmtTokens);
        sub.parseStatement(new Set());
        results.push(sub.result);
        this.mergeResult(sub.result);
      }
    }
    return results;
  }

  parseAll(): MutableParseResult {
    this.parseStatements();
    return this.result;
  }

  private parseStatement(outerCtes: ReadonlySet<string>): void {
    const tok = this.peek();
    if (!tok) return;

    if (tok.kind === "PUNCT" && tok.value === "(") {
      const inner = this.extractBalancedParens();
      if (inner !== undefined) {
        const sub = new SqlParser(inner);
        sub.parseStatement(new Set(outerCtes));
        this.mergeResult(sub.result);
        this.parseSetOps(outerCtes);
      }
      return;
    }

    if (tok.kind !== "WORD") {
      this.markWildcard();
      return;
    }

    switch (tok.lower) {
      case "with":
        this.parseWith(outerCtes);
        return;
      case "select":
        this.parseSelect(outerCtes);
        return;
      case "table":
        this.parseTableStmt(outerCtes);
        return;
      case "values":
        this.scanExprUntilEnd(outerCtes);
        return;
      case "insert":
        this.parseInsert(outerCtes);
        return;
      case "replace":
        this.parseReplace(outerCtes);
        return;
      case "update":
        this.parseUpdate(outerCtes);
        return;
      case "delete":
        this.parseDelete(outerCtes);
        return;
      case "merge":
        this.parseMerge(outerCtes);
        return;
      case "truncate":
        this.parseTruncate();
        return;
      case "drop":
        this.parseDrop();
        return;
      case "begin":
        this.result.txControl = "begin";
        return;
      case "start":
        if (this.atWord("transaction", 1)) {
          this.result.txControl = "begin";
          return;
        }
        this.markWildcard();
        return;
      case "commit":
      case "end":
        this.result.txControl = "commit";
        return;
      case "rollback":
        // ROLLBACK TO [SAVEPOINT] name does not roll back the whole transaction.
        if (this.atWord("to", 1)) return;
        this.result.txControl = "rollback";
        return;
      case "abort":
        this.result.txControl = "rollback";
        return;
      case "savepoint":
      case "release":
      case "set":
      case "reset":
      case "show":
      case "deallocate":
        return;
      case "pragma":
        this.parsePragma();
        return;
      case "explain":
        this.parseExplain(outerCtes);
        return;
      case "create":
      case "alter":
        this.result.isDdl = true;
        this.markWildcard();
        return;
      default:
        // CALL, DO, EXECUTE, PREPARE, GRANT, REVOKE, COPY, VACUUM, ANALYZE, LOCK,
        // REFRESH, LISTEN, NOTIFY, and any unknown syntax fail open with '*'.
        this.markWildcard();
    }
  }

  private parsePragma(): void {
    this.next(); // PRAGMA
    const name = this.readTableName();
    if (!name) {
      this.markWildcard();
      return;
    }
    const base = name.includes(".") ? (name.split(".").pop() ?? "") : name;
    if (!SAFE_SQLITE_PRAGMAS.has(base)) {
      this.markWildcard();
    }
  }

  private parseTableStmt(outerCtes: ReadonlySet<string>): void {
    this.next(); // TABLE
    this.matchWord("only");
    const name = this.readTableName();
    if (!name) {
      this.markWildcard();
      return;
    }
    this.recordRead(name, outerCtes);
    this.parseSetOps(outerCtes);
  }

  private parseExplain(outerCtes: ReadonlySet<string>): void {
    this.next(); // EXPLAIN
    if (this.atPunct("(")) {
      this.extractBalancedParens();
    } else {
      const explainOpts = new Set([
        "analyze",
        "analyse",
        "verbose",
        "costs",
        "settings",
        "buffers",
        "wal",
        "timing",
        "summary",
        "format",
        "query",
        "plan",
      ]);
      while (this.pos < this.n) {
        const cur = this.peek();
        if (cur && cur.kind === "WORD" && explainOpts.has(cur.lower)) {
          this.next();
        } else {
          break;
        }
      }
    }
    this.parseStatement(outerCtes);
  }

  private parseWith(outerCtes: ReadonlySet<string>): void {
    this.next(); // WITH
    const isRecursive = this.matchWord("recursive");
    const ctes = new Set(outerCtes);

    while (this.pos < this.n) {
      const cteTok = this.peek();
      if (!this.isIdent(cteTok)) {
        this.markWildcard();
        return;
      }
      const cteName = cteTok.kind === "QUOTED" ? cteTok.value : cteTok.lower;
      this.pos += 1;
      if (this.atPunct("(")) {
        this.extractBalancedParens();
      }
      if (!this.matchWord("as")) {
        this.markWildcard();
        return;
      }
      if (this.matchWord("not")) {
        this.matchWord("materialized");
      } else {
        this.matchWord("materialized");
      }
      const body = this.extractBalancedParens();
      if (body === undefined) {
        this.markWildcard();
        return;
      }
      if (isRecursive) {
        ctes.add(cteName);
      }
      const sub = new SqlParser(body);
      sub.parseStatement(new Set(ctes));
      this.mergeResult(sub.result);
      ctes.add(cteName);

      while (this.atWord("search") || this.atWord("cycle")) {
        while (
          this.pos < this.n &&
          !this.atPunct(",") &&
          !this.atWord("select") &&
          !this.atWord("insert") &&
          !this.atWord("update") &&
          !this.atWord("delete") &&
          !this.atWord("merge")
        ) {
          this.next();
        }
      }
      if (!this.matchPunct(",")) break;
    }

    this.parseStatement(ctes);
  }

  private parseSelect(ctes: ReadonlySet<string>): void {
    this.next(); // SELECT
    let prevWasDistinct = false;
    while (this.pos < this.n) {
      if (this.atWord("into")) {
        this.next();
        while (this.pos < this.n) {
          const cur = this.peek();
          if (
            cur &&
            cur.kind === "WORD" &&
            (cur.lower === "temporary" ||
              cur.lower === "temp" ||
              cur.lower === "unlogged" ||
              cur.lower === "table")
          ) {
            this.next();
          } else {
            break;
          }
        }
        const intoTarget = this.readTableName();
        // SELECT ... INTO creates a new table (DDL): widen write to '*' and invalidate catalog.
        this.result.isDdl = true;
        this.result.wildcardWrite = true;
        if (intoTarget !== undefined) {
          this.recordWrite(intoTarget);
        } else {
          this.markWildcard();
        }
        prevWasDistinct = false;
        continue;
      }
      if (this.atWord("from") && !prevWasDistinct) {
        this.next();
        this.parseFromClause(ctes);
        break;
      }
      const curTok = this.peek();
      const isDistinctKw =
        curTok !== undefined && curTok.kind === "WORD" && curTok.lower === "distinct";
      if (this.atWord("union") || this.atWord("intersect") || this.atWord("except")) {
        this.parseSetOps(ctes);
        return;
      }
      this.consumeExprToken(ctes);
      prevWasDistinct = isDistinctKw;
    }

    while (this.pos < this.n) {
      if (this.atWord("union") || this.atWord("intersect") || this.atWord("except")) {
        this.parseSetOps(ctes);
        return;
      }
      this.consumeExprToken(ctes);
    }
  }

  private parseSetOps(ctes: ReadonlySet<string>): void {
    while (this.atWord("union") || this.atWord("intersect") || this.atWord("except")) {
      this.next();
      if (!this.matchWord("all")) this.matchWord("distinct");
      this.parseStatement(ctes);
    }
  }

  private parseFromClause(ctes: ReadonlySet<string>): void {
    while (this.pos < this.n) {
      this.parseTableFactor(ctes);
      while (this.pos < this.n) {
        const cur = this.peek();
        if (cur && cur.kind === "WORD" && JOIN_START_KEYWORDS.has(cur.lower)) {
          this.consumeJoinKeywords();
          this.parseTableFactor(ctes);
          if (this.matchWord("on")) {
            this.scanJoinCondition(ctes);
          } else if (this.matchWord("using") && this.atPunct("(")) {
            this.extractBalancedParens();
          }
        } else {
          break;
        }
      }
      if (this.matchPunct(",")) continue;
      break;
    }
  }

  private consumeJoinKeywords(): void {
    const joinWords = new Set([
      "inner",
      "left",
      "right",
      "full",
      "outer",
      "cross",
      "natural",
      "join",
      "straight_join",
    ]);
    while (this.pos < this.n) {
      const tok = this.peek();
      if (tok && tok.kind === "WORD" && joinWords.has(tok.lower)) {
        this.next();
        if (tok.lower === "join" || tok.lower === "straight_join") break;
      } else {
        break;
      }
    }
  }

  private scanJoinCondition(ctes: ReadonlySet<string>): void {
    while (this.pos < this.n) {
      const tok = this.peek();
      if (!tok) break;
      if (tok.kind === "PUNCT" && tok.value === ",") break;
      if (
        tok.kind === "WORD" &&
        (CLAUSE_STOP_KEYWORDS.has(tok.lower) || JOIN_START_KEYWORDS.has(tok.lower))
      ) {
        break;
      }
      this.consumeExprToken(ctes);
    }
  }

  private parseTableFactor(ctes: ReadonlySet<string>): void {
    this.matchWord("lateral");
    this.matchWord("only");

    if (this.atPunct("(")) {
      const inner = this.extractBalancedParens();
      if (inner !== undefined) {
        const sub = new SqlParser(inner);
        const first = inner[0];
        if (
          first &&
          first.kind === "WORD" &&
          (first.lower === "select" ||
            first.lower === "with" ||
            first.lower === "values" ||
            first.lower === "table")
        ) {
          sub.parseStatement(new Set(ctes));
        } else {
          sub.parseFromClause(new Set(ctes));
        }
        this.mergeResult(sub.result);
      }
      this.skipOptionalAlias();
      return;
    }

    const name = this.readTableName();
    if (name === undefined) return;

    if (this.atPunct("(")) {
      const argsTokens = this.extractBalancedParens();
      if (!SAFE_SET_RETURNING_FUNCS.has(name)) {
        this.markWildcard();
      } else if (argsTokens && argsTokens.length > 0) {
        const sub = new SqlParser(argsTokens);
        sub.scanExprUntilEnd(new Set(ctes));
        this.mergeResult(sub.result);
      }
      this.skipOptionalAlias();
      return;
    }

    this.recordRead(name, ctes);
    this.skipOptionalAlias();
  }

  private skipOptionalAlias(): void {
    if (this.matchWord("as")) {
      if (this.isIdent(this.peek())) this.next();
      if (this.atPunct("(")) this.extractBalancedParens();
      return;
    }
    const tok = this.peek();
    if (this.isIdent(tok)) {
      if (
        tok.kind === "WORD" &&
        (CLAUSE_STOP_KEYWORDS.has(tok.lower) || JOIN_START_KEYWORDS.has(tok.lower))
      ) {
        return;
      }
      this.next();
      if (this.atPunct("(")) this.extractBalancedParens();
    }
  }

  private parseInsert(ctes: ReadonlySet<string>): void {
    this.next(); // INSERT
    while (this.pos < this.n) {
      const cur = this.peek();
      if (
        cur &&
        cur.kind === "WORD" &&
        (cur.lower === "low_priority" ||
          cur.lower === "delayed" ||
          cur.lower === "high_priority" ||
          cur.lower === "ignore" ||
          cur.lower === "or" ||
          cur.lower === "abort" ||
          cur.lower === "fail" ||
          cur.lower === "replace" ||
          cur.lower === "rollback")
      ) {
        this.next();
      } else {
        break;
      }
    }
    this.matchWord("into");
    this.matchWord("only");
    const target = this.readTableName();
    if (!target) {
      this.markWildcard();
      return;
    }
    this.recordWrite(target);
    if (this.matchWord("as") && this.isIdent(this.peek())) {
      this.next();
    }
    if (this.atPunct("(")) {
      const saved = this.pos;
      const inner = this.extractBalancedParens();
      const first = inner?.[0];
      if (first && first.kind === "WORD" && (first.lower === "select" || first.lower === "with")) {
        this.pos = saved;
      }
    }
    while (this.pos < this.n) {
      if (this.atWord("select")) {
        this.parseSelect(ctes);
        return;
      }
      if (this.atWord("with")) {
        this.parseWith(ctes);
        return;
      }
      this.consumeExprToken(ctes);
    }
  }

  private parseReplace(ctes: ReadonlySet<string>): void {
    this.next(); // REPLACE
    while (this.pos < this.n) {
      const cur = this.peek();
      if (cur && cur.kind === "WORD" && (cur.lower === "low_priority" || cur.lower === "delayed")) {
        this.next();
      } else {
        break;
      }
    }
    this.matchWord("into");
    const target = this.readTableName();
    if (!target) {
      this.markWildcard();
      return;
    }
    this.recordWrite(target);
    if (this.atPunct("(")) {
      const saved = this.pos;
      const inner = this.extractBalancedParens();
      const first = inner?.[0];
      if (first && first.kind === "WORD" && (first.lower === "select" || first.lower === "with")) {
        this.pos = saved;
      }
    }
    while (this.pos < this.n) {
      if (this.atWord("select")) {
        this.parseSelect(ctes);
        return;
      }
      if (this.atWord("with")) {
        this.parseWith(ctes);
        return;
      }
      this.consumeExprToken(ctes);
    }
  }

  private parseUpdate(ctes: ReadonlySet<string>): void {
    this.next(); // UPDATE
    while (this.pos < this.n) {
      const cur = this.peek();
      if (
        cur &&
        cur.kind === "WORD" &&
        (cur.lower === "low_priority" || cur.lower === "ignore" || cur.lower === "only")
      ) {
        this.next();
      } else {
        break;
      }
    }
    const target = this.readTableName();
    if (!target) {
      this.markWildcard();
      return;
    }
    this.recordWrite(target);
    this.recordRead(target, ctes);
    this.skipOptionalAlias();

    // MySQL multi-table UPDATE: UPDATE t1 JOIN t2 ON ... SET ... or UPDATE t1, t2 SET ...
    while (this.pos < this.n && !this.atWord("set")) {
      const cur = this.peek();
      if (this.matchPunct(",")) {
        const extra = this.readTableName();
        if (extra) {
          this.recordWrite(extra);
          this.recordRead(extra, ctes);
          this.skipOptionalAlias();
        } else {
          this.markWildcard();
          break;
        }
      } else if (cur && cur.kind === "WORD" && JOIN_START_KEYWORDS.has(cur.lower)) {
        this.consumeJoinKeywords();
        const beforeReads = new Set(this.result.reads);
        this.parseTableFactor(ctes);
        // Multi-table UPDATE JOIN can update columns on joined tables too.
        for (const r of this.result.reads) {
          if (!beforeReads.has(r)) this.recordWrite(r);
        }
        if (this.matchWord("on")) {
          this.scanJoinCondition(ctes);
        } else if (this.matchWord("using") && this.atPunct("(")) {
          this.extractBalancedParens();
        }
      } else {
        break;
      }
    }

    while (this.pos < this.n) {
      if (this.atWord("from")) {
        this.next();
        this.parseFromClause(ctes);
        continue;
      }
      this.consumeExprToken(ctes);
    }
  }

  private parseDelete(ctes: ReadonlySet<string>): void {
    this.next(); // DELETE
    while (this.pos < this.n) {
      const cur = this.peek();
      if (
        cur &&
        cur.kind === "WORD" &&
        (cur.lower === "low_priority" || cur.lower === "quick" || cur.lower === "ignore")
      ) {
        this.next();
      } else {
        break;
      }
    }
    const hadFrom = this.matchWord("from");
    this.matchWord("only");

    if (!hadFrom) {
      // MySQL multi-table DELETE t1, t2 FROM t1 JOIN t2 ...
      let foundFrom = false;
      while (this.pos < this.n) {
        if (this.matchWord("from")) {
          foundFrom = true;
          break;
        }
        this.next();
      }
      if (!foundFrom) {
        this.markWildcard();
        return;
      }
      const beforeReads = new Set(this.result.reads);
      this.parseFromClause(ctes);
      let sawTable = false;
      for (const r of this.result.reads) {
        if (!beforeReads.has(r)) {
          this.recordWrite(r);
          sawTable = true;
        }
      }
      if (!sawTable) this.markWildcard();
      while (this.pos < this.n) {
        this.consumeExprToken(ctes);
      }
      return;
    }

    const target = this.readTableName();
    if (!target) {
      this.markWildcard();
      return;
    }
    this.recordWrite(target);
    this.skipOptionalAlias();
    while (this.pos < this.n) {
      if (this.atWord("using")) {
        this.next();
        this.parseFromClause(ctes);
        continue;
      }
      if (this.atWord("where")) {
        this.recordRead(target, ctes);
      }
      this.consumeExprToken(ctes);
    }
  }

  private parseMerge(ctes: ReadonlySet<string>): void {
    this.next(); // MERGE
    this.matchWord("into");
    this.matchWord("only");
    const target = this.readTableName();
    if (!target) {
      this.markWildcard();
      return;
    }
    this.recordWrite(target);
    this.recordRead(target, ctes);
    this.skipOptionalAlias();
    while (this.pos < this.n) {
      if (this.atWord("using")) {
        this.next();
        this.parseTableFactor(ctes);
        continue;
      }
      this.consumeExprToken(ctes);
    }
  }

  private parseTruncate(): void {
    this.next(); // TRUNCATE
    this.matchWord("table");
    const tables: string[] = [];
    let cascade = false;
    while (this.pos < this.n) {
      this.matchWord("only");
      if (this.atWord("restart") || this.atWord("continue")) {
        this.next();
        this.matchWord("identity");
        continue;
      }
      if (this.matchWord("cascade")) {
        cascade = true;
        continue;
      }
      if (this.matchWord("restrict")) continue;
      const name = this.readTableName();
      if (name !== undefined) {
        tables.push(name);
        this.matchPunct(",");
      } else {
        this.next();
      }
    }
    if (cascade) {
      this.result.wildcardWrite = true;
    }
    if (tables.length > 0) {
      // Scope reset barrier strictly to explicitly named tables (never '*' on CASCADE).
      // Non-CASCADE TRUNCATE is a pure reset barrier (do not emit a write on the truncated
      // table itself, which would otherwise defeat the barrier in causal timeline merging).
      this.result.resets.push({
        kind: "truncate",
        tables: [...new Set(tables)].sort(),
      });
    } else {
      this.result.wildcardWrite = true;
    }
  }

  private parseDrop(): void {
    this.next(); // DROP
    this.result.isDdl = true;
    if (this.matchWord("schema")) {
      this.matchWord("if");
      this.matchWord("exists");
      const schemas: string[] = [];
      let hasCascade = false;
      while (this.pos < this.n) {
        if (this.matchWord("cascade")) {
          hasCascade = true;
          continue;
        }
        if (this.matchWord("restrict") || this.matchPunct(",")) continue;
        const tok = this.peek();
        if (this.isIdent(tok)) {
          schemas.push(tok.lower);
          this.next();
        } else {
          this.next();
        }
      }
      this.result.wildcardWrite = true;
      if (hasCascade && schemas.includes("public")) {
        this.result.resets.push({ kind: "drop_schema_cascade", tables: ["*"] });
      }
      return;
    }
    this.markWildcard();
  }

  private scanExprUntilEnd(ctes: ReadonlySet<string>): void {
    while (this.pos < this.n) {
      this.consumeExprToken(ctes);
    }
  }

  private consumeExprToken(ctes: ReadonlySet<string>): void {
    const tok = this.peek();
    if (!tok) return;

    // SQLite supports `expr [NOT] IN table_name` and `expr [NOT] IN schema.table_name`
    // as shorthand for `IN (SELECT * FROM table_name)`.
    if (tok.kind === "WORD" && tok.lower === "in") {
      this.next();
      const afterIn = this.peek();
      if (afterIn && !this.atPunct("(") && this.isIdent(afterIn)) {
        const tblName = this.readTableName();
        if (tblName !== undefined) {
          if (this.atPunct("(")) {
            const argsInner = this.extractBalancedParens();
            if (!SAFE_SET_RETURNING_FUNCS.has(tblName)) {
              this.markWildcard();
            } else if (argsInner && argsInner.length > 0) {
              const sub = new SqlParser(argsInner);
              sub.scanExprUntilEnd(new Set(ctes));
              this.mergeResult(sub.result);
            }
          } else {
            this.recordRead(tblName, ctes);
          }
        }
      }
      return;
    }

    if (tok.kind === "PUNCT" && tok.value === "(") {
      const inner = this.extractBalancedParens();
      if (inner && inner.length > 0) {
        const sub = new SqlParser(inner);
        const first = inner[0];
        if (
          first &&
          first.kind === "WORD" &&
          (first.lower === "select" ||
            first.lower === "with" ||
            first.lower === "values" ||
            first.lower === "table")
        ) {
          sub.parseStatement(new Set(ctes));
        } else {
          sub.scanExprUntilEnd(new Set(ctes));
        }
        this.mergeResult(sub.result);
      }
      return;
    }

    if (this.isIdent(tok)) {
      const fnTok = this.peek(2);
      if (this.atPunct(".", 1) && this.isIdent(fnTok) && this.atPunct("(", 3)) {
        const schemaName = tok.lower;
        const fnName = fnTok.lower;
        this.pos += 3;
        const argsInner = this.extractBalancedParens();
        if (schemaName !== "pg_catalog" || !SAFE_BUILTIN_FUNCS.has(fnName)) {
          this.markWildcard();
        }
        if (argsInner && argsInner.length > 0) {
          const sub = new SqlParser(argsInner);
          sub.scanExprUntilEnd(new Set(ctes));
          this.mergeResult(sub.result);
        }
        return;
      }

      if (this.atPunct("(", 1)) {
        const fnName = tok.lower;
        if (tok.kind === "WORD" && NON_FUNC_KEYWORDS.has(fnName)) {
          this.next();
          return;
        }
        this.next(); // fn name
        const argsInner = this.extractBalancedParens();
        if (!SAFE_BUILTIN_FUNCS.has(fnName)) {
          this.markWildcard();
        }
        if (argsInner && argsInner.length > 0) {
          const sub = new SqlParser(argsInner);
          sub.scanExprUntilEnd(new Set(ctes));
          this.mergeResult(sub.result);
        }
        return;
      }
    }

    this.next();
  }
}

/**
 * Parse a SQL string into an ordered array of per-statement results (preserving
 * statement order for multi-statement batches such as `BEGIN; INSERT ...; COMMIT`).
 */
export function parseSqlStatements(sql: string): SqlParseResult[] {
  if (typeof sql !== "string" || sql.trim() === "") {
    return [];
  }
  let tokens: SqlToken[];
  try {
    tokens = tokenizeSql(sql);
  } catch (err) {
    if (err instanceof SqlLexError) {
      const m = emptyMutableResult();
      m.wildcardRead = true;
      m.wildcardWrite = true;
      return [freezeResult(m)];
    }
    throw err;
  }
  if (tokens.length === 0) {
    return [];
  }
  const parser = new SqlParser(tokens);
  return parser.parseStatements().map(freezeResult);
}

/**
 * Parse one or more SQL statements into aggregated table reads, writes, reset barriers, and wildcards.
 * Never throws: any lex error or unparseable syntax fails open with wildcardRead & wildcardWrite.
 */
export function parseSql(sql: string): SqlParseResult {
  if (typeof sql !== "string" || sql.trim() === "") {
    return freezeResult(emptyMutableResult());
  }
  let tokens: SqlToken[];
  try {
    tokens = tokenizeSql(sql);
  } catch (err) {
    if (err instanceof SqlLexError) {
      const m = emptyMutableResult();
      m.wildcardRead = true;
      m.wildcardWrite = true;
      return freezeResult(m);
    }
    throw err;
  }
  if (tokens.length === 0) {
    return freezeResult(emptyMutableResult());
  }
  const parser = new SqlParser(tokens);
  return freezeResult(parser.parseAll());
}

export function getAllReadTables(res: SqlParseResult): string[] {
  return res.wildcardRead ? ["*"] : [...res.reads];
}

export function getAllWriteTables(res: SqlParseResult): string[] {
  return res.wildcardWrite ? ["*"] : [...res.writes];
}

// ---------------------------------------------------------------------------
// PostgreSQL System Catalog Introspection Queries & Pure Expansion Model
// ---------------------------------------------------------------------------

export const PG_VIEWS_QUERY =
  "SELECT schemaname, viewname, definition FROM pg_views " +
  "WHERE schemaname NOT IN ('pg_catalog', 'information_schema')";

export const PG_TRIGGERS_QUERY =
  "SELECT n.nspname, c.relname, p.prosrc " +
  "FROM pg_trigger t " +
  "JOIN pg_class c ON c.oid = t.tgrelid " +
  "JOIN pg_namespace n ON n.oid = c.relnamespace " +
  "JOIN pg_proc p ON p.oid = t.tgfoid " +
  "WHERE NOT t.tgisinternal " +
  "AND n.nspname NOT IN ('pg_catalog', 'information_schema')";

export const PG_FK_CONSTRAINTS_QUERY =
  "SELECT " +
  "  tc.table_schema AS child_schema, tc.table_name AS child_table, " +
  "  ccu.table_schema AS parent_schema, ccu.table_name AS parent_table, " +
  "  rc.update_rule, rc.delete_rule " +
  "FROM information_schema.referential_constraints rc " +
  "JOIN information_schema.table_constraints tc " +
  "  ON tc.constraint_name = rc.constraint_name " +
  "  AND tc.constraint_schema = rc.constraint_schema " +
  "JOIN information_schema.constraint_column_usage ccu " +
  "  ON ccu.constraint_name = rc.unique_constraint_name " +
  "  AND ccu.constraint_schema = rc.unique_constraint_schema " +
  "WHERE tc.constraint_type = 'FOREIGN KEY'";

export const MYSQL_VIEWS_QUERY =
  "SELECT TABLE_SCHEMA AS schemaname, TABLE_NAME AS viewname, VIEW_DEFINITION AS definition " +
  "FROM information_schema.VIEWS WHERE TABLE_SCHEMA = DATABASE()";

export const MYSQL_TRIGGERS_QUERY =
  "SELECT EVENT_OBJECT_SCHEMA AS nspname, EVENT_OBJECT_TABLE AS relname, ACTION_STATEMENT AS prosrc " +
  "FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = DATABASE()";

export const MYSQL_FK_CONSTRAINTS_QUERY =
  "SELECT " +
  "  kcu.TABLE_SCHEMA AS child_schema, kcu.TABLE_NAME AS child_table, " +
  "  kcu.REFERENCED_TABLE_SCHEMA AS parent_schema, kcu.REFERENCED_TABLE_NAME AS parent_table, " +
  "  rc.UPDATE_RULE AS update_rule, rc.DELETE_RULE AS delete_rule " +
  "FROM information_schema.REFERENTIAL_CONSTRAINTS rc " +
  "JOIN information_schema.KEY_COLUMN_USAGE kcu " +
  "  ON kcu.CONSTRAINT_SCHEMA = rc.CONSTRAINT_SCHEMA " +
  "  AND kcu.CONSTRAINT_NAME = rc.CONSTRAINT_NAME " +
  "  AND kcu.TABLE_NAME = rc.TABLE_NAME " +
  "WHERE rc.CONSTRAINT_SCHEMA = DATABASE() " +
  "  AND kcu.REFERENCED_TABLE_NAME IS NOT NULL";

const FK_CHILD_MUTATING_RULES = new Set(["CASCADE", "SET NULL", "SET DEFAULT"]);

/**
 * Pure model of SQL view, trigger, and FK cascade/SET NULL/SET DEFAULT/parent dependencies.
 * Used for PostgreSQL, SQLite, and MySQL catalog expansion.
 * If `incomplete` is true, every read/write expansion fails open to wildcard '*'.
 */
export class PgCatalogMetadata {
  readonly viewDeps = new Map<string, Set<string>>();
  readonly triggerTables = new Map<string, Set<string>>();
  readonly fkCascadeChildren = new Map<string, Set<string>>();
  readonly fkParents = new Map<string, Set<string>>();
  incomplete = false;

  addViewRow(schema: string, viewName: string, definition: string): void {
    const vkey = normalizeTableName([schema, viewName]);
    if (!vkey) return;
    const parsed = parseSql(definition);
    this.viewDeps.set(vkey, new Set(parsed.wildcardRead ? ["*"] : parsed.reads));
  }

  addTriggerRow(schema: string, tableName: string, prosrc: string): void {
    const tkey = normalizeTableName([schema, tableName]);
    if (!tkey) return;
    if (prosrc.trim().length > 0) {
      let targets = this.triggerTables.get(tkey);
      if (!targets) {
        targets = new Set<string>();
        this.triggerTables.set(tkey, targets);
      }
      targets.add("*");
    }
  }

  addFkRow(
    childSchema: string,
    childTable: string,
    parentSchema: string,
    parentTable: string,
    updateRule: string,
    deleteRule: string,
  ): void {
    const child = normalizeTableName([childSchema, childTable]);
    const parent = normalizeTableName([parentSchema, parentTable]);
    if (!child || !parent) return;
    let parents = this.fkParents.get(child);
    if (!parents) {
      parents = new Set<string>();
      this.fkParents.set(child, parents);
    }
    parents.add(parent);
    if (
      FK_CHILD_MUTATING_RULES.has(updateRule.toUpperCase()) ||
      FK_CHILD_MUTATING_RULES.has(deleteRule.toUpperCase())
    ) {
      let children = this.fkCascadeChildren.get(parent);
      if (!children) {
        children = new Set<string>();
        this.fkCascadeChildren.set(parent, children);
      }
      children.add(child);
    }
  }

  expandReads(tables: readonly string[]): { tables: string[]; wildcard: boolean } {
    if (this.incomplete) {
      return { tables: ["*"], wildcard: true };
    }
    const expanded = new Set<string>();
    let wildcard = false;
    const queue = [...tables];
    const seen = new Set<string>();
    while (queue.length > 0) {
      const t = queue.pop();
      if (t === undefined) continue;
      if (t === "*") {
        wildcard = true;
        continue;
      }
      if (seen.has(t)) continue;
      seen.add(t);
      expanded.add(t);
      const deps = this.viewDeps.get(t);
      if (deps) {
        for (const d of deps) {
          if (d === "*") wildcard = true;
          else if (!seen.has(d)) queue.push(d);
        }
      }
    }
    return {
      tables: wildcard ? ["*"] : [...expanded].sort(),
      wildcard,
    };
  }

  expandWrites(tables: readonly string[]): {
    writes: string[];
    extraReads: string[];
    wildcard: boolean;
  } {
    if (this.incomplete) {
      return { writes: ["*"], extraReads: ["*"], wildcard: true };
    }
    const expandedWrites = new Set<string>();
    const extraReads = new Set<string>();
    let wildcard = false;
    const queue = [...tables];
    const seen = new Set<string>();
    while (queue.length > 0) {
      const t = queue.pop();
      if (t === undefined) continue;
      if (t === "*") {
        wildcard = true;
        continue;
      }
      if (seen.has(t)) continue;
      seen.add(t);
      expandedWrites.add(t);

      const trigTargets = this.triggerTables.get(t);
      if (trigTargets) {
        for (const target of trigTargets) {
          if (target === "*") wildcard = true;
          else if (!seen.has(target)) queue.push(target);
        }
      }

      const cascadeChildren = this.fkCascadeChildren.get(t);
      if (cascadeChildren) {
        for (const child of cascadeChildren) {
          if (!seen.has(child)) queue.push(child);
        }
      }

      const parents = this.fkParents.get(t);
      if (parents) {
        for (const parent of parents) {
          extraReads.add(parent);
        }
      }

      const viewBases = this.viewDeps.get(t);
      if (viewBases) {
        for (const base of viewBases) {
          if (base === "*") wildcard = true;
          else if (!seen.has(base)) queue.push(base);
        }
      }
    }
    return {
      writes: wildcard ? ["*"] : [...expandedWrites].sort(),
      extraReads: wildcard ? ["*"] : [...extraReads].sort(),
      wildcard,
    };
  }
}
