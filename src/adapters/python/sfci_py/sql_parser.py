"""
Pure-Python SQL table parser, PostgreSQL catalog introspector, and DB driver hooks.

Covers:
  - Structured lexer + recursive parser for SELECT / INSERT / UPDATE / DELETE / MERGE /
    JOIN / WITH CTEs / subqueries / TRUNCATE / DROP SCHEMA CASCADE.
  - Fail-open wildcard '*' on DDL, CALL, DO, EXECUTE, UDFs, and unparseable SQL.
  - Dynamic memoized sqlite3.Connection subclass factory chaining user set_authorizer.
  - Hooks for psycopg, psycopg2, psycopg_pool, and asyncpg with boot-time pg_trigger,
    pg_views, and referential_constraints introspection.
"""
from __future__ import annotations

import contextvars
import functools
import hashlib
import os
import sqlite3
import sqlite3.dbapi2
import sys
import threading
from dataclasses import dataclass, field
from typing import Any, Callable

# ---------------------------------------------------------------------------
# SQL Lexer
# ---------------------------------------------------------------------------

_TOK_WORD = "WORD"
_TOK_QUOTED = "QUOTED"
_TOK_STRING = "STRING"
_TOK_NUMBER = "NUMBER"
_TOK_PUNCT = "PUNCT"
_TOK_OP = "OP"
_TOK_PARAM = "PARAM"

_PUNCT_CHARS = set("(),;.")

# Pure built-in SQL functions that cannot read or mutate database tables.
_SAFE_BUILTIN_FUNCS = frozenset(
    {
        # Aggregates & window
        "count", "sum", "avg", "min", "max", "array_agg", "string_agg", "bool_and",
        "bool_or", "bit_and", "bit_or", "json_agg", "jsonb_agg", "json_object_agg",
        "jsonb_object_agg", "row_number", "rank", "dense_rank", "ntile", "lag", "lead",
        "first_value", "last_value", "nth_value", "percent_rank", "cume_dist", "every",
        "group_concat", "total",
        # Null / conditional / casting
        "coalesce", "nullif", "greatest", "least", "cast", "try_cast", "ifnull", "iif",
        "typeof", "pg_typeof",
        # String
        "lower", "upper", "initcap", "length", "char_length", "character_length",
        "octet_length", "bit_length", "trim", "ltrim", "rtrim", "btrim", "substr",
        "substring", "left", "right", "concat", "concat_ws", "replace", "translate",
        "reverse", "repeat", "lpad", "rpad", "position", "strpos", "instr", "split_part",
        "regexp_replace", "regexp_match", "regexp_matches", "format", "md5", "encode",
        "decode", "ascii", "chr", "quote_ident", "quote_literal", "quote_nullable",
        "to_char", "to_number", "to_date", "to_timestamp", "overlay", "starts_with",
        # Math
        "abs", "ceil", "ceiling", "floor", "round", "trunc", "mod", "power", "pow",
        "sqrt", "cbrt", "exp", "ln", "log", "log10", "sign", "random", "div", "gcd",
        "lcm", "pi", "sin", "cos", "tan", "asin", "acos", "atan", "atan2", "degrees",
        "radians", "width_bucket",
        # Date / time
        "now", "current_date", "current_time", "current_timestamp", "localtime",
        "localtimestamp", "clock_timestamp", "statement_timestamp", "transaction_timestamp",
        "date_trunc", "date_part", "extract", "age", "make_date", "make_time",
        "make_timestamp", "make_timestamptz", "make_interval", "isfinite", "justify_days",
        "justify_hours", "justify_interval", "strftime", "datetime", "date", "time",
        "julianday", "unixepoch",
        # JSON / array / misc
        "json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array",
        "to_json", "to_jsonb", "row_to_json", "array_to_json", "json_extract_path",
        "json_extract_path_text", "jsonb_extract_path", "jsonb_extract_path_text",
        "json_typeof", "jsonb_typeof", "json_array_length", "jsonb_array_length",
        "jsonb_set", "jsonb_insert", "jsonb_strip_nulls", "json_strip_nulls",
        "json_extract", "json_object", "json_array", "json_type", "json_valid",
        "array_length", "array_upper", "array_lower", "array_ndims", "cardinality",
        "array_append", "array_prepend", "array_cat", "array_remove", "array_replace",
        "array_position", "array_positions", "array_to_string", "string_to_array",
        "unnest", "generate_series", "generate_subscripts", "json_each", "jsonb_each",
        "json_each_text", "jsonb_each_text", "json_array_elements", "jsonb_array_elements",
        "json_array_elements_text", "jsonb_array_elements_text", "json_object_keys",
        "jsonb_object_keys", "json_to_record", "jsonb_to_record", "json_to_recordset",
        "jsonb_to_recordset", "string_to_table", "regexp_split_to_table",
        "gen_random_uuid", "uuid_generate_v4", "exists", "any", "some", "all", "values",
        "inet_client_addr", "version", "current_schema", "current_schemas",
        "current_database", "current_user", "session_user",
    }
)

# Keywords that can precede '(' without being a function call.
_NON_FUNC_KEYWORDS = frozenset(
    {
        "select", "from", "where", "and", "or", "not", "in", "as", "on", "using",
        "join", "inner", "left", "right", "full", "outer", "cross", "natural",
        "having", "group", "order", "by", "limit", "offset", "union", "intersect",
        "except", "all", "distinct", "case", "when", "then", "else", "end",
        "between", "like", "ilike", "similar", "is", "null", "true", "false",
        "values", "set", "into", "table", "only", "returning", "conflict", "do",
        "with", "recursive", "materialized", "lateral", "over", "partition",
        "filter", "within", "check", "constraint", "primary", "foreign", "key",
        "references", "unique", "index", "default", "cast", "extract", "overlay",
        "substring", "trim", "position", "any", "some", "exists", "array", "row",
        "interval", "timestamp", "timestamptz", "varchar", "char", "character",
        "numeric", "decimal", "integer", "int", "bigint", "smallint", "boolean",
        "bool", "text", "bytea", "json", "jsonb", "uuid", "float", "double",
        "precision", "real", "time", "timetz", "bit", "varbit",
    }
)

# Keywords that terminate a FROM/JOIN table reference or alias.
_CLAUSE_STOP_KEYWORDS = frozenset(
    {
        "where", "group", "having", "order", "limit", "offset", "fetch", "for",
        "union", "intersect", "except", "window", "returning", "set", "values",
        "on", "using", "join", "inner", "left", "right", "full", "cross",
        "natural", "outer", "straight_join", "into", "when", "then", "else",
        "end", "do",
    }
)

_JOIN_START_KEYWORDS = frozenset(
    {"join", "inner", "left", "right", "full", "cross", "natural", "straight_join"}
)

_SAFE_SET_RETURNING_FUNCS = frozenset(
    {
        "unnest", "generate_series", "generate_subscripts", "json_each", "jsonb_each",
        "json_each_text", "jsonb_each_text", "json_array_elements", "jsonb_array_elements",
        "json_array_elements_text", "jsonb_array_elements_text", "json_object_keys",
        "jsonb_object_keys", "json_to_record", "jsonb_to_record", "json_to_recordset",
        "jsonb_to_recordset", "string_to_table", "regexp_split_to_table", "values",
    }
)


class _SqlLexError(Exception):
    pass


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str
    lower: str


def _tokenize_sql(sql: str) -> list[_Token]:
    """Tokenize SQL text into a flat token stream, stripping comments."""
    tokens: list[_Token] = []
    n = len(sql)
    i = 0

    while i < n:
        ch = sql[i]

        # Whitespace
        if ch.isspace():
            i += 1
            continue

        # Line comment: -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue

        # Block comment (supports PostgreSQL nesting): /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                raise _SqlLexError("unterminated block comment")
            continue

        # PostgreSQL E'...' escaped string literal
        if ch in ("E", "e", "B", "b", "X", "x", "U", "u") and i + 1 < n and sql[i + 1] == "'":
            is_escape = ch in ("E", "e")
            i += 2
            buf: list[str] = []
            closed = False
            while i < n:
                c = sql[i]
                if is_escape and c == "\\" and i + 1 < n:
                    buf.append(sql[i + 1])
                    i += 2
                elif c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        buf.append("'")
                        i += 2
                    else:
                        i += 1
                        closed = True
                        break
                else:
                    buf.append(c)
                    i += 1
            if not closed:
                raise _SqlLexError("unterminated string literal")
            s = "".join(buf)
            tokens.append(_Token(_TOK_STRING, s, s.lower()))
            continue

        # Standard single-quoted string literal
        if ch == "'":
            i += 1
            buf = []
            closed = False
            while i < n:
                c = sql[i]
                if c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        buf.append("'")
                        i += 2
                    else:
                        i += 1
                        closed = True
                        break
                else:
                    buf.append(c)
                    i += 1
            if not closed:
                raise _SqlLexError("unterminated string literal")
            s = "".join(buf)
            tokens.append(_Token(_TOK_STRING, s, s.lower()))
            continue

        # Double-quoted identifier
        if ch == '"':
            i += 1
            buf = []
            closed = False
            while i < n:
                c = sql[i]
                if c == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        buf.append('"')
                        i += 2
                    else:
                        i += 1
                        closed = True
                        break
                else:
                    buf.append(c)
                    i += 1
            if not closed:
                raise _SqlLexError("unterminated double-quoted identifier")
            ident = "".join(buf)
            tokens.append(_Token(_TOK_QUOTED, ident, ident.lower()))
            continue

        # Backtick-quoted identifier
        if ch == "`":
            i += 1
            buf = []
            closed = False
            while i < n:
                c = sql[i]
                if c == "`":
                    if i + 1 < n and sql[i + 1] == "`":
                        buf.append("`")
                        i += 2
                    else:
                        i += 1
                        closed = True
                        break
                else:
                    buf.append(c)
                    i += 1
            if not closed:
                raise _SqlLexError("unterminated backtick identifier")
            ident = "".join(buf)
            tokens.append(_Token(_TOK_QUOTED, ident, ident.lower()))
            continue

        # PostgreSQL dollar-quoted string ($tag$...$tag$) or positional param ($1)
        if ch == "$":
            j = i + 1
            if j < n and sql[j].isdigit():
                while j < n and sql[j].isdigit():
                    j += 1
                val = sql[i:j]
                tokens.append(_Token(_TOK_PARAM, val, val))
                i = j
                continue
            if j < n and (sql[j] == "$" or sql[j].isalpha() or sql[j] == "_"):
                while j < n and (sql[j].isalnum() or sql[j] == "_"):
                    j += 1
                if j < n and sql[j] == "$":
                    tag = sql[i : j + 1]
                    end = sql.find(tag, j + 1)
                    if end == -1:
                        raise _SqlLexError("unterminated dollar-quoted string")
                    body = sql[j + 1 : end]
                    tokens.append(_Token(_TOK_STRING, body, body.lower()))
                    i = end + len(tag)
                    continue
            tokens.append(_Token(_TOK_OP, "$", "$"))
            i += 1
            continue

        # Punctuation
        if ch in _PUNCT_CHARS:
            tokens.append(_Token(_TOK_PUNCT, ch, ch))
            i += 1
            continue

        # Python DB-API %(name)s or %s placeholders
        if ch == "%" and i + 1 < n:
            if sql[i + 1] == "s":
                tokens.append(_Token(_TOK_PARAM, "%s", "%s"))
                i += 2
                continue
            if sql[i + 1] == "(":
                close = sql.find(")s", i + 2)
                if close != -1:
                    val = sql[i : close + 2]
                    tokens.append(_Token(_TOK_PARAM, val, val))
                    i = close + 2
                    continue

        # Named param :name or cast ::
        if ch == ":":
            if i + 1 < n and sql[i + 1] == ":":
                tokens.append(_Token(_TOK_OP, "::", "::"))
                i += 2
                continue
            if i + 1 < n and (sql[i + 1].isalpha() or sql[i + 1] == "_"):
                j = i + 2
                while j < n and (sql[j].isalnum() or sql[j] == "_"):
                    j += 1
                val = sql[i:j]
                tokens.append(_Token(_TOK_PARAM, val, val))
                i = j
                continue

        # Numbers
        if ch.isdigit():
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "."):
                j += 1
            val = sql[i:j]
            tokens.append(_Token(_TOK_NUMBER, val, val))
            i = j
            continue

        # Words (keywords / unquoted identifiers)
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] in ("_", "$")):
                j += 1
            val = sql[i:j]
            tokens.append(_Token(_TOK_WORD, val, val.lower()))
            i = j
            continue

        # Other operators
        tokens.append(_Token(_TOK_OP, ch, ch))
        i += 1

    return tokens


# ---------------------------------------------------------------------------
# SQL Parser
# ---------------------------------------------------------------------------


@dataclass
class SqlParseResult:
    reads: set[str] = field(default_factory=set)
    writes: set[str] = field(default_factory=set)
    resets: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)
    wildcard_read: bool = False
    wildcard_write: bool = False
    is_ddl: bool = False
    tx_control: str | None = None  # "begin" | "commit" | "rollback" | None

    @property
    def all_read_tables(self) -> set[str]:
        if self.wildcard_read:
            return {"*"}
        return set(self.reads)

    @property
    def all_write_tables(self) -> set[str]:
        if self.wildcard_write:
            return {"*"}
        return set(self.writes)

    def mark_wildcard(self) -> None:
        self.wildcard_read = True
        self.wildcard_write = True


def _normalize_table_name(parts: list[str]) -> str:
    cleaned = [p.strip().lower() for p in parts if p.strip()]
    if len(cleaned) == 2 and cleaned[0] == "public":
        return cleaned[1]
    return ".".join(cleaned)


class _SqlParser:
    def __init__(self, tokens: list[_Token]):
        self.tokens = tokens
        self.pos = 0
        self.n = len(tokens)
        self.result = SqlParseResult()

    def _peek(self, offset: int = 0) -> _Token | None:
        idx = self.pos + offset
        if 0 <= idx < self.n:
            return self.tokens[idx]
        return None

    def _next(self) -> _Token | None:
        tok = self._peek()
        if tok is not None:
            self.pos += 1
        return tok

    def _at_word(self, word: str, offset: int = 0) -> bool:
        tok = self._peek(offset)
        return tok is not None and tok.kind == _TOK_WORD and tok.lower == word

    def _at_punct(self, ch: str, offset: int = 0) -> bool:
        tok = self._peek(offset)
        return tok is not None and tok.kind == _TOK_PUNCT and tok.value == ch

    def _match_word(self, word: str) -> bool:
        if self._at_word(word):
            self.pos += 1
            return True
        return False

    def _match_punct(self, ch: str) -> bool:
        if self._at_punct(ch):
            self.pos += 1
            return True
        return False

    def _is_ident(self, tok: _Token | None) -> bool:
        return tok is not None and tok.kind in (_TOK_WORD, _TOK_QUOTED)

    def _read_table_name(self) -> str | None:
        tok = self._peek()
        if not self._is_ident(tok):
            return None
        assert tok is not None
        if tok.kind == _TOK_WORD and tok.lower in _CLAUSE_STOP_KEYWORDS:
            return None
        parts = [tok.lower]
        self.pos += 1
        while self._at_punct(".") and self._is_ident(self._peek(1)):
            self.pos += 1  # consume '.'
            nxt = self._next()
            assert nxt is not None
            parts.append(nxt.lower)
        return _normalize_table_name(parts)

    def _extract_balanced_parens(self) -> list[_Token] | None:
        """Consume '(' ... ')' and return the inner tokens, or None if unbalanced."""
        if not self._match_punct("("):
            return None
        depth = 1
        inner: list[_Token] = []
        while self.pos < self.n:
            tok = self._next()
            assert tok is not None
            if tok.kind == _TOK_PUNCT and tok.value == "(":
                depth += 1
                inner.append(tok)
            elif tok.kind == _TOK_PUNCT and tok.value == ")":
                depth -= 1
                if depth == 0:
                    return inner
                inner.append(tok)
            else:
                inner.append(tok)
        self.result.mark_wildcard()
        return None

    def _record_read(self, name: str, ctes: set[str]) -> None:
        if name and name not in ctes:
            self.result.reads.add(name)

    def _record_write(self, name: str) -> None:
        if name:
            self.result.writes.add(name)

    def parse_all(self) -> SqlParseResult:
        while self.pos < self.n:
            while self._match_punct(";"):
                pass
            if self.pos >= self.n:
                break
            stmt_tokens: list[_Token] = []
            depth = 0
            while self.pos < self.n:
                tok = self._next()
                assert tok is not None
                if tok.kind == _TOK_PUNCT and tok.value == "(":
                    depth += 1
                elif tok.kind == _TOK_PUNCT and tok.value == ")":
                    depth = max(0, depth - 1)
                elif tok.kind == _TOK_PUNCT and tok.value == ";" and depth == 0:
                    break
                stmt_tokens.append(tok)
            if stmt_tokens:
                sub = _SqlParser(stmt_tokens)
                sub._parse_statement(set())
                self._merge_result(sub.result)
        return self.result

    def _merge_result(self, other: SqlParseResult) -> None:
        self.result.reads.update(other.reads)
        self.result.writes.update(other.writes)
        self.result.resets.extend(other.resets)
        if other.wildcard_read:
            self.result.wildcard_read = True
        if other.wildcard_write:
            self.result.wildcard_write = True
        if other.is_ddl:
            self.result.is_ddl = True
        if other.tx_control is not None:
            self.result.tx_control = other.tx_control

    def _parse_statement(self, outer_ctes: set[str]) -> None:
        tok = self._peek()
        if tok is None:
            return

        # Parenthesized query e.g. (SELECT ...) UNION (SELECT ...)
        if tok.kind == _TOK_PUNCT and tok.value == "(":
            inner = self._extract_balanced_parens()
            if inner is not None:
                sub = _SqlParser(inner)
                sub._parse_statement(set(outer_ctes))
                self._merge_result(sub.result)
                self._parse_set_ops(outer_ctes)
            return

        if tok.kind != _TOK_WORD:
            self.result.mark_wildcard()
            return

        kw = tok.lower
        if kw == "with":
            self._parse_with(outer_ctes)
        elif kw == "select":
            self._parse_select(outer_ctes)
        elif kw == "table":
            self._parse_table_stmt(outer_ctes)
        elif kw == "values":
            self._scan_expr_until_end(outer_ctes)
        elif kw == "insert":
            self._parse_insert(outer_ctes)
        elif kw == "update":
            self._parse_update(outer_ctes)
        elif kw == "delete":
            self._parse_delete(outer_ctes)
        elif kw == "merge":
            self._parse_merge(outer_ctes)
        elif kw == "truncate":
            self._parse_truncate()
        elif kw == "drop":
            self._parse_drop()
        elif kw == "begin":
            self.result.tx_control = "begin"
            return
        elif kw == "start" and self._at_word("transaction", 1):
            self.result.tx_control = "begin"
            return
        elif kw in ("commit", "end"):
            self.result.tx_control = "commit"
            return
        elif kw in ("rollback", "abort"):
            self.result.tx_control = "rollback"
            return
        elif kw in ("savepoint", "release", "set", "reset", "show", "deallocate"):
            return
        elif kw == "explain":
            self._parse_explain(outer_ctes)
        elif kw in ("create", "alter"):
            self.result.is_ddl = True
            self.result.mark_wildcard()
        elif kw in (
            "call", "do", "execute", "prepare", "grant", "revoke",
            "copy", "vacuum", "analyze", "cluster", "reindex", "lock", "refresh",
            "listen", "notify", "replace",
        ):
            self.result.mark_wildcard()
        else:
            self.result.mark_wildcard()

    def _parse_table_stmt(self, outer_ctes: set[str]) -> None:
        self._next()  # TABLE
        self._match_word("only")
        name = self._read_table_name()
        if name is None:
            self.result.mark_wildcard()
            return
        self._record_read(name, outer_ctes)
        self._parse_set_ops(outer_ctes)

    def _parse_explain(self, outer_ctes: set[str]) -> None:
        self._next()  # EXPLAIN
        # Skip optional parenthesized options EXPLAIN (ANALYZE, BUFFERS) ...
        if self._at_punct("("):
            self._extract_balanced_parens()
        else:
            while self._peek() is not None and self._peek().kind == _TOK_WORD and self._peek().lower in (
                "analyze", "analyse", "verbose", "costs", "settings", "buffers", "wal", "timing", "summary", "format"
            ):
                self._next()
        self._parse_statement(outer_ctes)

    def _parse_with(self, outer_ctes: set[str]) -> None:
        self._next()  # WITH
        self._match_word("recursive")
        ctes = set(outer_ctes)

        while self.pos < self.n:
            cte_tok = self._peek()
            if not self._is_ident(cte_tok):
                self.result.mark_wildcard()
                return
            assert cte_tok is not None
            cte_name = cte_tok.lower
            self.pos += 1
            # Optional column list: cte_name(c1, c2)
            if self._at_punct("("):
                self._extract_balanced_parens()
            if not self._match_word("as"):
                self.result.mark_wildcard()
                return
            # Optional NOT MATERIALIZED / MATERIALIZED
            if self._match_word("not"):
                self._match_word("materialized")
            else:
                self._match_word("materialized")
            body = self._extract_balanced_parens()
            if body is None:
                self.result.mark_wildcard()
                return
            sub = _SqlParser(body)
            sub._parse_statement(set(ctes))
            self._merge_result(sub.result)
            ctes.add(cte_name)
            # Optional SEARCH / CYCLE clauses
            while self._at_word("search") or self._at_word("cycle"):
                while self.pos < self.n and not self._at_punct(",") and not self._at_word("select") and not self._at_word("insert") and not self._at_word("update") and not self._at_word("delete") and not self._at_word("merge"):
                    self._next()
            if not self._match_punct(","):
                break

        self._parse_statement(ctes)

    def _parse_select(self, ctes: set[str]) -> None:
        self._next()  # SELECT
        # Scan projection list up to top-level FROM or set-op / end
        prev_was_distinct = False
        while self.pos < self.n:
            if self._at_word("into"):
                self._next()  # INTO
                while self._peek() is not None and self._peek().kind == _TOK_WORD and self._peek().lower in (
                    "temporary", "temp", "unlogged", "table"
                ):
                    self._next()
                into_target = self._read_table_name()
                if into_target is not None:
                    self._record_write(into_target)
                else:
                    self.result.mark_wildcard()
                prev_was_distinct = False
                continue
            if self._at_word("from") and not prev_was_distinct:
                self._next()
                self._parse_from_clause(ctes)
                break
            cur_tok = self._peek()
            is_distinct_kw = cur_tok is not None and cur_tok.kind == _TOK_WORD and cur_tok.lower == "distinct"
            if self._at_word("union") or self._at_word("intersect") or self._at_word("except"):
                self._parse_set_ops(ctes)
                return
            self._consume_expr_token(ctes)
            prev_was_distinct = is_distinct_kw

        # Scan remaining clauses (WHERE, GROUP BY, HAVING, ORDER BY, etc.)
        while self.pos < self.n:
            if self._at_word("union") or self._at_word("intersect") or self._at_word("except"):
                self._parse_set_ops(ctes)
                return
            self._consume_expr_token(ctes)

    def _parse_set_ops(self, ctes: set[str]) -> None:
        while self._at_word("union") or self._at_word("intersect") or self._at_word("except"):
            self._next()
            self._match_word("all") or self._match_word("distinct")
            self._parse_statement(ctes)

    def _parse_from_clause(self, ctes: set[str]) -> None:
        while self.pos < self.n:
            self._parse_table_factor(ctes)
            # Parse any chained JOINs
            while self.pos < self.n and self._peek() is not None and self._peek().kind == _TOK_WORD and self._peek().lower in _JOIN_START_KEYWORDS:
                self._consume_join_keywords()
                self._parse_table_factor(ctes)
                # Optional ON / USING condition
                if self._match_word("on"):
                    self._scan_join_condition(ctes)
                elif self._match_word("using"):
                    if self._at_punct("("):
                        self._extract_balanced_parens()
            if self._match_punct(","):
                continue
            break

    def _consume_join_keywords(self) -> None:
        while self.pos < self.n:
            tok = self._peek()
            if tok is not None and tok.kind == _TOK_WORD and tok.lower in (
                "inner", "left", "right", "full", "outer", "cross", "natural", "join", "straight_join"
            ):
                self._next()
                if tok.lower in ("join", "straight_join"):
                    break
            else:
                break

    def _scan_join_condition(self, ctes: set[str]) -> None:
        while self.pos < self.n:
            tok = self._peek()
            if tok is None:
                break
            if tok.kind == _TOK_PUNCT and tok.value == ",":
                break
            if tok.kind == _TOK_WORD and (tok.lower in _CLAUSE_STOP_KEYWORDS or tok.lower in _JOIN_START_KEYWORDS):
                break
            self._consume_expr_token(ctes)

    def _parse_table_factor(self, ctes: set[str]) -> None:
        self._match_word("lateral")
        self._match_word("only")

        if self._at_punct("("):
            inner = self._extract_balanced_parens()
            if inner is not None:
                sub = _SqlParser(inner)
                if inner and inner[0].kind == _TOK_WORD and inner[0].lower in ("select", "with", "values", "table"):
                    sub._parse_statement(set(ctes))
                else:
                    # Parenthesized join group e.g. FROM (a JOIN b ON ...)
                    sub._parse_from_clause(set(ctes))
                self._merge_result(sub.result)
            self._skip_optional_alias()
            return

        name = self._read_table_name()
        if name is None:
            return

        # Table-valued function in FROM: e.g. FROM unnest(...) vs FROM my_udf(...)
        if self._at_punct("("):
            args_tokens = self._extract_balanced_parens()
            if name not in _SAFE_SET_RETURNING_FUNCS:
                # Unknown table-valued UDF may read or write arbitrary tables
                self.result.mark_wildcard()
            elif args_tokens:
                sub = _SqlParser(args_tokens)
                sub._scan_expr_until_end(set(ctes))
                self._merge_result(sub.result)
            self._skip_optional_alias()
            return

        self._record_read(name, ctes)
        self._skip_optional_alias()

    def _skip_optional_alias(self) -> None:
        if self._match_word("as"):
            if self._is_ident(self._peek()):
                self._next()
            if self._at_punct("("):
                self._extract_balanced_parens()
            return
        tok = self._peek()
        if self._is_ident(tok):
            assert tok is not None
            if tok.kind == _TOK_WORD and (tok.lower in _CLAUSE_STOP_KEYWORDS or tok.lower in _JOIN_START_KEYWORDS):
                return
            self._next()
            if self._at_punct("("):
                self._extract_balanced_parens()

    def _parse_insert(self, ctes: set[str]) -> None:
        self._next()  # INSERT
        self._match_word("or")  # SQLite INSERT OR REPLACE/IGNORE
        if self._peek() is not None and self._peek().kind == _TOK_WORD and self._peek().lower in (
            "abort", "fail", "ignore", "replace", "rollback"
        ):
            self._next()
        self._match_word("into")
        self._match_word("only")
        target = self._read_table_name()
        if target is None:
            self.result.mark_wildcard()
            return
        self._record_write(target)
        # Optional alias
        if self._match_word("as") and self._is_ident(self._peek()):
            self._next()
        # Optional column list
        if self._at_punct("("):
            # Peek if it's (SELECT ...) vs (col1, col2)
            saved = self.pos
            inner = self._extract_balanced_parens()
            if inner and inner[0].kind == _TOK_WORD and inner[0].lower in ("select", "with"):
                self.pos = saved
        # Remaining: VALUES (...), SELECT ..., WITH ..., ON CONFLICT ..., RETURNING ...
        while self.pos < self.n:
            if self._at_word("select"):
                self._parse_select(ctes)
                return
            if self._at_word("with"):
                self._parse_with(ctes)
                return
            self._consume_expr_token(ctes)

    def _parse_update(self, ctes: set[str]) -> None:
        self._next()  # UPDATE
        self._match_word("only")
        target = self._read_table_name()
        if target is None:
            self.result.mark_wildcard()
            return
        self._record_write(target)
        self._record_read(target, ctes)
        self._skip_optional_alias()
        while self.pos < self.n:
            if self._at_word("from"):
                self._next()
                self._parse_from_clause(ctes)
                continue
            self._consume_expr_token(ctes)

    def _parse_delete(self, ctes: set[str]) -> None:
        self._next()  # DELETE
        self._match_word("from")
        self._match_word("only")
        target = self._read_table_name()
        if target is None:
            self.result.mark_wildcard()
            return
        self._record_write(target)
        self._skip_optional_alias()
        while self.pos < self.n:
            if self._at_word("using"):
                self._next()
                self._parse_from_clause(ctes)
                continue
            if self._at_word("where"):
                self._record_read(target, ctes)
            self._consume_expr_token(ctes)

    def _parse_merge(self, ctes: set[str]) -> None:
        self._next()  # MERGE
        self._match_word("into")
        self._match_word("only")
        target = self._read_table_name()
        if target is None:
            self.result.mark_wildcard()
            return
        self._record_write(target)
        self._record_read(target, ctes)
        self._skip_optional_alias()
        while self.pos < self.n:
            if self._at_word("using"):
                self._next()
                self._parse_table_factor(ctes)
                continue
            self._consume_expr_token(ctes)

    def _parse_truncate(self) -> None:
        self._next()  # TRUNCATE
        self._match_word("table")
        tables: list[str] = []
        cascade = False
        while self.pos < self.n:
            self._match_word("only")
            if self._at_word("restart") or self._at_word("continue"):
                self._next()
                self._match_word("identity")
                continue
            if self._match_word("cascade"):
                cascade = True
                continue
            if self._match_word("restrict"):
                continue
            name = self._read_table_name()
            if name is not None:
                tables.append(name)
                self._record_write(name)
                self._match_punct(",")
            else:
                self._next()
        if cascade:
            self.result.wildcard_write = True
        if tables:
            # Scope the reset barrier strictly to the explicitly named tables (never '*'
            # on TRUNCATE ... CASCADE so unrelated tables never lose causal write links).
            self.result.resets.append(("truncate", tuple(sorted(set(tables)))))
        else:
            self.result.wildcard_write = True

    def _parse_drop(self) -> None:
        self._next()  # DROP
        self.result.is_ddl = True
        if self._match_word("schema"):
            self._match_word("if")
            self._match_word("exists")
            schemas: list[str] = []
            has_cascade = False
            while self.pos < self.n:
                if self._match_word("cascade"):
                    has_cascade = True
                    continue
                if self._match_word("restrict"):
                    continue
                if self._match_punct(","):
                    continue
                tok = self._peek()
                if self._is_ident(tok):
                    assert tok is not None
                    schemas.append(tok.lower)
                    self._next()
                else:
                    self._next()
            self.result.wildcard_write = True
            # Only emit a '*' reset barrier when dropping the default 'public' schema;
            # dropping a scratch schema like tmp_x must NOT clear causal links on unrelated tables.
            if has_cascade and "public" in schemas:
                self.result.resets.append(("drop_schema_cascade", ("*",)))
            return
        self.result.mark_wildcard()

    def _scan_expr_until_end(self, ctes: set[str]) -> None:
        while self.pos < self.n:
            self._consume_expr_token(ctes)

    def _consume_expr_token(self, ctes: set[str]) -> None:
        tok = self._peek()
        if tok is None:
            return

        # Parenthesized subquery or grouped expression
        if tok.kind == _TOK_PUNCT and tok.value == "(":
            inner = self._extract_balanced_parens()
            if inner:
                sub = _SqlParser(inner)
                if inner[0].kind == _TOK_WORD and inner[0].lower in ("select", "with", "values", "table"):
                    sub._parse_statement(set(ctes))
                else:
                    sub._scan_expr_until_end(set(ctes))
                self._merge_result(sub.result)
            return

        # Function call check: word(...) or schema.func(...)
        if self._is_ident(tok):
            # Lookahead for dotted name + '('
            if (
                self._at_punct(".", 1)
                and self._is_ident(self._peek(2))
                and self._at_punct("(", 3)
            ):
                schema_name = tok.lower
                fn_tok = self._peek(2)
                assert fn_tok is not None
                fn_name = fn_tok.lower
                self.pos += 3
                args_inner = self._extract_balanced_parens()
                if schema_name != "pg_catalog" or fn_name not in _SAFE_BUILTIN_FUNCS:
                    # Schema-qualified UDF call -> fail open
                    self.result.mark_wildcard()
                if args_inner:
                    sub = _SqlParser(args_inner)
                    sub._scan_expr_until_end(set(ctes))
                    self._merge_result(sub.result)
                return

            if self._at_punct("(", 1):
                fn_name = tok.lower
                if tok.kind == _TOK_WORD and fn_name in _NON_FUNC_KEYWORDS:
                    self._next()
                    return
                self._next()  # consume fn name
                args_inner = self._extract_balanced_parens()
                if fn_name not in _SAFE_BUILTIN_FUNCS:
                    # Unknown UDF call in SQL expression -> fail open
                    self.result.mark_wildcard()
                if args_inner:
                    sub = _SqlParser(args_inner)
                    sub._scan_expr_until_end(set(ctes))
                    self._merge_result(sub.result)
                return

        self._next()


def parse_sql(sql: str) -> SqlParseResult:
    """Parse one or more SQL statements into table reads, writes, reset barriers, and wildcards."""
    if not isinstance(sql, str) or not sql.strip():
        return SqlParseResult()
    try:
        tokens = _tokenize_sql(sql)
    except _SqlLexError:
        res = SqlParseResult()
        res.mark_wildcard()
        return res
    if not tokens:
        return SqlParseResult()
    parser = _SqlParser(tokens)
    return parser.parse_all()


# ---------------------------------------------------------------------------
# PostgreSQL Boot-Time Catalog Introspection
# ---------------------------------------------------------------------------


@dataclass
class PgCatalogMetadata:
    """Trigger, view, and FK-cascade dependencies introspected from PostgreSQL system catalogs."""

    # view_name -> set of underlying base tables (or {'*'} if unparseable)
    view_deps: dict[str, set[str]] = field(default_factory=dict)
    # table_name -> list of trigger function names / bodies (non-empty triggers expand writes)
    trigger_tables: dict[str, set[str]] = field(default_factory=dict)
    # parent_table -> set of child tables with ON DELETE/UPDATE CASCADE
    fk_cascade_children: dict[str, set[str]] = field(default_factory=dict)
    # child_table -> set of referenced parent tables (FK integrity reads)
    fk_parents: dict[str, set[str]] = field(default_factory=dict)
    # True when any catalog query failed; forces fail-open wildcard expansion.
    incomplete: bool = False

    def expand_reads(self, tables: set[str]) -> tuple[set[str], bool]:
        """Resolve views transitively to their underlying base tables."""
        if self.incomplete:
            return {"*"}, True
        expanded: set[str] = set()
        wildcard = False
        queue = list(tables)
        seen: set[str] = set()
        while queue:
            t = queue.pop()
            if t == "*":
                wildcard = True
                continue
            if t in seen:
                continue
            seen.add(t)
            expanded.add(t)
            deps = self.view_deps.get(t)
            if deps:
                for d in deps:
                    if d == "*":
                        wildcard = True
                    elif d not in seen:
                        queue.append(d)
        return expanded, wildcard

    def expand_writes(self, tables: set[str]) -> tuple[set[str], set[str], bool]:
        """Expand writes across triggers, views, and FK cascades.

        Returns (expanded_writes, extra_reads, wildcard).
        """
        if self.incomplete:
            return {"*"}, {"*"}, True
        expanded_writes: set[str] = set()
        extra_reads: set[str] = set()
        wildcard = False
        queue = list(tables)
        seen: set[str] = set()
        while queue:
            t = queue.pop()
            if t == "*":
                wildcard = True
                continue
            if t in seen:
                continue
            seen.add(t)
            expanded_writes.add(t)

            # Active user triggers on table t
            trig_targets = self.trigger_tables.get(t)
            if trig_targets:
                for target in trig_targets:
                    if target == "*":
                        wildcard = True
                    elif target not in seen:
                        queue.append(target)

            # FK cascading children (DELETE/UPDATE on parent cascades to child)
            for child in self.fk_cascade_children.get(t, ()):
                if child not in seen:
                    queue.append(child)

            # FK referenced parents (INSERT/UPDATE on child checks parent existence)
            for parent in self.fk_parents.get(t, ()):
                extra_reads.add(parent)

            # Writable view
            for base in self.view_deps.get(t, ()):
                if base == "*":
                    wildcard = True
                elif base not in seen:
                    queue.append(base)

        return expanded_writes, extra_reads, wildcard


_CATALOG_LOCK = threading.Lock()
_CATALOG_CACHE: dict[str, PgCatalogMetadata] = {}
_IN_CATALOG_INTROSPECTION: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "sfci_in_pg_introspection", default=False
)
_IN_HOOKED_DB_CONNECT: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "sfci_in_hooked_db_connect", default=False
)


def _is_in_introspection() -> bool:
    return _IN_CATALOG_INTROSPECTION.get()


def is_in_hooked_db_connect() -> bool:
    return _IN_HOOKED_DB_CONNECT.get()


def invalidate_pg_catalog(db_instance_id: str) -> None:
    with _CATALOG_LOCK:
        _CATALOG_CACHE.pop(db_instance_id, None)


def introspect_pg_catalog_sync(conn: Any, db_instance_id: str) -> PgCatalogMetadata:
    """Query pg_trigger, pg_views, and referential_constraints once per db_instance_id.

    Invalidated on DDL. Any query failure marks metadata incomplete (fail-open '*')
    and is NOT cached as clean metadata.
    """
    with _CATALOG_LOCK:
        cached = _CATALOG_CACHE.get(db_instance_id)
        if cached is not None:
            return cached

    meta = PgCatalogMetadata()
    tok = _IN_CATALOG_INTROSPECTION.set(True)
    try:
        cur = conn.cursor()
        try:
            # 1. Views -> parse view definitions with sql_parser
            try:
                cur.execute(
                    "SELECT schemaname, viewname, definition FROM pg_views "
                    "WHERE schemaname NOT IN ('pg_catalog', 'information_schema')"
                )
                for schema, viewname, definition in cur.fetchall() or ():
                    vkey = _normalize_table_name([str(schema), str(viewname)])
                    parsed = parse_sql(str(definition or ""))
                    if parsed.wildcard_read:
                        meta.view_deps[vkey] = {"*"}
                    else:
                        meta.view_deps[vkey] = set(parsed.reads)
            except Exception:
                meta.incomplete = True

            # 2. Triggers -> inspect pg_trigger + pg_proc source
            try:
                cur.execute(
                    "SELECT n.nspname, c.relname, p.prosrc "
                    "FROM pg_trigger t "
                    "JOIN pg_class c ON c.oid = t.tgrelid "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "JOIN pg_proc p ON p.oid = t.tgfoid "
                    "WHERE NOT t.tgisinternal "
                    "AND n.nspname NOT IN ('pg_catalog', 'information_schema')"
                )
                for schema, relname, prosrc in cur.fetchall() or ():
                    tkey = _normalize_table_name([str(schema), str(relname)])
                    targets = meta.trigger_tables.setdefault(tkey, set())
                    src_text = str(prosrc or "").strip()
                    if src_text:
                        targets.add("*")
            except Exception:
                meta.incomplete = True

            # 3. Referential constraints (FK cascades + parent checks)
            try:
                cur.execute(
                    "SELECT "
                    "  tc.table_schema, tc.table_name, "
                    "  ccu.table_schema, ccu.table_name, "
                    "  rc.update_rule, rc.delete_rule "
                    "FROM information_schema.referential_constraints rc "
                    "JOIN information_schema.table_constraints tc "
                    "  ON tc.constraint_name = rc.constraint_name "
                    "  AND tc.constraint_schema = rc.constraint_schema "
                    "JOIN information_schema.constraint_column_usage ccu "
                    "  ON ccu.constraint_name = rc.unique_constraint_name "
                    "  AND ccu.constraint_schema = rc.unique_constraint_schema "
                    "WHERE tc.constraint_type = 'FOREIGN KEY'"
                )
                for c_sch, c_tbl, p_sch, p_tbl, upd_rule, del_rule in cur.fetchall() or ():
                    child = _normalize_table_name([str(c_sch), str(c_tbl)])
                    parent = _normalize_table_name([str(p_sch), str(p_tbl)])
                    meta.fk_parents.setdefault(child, set()).add(parent)
                    if str(upd_rule).upper() == "CASCADE" or str(del_rule).upper() == "CASCADE":
                        meta.fk_cascade_children.setdefault(parent, set()).add(child)
            except Exception:
                meta.incomplete = True
        finally:
            try:
                cur.close()
            except Exception:
                pass
    except Exception:
        meta.incomplete = True
    finally:
        _IN_CATALOG_INTROSPECTION.reset(tok)

    if not meta.incomplete:
        with _CATALOG_LOCK:
            _CATALOG_CACHE[db_instance_id] = meta
    return meta


async def introspect_pg_catalog_async(conn: Any, db_instance_id: str) -> PgCatalogMetadata:
    """Async variant of PG catalog introspection for asyncpg / psycopg AsyncConnection."""
    with _CATALOG_LOCK:
        cached = _CATALOG_CACHE.get(db_instance_id)
        if cached is not None:
            return cached

    meta = PgCatalogMetadata()
    tok = _IN_CATALOG_INTROSPECTION.set(True)
    try:
        # Real asyncpg.Connection has BOTH fetch() and cursor(query), so check fetch() first!
        use_fetch = hasattr(conn, "fetch")

        async def _fetch(query: str) -> list[Any]:
            if use_fetch:
                return list(await conn.fetch(query))
            async with conn.cursor() as cur:
                await cur.execute(query)
                return list(await cur.fetchall())

        try:
            rows = await _fetch(
                "SELECT schemaname, viewname, definition FROM pg_views "
                "WHERE schemaname NOT IN ('pg_catalog', 'information_schema')"
            )
            for schema, viewname, definition in rows:
                vkey = _normalize_table_name([str(schema), str(viewname)])
                parsed = parse_sql(str(definition or ""))
                meta.view_deps[vkey] = {"*"} if parsed.wildcard_read else set(parsed.reads)
        except Exception:
            meta.incomplete = True

        try:
            rows = await _fetch(
                "SELECT n.nspname, c.relname, p.prosrc "
                "FROM pg_trigger t "
                "JOIN pg_class c ON c.oid = t.tgrelid "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "JOIN pg_proc p ON p.oid = t.tgfoid "
                "WHERE NOT t.tgisinternal "
                "AND n.nspname NOT IN ('pg_catalog', 'information_schema')"
            )
            for schema, relname, prosrc in rows:
                tkey = _normalize_table_name([str(schema), str(relname)])
                if str(prosrc or "").strip():
                    meta.trigger_tables.setdefault(tkey, set()).add("*")
        except Exception:
            meta.incomplete = True

        try:
            rows = await _fetch(
                "SELECT "
                "  tc.table_schema, tc.table_name, "
                "  ccu.table_schema, ccu.table_name, "
                "  rc.update_rule, rc.delete_rule "
                "FROM information_schema.referential_constraints rc "
                "JOIN information_schema.table_constraints tc "
                "  ON tc.constraint_name = rc.constraint_name "
                "  AND tc.constraint_schema = rc.constraint_schema "
                "JOIN information_schema.constraint_column_usage ccu "
                "  ON ccu.constraint_name = rc.unique_constraint_name "
                "  AND ccu.constraint_schema = rc.unique_constraint_schema "
                "WHERE tc.constraint_type = 'FOREIGN KEY'"
            )
            for c_sch, c_tbl, p_sch, p_tbl, upd_rule, del_rule in rows:
                child = _normalize_table_name([str(c_sch), str(c_tbl)])
                parent = _normalize_table_name([str(p_sch), str(p_tbl)])
                meta.fk_parents.setdefault(child, set()).add(parent)
                if str(upd_rule).upper() == "CASCADE" or str(del_rule).upper() == "CASCADE":
                    meta.fk_cascade_children.setdefault(parent, set()).add(child)
        except Exception:
            meta.incomplete = True
    except Exception:
        meta.incomplete = True
    finally:
        _IN_CATALOG_INTROSPECTION.reset(tok)

    if not meta.incomplete:
        with _CATALOG_LOCK:
            _CATALOG_CACHE[db_instance_id] = meta
    return meta


def clear_pg_catalog_cache() -> None:
    with _CATALOG_LOCK:
        _CATALOG_CACHE.clear()


# ---------------------------------------------------------------------------
# SQLite Dynamic Subclass Factory & Hooks
# ---------------------------------------------------------------------------

_SQLITE_READ_ACTIONS = {
    getattr(sqlite3, "SQLITE_READ", 20),
    getattr(sqlite3, "SQLITE_SELECT", 21),
}
_SQLITE_WRITE_ACTIONS = {
    getattr(sqlite3, "SQLITE_INSERT", 18),
    getattr(sqlite3, "SQLITE_UPDATE", 23),
    getattr(sqlite3, "SQLITE_DELETE", 9),
}
_SQLITE_DDL_ACTIONS = {
    getattr(sqlite3, "SQLITE_CREATE_INDEX", 1),
    getattr(sqlite3, "SQLITE_CREATE_TABLE", 2),
    getattr(sqlite3, "SQLITE_CREATE_TEMP_INDEX", 3),
    getattr(sqlite3, "SQLITE_CREATE_TEMP_TABLE", 4),
    getattr(sqlite3, "SQLITE_CREATE_TEMP_TRIGGER", 5),
    getattr(sqlite3, "SQLITE_CREATE_TEMP_VIEW", 6),
    getattr(sqlite3, "SQLITE_CREATE_TRIGGER", 7),
    getattr(sqlite3, "SQLITE_CREATE_VIEW", 8),
    getattr(sqlite3, "SQLITE_DROP_INDEX", 10),
    getattr(sqlite3, "SQLITE_DROP_TABLE", 11),
    getattr(sqlite3, "SQLITE_DROP_TEMP_INDEX", 12),
    getattr(sqlite3, "SQLITE_DROP_TEMP_TABLE", 13),
    getattr(sqlite3, "SQLITE_DROP_TEMP_TRIGGER", 14),
    getattr(sqlite3, "SQLITE_DROP_TEMP_VIEW", 15),
    getattr(sqlite3, "SQLITE_DROP_TRIGGER", 16),
    getattr(sqlite3, "SQLITE_DROP_VIEW", 17),
    getattr(sqlite3, "SQLITE_ALTER_TABLE", 26),
    getattr(sqlite3, "SQLITE_REINDEX", 27),
    getattr(sqlite3, "SQLITE_ANALYZE", 28),
    getattr(sqlite3, "SQLITE_ATTACH", 24),
    getattr(sqlite3, "SQLITE_DETACH", 25),
}

DbEventCallback = Callable[[str, str, list[str], str | None], None]
SocketEventCallback = Callable[[str, int, bool, str | None], None]

_ACTIVE_DB_CALLBACK: DbEventCallback | None = None
_ACTIVE_SOCKET_CALLBACK: SocketEventCallback | None = None
_ORIG_SQLITE_CONNECT = sqlite3.connect
_ORIG_SQLITE_DBAPI2_CONNECT = sqlite3.dbapi2.connect
_SQLITE_HOOKED = False


def compute_sqlite_db_instance_id(database: Any, conn_id: int) -> str:
    """Compute canonical dbInstanceId for a SQLite connection (realpath+inode for files)."""
    raw = database.decode("utf-8", "ignore") if isinstance(database, bytes) else str(database)
    uri_path = raw[len("file:") :].split("?", 1)[0] if raw.startswith("file:") else raw
    if not uri_path or uri_path == ":memory:" or uri_path.startswith(":memory:"):
        return f"sqlite:mem:{conn_id}"
    try:
        real = os.path.realpath(uri_path)
        st = os.stat(real)
        material = f"{real}:{st.st_dev}:{st.st_ino}"
    except OSError:
        material = os.path.abspath(uri_path)
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
    return f"sqlite:{digest}"


@functools.lru_cache(maxsize=64)
def _make_sfci_sqlite_cursor_class(base_cur: type[sqlite3.Cursor]) -> type[sqlite3.Cursor]:
    if not (isinstance(base_cur, type) and issubclass(base_cur, sqlite3.Cursor)):
        base_cur = sqlite3.Cursor

    class SfciCursor(base_cur):  # type: ignore[valid-type, misc]
        def execute(self, sql: str, parameters: Any = (), /) -> Any:
            conn = self.connection
            if hasattr(conn, "_sfci_run_tracked"):
                return conn._sfci_run_tracked(
                    sql, lambda: super(SfciCursor, self).execute(sql, parameters)
                )
            return super().execute(sql, parameters)

        def executemany(self, sql: str, seq_of_parameters: Any, /) -> Any:
            conn = self.connection
            if hasattr(conn, "_sfci_run_tracked"):
                return conn._sfci_run_tracked(
                    sql, lambda: super(SfciCursor, self).executemany(sql, seq_of_parameters)
                )
            return super().executemany(sql, seq_of_parameters)

        def executescript(self, sql_script: str, /) -> Any:
            conn = self.connection
            if hasattr(conn, "_sfci_run_tracked"):
                return conn._sfci_run_tracked(
                    sql_script, lambda: super(SfciCursor, self).executescript(sql_script)
                )
            return super().executescript(sql_script)

    SfciCursor.__name__ = f"Sfci{base_cur.__name__}"
    return SfciCursor


@functools.lru_cache(maxsize=64)
def make_sfci_sqlite_connection_class(base_cls: type[sqlite3.Connection]) -> type[sqlite3.Connection]:
    """Memoized dynamic SfciConnection subclass factory supporting custom factory= classes."""
    if not (isinstance(base_cls, type) and issubclass(base_cls, sqlite3.Connection)):
        base_cls = sqlite3.Connection

    class SfciConnection(base_cls):  # type: ignore[valid-type, misc]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._sfci_user_authorizer: Callable[..., int] | None = None
            self._sfci_db_id: str = ""
            # Maps SQL text -> (reads, writes) observed when sqlite3 prepared the statement,
            # so repeated executions hitting sqlite3's internal statement cache still emit edges.
            self._sfci_stmt_cache: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
            self._sfci_exec_local = threading.local()
            super().__init__(*args, **kwargs)
            db_arg = args[0] if args else kwargs.get("database", ":memory:")
            self._sfci_db_id = compute_sqlite_db_instance_id(db_arg, id(self))
            self._sfci_install_authorizer()

        def _sfci_install_authorizer(self) -> None:
            def _combined_authorizer(
                action_code: int,
                arg1: str | None,
                arg2: str | None,
                dbname: str | None,
                source: str | None,
            ) -> int:
                cb = _ACTIVE_DB_CALLBACK
                rec = getattr(self._sfci_exec_local, "active", None)
                if rec is not None:
                    rec["fired"] = True
                if cb is not None:
                    try:
                        if action_code in _SQLITE_READ_ACTIONS and arg1:
                            tbl = arg1.lower()
                            if rec is not None:
                                rec["reads"].add(tbl)
                            cb(self._sfci_db_id, "read", [tbl], None)
                        elif action_code in _SQLITE_WRITE_ACTIONS and arg1:
                            tbl = arg1.lower()
                            if rec is not None:
                                rec["writes"].add(tbl)
                            cb(self._sfci_db_id, "write", [tbl], None)
                        elif action_code in _SQLITE_DDL_ACTIONS:
                            self._sfci_stmt_cache.clear()
                            if rec is not None:
                                rec["writes"].add("*")
                            cb(self._sfci_db_id, "write", ["*"], None)
                    except Exception:
                        pass
                user_auth = self._sfci_user_authorizer
                if user_auth is not None:
                    return user_auth(action_code, arg1, arg2, dbname, source)
                return sqlite3.SQLITE_OK

            super().set_authorizer(_combined_authorizer)

        def _sfci_run_tracked(self, sql: str, fn: Callable[[], Any]) -> Any:
            prev = getattr(self._sfci_exec_local, "active", None)
            rec: dict[str, Any] = {"fired": False, "reads": set(), "writes": set()}
            self._sfci_exec_local.active = rec
            try:
                res = fn()
            finally:
                self._sfci_exec_local.active = prev

            if rec["fired"]:
                if "*" not in rec["writes"]:
                    self._sfci_stmt_cache[sql] = (frozenset(rec["reads"]), frozenset(rec["writes"]))
            else:
                # Statement cache hit: sqlite3 skipped prepare/authorizer -> replay cached or parsed edges!
                cb = _ACTIVE_DB_CALLBACK
                if cb is not None:
                    cached = self._sfci_stmt_cache.get(sql)
                    if cached is not None:
                        c_reads, c_writes = cached
                        if c_reads:
                            cb(self._sfci_db_id, "read", sorted(c_reads), None)
                        if c_writes:
                            cb(self._sfci_db_id, "write", sorted(c_writes), None)
                    else:
                        parsed = parse_sql(sql)
                        r_tbls = parsed.all_read_tables
                        w_tbls = parsed.all_write_tables
                        if r_tbls:
                            cb(self._sfci_db_id, "read", sorted(r_tbls), None)
                        if w_tbls:
                            cb(self._sfci_db_id, "write", sorted(w_tbls), None)
            return res

        def cursor(self, factory: Any = sqlite3.Cursor) -> Any:
            if isinstance(factory, type) and issubclass(factory, sqlite3.Cursor):
                factory = _make_sfci_sqlite_cursor_class(factory)
            return super().cursor(factory)

        def execute(self, sql: str, parameters: Any = (), /) -> Any:
            return self._sfci_run_tracked(sql, lambda: super(SfciConnection, self).execute(sql, parameters))

        def executemany(self, sql: str, seq_of_parameters: Any, /) -> Any:
            return self._sfci_run_tracked(
                sql, lambda: super(SfciConnection, self).executemany(sql, seq_of_parameters)
            )

        def executescript(self, sql_script: str, /) -> Any:
            return self._sfci_run_tracked(sql_script, lambda: super(SfciConnection, self).executescript(sql_script))

        def set_authorizer(self, authorizer_callback: Callable[..., int] | None) -> None:
            self._sfci_user_authorizer = authorizer_callback
            self._sfci_install_authorizer()

    SfciConnection.__name__ = f"Sfci{base_cls.__name__}"
    SfciConnection.__qualname__ = SfciConnection.__name__
    return SfciConnection


def install_sqlite_hooks(on_db_event: DbEventCallback) -> None:
    global _ACTIVE_DB_CALLBACK, _SQLITE_HOOKED
    _ACTIVE_DB_CALLBACK = on_db_event
    if _SQLITE_HOOKED:
        return

    def hooked_sqlite_connect(*args: Any, **kwargs: Any) -> Any:
        if len(args) >= 6:
            args_list = list(args)
            user_factory = args_list[5]
            if isinstance(user_factory, type) and issubclass(user_factory, sqlite3.Connection):
                args_list[5] = make_sfci_sqlite_connection_class(user_factory)
            return _ORIG_SQLITE_CONNECT(*args_list, **kwargs)
        user_factory = kwargs.get("factory", sqlite3.Connection)
        if isinstance(user_factory, type) and issubclass(user_factory, sqlite3.Connection):
            kwargs["factory"] = make_sfci_sqlite_connection_class(user_factory)
        return _ORIG_SQLITE_CONNECT(*args, **kwargs)

    sqlite3.connect = hooked_sqlite_connect  # type: ignore[assignment]
    sqlite3.dbapi2.connect = hooked_sqlite_connect  # type: ignore[assignment]
    _SQLITE_HOOKED = True


def uninstall_sqlite_hooks() -> None:
    global _ACTIVE_DB_CALLBACK, _SQLITE_HOOKED
    _ACTIVE_DB_CALLBACK = None
    if _SQLITE_HOOKED:
        sqlite3.connect = _ORIG_SQLITE_CONNECT  # type: ignore[assignment]
        sqlite3.dbapi2.connect = _ORIG_SQLITE_DBAPI2_CONNECT  # type: ignore[assignment]
        _SQLITE_HOOKED = False


# ---------------------------------------------------------------------------
# PostgreSQL Driver Hooks (psycopg, psycopg2, psycopg_pool, asyncpg)
# ---------------------------------------------------------------------------

_PG_ORIG_HOOKS: dict[str, Any] = {}
# Per-connection transaction state for verified reset barrier deferral
_PG_CONN_TX_LOCK = threading.Lock()
_PG_CONN_PENDING_RESETS: dict[int, list[tuple[str, str, list[str]]]] = {}
_PG_CONN_IN_EXPLICIT_TX: set[int] = set()


def _conn_is_autocommit(conn: Any, default_autocommit: bool = False) -> bool:
    cid = id(conn)
    with _PG_CONN_TX_LOCK:
        if cid in _PG_CONN_IN_EXPLICIT_TX:
            return False
    ac = getattr(conn, "autocommit", None)
    if isinstance(ac, bool):
        return ac
    return default_autocommit


def _buffer_or_emit_resets(
    conn: Any,
    db_instance_id: str,
    resets: list[tuple[str, tuple[str, ...]]],
    default_autocommit: bool = False,
) -> None:
    if not resets:
        return
    cb = _ACTIVE_DB_CALLBACK
    if cb is None:
        return
    if _conn_is_autocommit(conn, default_autocommit=default_autocommit):
        for reset_kind, reset_tables in resets:
            cb(db_instance_id, "reset", list(reset_tables), reset_kind)
    else:
        cid = id(conn)
        with _PG_CONN_TX_LOCK:
            buf = _PG_CONN_PENDING_RESETS.setdefault(cid, [])
            for reset_kind, reset_tables in resets:
                buf.append((db_instance_id, reset_kind, list(reset_tables)))


def _flush_pending_resets(conn: Any) -> None:
    cid = id(conn)
    with _PG_CONN_TX_LOCK:
        _PG_CONN_IN_EXPLICIT_TX.discard(cid)
        pending = _PG_CONN_PENDING_RESETS.pop(cid, [])
    cb = _ACTIVE_DB_CALLBACK
    if cb is None:
        return
    for db_id, reset_kind, reset_tables in pending:
        cb(db_id, "reset", reset_tables, reset_kind)


def _discard_pending_resets(conn: Any) -> None:
    cid = id(conn)
    with _PG_CONN_TX_LOCK:
        _PG_CONN_IN_EXPLICIT_TX.discard(cid)
        _PG_CONN_PENDING_RESETS.pop(cid, None)


def _mark_explicit_tx(conn: Any) -> None:
    with _PG_CONN_TX_LOCK:
        _PG_CONN_IN_EXPLICIT_TX.add(id(conn))


def _prepare_pg_sql_events(
    db_instance_id: str,
    sql: Any,
    catalog: PgCatalogMetadata | None = None,
) -> SqlParseResult | None:
    """Emit read/write events before execution and return SqlParseResult for post-exec reset/DDL handling."""
    cb = _ACTIVE_DB_CALLBACK
    if cb is None or _is_in_introspection():
        return None
    if not isinstance(sql, str):
        try:
            sql_text = sql.decode("utf-8", "replace") if isinstance(sql, (bytes, bytearray)) else str(sql)
        except Exception:
            cb(db_instance_id, "read", ["*"], None)
            cb(db_instance_id, "write", ["*"], None)
            return None
    else:
        sql_text = sql

    parsed = parse_sql(sql_text)

    read_tables = parsed.all_read_tables
    write_tables = parsed.all_write_tables

    if catalog is not None:
        if read_tables:
            exp_r, wc_r = catalog.expand_reads(read_tables)
            read_tables = {"*"} if wc_r else exp_r
        if write_tables:
            exp_w, extra_r, wc_w = catalog.expand_writes(write_tables)
            write_tables = {"*"} if wc_w else exp_w
            if extra_r and "*" not in read_tables:
                read_tables = read_tables | extra_r

    if read_tables:
        cb(db_instance_id, "read", sorted(read_tables), None)
    if write_tables:
        cb(db_instance_id, "write", sorted(write_tables), None)

    return parsed


def _finalize_pg_sql_events(
    conn: Any,
    db_instance_id: str,
    parsed: SqlParseResult | None,
    default_autocommit: bool = False,
) -> None:
    """Run ONLY after SQL execution succeeds: invalidate catalog on DDL and handle verified reset barriers."""
    if parsed is None:
        return
    if parsed.is_ddl:
        invalidate_pg_catalog(db_instance_id)
    if parsed.tx_control == "begin":
        _mark_explicit_tx(conn)
    elif parsed.tx_control == "commit":
        _flush_pending_resets(conn)
    elif parsed.tx_control == "rollback":
        _discard_pending_resets(conn)
    if parsed.resets:
        _buffer_or_emit_resets(conn, db_instance_id, parsed.resets, default_autocommit=default_autocommit)


def _pg_db_id_from_params(host: str | None, port: int | None, dbname: str | None) -> tuple[str, str, int]:
    h = (host or "127.0.0.1").strip() or "127.0.0.1"
    p = int(port) if port else 5432
    d = (dbname or "postgres").strip() or "postgres"
    return f"pg:{h}:{p}/{d}", h, p


def _extract_pg_conn_info(conn: Any) -> tuple[str, str, int]:
    # psycopg v3: conn.info.host, conn.info.port, conn.info.dbname
    info = getattr(conn, "info", None)
    if info is not None and hasattr(info, "dbname"):
        return _pg_db_id_from_params(
            getattr(info, "host", None),
            getattr(info, "port", None),
            getattr(info, "dbname", None),
        )
    # psycopg2: conn.get_dsn_parameters()
    if hasattr(conn, "get_dsn_parameters"):
        try:
            params = conn.get_dsn_parameters()
            return _pg_db_id_from_params(params.get("host"), params.get("port"), params.get("dbname"))
        except Exception:
            pass
    # asyncpg: conn._addr, conn._params
    addr = getattr(conn, "_addr", None)
    params_obj = getattr(conn, "_params", None)
    host = addr[0] if isinstance(addr, tuple) and len(addr) >= 2 else None
    port = addr[1] if isinstance(addr, tuple) and len(addr) >= 2 else None
    dbname = getattr(params_obj, "database", None) if params_obj is not None else None
    return _pg_db_id_from_params(host, port, dbname)


def _emit_pg_socket(host: str, port: int, db_instance_id: str) -> None:
    scb = _ACTIVE_SOCKET_CALLBACK
    if scb is not None:
        try:
            scb(host, port, True, db_instance_id)
        except Exception:
            pass


def _hook_psycopg3(mod: Any) -> None:
    Cursor = getattr(mod, "Cursor", None)
    AsyncCursor = getattr(mod, "AsyncCursor", None)
    Connection = getattr(mod, "Connection", None)
    AsyncConnection = getattr(mod, "AsyncConnection", None)

    if Cursor is not None and hasattr(Cursor, "execute") and "psycopg.Cursor.execute" not in _PG_ORIG_HOOKS:
        orig_exec = Cursor.execute
        _PG_ORIG_HOOKS["psycopg.Cursor.execute"] = (Cursor, orig_exec)

        def wrapped_cursor_execute(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
            conn = getattr(self, "connection", None)
            parsed: SqlParseResult | None = None
            db_id = ""
            if conn is not None and not _is_in_introspection():
                db_id, _, _ = _extract_pg_conn_info(conn)
                catalog = introspect_pg_catalog_sync(conn, db_id)
                parsed = _prepare_pg_sql_events(db_id, query, catalog)
            res = orig_exec(self, query, *args, **kwargs)
            if conn is not None and parsed is not None:
                _finalize_pg_sql_events(conn, db_id, parsed, default_autocommit=False)
            return res

        Cursor.execute = wrapped_cursor_execute

    if Cursor is not None and hasattr(Cursor, "executemany") and "psycopg.Cursor.executemany" not in _PG_ORIG_HOOKS:
        orig_execmany = Cursor.executemany
        _PG_ORIG_HOOKS["psycopg.Cursor.executemany"] = (Cursor, orig_execmany)

        def wrapped_cursor_executemany(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
            conn = getattr(self, "connection", None)
            parsed: SqlParseResult | None = None
            db_id = ""
            if conn is not None and not _is_in_introspection():
                db_id, _, _ = _extract_pg_conn_info(conn)
                catalog = introspect_pg_catalog_sync(conn, db_id)
                parsed = _prepare_pg_sql_events(db_id, query, catalog)
            res = orig_execmany(self, query, *args, **kwargs)
            if conn is not None and parsed is not None:
                _finalize_pg_sql_events(conn, db_id, parsed, default_autocommit=False)
            return res

        Cursor.executemany = wrapped_cursor_executemany

    if Cursor is not None and hasattr(Cursor, "copy") and "psycopg.Cursor.copy" not in _PG_ORIG_HOOKS:
        orig_copy = Cursor.copy
        _PG_ORIG_HOOKS["psycopg.Cursor.copy"] = (Cursor, orig_copy)

        def wrapped_cursor_copy(self: Any, statement: Any, *args: Any, **kwargs: Any) -> Any:
            conn = getattr(self, "connection", None)
            if conn is not None and not _is_in_introspection():
                db_id, _, _ = _extract_pg_conn_info(conn)
                catalog = introspect_pg_catalog_sync(conn, db_id)
                _prepare_pg_sql_events(db_id, statement, catalog)
            return orig_copy(self, statement, *args, **kwargs)

        Cursor.copy = wrapped_cursor_copy

    if AsyncCursor is not None and hasattr(AsyncCursor, "execute") and "psycopg.AsyncCursor.execute" not in _PG_ORIG_HOOKS:
        orig_aexec = AsyncCursor.execute
        _PG_ORIG_HOOKS["psycopg.AsyncCursor.execute"] = (AsyncCursor, orig_aexec)

        async def wrapped_acursor_execute(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
            conn = getattr(self, "connection", None)
            parsed: SqlParseResult | None = None
            db_id = ""
            if conn is not None and not _is_in_introspection():
                db_id, _, _ = _extract_pg_conn_info(conn)
                catalog = await introspect_pg_catalog_async(conn, db_id)
                parsed = _prepare_pg_sql_events(db_id, query, catalog)
            res = await orig_aexec(self, query, *args, **kwargs)
            if conn is not None and parsed is not None:
                _finalize_pg_sql_events(conn, db_id, parsed, default_autocommit=False)
            return res

        AsyncCursor.execute = wrapped_acursor_execute

    if AsyncCursor is not None and hasattr(AsyncCursor, "executemany") and "psycopg.AsyncCursor.executemany" not in _PG_ORIG_HOOKS:
        orig_aexecmany = AsyncCursor.executemany
        _PG_ORIG_HOOKS["psycopg.AsyncCursor.executemany"] = (AsyncCursor, orig_aexecmany)

        async def wrapped_acursor_executemany(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
            conn = getattr(self, "connection", None)
            parsed: SqlParseResult | None = None
            db_id = ""
            if conn is not None and not _is_in_introspection():
                db_id, _, _ = _extract_pg_conn_info(conn)
                catalog = await introspect_pg_catalog_async(conn, db_id)
                parsed = _prepare_pg_sql_events(db_id, query, catalog)
            res = await orig_aexecmany(self, query, *args, **kwargs)
            if conn is not None and parsed is not None:
                _finalize_pg_sql_events(conn, db_id, parsed, default_autocommit=False)
            return res

        AsyncCursor.executemany = wrapped_acursor_executemany

    if AsyncCursor is not None and hasattr(AsyncCursor, "copy") and "psycopg.AsyncCursor.copy" not in _PG_ORIG_HOOKS:
        orig_acopy = AsyncCursor.copy
        _PG_ORIG_HOOKS["psycopg.AsyncCursor.copy"] = (AsyncCursor, orig_acopy)

        def wrapped_acursor_copy(self: Any, statement: Any, *args: Any, **kwargs: Any) -> Any:
            conn = getattr(self, "connection", None)
            if conn is not None and not _is_in_introspection():
                db_id, _, _ = _extract_pg_conn_info(conn)
                _prepare_pg_sql_events(db_id, statement, None)
            return orig_acopy(self, statement, *args, **kwargs)

        AsyncCursor.copy = wrapped_acursor_copy

    if Connection is not None:
        if hasattr(Connection, "connect") and "psycopg.Connection.connect" not in _PG_ORIG_HOOKS:
            orig_conn = Connection.connect
            _PG_ORIG_HOOKS["psycopg.Connection.connect"] = (Connection, orig_conn)

            @classmethod  # type: ignore[misc]
            def wrapped_connect(cls: Any, *args: Any, **kwargs: Any) -> Any:
                tok = _IN_HOOKED_DB_CONNECT.set(True)
                try:
                    conn = (
                        orig_conn.__func__(cls, *args, **kwargs)
                        if hasattr(orig_conn, "__func__")
                        else orig_conn(*args, **kwargs)
                    )
                finally:
                    _IN_HOOKED_DB_CONNECT.reset(tok)
                db_id, host, port = _extract_pg_conn_info(conn)
                _emit_pg_socket(host, port, db_id)
                return conn

            Connection.connect = wrapped_connect

        if hasattr(Connection, "commit") and "psycopg.Connection.commit" not in _PG_ORIG_HOOKS:
            orig_commit = Connection.commit
            _PG_ORIG_HOOKS["psycopg.Connection.commit"] = (Connection, orig_commit)

            def wrapped_commit(self: Any, *args: Any, **kwargs: Any) -> Any:
                res = orig_commit(self, *args, **kwargs)
                _flush_pending_resets(self)
                return res

            Connection.commit = wrapped_commit

        if hasattr(Connection, "rollback") and "psycopg.Connection.rollback" not in _PG_ORIG_HOOKS:
            orig_rollback = Connection.rollback
            _PG_ORIG_HOOKS["psycopg.Connection.rollback"] = (Connection, orig_rollback)

            def wrapped_rollback(self: Any, *args: Any, **kwargs: Any) -> Any:
                res = orig_rollback(self, *args, **kwargs)
                _discard_pending_resets(self)
                return res

            Connection.rollback = wrapped_rollback

        if hasattr(Connection, "__exit__") and "psycopg.Connection.__exit__" not in _PG_ORIG_HOOKS:
            orig_exit = Connection.__exit__
            _PG_ORIG_HOOKS["psycopg.Connection.__exit__"] = (Connection, orig_exit)

            def wrapped_exit(self: Any, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
                res = orig_exit(self, exc_type, exc_val, exc_tb)
                if exc_type is None:
                    _flush_pending_resets(self)
                else:
                    _discard_pending_resets(self)
                return res

            Connection.__exit__ = wrapped_exit

    if hasattr(mod, "connect") and "psycopg.connect" not in _PG_ORIG_HOOKS:
        orig_mod_connect = mod.connect
        _PG_ORIG_HOOKS["psycopg.connect"] = (mod, orig_mod_connect)
        if Connection is not None and getattr(orig_mod_connect, "__self__", None) is Connection:
            mod.connect = Connection.connect
        else:
            def wrapped_mod_connect(*args: Any, **kwargs: Any) -> Any:
                tok = _IN_HOOKED_DB_CONNECT.set(True)
                try:
                    conn = orig_mod_connect(*args, **kwargs)
                finally:
                    _IN_HOOKED_DB_CONNECT.reset(tok)
                db_id, host, port = _extract_pg_conn_info(conn)
                _emit_pg_socket(host, port, db_id)
                return conn

            mod.connect = wrapped_mod_connect

    if AsyncConnection is not None:
        if hasattr(AsyncConnection, "connect") and "psycopg.AsyncConnection.connect" not in _PG_ORIG_HOOKS:
            orig_aconn = AsyncConnection.connect
            _PG_ORIG_HOOKS["psycopg.AsyncConnection.connect"] = (AsyncConnection, orig_aconn)

            @classmethod  # type: ignore[misc]
            async def wrapped_aconnect(cls: Any, *args: Any, **kwargs: Any) -> Any:
                tok = _IN_HOOKED_DB_CONNECT.set(True)
                try:
                    conn = await (
                        orig_aconn.__func__(cls, *args, **kwargs)
                        if hasattr(orig_aconn, "__func__")
                        else orig_aconn(*args, **kwargs)
                    )
                finally:
                    _IN_HOOKED_DB_CONNECT.reset(tok)
                db_id, host, port = _extract_pg_conn_info(conn)
                _emit_pg_socket(host, port, db_id)
                return conn

            AsyncConnection.connect = wrapped_aconnect

        if hasattr(AsyncConnection, "commit") and "psycopg.AsyncConnection.commit" not in _PG_ORIG_HOOKS:
            orig_acommit = AsyncConnection.commit
            _PG_ORIG_HOOKS["psycopg.AsyncConnection.commit"] = (AsyncConnection, orig_acommit)

            async def wrapped_acommit(self: Any, *args: Any, **kwargs: Any) -> Any:
                res = await orig_acommit(self, *args, **kwargs)
                _flush_pending_resets(self)
                return res

            AsyncConnection.commit = wrapped_acommit

        if hasattr(AsyncConnection, "rollback") and "psycopg.AsyncConnection.rollback" not in _PG_ORIG_HOOKS:
            orig_arollback = AsyncConnection.rollback
            _PG_ORIG_HOOKS["psycopg.AsyncConnection.rollback"] = (AsyncConnection, orig_arollback)

            async def wrapped_arollback(self: Any, *args: Any, **kwargs: Any) -> Any:
                res = await orig_arollback(self, *args, **kwargs)
                _discard_pending_resets(self)
                return res

            AsyncConnection.rollback = wrapped_arollback

        if hasattr(AsyncConnection, "__aexit__") and "psycopg.AsyncConnection.__aexit__" not in _PG_ORIG_HOOKS:
            orig_aexit = AsyncConnection.__aexit__
            _PG_ORIG_HOOKS["psycopg.AsyncConnection.__aexit__"] = (AsyncConnection, orig_aexit)

            async def wrapped_aexit(self: Any, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
                res = await orig_aexit(self, exc_type, exc_val, exc_tb)
                if exc_type is None:
                    _flush_pending_resets(self)
                else:
                    _discard_pending_resets(self)
                return res

            AsyncConnection.__aexit__ = wrapped_aexit


@functools.lru_cache(maxsize=32)
def _make_sfci_psycopg2_cursor_class(base_cur: type[Any]) -> type[Any]:
    class SfciPsycopg2Cursor(base_cur):  # type: ignore[valid-type, misc]
        def execute(self, query: Any, vars: Any = None) -> Any:
            conn = getattr(self, "connection", None)
            parsed: SqlParseResult | None = None
            db_id = ""
            if conn is not None and not _is_in_introspection():
                db_id, _, _ = _extract_pg_conn_info(conn)
                catalog = introspect_pg_catalog_sync(conn, db_id)
                parsed = _prepare_pg_sql_events(db_id, query, catalog)
            res = super().execute(query, vars)
            if conn is not None and parsed is not None:
                _finalize_pg_sql_events(conn, db_id, parsed, default_autocommit=False)
            return res

        def executemany(self, query: Any, vars_list: Any) -> Any:
            conn = getattr(self, "connection", None)
            parsed: SqlParseResult | None = None
            db_id = ""
            if conn is not None and not _is_in_introspection():
                db_id, _, _ = _extract_pg_conn_info(conn)
                catalog = introspect_pg_catalog_sync(conn, db_id)
                parsed = _prepare_pg_sql_events(db_id, query, catalog)
            res = super().executemany(query, vars_list)
            if conn is not None and parsed is not None:
                _finalize_pg_sql_events(conn, db_id, parsed, default_autocommit=False)
            return res

        def copy_from(self, file: Any, table: str, *args: Any, **kwargs: Any) -> Any:
            conn = getattr(self, "connection", None)
            if conn is not None and not _is_in_introspection() and _ACTIVE_DB_CALLBACK is not None:
                db_id, _, _ = _extract_pg_conn_info(conn)
                _ACTIVE_DB_CALLBACK(db_id, "write", [table.lower()], None)
            return super().copy_from(file, table, *args, **kwargs)

        def copy_to(self, file: Any, table: str, *args: Any, **kwargs: Any) -> Any:
            conn = getattr(self, "connection", None)
            if conn is not None and not _is_in_introspection() and _ACTIVE_DB_CALLBACK is not None:
                db_id, _, _ = _extract_pg_conn_info(conn)
                _ACTIVE_DB_CALLBACK(db_id, "read", [table.lower()], None)
            return super().copy_to(file, table, *args, **kwargs)

        def copy_expert(self, sql: Any, file: Any, *args: Any, **kwargs: Any) -> Any:
            conn = getattr(self, "connection", None)
            if conn is not None and not _is_in_introspection():
                db_id, _, _ = _extract_pg_conn_info(conn)
                _prepare_pg_sql_events(db_id, sql, None)
            return super().copy_expert(sql, file, *args, **kwargs)

    return SfciPsycopg2Cursor


@functools.lru_cache(maxsize=32)
def _make_sfci_psycopg2_connection_class(base_conn: type[Any], base_cur: type[Any]) -> type[Any]:
    """Dynamic psycopg2.extensions.connection subclass preserving C API identity and attribute writes."""
    default_cur_cls = _make_sfci_psycopg2_cursor_class(base_cur)

    class SfciPsycopg2Connection(base_conn):  # type: ignore[valid-type, misc]
        def cursor(self, *args: Any, **kwargs: Any) -> Any:
            if "cursor_factory" in kwargs and kwargs["cursor_factory"] is not None:
                cf = kwargs["cursor_factory"]
                if isinstance(cf, type):
                    kwargs["cursor_factory"] = _make_sfci_psycopg2_cursor_class(cf)
            elif len(args) >= 2 and isinstance(args[1], type):
                args = (args[0], _make_sfci_psycopg2_cursor_class(args[1]), *args[2:])
            else:
                kwargs["cursor_factory"] = default_cur_cls
            return super().cursor(*args, **kwargs)

        def commit(self) -> Any:
            res = super().commit()
            _flush_pending_resets(self)
            return res

        def rollback(self) -> Any:
            res = super().rollback()
            _discard_pending_resets(self)
            return res

        def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
            res = super().__exit__(exc_type, exc_val, exc_tb)
            if exc_type is None:
                _flush_pending_resets(self)
            else:
                _discard_pending_resets(self)
            return res

    return SfciPsycopg2Connection


class _SfciPsycopg2CursorProxy:
    def __init__(self, cursor: Any, conn: Any, db_id: str) -> None:
        object.__setattr__(self, "_sfci_cursor", cursor)
        object.__setattr__(self, "_sfci_conn", conn)
        object.__setattr__(self, "_sfci_db_id", db_id)

    def execute(self, query: Any, *args: Any, **kwargs: Any) -> Any:
        parsed: SqlParseResult | None = None
        if not _is_in_introspection():
            catalog = introspect_pg_catalog_sync(self._sfci_conn, self._sfci_db_id)
            parsed = _prepare_pg_sql_events(self._sfci_db_id, query, catalog)
        res = self._sfci_cursor.execute(query, *args, **kwargs)
        if parsed is not None:
            _finalize_pg_sql_events(self._sfci_conn, self._sfci_db_id, parsed, default_autocommit=False)
        return res

    def executemany(self, query: Any, *args: Any, **kwargs: Any) -> Any:
        parsed: SqlParseResult | None = None
        if not _is_in_introspection():
            catalog = introspect_pg_catalog_sync(self._sfci_conn, self._sfci_db_id)
            parsed = _prepare_pg_sql_events(self._sfci_db_id, query, catalog)
        res = self._sfci_cursor.executemany(query, *args, **kwargs)
        if parsed is not None:
            _finalize_pg_sql_events(self._sfci_conn, self._sfci_db_id, parsed, default_autocommit=False)
        return res

    def __enter__(self) -> _SfciPsycopg2CursorProxy:
        self._sfci_cursor.__enter__()
        return self

    def __exit__(self, *args: Any) -> Any:
        return self._sfci_cursor.__exit__(*args)

    def __iter__(self) -> Any:
        return iter(self._sfci_cursor)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sfci_cursor, name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._sfci_cursor, name, value)


class _SfciPsycopg2ConnProxy:
    def __init__(self, conn: Any) -> None:
        db_id, _, _ = _extract_pg_conn_info(conn)
        object.__setattr__(self, "_sfci_conn", conn)
        object.__setattr__(self, "_sfci_db_id", db_id)

    def cursor(self, *args: Any, **kwargs: Any) -> Any:
        cur = self._sfci_conn.cursor(*args, **kwargs)
        return _SfciPsycopg2CursorProxy(cur, self._sfci_conn, self._sfci_db_id)

    def commit(self) -> Any:
        res = self._sfci_conn.commit()
        _flush_pending_resets(self._sfci_conn)
        return res

    def rollback(self) -> Any:
        res = self._sfci_conn.rollback()
        _discard_pending_resets(self._sfci_conn)
        return res

    def __enter__(self) -> _SfciPsycopg2ConnProxy:
        self._sfci_conn.__enter__()
        return self

    def __exit__(self, exc_type: Any = None, exc_val: Any = None, exc_tb: Any = None) -> Any:
        res = self._sfci_conn.__exit__(exc_type, exc_val, exc_tb)
        if exc_type is None:
            _flush_pending_resets(self._sfci_conn)
        else:
            _discard_pending_resets(self._sfci_conn)
        return res

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sfci_conn, name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._sfci_conn, name, value)


def _hook_psycopg2(mod: Any) -> None:
    if "psycopg2.connect" in _PG_ORIG_HOOKS:
        return
    orig_connect = getattr(mod, "connect", None)
    if orig_connect is None:
        return
    _PG_ORIG_HOOKS["psycopg2.connect"] = (mod, orig_connect)

    def wrapped_connect(*args: Any, **kwargs: Any) -> Any:
        ext_mod = sys.modules.get("psycopg2.extensions") or getattr(mod, "extensions", None)
        base_conn = getattr(ext_mod, "connection", None) if ext_mod is not None else None
        base_cur = getattr(ext_mod, "cursor", None) if ext_mod is not None else None
        tok = _IN_HOOKED_DB_CONNECT.set(True)
        try:
            if isinstance(base_conn, type) and isinstance(base_cur, type):
                user_factory = kwargs.get("connection_factory") or base_conn
                if isinstance(user_factory, type) and issubclass(user_factory, base_conn):
                    kwargs["connection_factory"] = _make_sfci_psycopg2_connection_class(user_factory, base_cur)
                    conn = orig_connect(*args, **kwargs)
                    db_id, host, port = _extract_pg_conn_info(conn)
                    _emit_pg_socket(host, port, db_id)
                    return conn
            conn = orig_connect(*args, **kwargs)
        finally:
            _IN_HOOKED_DB_CONNECT.reset(tok)
        db_id, host, port = _extract_pg_conn_info(conn)
        _emit_pg_socket(host, port, db_id)
        return _SfciPsycopg2ConnProxy(conn)

    mod.connect = wrapped_connect


def _hook_psycopg_pool(mod: Any) -> None:
    psycopg_mod = sys.modules.get("psycopg")
    if psycopg_mod is not None:
        _hook_psycopg3(psycopg_mod)


class _SfciAsyncpgTransactionProxy:
    """Proxy for Cython asyncpg.transaction.Transaction whose attributes are read-only."""

    __slots__ = ("_tx", "_conn")

    def __init__(self, tx: Any, conn: Any) -> None:
        self._tx = tx
        self._conn = conn

    async def __aenter__(self) -> Any:
        _mark_explicit_tx(self._conn)
        return await self._tx.__aenter__()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        res = await self._tx.__aexit__(exc_type, exc_val, exc_tb)
        if exc_type is None:
            _flush_pending_resets(self._conn)
        else:
            _discard_pending_resets(self._conn)
        return res

    async def start(self) -> Any:
        _mark_explicit_tx(self._conn)
        return await self._tx.start()

    async def commit(self) -> Any:
        res = await self._tx.commit()
        _flush_pending_resets(self._conn)
        return res

    async def rollback(self) -> Any:
        res = await self._tx.rollback()
        _discard_pending_resets(self._conn)
        return res

    def __getattr__(self, name: str) -> Any:
        return getattr(self._tx, name)


def _hook_asyncpg(mod: Any) -> None:
    conn_mod = sys.modules.get("asyncpg.connection")
    ConnCls = getattr(conn_mod, "Connection", None) if conn_mod else getattr(mod, "Connection", None)
    if ConnCls is not None:
        for method_name in ("execute", "executemany", "fetch", "fetchrow", "fetchval", "prepare"):
            hook_key = f"asyncpg.Connection.{method_name}"
            if hook_key in _PG_ORIG_HOOKS:
                continue
            orig_m = getattr(ConnCls, method_name, None)
            if orig_m is None:
                continue
            _PG_ORIG_HOOKS[hook_key] = (ConnCls, orig_m)

            def _make_wrapper(fn: Any) -> Any:
                async def _wrapped(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
                    parsed: SqlParseResult | None = None
                    db_id = ""
                    if not _is_in_introspection():
                        db_id, _, _ = _extract_pg_conn_info(self)
                        catalog = await introspect_pg_catalog_async(self, db_id)
                        parsed = _prepare_pg_sql_events(db_id, query, catalog)
                    res = await fn(self, query, *args, **kwargs)
                    if parsed is not None:
                        _finalize_pg_sql_events(self, db_id, parsed, default_autocommit=True)
                    return res

                return _wrapped

            setattr(ConnCls, method_name, _make_wrapper(orig_m))

        if hasattr(ConnCls, "transaction") and "asyncpg.Connection.transaction" not in _PG_ORIG_HOOKS:
            orig_tx = ConnCls.transaction
            _PG_ORIG_HOOKS["asyncpg.Connection.transaction"] = (ConnCls, orig_tx)

            def wrapped_tx(self: Any, *args: Any, **kwargs: Any) -> Any:
                return _SfciAsyncpgTransactionProxy(orig_tx(self, *args, **kwargs), self)

            ConnCls.transaction = wrapped_tx

        if hasattr(ConnCls, "cursor") and "asyncpg.Connection.cursor" not in _PG_ORIG_HOOKS:
            orig_cursor = ConnCls.cursor
            _PG_ORIG_HOOKS["asyncpg.Connection.cursor"] = (ConnCls, orig_cursor)

            def wrapped_cursor(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
                if not _is_in_introspection():
                    db_id, _, _ = _extract_pg_conn_info(self)
                    catalog = _CATALOG_CACHE.get(db_id)
                    parsed = _prepare_pg_sql_events(db_id, query, catalog)
                    if parsed is not None and parsed.resets:
                        _buffer_or_emit_resets(self, db_id, parsed.resets, default_autocommit=True)
                return orig_cursor(self, query, *args, **kwargs)

            ConnCls.cursor = wrapped_cursor

        for copy_m, copy_op in (
            ("copy_from_table", "read"),
            ("copy_to_table", "write"),
            ("copy_records_to_table", "write"),
        ):
            hook_key = f"asyncpg.Connection.{copy_m}"
            if hook_key in _PG_ORIG_HOOKS or not hasattr(ConnCls, copy_m):
                continue
            orig_cm = getattr(ConnCls, copy_m)
            _PG_ORIG_HOOKS[hook_key] = (ConnCls, orig_cm)

            def _make_copy_w(fn: Any, op: str) -> Any:
                async def _wrapped(self: Any, table_name: str, *args: Any, **kwargs: Any) -> Any:
                    if not _is_in_introspection() and _ACTIVE_DB_CALLBACK is not None:
                        db_id, _, _ = _extract_pg_conn_info(self)
                        _ACTIVE_DB_CALLBACK(db_id, op, [str(table_name).lower()], None)
                    return await fn(self, table_name, *args, **kwargs)

                return _wrapped

            setattr(ConnCls, copy_m, _make_copy_w(orig_cm, copy_op))

    orig_connect = getattr(mod, "connect", None)
    if orig_connect is not None and "asyncpg.connect" not in _PG_ORIG_HOOKS:
        _PG_ORIG_HOOKS["asyncpg.connect"] = (mod, orig_connect)

        async def wrapped_connect(*args: Any, **kwargs: Any) -> Any:
            tok = _IN_HOOKED_DB_CONNECT.set(True)
            try:
                conn = await orig_connect(*args, **kwargs)
            finally:
                _IN_HOOKED_DB_CONNECT.reset(tok)
            db_id, host, port = _extract_pg_conn_info(conn)
            _emit_pg_socket(host, port, db_id)
            return conn

        mod.connect = wrapped_connect


def try_hook_pg_module(name: str, mod: Any) -> None:
    """Hook a PostgreSQL driver module if it is psycopg, psycopg2, psycopg_pool, or asyncpg."""
    if name == "psycopg" or name.startswith("psycopg."):
        base = sys.modules.get("psycopg")
        if base is not None:
            _hook_psycopg3(base)
    elif name == "psycopg2" or name.startswith("psycopg2."):
        base = sys.modules.get("psycopg2")
        if base is not None:
            _hook_psycopg2(base)
    elif name == "psycopg_pool" or name.startswith("psycopg_pool."):
        base = sys.modules.get("psycopg_pool")
        if base is not None:
            _hook_psycopg_pool(base)
    elif name == "asyncpg" or name.startswith("asyncpg."):
        base = sys.modules.get("asyncpg")
        if base is not None:
            _hook_asyncpg(base)


def install_pg_hooks(
    on_db_event: DbEventCallback,
    on_socket_event: SocketEventCallback | None = None,
) -> None:
    global _ACTIVE_DB_CALLBACK, _ACTIVE_SOCKET_CALLBACK
    _ACTIVE_DB_CALLBACK = on_db_event
    _ACTIVE_SOCKET_CALLBACK = on_socket_event
    for mod_name in ("psycopg", "psycopg2", "psycopg_pool", "asyncpg"):
        mod = sys.modules.get(mod_name)
        if mod is not None:
            try_hook_pg_module(mod_name, mod)


def uninstall_pg_hooks() -> None:
    global _ACTIVE_DB_CALLBACK, _ACTIVE_SOCKET_CALLBACK
    _ACTIVE_DB_CALLBACK = None
    _ACTIVE_SOCKET_CALLBACK = None
    for key, (target, orig) in list(_PG_ORIG_HOOKS.items()):
        attr = key.rsplit(".", 1)[-1]
        try:
            setattr(target, attr, orig)
        except Exception:
            pass
    _PG_ORIG_HOOKS.clear()
