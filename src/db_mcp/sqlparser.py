"""SQL parsing, classification, and normalization."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

import sqlglot
from sqlglot import exp
from sqlglot.optimizer.scope import build_scope
from sqlglot.tokens import TokenType


class SQLParseError(Exception):
    pass


# Statement type taxonomy.
READ_TYPES = frozenset({"SELECT"})
WRITE_TYPES = frozenset({"INSERT", "UPDATE", "DELETE"})
BLOCKED_TYPES_DEFAULT = frozenset({
    "DROP", "ALTER", "CREATE", "TRUNCATE",
    "GRANT", "REVOKE", "LOCK", "UNLOCK", "LOAD", "CALL",
    "COMMIT", "ROLLBACK", "SAVEPOINT", "BEGIN", "START", "SET",
})


@dataclass(frozen=True)
class ParsedSQL:
    statement_type: str           # e.g. "SELECT", "UPDATE"
    tables: tuple[str, ...]       # target tables, qualified as written (lowercased)
    has_where: bool               # for UPDATE/DELETE
    has_join: bool                # any JOIN present
    is_insert_select: bool        # INSERT ... SELECT
    normalized: str               # canonical form for token binding
    sql: str                      # original SQL string
    ast: exp.Expression           # parsed AST


def _classify(node: exp.Expression) -> str:
    # Map sqlglot expression to statement type token.
    mapping = {
        exp.Select: "SELECT",
        exp.Insert: "INSERT",
        exp.Update: "UPDATE",
        exp.Delete: "DELETE",
        exp.Drop: "DROP",
        exp.Alter: "ALTER",
        exp.Create: "CREATE",
        exp.TruncateTable: "TRUNCATE",
        exp.Command: None,  # generic — fall back to literal
        exp.Transaction: "TRANSACTION",
        exp.Commit: "COMMIT",
        exp.Rollback: "ROLLBACK",
        exp.Set: "SET",
        exp.Use: "USE",
    }
    for cls, name in mapping.items():
        if isinstance(node, cls) and name:
            return name
    # exp.Command holds the unparsed keyword for unsupported statements.
    if isinstance(node, exp.Command):
        return (node.name or "UNKNOWN").upper()
    return type(node).__name__.upper()


def _extract_tables(ast: exp.Expression) -> tuple[str, ...]:
    """Return the set of real tables referenced, excluding CTE aliases."""
    seen: list[str] = []

    # CTE names so we can exclude them.
    cte_names: set[str] = set()
    for cte in ast.find_all(exp.CTE):
        if cte.alias:
            cte_names.add(cte.alias.lower())

    # Walk all Table nodes.
    for table in ast.find_all(exp.Table):
        name = table.name
        if not name:
            continue
        if name.lower() in cte_names:
            continue
        db = table.db
        qualified = f"{db}.{name}".lower() if db else name.lower()
        if qualified not in seen:
            seen.append(qualified)

    # Validate with scope analysis when possible (for SELECT-shaped queries).
    try:
        root = build_scope(ast)
        if root is not None:
            for scope in root.traverse():
                for src_name, src in scope.sources.items():
                    if isinstance(src, exp.Table):
                        if src_name.lower() in cte_names:
                            continue
                        db = src.db
                        qualified = f"{db}.{src.name}".lower() if db else src.name.lower()
                        if qualified not in seen:
                            seen.append(qualified)
    except Exception:
        # Scope analysis only works for SELECT-shaped queries. Fine to skip.
        pass

    return tuple(seen)


_COMMENT_RE = re.compile(r"/\*.*?\*/|--[^\n]*", re.DOTALL)
_WS_RE = re.compile(r"\s+")


def normalize(sql: str) -> str:
    """Deterministic canonical form for approval-token binding."""
    s = _COMMENT_RE.sub(" ", sql)
    s = s.strip().rstrip(";").strip()
    s = _WS_RE.sub(" ", s)
    # Uppercase keywords by re-rendering through sqlglot; falls back to manual.
    try:
        tree = sqlglot.parse_one(s, dialect="mysql")
        return tree.sql(dialect="mysql", normalize=True, comments=False)
    except Exception:
        return s


def sql_hash(normalized_sql: str) -> str:
    return hashlib.sha256(normalized_sql.encode("utf-8")).hexdigest()


def driver_sql(sql: str) -> tuple[str, int]:
    """Rewrite `?` placeholders to pymysql's `%s` style.

    Returns the rewritten SQL and the placeholder count. Positions come from
    the tokenizer, so `?` inside string literals is left alone. Literal `%`
    characters are doubled because pymysql runs %-interpolation over the query
    whenever args are passed; only use the rewritten SQL when binding params.
    """
    try:
        tokens = sqlglot.Dialect.get_or_raise("mysql").tokenize(sql)
    except Exception as e:
        raise SQLParseError(f"SQL tokenize error: {e}") from e

    starts = set()
    for t in tokens:
        if t.token_type is TokenType.PLACEHOLDER:
            if sql[t.start : t.end + 1] != "?":
                raise SQLParseError("Only positional '?' placeholders are supported")
            starts.add(t.start)

    out = []
    for i, ch in enumerate(sql):
        if i in starts:
            out.append("%s")
        elif ch == "%":
            out.append("%%")
        else:
            out.append(ch)
    return "".join(out), len(starts)


def parse(sql: str) -> ParsedSQL:
    """Parse SQL and reject multi-statement input."""
    if sql is None or not sql.strip():
        raise SQLParseError("Empty SQL")

    try:
        statements = sqlglot.parse(sql, dialect="mysql")
    except sqlglot.errors.ParseError as e:
        raise SQLParseError(f"SQL parse error: {e}") from e

    statements = [s for s in statements if s is not None]
    if not statements:
        raise SQLParseError("No parseable statement")
    if len(statements) > 1:
        raise SQLParseError("Multiple statements are not allowed")

    ast = statements[0]
    stmt_type = _classify(ast)
    tables = _extract_tables(ast)
    has_where = ast.args.get("where") is not None
    has_join = any(True for _ in ast.find_all(exp.Join))
    is_insert_select = isinstance(ast, exp.Insert) and ast.expression is not None and isinstance(
        ast.expression, exp.Select
    )

    return ParsedSQL(
        statement_type=stmt_type,
        tables=tables,
        has_where=has_where,
        has_join=has_join,
        is_insert_select=is_insert_select,
        normalized=normalize(sql),
        sql=sql,
        ast=ast,
    )


def redact(sql: str, max_len: int = 200) -> str:
    """Compress whitespace and truncate; safe for log preview."""
    s = _WS_RE.sub(" ", sql).strip()
    if len(s) > max_len:
        s = s[:max_len] + "…"
    return s
