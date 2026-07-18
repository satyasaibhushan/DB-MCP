"""Query execution. Wraps SELECTs with a row cap, runs writes inside a transaction."""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .pool import ConnectionPool

DEFAULT_ROW_LIMIT = 2000


@dataclass
class ReadResult:
    columns: list[str]
    rows: list[list[Any]]
    row_count: int
    truncated: bool
    elapsed_ms: float


@dataclass
class WriteResult:
    affected_rows: int
    elapsed_ms: float
    committed: bool


def _wrap_with_limit(sql: str, limit: int) -> str:
    return f"SELECT * FROM (\n{sql}\n) AS _capped LIMIT {limit + 1}"


def execute_read(
    pool: ConnectionPool,
    sql: str,
    limit: int = DEFAULT_ROW_LIMIT,
    params: Sequence[Any] | None = None,
) -> ReadResult:
    wrapped = _wrap_with_limit(sql, limit)
    start = time.perf_counter()
    with pool.acquire() as conn:
        with conn.cursor() as cur:
            cur.execute(wrapped, tuple(params) if params else None)
            fetched = cur.fetchall()
            columns = [d[0] for d in cur.description] if cur.description else []
    elapsed_ms = (time.perf_counter() - start) * 1000
    truncated = len(fetched) > limit
    rows = [list(r) for r in (fetched[:limit] if truncated else fetched)]
    return ReadResult(
        columns=columns,
        rows=rows,
        row_count=len(rows),
        truncated=truncated,
        elapsed_ms=elapsed_ms,
    )


def execute_explain(pool: ConnectionPool, sql: str) -> ReadResult:
    """EXPLAIN bypasses the row cap."""
    explained = f"EXPLAIN {sql}"
    start = time.perf_counter()
    with pool.acquire() as conn:
        with conn.cursor() as cur:
            cur.execute(explained)
            fetched = cur.fetchall()
            columns = [d[0] for d in cur.description] if cur.description else []
    elapsed_ms = (time.perf_counter() - start) * 1000
    rows = [list(r) for r in fetched]
    return ReadResult(
        columns=columns,
        rows=rows,
        row_count=len(rows),
        truncated=False,
        elapsed_ms=elapsed_ms,
    )


def list_tables(pool: ConnectionPool, like: str | None = None) -> ReadResult:
    """List tables in the profile's database. Optional MySQL LIKE pattern."""
    start = time.perf_counter()
    with pool.acquire() as conn:
        with conn.cursor() as cur:
            if like:
                cur.execute("SHOW TABLES LIKE %s", (like,))
            else:
                cur.execute("SHOW TABLES")
            fetched = cur.fetchall()
            columns = [d[0] for d in cur.description] if cur.description else ["table"]
    elapsed_ms = (time.perf_counter() - start) * 1000
    rows = [list(r) for r in fetched]
    return ReadResult(
        columns=columns, rows=rows, row_count=len(rows),
        truncated=False, elapsed_ms=elapsed_ms,
    )


_IDENT_RE = __import__("re").compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")


def describe_table(pool: ConnectionPool, table: str) -> ReadResult:
    """Return column metadata for a single table. Table name must be a bare identifier."""
    if not _IDENT_RE.match(table):
        raise ValueError(f"Invalid table identifier: {table!r}")
    start = time.perf_counter()
    with pool.acquire() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SHOW FULL COLUMNS FROM `{table}`")
            fetched = cur.fetchall()
            columns = [d[0] for d in cur.description] if cur.description else []
    elapsed_ms = (time.perf_counter() - start) * 1000
    rows = [list(r) for r in fetched]
    return ReadResult(
        columns=columns, rows=rows, row_count=len(rows),
        truncated=False, elapsed_ms=elapsed_ms,
    )


def execute_write(pool: ConnectionPool, sql: str) -> WriteResult:
    """Run a write inside a transaction. Commit on success, rollback on error."""
    start = time.perf_counter()
    with pool.acquire() as conn:
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                affected = cur.rowcount
            conn.commit()
            elapsed_ms = (time.perf_counter() - start) * 1000
            return WriteResult(affected_rows=affected, elapsed_ms=elapsed_ms, committed=True)
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
