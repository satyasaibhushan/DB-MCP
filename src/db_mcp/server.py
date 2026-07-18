"""MCP server entry point and tool handlers."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

from . import sqlparser
from .approval import ApprovalError, ApprovalStore
from .audit import AuditLogger, default_audit_dir
from .executor import (
    DEFAULT_ROW_LIMIT,
    describe_table,
    execute_explain,
    execute_read,
    execute_write,
    list_tables,
)
from .policy import Allow, Deny, check_read, check_write
from .pool import PoolRegistry
from .profiles import Profile, ProfileError, default_profiles_path, load_profiles


def _summary_for_profile(p: Profile) -> dict[str, Any]:
    return {
        "name": p.name,
        "driver": p.driver,
        "database_label": f"{p.host}/{p.database}",
        "reads": p.read_capability_summary(),
        "writes": p.write_capability_summary(),
        "ssh_required": p.ssh.enabled,
    }


def _detail_for_profile(p: Profile) -> dict[str, Any]:
    writes = p.permissions.writes
    return {
        "name": p.name,
        "driver": p.driver,
        "host": p.host,
        "port": p.port,
        "database": p.database,
        "ssh": {
            "enabled": p.ssh.enabled,
            "host": p.ssh.host,
            "user": p.ssh.user,
            "remote_host": p.ssh.remote_host,
            "remote_port": p.ssh.remote_port,
        } if p.ssh.enabled else {"enabled": False},
        "pool": {
            "max_size": p.pool.max_size,
            "idle_timeout_seconds": p.pool.idle_timeout_seconds,
            "acquire_timeout_seconds": p.pool.acquire_timeout_seconds,
        },
        "permissions": {
            "reads": {"allow_tables": list(p.permissions.reads.allow_tables)},
            "writes": {
                "require_user_approval": writes.require_user_approval,
                "deny_without_where": list(writes.deny_without_where),
                "allowed": {tbl: sorted(ops) for tbl, ops in writes.allowed.items()},
            },
            "blocked_operations": sorted(p.permissions.blocked_operations),
        },
    }


def _text(payload: Any) -> list[TextContent]:
    return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]


def _err(message: str) -> list[TextContent]:
    return _text({"error": message})


def _summarize_db_error(e: Exception) -> str:
    """Strip likely-sensitive payload fragments from a DB driver error."""
    msg = str(e)
    if len(msg) > 200:
        msg = msg[:200] + "…"
    return f"{type(e).__name__}: {msg}"


class DBMCPServer:
    def __init__(
        self,
        profiles: dict[str, Profile],
        approvals: ApprovalStore,
        audit: AuditLogger,
        pools: PoolRegistry,
    ):
        self.profiles = profiles
        self.approvals = approvals
        self.audit = audit
        self.pools = pools
        self.server: Server = Server("db-mcp")
        self._register()

    def _get_profile(self, name: str) -> Profile:
        if name not in self.profiles:
            raise ProfileError(f"Unknown profile: {name!r}")
        return self.profiles[name]

    def _register(self) -> None:
        @self.server.list_tools()
        async def list_tools() -> list[Tool]:
            return [
                Tool(
                    name="db_list_profiles",
                    description="List available DB profiles and their high-level capabilities. Never exposes secrets.",
                    inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
                ),
                Tool(
                    name="db_describe_profile",
                    description="Show detailed permissions for one profile. Never exposes secrets.",
                    inputSchema={
                        "type": "object",
                        "properties": {"profile": {"type": "string"}},
                        "required": ["profile"],
                        "additionalProperties": False,
                    },
                ),
                Tool(
                    name="db_query",
                    description=(
                        "Run a read-only SELECT query. Rejects writes and blocked operations. "
                        f"SELECT results are capped at {DEFAULT_ROW_LIMIT} rows by default. "
                        "Supports positional `?` placeholders bound via `params`."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "profile": {"type": "string"},
                            "sql": {"type": "string"},
                            "params": {
                                "type": "array",
                                "items": {"type": ["string", "number", "boolean", "null"]},
                            },
                            "limit": {"type": "integer", "minimum": 1},
                            "timeout_seconds": {"type": "integer", "minimum": 1},
                        },
                        "required": ["profile", "sql"],
                        "additionalProperties": False,
                    },
                ),
                Tool(
                    name="db_plan_write",
                    description=(
                        "Validate a write query without executing it. If allowed, returns an "
                        "approval_token to pass to db_execute_write. Tokens are single-use and "
                        "expire after 5 minutes."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "profile": {"type": "string"},
                            "sql": {"type": "string"},
                        },
                        "required": ["profile", "sql"],
                        "additionalProperties": False,
                    },
                ),
                Tool(
                    name="db_execute_write",
                    description="Execute a previously approved write query inside a transaction.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "profile": {"type": "string"},
                            "sql": {"type": "string"},
                            "approval_token": {"type": "string"},
                        },
                        "required": ["profile", "sql", "approval_token"],
                        "additionalProperties": False,
                    },
                ),
                Tool(
                    name="db_list_tables",
                    description="List tables in the profile's database. Optional MySQL LIKE pattern (e.g. 'user_%').",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "profile": {"type": "string"},
                            "like": {"type": "string"},
                        },
                        "required": ["profile"],
                        "additionalProperties": False,
                    },
                ),
                Tool(
                    name="db_describe_table",
                    description="Return column metadata (name, type, null, key, default, comment) for one table.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "profile": {"type": "string"},
                            "table": {"type": "string"},
                        },
                        "required": ["profile", "table"],
                        "additionalProperties": False,
                    },
                ),
                Tool(
                    name="db_explain",
                    description="Run EXPLAIN for a read query or approved write candidate. No row cap.",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "profile": {"type": "string"},
                            "sql": {"type": "string"},
                        },
                        "required": ["profile", "sql"],
                        "additionalProperties": False,
                    },
                ),
            ]

        @self.server.call_tool()
        async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
            try:
                if name == "db_list_profiles":
                    return _text([_summary_for_profile(p) for p in self.profiles.values()])

                if name == "db_describe_profile":
                    p = self._get_profile(arguments["profile"])
                    return _text(_detail_for_profile(p))

                if name == "db_query":
                    return await asyncio.to_thread(
                        self._handle_query,
                        arguments["profile"],
                        arguments["sql"],
                        int(arguments.get("limit") or DEFAULT_ROW_LIMIT),
                        arguments.get("params"),
                    )

                if name == "db_plan_write":
                    return await asyncio.to_thread(
                        self._handle_plan_write, arguments["profile"], arguments["sql"]
                    )

                if name == "db_execute_write":
                    return await asyncio.to_thread(
                        self._handle_execute_write,
                        arguments["profile"],
                        arguments["sql"],
                        arguments["approval_token"],
                    )

                if name == "db_list_tables":
                    return await asyncio.to_thread(
                        self._handle_list_tables,
                        arguments["profile"],
                        arguments.get("like"),
                    )

                if name == "db_describe_table":
                    return await asyncio.to_thread(
                        self._handle_describe_table,
                        arguments["profile"],
                        arguments["table"],
                    )

                if name == "db_explain":
                    return await asyncio.to_thread(
                        self._handle_explain, arguments["profile"], arguments["sql"]
                    )

                return _err(f"Unknown tool: {name}")
            except ProfileError as e:
                return _err(str(e))
            except Exception as e:  # last-resort guard; details summarized
                return _err(_summarize_db_error(e))

    # ---- handlers ----

    def _handle_query(
        self, profile_name: str, sql: str, limit: int, params: list | None = None
    ) -> list[TextContent]:
        profile = self._get_profile(profile_name)
        try:
            parsed = sqlparser.parse(sql)
        except sqlparser.SQLParseError as e:
            self.audit.log(
                profile=profile_name, operation="UNKNOWN", tables=[],
                sql_hash="", sql_preview=sqlparser.redact(sql),
                decision="rejected", error=str(e),
            )
            return _err(str(e))

        decision = check_read(profile, parsed)
        sql_h = sqlparser.sql_hash(parsed.normalized)
        if isinstance(decision, Deny):
            self.audit.log(
                profile=profile_name, operation=parsed.statement_type,
                tables=parsed.tables, sql_hash=sql_h,
                sql_preview=sqlparser.redact(sql), decision="rejected",
                error=decision.reason,
            )
            return _err(decision.reason)

        params = list(params or [])
        try:
            converted, n_placeholders = sqlparser.driver_sql(parsed.sql)
        except sqlparser.SQLParseError as e:
            return _err(str(e))
        if n_placeholders != len(params):
            self.audit.log(
                profile=profile_name, operation=parsed.statement_type,
                tables=parsed.tables, sql_hash=sql_h,
                sql_preview=sqlparser.redact(sql), decision="rejected",
                error=f"placeholder/params mismatch: {n_placeholders} vs {len(params)}",
            )
            return _err(
                f"Query has {n_placeholders} '?' placeholder(s) but "
                f"{len(params)} param(s) were provided"
            )

        try:
            result = execute_read(
                self.pools.get(profile),
                converted if params else parsed.sql,
                limit=limit,
                params=params or None,
            )
        except Exception as e:
            self.audit.log(
                profile=profile_name, operation=parsed.statement_type,
                tables=parsed.tables, sql_hash=sql_h,
                sql_preview=sqlparser.redact(sql), decision="executed",
                error=_summarize_db_error(e),
            )
            return _err(_summarize_db_error(e))

        self.audit.log(
            profile=profile_name, operation=parsed.statement_type,
            tables=parsed.tables, sql_hash=sql_h,
            sql_preview=sqlparser.redact(sql), decision="executed",
            elapsed_ms=result.elapsed_ms,
        )
        return _text({
            "columns": result.columns,
            "rows": result.rows,
            "row_count": result.row_count,
            "truncated": result.truncated,
            "truncation_note": (
                f"Results capped at {limit} rows; query produced more." if result.truncated else None
            ),
            "elapsed_ms": round(result.elapsed_ms, 2),
        })

    def _handle_plan_write(self, profile_name: str, sql: str) -> list[TextContent]:
        profile = self._get_profile(profile_name)
        try:
            parsed = sqlparser.parse(sql)
        except sqlparser.SQLParseError as e:
            return _err(str(e))

        decision = check_write(profile, parsed)
        sql_h = sqlparser.sql_hash(parsed.normalized)
        if isinstance(decision, Deny):
            self.audit.log(
                profile=profile_name, operation=parsed.statement_type,
                tables=parsed.tables, sql_hash=sql_h,
                sql_preview=sqlparser.redact(sql), decision="rejected",
                error=decision.reason,
            )
            return _err(decision.reason)

        record = self.approvals.issue(
            profile=profile_name,
            normalized_sql=parsed.normalized,
            statement_type=parsed.statement_type,
            tables=parsed.tables,
        )
        self.audit.log(
            profile=profile_name, operation=parsed.statement_type,
            tables=parsed.tables, sql_hash=sql_h,
            sql_preview=sqlparser.redact(sql), decision="planned",
            approval_token=record.token,
        )
        return _text({
            "allowed": True,
            "statement_type": parsed.statement_type,
            "tables": list(parsed.tables),
            "sql_hash": sql_h,
            "approval_token": record.token,
            "expires_at": record.expires_at,
            "note": "Single-use. Submit the same SQL to db_execute_write to apply.",
        })

    def _handle_execute_write(
        self, profile_name: str, sql: str, approval_token: str
    ) -> list[TextContent]:
        profile = self._get_profile(profile_name)
        try:
            parsed = sqlparser.parse(sql)
        except sqlparser.SQLParseError as e:
            return _err(str(e))

        # Re-validate from scratch.
        decision = check_write(profile, parsed)
        sql_h = sqlparser.sql_hash(parsed.normalized)
        if isinstance(decision, Deny):
            self.audit.log(
                profile=profile_name, operation=parsed.statement_type,
                tables=parsed.tables, sql_hash=sql_h,
                sql_preview=sqlparser.redact(sql), decision="rejected",
                error=decision.reason, approval_token=approval_token,
            )
            return _err(decision.reason)

        try:
            self.approvals.consume(
                token=approval_token,
                profile=profile_name,
                normalized_sql=parsed.normalized,
            )
        except ApprovalError as e:
            self.audit.log(
                profile=profile_name, operation=parsed.statement_type,
                tables=parsed.tables, sql_hash=sql_h,
                sql_preview=sqlparser.redact(sql), decision="rejected",
                error=str(e), approval_token=approval_token,
            )
            return _err(str(e))

        try:
            result = execute_write(self.pools.get(profile), parsed.sql)
        except Exception as e:
            err = _summarize_db_error(e)
            self.audit.log(
                profile=profile_name, operation=parsed.statement_type,
                tables=parsed.tables, sql_hash=sql_h,
                sql_preview=sqlparser.redact(sql), decision="executed",
                error=err, approval_token=approval_token,
            )
            return _err(err)

        self.audit.log(
            profile=profile_name, operation=parsed.statement_type,
            tables=parsed.tables, sql_hash=sql_h,
            sql_preview=sqlparser.redact(sql), decision="executed",
            affected_rows=result.affected_rows, approval_token=approval_token,
            elapsed_ms=result.elapsed_ms,
        )
        return _text({
            "statement_type": parsed.statement_type,
            "tables": list(parsed.tables),
            "affected_rows": result.affected_rows,
            "committed": result.committed,
            "elapsed_ms": round(result.elapsed_ms, 2),
        })

    def _handle_list_tables(
        self, profile_name: str, like: str | None
    ) -> list[TextContent]:
        profile = self._get_profile(profile_name)
        try:
            result = list_tables(self.pools.get(profile), like=like)
        except Exception as e:
            return _err(_summarize_db_error(e))
        self.audit.log(
            profile=profile_name, operation="SHOW_TABLES", tables=(),
            sql_hash="", sql_preview=f"SHOW TABLES{(' LIKE ' + repr(like)) if like else ''}",
            decision="executed", elapsed_ms=result.elapsed_ms,
        )
        return _text({
            "tables": [r[0] for r in result.rows],
            "row_count": result.row_count,
            "elapsed_ms": round(result.elapsed_ms, 2),
        })

    def _handle_describe_table(
        self, profile_name: str, table: str
    ) -> list[TextContent]:
        profile = self._get_profile(profile_name)
        # Reuse the read policy to confirm this table is readable.
        if "*" not in profile.permissions.reads.allow_tables:
            allow = profile.permissions.reads.allow_tables
            if table not in allow and table.lower() not in (a.lower() for a in allow):
                return _err(f"Table {table!r} is not in this profile's read allow list")
        try:
            result = describe_table(self.pools.get(profile), table)
        except ValueError as e:
            return _err(str(e))
        except Exception as e:
            return _err(_summarize_db_error(e))
        self.audit.log(
            profile=profile_name, operation="DESCRIBE", tables=(table,),
            sql_hash="", sql_preview=f"SHOW FULL COLUMNS FROM `{table}`",
            decision="executed", elapsed_ms=result.elapsed_ms,
        )
        return _text({
            "table": table,
            "columns": result.columns,
            "rows": result.rows,
            "row_count": result.row_count,
            "elapsed_ms": round(result.elapsed_ms, 2),
        })

    def _handle_explain(self, profile_name: str, sql: str) -> list[TextContent]:
        profile = self._get_profile(profile_name)
        try:
            parsed = sqlparser.parse(sql)
        except sqlparser.SQLParseError as e:
            return _err(str(e))

        # EXPLAIN is allowed for reads and for writes that would be allowed.
        decision = (
            check_read(profile, parsed)
            if parsed.statement_type == "SELECT"
            else check_write(profile, parsed)
        )
        if isinstance(decision, Deny):
            return _err(decision.reason)

        try:
            result = execute_explain(self.pools.get(profile), parsed.sql)
        except Exception as e:
            return _err(_summarize_db_error(e))

        return _text({
            "columns": result.columns,
            "rows": result.rows,
            "row_count": result.row_count,
            "elapsed_ms": round(result.elapsed_ms, 2),
        })

    async def run(self) -> None:
        async with stdio_server() as (read_stream, write_stream):
            await self.server.run(
                read_stream,
                write_stream,
                self.server.create_initialization_options(),
            )


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader: KEY=VALUE per line, no quoting magic."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip())


def build_server() -> DBMCPServer:
    profiles_path = Path(os.environ.get("DB_MCP_PROFILES", default_profiles_path()))
    secrets_path = Path(os.environ.get(
        "DB_MCP_SECRETS", Path.home() / ".db-access" / "secrets.env"
    ))
    _load_dotenv(secrets_path)
    profiles = load_profiles(profiles_path)
    pools = PoolRegistry()
    # Pre-warm pools for profiles that opt in, in background threads so we
    # don't block server startup if a tunnel is slow.
    import threading

    def _warm(p: Profile) -> None:
        try:
            with pools.get(p).acquire():
                pass
        except Exception:
            # First-query cost will surface the error visibly; don't crash startup.
            pass

    for p in profiles.values():
        if p.pool.prewarm:
            threading.Thread(target=_warm, args=(p,), daemon=True).start()

    return DBMCPServer(
        profiles=profiles,
        approvals=ApprovalStore(ttl_seconds=300),
        audit=AuditLogger(default_audit_dir()),
        pools=pools,
    )


def main() -> None:
    server = build_server()
    try:
        asyncio.run(server.run())
    finally:
        server.pools.close_all()


if __name__ == "__main__":
    main()
