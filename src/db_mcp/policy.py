"""Permission engine. Decides whether a parsed SQL statement is allowed for a profile."""

from __future__ import annotations

from dataclasses import dataclass

from .profiles import Profile
from .sqlparser import BLOCKED_TYPES_DEFAULT, READ_TYPES, WRITE_TYPES, ParsedSQL


class PolicyDecision:
    pass


@dataclass(frozen=True)
class Allow(PolicyDecision):
    reason: str = "ok"


@dataclass(frozen=True)
class Deny(PolicyDecision):
    reason: str


def _table_short_name(qualified: str) -> str:
    return qualified.rsplit(".", 1)[-1]


def _read_allowed(profile: Profile, table: str) -> bool:
    allow = profile.permissions.reads.allow_tables
    if "*" in allow:
        return True
    short = _table_short_name(table)
    return table in allow or short in allow


def _write_allowed(profile: Profile, table: str, op: str) -> bool:
    short = _table_short_name(table)
    allowed = profile.permissions.writes.allowed
    ops = allowed.get(table) or allowed.get(short)
    return ops is not None and op in ops


def _is_unknown_statement(stmt: str) -> bool:
    known = READ_TYPES | WRITE_TYPES | BLOCKED_TYPES_DEFAULT
    return stmt not in known


def check_read(profile: Profile, parsed: ParsedSQL) -> PolicyDecision:
    """Validate a read query against profile policy."""
    if parsed.statement_type in profile.permissions.blocked_operations:
        return Deny(f"Operation {parsed.statement_type} is blocked for this profile")
    if parsed.statement_type in WRITE_TYPES:
        return Deny(f"{parsed.statement_type} is a write; use db_plan_write/db_execute_write")
    if parsed.statement_type not in READ_TYPES:
        if _is_unknown_statement(parsed.statement_type):
            return Deny(f"Unknown or unsupported statement: {parsed.statement_type}")
        return Deny(f"Operation {parsed.statement_type} is not a read")
    for tbl in parsed.tables:
        if not _read_allowed(profile, tbl):
            return Deny(f"Table {tbl!r} is not in this profile's read allow list")
    return Allow()


def check_write(profile: Profile, parsed: ParsedSQL) -> PolicyDecision:
    """Validate a write query against profile policy. Does not check approval token."""
    stmt = parsed.statement_type
    if stmt in profile.permissions.blocked_operations:
        return Deny(f"Operation {stmt} is blocked for this profile")
    if stmt not in WRITE_TYPES:
        if _is_unknown_statement(stmt):
            return Deny(f"Unknown or unsupported statement: {stmt}")
        return Deny(f"{stmt} is not a supported write operation")

    if stmt in profile.permissions.writes.deny_without_where and not parsed.has_where:
        return Deny(f"{stmt} without WHERE is rejected by policy")

    if parsed.is_insert_select:
        return Deny("INSERT ... SELECT is not allowed")

    if parsed.has_join:
        # Spec: writes involving joins are rejected unless explicitly allowed.
        # In v1 we don't have a per-table "joins ok" flag; default deny.
        return Deny("Writes involving JOIN are not allowed in v1")

    if not parsed.tables:
        return Deny("Could not determine target tables for write")

    for tbl in parsed.tables:
        if not _write_allowed(profile, tbl, stmt):
            return Deny(f"Table {tbl!r} is not write-allowed for {stmt} on this profile")
    return Allow()
