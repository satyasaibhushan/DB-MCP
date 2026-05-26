"""Approval token store. Server-side, single-use, TTL-bounded."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class ApprovalRecord:
    token: str
    profile: str
    normalized_sql: str
    statement_type: str
    tables: tuple[str, ...]
    expires_at: float


class ApprovalError(Exception):
    pass


class ApprovalStore:
    """In-memory store. Process-local; restarts invalidate outstanding approvals."""

    def __init__(self, ttl_seconds: int = 300):
        self.ttl = ttl_seconds
        self._lock = threading.Lock()
        self._records: dict[str, ApprovalRecord] = {}

    def issue(
        self,
        profile: str,
        normalized_sql: str,
        statement_type: str,
        tables: tuple[str, ...],
    ) -> ApprovalRecord:
        token = secrets.token_urlsafe(32)
        record = ApprovalRecord(
            token=token,
            profile=profile,
            normalized_sql=normalized_sql,
            statement_type=statement_type,
            tables=tables,
            expires_at=time.time() + self.ttl,
        )
        with self._lock:
            self._records[token] = record
        return record

    def consume(
        self,
        token: str,
        profile: str,
        normalized_sql: str,
    ) -> ApprovalRecord:
        """Single-use: matching record is removed regardless of subsequent execution outcome."""
        with self._lock:
            record = self._records.pop(token, None)
        if record is None:
            raise ApprovalError("Unknown or already-used approval token")
        if record.expires_at < time.time():
            raise ApprovalError("Approval token expired")
        if record.profile != profile:
            raise ApprovalError("Approval token does not match profile")
        if record.normalized_sql != normalized_sql:
            raise ApprovalError("Approval token does not match the submitted SQL")
        return record

    def gc(self) -> int:
        """Drop expired records. Returns number removed."""
        now = time.time()
        with self._lock:
            expired = [t for t, r in self._records.items() if r.expires_at < now]
            for t in expired:
                del self._records[t]
        return len(expired)
