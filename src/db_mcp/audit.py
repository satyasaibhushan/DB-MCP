"""Append-only audit log with date-based rotation."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLogger:
    def __init__(self, directory: Path):
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _current_path(self) -> Path:
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return self.dir / f"audit-{day}.log"

    def log(
        self,
        *,
        profile: str,
        operation: str,
        tables: tuple[str, ...] | list[str],
        sql_hash: str,
        sql_preview: str,
        decision: str,
        affected_rows: int | None = None,
        approval_token: str | None = None,
        error: str | None = None,
        session_id: str | None = None,
        elapsed_ms: float | None = None,
    ) -> None:
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session_id": session_id,
            "profile": profile,
            "operation": operation,
            "tables": list(tables),
            "sql_hash": sql_hash,
            "sql_preview": sql_preview,
            "decision": decision,
        }
        if affected_rows is not None:
            record["affected_rows"] = affected_rows
        if approval_token is not None:
            # Log only a short prefix; never the full token.
            record["approval_token_prefix"] = approval_token[:8]
        if error is not None:
            record["error"] = error
        if elapsed_ms is not None:
            record["elapsed_ms"] = round(elapsed_ms, 2)

        line = json.dumps(record, separators=(",", ":")) + "\n"
        path = self._current_path()
        with self._lock:
            with open(path, "a", encoding="utf-8") as f:
                f.write(line)


def default_audit_dir() -> Path:
    return Path(os.environ.get("DB_MCP_AUDIT_DIR", Path.home() / ".db-access" / "audit"))
