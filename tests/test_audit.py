import json
from pathlib import Path

from db_mcp.audit import AuditLogger


def test_audit_writes_line(tmp_path: Path):
    log = AuditLogger(tmp_path)
    log.log(
        profile="p",
        operation="SELECT",
        tables=("t",),
        sql_hash="abc",
        sql_preview="SELECT 1",
        decision="executed",
        elapsed_ms=12.5,
    )
    files = list(tmp_path.glob("audit-*.log"))
    assert len(files) == 1
    line = files[0].read_text().strip()
    record = json.loads(line)
    assert record["profile"] == "p"
    assert record["operation"] == "SELECT"
    assert record["decision"] == "executed"
    assert record["elapsed_ms"] == 12.5


def test_audit_redacts_token(tmp_path: Path):
    log = AuditLogger(tmp_path)
    log.log(
        profile="p", operation="UPDATE", tables=("t",),
        sql_hash="h", sql_preview="UPDATE t SET x=1",
        decision="planned", approval_token="abcdef0123456789longtoken",
    )
    record = json.loads(list(tmp_path.glob("audit-*.log"))[0].read_text().strip())
    assert record["approval_token_prefix"] == "abcdef01"
    assert "abcdef0123456789longtoken" not in json.dumps(record)
