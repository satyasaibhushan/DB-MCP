"""Shared HTTP mode: auth, Host/Origin, /health, both protocol eras, shared state.

The fixture profile points at a closed local port and no test calls a tool
that opens a connection, so nothing here touches a real database.
"""

import json
import os
import socket
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from db_mcp.approval import ApprovalStore
from db_mcp.audit import AuditLogger
from db_mcp.http_app import MCP_PATH, build_app, load_or_create_token
from db_mcp.pool import PoolRegistry
from db_mcp.profiles import load_profiles
from db_mcp.server import DBMCPServer


TOKEN = "test-token-not-secret"

PROFILES = """
fixture:
  driver: mysql
  host: 127.0.0.1
  port: 1
  database: testdb
  username: testuser
  password_env: DB_MCP_TEST_PW
  ssh:
    enabled: false
  permissions:
    reads:
      allow_tables: ["*"]
    writes:
      require_user_approval: true
      deny_without_where: [UPDATE, DELETE]
      allowed:
        tool_failures: [UPDATE]
    blocked_operations: [DROP, ALTER, CREATE]
"""

INIT_BODY = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def base_url(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("http")
    profiles_path = tmp / "profiles.yaml"
    profiles_path.write_text(PROFILES)
    db = DBMCPServer(
        profiles=load_profiles(profiles_path),
        approvals=ApprovalStore(ttl_seconds=300),
        audit=AuditLogger(tmp / "audit"),
        pools=PoolRegistry(),
    )
    port = _free_port()
    config = uvicorn.Config(
        build_app(db, token=TOKEN), host="127.0.0.1", port=port,
        lifespan="on", log_level="warning",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started:
        if time.time() > deadline or not thread.is_alive():
            raise RuntimeError("uvicorn did not start")
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def _client(base_url: str, mode: str = "auto", token: str = TOKEN) -> Client:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
    return Client(streamable_http_client(base_url + MCP_PATH, http_client=http), mode=mode)


def _payload(result):
    return json.loads(result.content[0].text)


# --- plain HTTP ------------------------------------------------------------

def test_health_needs_no_auth(base_url):
    r = httpx2.get(base_url + "/health")
    assert r.status_code == 200
    assert r.json() == {"ok": True}


def test_missing_token_is_401(base_url):
    r = httpx2.post(base_url + MCP_PATH, json=INIT_BODY, headers=MCP_HEADERS)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


def test_wrong_token_is_401(base_url):
    r = httpx2.post(
        base_url + MCP_PATH, json=INIT_BODY,
        headers={**MCP_HEADERS, "Authorization": "Bearer nope"},
    )
    assert r.status_code == 401


def test_right_token_without_origin_passes(base_url):
    r = httpx2.post(
        base_url + MCP_PATH, json=INIT_BODY,
        headers={**MCP_HEADERS, "Authorization": f"Bearer {TOKEN}"},
    )
    assert r.status_code == 200
    assert r.json()["result"]["serverInfo"]["name"] == "db-mcp"


def test_foreign_host_is_rejected_before_auth(base_url):
    r = httpx2.post(
        base_url + MCP_PATH, json=INIT_BODY,
        headers={**MCP_HEADERS, "Authorization": f"Bearer {TOKEN}", "Host": "evil.example:80"},
    )
    assert r.status_code == 421


def test_foreign_origin_is_rejected(base_url):
    r = httpx2.post(
        base_url + MCP_PATH, json=INIT_BODY,
        headers={
            **MCP_HEADERS, "Authorization": f"Bearer {TOKEN}",
            "Origin": "http://evil.example",
        },
    )
    assert r.status_code == 403


def test_loopback_origin_passes(base_url):
    port = base_url.rsplit(":", 1)[1]
    r = httpx2.post(
        base_url + MCP_PATH, json=INIT_BODY,
        headers={
            **MCP_HEADERS, "Authorization": f"Bearer {TOKEN}",
            "Origin": f"http://localhost:{port}",
        },
    )
    assert r.status_code == 200


# --- MCP clients -----------------------------------------------------------

async def test_auto_mode_negotiates_2026(base_url):
    async with _client(base_url) as client:
        assert client.protocol_version == "2026-07-28"
        tools = await client.list_tools()
        assert "db_query" in {t.name for t in tools.tools}


async def test_legacy_mode_still_works(base_url):
    async with _client(base_url, mode="legacy") as client:
        assert client.protocol_version < "2026-07-28"
        result = await client.call_tool("db_list_profiles", {})
        assert result.is_error is False
        assert _payload(result)[0]["name"] == "fixture"


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_validation_error_is_tool_error(base_url, mode):
    async with _client(base_url, mode=mode) as client:
        result = await client.call_tool("db_query", {"profile": "fixture"})
        assert result.is_error is True
        assert result.content[0].text.startswith("Input validation error:")


async def test_state_is_shared_across_connections(base_url):
    # Approval tokens live on the one process-wide DBMCPServer, so a token
    # issued to client A is visible to client B. Both calls stop at the
    # approval check, before any connection is opened.
    sql = "UPDATE tool_failures SET status = 'x' WHERE id = 1"
    async with _client(base_url) as a:
        plan = _payload(await a.call_tool("db_plan_write", {"profile": "fixture", "sql": sql}))
    token = plan["approval_token"]

    async with _client(base_url, mode="legacy") as b:
        other_sql = "UPDATE tool_failures SET status = 'y' WHERE id = 1"
        first = await b.call_tool(
            "db_execute_write",
            {"profile": "fixture", "sql": other_sql, "approval_token": token},
        )
        again = await b.call_tool(
            "db_execute_write",
            {"profile": "fixture", "sql": other_sql, "approval_token": token},
        )
    assert _payload(first)["error"] == "Approval token does not match the submitted SQL"
    assert _payload(again)["error"] == "Unknown or already-used approval token"


# --- token file ------------------------------------------------------------

def test_token_file_created_private(tmp_path: Path):
    path = tmp_path / "sub" / "http-token"
    token = load_or_create_token(path)
    assert len(token) >= 40
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert load_or_create_token(path) == token
    assert [p.name for p in path.parent.iterdir()] == ["http-token"]


def test_token_file_race_has_one_winner(tmp_path: Path):
    path = tmp_path / "http-token"
    with ThreadPoolExecutor(max_workers=8) as pool:
        tokens = set(pool.map(lambda _: load_or_create_token(path), range(16)))
    assert tokens == {path.read_text().strip()}
    assert [p.name for p in tmp_path.iterdir()] == ["http-token"]


def test_existing_token_file_is_reused(tmp_path: Path):
    path = tmp_path / "http-token"
    path.write_text("  preset-token \n")
    assert load_or_create_token(path) == "preset-token"
