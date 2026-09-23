"""stdio transport in both protocol eras, against a fixture profile."""

import json
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from tests.test_http import PROFILES

SRC = Path(__file__).resolve().parent.parent / "src"


@pytest.fixture
def params(tmp_path: Path) -> StdioServerParameters:
    profiles_path = tmp_path / "profiles.yaml"
    profiles_path.write_text(PROFILES)
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "db_mcp.server"],
        env={
            "PYTHONPATH": str(SRC),
            "DB_MCP_PROFILES": str(profiles_path),
            "DB_MCP_SECRETS": str(tmp_path / "missing.env"),
            "DB_MCP_AUDIT_DIR": str(tmp_path / "audit"),
        },
    )


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_stdio_serves_both_eras(params, mode):
    async with Client(params, mode=mode) as client:
        if mode == "auto":
            assert client.protocol_version == "2026-07-28"
        else:
            assert client.protocol_version < "2026-07-28"
        tools = await client.list_tools()
        assert len(tools.tools) == 8
        listed = await client.call_tool("db_list_profiles", {})
        assert listed.is_error is False
        assert json.loads(listed.content[0].text)[0]["name"] == "fixture"
        bad = await client.call_tool("db_list_profiles", {"bogus": 1})
        assert bad.is_error is True
