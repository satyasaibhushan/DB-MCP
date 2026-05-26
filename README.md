# db-mcp

Policy-enforced MCP server for database access from AI agents. See [SPECS.md](SPECS.md).

## Install

```bash
pip install -e .[dev]
```

## Config

Place a profile file at `~/.db-access/profiles.yaml` and secrets at `~/.db-access/secrets.env`.
See `examples/profiles.yaml`.

## Run

```bash
db-mcp
```

The server speaks MCP over stdio. Wire it into an MCP-compatible client (Claude Code, Cursor, etc.).

## Test

```bash
pytest
```
