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

## Shared HTTP mode

One long-lived process can serve every local client, so pools and SSH tunnels stay warm across sessions.

```bash
db-mcp --http [--host 127.0.0.1] [--port 7718]
```

- Endpoint: `http://127.0.0.1:7718/mcp` (Streamable HTTP, stateless, both protocol eras). `GET /health` returns `{"ok": true}` without auth.
- Host and port also come from `DB_MCP_HTTP_HOST` / `DB_MCP_HTTP_PORT`. Binds loopback by default; Host and Origin headers are checked against loopback names.
- Auth: `Authorization: Bearer <token>`, where the token is read from `~/.db-access/http-token` (override with `DB_MCP_HTTP_TOKEN_FILE`). The file is generated with mode 0600 on first start if missing.

Run it as an always-on launchd agent (logs in `~/Library/Logs/db-mcp/`):

```bash
scripts/install-launchd.sh              # install or update, health-checked
scripts/install-launchd.sh --uninstall
```

## Test

```bash
pytest
```
