# AI Agent DB Access App Specification

## Goal

Build a reusable MCP server (agent plugin) that lets AI agent sessions query approved databases through named profiles while strictly enforcing database access policy outside the LLM.

The default behavior is read-only. Write queries are allowed only when all of the following are true:

- The selected DB profile permits the target database.
- The SQL operation is allowed for the target table.
- The query passes deterministic safety checks.
- The user explicitly approves that specific write operation.
- Ideally, the underlying DB user also has matching database-level grants.

The LLM may propose SQL and choose a profile, but it must not be trusted to enforce restrictions.

## Non-Goals

- Do not build a general-purpose database admin tool.
- Do not allow arbitrary raw credentials from chat.
- Do not rely on prompt instructions as the permission system.
- Do not support destructive schema operations in the first version.
- Do not store production secrets in repo files.

## Core Concepts

### DB Profile

A DB profile is a named connection and policy bundle.

Example:

```yaml
career_service_agents_uat:
  driver: mysql
  host: mysql-dev.vmock.com
  port: 3306
  database: career_service_agent_system
  username: csas.write
  password_env: CAREER_SERVICE_AGENT_UAT_PASSWORD

  ssh:
    enabled: true
    host: ssh.vmock.com
    user: limited-user
    local_host: 127.0.0.1
    local_port: 13306
    remote_host: mysql-dev.vmock.com
    remote_port: 3306

  permissions:
    reads:
      allow_tables:
        - "*"

    writes:
      require_user_approval: true
      deny_without_where:
        - UPDATE
        - DELETE
      allowed:
        tool_failures:
          - UPDATE
        pending_elicitations:
          - INSERT
          - UPDATE
          - DELETE

    blocked_operations:
      - DROP
      - ALTER
      - CREATE
      - TRUNCATE
      - GRANT
      - REVOKE
      - LOCK
      - UNLOCK
      - LOAD
      - CALL
```

### Permission Policy

The app must enforce permissions deterministically before executing SQL.

Policy checks must include:

- Named profile exists.
- SQL parses successfully.
- Multi-statement SQL is rejected by default.
- Statement type is classified.
- Target tables are extracted.
- Read operations only touch readable tables.
- Write operations only touch explicitly write-allowed tables.
- Write operation type is allowed for every target table.
- `UPDATE` and `DELETE` require `WHERE` unless the profile explicitly disables that guard.
- Blocked operations are always rejected.
- Unknown or unsupported SQL is rejected.

### Approval

Allowed writes still require explicit approval for the specific query.

Approval must be tied to:

- Profile name
- Normalized SQL
- Statement type
- Target tables
- Timestamp or nonce

Approval tokens must be:

- Single-use. Consumed on first `db_execute_write` call, success or failure.
- Short-lived. Default TTL of 5 minutes.
- Stored server-side, not just signed. Replay protection requires server state.

Normalized SQL for token binding is defined deterministically as:

- Comments stripped.
- Whitespace collapsed to single spaces.
- Trailing semicolons removed.
- Identifier casing preserved as written (MySQL identifiers are case-sensitive on Linux).
- Keywords uppercased.

Any mismatch between the SQL submitted to `db_execute_write` and the SQL bound to the approval token (after normalization) rejects the request.

The app should not accept vague approvals such as "writes are fine forever" unless a future admin mode is intentionally designed.

## Architecture

```text
AI agent (Cursor, Claude Code, Codex, etc.)
  -> DB Access MCP server
    -> profile loader
    -> SQL parser and classifier
    -> permission engine
    -> approval gate
    -> SSH tunnel manager
    -> database executor
    -> result formatter
```

The enforcement boundary is the MCP server/tool, not the LLM.

## Required App Tools

### `db_list_profiles`

Lists available DB profiles and their high-level capabilities.

Must not expose passwords or secrets.

Output should include:

- Profile name
- Driver
- Host/database label
- Read capability summary
- Write capability summary
- SSH requirement

### `db_describe_profile`

Shows detailed permissions for one profile.

Must not expose passwords or secrets.

### `db_query`

Runs a read-only query.

Inputs:

- `profile`
- `sql`
- optional `params` — values bound to positional `?` placeholders in `sql`
- optional `limit`
- optional `timeout_seconds`

Behavior:

- Rejects writes.
- Rejects blocked or unknown operations.
- Rejects a placeholder/params count mismatch.
- Binds `params` server-side via the driver; param values are not written to the audit log.
- Opens SSH tunnel when configured.
- Executes the query.
- Returns rows, column names, row count, and elapsed time.

### `db_plan_write`

Validates a write query without executing it.

Inputs:

- `profile`
- `sql`

Behavior:

- Parses SQL.
- Extracts operation and tables.
- Checks permission policy.
- Returns whether the write is allowed in principle.
- If allowed, returns an approval request payload.

### `db_execute_write`

Executes a write query only after approval.

Inputs:

- `profile`
- `sql`
- `approval_token`

Behavior:

- Re-runs all validation.
- Verifies the approval token matches the exact query/profile.
- Executes inside a transaction.
- Returns affected row count.
- Rolls back on error.

### `db_explain`

Runs `EXPLAIN` for supported read queries or approved write candidates.

This is useful before executing potentially broad updates.

No row limit is applied to `EXPLAIN` output.

## SQL Safety Requirements

Use a real SQL parser, not regex-only validation.

Recommended parser:

- Python: `sqlglot`
- TypeScript: `node-sql-parser` or equivalent mature parser

The parser must be invoked with the MySQL dialect explicitly. Default ANSI mode misses MySQL-specific syntax (backticks, `LIMIT` offset form, etc.).

Target table extraction must use the parser's scope analysis (e.g. `sqlglot.optimizer.scope`), not naive AST walks. This is required to:

- Distinguish CTE names from real tables.
- Resolve `db.table` qualified names.
- Handle backticked identifiers.
- Surface every table touched by subqueries and joins.

Regex may be used only as an additional defensive check, never as the primary parser.

The app must reject:

- Multiple statements by default
- Comments that hide additional SQL
- DDL statements
- Privilege statements
- Transaction control from user SQL, such as `COMMIT` or `ROLLBACK`
- `UPDATE` without `WHERE`
- `DELETE` without `WHERE`
- `INSERT ... SELECT` unless explicitly allowed
- Writes involving unapproved tables
- Writes involving joins unless explicitly allowed (including `UPDATE t1 JOIN t2 SET ...` — every joined table must independently pass the write-allowed check)
- Any statement the parser cannot classify

## SSH Tunnel Requirements

The app should manage SSH tunnels automatically for profiles that require them.

Requirements:

- Prefer native `ssh` when local agent/keychain support is needed.
- Support Paramiko or equivalent only when passphrase/key handling is reliable.
- Bind tunnels to `127.0.0.1`.
- Use profile-specific local ports or dynamically allocated ports.
- Verify tunnel startup before running queries. A successful local bind is not sufficient — execute a cheap round-trip (e.g. `SELECT 1`) through the tunnel before declaring it ready.
- Reuse tunnels across queries for the same profile. See Connection Pooling.

## Connection Pooling

The app must maintain a per-profile connection pool to avoid paying the SSH + MySQL handshake cost on every query.

Requirements:

- One pool per profile. Pools are keyed by profile name; no cross-profile reuse.
- Lazy creation. A profile's pool and its SSH tunnel are created on first use, not at server startup.
- Idle timeout. Default 5 minutes. Connections idle longer than the timeout are closed and the tunnel torn down if no connections remain.
- Max pool size. Default 5 connections per profile. Configurable per profile.
- Health check on acquire. Before handing out a pooled connection, ping it (e.g. `mysql_ping` or `SELECT 1`). Discard and replace if dead. This handles server-side `wait_timeout` kills and dropped SSH tunnels.
- Bounded wait. If the pool is at max and all connections are in use, callers wait with a timeout (default 10s) before failing.
- Reset on return. Connections returned to the pool must have any open transaction rolled back. Session state (`SET` variables, temp tables) is reset or the connection is discarded.
- Tunnel lifecycle is tied to the pool. The SSH tunnel for a profile stays open as long as the pool has any live connection. When the last connection is closed by the idle reaper, the tunnel is torn down.
- Graceful shutdown. On server stop, all pools drain and tunnels close cleanly.

Pooling is independent of approval-token TTL. A reused connection does not extend or imply approval for any write.

## Secrets

Secrets must not be committed to this repo.

Supported secret sources:

- Environment variables
- macOS Keychain
- 1Password CLI
- Local ignored config file

Recommended first version:

```text
~/.db-access/profiles.yaml
~/.db-access/secrets.env
```

`secrets.env` must stay local and ignored.

### Env Var Interpolation

Any string field in `profiles.yaml` may reference environment variables using:

- `${VAR}` — required; loader fails if unset.
- `${VAR:-default}` — falls back to `default` if `VAR` is unset.

This applies to every connection-level field (host, port, username, password, database, SSH host/user/ports, etc.). It does not apply inside the `permissions` block.

The password may be supplied either as `password: ${VAR}` (interpolated) or via the legacy `password_env: VAR_NAME` form, which reads the env var at use-time.

## Result Handling

The app should return compact, structured results.

For reads:

- Column names
- Rows
- Total returned row count
- Optional truncation notice
- Elapsed time

For writes:

- Statement type
- Target tables
- Affected row count
- Transaction status
- Elapsed time

Large result sets should be limited by default.

Default limit:

```text
2000 rows
```

The limit applies only to `SELECT` statements executed via `db_query`. It does not apply to:

- `EXPLAIN` output.
- Write result metadata.

The app should wrap user `SELECT` statements as `SELECT * FROM (<user_sql>) AS _capped LIMIT N` rather than appending `LIMIT N` to the original SQL. Appending breaks on `UNION`, queries that already have `LIMIT`, and statements with trailing clauses. Wrapping is uniform and parser-friendly.

When a result is truncated by the cap, the response must include an explicit truncation notice so the agent does not silently treat partial data as complete.

## Audit Log

The app should write a local audit log.

Log entries should include:

- Timestamp
- Agent thread/session id if available
- Profile
- Operation type
- Target tables
- SQL hash
- Redacted SQL preview
- Decision: allowed, rejected, executed
- Approval metadata for writes
- Affected row count for writes
- Error summary if failed

Do not log passwords.

The audit log should be append-only with file rotation (size or date based).

### Error Message Hygiene

MCP tool responses are fed back into the LLM's context. Error messages returned to the agent must not leak information the policy would otherwise withhold:

- Do not include row data, column values, or schema details in policy-rejection errors.
- Do not echo full SQL from other profiles or sessions.
- Database driver errors should be summarized, not passed through verbatim, when they may contain sensitive payload fragments.

## DB-Level Grants

The app-level policy is necessary but not sufficient for strong enforcement.

Where possible, create DB users whose grants match the profile policy.

Example:

```sql
CREATE USER 'csas_read'@'%' IDENTIFIED BY '...';
GRANT SELECT ON career_service_agent_system.* TO 'csas_read'@'%';

CREATE USER 'csas_tool_failures_writer'@'%' IDENTIFIED BY '...';
GRANT SELECT ON career_service_agent_system.* TO 'csas_tool_failures_writer'@'%';
GRANT UPDATE ON career_service_agent_system.tool_failures TO 'csas_tool_failures_writer'@'%';
```

The safest setup uses both:

- App-level policy checks
- DB-level grants

## First Version Scope

Version 1 should support:

- MySQL
- Named profiles
- SSH tunnel support
- Read queries
- Table-scoped write permissions
- Per-query write approval
- Local YAML config
- Environment-variable secrets
- Local audit log

Version 1 should not support:

- Web UI
- Shared team administration
- Automatic migrations
- DDL execution
- Stored procedure execution
- Cross-database writes

## Suggested Implementation Plan

1. Create the profile schema.
2. Build the profile loader.
3. Build the SQL parser/classifier.
4. Build the permission engine.
5. Build SSH tunnel management.
6. Build read query execution.
7. Build write planning.
8. Build approval-token flow.
9. Build write execution with transactions.
10. Add audit logging.
11. Package as an MCP server for AI agent hosts (Cursor, Claude Code, Codex, etc.).
12. Add an agent skill instructing sessions to use this tool for database work.

## Acceptance Criteria

- A read query like `SELECT COUNT(*) FROM tool_failures` succeeds for an approved profile.
- `UPDATE tool_failures SET status = 'resolved' WHERE id = 1` is blocked until explicit approval.
- `UPDATE tool_failures SET status = 'resolved'` is rejected because it has no `WHERE`.
- `DELETE FROM agent_threads WHERE id = 1` is rejected if `agent_threads` is not write-allowed.
- `DROP TABLE tool_failures` is always rejected.
- Multi-statement SQL is rejected.
- Passwords never appear in tool output.
- SSH tunnels stay open across queries via the connection pool and are closed once the pool drains on idle timeout or server shutdown.
- Audit logs show allowed, rejected, and executed decisions.
