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
- optional `limit`
- optional `timeout_seconds`

Behavior:

- Rejects writes.
- Rejects blocked or unknown operations.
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

## SQL Safety Requirements

Use a real SQL parser, not regex-only validation.

Recommended parser:

- Python: `sqlglot`
- TypeScript: `node-sql-parser` or equivalent mature parser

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
- Writes involving joins unless explicitly allowed
- Any statement the parser cannot classify

## SSH Tunnel Requirements

The app should manage SSH tunnels automatically for profiles that require them.

Requirements:

- Prefer native `ssh` when local agent/keychain support is needed.
- Support Paramiko or equivalent only when passphrase/key handling is reliable.
- Bind tunnels to `127.0.0.1`.
- Use profile-specific local ports or dynamically allocated ports.
- Verify tunnel startup before running queries.
- Tear down short-lived tunnels after use.
- Optionally reuse tunnels with idle timeout in a later version.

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
100 rows
```

The app may either inject a limit for simple `SELECT` statements or require the user query to include one.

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
- Long-lived background tunnel daemon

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
- SSH tunnels are closed after query execution.
- Audit logs show allowed, rejected, and executed decisions.
