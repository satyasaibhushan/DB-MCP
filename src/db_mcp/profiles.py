"""Profile loader. Parses YAML profile config into typed dataclasses.

Any string value in the YAML may reference environment variables using
``${VAR}`` or ``${VAR:-default}`` syntax. Interpolation is applied to every
string field — host, port, username, password, database, SSH config, etc.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class ProfileError(Exception):
    pass


@dataclass(frozen=True)
class SSHConfig:
    enabled: bool
    host: str | None = None
    port: int = 22
    user: str | None = None
    local_host: str = "127.0.0.1"
    local_port: int | None = None
    remote_host: str | None = None
    remote_port: int | None = None
    key_path: str | None = None
    key_passphrase_env: str | None = None


@dataclass(frozen=True)
class PoolConfig:
    max_size: int = 5
    idle_timeout_seconds: int = 300
    acquire_timeout_seconds: int = 10
    prewarm: bool = False  # open one connection at server startup


@dataclass(frozen=True)
class WritePolicy:
    require_user_approval: bool = True
    deny_without_where: tuple[str, ...] = ("UPDATE", "DELETE")
    # table -> set of allowed operations
    allowed: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class ReadPolicy:
    allow_tables: tuple[str, ...] = ("*",)


@dataclass(frozen=True)
class Permissions:
    reads: ReadPolicy
    writes: WritePolicy
    blocked_operations: frozenset[str]


@dataclass(frozen=True)
class Profile:
    name: str
    driver: str
    host: str
    port: int
    database: str
    username: str
    # Either a literal password (after interpolation) or None if password_env is used.
    password_value: str | None
    password_env: str | None
    ssh: SSHConfig
    pool: PoolConfig
    permissions: Permissions

    def password(self) -> str:
        if self.password_value is not None:
            return self.password_value
        if self.password_env:
            pw = os.environ.get(self.password_env)
            if pw is None:
                raise ProfileError(
                    f"Password env var {self.password_env!r} not set for profile {self.name!r}"
                )
            return pw
        raise ProfileError(f"No password configured for profile {self.name!r}")

    def read_capability_summary(self) -> str:
        tables = self.permissions.reads.allow_tables
        if tables == ("*",):
            return "all tables"
        return f"{len(tables)} tables"

    def write_capability_summary(self) -> str:
        w = self.permissions.writes
        if not w.allowed:
            return "none"
        return ", ".join(
            f"{t}: {'/'.join(sorted(ops))}" for t, ops in sorted(w.allowed.items())
        )


_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _interpolate(value: Any) -> Any:
    """Recursively replace ${VAR} and ${VAR:-default} in strings.

    - ${VAR} requires VAR to be set, otherwise raises.
    - ${VAR:-default} falls back to default if VAR is unset.
    - If the entire value is a single ${VAR} reference and VAR is unset
      with no default, raises ProfileError.
    """
    if isinstance(value, dict):
        return {k: _interpolate(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_interpolate(v) for v in value]
    if not isinstance(value, str):
        return value

    missing: list[str] = []

    def _sub(match: re.Match[str]) -> str:
        name = match.group(1)
        default = match.group(2)
        if name in os.environ:
            return os.environ[name]
        if default is not None:
            return default
        missing.append(name)
        return ""

    result = _ENV_RE.sub(_sub, value)
    if missing:
        raise ProfileError(
            f"Required env var(s) not set: {', '.join(sorted(set(missing)))}"
        )
    return result


def _parse_ssh(raw: dict[str, Any] | None) -> SSHConfig:
    if not raw:
        return SSHConfig(enabled=False)
    enabled = raw.get("enabled")
    # Allow string "true"/"false" after env interpolation.
    if isinstance(enabled, str):
        enabled = enabled.strip().lower() in ("1", "true", "yes", "on")
    if not enabled:
        return SSHConfig(enabled=False)

    local_port = raw.get("local_port")
    if isinstance(local_port, str) and local_port.strip():
        local_port = int(local_port)
    elif local_port == "" or local_port is None:
        local_port = None

    port = raw.get("port", 22)
    if isinstance(port, str) and port.strip():
        port = int(port)
    elif not port:
        port = 22

    return SSHConfig(
        enabled=True,
        host=raw["host"],
        port=int(port),
        user=raw["user"],
        local_host=raw.get("local_host", "127.0.0.1") or "127.0.0.1",
        local_port=local_port,
        remote_host=raw["remote_host"],
        remote_port=int(raw["remote_port"]),
        key_path=raw.get("key_path") or None,
        key_passphrase_env=raw.get("key_passphrase_env") or None,
    )


def _parse_pool(raw: dict[str, Any] | None) -> PoolConfig:
    if not raw:
        return PoolConfig()
    prewarm = raw.get("prewarm", False)
    if isinstance(prewarm, str):
        prewarm = prewarm.strip().lower() in ("1", "true", "yes", "on")
    return PoolConfig(
        max_size=int(raw.get("max_size", 5)),
        idle_timeout_seconds=int(raw.get("idle_timeout_seconds", 300)),
        acquire_timeout_seconds=int(raw.get("acquire_timeout_seconds", 10)),
        prewarm=bool(prewarm),
    )


def _parse_permissions(raw: dict[str, Any]) -> Permissions:
    reads_raw = raw.get("reads") or {}
    writes_raw = raw.get("writes") or {}
    blocked = frozenset(op.upper() for op in (raw.get("blocked_operations") or []))

    reads = ReadPolicy(
        allow_tables=tuple(reads_raw.get("allow_tables", ["*"])),
    )

    # writes.allowed is a table -> [ops] mapping. The example also nests it under
    # subkeys ("tool_failures", "pending_elicitations"); we accept flat or grouped.
    allowed_raw: dict[str, Any] = writes_raw.get("allowed") or {}
    flat: dict[str, frozenset[str]] = {}
    for key, value in allowed_raw.items():
        if isinstance(value, list):
            flat[key] = frozenset(op.upper() for op in value)
        elif isinstance(value, dict):
            for tbl, ops in value.items():
                flat[tbl] = frozenset(op.upper() for op in ops)
        else:
            raise ProfileError(f"writes.allowed[{key}] must be list or dict")

    writes = WritePolicy(
        require_user_approval=bool(writes_raw.get("require_user_approval", True)),
        deny_without_where=tuple(
            op.upper() for op in writes_raw.get("deny_without_where", ["UPDATE", "DELETE"])
        ),
        allowed=flat,
    )

    return Permissions(reads=reads, writes=writes, blocked_operations=blocked)


def load_profiles(path: Path) -> dict[str, Profile]:
    if not path.exists():
        raise ProfileError(f"Profile file not found: {path}")
    with path.open() as f:
        raw = yaml.safe_load(f) or {}
    if not isinstance(raw, dict):
        raise ProfileError("Profile file must be a YAML mapping at the top level")

    profiles: dict[str, Profile] = {}
    for name, body in raw.items():
        if not isinstance(body, dict):
            raise ProfileError(f"Profile {name!r} must be a mapping")
        # Permissions and pool config are not subject to env interpolation;
        # everything else (connection details, ssh) is.
        permissions_raw = body.get("permissions") or {}
        pool_raw = body.get("pool")
        connection_raw = {k: v for k, v in body.items() if k not in ("permissions", "pool")}
        try:
            connection = _interpolate(connection_raw)
        except ProfileError as e:
            raise ProfileError(f"Profile {name!r}: {e}") from e

        try:
            password_value = connection.get("password")
            password_env = connection.get("password_env")
            if password_value is None and not password_env:
                raise ProfileError(
                    f"Profile {name!r} must set either 'password' or 'password_env'"
                )
            profile = Profile(
                name=name,
                driver=connection["driver"],
                host=connection["host"],
                port=int(connection.get("port") or 3306),
                database=connection["database"],
                username=connection["username"],
                password_value=password_value,
                password_env=password_env,
                ssh=_parse_ssh(connection.get("ssh")),
                pool=_parse_pool(pool_raw),
                permissions=_parse_permissions(permissions_raw),
            )
        except KeyError as e:
            raise ProfileError(f"Profile {name!r} missing required key: {e.args[0]}") from e
        profiles[name] = profile
    return profiles


def default_profiles_path() -> Path:
    return Path.home() / ".db-access" / "profiles.yaml"
