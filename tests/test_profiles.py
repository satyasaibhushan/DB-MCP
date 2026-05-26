from pathlib import Path

import pytest

from db_mcp.profiles import ProfileError, load_profiles


SAMPLE = """
test_profile:
  driver: mysql
  host: example.com
  port: 3306
  database: testdb
  username: testuser
  password_env: TEST_PW
  ssh:
    enabled: false
  permissions:
    reads:
      allow_tables:
        - tool_failures
    writes:
      require_user_approval: true
      deny_without_where: [UPDATE, DELETE]
      allowed:
        tool_failures: [UPDATE]
        pending_elicitations: [INSERT, UPDATE, DELETE]
    blocked_operations: [DROP, ALTER, CREATE]
"""


def test_load_profiles(tmp_path: Path):
    p = tmp_path / "profiles.yaml"
    p.write_text(SAMPLE)
    profiles = load_profiles(p)
    assert "test_profile" in profiles
    pr = profiles["test_profile"]
    assert pr.permissions.writes.allowed["tool_failures"] == frozenset({"UPDATE"})
    assert pr.permissions.writes.allowed["pending_elicitations"] == frozenset(
        {"INSERT", "UPDATE", "DELETE"}
    )
    assert "DROP" in pr.permissions.blocked_operations


def test_load_profiles_grouped_allowed(tmp_path: Path):
    grouped = """
g:
  driver: mysql
  host: x
  port: 3306
  database: d
  username: u
  password_env: P
  permissions:
    reads:
      allow_tables: ["*"]
    writes:
      allowed:
        group_a:
          tool_failures: [UPDATE]
    blocked_operations: []
"""
    p = tmp_path / "p.yaml"
    p.write_text(grouped)
    profiles = load_profiles(p)
    assert profiles["g"].permissions.writes.allowed["tool_failures"] == frozenset({"UPDATE"})


INTERP = """
envprof:
  driver: mysql
  host: ${TEST_HOST}
  port: ${TEST_PORT:-3306}
  database: ${TEST_DB:-defdb}
  username: ${TEST_USER}
  password: ${TEST_PASSWORD}
  ssh:
    enabled: ${TEST_SSH_ENABLED:-true}
    host: ${TEST_SSH_HOST}
    user: ${TEST_SSH_USER}
    local_port: ${TEST_SSH_LPORT:-13307}
    remote_host: ${TEST_SSH_RHOST}
    remote_port: ${TEST_SSH_RPORT:-3306}
  permissions:
    reads:
      allow_tables: ["*"]
    writes:
      allowed: {}
    blocked_operations: []
"""


def test_env_interpolation(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("TEST_HOST", "envhost")
    monkeypatch.setenv("TEST_USER", "envuser")
    monkeypatch.setenv("TEST_PASSWORD", "envpw")
    monkeypatch.setenv("TEST_SSH_HOST", "ssh.example")
    monkeypatch.setenv("TEST_SSH_USER", "sshuser")
    monkeypatch.setenv("TEST_SSH_RHOST", "remote.example")

    p = tmp_path / "p.yaml"
    p.write_text(INTERP)
    profiles = load_profiles(p)
    pr = profiles["envprof"]
    assert pr.host == "envhost"
    assert pr.username == "envuser"
    assert pr.password() == "envpw"
    assert pr.port == 3306                  # default kicked in
    assert pr.database == "defdb"
    assert pr.ssh.enabled is True           # "true" coerced
    assert pr.ssh.host == "ssh.example"
    assert pr.ssh.user == "sshuser"
    assert pr.ssh.local_port == 13307
    assert pr.ssh.remote_host == "remote.example"
    assert pr.ssh.remote_port == 3306


def test_missing_required_env_raises(tmp_path: Path, monkeypatch):
    for var in ("TEST_HOST", "TEST_USER", "TEST_PASSWORD",
                "TEST_SSH_HOST", "TEST_SSH_USER", "TEST_SSH_RHOST"):
        monkeypatch.delenv(var, raising=False)
    p = tmp_path / "p.yaml"
    p.write_text(INTERP)
    with pytest.raises(ProfileError, match="Required env var"):
        load_profiles(p)


def test_password_env_still_works(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("LEGACY_PW", "fromenv")
    p = tmp_path / "p.yaml"
    p.write_text("""
legacy:
  driver: mysql
  host: h
  port: 3306
  database: d
  username: u
  password_env: LEGACY_PW
  permissions:
    reads:
      allow_tables: ["*"]
    writes:
      allowed: {}
    blocked_operations: []
""")
    profiles = load_profiles(p)
    assert profiles["legacy"].password() == "fromenv"
