"""Diagnostic: try to open the SSH tunnel exactly like the pool does, with full logging."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

logging.basicConfig(level=logging.DEBUG, format="%(levelname)s %(name)s: %(message)s")

SRC = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC))

# Load secrets.env like the server does.
secrets_path = Path(os.environ.get("DB_MCP_SECRETS", Path.home() / ".db-access" / "secrets.env"))
if secrets_path.exists():
    for line in secrets_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        os.environ.setdefault(k.strip(), v.strip())

from db_mcp.profiles import default_profiles_path, load_profiles

profile_name = sys.argv[1] if len(sys.argv) > 1 else "career_service_agents_uat"
profiles = load_profiles(default_profiles_path())
p = profiles[profile_name]
ssh = p.ssh

print(f"\n=== Profile: {profile_name} ===")
print(f"SSH host={ssh.host}:{ssh.port} user={ssh.user}")
print(f"Key path: {ssh.key_path}")
print(f"Passphrase env: {ssh.key_passphrase_env} (set: {bool(os.environ.get(ssh.key_passphrase_env or ''))})")
print(f"Remote: {ssh.remote_host}:{ssh.remote_port}\n")

# Try with raw paramiko first to see the actual auth error.
import paramiko

client = paramiko.SSHClient()
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

key_path = Path(ssh.key_path).expanduser() if ssh.key_path else None
pp = os.environ.get(ssh.key_passphrase_env) if ssh.key_passphrase_env else None

try:
    print("--- Attempt: explicit key, legacy ssh-rsa allowed, agent off ---")
    client.connect(
        hostname=ssh.host,
        port=ssh.port,
        username=ssh.user,
        key_filename=str(key_path) if key_path else None,
        passphrase=pp,
        allow_agent=False,
        look_for_keys=False,
        timeout=15,
        disabled_algorithms={"pubkeys": ["rsa-sha2-512", "rsa-sha2-256", "ssh-dss"]},
    )
    print("SUCCESS: SSH session opened.")
    client.close()
except Exception as e:
    print(f"FAILED: {type(e).__name__}: {e}")
