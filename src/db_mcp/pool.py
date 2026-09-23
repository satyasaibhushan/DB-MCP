"""Per-profile connection pool with optional SSH tunnel.

Pools are lazy-created on first use. Each pool owns at most one SSH tunnel,
which stays open while any connection (live or idle) belongs to the pool.
An idle reaper closes connections past idle_timeout and tears down the
tunnel when the pool drains.
"""

from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import paramiko
import pymysql
from pymysql.connections import Connection
from sshtunnel import SSHTunnelForwarder

from .profiles import Profile, SSHConfig


# Old SSH servers don't advertise server-sig-algs and don't accept rsa-sha2-*
# signatures; OpenSSH falls back to legacy ssh-rsa (SHA-1) automatically,
# paramiko doesn't. ssh-dss is also disabled to dodge a crash in the modern
# cryptography backend on DSA keys found in ssh-agent.
_DISABLED_PUBKEYS = ["rsa-sha2-512", "rsa-sha2-256", "ssh-dss"]

# Tunnels for different profiles open concurrently (prewarm threads, parallel
# tool calls), so the injection can't be a save/patch/restore of the global
# Transport.__init__: overlapping pairs race and can leave the patch on for
# good. Instead a wrapper is installed once and only injects for the thread
# that is inside _start_tunnel_with_legacy_rsa (sshtunnel builds the
# Transport synchronously in start()).
_legacy_rsa = threading.local()
_patch_lock = threading.Lock()
_patch_installed = False


def _install_transport_patch() -> None:
    global _patch_installed
    with _patch_lock:
        if _patch_installed:
            return
        original_init = paramiko.Transport.__init__

        def patched(self, *args, **kwargs):  # type: ignore[no-redef]
            if getattr(_legacy_rsa, "active", False):
                kwargs.setdefault("disabled_algorithms", {"pubkeys": _DISABLED_PUBKEYS})
            return original_init(self, *args, **kwargs)

        paramiko.Transport.__init__ = patched  # type: ignore[method-assign]
        _patch_installed = True


def _start_tunnel_with_legacy_rsa(tunnel: SSHTunnelForwarder) -> None:
    """Open the tunnel with disabled_algorithms injected into paramiko.Transport."""
    _install_transport_patch()
    _legacy_rsa.active = True
    try:
        tunnel.start()
    finally:
        _legacy_rsa.active = False


class PoolError(Exception):
    pass


@dataclass
class _Entry:
    conn: Connection
    last_used: float


# Connections returned to the pool within this many seconds skip the
# ping-on-acquire health check. Saves ~5-15ms per query when the pool is hot.
_PING_SKIP_WINDOW_SECONDS = 30.0


class ConnectionPool:
    def __init__(self, profile: Profile):
        self.profile = profile
        self._lock = threading.Lock()
        self._cv = threading.Condition(self._lock)
        self._idle: list[_Entry] = []
        self._in_use: int = 0
        self._tunnel: SSHTunnelForwarder | None = None
        # Connections open outside _lock, so concurrent first acquires would
        # otherwise each start a tunnel and leak all but the last one.
        self._tunnel_lock = threading.Lock()
        self._closed = False
        self._reaper_thread: threading.Thread | None = None
        self._reaper_stop = threading.Event()

    # ---- tunnel ----

    def _resolve_key_path(self, ssh: SSHConfig) -> str | None:
        """Find an SSH private key to use. Explicit profile key wins; otherwise
        try the standard ~/.ssh defaults so GUI-launched clients still work."""
        if ssh.key_path:
            p = Path(ssh.key_path).expanduser()
            if not p.exists():
                raise PoolError(f"SSH key not found: {p}")
            return str(p)
        home_ssh = Path.home() / ".ssh"
        for name in ("id_ed25519", "id_rsa", "id_ecdsa", "id_dsa"):
            candidate = home_ssh / name
            if candidate.exists():
                return str(candidate)
        return None

    def _ensure_tunnel(self) -> tuple[str, int]:
        """Return (host, port) to connect MySQL on, opening SSH tunnel if needed."""
        ssh = self.profile.ssh
        if not ssh.enabled:
            return self.profile.host, self.profile.port

        with self._tunnel_lock:
            return self._ensure_tunnel_locked(ssh)

    def _ensure_tunnel_locked(self, ssh: SSHConfig) -> tuple[str, int]:
        if self._tunnel is None or not self._tunnel.is_active:
            bind_port = ssh.local_port or 0
            kwargs: dict[str, Any] = {
                "ssh_username": ssh.user,
                "remote_bind_address": (ssh.remote_host, ssh.remote_port),
                "local_bind_address": (ssh.local_host, bind_port),
                # Don't auto-scan ~/.ssh — agents often hold DSA/legacy keys
                # that blow up the modern cryptography backend during retries.
                "host_pkey_directories": [],
            }
            key_path = self._resolve_key_path(ssh)
            if key_path:
                kwargs["ssh_pkey"] = key_path
                kwargs["allow_agent"] = False
            else:
                kwargs["allow_agent"] = True
            if ssh.key_passphrase_env:
                pp = os.environ.get(ssh.key_passphrase_env)
                if pp:
                    kwargs["ssh_private_key_password"] = pp
            tunnel = SSHTunnelForwarder((ssh.host, ssh.port), **kwargs)
            _start_tunnel_with_legacy_rsa(tunnel)
            # Keep the SSH session alive across NATs/idle firewalls.
            try:
                tunnel.ssh_transport.set_keepalive(30)
            except Exception:
                pass
            self._tunnel = tunnel
        return self._tunnel.local_bind_host, self._tunnel.local_bind_port

    def _teardown_tunnel(self) -> None:
        with self._tunnel_lock:
            if self._tunnel is not None:
                try:
                    self._tunnel.stop()
                except Exception:
                    pass
                self._tunnel = None

    # ---- connections ----

    def _open_connection(self) -> Connection:
        host, port = self._ensure_tunnel()
        return pymysql.connect(
            host=host,
            port=port,
            user=self.profile.username,
            password=self.profile.password(),
            database=self.profile.database,
            autocommit=False,
            cursorclass=pymysql.cursors.Cursor,
            connect_timeout=10,
        )

    def _is_alive(self, conn: Connection) -> bool:
        try:
            conn.ping(reconnect=False)
            return True
        except Exception:
            return False

    def _verify_tunnel_round_trip(self) -> None:
        """Run a SELECT 1 via a throwaway connection to confirm end-to-end works."""
        conn = self._open_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchall()
        finally:
            conn.close()

    # ---- public API ----

    @contextmanager
    def acquire(self) -> Iterator[Connection]:
        if self._closed:
            raise PoolError("Pool is closed")

        deadline = time.monotonic() + self.profile.pool.acquire_timeout_seconds
        conn: Connection | None = None

        with self._cv:
            while True:
                # Reuse an idle, healthy connection. Skip the ping if the
                # connection was used very recently — the kernel will catch
                # truly broken sockets in the next exec.
                now = time.monotonic()
                while self._idle:
                    entry = self._idle.pop()
                    if (now - entry.last_used) < _PING_SKIP_WINDOW_SECONDS or self._is_alive(entry.conn):
                        conn = entry.conn
                        break
                    else:
                        try:
                            entry.conn.close()
                        except Exception:
                            pass
                if conn is not None:
                    self._in_use += 1
                    break

                # Create a new one if we have headroom.
                if self._in_use < self.profile.pool.max_size:
                    self._in_use += 1
                    break

                # Wait for someone to release.
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise PoolError(
                        f"Timed out waiting for connection on profile {self.profile.name!r}"
                    )
                self._cv.wait(timeout=remaining)

        # Outside the lock: open the connection if we got an empty slot.
        try:
            if conn is None:
                first_ever = self._tunnel is None and self.profile.ssh.enabled
                conn = self._open_connection()
                if first_ever:
                    # Verify the tunnel actually carries traffic.
                    try:
                        with conn.cursor() as cur:
                            cur.execute("SELECT 1")
                            cur.fetchall()
                    except Exception as e:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        with self._cv:
                            self._in_use -= 1
                            self._cv.notify_all()
                        self._teardown_tunnel()
                        raise PoolError(f"Tunnel round-trip failed: {e}") from e

                # Start reaper on first successful acquire.
                self._start_reaper_if_needed()

            yield conn

            # Reset session state on healthy return.
            try:
                conn.rollback()
            except Exception:
                pass
            with self._cv:
                self._idle.append(_Entry(conn=conn, last_used=time.monotonic()))
                self._in_use -= 1
                self._cv.notify_all()

        except Exception:
            # Bad connection: discard.
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            with self._cv:
                self._in_use -= 1
                self._cv.notify_all()
            raise

    def _start_reaper_if_needed(self) -> None:
        if self._reaper_thread is not None and self._reaper_thread.is_alive():
            return
        self._reaper_stop.clear()
        t = threading.Thread(
            target=self._reaper_loop,
            name=f"db-mcp-reaper-{self.profile.name}",
            daemon=True,
        )
        self._reaper_thread = t
        t.start()

    def _reaper_loop(self) -> None:
        idle_to = self.profile.pool.idle_timeout_seconds
        while not self._reaper_stop.wait(timeout=max(1, idle_to // 4)):
            if self._closed:
                return
            now = time.monotonic()
            to_close: list[Connection] = []
            with self._cv:
                keep: list[_Entry] = []
                for entry in self._idle:
                    if now - entry.last_used > idle_to:
                        to_close.append(entry.conn)
                    else:
                        keep.append(entry)
                self._idle = keep
                drained = self._in_use == 0 and not self._idle
            for c in to_close:
                try:
                    c.close()
                except Exception:
                    pass
            if drained:
                self._teardown_tunnel()
                return

    def close(self) -> None:
        with self._cv:
            self._closed = True
            idle = self._idle
            self._idle = []
        for entry in idle:
            try:
                entry.conn.close()
            except Exception:
                pass
        self._reaper_stop.set()
        self._teardown_tunnel()


class PoolRegistry:
    """Singleton-ish per-profile pool registry."""

    def __init__(self) -> None:
        self._pools: dict[str, ConnectionPool] = {}
        self._lock = threading.Lock()

    def get(self, profile: Profile) -> ConnectionPool:
        with self._lock:
            pool = self._pools.get(profile.name)
            if pool is None:
                pool = ConnectionPool(profile)
                self._pools[profile.name] = pool
            return pool

    def close_all(self) -> None:
        with self._lock:
            pools = list(self._pools.values())
            self._pools.clear()
        for p in pools:
            p.close()
