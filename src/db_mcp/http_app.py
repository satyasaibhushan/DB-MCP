"""Shared Streamable HTTP mode.

One long-lived process serves every local MCP client so pools and SSH tunnels
stay warm across sessions. The endpoint is stateless: each request stands
alone, both protocol eras are routed per request by the SDK, and all DB state
lives on the single DBMCPServer behind it.
"""

from __future__ import annotations

import contextlib
import hmac
import os
import secrets
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import TYPE_CHECKING

from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Receive, Scope, Send

if TYPE_CHECKING:
    from .server import DBMCPServer

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 7718
MCP_PATH = "/mcp"

_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")
_WILDCARD_HOSTS = ("0.0.0.0", "::", "")


class TokenError(Exception):
    pass


def default_token_path() -> Path:
    return Path(os.environ.get(
        "DB_MCP_HTTP_TOKEN_FILE", Path.home() / ".db-access" / "http-token"
    ))


def _read_token(path: Path) -> str:
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise TokenError(f"Token file is empty: {path}")
    return token


def load_or_create_token(path: Path) -> str:
    """Return the bearer token at `path`, creating it (mode 0600) if absent.

    The token is written to a private temp file and hard-linked into place, so
    creation is exclusive and a concurrent reader never sees a partial file.
    Whoever loses the race reads the winner's token.
    """
    try:
        return _read_token(path)
    except FileNotFoundError:
        pass

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")  # O_EXCL, 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(secrets.token_urlsafe(32) + "\n")
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass
    finally:
        os.unlink(tmp)
    return _read_token(path)


def _bearer_matches(header: str | None, token: str) -> bool:
    if header is None:
        return False
    scheme, _, presented = header.partition(" ")
    if scheme.lower() != "bearer":
        return False
    return hmac.compare_digest(presented.strip().encode(), token.encode())


def transport_security_for(host: str) -> TransportSecuritySettings:
    """DNS-rebinding allowlist: loopback names, plus the bind host if it is specific."""
    hosts = list(_LOOPBACK_HOSTS)
    if host not in _WILDCARD_HOSTS and host not in ("127.0.0.1", "localhost", "::1"):
        hosts.append(f"[{host}]" if ":" in host else host)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[f"{h}:*" for h in hosts],
        allowed_origins=[f"http://{h}:*" for h in hosts],
    )


class _GuardedMCP:
    """Host/Origin check, then bearer auth, in front of the SDK's /mcp app.

    Host/Origin runs first so a rebinding page is refused before credentials
    are even looked at. The SDK repeats the same check inside; that is cheap.
    """

    def __init__(self, app: ASGIApp, token: str, security: TransportSecuritySettings):
        self.app = app
        self.token = token
        self.guard = TransportSecurityMiddleware(security)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        rejection = await self.guard.validate_request(request)
        if rejection is not None:
            await rejection(scope, receive, send)
            return
        if not _bearer_matches(request.headers.get("authorization"), self.token):
            response = PlainTextResponse(
                "Unauthorized", status_code=401, headers={"WWW-Authenticate": "Bearer"}
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


async def _health(request: Request) -> JSONResponse:
    return JSONResponse({"ok": True})


def build_app(db: DBMCPServer, *, token: str, host: str = DEFAULT_HOST) -> Starlette:
    security = transport_security_for(host)
    mcp_app = db.server.streamable_http_app(
        streamable_http_path=MCP_PATH,
        stateless_http=True,
        json_response=True,
        transport_security=security,
        host=host,
    )

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        # A mounted app's own lifespan never runs, so the host app enters the
        # session manager. Pools close here rather than only in main() because
        # uvicorn re-raises SIGTERM after a graceful shutdown, which ends the
        # process before main()'s finally would run.
        try:
            async with db.server.session_manager.run():
                yield
        finally:
            db.pools.close_all()

    return Starlette(
        routes=[
            Route("/health", _health, methods=["GET"]),
            Mount("/", app=_GuardedMCP(mcp_app, token, security)),
        ],
        lifespan=lifespan,
    )


def serve_http(db: DBMCPServer, *, token: str, host: str, port: int) -> None:
    import uvicorn

    app = build_app(db, token=token, host=host)
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        lifespan="on",
        log_level="info",
        timeout_graceful_shutdown=10,
    )
    uvicorn.Server(config).run()
