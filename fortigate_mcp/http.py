"""Streamable HTTP transport, an option beside stdio for running the server next to the firewall.

Off unless FORTIGATE_MCP_TRANSPORT=http. Every request needs the bearer token from
FORTIGATE_MCP_HTTP_TOKEN. The server listens on loopback by default; another address needs TLS
(FORTIGATE_MCP_TLS_CERT and FORTIGATE_MCP_TLS_KEY), or FORTIGATE_MCP_ALLOW_PLAINTEXT=true when a TLS
proxy sits in front, because this endpoint can change the firewall.
"""

from __future__ import annotations

import hmac
import ipaddress
import os
from dataclasses import dataclass
from typing import Any

from .client import env_flag

MIN_TOKEN_LENGTH = 32
LOOPBACK_NAMES = {"localhost"}


@dataclass
class HttpSettings:
    host: str
    port: int
    token: str
    path: str = "/mcp"
    tls_cert: str | None = None
    tls_key: str | None = None
    plaintext_ok: bool = False

    @property
    def loopback(self) -> bool:
        if self.host in LOOPBACK_NAMES:
            return True
        try:
            return ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            return False

    @property
    def url(self) -> str:
        scheme = "https" if self.tls_cert else "http"
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{scheme}://{host}:{self.port}{self.path}"


def transport() -> str:
    value = (os.getenv("FORTIGATE_MCP_TRANSPORT") or "stdio").strip().lower()
    if value not in ("stdio", "http"):
        raise ValueError(f"FORTIGATE_MCP_TRANSPORT must be stdio or http, not {value!r}")
    return value


def settings_from_env() -> HttpSettings:
    """Read and check the HTTP settings; raises ValueError on anything unsafe or malformed."""
    token = os.getenv("FORTIGATE_MCP_HTTP_TOKEN") or ""
    if len(token) < MIN_TOKEN_LENGTH:
        raise ValueError(
            f"FORTIGATE_MCP_HTTP_TOKEN must be set to at least {MIN_TOKEN_LENGTH} characters for the HTTP "
            'transport (e.g. python -c "import secrets; print(secrets.token_urlsafe(32))")'
        )
    port_raw = os.getenv("FORTIGATE_MCP_PORT") or "8765"
    try:
        port = int(port_raw)
    except ValueError:
        raise ValueError(f"FORTIGATE_MCP_PORT must be a number, not {port_raw!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError("FORTIGATE_MCP_PORT must be 1-65535")
    s = HttpSettings(
        host=(os.getenv("FORTIGATE_MCP_HOST") or "127.0.0.1").strip(),
        port=port,
        token=token,
        tls_cert=os.getenv("FORTIGATE_MCP_TLS_CERT") or None,
        tls_key=os.getenv("FORTIGATE_MCP_TLS_KEY") or None,
        plaintext_ok=env_flag("FORTIGATE_MCP_ALLOW_PLAINTEXT", False),
    )
    if bool(s.tls_cert) != bool(s.tls_key):
        raise ValueError("Set both FORTIGATE_MCP_TLS_CERT and FORTIGATE_MCP_TLS_KEY, or neither")
    if not s.loopback and not s.tls_cert and not s.plaintext_ok:
        raise ValueError(
            f"FORTIGATE_MCP_HOST={s.host} isn't loopback: the token and every firewall change would cross "
            "the network in plain HTTP. Set FORTIGATE_MCP_TLS_CERT and FORTIGATE_MCP_TLS_KEY, or "
            "FORTIGATE_MCP_ALLOW_PLAINTEXT=true if a TLS proxy terminates in front of it."
        )
    return s


class BearerAuth:
    """ASGI middleware: refuse any HTTP request without the exact bearer token."""

    def __init__(self, app: Any, token: str) -> None:
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            given = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(given, self.expected):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")],
                    }
                )
                await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
                return
        await self.app(scope, receive, send)


def build_app(server: Any, s: HttpSettings) -> Any:
    from mcp.server.transport_security import TransportSecuritySettings

    security = None
    if not s.loopback:
        # The bearer token already stops a browser on a rebinding attack; the Host header of a
        # remote deployment isn't known in advance.
        security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    app = server.streamable_http_app(streamable_http_path=s.path, host=s.host, transport_security=security)
    return BearerAuth(app, s.token)


async def serve(server: Any, s: HttpSettings) -> None:
    import uvicorn

    config = uvicorn.Config(
        build_app(server, s),
        host=s.host,
        port=s.port,
        ssl_certfile=s.tls_cert,
        ssl_keyfile=s.tls_key,
        log_level="warning",
        lifespan="on",
    )
    await uvicorn.Server(config).serve()
