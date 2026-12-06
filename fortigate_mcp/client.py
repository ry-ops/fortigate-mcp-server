"""FortiOS REST API client with API-token and session (username/password) auth."""

from __future__ import annotations

import asyncio
import os
import ssl
import sys
from dataclasses import dataclass
from typing import Any

import httpx
from dotenv import load_dotenv

# Load .env before reading the settings below; they are read once, at import time.
load_dotenv()

_OFF = ("false", "0", "no", "off")
_ON = ("true", "1", "yes", "on")


def env_flag(var: str, default: bool) -> bool:
    """Read a true/false setting. Accepts true/false, 1/0, yes/no, on/off; raises on anything else."""
    raw = os.getenv(var, "").strip().lower()
    if raw == "":
        return default
    if raw in _ON:
        return True
    if raw in _OFF:
        return False
    raise ValueError(f"{var}={os.getenv(var)!r} is not one of {', '.join(_ON + _OFF)}")


def tls_verify(var: str) -> bool | str:
    """Read a *_VERIFY_SSL setting: True (the default), False, or a path to a CA bundle.

    A CA bundle keeps a self-signed admin certificate verified instead of turning checks off.
    """
    raw = os.getenv(var, "").strip()
    if raw.lower() in _OFF:
        return False
    if raw.lower() in ("", "true", "1", "yes", "on"):
        return True
    return os.path.expanduser(raw)


def ssl_verify(setting: bool | str, var: str) -> bool | ssl.SSLContext:
    """Turn a tls_verify() value into what httpx accepts, warning on stderr when checks are off."""
    if setting is False:
        print(
            f"! {var}=false: TLS certificates are not verified; anyone on the network path can "
            "read or alter this traffic, including the credentials",
            file=sys.stderr,
        )
        return False
    if setting is True:
        return True
    if not os.path.isfile(setting):
        raise ValueError(f"{var}: CA bundle not found: {setting}")
    return ssl.create_default_context(cafile=setting)


FORTIGATE_HOST = os.getenv("FORTIGATE_HOST", "")
FORTIGATE_PORT = os.getenv("FORTIGATE_PORT", "443")
FORTIGATE_API_TOKEN = os.getenv("FORTIGATE_API_TOKEN", "")
FORTIGATE_USERNAME = os.getenv("FORTIGATE_USERNAME", "")
FORTIGATE_PASSWORD = os.getenv("FORTIGATE_PASSWORD", "")
FORTIGATE_VDOM = os.getenv("FORTIGATE_VDOM", "root")
FORTIGATE_VERIFY_SSL = tls_verify("FORTIGATE_VERIFY_SSL")
try:
    FORTIGATE_READ_ONLY = env_flag("FORTIGATE_READ_ONLY", False)
    _READ_ONLY_ERROR = ""
except ValueError as e:
    # Fail closed: an unreadable value must never leave writes on. _validate_config refuses to start.
    FORTIGATE_READ_ONLY = True
    _READ_ONLY_ERROR = str(e)
# Waits before each GET retry; the attempt after the last delay is final.
RETRY_DELAYS: tuple[float, ...] = (0.5, 1.0, 2.0)
RETRY_STATUSES = (429, 503)
FORTIGATE_TIMEOUT = float(os.getenv("FORTIGATE_TIMEOUT", "30"))


def _validate_config() -> None:
    if _READ_ONLY_ERROR:
        print(f"Error: {_READ_ONLY_ERROR}", file=sys.stderr)
        sys.exit(1)
    if os.getenv("FORTIGATE_DEVICES"):
        return  # the devices file is checked when it is loaded
    if not FORTIGATE_HOST:
        print("Error: FORTIGATE_HOST must be set", file=sys.stderr)
        sys.exit(1)
    if not FORTIGATE_API_TOKEN and not (FORTIGATE_USERNAME and FORTIGATE_PASSWORD):
        print(
            "Error: set FORTIGATE_API_TOKEN, or FORTIGATE_USERNAME + FORTIGATE_PASSWORD",
            file=sys.stderr,
        )
        sys.exit(1)


class FortiGateAPIError(Exception):
    """A non-2xx FortiOS response, keeping the details FortiOS sends back.

    FortiOS explains most failures in the JSON body (``cli_error``, ``error``),
    so the message includes them instead of only the HTTP status.
    """

    def __init__(self, method: str, path: str, status: int, body: Any) -> None:
        self.method = method
        self.path = path
        self.status = status
        self.body = body
        detail = ""
        if isinstance(body, dict):
            parts = []
            if body.get("cli_error"):
                cli = body["cli_error"]
                parts.append("; ".join(cli) if isinstance(cli, list) else str(cli))
            if body.get("error") not in (None, 0):
                parts.append(f"error={body['error']}")
            for key in ("status_message", "error_message", "forticare_error_message"):
                if body.get(key):
                    parts.append(str(body[key]))
            detail = " | ".join(p for p in parts if p)
        elif body:
            detail = str(body)[:300]
        super().__init__(f"{method} {path} -> HTTP {status}" + (f": {detail}" if detail else ""))


@dataclass(frozen=True)
class DeviceConfig:
    """One FortiGate from FORTIGATE_DEVICES. Without that file the FORTIGATE_* variables are used."""

    name: str
    host: str
    port: str = "443"
    token: str = ""
    username: str = ""
    password: str = ""
    vdom: str = "root"
    verify_ssl: bool | str = True
    read_only: bool = False


class FortiGateClient:
    def __init__(self, device: DeviceConfig | None = None) -> None:
        # Without a device the FORTIGATE_* settings are read when used, as before multi-device support.
        self.device = device
        self.name = device.name if device else "default"
        self.base_url = f"https://{self.host}:{self.port}"
        verify, var = (
            (device.verify_ssl, f"FORTIGATE_DEVICES {device.name}.verify_ssl")
            if device
            else (FORTIGATE_VERIFY_SSL, "FORTIGATE_VERIFY_SSL")
        )
        self.client = httpx.AsyncClient(verify=ssl_verify(verify, var), timeout=FORTIGATE_TIMEOUT)
        self.csrf_token: str | None = None
        self.session_auth = False

    @property
    def host(self) -> str:
        return self.device.host if self.device else FORTIGATE_HOST

    @property
    def port(self) -> str:
        return self.device.port if self.device else FORTIGATE_PORT

    @property
    def token(self) -> str:
        return self.device.token if self.device else FORTIGATE_API_TOKEN

    @property
    def username(self) -> str:
        return self.device.username if self.device else FORTIGATE_USERNAME

    @property
    def password(self) -> str:
        return self.device.password if self.device else FORTIGATE_PASSWORD

    @property
    def vdom(self) -> str:
        return self.device.vdom if self.device else FORTIGATE_VDOM

    @property
    def read_only(self) -> bool:
        # FORTIGATE_READ_ONLY is a floor: on, it makes every device read-only.
        return FORTIGATE_READ_ONLY or bool(self.device and self.device.read_only)

    def _read_only_source(self) -> str:
        return "FORTIGATE_READ_ONLY" if FORTIGATE_READ_ONLY else f"device {self.name}"

    async def authenticate(self) -> None:
        label = f"{self.name}: " if self.device else ""
        if self.token:
            print(f"✓ {label}API token auth", file=sys.stderr)
            return
        await self._session_login()
        print(f"✓ {label}Session auth: {self.username}", file=sys.stderr)

    async def _session_login(self) -> None:
        # FortiOS 7.6 removed form-based /logincheck; the GUI logs in with JSON here.
        response = await self.client.post(
            f"{self.base_url}/api/v2/authentication",
            json={"username": self.username, "password": self.password},
        )
        body = _json(response)
        if not isinstance(body, dict) or body.get("status_message") != "LOGIN_SUCCESS":
            raise FortiGateAPIError("POST", "/api/v2/authentication", response.status_code, body)
        # The CSRF cookie is named ccsrf_token_<port>_<hash> on 7.6 (ccsrftoken on older builds).
        self.csrf_token = next(
            (v for k, v in self.client.cookies.items() if k.startswith(("ccsrf_token", "ccsrftoken"))),
            None,
        )
        if self.csrf_token:
            self.csrf_token = self.csrf_token.strip('"')
        self.session_auth = True

    def _headers(self, method: str) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        elif self.csrf_token and method != "GET":
            headers["X-CSRFTOKEN"] = self.csrf_token
        return headers

    async def request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        body: Any | None = None,
        vdom: str | None = None,
        read_only_safe: bool = False,
    ) -> Any:
        # read_only_safe marks the few POST endpoints that only read (e.g. config backup).
        if self.read_only and method != "GET" and not read_only_safe:
            raise PermissionError(f"Read-only mode ({self._read_only_source()}): refusing {method} {path}")
        query = {k: v for k, v in (params or {}).items() if v is not None}
        query.setdefault("vdom", vdom or self.vdom)
        url = f"{self.base_url}{path}"

        response = await self._send_with_retry(method, url, query, body)
        if response.status_code == 401 and self.session_auth:
            # Session expired (FortiOS idle timeout): log in again once and retry.
            await self._session_login()
            response = await self._send(method, url, query, body)

        data = _json(response)
        if response.status_code >= 400:
            raise FortiGateAPIError(method, path, response.status_code, data)
        return data

    async def _send_with_retry(
        self, method: str, url: str, query: dict[str, Any], body: Any | None
    ) -> httpx.Response:
        """Send, retrying GETs on connection errors, 429 and 503 (FortiOS answers 503 while busy).

        Writes are never retried: a write whose response was lost may already have been applied.
        """
        attempts = RETRY_DELAYS if method == "GET" else ()
        for delay in attempts:
            try:
                response = await self._send(method, url, query, body)
            except httpx.TransportError:
                await asyncio.sleep(delay)
                continue
            if response.status_code not in RETRY_STATUSES:
                return response
            await asyncio.sleep(_retry_after(response, delay))
        return await self._send(method, url, query, body)

    async def _send(self, method: str, url: str, query: dict[str, Any], body: Any | None) -> httpx.Response:
        return await self.client.request(method, url, params=query, json=body, headers=self._headers(method))

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return await self.request("GET", path, params)

    async def post(self, path: str, body: Any | None = None, params: dict[str, Any] | None = None) -> Any:
        return await self.request("POST", path, params, body)

    async def put(self, path: str, body: Any | None = None, params: dict[str, Any] | None = None) -> Any:
        return await self.request("PUT", path, params, body)

    async def delete(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return await self.request("DELETE", path, params)

    async def close(self) -> None:
        if self.session_auth:
            try:
                await self.client.delete(
                    f"{self.base_url}/api/v2/authentication", headers=self._headers("DELETE")
                )
            except httpx.HTTPError:
                pass
        await self.client.aclose()


def _retry_after(response: httpx.Response, default: float) -> float:
    try:
        return min(float(response.headers.get("Retry-After", default)), 10.0)
    except ValueError:
        return default


def _json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        return response.text
