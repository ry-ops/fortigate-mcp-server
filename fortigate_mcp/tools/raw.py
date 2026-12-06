"""Escape hatch: call any FortiOS REST endpoint the other tools don't model yet."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, urlsplit

from ..client import FortiGateClient
from ._common import ENUM, OBJ, STR, compact, schema

TOOLS = [
    {
        "name": "fortigate_api",
        "description": (
            "Call any FortiOS REST endpoint directly. path must start with /api/v2/ "
            "(cmdb/... for configuration, monitor/... for live state). FORTIGATE_READ_ONLY still "
            "applies. Prefer the dedicated tools when one exists. Encrypted secrets (ENC ...) in "
            "responses are shown as '<set>'."
        ),
        "inputSchema": schema(
            {
                "method": ENUM("GET, POST, PUT or DELETE", ("GET", "POST", "PUT", "DELETE")),
                "path": STR("e.g. /api/v2/cmdb/system/global or /api/v2/monitor/system/ha-peer"),
                "params": OBJ("Query parameters"),
                "body": OBJ("JSON body for POST/PUT"),
            },
            ["method", "path"],
        ),
    },
]


def _mask_secrets(data: Any) -> Any:
    """Hide FortiOS's encrypted secrets (passwords, PSKs, keys come back as 'ENC ...')."""
    if isinstance(data, dict):
        return {k: _mask_secrets(v) for k, v in data.items()}
    if isinstance(data, list):
        return [_mask_secrets(v) for v in data]
    if isinstance(data, str) and data.startswith("ENC "):
        return "<set>"
    return data


async def handle(name: str, args: dict[str, Any], client: FortiGateClient) -> Any:
    if name == "fortigate_api":
        method = args["method"].upper()
        if method not in ("GET", "POST", "PUT", "DELETE"):
            raise ValueError(f"Unsupported method: {method}")
        parts = urlsplit(args["path"])
        path = parts.path
        if not path.startswith("/api/v2/") or parts.scheme or parts.netloc:
            raise ValueError("path must start with /api/v2/")
        # A query string written into path (?action=schema) would otherwise be dropped by httpx.
        params = {**dict(parse_qsl(parts.query)), **(args.get("params") or {}), "vdom": args.get("vdom")}
        return _mask_secrets(compact(await client.request(method, path, params, args.get("body"))))

    raise ValueError(f"Unknown tool: {name}")
