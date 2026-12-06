"""The FortiGates this server manages (FORTIGATE_DEVICES), and whether each answers."""

from __future__ import annotations

import asyncio
from typing import Any

from ..client import FortiGateClient
from ._common import BOOL, results, schema

# Filled in by the server at startup.
CLIENTS: dict[str, FortiGateClient] = {}
DEFAULT = "default"

TOOLS = [
    {
        "name": "list_devices",
        "description": (
            "The FortiGates this server manages: name, address, VDOM, auth method, whether it is "
            "read-only and which is the default for the device argument. check=true also asks each "
            "one for its hostname and firmware."
        ),
        "inputSchema": schema({"check": BOOL("Contact each FortiGate (default false)")}),
    },
]


async def _status(client: FortiGateClient) -> dict[str, Any]:
    try:
        resp = await client.get("/api/v2/monitor/system/status")
        s = results(resp)
        s = s if isinstance(s, dict) else {}
        # FortiOS puts the firmware version beside results, not in it.
        version = s.get("version") or (resp.get("version") if isinstance(resp, dict) else None)
        return {"reachable": True, "hostname": s.get("hostname"), "version": version}
    except Exception as e:  # noqa: BLE001 - reported per device
        return {"reachable": False, "error": str(e)[:200]}


async def handle(name: str, args: dict[str, Any], client: FortiGateClient) -> Any:
    if name != "list_devices":
        raise ValueError(f"Unknown tool: {name}")
    clients = CLIENTS or {client.name: client}
    rows = [
        {
            "name": n,
            "host": f"{c.host}:{c.port}",
            "vdom": c.vdom,
            "auth": "token" if c.token else "session",
            "read_only": c.read_only,
            "default": n == DEFAULT or len(clients) == 1,
        }
        for n, c in clients.items()
    ]
    if args.get("check"):
        statuses = await asyncio.gather(*(_status(c) for c in clients.values()))
        for row, st in zip(rows, statuses, strict=True):
            row.update(st)
    return rows
