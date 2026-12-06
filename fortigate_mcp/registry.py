"""Which tools the server offers, and how each one is described to MCP clients.

Every tool gets MCP annotations (read-only, destructive, idempotent, open-world) so clients can
decide what to auto-approve. In read-only mode, tools that can only write are not listed at all;
tools that read, write only local files, or dry-run by default stay. FORTIGATE_TOOLSETS limits
the server to some modules, so a session holds only the tools it needs.
"""

from __future__ import annotations

import os
from types import ModuleType
from typing import Any

from mcp.types import Tool, ToolAnnotations

from .integrations import kube as kube_integration
from .integrations import pve as pve_integration
from .tools import (
    administration,
    appctrl,
    config,
    connectivity,
    devices,
    dns_dhcp,
    firewall,
    fortiguard,
    identity,
    infrastructure,
    k8s,
    lifecycle,
    logs,
    nat,
    network,
    operations,
    profiles,
    protection,
    pve,
    raw,
    security,
    system,
    traffic,
)

TOOLSETS: dict[str, ModuleType] = {
    "system": system,
    "devices": devices,
    "fortiguard": fortiguard,
    "firewall": firewall,
    "nat": nat,
    "appctrl": appctrl,
    "profiles": profiles,
    "security": security,
    "traffic": traffic,
    "logs": logs,
    "network": network,
    "infrastructure": infrastructure,
    "identity": identity,
    "admin": administration,
    "connectivity": connectivity,
    "protection": protection,
    "lifecycle": lifecycle,
    "operations": operations,
    "dns_dhcp": dns_dhcp,
    "config": config,
    "raw": raw,
    "k8s": k8s,
    "pve": pve,
}
OPTIONAL = {"k8s": kube_integration.enabled, "pve": pve_integration.enabled}

READ_PREFIXES = ("get_", "list_", "search_", "describe_", "audit_", "diff_")
READ_TOOLS = {"k8s_cluster_overview", "identify_clients", "policy_lookup", "route_lookup"}
# Write only a file on this machine, never the FortiGate.
LOCAL_FILE_TOOLS = {"backup_config", "download_certificate"}
# Read unless asked to change something.
READ_BY_DEFAULT = {"forticonverter_setup_prompt"}
# Reach systems beyond the FortiGate: FortiCloud, FortiGuard, the Kubernetes cluster, Proxmox.
OPEN_WORLD = {
    "activate_vm_eval_license",
    "update_fortiguard",
    "k8s_cluster_overview",
    "k8s_sync_ingress_dns",
    "k8s_sync_node_addresses",
    "identify_clients",
    "upgrade_firmware",
    "run_security_rating",
}
# Each call has an effect of its own (a new object, a reboot, an arbitrary request).
NOT_IDEMPOTENT = {
    "activate_vm_eval_license",
    "fortigate_api",
    "rotate_api_key",
    "reboot_fortigate",
    "restore_config_revision",
    "upgrade_firmware",
    "run_security_rating",
}
# Writes that only add something new.
ADDITIVE_PREFIXES = ("create_", "add_", "save_")
NOT_DESTRUCTIVE = {"update_fortiguard", "forticonverter_setup_prompt", "run_security_rating"}


FINDING = {
    "type": "object",
    "properties": {
        "severity": {"type": "string", "enum": ["critical", "warn", "info"]},
        "check": {"type": "string"},
        "detail": {"type": "string"},
        "fix": {"type": "string"},
    },
    "required": ["severity", "check", "detail"],
}
AUDIT_OUTPUT = {
    "type": "object",
    "properties": {
        "summary": {
            "type": "object",
            "properties": {k: {"type": "integer"} for k in ("critical", "warn", "info")},
        },
        "findings": {"type": "array", "items": FINDING},
    },
    "required": ["summary", "findings"],
}
# Tools whose results follow a fixed shape, declared so clients can rely on it.
OUTPUT_SCHEMAS: dict[str, dict[str, Any]] = {
    "audit_hardening": AUDIT_OUTPUT,
    "audit_admin_access": AUDIT_OUTPUT,
    "audit_policy_protection": AUDIT_OUTPUT,
    "policy_lookup": {
        "type": "object",
        "properties": {
            "success": {"type": "boolean"},
            "match": {"type": "boolean"},
            "policy_id": {"type": "integer"},
            "policy_action": {"type": "string"},
            "note": {"type": "string"},
        },
    },
    "get_system_status": {
        "type": "object",
        "properties": {
            "hostname": {"type": "string"},
            "version": {"type": "string"},
            "serial": {"type": "string"},
            "uptime": {"type": "string"},
        },
    },
}


def kind(name: str, input_schema: dict[str, Any]) -> str:
    """read, local (writes a local file), dry_run (writes only when asked), or write."""
    if name.startswith(READ_PREFIXES) or name in READ_TOOLS:
        return "read"
    if name in LOCAL_FILE_TOOLS:
        return "local"
    if name in READ_BY_DEFAULT or "dry_run" in (input_schema.get("properties") or {}):
        return "dry_run"
    if name == "fortigate_api":  # GET reads; the read-only switch refuses the rest
        return "dry_run"
    return "write"


def annotations(name: str, input_schema: dict[str, Any]) -> ToolAnnotations:
    k = kind(name, input_schema)
    title = name.replace("_", " ").capitalize()
    open_world = name in OPEN_WORLD
    if k == "read":
        return ToolAnnotations(title=title, read_only_hint=True, open_world_hint=open_world)
    if k == "local":
        return ToolAnnotations(
            title=title,
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=False,
        )
    additive = name.startswith(ADDITIVE_PREFIXES)
    return ToolAnnotations(
        title=title,
        read_only_hint=False,
        destructive_hint=not additive and name not in NOT_DESTRUCTIVE,
        idempotent_hint=not additive and name not in NOT_IDEMPOTENT,
        open_world_hint=open_world,
    )


def parse_toolsets(raw: str | None) -> list[str]:
    """FORTIGATE_TOOLSETS: comma-separated module names; empty means all. Raises on unknown names."""
    wanted = [t.strip().lower() for t in (raw or "").split(",") if t.strip()]
    if not wanted:
        return list(TOOLSETS)
    unknown = [t for t in wanted if t not in TOOLSETS]
    if unknown:
        raise ValueError(
            f"FORTIGATE_TOOLSETS: unknown toolset(s) {', '.join(unknown)}; choose from {', '.join(TOOLSETS)}"
        )
    return wanted


def with_device(input_schema: dict[str, Any], device_names: list[str], default: str) -> dict[str, Any]:
    """Add the device argument FORTIGATE_DEVICES makes available to every tool."""
    prop = {
        "type": "string",
        "enum": device_names,
        "description": f"FortiGate to act on (default {default}; see list_devices)",
    }
    return {**input_schema, "properties": {**(input_schema.get("properties") or {}), "device": prop}}


def build(
    read_only: bool,
    toolsets: list[str],
    device_names: list[str] | None = None,
    default_device: str = "default",
) -> tuple[list[Tool], dict[str, ModuleType], list[str]]:
    """The tools to list, the module handling each, and the names hidden by read-only mode.

    read_only hides write-only tools; pass it only when every device is read-only. device_names,
    given when FORTIGATE_DEVICES lists the FortiGates, adds a device argument to every tool.
    """
    tools: list[Tool] = []
    owner: dict[str, ModuleType] = {}
    hidden: list[str] = []
    for ts in toolsets:
        if ts in OPTIONAL and not OPTIONAL[ts]():
            continue  # integration not configured
        mod = TOOLSETS[ts]
        for t in mod.TOOLS:
            if read_only and kind(t["name"], t["inputSchema"]) == "write":
                hidden.append(t["name"])
                continue
            tools.append(
                Tool(
                    name=t["name"],
                    description=t["description"],
                    inputSchema=with_device(t["inputSchema"], device_names, default_device)
                    if device_names
                    else t["inputSchema"],
                    annotations=annotations(t["name"], t["inputSchema"]),
                    outputSchema=OUTPUT_SCHEMAS.get(t["name"]),
                )
            )
            owner[t["name"]] = mod
    return tools, owner, hidden


def toolsets_from_env() -> list[str]:
    return parse_toolsets(os.getenv("FORTIGATE_TOOLSETS"))
