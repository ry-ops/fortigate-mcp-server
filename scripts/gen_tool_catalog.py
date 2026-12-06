#!/usr/bin/env python3
"""Generate the README tool catalog between <!-- TOOLS:START --> and <!-- TOOLS:END -->.

The catalog is built from every tool module, including the optional Kubernetes and Proxmox ones,
so it never drifts from the code. Run: python3 scripts/gen_tool_catalog.py  (or --check in CI)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fortigate_mcp.registry import TOOLSETS  # noqa: E402

# Title of each toolset in the catalog, in catalog order. Every toolset must have one.
TITLES = {
    "system": "System, license and interfaces",
    "fortiguard": "FortiGuard and firmware",
    "firewall": "Firewall policies, addresses and services",
    "nat": "Port forwards (VIPs)",
    "appctrl": "Application control",
    "profiles": "Security profiles and policy protection",
    "security": "Inspection profiles and certificates",
    "traffic": "Live traffic",
    "logs": "Logs",
    "network": "Routing",
    "operations": "Daily operations: lookups, sessions, counters, VDOMs",
    "identity": "Access and identity: local-in policies, API keys, users, bans",
    "connectivity": "Connectivity: IPsec, SD-WAN, routing neighbours, IPv6",
    "protection": "Protection on any license: threat feeds, URL and DNS lists, ACME",
    "lifecycle": "Lifecycle: revisions, diffs, restore, reboot, firmware, Security Rating",
    "infrastructure": "Infrastructure: VLANs, zones, DHCP servers, IP pools, schedules, shaping",
    "admin": "Administration: admins, SSL VPN sessions, automation, HA sync, certificate import",
    "devices": "Devices: the FortiGates this server manages (FORTIGATE_DEVICES)",
    "dns_dhcp": "DNS and DHCP",
    "k8s": "Kubernetes (optional, `K8S_KUBECONFIG`)",
    "pve": "Proxmox VE (optional, `PROXMOX_*`)",
    "config": "Any FortiOS setting (schema-driven)",
    "raw": "Raw API",
}
missing = set(TOOLSETS) - set(TITLES)
if missing:
    raise SystemExit(f"gen_tool_catalog.py: add a title for toolset(s) {', '.join(sorted(missing))}")
AREAS = [(title, TOOLSETS[key]) for key, title in TITLES.items()]
START, END = "<!-- TOOLS:START -->", "<!-- TOOLS:END -->"


def first_sentence(text: str) -> str:
    # Split at ". " followed by a capital letter, but not after "e.g." or "i.e." ("e.g. YouTube").
    head = re.split(r"(?<!e\.g\.)(?<!i\.e\.)(?<=[.!?])\s+(?=[A-Z])", " ".join(text.split()), maxsplit=1)[0]
    return head.replace("|", "\\|")


def all_tools() -> list[dict]:
    return [t for _, mod in AREAS for t in mod.TOOLS]


def render() -> str:
    total = len(all_tools())
    lines = [
        START,
        "",
        f"**{total} tools** in {len(AREAS)} areas. Expand an area for one line per tool; "
        "your MCP client shows each tool's full description and input schema.",
        "",
    ]
    for title, mod in AREAS:
        lines += [
            f"<details><summary><b>{title}</b> · {len(mod.TOOLS)}</summary>",
            "",
            "| Tool | What it does |",
            "|---|---|",
        ]
        lines += [f"| `{t['name']}` | {first_sentence(t['description'])} |" for t in mod.TOOLS]
        lines += ["", "</details>", ""]
    lines.append(END)
    return "\n".join(lines)


def main() -> int:
    readme = ROOT / "README.md"
    text = readme.read_text()
    if START not in text or END not in text:
        print("README.md has no TOOLS markers", file=sys.stderr)
        return 1
    new = text[: text.index(START)] + render() + text[text.index(END) + len(END) :]
    if "--check" in sys.argv:
        if new != text:
            print(
                "README tool catalog is out of date: run python3 scripts/gen_tool_catalog.py", file=sys.stderr
            )
            return 1
        print("README tool catalog is up to date")
        return 0
    readme.write_text(new)
    print(f"updated README.md: {len(all_tools())} tools")
    return 0


if __name__ == "__main__":
    sys.exit(main())
