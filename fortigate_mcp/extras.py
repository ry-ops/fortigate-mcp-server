"""MCP resources and prompts.

Resources let a client attach FortiGate state without a tool call; prompts ship the workflows the
README describes (hardening, checking an advisory, troubleshooting a flow, zero to firewall).
"""

from __future__ import annotations

import json
import re
from typing import Any

from mcp.types import (
    GetPromptResult,
    Prompt,
    PromptArgument,
    PromptMessage,
    Resource,
    TextContent,
    TextResourceContents,
)

from .client import FortiGateClient
from .tools import config, system
from .tools._common import vdom_param

SECRET_LINE = re.compile(r'^(\s*set \S+ )(ENC |"ENC ).*$', re.M)

RESOURCES = [
    Resource(
        uri="fortigate://status",
        name="status",
        title="FortiGate status",
        description="Model, serial, firmware, hostname and uptime.",
        mimeType="application/json",
    ),
    Resource(
        uri="fortigate://audit/hardening",
        name="hardening-audit",
        title="Hardening audit",
        description="audit_hardening without the password-hash check: findings in the order to fix them.",
        mimeType="application/json",
    ),
    Resource(
        uri="fortigate://schema/index",
        name="api-index",
        title="FortiOS API endpoint index",
        description="Every configuration and monitor endpoint this firmware offers (needs a token allowed to list them).",
        mimeType="application/json",
    ),
    Resource(
        uri="fortigate://config/running",
        name="running-config",
        title="Running configuration",
        description=(
            "The full configuration as FortiOS CLI text, with encrypted secrets masked. Reading it "
            "makes a config backup, which the FortiGate logs."
        ),
        mimeType="text/plain",
    ),
]


async def read_resource(uri: str, client: FortiGateClient) -> TextResourceContents:
    v = vdom_param({})
    if uri == "fortigate://status":
        data: Any = await system.handle("get_system_status", {}, client)
    elif uri == "fortigate://audit/hardening":
        data = await system.handle("audit_hardening", {"check_hashes": False}, client)
    elif uri == "fortigate://schema/index":
        cmdb, monitor = await config._cmdb_index(client, v), await config._monitor_index(client, v)
        if cmdb is None and monitor is None:
            data = {"error": config.NO_INDEX}
        else:
            data = {"cmdb": sorted(cmdb or {}), "monitor": sorted(monitor or {})}
    elif uri == "fortigate://config/running":
        text = SECRET_LINE.sub(r"\1<set>", await system._backup_text(client, v))
        return TextResourceContents(uri=uri, mimeType="text/plain", text=text)
    else:
        raise ValueError(f"Unknown resource: {uri}")
    return TextResourceContents(uri=uri, mimeType="application/json", text=json.dumps(data, indent=2))


PROMPTS: dict[str, tuple[Prompt, str]] = {}


def _prompt(name: str, title: str, description: str, args: list[PromptArgument], template: str) -> None:
    PROMPTS[name] = (Prompt(name=name, title=title, description=description, arguments=args), template)


_prompt(
    "harden_fortigate",
    "Harden this FortiGate",
    "Run the hardening audit and walk through the fixes, safest first.",
    [],
    """Review this FortiGate's security and help me fix what matters.

1. Run audit_hardening, then audit_admin_access and audit_policy_protection for detail.
2. Summarise the findings by severity. Say which checks couldn't run (not_checked) and why.
3. Propose fixes in the audit's order. Fixes marked as able to lock me out come last: for those,
   first make sure I have another way in (an accept local-in rule for my management address,
   console access).
4. Make no change until I approve it. Use dry_run first wherever a tool offers it, and show me
   the change before applying it.""",
)
_prompt(
    "check_advisory",
    "Check against a security advisory",
    "Check this FortiGate against a published advisory or campaign (PSIRT, CISA, vendor report).",
    [
        PromptArgument(
            name="advisory",
            description="The advisory text, or its ID and the details that matter",
            required=True,
        )
    ],
    """Check this FortiGate against the advisory below, using only read-only tools.

Advisory:
{advisory}

Steps:
1. Firmware: get_system_status; compare with the advisory's fixed releases.
2. Admin access: audit_admin_access, then audit_hardening.
3. Accounts the advisory names: list_api_users, get_config on system/admin, user/local, user/ldap.
   An account I don't recognise matters more than an exact name match.
4. Live state: list_admin_sessions, list_sessions with dstaddr/dstport for any C2 addresses and ports.
5. Logs: get_logs on event/system, event/vpn, event/user, traffic/local and traffic/forward.
   One call per field: FortiOS ignores a filter like dstip==X,dstport==Y. Memory logs on a VM
   without a log disk cover only days; if the advisory's window is older, say so.
6. Config drift: diff_config_revisions against a known-good revision, if there is one.

Report what was checked, what came back clean, what was found, and what the logs couldn't cover.
Vet any IP before suggesting a block: addresses get reassigned.""",
)
_prompt(
    "troubleshoot_flow",
    "Why is this traffic blocked or allowed?",
    "Trace a connection through the FortiGate: policy, route, sessions and logs.",
    [
        PromptArgument(name="source", description="Source IP", required=True),
        PromptArgument(name="destination", description="Destination IP or name", required=True),
        PromptArgument(name="port", description="Destination port (or 'icmp')", required=True),
        PromptArgument(
            name="interface", description="Interface the traffic arrives on, if known", required=False
        ),
    ],
    """Work out what the FortiGate does with traffic from {source} to {destination} on port {port}.

1. Incoming interface: {interface}. If that isn't given, find it from get_interface_status
   and the source address.
2. policy_lookup for the flow; get_firewall_policy for the matching policy (action, NAT,
   security profiles, schedule). If nothing matches, the implicit deny drops it.
3. route_lookup for the destination: does the egress interface match the policy's dstintf?
4. list_sessions filtered by source and destination: is there a live session, and on which policy?
5. get_logs traffic/forward with srcip=={source} (then dstip=={destination} separately) for
   recent allow/deny entries.
Explain the result plainly and, if it's blocked, the smallest change that would allow it. Don't
change anything without my approval.""",
)
_prompt(
    "zero_to_firewall",
    "Zero to firewall",
    "Take a freshly deployed FortiGate-VM to a working lab firewall on the free license.",
    [
        PromptArgument(
            name="lan_subnet", description="LAN subnet for port2, e.g. 192.168.150.0/24", required=False
        )
    ],
    """Help me take a new FortiGate-VM to a working lab firewall. LAN subnet: {lan_subnet}.

1. License: get_license_status. If the VM is unlicensed, activate_vm_eval_license (session auth
   and FORTICLOUD_* needed); it reboots. Then create a REST API admin and switch to a token.
2. hide the FortiConverter setup popup: forticonverter_setup_prompt hide=true.
3. LAN: update_interface for port2's address, set_dns_server, create_dns_zone, update_dhcp_server
   and add_dhcp_reservation as needed.
4. Policies: the free license allows 3. Plan them with get_license_limits, then
   create_firewall_policy for egress (NAT on) and only the ingress I ask for.
5. Check: policy_lookup for a LAN client to the internet; audit_hardening for what to tighten.
Confirm each step with me before changing anything.""",
)


def get_prompt(name: str, arguments: dict[str, str] | None) -> GetPromptResult:
    if name not in PROMPTS:
        raise ValueError(f"Unknown prompt: {name}")
    prompt, template = PROMPTS[name]
    values = {a.name: (arguments or {}).get(a.name) or "(not given)" for a in prompt.arguments or []}
    missing = [a.name for a in prompt.arguments or [] if a.required and not (arguments or {}).get(a.name)]
    if missing:
        raise ValueError(f"Prompt {name} needs {', '.join(missing)}")
    text = template.format(**values)
    return GetPromptResult(
        description=prompt.description,
        messages=[PromptMessage(role="user", content=TextContent(type="text", text=text))],
    )
