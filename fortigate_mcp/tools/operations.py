"""Daily operations: which policy and route a flow takes, clearing sessions and counters, VDOMs."""

from __future__ import annotations

import ipaddress
from typing import Any

from ..client import FortiGateClient
from ._common import BOOL, ENUM, INT, STR, results, schema, vdom_param, write_result

SESSION = "/api/v2/monitor/firewall/session"
PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1, "sctp": 132}

TOOLS = [
    {
        "name": "policy_lookup",
        "description": (
            "Which firewall policy a flow would match: give the incoming interface, source IP, "
            "destination and protocol (and port). Answers 'why is this blocked/allowed?' without "
            "reading every policy. Uses FortiOS's own lookup, so VIPs, address groups and "
            "policy order are all taken into account."
        ),
        "inputSchema": schema(
            {
                "srcintf": STR("Interface the traffic arrives on, e.g. port2"),
                "sourceip": STR("Source IP"),
                "dest": STR("Destination IP or FQDN"),
                "protocol": ENUM("tcp (default), udp, icmp or sctp", tuple(PROTOCOLS)),
                "destport": INT("Destination port (tcp/udp/sctp)"),
                "sourceport": INT("Source port (optional)"),
                "icmptype": INT("ICMP type (icmp only; default 8, echo request)"),
                "icmpcode": INT("ICMP code (icmp only; default 0)"),
            },
            ["srcintf", "sourceip", "dest"],
        ),
    },
    {
        "name": "route_lookup",
        "description": "Which route the FortiGate uses to reach a destination (longest match, as forwarding would).",
        "inputSchema": schema(
            {"destination": STR("Destination IP"), "ipv6": BOOL("Look up an IPv6 destination")},
            ["destination"],
        ),
    },
    {
        "name": "clear_sessions",
        "description": (
            "Close sessions through the firewall, e.g. after changing a policy so existing "
            "connections pick up the change. Filter by source, destination, ports, protocol or policy; "
            "all=true with confirm=true clears every session, which drops every connection "
            "through the FortiGate (including, possibly, the one to this server)."
        ),
        "inputSchema": schema(
            {
                "saddr": STR("Source IP"),
                "daddr": STR("Destination IP"),
                "sport": INT("Source port"),
                "dport": INT("Destination port"),
                "protocol": ENUM("tcp, udp, icmp or sctp", tuple(PROTOCOLS)),
                "policyid": INT("Only sessions matched by this policy"),
                "all": BOOL("Clear every session (needs confirm=true)"),
                "confirm": BOOL("Required with all=true"),
            }
        ),
    },
    {
        "name": "reset_policy_stats",
        "description": (
            "Reset hit counts, byte and packet counters of one firewall policy, or of all policies "
            "with all=true. Useful before measuring which policies traffic actually uses."
        ),
        "inputSchema": schema(
            {"policyid": INT("Policy to reset"), "all": BOOL("Reset every policy's counters")}
        ),
    },
    {
        "name": "list_vdoms",
        "description": (
            "List the VDOMs this token can see. Every tool takes a vdom argument; this shows "
            "which values exist. A FortiGate without multi-VDOM mode has only root."
        ),
        "inputSchema": schema({}),
    },
]


def _proto(name: str | None) -> int | None:
    return PROTOCOLS[name] if name else None


async def handle(name: str, args: dict[str, Any], client: FortiGateClient) -> Any:
    v = vdom_param(args)

    if name == "policy_lookup":
        proto = args.get("protocol", "tcp")
        params: dict[str, Any] = {
            **v,
            "srcintf": args["srcintf"],
            "sourceip": args["sourceip"],
            "dest": args["dest"],
            "protocol": str(PROTOCOLS[proto]),
        }
        try:
            params["ipv6"] = isinstance(ipaddress.ip_address(args["sourceip"]), ipaddress.IPv6Address)
        except ValueError:
            raise ValueError(f"sourceip must be an IP address, not {args['sourceip']!r}") from None
        if proto == "icmp":
            params["icmptype"] = args.get("icmptype", 8)
            params["icmpcode"] = args.get("icmpcode", 0)
        else:
            if args.get("destport") is None:
                raise ValueError(f"{proto} needs destport")
            params["destport"] = args["destport"]
            if args.get("sourceport") is not None:
                params["sourceport"] = args["sourceport"]
        res = results(await client.get("/api/v2/monitor/firewall/policy-lookup", params))
        if isinstance(res, dict) and res.get("success") and not res.get("match"):
            res["note"] = "No policy matches: the implicit deny drops this traffic."
        return res

    elif name == "route_lookup":
        params = {**v, "destination": args["destination"]}
        if args.get("ipv6"):
            params["ipv6"] = True
        return results(await client.get("/api/v2/monitor/router/lookup", params))

    elif name == "clear_sessions":
        filters = {
            "saddr": args.get("saddr"),
            "daddr": args.get("daddr"),
            "sport": args.get("sport"),
            "dport": args.get("dport"),
            "proto": _proto(args.get("protocol")),
            "policy": args.get("policyid"),
        }
        filters = {k: val for k, val in filters.items() if val is not None}
        if args.get("all"):
            if filters:
                raise ValueError("all=true clears every session; don't combine it with filters")
            if args.get("confirm") is not True:
                raise ValueError(
                    "Set confirm=true to clear every session: all connections through the FortiGate drop"
                )
            return {"cleared": "all", **write_result(await client.post(f"{SESSION}/clear_all", None, v))}
        if not filters:
            raise ValueError(
                "Give at least one filter (saddr, daddr, sport, dport, protocol, policyid), or all=true"
            )
        return {
            "cleared": filters,
            **write_result(await client.post(f"{SESSION}/close-multiple", filters, v)),
        }

    elif name == "reset_policy_stats":
        if args.get("all") and args.get("policyid") is not None:
            raise ValueError("Give policyid or all=true, not both")
        if args.get("all"):
            return {
                "reset": "all",
                **write_result(await client.post("/api/v2/monitor/firewall/policy/reset", None, v)),
            }
        if args.get("policyid") is None:
            raise ValueError("Give policyid, or all=true for every policy")
        resp = await client.post(
            "/api/v2/monitor/firewall/policy/clear_counters", {"policy": args["policyid"]}, v
        )
        return {"reset": args["policyid"], **write_result(resp)}

    elif name == "list_vdoms":
        vdoms = results(
            await client.get("/api/v2/cmdb/system/vdom", {**v, "format": "name|short-name|vcluster-id"})
        )
        return vdoms

    raise ValueError(f"Unknown tool: {name}")
