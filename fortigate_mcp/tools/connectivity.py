"""Connectivity: IPsec tunnels, SD-WAN, dynamic routing neighbours, IPv6 and policy routes."""

from __future__ import annotations

from typing import Any

from ..client import FortiGateClient
from ._common import (
    ENUM,
    EXTRA,
    INT,
    LIST_PROPS,
    STR,
    list_params,
    mkey,
    results,
    schema,
    vdom_param,
    write_result,
)

IPSEC = "/api/v2/monitor/vpn/ipsec"
ADDRESS6 = "/api/v2/cmdb/firewall/address6"
STATIC6 = "/api/v2/cmdb/router/static6"
TUNNEL_ACTIONS = {"up": "tunnel_up", "down": "tunnel_down", "reset_stats": "tunnel_reset_stats"}

TOOLS = [
    {
        "name": "get_ipsec_status",
        "description": (
            "IPsec VPN tunnels: each phase 1 with its remote gateway and each phase 2 selector, "
            "up or down, with bytes in and out. Flags tunnels whose phase 2 selectors are down."
        ),
        "inputSchema": schema({"tunnel": STR("Only this phase 1 tunnel")}),
    },
    {
        "name": "ipsec_tunnel_action",
        "description": (
            "Bring an IPsec phase 2 tunnel up or down, or reset a tunnel's counters. Bringing a "
            "tunnel down cuts the traffic using it."
        ),
        "inputSchema": schema(
            {
                "phase1": STR("Phase 1 name"),
                "phase2": STR("Phase 2 name (needed for up and down)"),
                "action": ENUM("up, down or reset_stats", tuple(TUNNEL_ACTIONS)),
            },
            ["phase1", "action"],
        ),
    },
    {
        "name": "get_sdwan_status",
        "description": (
            "SD-WAN: member interfaces with their state, gateway and traffic, and each "
            "performance SLA health check with latency, jitter and packet loss per member. "
            "Flags members that are down or failing an SLA."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "get_routing_neighbors",
        "description": "BGP peers and OSPF neighbours with their state (Established/Full or not).",
        "inputSchema": schema({}),
    },
    {
        "name": "get_routing_table6",
        "description": "Active IPv6 routing table.",
        "inputSchema": schema({}),
    },
    {
        "name": "list_static_routes6",
        "description": "IPv6 static routes.",
        "inputSchema": schema({**LIST_PROPS}),
    },
    {
        "name": "create_static_route6",
        "description": "Add an IPv6 static route.",
        "inputSchema": schema(
            {
                "dst": STR("Destination prefix, e.g. 2001:db8:1::/48 or ::/0"),
                "gateway": STR("Next-hop IPv6 address"),
                "device": STR("Outgoing interface"),
                "distance": INT("Administrative distance (default 10)"),
                "comment": STR("Comment"),
                "extra": EXTRA,
            },
            ["dst", "device"],
        ),
    },
    {
        "name": "delete_static_route6",
        "description": "Delete an IPv6 static route by seq_num.",
        "inputSchema": schema({"seq_num": INT("Route sequence number")}, ["seq_num"]),
    },
    {
        "name": "list_addresses6",
        "description": "IPv6 firewall addresses. Policies take them in srcaddr6/dstaddr6.",
        "inputSchema": schema({**LIST_PROPS}),
    },
    {
        "name": "create_address6",
        "description": "Create an IPv6 address: a prefix, a range or an FQDN.",
        "inputSchema": schema(
            {
                "name": STR("Address name"),
                "ip6": STR("Prefix, e.g. 2001:db8::/64"),
                "start_ip": STR("Range start"),
                "end_ip": STR("Range end"),
                "fqdn": STR("FQDN"),
                "comment": STR("Comment"),
                "extra": EXTRA,
            },
            ["name"],
        ),
    },
    {
        "name": "delete_address6",
        "description": "Delete an IPv6 address (fails while a policy or group uses it).",
        "inputSchema": schema({"name": STR("Address name")}, ["name"]),
    },
    {
        "name": "list_policy_routes",
        "description": (
            "Policy routes (router/policy): forwarding decisions by source, destination, protocol "
            "or port that override the routing table. Checked before static and dynamic routes."
        ),
        "inputSchema": schema({**LIST_PROPS}),
    },
]


def _ipsec_summary(tunnels: list[dict[str, Any]]) -> dict[str, Any]:
    out, findings = [], []
    for t in tunnels:
        selectors = [
            {
                "name": p.get("p2name"),
                "status": p.get("status"),
                "incoming_bytes": p.get("incoming_bytes"),
                "outgoing_bytes": p.get("outgoing_bytes"),
            }
            for p in t.get("proxyid") or []
        ]
        down = [s["name"] for s in selectors if s["status"] != "up"]
        if down:
            findings.append({"tunnel": t.get("name"), "detail": f"phase 2 down: {', '.join(map(str, down))}"})
        out.append(
            {
                "name": t.get("name"),
                "remote_gateway": t.get("rgwy"),
                "type": t.get("type"),
                "incoming_bytes": t.get("incoming_bytes"),
                "outgoing_bytes": t.get("outgoing_bytes"),
                "phase2": selectors,
            }
        )
    return {"tunnels": out, "findings": findings}


async def handle(name: str, args: dict[str, Any], client: FortiGateClient) -> Any:
    v = vdom_param(args)

    if name == "get_ipsec_status":
        params = {**v, "tunnel": args.get("tunnel")}
        tunnels = results(await client.get(IPSEC, params))
        return _ipsec_summary(tunnels if isinstance(tunnels, list) else [])

    elif name == "ipsec_tunnel_action":
        action = TUNNEL_ACTIONS[args["action"]]
        body: dict[str, Any] = {"p1name": args["phase1"]}
        if args["action"] != "reset_stats":
            if not args.get("phase2"):
                raise ValueError(f"Bringing a tunnel {args['action']} needs phase2")
            body["p2name"] = args["phase2"]
        return {"action": args["action"], **write_result(await client.post(f"{IPSEC}/{action}", body, v))}

    elif name == "get_sdwan_status":
        members = results(await client.get("/api/v2/monitor/virtual-wan/members", v))
        checks = results(await client.get("/api/v2/monitor/virtual-wan/health-check", v))
        findings = []
        for m in members if isinstance(members, list) else []:
            if m.get("link") not in (None, "up") or m.get("status") not in (None, "up"):
                findings.append(
                    {
                        "member": m.get("interface"),
                        "detail": f"link {m.get('link')}, status {m.get('status')}",
                    }
                )
        for check, per_member in checks.items() if isinstance(checks, dict) else []:
            for iface, st in (per_member or {}).items() if isinstance(per_member, dict) else []:
                if isinstance(st, dict) and st.get("status") not in (None, "up"):
                    findings.append(
                        {"health_check": check, "member": iface, "detail": f"status {st.get('status')}"}
                    )
                elif isinstance(st, dict) and st.get("sla_targets_met") == []:
                    findings.append({"health_check": check, "member": iface, "detail": "no SLA target met"})
        configured = bool(members) or bool(checks)
        out: dict[str, Any] = {"members": members, "health_checks": checks, "findings": findings}
        if not configured:
            out["note"] = "SD-WAN isn't configured on this FortiGate."
        return out

    elif name == "get_routing_neighbors":
        bgp = results(await client.get("/api/v2/monitor/router/bgp/neighbors", v))
        ospf = results(await client.get("/api/v2/monitor/router/ospf/neighbors", v))
        bgp = bgp if isinstance(bgp, list) else []
        ospf = ospf if isinstance(ospf, list) else []
        findings = [
            {"bgp_peer": n.get("neighbor_ip"), "state": n.get("state")}
            for n in bgp
            if str(n.get("state", "")).lower() != "established"
        ] + [
            {"ospf_neighbor": n.get("neighbor_ip") or n.get("router_id"), "state": n.get("state")}
            for n in ospf
            if "full" not in str(n.get("state", "")).lower()
        ]
        return {"bgp": bgp, "ospf": ospf, "findings": findings}

    elif name == "get_routing_table6":
        return results(await client.get("/api/v2/monitor/router/ipv6", v))

    elif name == "list_static_routes6":
        return results(await client.get(STATIC6, list_params(args)))

    elif name == "create_static_route6":
        data: dict[str, Any] = {"dst": args["dst"], "device": args["device"]}
        for arg in ("gateway", "distance", "comment"):
            if args.get(arg) is not None:
                data[arg] = args[arg]
        data.update(args.get("extra") or {})
        return write_result(await client.post(STATIC6, data, v))

    elif name == "delete_static_route6":
        return write_result(await client.delete(f"{STATIC6}/{args['seq_num']}", v))

    elif name == "list_addresses6":
        return results(await client.get(ADDRESS6, list_params(args)))

    elif name == "create_address6":
        kinds = [k for k in ("ip6", "start_ip", "fqdn") if args.get(k)]
        if len(kinds) != 1 or (args.get("start_ip") and not args.get("end_ip")):
            raise ValueError("Give exactly one of ip6, start_ip + end_ip, or fqdn")
        data = {"name": args["name"]}
        if args.get("ip6"):
            data.update({"type": "ipprefix", "ip6": args["ip6"]})
        elif args.get("start_ip"):
            data.update({"type": "iprange", "start-ip": args["start_ip"], "end-ip": args["end_ip"]})
        else:
            data.update({"type": "fqdn", "fqdn": args["fqdn"]})
        if args.get("comment"):
            data["comment"] = args["comment"]
        data.update(args.get("extra") or {})
        return write_result(await client.post(ADDRESS6, data, v))

    elif name == "delete_address6":
        return write_result(await client.delete(f"{ADDRESS6}/{mkey(args['name'])}", v))

    elif name == "list_policy_routes":
        return results(await client.get("/api/v2/cmdb/router/policy", list_params(args)))

    raise ValueError(f"Unknown tool: {name}")
