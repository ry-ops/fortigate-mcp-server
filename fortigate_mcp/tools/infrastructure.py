"""Network building blocks: VLANs, zones, DHCP servers, IP pools, schedules and traffic shaping.

Each create checks the traps FortiOS would otherwise report as a bare error code: the evaluation
license's interface limit, an interface already used by a policy (it can't join a zone), a DHCP
range outside the interface's subnet, a second DHCP server on one interface.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..client import FortiGateClient
from ._capacity import capacity
from ._common import (
    BOOL,
    ENUM,
    INT,
    STR,
    STR_LIST,
    mkey,
    names,
    one,
    results,
    schema,
    subnet,
    vdom_param,
    write_result,
)

IFACE = "/api/v2/cmdb/system/interface"
ZONE = "/api/v2/cmdb/system/zone"
DHCP = "/api/v2/cmdb/system.dhcp/server"
POLICY = "/api/v2/cmdb/firewall/policy"
IPPOOL = "/api/v2/cmdb/firewall/ippool"
RECURRING = "/api/v2/cmdb/firewall.schedule/recurring"
ONETIME = "/api/v2/cmdb/firewall.schedule/onetime"
SHAPER = "/api/v2/cmdb/firewall.shaper/traffic-shaper"
SHAPING_POLICY = "/api/v2/cmdb/firewall/shaping-policy"

ACCESS = (
    "ping",
    "https",
    "ssh",
    "snmp",
    "http",
    "telnet",
    "fgfm",
    "radius-acct",
    "probe-response",
    "fabric",
    "ftm",
    "speed-test",
)
DAYS = ("sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday")
HHMM = re.compile(r"^([01]?\d|2[0-3]):[0-5]\d$")
DATETIME = re.compile(r"^\d{4}/\d{2}/\d{2} ([01]?\d|2[0-3]):[0-5]\d$")

TOOLS = [
    {
        "name": "create_vlan",
        "description": (
            "Create a VLAN subinterface on a physical port, with its address and admin access. On "
            "the evaluation license (3 interfaces) it refuses when no interface slot is free. "
            "Follow with create_dhcp_server and a firewall policy to make the VLAN useful."
        ),
        "inputSchema": schema(
            {
                "name": STR("Interface name, e.g. vlan20 (max 15 characters)"),
                "parent": STR("Physical interface, e.g. port2"),
                "vlan_id": INT("VLAN ID 1-4094"),
                "ip": STR("Address and mask, e.g. 192.168.20.1/24"),
                "allowaccess": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(ACCESS)},
                    "description": "Admin access, e.g. [ping] (default none)",
                },
                "role": ENUM("lan (default), dmz, wan or undefined", ("lan", "dmz", "wan", "undefined")),
                "alias": STR("Alias shown in the GUI"),
            },
            ["name", "parent", "vlan_id"],
        ),
    },
    {
        "name": "delete_vlan",
        "description": "Delete a VLAN interface (only type vlan; FortiOS refuses while a policy, zone or DHCP server uses it).",
        "inputSchema": schema({"name": STR("VLAN interface name")}, ["name"]),
    },
    {
        "name": "list_zones",
        "description": "Interface zones: their member interfaces and whether traffic between members is allowed.",
        "inputSchema": schema({}),
    },
    {
        "name": "create_zone",
        "description": (
            "Group interfaces into a zone so one policy covers all of them. FortiOS won't add an "
            "interface that a policy already references directly; this tool names those policies "
            "up front."
        ),
        "inputSchema": schema(
            {
                "name": STR("Zone name"),
                "interfaces": STR_LIST("Member interfaces"),
                "intrazone": ENUM("deny (default) or allow traffic between members", ("deny", "allow")),
                "description": STR("Description"),
            },
            ["name", "interfaces"],
        ),
    },
    {
        "name": "update_zone",
        "description": "Change a zone's members (replaces the list), intrazone setting or description.",
        "inputSchema": schema(
            {
                "name": STR("Zone name"),
                "interfaces": STR_LIST("New member list"),
                "intrazone": ENUM("deny or allow", ("deny", "allow")),
                "description": STR("Description"),
            },
            ["name"],
        ),
    },
    {
        "name": "delete_zone",
        "description": "Delete a zone (FortiOS refuses while a policy uses it).",
        "inputSchema": schema({"name": STR("Zone name")}, ["name"]),
    },
    {
        "name": "create_dhcp_server",
        "description": (
            "Serve DHCP on an interface. Netmask and gateway default to the interface's own "
            "address; the range must sit inside that subnet. Refuses a second server on the same "
            "interface. DNS defaults to the FortiGate itself (dns_service local)."
        ),
        "inputSchema": schema(
            {
                "interface": STR("Interface, e.g. port2 or vlan20"),
                "start_ip": STR("First address handed out"),
                "end_ip": STR("Last address handed out"),
                "gateway": STR("Default gateway (default: the interface address)"),
                "dns_service": ENUM("local (default), default or specify", ("local", "default", "specify")),
                "dns_servers": STR_LIST("DNS servers when dns_service is specify (up to 2)"),
                "domain": STR("Domain name handed to clients"),
                "lease_time": INT("Lease time in seconds (default 604800, 7 days)"),
            },
            ["interface", "start_ip", "end_ip"],
        ),
    },
    {
        "name": "delete_dhcp_server",
        "description": "Delete a DHCP server and its reservations. Clients keep their leases until they expire.",
        "inputSchema": schema({"server_id": INT("DHCP server id (list_dhcp_servers)")}, ["server_id"]),
    },
    {
        "name": "revoke_dhcp_leases",
        "description": "Revoke DHCP leases so the addresses can be handed out again (the clients aren't told).",
        "inputSchema": schema({"ips": STR_LIST("Leased addresses to revoke")}, ["ips"]),
    },
    {
        "name": "list_ip_pools",
        "description": "Source NAT IP pools (firewall/ippool), used by policies with nat enabled and ippool set.",
        "inputSchema": schema({}),
    },
    {
        "name": "create_ip_pool",
        "description": (
            "Create a source NAT pool so outbound traffic leaves from addresses other than the "
            "egress interface's. type overload (default) shares the addresses with port translation; "
            "one-to-one maps each internal address to one external address."
        ),
        "inputSchema": schema(
            {
                "name": STR("Pool name"),
                "start_ip": STR("First external address"),
                "end_ip": STR("Last external address (default: start_ip)"),
                "type": ENUM("overload (default) or one-to-one", ("overload", "one-to-one")),
                "arp_reply": BOOL(
                    "Answer ARP for the pool addresses (default true; needed unless routed to the FortiGate)"
                ),
                "comments": STR("Comment"),
            },
            ["name", "start_ip"],
        ),
    },
    {
        "name": "delete_ip_pool",
        "description": "Delete an IP pool (FortiOS refuses while a policy uses it).",
        "inputSchema": schema({"name": STR("Pool name")}, ["name"]),
    },
    {
        "name": "list_schedules",
        "description": "Firewall schedules, recurring (weekly) and one-time, that policies can be limited to.",
        "inputSchema": schema({}),
    },
    {
        "name": "create_schedule",
        "description": (
            "Create a schedule for policies. recurring: days plus start/end as hh:mm (end before "
            "start runs overnight). onetime: start/end as yyyy/mm/dd hh:mm."
        ),
        "inputSchema": schema(
            {
                "name": STR("Schedule name, e.g. school-nights"),
                "kind": ENUM("recurring or onetime", ("recurring", "onetime")),
                "days": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(DAYS)},
                    "description": "Days, recurring only (default every day)",
                },
                "start": STR("hh:mm (recurring) or yyyy/mm/dd hh:mm (onetime)"),
                "end": STR("hh:mm (recurring) or yyyy/mm/dd hh:mm (onetime)"),
            },
            ["name", "kind", "start", "end"],
        ),
    },
    {
        "name": "delete_schedule",
        "description": "Delete a schedule (FortiOS refuses while a policy uses it).",
        "inputSchema": schema({"name": STR("Schedule name")}, ["name"]),
    },
    {
        "name": "list_traffic_shaping",
        "description": "Shared traffic shapers and the shaping policies that apply them.",
        "inputSchema": schema({}),
    },
    {
        "name": "create_traffic_shaper",
        "description": (
            "Create a shared traffic shaper: a bandwidth cap (and optional guarantee) that "
            "create_shaping_policy applies to matching traffic."
        ),
        "inputSchema": schema(
            {
                "name": STR("Shaper name"),
                "maximum": INT("Maximum bandwidth"),
                "guaranteed": INT("Guaranteed bandwidth (default 0)"),
                "unit": ENUM("kbps (default), mbps or gbps", ("kbps", "mbps", "gbps")),
                "priority": ENUM("high (default), medium or low", ("high", "medium", "low")),
                "per_policy": BOOL(
                    "Apply the limits to each policy separately instead of shared (default false)"
                ),
            },
            ["name", "maximum"],
        ),
    },
    {
        "name": "create_shaping_policy",
        "description": (
            "Apply a traffic shaper to matching traffic (firewall/shaping-policy). It matches "
            "traffic a firewall policy already allows; it doesn't allow anything itself."
        ),
        "inputSchema": schema(
            {
                "name": STR("Policy name"),
                "dstintf": STR_LIST("Outgoing interfaces, e.g. [port1]"),
                "srcintf": STR_LIST("Incoming interfaces (default any)"),
                "srcaddr": STR_LIST("Source addresses (default all)"),
                "dstaddr": STR_LIST("Destination addresses (default all)"),
                "service": STR_LIST("Services (default ALL)"),
                "shaper": STR("Shaper for traffic in the policy's direction (upload, for LAN to WAN)"),
                "reverse_shaper": STR("Shaper for reply traffic (download, for LAN to WAN)"),
                "schedule": STR("Schedule (default always)"),
            },
            ["name", "dstintf"],
        ),
    },
    {
        "name": "delete_traffic_shaper",
        "description": "Delete a traffic shaper (FortiOS refuses while a shaping policy uses it).",
        "inputSchema": schema({"name": STR("Shaper name")}, ["name"]),
    },
    {
        "name": "delete_shaping_policy",
        "description": "Delete a shaping policy.",
        "inputSchema": schema({"id": INT("Shaping policy id (list_traffic_shaping)")}, ["id"]),
    },
]


async def _rows(
    client: FortiGateClient, path: str, v: dict[str, Any], fields: str | None = None
) -> list[dict[str, Any]]:
    params = {**v, "format": fields} if fields else v
    rows = results(await client.get(path, params))
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


async def _policies_using_interfaces(
    client: FortiGateClient, ifaces: list[str], v: dict[str, Any]
) -> dict[str, list[str]]:
    used: dict[str, list[str]] = {}
    for p in await _rows(client, POLICY, v, "policyid|name|srcintf|dstintf"):
        for side in ("srcintf", "dstintf"):
            for ref in p.get(side) or []:
                if ref.get("name") in ifaces:
                    used.setdefault(ref["name"], []).append(
                        f"{p.get('policyid')}:{p.get('name') or ''}".rstrip(":")
                    )
    return used


async def _next_id(client: FortiGateClient, path: str, v: dict[str, Any], key: str = "id") -> int:
    return max((r.get(key, 0) for r in await _rows(client, path, v, key)), default=0) + 1


def _ip(value: str, what: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError(f"{what} {value!r} isn't an IPv4 address") from None


async def handle(name: str, args: dict[str, Any], client: FortiGateClient) -> Any:
    v = vdom_param(args)

    if name == "create_vlan":
        if not 1 <= args["vlan_id"] <= 4094:
            raise ValueError("vlan_id must be 1-4094")
        if len(args["name"]) > 15:
            raise ValueError("Interface names are at most 15 characters")
        ifaces = {i.get("name"): i for i in await _rows(client, IFACE, v, "name|type|vlanid|interface|vdom")}
        if args["name"] in ifaces:
            raise ValueError(f"An interface named {args['name']!r} already exists")
        parent = ifaces.get(args["parent"])
        if parent is None:
            raise ValueError(f"No interface named {args['parent']!r}")
        for i in ifaces.values():
            if (
                i.get("type") == "vlan"
                and i.get("interface") == args["parent"]
                and i.get("vlanid") == args["vlan_id"]
            ):
                raise ValueError(
                    f"VLAN {args['vlan_id']} already exists on {args['parent']} as {i.get('name')}"
                )
        cap = await capacity(client, v)
        if cap["evaluation_limits_apply"] and cap["interfaces"].get("free") == 0:
            raise ValueError(
                "The evaluation license allows 3 interfaces and all are in use "
                f"({', '.join(cap['interfaces']['items'])}). Free one or use a licensed VM."
            )
        data: dict[str, Any] = {
            "name": args["name"],
            "type": "vlan",
            "interface": args["parent"],
            "vlanid": args["vlan_id"],
            "vdom": parent.get("vdom") or v.get("vdom") or "root",
            "role": args.get("role", "lan"),
        }
        if args.get("ip"):
            data["ip"] = subnet(args["ip"])
        if args.get("allowaccess"):
            data["allowaccess"] = " ".join(args["allowaccess"])
        if args.get("alias"):
            data["alias"] = args["alias"]
        out = write_result(await client.post(IFACE, data, v))
        weak = sorted({"http", "telnet"} & set(args.get("allowaccess") or []))
        if weak:
            out = {
                **out,
                "warning": f"{', '.join(weak)} send admin credentials unencrypted; prefer https and ssh",
            }
        return out

    elif name == "delete_vlan":
        iface = one(await client.get(f"{IFACE}/{mkey(args['name'])}", {**v, "format": "name|type"}))
        if not isinstance(iface, dict) or not iface.get("name"):
            raise ValueError(f"No interface named {args['name']!r}")
        if iface.get("type") != "vlan":
            raise ValueError(f"{args['name']} is a {iface.get('type')} interface, not a VLAN")
        return write_result(await client.delete(f"{IFACE}/{mkey(args['name'])}", v))

    elif name == "list_zones":
        return await _rows(client, ZONE, v)

    elif name in ("create_zone", "update_zone"):
        data = {}
        if args.get("interfaces") is not None:
            used = await _policies_using_interfaces(client, args["interfaces"], v)
            if used:
                detail = "; ".join(f"{i} in policies {', '.join(p)}" for i, p in used.items())
                raise ValueError(
                    f"FortiOS won't put an interface that policies reference directly into a zone: {detail}. "
                    "Point those policies at the zone (or another interface) first."
                )
            data["interface"] = [{"interface-name": i} for i in args["interfaces"]]
        for arg in ("intrazone", "description"):
            if args.get(arg) is not None:
                data[arg] = args[arg]
        if name == "create_zone":
            data = {"name": args["name"], "intrazone": "deny", **data}
            return write_result(await client.post(ZONE, data, v))
        if not data:
            raise ValueError("Nothing to change: give interfaces, intrazone or description")
        return write_result(await client.put(f"{ZONE}/{mkey(args['name'])}", data, v))

    elif name == "delete_zone":
        return write_result(await client.delete(f"{ZONE}/{mkey(args['name'])}", v))

    elif name == "create_dhcp_server":
        iface = one(await client.get(f"{IFACE}/{mkey(args['interface'])}", {**v, "format": "name|ip|mode"}))
        if not isinstance(iface, dict) or not iface.get("name"):
            raise ValueError(f"No interface named {args['interface']!r}")
        addr, _, mask = (iface.get("ip") or "0.0.0.0 0.0.0.0").partition(" ")
        if addr == "0.0.0.0":
            raise ValueError(f"{args['interface']} has no static address; give it one before serving DHCP")
        net = ipaddress.IPv4Interface(f"{addr}/{mask}").network
        start, end = _ip(args["start_ip"], "start_ip"), _ip(args["end_ip"], "end_ip")
        if start > end:
            raise ValueError("start_ip is after end_ip")
        if start not in net or end not in net:
            raise ValueError(f"The range must be inside {args['interface']}'s subnet {net}")
        if ipaddress.IPv4Address(addr) in (start, end) or start < ipaddress.IPv4Address(addr) < end:
            raise ValueError(f"The range includes the interface's own address {addr}")
        for s in await _rows(client, DHCP, v, "id|interface"):
            if s.get("interface") == args["interface"]:
                raise ValueError(
                    f"{args['interface']} already has DHCP server {s.get('id')}; use update_dhcp_server"
                )
        data = {
            "id": await _next_id(client, DHCP, v),
            "status": "enable",
            "interface": args["interface"],
            "netmask": str(net.netmask),
            "default-gateway": args.get("gateway") or addr,
            "ip-range": [{"id": 1, "start-ip": str(start), "end-ip": str(end)}],
            "dns-service": args.get("dns_service", "local"),
        }
        if data["dns-service"] == "specify":
            servers = args.get("dns_servers") or []
            if not servers:
                raise ValueError("dns_service specify needs dns_servers")
            for i, s in enumerate(servers[:2], 1):
                data[f"dns-server{i}"] = str(_ip(s, "dns server"))
        for arg, attr in (("domain", "domain"), ("lease_time", "lease-time")):
            if args.get(arg) is not None:
                data[attr] = args[arg]
        out = write_result(await client.post(DHCP, data, v))
        return {**out, "server_id": data["id"], "subnet": str(net), "gateway": data["default-gateway"]}

    elif name == "delete_dhcp_server":
        return write_result(await client.delete(f"{DHCP}/{args['server_id']}", v))

    elif name == "revoke_dhcp_leases":
        ips = [str(_ip(i, "ip")) for i in args["ips"]]
        return {
            "revoked": ips,
            **write_result(await client.post("/api/v2/monitor/system/dhcp/revoke", {"ip": ips}, v)),
        }

    elif name == "list_ip_pools":
        return await _rows(client, IPPOOL, v, "name|type|startip|endip|arp-reply|comments")

    elif name == "create_ip_pool":
        start = _ip(args["start_ip"], "start_ip")
        end = _ip(args.get("end_ip") or args["start_ip"], "end_ip")
        if start > end:
            raise ValueError("start_ip is after end_ip")
        data = {
            "name": args["name"],
            "type": args.get("type", "overload"),
            "startip": str(start),
            "endip": str(end),
            "arp-reply": "disable" if args.get("arp_reply") is False else "enable",
        }
        if args.get("comments"):
            data["comments"] = args["comments"]
        out = write_result(await client.post(IPPOOL, data, v))
        return {
            **out,
            "next": "Use it with update_firewall_policy: nat enable, ippool enable, poolname [name]",
        }

    elif name == "delete_ip_pool":
        return write_result(await client.delete(f"{IPPOOL}/{mkey(args['name'])}", v))

    elif name == "list_schedules":
        return {
            "recurring": await _rows(client, RECURRING, v, "name|day|start|end"),
            "onetime": await _rows(client, ONETIME, v, "name|start|end|expiration-days"),
        }

    elif name == "create_schedule":
        if args["kind"] == "recurring":
            if not (HHMM.match(args["start"]) and HHMM.match(args["end"])):
                raise ValueError("recurring schedules take start and end as hh:mm")
            data = {
                "name": args["name"],
                "start": args["start"],
                "end": args["end"],
                "day": " ".join(args.get("days") or DAYS),
            }
            out = write_result(await client.post(RECURRING, data, v))
            if args["end"] < args["start"]:
                out = {**out, "note": "end is before start, so each window runs past midnight"}
            return out
        if not (DATETIME.match(args["start"]) and DATETIME.match(args["end"])):
            raise ValueError("onetime schedules take start and end as yyyy/mm/dd hh:mm")
        if args["end"] <= args["start"]:
            raise ValueError("end must be after start")
        if args.get("days"):
            raise ValueError("days only applies to recurring schedules")
        return write_result(
            await client.post(ONETIME, {"name": args["name"], "start": args["start"], "end": args["end"]}, v)
        )

    elif name == "delete_schedule":
        recurring = {r.get("name") for r in await _rows(client, RECURRING, v, "name")}
        path = RECURRING if args["name"] in recurring else ONETIME
        return write_result(await client.delete(f"{path}/{mkey(args['name'])}", v))

    elif name == "list_traffic_shaping":
        return {
            "shapers": await _rows(
                client,
                SHAPER,
                v,
                "name|guaranteed-bandwidth|maximum-bandwidth|bandwidth-unit|priority|per-policy",
            ),
            "shaping_policies": await _rows(client, SHAPING_POLICY, v),
        }

    elif name == "create_traffic_shaper":
        guaranteed = args.get("guaranteed", 0)
        if args["maximum"] <= 0 or guaranteed < 0 or guaranteed > args["maximum"]:
            raise ValueError("maximum must be positive and guaranteed between 0 and maximum")
        data = {
            "name": args["name"],
            "maximum-bandwidth": args["maximum"],
            "guaranteed-bandwidth": guaranteed,
            "bandwidth-unit": args.get("unit", "kbps"),
            "priority": args.get("priority", "high"),
            "per-policy": "enable" if args.get("per_policy") else "disable",
        }
        return write_result(await client.post(SHAPER, data, v))

    elif name == "create_shaping_policy":
        if not args.get("shaper") and not args.get("reverse_shaper"):
            raise ValueError("Give shaper, reverse_shaper or both")
        shapers = {s.get("name") for s in await _rows(client, SHAPER, v, "name")}
        missing = [s for s in (args.get("shaper"), args.get("reverse_shaper")) if s and s not in shapers]
        if missing:
            raise ValueError(f"No traffic shaper named {', '.join(missing)}; create_traffic_shaper first")
        data = {
            "id": await _next_id(client, SHAPING_POLICY, v),
            "name": args["name"],
            "status": "enable",
            "srcintf": names(args.get("srcintf") or ["any"]),
            "dstintf": names(args["dstintf"]),
            "srcaddr": names(args.get("srcaddr") or ["all"]),
            "dstaddr": names(args.get("dstaddr") or ["all"]),
            "service": names(args.get("service") or ["ALL"]),
            "schedule": args.get("schedule", "always"),
        }
        if args.get("shaper"):
            data["traffic-shaper"] = args["shaper"]
        if args.get("reverse_shaper"):
            data["traffic-shaper-reverse"] = args["reverse_shaper"]
        return {**write_result(await client.post(SHAPING_POLICY, data, v)), "id": data["id"]}

    elif name == "delete_traffic_shaper":
        return write_result(await client.delete(f"{SHAPER}/{mkey(args['name'])}", v))

    elif name == "delete_shaping_policy":
        return write_result(await client.delete(f"{SHAPING_POLICY}/{args['id']}", v))

    raise ValueError(f"Unknown tool: {name}")
