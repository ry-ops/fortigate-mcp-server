"""Access and identity: local-in policies with a lockout guard, API keys, admin profiles,
authenticated firewall users and banned IPs."""

from __future__ import annotations

import ipaddress
from typing import Any

from .. import client as client_mod
from ..client import FortiGateClient
from ._common import (
    BOOL,
    ENUM,
    EXTRA,
    INT,
    LIST_PROPS,
    STR,
    STR_LIST,
    list_params,
    mkey,
    names,
    one,
    results,
    schema,
    vdom_param,
    visible,
    write_result,
)

LOCAL_IN = "/api/v2/cmdb/firewall/local-in-policy"
ADMIN_SERVICES = {"ALL", "HTTPS", "HTTP", "SSH", "TELNET"}

LOCAL_IN_FIELDS = {
    "intf": STR_LIST("Interfaces the rule applies to, e.g. [port1] or [any]"),
    "srcaddr": STR_LIST("Source addresses or groups, e.g. [all] or [MGMT-NET]"),
    "dstaddr": STR_LIST("Destination addresses (default [all])"),
    "service": STR_LIST("Services, e.g. [HTTPS, SSH] (default [ALL])"),
    "action": ENUM("accept or deny", ("accept", "deny")),
    "schedule": STR("Schedule (default always)"),
    "status": ENUM("enable or disable", ("enable", "disable")),
    "comments": STR("Comment"),
    "management_ip": STR(
        "Address you manage the FortiGate from; a deny rule that covers it is refused unless allow_lockout"
    ),
    "allow_lockout": BOOL("Apply a deny rule even though it may block admin access"),
    "dry_run": BOOL("Only check and show the rule (default true)"),
    "extra": EXTRA,
}

TOOLS = [
    {
        "name": "list_local_in_policies",
        "description": (
            "Local-in policies: rules for traffic to the FortiGate itself (admin GUI/API, SSH, "
            "DNS, VPN). The hardening audits recommend them to limit who can reach admin access."
        ),
        "inputSchema": schema({**LIST_PROPS}),
    },
    {
        "name": "create_local_in_policy",
        "description": (
            "Add a local-in policy. Before a deny rule is applied, it is checked against the "
            "interface this server reaches the FortiGate through and, if given, management_ip: a "
            "rule that could block admin access is refused unless allow_lockout=true. dry_run "
            "(the default) shows the rule and the check without applying it. FortiOS checks "
            "local-in rules top-down; add accept rules for management before a broad deny."
        ),
        "inputSchema": schema(LOCAL_IN_FIELDS, ["intf", "srcaddr"]),
    },
    {
        "name": "update_local_in_policy",
        "description": (
            "Change a local-in policy by policyid, with the same lockout check as "
            "create_local_in_policy. dry_run (the default) shows the change."
        ),
        "inputSchema": schema({"policyid": INT("Local-in policy id"), **LOCAL_IN_FIELDS}, ["policyid"]),
    },
    {
        "name": "delete_local_in_policy",
        "description": "Delete a local-in policy by policyid.",
        "inputSchema": schema({"policyid": INT("Local-in policy id")}, ["policyid"]),
    },
    {
        "name": "list_api_users",
        "description": (
            "REST API administrators: profile, trusted hosts, VDOMs. Entries the token's own "
            "profile can't see (super_admin users, for a restricted token) are counted, not listed."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "rotate_api_key",
        "description": (
            "Generate a new key for a REST API administrator. The old key stops working at once; "
            "the new one is shown only in this result, so store it straight away. If it is the key "
            "this server uses, update FORTIGATE_API_TOKEN and restart the server. Needs confirm=true."
        ),
        "inputSchema": schema(
            {
                "api_user": STR("REST API administrator name"),
                "expiry": INT("Days until the new key expires (FortiOS default: none)"),
                "confirm": BOOL("Required: the old key stops working"),
            },
            ["api_user"],
        ),
    },
    {
        "name": "list_admin_profiles",
        "description": "Administrator profiles (accprofile) and their access per area (system, firewall, VPN, logs...).",
        "inputSchema": schema({}),
    },
    {
        "name": "list_firewall_users",
        "description": "Users currently authenticated through the firewall (captive portal, FSSO, RSSO...).",
        "inputSchema": schema({"include_fsso": BOOL("Include FSSO users (default true)")}),
    },
    {
        "name": "deauth_firewall_users",
        "description": "Log out firewall-authenticated users: those at one IP, or all=true for everyone.",
        "inputSchema": schema({"ip": STR("User IP to log out"), "all": BOOL("Log out every user")}),
    },
    {
        "name": "list_banned_ips",
        "description": (
            "IPs the FortiGate has quarantined (banned) — by IPS, DoS policy, antivirus or an "
            "administrator — with the cause and expiry."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "ban_ips",
        "description": "Quarantine (ban) IP addresses, optionally for a limited time.",
        "inputSchema": schema(
            {
                "ips": STR_LIST("IP addresses to ban"),
                "expiry": INT("Seconds until the ban lifts (default: until cleared)"),
            },
            ["ips"],
        ),
    },
    {
        "name": "unban_ips",
        "description": "Lift the ban on IP addresses, or on every banned IP with all=true.",
        "inputSchema": schema({"ips": STR_LIST("IP addresses to unban"), "all": BOOL("Clear every ban")}),
    },
]


async def _mgmt_interfaces(client: FortiGateClient, v: dict[str, Any]) -> list[str]:
    """Interfaces whose address is FORTIGATE_HOST: the path this server takes to the FortiGate."""
    try:
        host = ipaddress.ip_address(client_mod.FORTIGATE_HOST)
    except ValueError:
        return []  # a hostname: the interface can't be told without resolving it
    ifaces = results(await client.get("/api/v2/cmdb/system/interface", {**v, "format": "name|ip"}))
    found = []
    for i in ifaces if isinstance(ifaces, list) else []:
        ip = (i.get("ip") or "").split()
        if ip and ip[0] == str(host):
            found.append(i["name"])
    return found


async def _covers(client: FortiGateClient, v: dict[str, Any], addrs: list[str], ip: str) -> bool | None:
    """Whether any of the address objects contains ip; None when one can't be resolved."""
    target = ipaddress.ip_address(ip)
    unknown = False
    for name in addrs:
        if name == "all":
            return True
        obj = one(await client.get(f"/api/v2/cmdb/firewall/address/{mkey(name)}", v))
        if not isinstance(obj, dict):
            unknown = True
            continue
        kind = obj.get("type", "ipmask")
        if kind == "ipmask" and obj.get("subnet"):
            net, mask = obj["subnet"].split()
            if target in ipaddress.ip_network(f"{net}/{mask}", strict=False):
                return True
        elif kind == "iprange":
            lo, hi = ipaddress.ip_address(obj["start-ip"]), ipaddress.ip_address(obj["end-ip"])
            if lo <= target <= hi:
                return True
        else:
            unknown = True  # groups, FQDNs, geography: can't be checked here
    return None if unknown else False


async def _lockout_check(client: FortiGateClient, v: dict[str, Any], rule: dict[str, Any]) -> list[str]:
    """Reasons a rule could block admin access; empty when it looks safe."""
    if rule.get("action", "deny") != "deny" or rule.get("status", "enable") != "enable":
        return []
    if rule.get("internet-service-src") == "enable" and not rule.get("srcaddr"):
        return []  # the sources are Internet Service Database entries (e.g. known-malicious IPs)
    services = set(rule.get("service") or ["ALL"])
    if not services & ADMIN_SERVICES:
        return []
    intfs = set(rule.get("intf") or [])
    mgmt = await _mgmt_interfaces(client, v)
    reasons = []
    hits_mgmt = "any" in intfs or bool(intfs & set(mgmt))
    if not hits_mgmt and mgmt:
        return []
    srcaddr = rule.get("srcaddr") or []
    where = (
        f"interface {', '.join(sorted(intfs & set(mgmt)) or ['any'])}"
        if mgmt
        else "an interface this server may use"
    )
    if rule.get("management_ip"):
        covered = await _covers(client, v, srcaddr, rule["management_ip"])
        if covered:
            reasons.append(
                f"It denies {', '.join(sorted(services))} from {rule['management_ip']} on {where}."
            )
        elif covered is None:
            reasons.append(
                f"Some source addresses can't be checked against {rule['management_ip']} (groups or FQDNs)."
            )
    elif "all" in srcaddr:
        reasons.append(f"It denies {', '.join(sorted(services))} from every address on {where}.")
    else:
        reasons.append(
            f"It denies {', '.join(sorted(services))} on {where}; pass management_ip to check it doesn't cover you."
        )
    return reasons


def _local_in_body(args: dict[str, Any]) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for arg in ("intf", "srcaddr", "dstaddr", "service"):
        if args.get(arg) is not None:
            data[arg] = names(args[arg])
    for arg in ("action", "schedule", "status", "comments"):
        if args.get(arg) is not None:
            data[arg] = args[arg]
    data.update(args.get("extra") or {})
    return data


def _plain(rule: dict[str, Any]) -> dict[str, Any]:
    """A local-in rule with name references flattened, as the lockout check reads it."""
    out = dict(rule)
    for k in ("intf", "srcaddr", "dstaddr", "service"):
        if isinstance(out.get(k), list):
            out[k] = [x.get("name") if isinstance(x, dict) else x for x in out[k]]
    return out


async def _apply_local_in(
    client: FortiGateClient, args: dict[str, Any], v: dict[str, Any], update: bool
) -> Any:
    data = _local_in_body(args)
    if update:
        current = one(await client.get(f"{LOCAL_IN}/{args['policyid']}", v))
        if not isinstance(current, dict):
            raise ValueError(f"Local-in policy {args['policyid']} not found")
        merged = {**_plain(current), **_plain(data)}
    else:
        data.setdefault("dstaddr", names(["all"]))
        data.setdefault("service", names(["ALL"]))
        data.setdefault("schedule", "always")
        data.setdefault("action", "deny")
        merged = _plain(data)
    if not data:
        raise ValueError("Nothing to change")
    merged["management_ip"] = args.get("management_ip")
    matching = {"intf", "srcaddr", "service", "action", "status", "internet-service-src", "srcaddr-negate"}
    # An edit that doesn't change what the rule matches (a comment, say) can't create a lockout.
    risks = await _lockout_check(client, v, merged) if not update or matching & set(data) else []
    path = f"{LOCAL_IN}/{args['policyid']}" if update else LOCAL_IN
    out: dict[str, Any] = {"request": f"{'PUT' if update else 'POST'} {path}", "rule": data}
    if risks:
        out["lockout_risk"] = risks
        if not args.get("allow_lockout"):
            out["refused"] = (
                "This rule could block your admin access. Add an accept rule for your management "
                "addresses first, pass management_ip to check it, or set allow_lockout=true."
            )
            return out
    if args.get("dry_run", True) is not False:
        return {"dry_run": True, **out, "note": "Set dry_run=false to apply."}
    resp = await (client.put(path, data, v) if update else client.post(LOCAL_IN, data, v))
    return {**out, "result": write_result(resp)}


async def handle(name: str, args: dict[str, Any], client: FortiGateClient) -> Any:
    v = vdom_param(args)

    if name == "list_local_in_policies":
        return results(await client.get(LOCAL_IN, list_params(args)))

    elif name == "create_local_in_policy":
        return await _apply_local_in(client, args, v, update=False)

    elif name == "update_local_in_policy":
        return await _apply_local_in(client, args, v, update=True)

    elif name == "delete_local_in_policy":
        return write_result(await client.delete(f"{LOCAL_IN}/{args['policyid']}", v))

    elif name == "list_api_users":
        fields = "name|accprofile|vdom|trusthost|comments|cors-allow-origin|schedule"
        return visible(await client.get("/api/v2/cmdb/system/api-user", {**v, "format": fields}))

    elif name == "rotate_api_key":
        if args.get("confirm") is not True:
            raise ValueError(f"Set confirm=true: {args['api_user']}'s current key stops working at once")
        body: dict[str, Any] = {"api-user": args["api_user"]}
        if args.get("expiry") is not None:
            body["expiry"] = args["expiry"]
        res = results(await client.post("/api/v2/monitor/system/api-user/generate-key", body, v))
        return {
            "api_user": args["api_user"],
            "result": res,
            "note": "Store the new key now; FortiOS won't show it again. The old key no longer works.",
        }

    elif name == "list_admin_profiles":
        return visible(await client.get("/api/v2/cmdb/system/accprofile", v))

    elif name == "list_firewall_users":
        params = {**v, "ipv4": True, "ipv6": True, "include_fsso": args.get("include_fsso", True)}
        return results(await client.get("/api/v2/monitor/user/firewall", params))

    elif name == "deauth_firewall_users":
        if bool(args.get("ip")) == bool(args.get("all")):
            raise ValueError("Give ip, or all=true")
        if args.get("all"):
            return {
                "logged_out": "all",
                **write_result(await client.post("/api/v2/monitor/user/firewall/deauth", {"all": True}, v)),
            }
        users = results(await client.get("/api/v2/monitor/user/firewall", {**v, "ipv4": True, "ipv6": True}))
        match = (
            [u for u in users if isinstance(u, dict) and args["ip"] in (u.get("ipaddr"), u.get("ip"))]
            if isinstance(users, list)
            else []
        )
        if not match:
            raise ValueError(f"No authenticated firewall user at {args['ip']}")
        out = []
        for u in match:
            body = {
                "user_type": u.get("type"),
                "id": u.get("id"),
                "ip": args["ip"],
                "ip_version": "ip6" if ":" in args["ip"] else "ip4",
            }
            out.append(write_result(await client.post("/api/v2/monitor/user/firewall/deauth", body, v)))
        return {"logged_out": [u.get("username") or u.get("id") for u in match], "results": out}

    elif name == "list_banned_ips":
        return results(await client.get("/api/v2/monitor/user/banned", v))

    elif name == "ban_ips":
        body = {"ip_addresses": args["ips"]}
        if args.get("expiry") is not None:
            body["expiry"] = args["expiry"]
        return {
            "banned": args["ips"],
            **write_result(await client.post("/api/v2/monitor/user/banned/add_users", body, v)),
        }

    elif name == "unban_ips":
        if bool(args.get("ips")) == bool(args.get("all")):
            raise ValueError("Give ips, or all=true")
        if args.get("all"):
            return {
                "unbanned": "all",
                **write_result(await client.post("/api/v2/monitor/user/banned/clear_all", None, v)),
            }
        body = {"ip_addresses": args["ips"]}
        return {
            "unbanned": args["ips"],
            **write_result(await client.post("/api/v2/monitor/user/banned/clear_users", body, v)),
        }

    raise ValueError(f"Unknown tool: {name}")
