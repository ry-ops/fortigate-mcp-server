"""Protection that works on any license: threat feeds, URL and DNS domain filter lists, and an
ACME (Let's Encrypt) admin certificate."""

from __future__ import annotations

from typing import Any

from ..client import FortiGateClient
from ._common import (
    BOOL,
    ENUM,
    INT,
    STR,
    STR_LIST,
    mkey,
    one,
    results,
    schema,
    vdom_param,
    write_result,
)
from ._license import license_info

FEED = "/api/v2/cmdb/system/external-resource"
URLFILTER = "/api/v2/cmdb/webfilter/urlfilter"
DOMAINFILTER = "/api/v2/cmdb/dnsfilter/domain-filter"
LOCAL_CERT = "/api/v2/cmdb/vpn.certificate/local"
FEED_TYPES = ("address", "domain", "category", "malware", "mac-address", "generic-address", "data")
MATCH_TYPES = ("simple", "wildcard", "regex")

TOOLS = [
    {
        "name": "list_threat_feeds",
        "description": (
            "External threat feeds (system/external-resource): IP, domain, URL-category or malware-hash "
            "lists the FortiGate downloads on a schedule. Address feeds work as policy "
            "addresses, domain feeds in DNS filter profiles, category feeds in web filter profiles."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "create_threat_feed",
        "description": (
            "Add an external threat feed from a URL (a plain-text list, one entry per line). type "
            "address makes an address object to block in policies; domain a DNS filter category; "
            "category a web filter category. Works on the free evaluation license, unlike FortiGuard."
        ),
        "inputSchema": schema(
            {
                "name": STR("Feed name, e.g. FEED-BLOCKLIST"),
                "type": ENUM("address, domain, category, malware, ...", FEED_TYPES),
                "resource": STR("URL of the list, e.g. https://example.org/blocklist.txt"),
                "refresh_rate": INT("Minutes between downloads (default 5)"),
                "category": INT("Category number 192-221 for type domain or category"),
                "comments": STR("Comment"),
            },
            ["name", "type", "resource"],
        ),
    },
    {
        "name": "refresh_threat_feed",
        "description": "Download a threat feed now instead of waiting for its refresh interval.",
        "inputSchema": schema({"name": STR("Feed name")}, ["name"]),
    },
    {
        "name": "get_threat_feed_entries",
        "description": "The entries a threat feed currently holds, as the FortiGate last downloaded them.",
        "inputSchema": schema({"name": STR("Feed name")}, ["name"]),
    },
    {
        "name": "delete_threat_feed",
        "description": "Delete a threat feed (fails while a policy or profile still uses it).",
        "inputSchema": schema({"name": STR("Feed name")}, ["name"]),
    },
    {
        "name": "list_url_filters",
        "description": (
            "Web filter URL lists (webfilter/urlfilter) with their entries. A list takes effect once a "
            "web filter profile uses it (urlfilter-table) and a policy uses that profile."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "add_url_filter_entries",
        "description": (
            "Add URLs to a web filter URL list, creating the list if it doesn't exist. Works on the "
            "evaluation license (no FortiGuard needed). action block stops the URLs; allow and exempt "
            "let them through other checks."
        ),
        "inputSchema": schema(
            {
                "list": STR("URL list name"),
                "urls": STR_LIST("URLs or patterns, e.g. [example.com, *.ads.example]"),
                "match": ENUM("simple (default), wildcard or regex", MATCH_TYPES),
                "action": ENUM(
                    "block (default), allow, monitor or exempt", ("block", "allow", "monitor", "exempt")
                ),
                "comment": STR("Comment for the new entries"),
            },
            ["list", "urls"],
        ),
    },
    {
        "name": "remove_url_filter_entries",
        "description": "Remove URLs from a web filter URL list.",
        "inputSchema": schema(
            {"list": STR("URL list name"), "urls": STR_LIST("URLs to remove")}, ["list", "urls"]
        ),
    },
    {
        "name": "list_dns_filters",
        "description": (
            "DNS filter domain lists (dnsfilter/domain-filter) with their entries. A list takes effect "
            "once a DNS filter profile uses it (domain-filter-table) and a policy uses that profile."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "add_dns_filter_entries",
        "description": (
            "Add domains to a DNS filter domain list, creating the list if it doesn't exist. Works on "
            "the evaluation license."
        ),
        "inputSchema": schema(
            {
                "list": STR("Domain list name"),
                "domains": STR_LIST("Domains or patterns, e.g. [tracker.example, *.ads.example]"),
                "match": ENUM("simple (default), wildcard or regex", MATCH_TYPES),
                "action": ENUM("block (default), allow or monitor", ("block", "allow", "monitor")),
                "comment": STR("Comment for the new entries"),
            },
            ["list", "domains"],
        ),
    },
    {
        "name": "remove_dns_filter_entries",
        "description": "Remove domains from a DNS filter domain list.",
        "inputSchema": schema(
            {"list": STR("Domain list name"), "domains": STR_LIST("Domains to remove")}, ["list", "domains"]
        ),
    },
    {
        "name": "request_acme_certificate",
        "description": (
            "Get a free certificate from Let's Encrypt (ACME) for the FortiGate, the clean fix for "
            "untrusted admin certificates. The domain must resolve to an address of interface, and "
            "TCP 80 on it must be reachable from the internet for the HTTP-01 challenge. dry_run "
            "(the default) shows the requests. Follow with get_acme_status, then "
            "use_admin_certificate."
        ),
        "inputSchema": schema(
            {
                "name": STR("Certificate name, e.g. LE-fgt"),
                "domain": STR("Domain name, e.g. fgt.example.com"),
                "email": STR("Contact email for the ACME account"),
                "interface": STR("Interface that answers the challenge (the one the domain resolves to)"),
                "ca_url": STR("ACME directory (default Let's Encrypt production)"),
                "dry_run": BOOL("Only show the change (default true)"),
            },
            ["name", "domain", "email", "interface"],
        ),
    },
    {
        "name": "get_acme_status",
        "description": "Status of an ACME certificate request: pending, issued (with expiry) or failed.",
        "inputSchema": schema({"name": STR("Certificate name")}, ["name"]),
    },
    {
        "name": "use_admin_certificate",
        "description": (
            "Serve the admin GUI and REST API with a local certificate (system/global "
            "admin-server-cert). Open admin sessions reconnect. If this server verifies TLS with a "
            "pinned CA bundle, the new certificate's issuer must be in it. Needs confirm=true."
        ),
        "inputSchema": schema(
            {
                "name": STR("Local certificate name"),
                "confirm": BOOL("Required: the admin certificate changes"),
            },
            ["name"],
        ),
    },
]


def _mask_feed(feed: dict[str, Any]) -> dict[str, Any]:
    return {k: ("<set>" if k == "password" and v else v) for k, v in feed.items()}


async def _list_with_entries(client: FortiGateClient, path: str, v: dict[str, Any]) -> list[dict[str, Any]]:
    lists = results(await client.get(path, v))
    return lists if isinstance(lists, list) else []


async def _find_list(
    client: FortiGateClient, path: str, name: str, v: dict[str, Any]
) -> dict[str, Any] | None:
    for item in await _list_with_entries(client, path, v):
        if item.get("name") == name:
            return item
    return None


async def _add_entries(
    client: FortiGateClient,
    path: str,
    name: str,
    field: str,
    values: list[str],
    extra: dict[str, Any],
    v: dict[str, Any],
) -> dict[str, Any]:
    target = await _find_list(client, path, name, v)
    out: dict[str, Any] = {}
    if target is None:
        all_lists = await _list_with_entries(client, path, v)
        new_id = max((x.get("id", 0) for x in all_lists), default=0) + 1
        await client.post(path, {"id": new_id, "name": name}, v)
        target = {"id": new_id, "name": name, "entries": []}
        out["created_list"] = {"id": new_id, "name": name}
    existing = {e.get(field) for e in target.get("entries") or []}
    next_id = max((e.get("id", 0) for e in target.get("entries") or []), default=0) + 1
    added, skipped = [], []
    for value in values:
        if value in existing:
            skipped.append(value)
            continue
        await client.post(f"{path}/{target['id']}/entries", {"id": next_id, field: value, **extra}, v)
        added.append(value)
        existing.add(value)
        next_id += 1
    out.update({"list": name, "list_id": target["id"], "added": added})
    if skipped:
        out["already_present"] = skipped
    return out


async def _remove_entries(
    client: FortiGateClient, path: str, name: str, field: str, values: list[str], v: dict[str, Any]
) -> dict[str, Any]:
    target = await _find_list(client, path, name, v)
    if target is None:
        raise ValueError(f"No list named {name!r}")
    by_value = {e.get(field): e.get("id") for e in target.get("entries") or []}
    removed, missing = [], []
    for value in values:
        if value not in by_value:
            missing.append(value)
            continue
        await client.delete(f"{path}/{target['id']}/entries/{by_value[value]}", v)
        removed.append(value)
    out: dict[str, Any] = {"list": name, "removed": removed}
    if missing:
        out["not_found"] = missing
    return out


async def handle(name: str, args: dict[str, Any], client: FortiGateClient) -> Any:
    v = vdom_param(args)

    if name == "list_threat_feeds":
        feeds = results(await client.get(FEED, v))
        return [_mask_feed(f) for f in feeds] if isinstance(feeds, list) else feeds

    elif name == "create_threat_feed":
        if not args["resource"].startswith(("https://", "http://")):
            raise ValueError("resource must be an http(s) URL")
        data: dict[str, Any] = {
            "name": args["name"],
            "type": args["type"],
            "resource": args["resource"],
            "status": "enable",
        }
        if args["type"] in ("domain", "category"):
            if args.get("category") is None:
                raise ValueError(f"type {args['type']} needs category (192-221)")
            data["category"] = args["category"]
        for arg, attr in (("refresh_rate", "refresh-rate"), ("comments", "comments")):
            if args.get(arg) is not None:
                data[attr] = args[arg]
        return write_result(await client.post(FEED, data, v))

    elif name == "refresh_threat_feed":
        resp = await client.post(
            "/api/v2/monitor/system/external-resource/refresh", {"mkey": args["name"]}, v
        )
        return {"feed": args["name"], **write_result(resp)}

    elif name == "get_threat_feed_entries":
        return results(
            await client.get(
                "/api/v2/monitor/system/external-resource/entry-list", {**v, "mkey": args["name"]}
            )
        )

    elif name == "delete_threat_feed":
        return write_result(await client.delete(f"{FEED}/{mkey(args['name'])}", v))

    elif name == "list_url_filters":
        return await _list_with_entries(client, URLFILTER, v)

    elif name == "add_url_filter_entries":
        extra = {
            "type": args.get("match", "simple"),
            "action": args.get("action", "block"),
            "status": "enable",
        }
        if args.get("comment"):
            extra["comment"] = args["comment"]
        return await _add_entries(client, URLFILTER, args["list"], "url", args["urls"], extra, v)

    elif name == "remove_url_filter_entries":
        return await _remove_entries(client, URLFILTER, args["list"], "url", args["urls"], v)

    elif name == "list_dns_filters":
        return await _list_with_entries(client, DOMAINFILTER, v)

    elif name == "add_dns_filter_entries":
        extra = {
            "type": args.get("match", "simple"),
            "action": args.get("action", "block"),
            "status": "enable",
        }
        if args.get("comment"):
            extra["comment"] = args["comment"]
        return await _add_entries(client, DOMAINFILTER, args["list"], "domain", args["domains"], extra, v)

    elif name == "remove_dns_filter_entries":
        return await _remove_entries(client, DOMAINFILTER, args["list"], "domain", args["domains"], v)

    elif name == "request_acme_certificate":
        acme = {"interface": [{"interface-name": args["interface"]}]}
        cert: dict[str, Any] = {
            "name": args["name"],
            "enroll-protocol": "acme2",
            "acme-domain": args["domain"],
            "acme-email": args["email"],
            "range": "global",
        }
        if args.get("ca_url"):
            cert["acme-ca-url"] = args["ca_url"]
        plan = {
            "requests": [
                {"request": "PUT /api/v2/cmdb/system/acme", "body": acme},
                {"request": f"POST {LOCAL_CERT}", "body": cert},
            ],
            "requirements": [
                f"{args['domain']} resolves to an address of {args['interface']}",
                f"TCP 80 on {args['interface']} is reachable from the internet (HTTP-01 challenge)",
            ],
        }
        lic = await license_info(client, v)
        if lic.is_eval:
            plan["warning"] = (
                "The evaluation license runs in low-encryption mode; ACME enrollment may be refused or "
                "produce a certificate clients reject. A licensed unit is the reliable path."
            )
        if args.get("dry_run", True) is not False:
            return {"dry_run": True, **plan, "note": "Set dry_run=false to request the certificate."}
        await client.put("/api/v2/cmdb/system/acme", acme, v)
        out = write_result(await client.post(LOCAL_CERT, cert, v))
        return {**plan, "result": out, "next": f"Check progress with get_acme_status name={args['name']}"}

    elif name == "get_acme_status":
        status = results(
            await client.get("/api/v2/monitor/system/acme-certificate-status", {**v, "mkey": args["name"]})
        )
        cert = one(
            await client.get(
                f"{LOCAL_CERT}/{mkey(args['name'])}", {**v, "format": "name|acme-domain|enroll-protocol"}
            )
        )
        return {"certificate": cert, "status": status}

    elif name == "use_admin_certificate":
        if args.get("confirm") is not True:
            raise ValueError("Set confirm=true: the admin GUI and API switch to this certificate")
        cert = one(await client.get(f"{LOCAL_CERT}/{mkey(args['name'])}", v))
        if not isinstance(cert, dict) or not cert.get("name"):
            raise ValueError(f"No local certificate named {args['name']!r}")
        resp = await client.put("/api/v2/cmdb/system/global", {"admin-server-cert": args["name"]}, v)
        return {
            "admin_certificate": args["name"],
            **write_result(resp),
            "note": "Admin sessions reconnect with the new certificate. Point FORTIGATE_VERIFY_SSL at its CA if needed.",
        }

    raise ValueError(f"Unknown tool: {name}")
