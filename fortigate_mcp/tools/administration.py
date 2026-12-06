"""Administration: admin accounts, SSL VPN sessions, automation stitches, HA sync, certificate
import and CSRs.

Admin accounts get the same guard rails the audits check for: trusted hosts required, password
policy enforced, no deleting the account in use or the last super_admin. Certificates and keys are
read from local files and never echoed back, so private keys don't pass through the model.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import secrets
import string
from pathlib import Path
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
    subnet,
    vdom_param,
    visible,
    write_result,
)

ADMIN = "/api/v2/cmdb/system/admin"
ACCPROFILE = "/api/v2/cmdb/system/accprofile"
STITCH = "/api/v2/cmdb/system/automation-stitch"
LOCAL_CERT = "/api/v2/cmdb/vpn.certificate/local"
MAX_CERT_FILE = 1_000_000
TRUSTHOSTS = 10

TOOLS = [
    {
        "name": "list_admins",
        "description": (
            "Administrator accounts: profile, trusted hosts, two-factor method and VDOMs. "
            "Accounts the token's own profile can't see are counted, not listed."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "create_admin",
        "description": (
            "Create an administrator account. trusted_hosts is required (the audits flag admins "
            "reachable from anywhere); 0.0.0.0/0 needs allow_any_host. Without a password a strong "
            "one is generated, returned once, and must be changed at first login. A super_admin "
            "account needs confirm=true."
        ),
        "inputSchema": schema(
            {
                "name": STR("Login name"),
                "profile": STR("Admin profile (accprofile), e.g. prof_admin; see list_admin_profiles"),
                "trusted_hosts": STR_LIST(
                    "Networks the admin may log in from, e.g. [192.168.150.0/24] (up to 10)"
                ),
                "password": STR("Password (default: generated). Must meet the FortiGate's password policy"),
                "two_factor": ENUM(
                    "disable (default), email or fortitoken", ("disable", "email", "fortitoken")
                ),
                "email": STR("Email address (needed for two_factor email)"),
                "fortitoken": STR("FortiToken serial (needed for two_factor fortitoken)"),
                "comments": STR("Comment"),
                "allow_any_host": BOOL("Allow trusted_hosts 0.0.0.0/0"),
                "confirm": BOOL("Required for a super_admin account"),
            },
            ["name", "profile", "trusted_hosts"],
        ),
    },
    {
        "name": "delete_admin",
        "description": (
            "Delete an administrator account. Refuses the account this server logs in as and the "
            "last super_admin it can see. Needs confirm=true."
        ),
        "inputSchema": schema(
            {"name": STR("Login name"), "confirm": BOOL("Required: the account and its sessions go away")},
            ["name"],
        ),
    },
    {
        "name": "list_ssl_vpn_sessions",
        "description": "Users connected through SSL VPN (web mode and tunnel), with their addresses and duration.",
        "inputSchema": schema({}),
    },
    {
        "name": "disconnect_ssl_vpn_session",
        "description": "Disconnect an SSL VPN session, by its index from list_ssl_vpn_sessions.",
        "inputSchema": schema(
            {
                "index": INT("Session index"),
                "type": ENUM(
                    "websession (default) or subsession (one tunnel of a session)",
                    ("websession", "subsession"),
                ),
            },
            ["index"],
        ),
    },
    {
        "name": "list_automation_stitches",
        "description": (
            "Automation stitches (trigger → actions), whether each is enabled, and how often it has fired."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "test_automation_stitch",
        "description": (
            "Fire an automation stitch now, as if its trigger happened. Its actions really run "
            "(emails, webhooks, quarantines, CLI scripts), so it needs confirm=true; without it the "
            "stitch's actions are shown."
        ),
        "inputSchema": schema(
            {"name": STR("Stitch name"), "confirm": BOOL("Required: the stitch's actions run")}, ["name"]
        ),
    },
    {
        "name": "get_ha_sync_status",
        "description": (
            "Whether HA cluster members have the same configuration: compares each member's "
            "configuration checksums and names the parts that differ. A standalone unit says so."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "generate_csr",
        "description": (
            "Generate a key pair on the FortiGate and return a certificate signing request (PEM) "
            "to send to a CA. The private key never leaves the FortiGate. Import the signed "
            "certificate with import_certificate kind=signed."
        ),
        "inputSchema": schema(
            {
                "name": STR("Certificate name"),
                "subject": STR("Common name: host name, IP or email, e.g. fgt.example.com"),
                "alt_names": STR_LIST("Subject alternative names, e.g. [fgt.example.com, 10.0.0.1]"),
                "key_type": ENUM("rsa (default) or ec", ("rsa", "ec")),
                "key_size": INT("RSA key size: 2048 (default) or 4096"),
                "curve": ENUM("EC curve (default secp256r1)", ("secp256r1", "secp384r1", "secp521r1")),
                "org": STR("Organisation"),
                "country": STR("Two-letter country code"),
                "email": STR("Contact email"),
            },
            ["name", "subject"],
        ),
    },
    {
        "name": "import_certificate",
        "description": (
            "Import a certificate from files on this machine (contents are sent to the FortiGate "
            "and never shown). kind pem: certificate plus private key files; kind pkcs12: one .p12/.pfx "
            "file with its password; kind signed: the CA-signed certificate for a generate_csr request."
        ),
        "inputSchema": schema(
            {
                "name": STR("Certificate name on the FortiGate (for signed: the CSR's name)"),
                "kind": ENUM("pem, pkcs12 or signed", ("pem", "pkcs12", "signed")),
                "cert_path": STR("Certificate file (PEM, or the .p12/.pfx for pkcs12)"),
                "key_path": STR("Private key file (pem only)"),
                "password": STR("Key or PKCS#12 password, if any"),
            },
            ["name", "kind", "cert_path"],
        ),
    },
    {
        "name": "import_ca_certificate",
        "description": (
            "Import a CA certificate (PEM file on this machine) so the FortiGate trusts it, e.g. an "
            "internal CA for LDAPS or a remote IPsec peer."
        ),
        "inputSchema": schema({"cert_path": STR("CA certificate file (PEM)")}, ["cert_path"]),
    },
]


def _read_file(path: str, what: str) -> bytes:
    p = Path(path).expanduser()
    if not p.is_file():
        raise ValueError(f"{what} {path} isn't a readable file")
    if p.stat().st_size > MAX_CERT_FILE:
        raise ValueError(f"{what} {path} is over 1 MB; that isn't a certificate")
    return p.read_bytes()


def _b64(path: str, what: str, expect: str | None = "-----BEGIN ") -> str:
    """Base64 of a certificate file. PEM files must contain a PEM header (expect), so a mistyped
    path can't send some other local file to the FortiGate."""
    data = _read_file(path, what)
    if expect and expect.encode() not in data:
        raise ValueError(
            f"{what} {path} doesn't look like a PEM {'private key' if 'KEY' in expect else 'file'}"
        )
    return base64.b64encode(data).decode()


def _generate_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + "!#%+-=@^_"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in pw)
            and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw)
            and any(not c.isalnum() for c in pw)
        ):
            return pw


def _policy_problems(pw: str, policy: dict[str, Any]) -> list[str]:
    if policy.get("status") != "enable":
        return []
    checks = (
        ("minimum-length", len(pw), "characters"),
        ("min-lower-case-letter", sum(c.islower() for c in pw), "lower-case letters"),
        ("min-upper-case-letter", sum(c.isupper() for c in pw), "upper-case letters"),
        ("min-number", sum(c.isdigit() for c in pw), "digits"),
        ("min-non-alphanumeric", sum(not c.isalnum() for c in pw), "symbols"),
    )
    return [
        f"at least {policy[k]} {label}"
        for k, have, label in checks
        if isinstance(policy.get(k), int) and have < policy[k]
    ]


def _trusthost(net: str) -> str:
    try:
        return subnet(str(ipaddress.ip_network(net, strict=False)))
    except ValueError:
        raise ValueError(f"trusted host {net!r} isn't an IPv4 network") from None


async def handle(name: str, args: dict[str, Any], client: FortiGateClient) -> Any:
    v = vdom_param(args)

    if name == "list_admins":
        fields = "name|accprofile|two-factor|vdom|comments|" + "|".join(
            f"trusthost{i}" for i in range(1, TRUSTHOSTS + 1)
        )
        resp = await client.get(ADMIN, {**v, "format": fields})
        rows = visible(resp)
        items = rows["results"] if isinstance(rows, dict) else rows

        def brief(a: dict[str, Any]) -> dict[str, Any]:
            hosts = [a.get(f"trusthost{i}") for i in range(1, TRUSTHOSTS + 1)]
            hosts = [h for h in hosts if h and h != "0.0.0.0 0.0.0.0"]
            return {
                "name": a.get("name"),
                "profile": a.get("accprofile"),
                "trusted_hosts": hosts or "any",
                "two_factor": a.get("two-factor"),
                "vdoms": [d.get("name") for d in a.get("vdom") or []],
                **({"comments": a["comments"]} if a.get("comments") else {}),
            }

        out = [brief(a) for a in items if isinstance(a, dict)] if isinstance(items, list) else items
        return {**rows, "results": out} if isinstance(rows, dict) else out

    elif name == "create_admin":
        hosts = [_trusthost(h) for h in args["trusted_hosts"]]
        if not hosts or len(hosts) > TRUSTHOSTS:
            raise ValueError(f"Give 1 to {TRUSTHOSTS} trusted hosts")
        if "0.0.0.0 0.0.0.0" in hosts and not args.get("allow_any_host"):
            raise ValueError(
                "0.0.0.0/0 lets the account log in from anywhere; set allow_any_host=true if you mean it"
            )
        profiles = {
            p.get("name") for p in results(await client.get(ACCPROFILE, {**v, "format": "name"})) or []
        }
        if args["profile"] == "super_admin":
            if args.get("confirm") is not True:
                raise ValueError(
                    "A super_admin account can do anything, including delete other admins; set confirm=true"
                )
        elif args["profile"] not in profiles:
            raise ValueError(
                f"No admin profile named {args['profile']!r}; choose from {', '.join(sorted(profiles))}"
            )
        two_factor = args.get("two_factor", "disable")
        if two_factor == "email" and not args.get("email"):
            raise ValueError("two_factor email needs email")
        if two_factor == "fortitoken" and not args.get("fortitoken"):
            raise ValueError("two_factor fortitoken needs the token's serial (list_fortitokens)")
        policy = results(await client.get("/api/v2/cmdb/system/password-policy", v))
        generated = not args.get("password")
        password = args.get("password") or _generate_password()
        problems = _policy_problems(password, policy if isinstance(policy, dict) else {})
        if problems:
            raise ValueError(f"The password policy needs {', '.join(problems)}")
        data: dict[str, Any] = {
            "name": args["name"],
            "accprofile": args["profile"],
            "password": password,
            "vdom": [{"name": v.get("vdom") or os.getenv("FORTIGATE_VDOM", "root")}],
            "two-factor": two_factor,
            "force-password-change": "enable" if generated else "disable",
        }
        for i, h in enumerate(hosts, 1):
            data[f"trusthost{i}"] = h
        if args.get("email"):
            data["email-to"] = args["email"]
        if args.get("fortitoken"):
            data["fortitoken"] = args["fortitoken"]
        if args.get("comments"):
            data["comments"] = args["comments"]
        out = {
            **write_result(await client.post(ADMIN, data, v)),
            "name": args["name"],
            "trusted_hosts": hosts,
        }
        if generated:
            out["initial_password"] = password
            out["note"] = "Generated password, shown once; it must be changed at first login."
        if two_factor == "disable":
            out["warning"] = "No two-factor authentication; audit_admin_access will flag this account"
        return out

    elif name == "delete_admin":
        if args.get("confirm") is not True:
            raise ValueError("Set confirm=true: the account and its sessions are removed")
        if args["name"] == os.getenv("FORTIGATE_USERNAME"):
            raise ValueError("That is the account this server logs in as")
        admins = results(await client.get(ADMIN, {**v, "format": "name|accprofile"}))
        admins = [a for a in admins if isinstance(a, dict)] if isinstance(admins, list) else []
        target = next((a for a in admins if a.get("name") == args["name"]), None)
        if target is None:
            raise ValueError(f"No admin named {args['name']!r} that this token can see")
        supers = [a for a in admins if a.get("accprofile") == "super_admin"]
        if target.get("accprofile") == "super_admin" and len(supers) <= 1:
            raise ValueError("That is the last super_admin this token can see; create another first")
        return write_result(await client.delete(f"{ADMIN}/{mkey(args['name'])}", v))

    elif name == "list_ssl_vpn_sessions":
        sessions = results(await client.get("/api/v2/monitor/vpn/ssl", v))
        return sessions

    elif name == "disconnect_ssl_vpn_session":
        body = {"type": args.get("type", "websession"), "index": args["index"]}
        return write_result(await client.post("/api/v2/monitor/vpn/ssl/delete", body, v))

    elif name == "list_automation_stitches":
        stitches = results(await client.get(STITCH, v))
        stats = results(await client.get("/api/v2/monitor/system/automation-stitch/stats", v))
        by_name = {s.get("name"): s for s in stats if isinstance(s, dict)} if isinstance(stats, list) else {}
        out = []
        for s in stitches if isinstance(stitches, list) else []:
            st = by_name.get(s.get("name"), {})
            out.append(
                {
                    "name": s.get("name"),
                    "status": s.get("status"),
                    "trigger": s.get("trigger"),
                    "actions": [a.get("action") for a in s.get("actions") or []],
                    "times_triggered": st.get("trigger_count"),
                    "last_triggered": st.get("last_trigger_time") or None,
                }
            )
        return out

    elif name == "test_automation_stitch":
        stitch = one(await client.get(f"{STITCH}/{mkey(args['name'])}", v))
        if not isinstance(stitch, dict) or not stitch.get("name"):
            raise ValueError(f"No automation stitch named {args['name']!r}")
        actions = [a.get("action") for a in stitch.get("actions") or []]
        if args.get("confirm") is not True:
            return {
                "stitch": args["name"],
                "trigger": stitch.get("trigger"),
                "actions_that_would_run": actions,
                "note": "Set confirm=true to run them.",
            }
        resp = await client.post("/api/v2/monitor/system/automation-stitch/test", {"mkey": args["name"]}, v)
        return {"stitch": args["name"], "ran": actions, **write_result(resp)}

    elif name == "get_ha_sync_status":
        members = results(await client.get("/api/v2/monitor/system/ha-checksums", v))
        members = [m for m in members if isinstance(m, dict)] if isinstance(members, list) else []
        if len(members) < 2:
            return {"ha": "standalone", "note": "No HA cluster: there is nothing to keep in sync."}
        keys = sorted({k for m in members for k in (m.get("checksum") or {})})
        differ = [k for k in keys if len({str((m.get("checksum") or {}).get(k)) for m in members}) > 1]
        return {
            "members": [
                {
                    "serial": m.get("serial_no"),
                    "primary": m.get("is_manage_master") or m.get("is_root_master"),
                }
                for m in members
            ],
            "in_sync": not differ,
            "out_of_sync": differ,
        }

    elif name == "generate_csr":
        body: dict[str, Any] = {
            "certname": args["name"],
            "subject": args["subject"],
            "keytype": args.get("key_type", "rsa"),
        }
        if body["keytype"] == "rsa":
            size = args.get("key_size", 2048)
            if size not in (2048, 4096):
                raise ValueError("key_size must be 2048 or 4096")
            body["keysize"] = size
        else:
            body["curvename"] = args.get("curve", "secp256r1")
        if args.get("alt_names"):
            sans = []
            for n in args["alt_names"]:
                try:
                    ipaddress.ip_address(n)
                    sans.append(f"IP:{n}")
                except ValueError:
                    sans.append(f"DNS:{n}")
            body["subject_alt_name"] = ", ".join(sans)
        for arg, key in (("org", "org"), ("country", "countrycode"), ("email", "email")):
            if args.get(arg):
                body[key] = args[arg]
        resp = await client.post("/api/v2/monitor/vpn-certificate/csr/generate", body, v)
        cert = one(await client.get(f"{LOCAL_CERT}/{mkey(args['name'])}", {**v, "format": "name|csr"}))
        csr = cert.get("csr") if isinstance(cert, dict) else None
        return {
            **write_result(resp),
            "name": args["name"],
            "csr": csr,
            "next": "Send the CSR to your CA, then import_certificate kind=signed with the signed certificate.",
        }

    elif name == "import_certificate":
        kind = args["kind"]
        body = {"certname": args["name"], "scope": "global"}
        if kind == "pem":
            if not args.get("key_path"):
                raise ValueError("kind pem needs key_path")
            body.update(
                type="regular",
                file_content=_b64(args["cert_path"], "cert_path"),
                key_file_content=_b64(args["key_path"], "key_path", "PRIVATE KEY-----"),
            )
        elif kind == "pkcs12":
            body.update(type="pkcs12", file_content=_b64(args["cert_path"], "cert_path", None))
        else:
            body.update(type="local", file_content=_b64(args["cert_path"], "cert_path"))
        if args.get("password"):
            body["password"] = args["password"]
        resp = await client.post("/api/v2/monitor/vpn-certificate/local/import", body, v)
        return {
            **write_result(resp),
            "name": args["name"],
            "kind": kind,
            "next": "use_admin_certificate to serve the GUI with it",
        }

    elif name == "import_ca_certificate":
        body = {
            "import_method": "file",
            "scope": "global",
            "file_content": _b64(args["cert_path"], "cert_path"),
        }
        return write_result(await client.post("/api/v2/monitor/vpn-certificate/ca/import", body, v))

    raise ValueError(f"Unknown tool: {name}")
