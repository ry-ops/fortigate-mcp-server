# Roadmap

The work list for fortigate-mcp-server.

**Status on 2026-12-06 (v2.0.0):** 180 tools in 23 toolsets, MCP resources and prompts, several
FortiGates per server, stdio and Streamable HTTP; 235 unit tests passing, `ruff check` and
`ruff format --check` clean. Every item of the 2026-12-05 review of v1.1.3 (92 tools, 130 tests)
has shipped except the three under **Next**; each one was checked against the code for this
release (see **Review items: verified**).

When an item ships, move it to **Done** with the PR number and release.

## How to read the API coverage

Every FortiOS endpoint can already be reached through the schema-driven tools (`search_api`,
`describe_config`, `get_config`, `set_config`, `get_monitor`) and the raw `fortigate_api`
tool. A dedicated tool for every endpoint would mean well over a thousand tools, which no MCP
client can hold in context. So the aim is:

- a **dedicated tool** wherever the generic path is unsafe, needs several calls, or hits a FortiOS
  trap the server can check up front (the pattern of `create_port_forward` and `add_dhcp_reservation`);
- the **generic tools** for everything else, with good `search_api` results;
- **toolsets** (`FORTIGATE_TOOLSETS`) so adding domains doesn't grow every session's tool list.

---

## Next

### Blocked or waiting on the owner

1. **Packet capture** (phase 5). Blocked on a FortiOS build where `monitor system/sniffer` works
   (it answers 404 on 7.6.7 evaluation).
2. **PyPI publishing** (the rest of engineering item 14), so `uvx fortigate-mcp-server` works
   without the git URL. Needs a PyPI project and trusted-publisher setup by the owner; the release
   workflow already builds the wheel and sdist.
3. **HA failover.** FortiOS 7.6 has no REST endpoint for it (`execute ha failover set` is CLI
   only); `get_ha_status` and `get_ha_sync_status` cover the read side.
4. **Verify on a licensed unit.** The licensed-only paths (FortiGuard services, IPS, Security
   Rating, HA) are tested against fixtures, not hardware. A read-only live run on a licensed
   FortiGate would let the README drop its "not yet verified" note.

### Candidate dedicated tools (phase 8)

From the **Gaps** column of the coverage table below. None is started; all are reachable today
through the generic tools.

| Area | Tool idea | Why a dedicated tool |
|---|---|---|
| Firewall policies | IPv6 fields (`srcaddr6`/`dstaddr6`) on `create_firewall_policy`/`update_firewall_policy` | addresses6 exist but a policy can't reference them without `set_config` |
| Firewall policies | unused-object and shadowed-policy analysis | needs every policy and object at once |
| Addresses | `addrgrp6` list/create/delete | pairs with `create_address6` |
| NAT | VIP groups, static NAT without port forwarding, central SNAT | VIP traps already handled for port forwards |
| Routing | policy route create/delete (`list_policy_routes` exists) | order matters; easy to blackhole traffic |
| Interfaces | loopback and aggregate interfaces; traffic history | evaluation interface limit applies |
| Users | local users (`user/local`) | passwords must never echo |
| DNS | update a DNS zone; system DNS resolvers (`system/dns`) | `set_dns_server` covers the DNS service only |
| IPsec | site-to-site and dial-up wizards that check both phases match | the most common VPN mistake |
| App control | create/clone a profile | built-in profiles are read-only |
| Logging | per-type log settings (`log/setting`), raw log download | |
| ISDB | look up an IP or name in the Internet Service DB | licensed units |
| IPS | sensor create/edit | licensed units |
| Security Rating | merge into `audit_hardening` | licensed units |
| SSL VPN | say in the audit whether 7.6.3's removal of tunnel mode applies | |

---

## Review items: verified

The 2026-12-05 review listed 11 bugs and 17 improvements. Each was checked in the code on
2026-12-06; all ship in v2.0.0. The full write-ups are in this file's git history and in
[CHANGELOG.md](CHANGELOG.md).

### Bugs

| # | Item | PR | Where it is now |
|---|---|---|---|
| 1 | `FORTIGATE_READ_ONLY` accepted only `true` | #5 | `client.py`: parsed with `env_flag`; an unknown value fails closed and stops startup |
| 2 | `delete_port_forward` could leave things half-changed; VIP groups missed | #5 | `tools/nat.py`: checks every policy first, restores on failure, refuses VIPs in a `vipgrp` |
| 3 | `backup_config` wrote anywhere, world-readable | #5 | `tools/system.py`: `FORTIGATE_BACKUP_DIR`, mode 600, `O_EXCL` unless `overwrite=true` |
| 4 | `add_app_control_rule` checked `position` after the POST | #9 | `tools/appctrl.py`: checked first, and an enum |
| 5 | `update_address` couldn't change type | #9 | `tools/firewall.py`: subnet sets `ipmask`; mixed or half ranges refused |
| 6 | `move_firewall_policy` tested by truthiness | #9 | `tools/firewall.py`: `is not None` |
| 7 | FortiView filters built by string interpolation | #9 | `tools/traffic.py`: JSON-encoded |
| 8 | `insecure-skip-tls-verify` was silent | #9 | `integrations/kube.py`: warns at startup |
| 9 | Schema caches never expired | #9 | `tools/config.py`: `SCHEMA_TTL` one hour |
| 10 | `fortigate_api` didn't mask secrets | #9 | `tools/raw.py`: `ENC ...` shown as `<set>` |
| 11 | Enumerations were free text | #8 | JSON-schema `enum`s throughout |

### Improvements

| # | Item | PR | Status |
|---|---|---|---|
| 1 | Tool annotations | #8 | Done (`registry.py`) |
| 2 | Hide write tools in read-only mode | #8 | Done |
| 3 | Toolsets (`FORTIGATE_TOOLSETS`) | #8 | Done |
| 4 | Structured output | #16 | Done |
| 5 | Resources | #16 | Done (`fortigate://status`, `audit/hardening`, `schema/index`, `config/running`) |
| 6 | Prompts | #16 | Done (`harden_fortigate`, `check_advisory`, `troubleshoot_flow`, `zero_to_firewall`) |
| 7 | Multiple FortiGates | #22 | Done (`FORTIGATE_DEVICES`, `device` argument, `list_devices`) |
| 8 | Streamable HTTP transport | #21 | Done (`http.py`, bearer token, loopback by default) |
| 9 | `ruff format` and CI check | #7 | Done |
| 10 | Test coverage | #10 | Done (130 → 235 tests; a test per bug fix) |
| 11 | GET retries | #10 | Done (`client.py`: 429, 503, connection errors; never writes) |
| 12 | Parallel Proxmox lookups | #9 | Done (`integrations/pve.py`: semaphore of 8) |
| 13 | Kubernetes list paging | #9 | Done (`integrations/kube.py`: `limit`/`continue`) |
| 14 | Release workflow | #10 | Done, except PyPI (see **Next**) |
| 15 | Live test suite | #10 | Done (`tests/live`, last passed on FortiOS 7.6.7) |
| 16 | ADR numbering | #10 | Done (`docs/adr/0001-architecture.md`) |
| 17 | Dependabot config | #6 | Done (`.github/dependabot.yml`, `uv` and GitHub Actions, grouped) |

---

## FortiOS 7.6 API coverage

Status: **Dedicated** = purpose-built tools; **Partial** = some dedicated tools, gaps listed;
**Generic** = reachable only through `get_config`/`set_config`/`get_monitor`/`fortigate_api`.

| Area | API | Status | Gaps worth a dedicated tool |
|---|---|---|---|
| System status, license, resources | monitor system/status, license/status, resource/usage | Dedicated | — |
| Interfaces | cmdb system/interface, monitor system/interface | Partial (update, status, VLANs, zones) | loopback, aggregate; interface traffic history |
| Admins and API users | cmdb system/admin, api-user, accprofile | Dedicated | — |
| Firewall policies | cmdb firewall/policy, monitor firewall/policy | Partial (lookup, counters) | IPv6 fields (`srcaddr6`/`dstaddr6`, merged into firewall/policy in 7.x); unused-object and shadowed-policy analysis |
| Addresses and services | firewall/address, addrgrp, service/custom, service/group | Partial (`address6`, services, schedules) | `addrgrp6` |
| Local-in policies | cmdb firewall/local-in-policy | Dedicated (CRUD with a lockout guard) | — |
| Sessions | monitor firewall/sessions | Dedicated | — |
| NAT | firewall/vip, vipgrp, ippool, central-snat-map | Partial (port forwards, update, IP pools) | static NAT without port forwarding, VIP groups |
| Internet Service DB | firewall/internet-service-* | Generic | lookup of an IP or name to its ISDB entry (licensed units) |
| Traffic shaping | firewall.shaper/*, firewall/shaping-policy | Dedicated | — |
| Routing (static) | router/static, monitor router/ipv4 | Dedicated (incl. IPv6, policy routes read, lookup) | policy route create/delete |
| Dynamic routing | router/bgp, ospf, rip, prefix-list, route-map; monitor router/bgp/*, ospf/* | Partial (neighbour status) | — (config through generic tools) |
| SD-WAN | system/sdwan; monitor virtual-wan/health-check, members, sla-log | Partial (members and SLA status) | — |
| IPsec VPN | vpn.ipsec/phase1-interface, phase2-interface; monitor vpn/ipsec | Partial (status, up/down) | site-to-site and dial-up wizards that check both phases match |
| SSL VPN | vpn.ssl/settings, monitor vpn/ssl | Partial (sessions, disconnect; audited) | Note: 7.6.3 removed SSL VPN tunnel mode on some models; the audit should say whether it applies |
| Users and authentication | user/local, group, ldap, radius, saml, fsso; monitor user/firewall, banned | Partial (firewall users, deauth, banned IPs) | local users |
| DNS | system/dns, dns-server, dns-database | Partial (record update) | update a zone; update system DNS |
| DHCP | system.dhcp/server, monitor system/dhcp | Dedicated | — |
| App control | application/list, name | Dedicated | create/clone a profile |
| Other security profiles | ips/sensor, antivirus/profile, webfilter/*, dnsfilter/*, file-filter, dlp, emailfilter, waf | Partial (list, audit, URL and DNS lists) | IPS sensor create/edit (licensed) |
| Threat feeds | system/external-resource | Dedicated | — |
| Certificates | vpn.certificate/*, monitor system/available-certificates | Dedicated | — |
| Logging | cmdb log.*; /api/v2/log/* | Dedicated | log settings per type (`log/setting` severity, local-out); raw log download |
| HA | system/ha; monitor system/ha-* | Partial (status, sync check) | failover (CLI only in 7.6) |
| FortiGuard and firmware | monitor system/fortiguard/*, firmware | Dedicated | — |
| Config lifecycle | monitor system/config/backup, restore, config-revision | Dedicated (shutdown left to the generic tools) | — |
| Automation | system/automation-stitch, -trigger, -action | Dedicated | — |
| SNMP, NTP, email, alerts | system.snmp/*, system/ntp, email-server, alertemail | Generic (NTP audited) | — (generic tools are enough) |
| VDOMs | system/vdom, system/settings | Partial (`list_vdoms`, a `vdom` argument on every tool) | — |
| Security Fabric | system/csf, monitor system/csf | Generic | — |
| Security Rating | /api/v2/service/security-rating | Partial (run, results) | merge it with `audit_hardening` (licensed) |
| Packet capture and sniffer | /api/v2/service/sniffer, firewall/sniffer | None | start/stop a capture and download the pcap, with a size limit. `monitor system/sniffer` answers 404 on 7.6.7 (evaluation); needs a unit where it works |
| Managed FortiSwitch / FortiAP / FortiExtender | switch-controller/*, wireless-controller/*, extender-controller/* | Generic | out of scope for the lab target; generic tools only |
| ZTNA / proxy policies | firewall/access-proxy, proxy-policy, ztna/* | Generic | — |

### Coverage phases

- **Phase 1 (daily operations):** `policy_lookup`, `route_lookup`, `clear_sessions`,
  `reset_policy_stats`, `update_static_route`, `update_service`/`get_service`,
  `update_port_forward`, `update_dns_record`, `list_vdoms`. Shipped.
- **Phase 2 (access and identity):** local-in policy CRUD with a lockout guard, API users and key
  rotation, authenticated users and banned IPs. Shipped.
- **Phase 3 (connectivity):** IPsec tunnel status and control, SD-WAN status, BGP/OSPF neighbour
  status, IPv6 addresses and routes, policy routes (read). Shipped; IPv6 policy fields are in phase 8.
- **Phase 4 (protection on any license):** external threat feeds, web filter URL lists and DNS
  filter domain lists, ACME admin certificate. Shipped.
- **Phase 5 (lifecycle):** config revisions and diff, restore, reboot, firmware upgrade (all with
  `confirm` and a backup first), Security Rating. Shipped except packet capture (blocked).
- **Phase 6 (infrastructure):** VLANs, zones, DHCP servers and lease revocation, IP pools,
  schedules, traffic shapers and shaping policies. Shipped.
- **Phase 7 (administration):** admins (create, delete, guarded), SSL VPN sessions, automation
  stitches, HA sync check, CSR and certificate import. Shipped.
- **Phase 8 (candidates):** see **Next**.

---

## Done

Released in **v2.0.0** (2026-12-06).

| PR | What |
|---|---|
| #4 | Schema tools work with a read-only API profile (403 on the root index); audits report hidden entries |
| #5 | Bugs 1-3: read-only switch fails closed; `delete_port_forward` all-or-nothing with VIP-group check; `backup_config` locked to `FORTIGATE_BACKUP_DIR`, mode 600, no overwrite |
| #6 | Engineering 17: Dependabot; dependency upgrades |
| #7 | Engineering 9: `ruff format` and its CI check |
| #8 | Improvements 1-3: annotations, write tools hidden in read-only mode, `FORTIGATE_TOOLSETS`; bug 11 (enums) |
| #9 | Bugs 4-10; engineering 12-13 (parallel Proxmox lookups, Kubernetes paging) |
| #10 | Engineering 10, 11, 14-16: tests, GET retries, release workflow (no PyPI yet), live suite, ADR 0001 |
| #11 | Coverage phase 1: daily operations |
| #12 | Coverage phase 2: access and identity, local-in lockout guard |
| #13 | Coverage phase 3: connectivity (IPsec, SD-WAN, neighbours, IPv6) |
| #14 | Coverage phase 4: threat feeds, URL and DNS lists, ACME |
| #15 | Coverage phase 5: revisions, diff, restore, reboot, firmware, Security Rating (no packet capture) |
| #16 | Improvements 4-6: structured output, resources, prompts; lookups visible in read-only mode |
| #17 | Roadmap: shipped items moved to Done |
| #18 | Coverage phase 6: VLANs, zones, DHCP servers, IP pools, schedules, traffic shaping |
| #19 | GitHub Actions updates (Dependabot), applied to the release workflow too |
| #20 | Coverage phase 7: admins, SSL VPN sessions, automation stitches, HA sync, CSR and certificate import |
| #21 | Improvement 8: Streamable HTTP transport with a bearer token, loopback by default |
| #22 | Improvement 7: several FortiGates (`FORTIGATE_DEVICES`, a `device` argument on every tool, per-device read-only) |
