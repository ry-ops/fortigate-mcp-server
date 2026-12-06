# Roadmap

The work list for fortigate-mcp-server. Items come from a full review on 2026-12-05 of v1.1.3
(92 tools, 130 tests passing, 83% line coverage, `ruff check` clean) and from a comparison of the
tools against the FortiOS 7.6 REST API (`/api/v2/cmdb`, `/api/v2/monitor`, `/api/v2/log`,
`/api/v2/service`).

When an item ships, move it to **Done** with the PR number and release.

## How to read the API coverage

Every FortiOS endpoint can already be reached through the schema-driven tools (`search_api`,
`describe_config`, `get_config`, `set_config`, `get_monitor`) and the raw `fortigate_api`
tool. A dedicated tool for every endpoint would mean well over a thousand tools, which no MCP
client can hold in context. So the aim is:

- a **dedicated tool** wherever the generic path is unsafe, needs several calls, or hits a FortiOS
  trap the server can check up front (the pattern of `create_port_forward` and `add_dhcp_reservation`);
- the **generic tools** for everything else, with good `search_api` results;
- **toolsets** (see Improvements) so adding domains doesn't grow every session's tool list.

---

## Next

Everything in the 2026-12-05 review except the items below has shipped (see **Done**).

1. **Multiple FortiGates** (improvement 7). Needs a design: a `device` argument on every tool,
   per-device read-only switches and caches, and how the audits report across devices.
2. **Streamable HTTP transport** (improvement 8). Needs authentication in front of it before it is
   safe to run beside a firewall; stdio stays the default.
3. **Packet capture** (phase 5). Blocked on a FortiOS build where `monitor system/sniffer` works.
4. **PyPI publishing** (part of improvement 14), so `uvx fortigate-mcp-server` works without the
   git URL. Needs a PyPI project and trusted-publisher setup by the owner.
5. **Remaining coverage gaps** in the table below (zones and VLANs, admins, schedules, IP pools,
   shapers, DHCP server create, HA failover, automation stitches, SSL VPN sessions, certificate
   import and CSR).

---

## Bugs

### Important

1. **`FORTIGATE_READ_ONLY` accepts only `true`.** `fortigate_mcp/client.py:55` compares
   against `"true"`, so `FORTIGATE_READ_ONLY=1`, `yes` or `on` all leave **writes enabled**,
   with no warning. `*_VERIFY_SSL` already accepts all those forms. Parse it with the same
   true/false set, refuse to start on an unknown value, and print the mode at startup (it already
   prints "(read-only)" only when the mode is on).
2. **`delete_port_forward` can leave things half-changed.** `fortigate_mcp/tools/nat.py:200-209`
   checks "would this policy be left with no destination?" inside the loop, after it has already
   rewritten the earlier policies. If the second policy fails that check (or any PUT fails), the VIP
   is detached from some policies and still exists. Check every policy before the first write, and
   restore the policies already changed when a later step fails, as `create_port_forward` does.
   `_policies_using` also misses policies that reach the VIP through a VIP group (`firewall/vipgrp`).
3. **`backup_config` writes anywhere, world-readable, even in read-only mode.**
   `fortigate_mcp/tools/system.py:486-487` writes to any `output_path` the model passes,
   overwrites existing files, and uses the default umask (usually 0644). The file holds admin
   password hashes and encrypted keys, and the tool is allowed in read-only mode. Write with mode
   0600, refuse to overwrite unless asked, and keep backups under a configured directory
   (`FORTIGATE_BACKUP_DIR`, default the current directory) instead of taking arbitrary paths.

### Minor

4. **`add_app_control_rule` checks `position` after it has created the rule**
   (`fortigate_mcp/tools/appctrl.py:176-180`). An invalid position leaves a new rule at the bottom
   and returns an error. Check it before the POST, or make `position` an enum in the schema.
5. **`update_address` can't change an address's type.** `_address_body`
   (`fortigate_mcp/tools/firewall.py:261-269`) sets `type` for ranges and FQDNs but never back to
   `ipmask` when `subnet` is given, so turning a range into a subnet sends an inconsistent body.
   `start_ip` without `end_ip` sends `end-ip: null`.
6. **`move_firewall_policy` tests `before`/`after` by truthiness**
   (`fortigate_mcp/tools/firewall.py:331`). Use `is not None`.
7. **FortiView filters are built by string interpolation** (`fortigate_mcp/tools/traffic.py:55`):
   a value with a quote breaks the filter. Build it with `json.dumps`.
8. **`insecure-skip-tls-verify` in the kubeconfig turns TLS checks off silently**
   (`fortigate_mcp/integrations/kube.py:58`). FortiGate and Proxmox print a warning in the same
   case; the Kubernetes client should too.
9. **The schema caches never expire** (`_cmdb_index`, `_monitor_index`, `_schema` in
   `fortigate_mcp/tools/config.py`). After a firmware upgrade in a long session they describe the
   old firmware. Key them on the firmware build from `system/status`, or add a TTL.
10. **`fortigate_api` doesn't mask secrets the way `get_config` does** (`fortigate_mcp/tools/raw.py`).
    A GET through it returns `ENC ...` values that `get_config` shows as `<set>`. Apply the
    same masking to cmdb GETs.
11. **Enumerations are free-text strings.** `action`, `mode`, `report_by`, `sort_by`,
    `position`, `log_type`, `source` and others are `"type": "string"` and checked by hand in
    each handler. Make them JSON-schema `enum`s so clients see the choices and `jsonschema`
    rejects bad values before any request.

---

## Improvements

### MCP protocol

1. **Tool annotations.** No tool sets `readOnlyHint`, `destructiveHint`, `idempotentHint` or
   `openWorldHint`. Clients use them to decide what to auto-approve. Every list/get/audit tool is
   read-only; every delete is destructive.
2. **Hide write tools in read-only mode.** With `FORTIGATE_READ_ONLY=true` all 92 tools are still
   listed and the write ones fail when called. Listing only the tools that can work saves context
   and avoids failed calls. `backup_config` stays.
3. **Toolsets.** `FORTIGATE_TOOLSETS=firewall,nat,logs,...` to load only some modules. This is what
   lets the coverage phases below add tools without growing every session.
4. **Structured output.** Return `structuredContent` with an `outputSchema` for the main read
   tools (policies, sessions, audits) instead of only JSON text.
5. **Resources.** Expose the config backup, the cmdb/monitor schema index and the hardening audit as
   MCP resources, so clients can attach them without a tool call.
6. **Prompts.** Ship the workflows the README describes as MCP prompts: "harden this FortiGate",
   "check against this PSIRT advisory" (`docs/threat-hunting.md`), "zero to firewall".
7. **Multiple FortiGates.** One server per FortiGate today. A `FORTIGATE_DEVICES` config (name →
   host/token/vdom) plus a `device` argument would cover HA pairs and lab-plus-production.
8. **Streamable HTTP transport** as an option beside stdio, for running the server next to the
   firewall instead of on the laptop.

### Engineering

9. **Formatting.** `ruff format --check` reports 35 of 48 files unformatted. Format once in its own
   PR and add `ruff format --check` to CI.
10. **Test coverage.** Lowest: `dns_dhcp.py` 60%, `kube.py` 63%, `appctrl.py` 64%, `pve.py`
    (integration) 65%, `server.py` 66%, `firewall.py` 70%. Bugs 2, 4 and 5 sit in untested paths.
    Add tests for each bug fix, and a server-level test that every tool's schema validates.
11. **Retries.** The client doesn't retry on connection errors, 429 or 503 (FortiOS returns 503
    while busy, for example during a FortiGuard update). Add a small retry with backoff for GETs only.
12. **Parallel Proxmox lookups.** `ProxmoxLookup.by_mac` reads every VM's config one at a time.
    Use `asyncio.gather` with a small semaphore.
13. **Kubernetes list paging.** `nodes`, `load_balancers` and `ingress_hosts` read one page; use
    `limit`/`continue` for large clusters.
14. **Release workflow.** Releases and tags are made by hand, and the README pins `@v1.1.3`. Add a
    tag-triggered release workflow and a check that the README pin matches `pyproject.toml`.
    Consider publishing to PyPI so `uvx fortigate-mcp-server` works without the git URL.
15. **Live test suite.** "Every tool was run against FortiOS 7.6.7" is a manual claim. Add an
    opt-in `pytest -m live` suite (read-only by default) that runs against a FortiGate-VM from the
    environment, and record the firmware it last passed on.
16. **ADR numbering.** `docs/adr/` has only 0002. Add 0001 (the original architecture: the module
    registry, read-only guard, schema-driven tools) or note why it is missing.
17. **Dependabot config.** Dependency PRs arrive (#2) but there is no `.github/dependabot.yml`.
    Add one for `uv` and `github-actions` with grouping, so the setup is in the repo.

---

## FortiOS 7.6 API coverage

Status: **Dedicated** = purpose-built tools; **Partial** = some dedicated tools, gaps listed;
**Generic** = reachable only through `get_config`/`set_config`/`get_monitor`/`fortigate_api`.

| Area | API | Status | Gaps worth a dedicated tool |
|---|---|---|---|
| System status, license, resources | monitor system/status, license/status, resource/usage | Dedicated | — |
| Interfaces | cmdb system/interface, monitor system/interface | Partial | create/delete VLAN, loopback, aggregate; zones (`system/zone`); interface traffic history |
| Admins and API users | cmdb system/admin, api-user, accprofile | Partial (audit, MFA, API users, key rotation, profiles) | create/delete admin |
| Firewall policies | cmdb firewall/policy, monitor firewall/policy | Partial (lookup, counters) | IPv6 fields (`srcaddr6`/`dstaddr6`, merged into firewall/policy in 7.x); unused-object and shadowed-policy analysis |
| Addresses and services | firewall/address, addrgrp, service/custom, service/group | Partial (`address6`, services) | `addrgrp6`; schedules (`firewall.schedule/*`) |
| Local-in policies | cmdb firewall/local-in-policy | Dedicated (CRUD with a lockout guard) | — |
| Sessions | monitor firewall/sessions | Dedicated | — |
| NAT | firewall/vip, vipgrp, ippool, central-snat-map | Partial (port forwards, update) | static NAT without port forwarding, VIP groups, IP pools (SNAT) |
| Internet Service DB | firewall/internet-service-* | Generic | lookup of an IP or name to its ISDB entry (licensed units) |
| Traffic shaping | firewall.shaper/*, firewall/shaping-policy | Generic | shapers and shaping policies |
| Routing (static) | router/static, monitor router/ipv4 | Dedicated (incl. IPv6, policy routes read, lookup) | policy route create/delete |
| Dynamic routing | router/bgp, ospf, rip, prefix-list, route-map; monitor router/bgp/*, ospf/* | Partial (neighbour status) | — (config through generic tools) |
| SD-WAN | system/sdwan; monitor virtual-wan/health-check, members, sla-log | Partial (status) | — |
| IPsec VPN | vpn.ipsec/phase1-interface, phase2-interface; monitor vpn/ipsec | Partial (status, up/down) | site-to-site and dial-up wizards that check both phases match |
| SSL VPN | vpn.ssl/settings, monitor vpn/ssl | Generic (audited) | session list and disconnect. Note: 7.6.3 removed SSL VPN tunnel mode on some models; the audit should say whether it applies |
| Users and authentication | user/local, group, ldap, radius, saml, fsso; monitor user/firewall, banned | Partial (firewall users, deauth, banned IPs) | local users |
| DNS | system/dns, dns-server, dns-database | Partial (record update) | update a zone; update system DNS |
| DHCP | system.dhcp/server, monitor system/dhcp | Partial | create/delete a DHCP server, IP ranges, revoke a lease (`monitor system/dhcp/revoke`) |
| App control | application/list, name | Dedicated | create/clone a profile |
| Other security profiles | ips/sensor, antivirus/profile, webfilter/*, dnsfilter/*, file-filter, dlp, emailfilter, waf | Partial (list, audit, URL and DNS lists) | IPS sensor create/edit (licensed) |
| Threat feeds | system/external-resource | Dedicated | — |
| Certificates | vpn.certificate/*, monitor system/available-certificates | Partial (list, download, ACME, admin cert) | import a cert and key; CSR |
| Logging | cmdb log.*; /api/v2/log/* | Dedicated | log settings per type (`log/setting` severity, local-out); raw log download |
| HA | system/ha; monitor system/ha-* | Partial (status) | failover (`monitor system/ha-failover`), config sync checks |
| FortiGuard and firmware | monitor system/fortiguard/*, firmware | Dedicated | — |
| Config lifecycle | monitor system/config/backup, restore, config-revision | Dedicated (shutdown left to the generic tools) | — |
| Automation | system/automation-stitch, -trigger, -action | Generic | list and test stitches |
| SNMP, NTP, email, alerts | system.snmp/*, system/ntp, email-server, alertemail | Generic (NTP audited) | — (generic tools are enough) |
| VDOMs | system/vdom, system/settings | Partial (`list_vdoms`) | — the `vdom` argument exists on every tool but nothing lists them |
| Security Fabric | system/csf, monitor system/csf | Generic | — |
| Security Rating | /api/v2/service/security-rating | Partial (run, results) | merge it with `audit_hardening` (licensed) |
| Packet capture and sniffer | /api/v2/service/sniffer, firewall/sniffer | None | start/stop a capture and download the pcap, with a size limit. `monitor system/sniffer` answers 404 on 7.6.7 (evaluation); needs a unit where it works |
| Managed FortiSwitch / FortiAP / FortiExtender | switch-controller/*, wireless-controller/*, extender-controller/* | Generic | out of scope for the lab target; generic tools only |
| ZTNA / proxy policies | firewall/access-proxy, proxy-policy, ztna/* | Generic | — |

### Coverage phases

- **Phase 1 (daily operations):** `policy_lookup`, `clear_sessions`, `reset_policy_stats`,
  `update_static_route`, `update_service`/`get_service`, `update_port_forward`,
  `update_dns_record`, `list_vdoms`.
- **Phase 2 (access and identity):** local-in policy CRUD with a lockout guard, admin and API-user
  management (key rotation), authenticated users and banned IPs.
- **Phase 3 (connectivity):** IPsec tunnel status and control, SD-WAN status, BGP/OSPF neighbor
  status, IPv6 addresses, policies and routes.
- **Phase 4 (protection on any license):** external threat feeds, web filter URL lists and DNS
  filter domain lists, ACME admin certificate.
- **Phase 5 (lifecycle):** config revisions and diff, restore, reboot, firmware upgrade (all with
  `confirm` and a backup first), packet capture, Security Rating.

---

## Done

All in the next release (after v1.1.3). PRs are stacked; merge in order.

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
