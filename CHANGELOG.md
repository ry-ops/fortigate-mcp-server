# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- A project site on GitHub Pages (https://ry-ops.github.io/fortigate-mcp-server/), generated from
  the README and the tool registry by `site/build.py` and deployed by `.github/workflows/pages.yml`.

## [2.0.0] - 2026-12-06

The largest release so far: 92 tools in 1.1.3, 180 now, in 23 toolsets, plus MCP resources and
prompts, several FortiGates from one server and a Streamable HTTP transport. It is a major version
because a few changes can break an existing setup; check the list below before you upgrade.

### Upgrading from 1.1.3
- `backup_config` takes `filename` (inside `FORTIGATE_BACKUP_DIR`) instead of `output_path`, and
  won't overwrite a file unless `overwrite=true`.
- `FORTIGATE_READ_ONLY` must be a recognised true/false value (`true`/`false`, `1`/`0`,
  `yes`/`no`, `on`/`off`). Anything else now stops the server at startup.
- In read-only mode, tools that can only write are no longer listed, so a client that called them
  to get the "read-only" error won't find them.
- An unknown name in `FORTIGATE_TOOLSETS` stops the server at startup.
- Arguments with a fixed set of values are JSON-schema enums; a value outside the set is refused
  before any request instead of being passed to FortiOS.

### Security
- `FORTIGATE_READ_ONLY` only recognised the exact value `true`: `1`, `yes` or `on` left
  writes **enabled** without a warning. It now accepts the same forms as `*_VERIFY_SSL`, and
  any other value stops the server at startup. The startup line always states the mode.
- `backup_config` wrote to any path the model passed, overwrote existing files and left
  the backup (admin password hashes, encrypted keys) world-readable. It now writes only inside
  `FORTIGATE_BACKUP_DIR` (default: the working directory), creates the file with mode 600 and
  refuses to overwrite one unless `overwrite=true`. **Breaking:** `output_path` is replaced
  by `filename`.

### Added
- MCP tool annotations on every tool: `readOnlyHint` on every list, get, search and audit tool,
  `destructiveHint` on updates and deletes, `idempotentHint` and `openWorldHint` (FortiCloud,
  FortiGuard, Kubernetes, Proxmox). Clients use them to decide what to auto-approve.
- In read-only mode, tools that can only write are no longer listed (33 of the 88 FortiGate tools), so they don't
  fill the client's context or fail when called. Tools that read, write a local file or dry-run
  by default stay.
- `FORTIGATE_TOOLSETS` offers only some modules, e.g. `firewall,nat,logs`. An unknown name
  stops the server at startup.
- Arguments with a fixed set of values (`action`, `mode`, `report_by`, `sort_by`,
  `position`, `log_type`, `source`, `protocol`, `method` and others) are JSON-schema enums,
  so clients see the choices and bad values are refused before any request.
- GET requests are retried (three times, with backoff) on connection errors, 429 and 503, which
  FortiOS returns while busy. Writes are never retried.
- An opt-in live test suite (`FORTIGATE_LIVE=1 uv run pytest -m live`) runs every read tool
  against a real FortiGate in read-only mode. Last passed on FortiOS 7.6.7.
- A tag-triggered release workflow checks that the tag, `pyproject.toml`, the README pin and the
  changelog agree, runs the tests, builds, and publishes the GitHub release with the changelog
  section as notes.
- ADR-0001 records the original architecture.
- Daily-operations tools (coverage phase 1), in a new `operations` toolset unless noted:
  - `policy_lookup`: which policy a flow matches, from FortiOS's own lookup; says when the
    implicit deny drops it.
  - `route_lookup`: which route reaches a destination.
  - `clear_sessions`: close sessions by source, destination, ports, protocol or policy;
    clearing all needs `confirm=true`.
  - `reset_policy_stats`: reset one policy's counters, or all.
  - `list_vdoms`.
  - `update_static_route` (network), `get_service` and `update_service` (firewall),
    `update_port_forward` (nat; refuses an `extintf` the VIP's policies don't take traffic
    from) and `update_dns_record` (dns_dhcp; edits in place instead of delete and re-add).
- The README tool catalog is built from the server's toolset registry, so a new toolset can't be
  left out of it.
- Access and identity tools (coverage phase 2), in a new `identity` toolset:
  - `list_local_in_policies`, `create_local_in_policy`, `update_local_in_policy`,
    `delete_local_in_policy`. Create and update dry-run by default and refuse a deny rule that
    could block admin access: one on the interface this server reaches the FortiGate through
    (or `any`) that denies admin services from every address, or from `management_ip` when
    given (checked against subnet and range address objects). `allow_lockout=true` overrides.
  - `list_api_users` and `list_admin_profiles`, which say how many entries the token's profile
    can't see; `rotate_api_key` (needs `confirm=true`; the new key is shown once).
  - `list_firewall_users` and `deauth_firewall_users`; `list_banned_ips`, `ban_ips` and `unban_ips`.
- Connectivity tools (coverage phase 3), in a new `connectivity` toolset: `get_ipsec_status`
  (flags phase 2 selectors that are down), `ipsec_tunnel_action` (up, down, reset counters),
  `get_sdwan_status` (members and SLA health checks, with findings), `get_routing_neighbors`
  (BGP and OSPF, flags peers that aren't Established/Full), IPv6 routes and addresses
  (`get_routing_table6`, `list_static_routes6`, `create_static_route6`, `delete_static_route6`,
  `list_addresses6`, `create_address6`, `delete_address6`) and `list_policy_routes`.
- Protection tools that work on any license (coverage phase 4), in a new `protection` toolset:
  - Threat feeds: `list_threat_feeds`, `create_threat_feed`, `refresh_threat_feed`,
    `get_threat_feed_entries`, `delete_threat_feed`.
  - Web filter URL lists and DNS filter domain lists: `list_url_filters`,
    `add_url_filter_entries`, `remove_url_filter_entries`, `list_dns_filters`,
    `add_dns_filter_entries`, `remove_dns_filter_entries`. Adding creates the list if needed and
    skips entries already present.
  - Let's Encrypt admin certificate: `request_acme_certificate` (dry-run by default; lists the
    DNS and port 80 requirements and warns on the evaluation license), `get_acme_status` and
    `use_admin_certificate` (needs `confirm=true`).
- Lifecycle tools (coverage phase 5), in a new `lifecycle` toolset: `list_config_revisions`,
  `save_config_revision`, `diff_config_revisions` (unified diff against another revision or the
  running config, secrets masked), `restore_config_revision` and `reboot_fortigate` (both need
  `confirm=true` and save a local backup first), `upgrade_firmware` (dry-run by default; checks
  the image is newer and on the upgrade path, backs up, needs FortiGuard and `confirm=true`),
  `run_security_rating` and `get_security_rating`.
- MCP resources (`fortigate://status`, `fortigate://audit/hardening`, `fortigate://schema/index`,
  `fortigate://config/running` with secrets masked) and prompts (`harden_fortigate`,
  `check_advisory`, `troubleshoot_flow`, `zero_to_firewall`).
- Structured tool output: every result is also returned as `structuredContent`, and the audits,
  `policy_lookup` and `get_system_status` declare an `outputSchema`.
- Infrastructure tools (coverage phase 6), in a new `infrastructure` toolset: `create_vlan` and
  `delete_vlan` (evaluation interface limit checked), zones (`list_zones`, `create_zone`,
  `update_zone`, `delete_zone`; names the policies that keep an interface out of a zone),
  `create_dhcp_server` (range checked against the interface subnet), `delete_dhcp_server`,
  `revoke_dhcp_leases`, IP pools, schedules, traffic shapers and shaping policies.
- Administration tools (coverage phase 7), in a new `admin` toolset:
  - `list_admins`, `create_admin` (trusted hosts required, password policy checked, generated
    password forced to change, super_admin needs `confirm`), `delete_admin` (refuses the server's
    own account and the last super_admin).
  - `list_ssl_vpn_sessions`, `disconnect_ssl_vpn_session`.
  - `list_automation_stitches` (with trigger counts), `test_automation_stitch` (previews the
    actions; runs them with `confirm`).
  - `get_ha_sync_status`: compares cluster members' configuration checksums.
  - `generate_csr`, `import_certificate` (PEM pair, PKCS#12 or a signed CSR, read from local
    files that must look like certificates; contents never echoed), `import_ca_certificate`.
- Streamable HTTP transport (`FORTIGATE_MCP_TRANSPORT=http`) beside stdio. Every request needs the
  bearer token in `FORTIGATE_MCP_HTTP_TOKEN` (32+ characters, compared in constant time). It
  listens on loopback by default and refuses a non-loopback address over plain HTTP unless TLS is
  configured or `FORTIGATE_MCP_ALLOW_PLAINTEXT=true` says a TLS proxy is in front.
- Several FortiGates from one server: `FORTIGATE_DEVICES` names a YAML/JSON file of devices
  (host, token or session credentials from environment variables, VDOM, TLS verification,
  read-only). Every tool then takes an optional `device` argument, and `list_devices` shows them
  (`check=true` contacts each). Each device has its own read-only switch under the global
  `FORTIGATE_READ_ONLY` floor; inline secrets need a `chmod 600` file. Without the variable nothing
  changes.

### Changed
- Dependencies refreshed (`httpx` 0.29, `cryptography` 51, `pydantic` 2.14, `ruff` 0.17 and
  others in `uv.lock`). Python 3.14 is supported and tested in CI.
- Dependabot configuration is in the repository (`.github/dependabot.yml`): weekly, grouped
  updates for `uv` and GitHub Actions.
- Proxmox lookups read VM configs in parallel (up to 8 at a time) instead of one by one.
- Kubernetes lists (nodes, services, ingresses, IngressRoutes) follow `limit`/`continue` paging.
- ROADMAP.md: shipped items moved to **Done**, the API coverage table updated, and what is left
  listed under **Next**.
- README facelift: a "See it work" section with new animated graphics built from a real run (the
  hardening audit, a route and policy trace, the guard rails, several FortiGates, the toolsets), an
  at-a-glance table, setup for Cursor, VS Code and Windsurf, and an FAQ. `scripts/build_readme_svgs.py`
  generates the graphics, and CI checks that they match the code. Added `llms.txt`, `CITATION.cff`,
  a social preview card (`docs/social-preview.png`) and fuller package metadata. The architecture
  graphic's per-toolset counts were stale and are fixed.

### Fixed
- `search_api`, `describe_config`, `get_config`, `set_config` and `get_monitor` failed with
  HTTP 403 for a REST API admin with a read-only profile, as the README suggests. FortiOS 7.6.7
  refuses such a profile the root schema listing (`/api/v2/cmdb/?action=schema`) but serves each
  endpoint's own schema. The tools now fall back to that, and `search_api` explains why it
  can't search instead of returning a bare 403.
- `audit_admin_access` reported nothing about administrators and API users that the token's
  profile can't see. FortiOS counts super_admin accounts in `matched_count` but leaves them out
  of the results for other profiles, so the audit looked clean. It now warns how many entries
  were hidden and not audited.
- `delete_port_forward` could leave things half-done: it checked "would this policy be left
  with no destination?" only after it had already changed earlier policies, and a failed step
  left the VIP detached from some policies but not deleted. It now checks every policy first
  and restores the policies it changed when a later step fails. It also refuses a VIP that is a
  member of a VIP group, naming the group, instead of failing at the DELETE.
- `add_app_control_rule` checked `position` after creating the rule, so a bad value left a new
  rule at the bottom. It is checked first.
- `update_address` can change an address's type (range to subnet and back); a subnet now sets
  `type: ipmask`. Giving two kinds at once, or a new range without both ends, is refused.
- `move_firewall_policy` tests `before`/`after` by presence, not truthiness.
- FortiView filters (`get_top_traffic`) are JSON-encoded, so a value with a quote can't break them.
- A kubeconfig with `insecure-skip-tls-verify` now prints a warning at startup, as
  `FORTIGATE_VERIFY_SSL=false` does.
- Cached FortiOS schemas expire after an hour, so a firmware upgrade during a long session is noticed.
- `fortigate_api` shows encrypted secrets (`ENC ...`) as `<set>`, as `get_config` does, and keeps
  a query string written into `path` (it was silently dropped). A full URL in `path` is refused.
- `policy_lookup` and `route_lookup` were hidden in read-only mode because the registry took them
  for writes. The live suite now checks that every tool it has arguments for really runs.

## [1.1.3] - 2026-10-11

The first 1.x release. Versions 1.0.0 to 1.1.2 were never published.

### Added
- `get_system_status` returns `uptime`, `uptime_seconds` and `last_reboot`. Its description
  promised uptime, but FortiOS's `system/status` doesn't include it; it now comes from the
  same `web-ui/state` reboot time the GUI uses.

### Fixed
- Three entries in the README tool catalog (`create_service_group`, `list_app_categories`,
  `k8s_cluster_overview`) were cut off at "e.g.". The catalog generator no longer treats
  "e.g." or "i.e." as the end of a sentence.

### Changed
- README: the pitch now covers the hardening audits, schema-driven access to every FortiOS
  setting, licensed-unit support, TLS verification and argument validation.
- Development dependencies moved from the deprecated `tool.uv.dev-dependencies` to
  `[dependency-groups]`. Package metadata lists the supported Python versions and a stable
  status.
- Test files named after development rounds were renamed by topic
  (`test_limits_nat_appctrl.py`, `test_logs_certs_audits.py`).

## [0.13.0] - 2026-10-11

### Changed
- Built on MCP Python SDK 2.x (`mcp>=2.3.0,<3`; was `<2`). Handlers are registered in the
  `Server` constructor, which replaces the 1.x decorators. Nothing changes for MCP clients.
- Tool arguments are still checked against each tool's input schema before anything reaches
  the FortiGate. SDK 2.x no longer does this, so the server does it with `jsonschema`, now a
  direct dependency.
- Failed tool calls now set `isError` on the result, so clients can tell an error from data.

## [0.12.0] - 2026-10-11

### Security
- TLS certificates are now verified by default. `FORTIGATE_VERIFY_SSL` and
  `PROXMOX_VERIFY_SSL` default to `true` (they were `false`) and also accept the path to a CA
  bundle. Setting either to `false` prints a warning at startup.

  **Breaking:** a FortiGate or Proxmox host with a self-signed or factory certificate now fails
  to connect. Set the CA bundle path, or `FORTIGATE_VERIFY_SSL=false` in a lab.

## [0.11.0] - 2026-10-11

### Changed
- `audit_hardening` is now a single audit for free and licensed units. It also includes:
  - the FortiGuard checks (failing servers, no connection, stale signatures on licensed
    services, disabled update schedule)
  - policy protection (WAN-facing traffic without IPS, ignored profiles, content scanners
    blind to HTTPS, lapsed services)
  - log targets (cleartext syslog, unverified FortiAnalyzer)
  - HA heartbeat hardening

  Each finding keeps its fix order and lockout flag. On the evaluation license a missing IPS
  sensor is reported as advice rather than a warning.
- `audit_admin_access` reports admin access on a WAN interface as information, not critical,
  when a local-in policy denies HTTPS/SSH there from everyone but an allowlist.

## [0.10.0] - 2026-10-11

### Added
- `get_log_targets`: where logs go (up to 4 syslog servers, up to 3 FortiAnalyzers, FortiGuard
  Cloud, disk and memory). It flags memory-only logging, cleartext syslog and FortiAnalyzer
  without certificate verification.
- `set_syslog_target`: point a syslog slot at a collector over UDP, TCP or TLS. Validated
  against the schema; dry run by default.
- `get_ha_status`: HA mode, members and configuration sync. It flags out-of-sync members,
  unencrypted or unauthenticated heartbeats, a single heartbeat interface and no session
  pickup.
- `list_fortitokens`: tokens and their status, and which administrators use which second
  factor.
- `set_admin_mfa`: FortiToken, email or SMS two-factor for an administrator. It checks the
  prerequisites first (an active token, a configured email server) and defaults to a dry run.

## [0.9.0] - 2026-10-11

### Added
- `list_security_profiles`: security profiles by kind (IPS, antivirus, web and DNS filter,
  application control, email filter, DLP, file filter, WAF, video filter, SSH filter, virtual
  patch). Each profile lists the policies that use it and whether the FortiGuard service behind
  it is licensed, with what it can still do if not.
- `audit_policy_protection`: checks that accept policies are actually protected. It flags
  WAN-facing traffic without an IPS sensor, profiles attached while security profiles are
  disabled on the policy, antivirus/DLP/file filter behind an inspection profile that can't see
  inside HTTPS, profiles whose FortiGuard service isn't licensed or has expired, and policies
  that don't log.

## [0.8.0] - 2026-10-11

### Added
- `get_fortiguard_status`: whether FortiGuard updates are actually arriving. It reports the
  connection state, each server's reachability and packet loss, the update schedule, licensed
  services and signature ages. On licensed units it flags failing servers, stale signatures on
  licensed services and a disabled update schedule. On the evaluation license it explains that
  FortiGuard is unavailable by design.
- `update_fortiguard`: ask the FortiGate to contact FortiGuard now. It defaults to a dry run and
  refuses with a clear message when there is no FortiGuard subscription.
- `get_firmware_status`: the running firmware, newer images in version order, the supported
  upgrade path and the automatic firmware upgrade settings. It handles the HTTP 500 FortiOS
  returns for upgrade paths without FortiGuard.
- README: "On a licensed FortiGate", marking licensed-unit behaviour as not yet verified.

### Changed
- License errors name "a FortiGuard subscription" when the whole service is missing.

## [0.7.0] - 2026-10-11

### Added
- Schema-driven tools that reach every FortiOS setting and monitor endpoint, using the schema
  the FortiGate publishes about itself (`/api/v2/cmdb/?action=schema` and the monitor
  directory), so they match its firmware:
  - `search_api`: find configuration and monitor endpoints by keyword.
  - `describe_config`: a table or settings object's fields, types, allowed values, ranges and
    defaults.
  - `get_config`: read any configuration endpoint. Password and key fields show as `<set>`.
  - `set_config`: update, create or delete, validated against the schema first (field names,
    options, integer ranges, string lengths, table vs settings rules). It defaults to a dry run
    that shows each field's current and new value. References take plain names.
  - `get_monitor`: read any GET monitor endpoint. POST monitor endpoints, which act on the
    device, are refused.

## [0.6.0] - 2026-10-11

### Added
- `get_license_features`: what the FortiGate is licensed for. It reports the edition (free
  evaluation VM, licensed VM or hardware), the FortiGuard connection, which FortiGuard services
  are licensed, not licensed or expiring within 30 days, and each signature database's version
  and age.
- A shared license helper that reads the license once a minute. Tools that need an unlicensed
  FortiGuard service say which service is missing instead of failing with a 401.
- ADR-0002: one license-aware server for free and licensed FortiGates, with schema-driven tools
  for breadth.

### Changed
- `get_license_limits` and `audit_hardening` use the shared license helper.

## [0.5.0] - 2026-10-11

### Added
- `audit_admin_access`: a read-only audit of how the FortiGate can be administered. It flags
  admins without trusted hosts or MFA, the default `admin` account, API keys without trusted
  hosts or with super_admin rights, HTTPS/SSH/HTTP/telnet admin access on WAN interfaces,
  firmware older than the PBKDF2 releases (7.2.11, 7.4.8, 7.6.1), and admin passwords still
  stored as SHA-256 (read from a config backup; `check_hashes=false` skips it). Findings are
  graded critical/warn/info with a suggested fix.
- `audit_hardening`: a read-only hardening audit that runs `audit_admin_access` and adds admin
  access on LAN interfaces, local-in coverage, global telnet, FortiCloud SSO, `strong-crypto` and
  TLS minimums, SSL VPN state, logging (implicit deny, local-in denies, remote targets), password
  policy, and NTP (including DHCP handing out the FortiGate as NTP server where it doesn't answer).
  Every finding carries a fix order and a `lockout_risk` flag, and `fix_plan` lists the fixes so
  the changes that can't affect access come first. On the evaluation license it lists the
  FortiGuard features that don't apply and what to rely on instead.

### Changed
- `get_logs` takes a list of filter terms, sent as separate `filter` parameters, which FortiOS
  ANDs together.
- `list_sessions` returns `{sessions, matched, total_sessions}` and explains an empty list.
  Sessions to the FortiGate itself are counted but not listed.

### Fixed
- `get_logs` on `event/*` types returned other subtypes' rows. FortiOS does not scope those
  endpoints, so with no matching events it stopped part-way through and returned unrelated
  system events. A `subtype==` term is now added, and any rows that don't match the filter are dropped
  with a warning.
- `get_logs` passed through filters that FortiOS silently ignores and then returned unfiltered
  rows: a comma OR across different fields, or `&` inside a filter. These are now refused with
  an explanation. A warning is added when FortiOS reports it searched less than the whole log.

## [0.4.1] - 2026-10-03

### Fixed
- The server reported the MCP SDK's version (1.30.0) to clients instead of its own.

## [0.4.0] - 2026-10-03

### Added
- `get_license_limits`: policies, static routes and interfaces in use against the free
  FortiGate-VM evaluation license's limits of 3 each (applied only on `vm_eval`).
- Port forwards: `list_port_forwards`, `create_port_forward`, `delete_port_forward`.
  `create_port_forward` can attach the VIP to an existing policy instead of needing a new one,
  checks first that the policy takes traffic from the VIP's interface and does not mix VIPs
  with ordinary addresses (`replace_destinations=true` converts it on purpose), deletes the VIP
  again if the policy refuses it, and says when no policy slot is free. `delete_port_forward`
  can detach the VIP from policies first.
- `get_top_traffic` (FortiView realtime statistics by source, destination, application,
  country, interface, policy or protocol, with application names) and `get_arp_table`.
- Application control: `search_applications`, `list_app_categories`,
  `list_app_control_profiles`, `add_app_control_rule` (by application or category name; new
  rules go above the built-in catch-all pass rule) and `delete_app_control_rule`.
- Service groups: `list_service_groups`, `create_service_group`, `update_service_group`,
  `delete_service_group`.
- Optional Kubernetes integration (`K8S_KUBECONFIG`): `k8s_cluster_overview`,
  `k8s_sync_ingress_dns` (Ingress and Traefik IngressRoute hostnames become FortiGate DNS
  records, standing in for the wildcard records FortiOS cannot hold) and
  `k8s_sync_node_addresses` (node IPs kept in an address range or group). Both sync tools
  default to `dry_run=true`; the cluster is only read.
- Optional Proxmox VE integration (`PROXMOX_*`, a PVEAuditor token is enough):
  `identify_clients`, plus `resolve_vms=true` on `get_logs`, `list_sessions`,
  `get_top_traffic` and `list_dhcp_leases` to label IPs and MACs with the owning VM.
- README rebuilt with animated visuals, a tool catalog generated from the code, and a
  [zero to firewall](README.md#zero-to-firewall) walkthrough; `CHANGELOG.md`; CI running ruff,
  the tests on Python 3.10 to 3.13 and a README catalog check.

## [0.3.0] - 2026-10-03

### Added
- `get_logs`: traffic, app-ctrl, event, IPS, web filter and other logs from memory, disk or
  FortiAnalyzer, with filters, paging and field selection.
- Policy tools take security profiles (`ssl_ssh_profile`, `application_list`, `ips_sensor`,
  `av_profile`, `webfilter_profile`), enable `utm-status` when one is attached, and warn when an
  SSL profile sits on a policy with no security profile (it inspects nothing in flow mode).
- `list_ssl_ssh_profiles` and `update_ssl_ssh_profile` (built-in read-only profiles refused).
- `list_certificates` with key type and size, flagging RSA keys under 2048 bits, and
  `download_certificate` (PEM and SHA-256 fingerprint).
- `activate_vm_eval_license`: activates the free permanent evaluation license through
  FortiCloud. Credentials come from `FORTICLOUD_ACCOUNT`/`FORTICLOUD_PASSWORD` only, it needs
  `confirm=true`, and it does nothing on a licensed VM.

## [0.2.0] - 2026-10-03

### Added
- `forticonverter_setup_prompt`: reads or hides the GUI setup popup's "Migrate Config with
  FortiConverter" step, which never completes on evaluation VMs, through the undocumented
  `POST /api/v2/monitor/forticonverter/show-in-startup/set`.

## [0.1.0] - 2026-10-03

Initial release: 48 tools for FortiOS 7.6 (system, firewall policies, addresses, services,
routing, DNS and DHCP, and a raw `/api/v2/` tool), API-token or session auth with the 7.6 JSON
login, `FORTIGATE_READ_ONLY`, and FortiOS error details in every failure.

[Unreleased]: https://github.com/ry-ops/fortigate-mcp-server/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v1.1.3...v2.0.0
[1.1.3]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.13.0...v1.1.3
[0.13.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ry-ops/fortigate-mcp-server/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ry-ops/fortigate-mcp-server/releases/tag/v0.1.0
