<p align="center"><img src="docs/banner.svg" alt="fortigate-mcp-server: an MCP server that manages and audits Fortinet FortiGate firewalls from Claude with 180 tools" width="100%"></p>

<h1 align="center">FortiGate MCP Server</h1>

<p align="center"><b>Manage, audit and troubleshoot Fortinet FortiGate firewalls from Claude, Cursor, VS Code or any MCP client.</b><br>
180 tools for the FortiOS 7.6 REST API, with a read-only mode and guard rails before every write. Tested against a real FortiGate.</p>

<p align="center">
  <a href="https://github.com/ry-ops/fortigate-mcp-server/releases"><img src="https://img.shields.io/github/v/release/ry-ops/fortigate-mcp-server?color=2dd4bf&label=release" alt="Latest release"></a>
  <a href="https://github.com/ry-ops/fortigate-mcp-server/actions/workflows/ci.yml"><img src="https://github.com/ry-ops/fortigate-mcp-server/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/tools-180-2dd4bf" alt="180 MCP tools">
  <img src="https://img.shields.io/badge/python-3.10%E2%80%933.14-58a6ff" alt="Python 3.10 to 3.14">
  <img src="https://img.shields.io/badge/FortiOS-7.6-58a6ff" alt="FortiOS 7.6">
  <a href="https://modelcontextprotocol.io"><img src="https://img.shields.io/badge/MCP-server-a371f7" alt="MCP server"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3fb950" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#see-it-work">See it work</a> ·
  <a href="#tools">Tools</a> ·
  <a href="#safety-model">Safety</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

**fortigate-mcp-server** is an open-source [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server for **Fortinet FortiGate** firewalls. It lets Claude (or any MCP client) run a Fortinet FortiGate through the FortiOS REST API: firewall policies, NAT and port forwards, DNS and DHCP, VLANs and zones, application control, inspection, IPsec and SD-WAN, routing, live traffic and logs, administrators and certificates, and the config lifecycle (revisions, diffs, restore, firmware). It also audits the firewall's security, and it can reach every setting FortiOS has. One server can manage several FortiGates, over stdio or Streamable HTTP. It was built and tested against a FortiGate-VM on the **free permanent evaluation license** fronting a k3s cluster on Proxmox, so it knows that license's limits and FortiOS 7.6's quirks, and it can connect the firewall to the cluster and to the hypervisor around it. Licensed VMs and hardware units are supported too.

<p align="center"><img src="docs/demo.svg" alt="A Claude Code session with the FortiGate MCP server: top bandwidth users labelled with their Proxmox VM, a Kubernetes Ingress hostname synced into FortiGate DNS, and a port forward refused before anything was created" width="100%"></p>

## At a glance

| | |
|---|---|
| **What it is** | An MCP server (stdio or Streamable HTTP) that turns the FortiGate REST API into 180 typed tools, 4 resources and 4 prompts |
| **Works with** | Claude Code, Claude Desktop, Cursor, VS Code, Windsurf and other MCP clients |
| **Firewalls** | FortiGate appliances and FortiGate-VMs on FortiOS 7.6, licensed or on the free evaluation license; several at once |
| **Covers** | Policies, addresses, services, NAT/VIPs, IPsec, SD-WAN, routing neighbours, VLANs, zones, DNS, DHCP, application control, security profiles, certificates, admins, logs, FortiView, firmware, backups, HA, and any other setting through the schema-driven tools |
| **Safety** | Read-only switch (global or per device), schema-checked arguments, dry runs, confirmations, pre-write checks, rollback, secrets never in tool arguments |
| **Install** | `uvx --from git+https://github.com/ry-ops/fortigate-mcp-server fortigate-mcp-server` (Python 3.10+) |
| **License** | MIT; independent project, not affiliated with Fortinet |

## What makes it different

- **A security review in one call.** `audit_hardening` checks admin access, local-in policies, crypto and TLS settings, SSL VPN, logging, password policy, FortiGuard updates, policy protection and HA. It returns findings in the order to fix them and marks the fixes that could lock you out. `audit_admin_access` and `audit_policy_protection` go deeper on their areas, and [checking against an advisory](docs/threat-hunting.md) shows how to hunt for a published campaign with the same read-only tools.
- **Every FortiOS setting, not just the common ones.** Besides the dedicated tools, `search_api`, `describe_config`, `get_config`, `set_config` and `get_monitor` work from the FortiGate's own API schema, so Claude can find and change anything the firmware has (BGP, SD-WAN, IPsec, VDOMs). `set_config` validates every field against that schema and dry-runs first.
- **Built for the free FortiGate-VM.** The permanent evaluation license allows 3 policies, 3 interfaces and 3 static routes, has no FortiGuard services and runs in low-encryption mode. `get_license_limits` shows what is used; port forwards attach to existing policies instead of needing new ones; service groups fold several ports into one policy; and this README says what does not work there (deep inspection) before you lose an afternoon to it.
- **It knows FortiOS 7.6's traps.** VIPs cannot share a policy with ordinary addresses, app-control profiles start with a catch-all pass rule, DHCP reservations need `action=reserved`, `vci-match` silently ignores normal clients, and local DNS zones cannot hold wildcards. The tools check for these up front and say so plainly. See [FortiOS 7.6 field notes](#fortios-76-field-notes).
- **It speaks your infrastructure.** Optional integrations read your k3s cluster (Ingress hostnames become FortiGate DNS records; node IPs keep the address objects your policies use in sync) and your Proxmox VE host (every IP and MAC in leases, sessions, FortiView and logs gets the name of the VM behind it).
- **Safe by default.** A read-only switch refuses every write before it leaves your machine; TLS certificates are verified; tool arguments are checked against their schema before anything is sent; sync tools, local-in policies, ACME and firmware upgrades dry-run first; reboots, restores, key rotation and other irreversible steps need `confirm=true`; a local-in rule that would lock you out is refused; a failed port forward rolls itself back; every tool carries MCP annotations (read-only, destructive) so clients can decide what to auto-approve; credentials come from the environment (or your keychain), never from tool arguments.
- **Day-two operations with a safety net.** `policy_lookup` and `route_lookup` answer "why is this blocked?" from FortiOS's own lookup. Config revisions can be saved, diffed (secrets masked) and restored; reboots and firmware upgrades check the upgrade path and save a local backup first, and every one of them waits for `confirm=true`.
- **One server, many FortiGates, local or remote.** `FORTIGATE_DEVICES` lists several FortiGates (an HA pair, lab beside production), each with its own read-only switch, and every tool takes a `device` argument. Run it over stdio on your laptop, or over Streamable HTTP behind a bearer token next to the firewall.
- **Load only what you need.** 180 tools in 23 toolsets; `FORTIGATE_TOOLSETS=firewall,nat,logs` keeps the client's context small, and read-only mode hides the tools that could only fail.
- **Errors that explain.** FortiOS hides the reason for a failure in the response body (`cli_error`). Every error message includes it, so "HTTP 500" becomes "Addresses/groups cannot be mixed with virtual IPs".
- **Tested against a real FortiGate.** An opt-in live suite (`FORTIGATE_LIVE=1 uv run pytest -m live`) runs every read tool against a FortiGate-VM in read-only mode; it last passed on FortiOS 7.6.7. The unit-test suite runs in CI on Python 3.10 to 3.14.

<p align="center"><img src="docs/architecture.svg" alt="Claude talks MCP to fortigate-mcp-server, which calls the FortiGate REST API and optionally reads k3s and Proxmox; guard rails sit before every write" width="100%"></p>

## See it work

### A security review in one call

<p align="center"><img src="docs/audit.svg" alt="audit_hardening run against a FortiGate-VM: nine check areas scanned, 0 critical, 4 warnings and 9 informational findings, and a fix plan in order with the two lockout-risk fixes last" width="100%"></p>

*"Run a hardening audit and tell me what to fix first."* `audit_hardening` reads admin access, local-in policies, logging, crypto, SSL VPN, password policy, services, FortiGuard, policy protection and HA, then returns findings with the CLI fix for each, ordered so that the changes that could cut off your own access come last. Above is a real run against the lab FortiGate.

### Why is this traffic allowed (or blocked)?

<p align="center"><img src="docs/troubleshoot.svg" alt="Tracing a flow from 192.168.150.11 to 1.1.1.1:443: route_lookup finds the default route on port1 and policy_lookup finds policy 1 LAN-to-WAN accepts it" width="100%"></p>

`route_lookup` and `policy_lookup` ask the FortiGate itself which route and which policy a flow would hit, the same lookup as the GUI's Policy Lookup, without opening the GUI or the CLI. The `troubleshoot_flow` prompt chains them with sessions and logs.

### Guard rails before every write

<p align="center"><img src="docs/safety.svg" alt="Five tool calls meet four guard rails: a read passes, a call missing an argument stops at the schema check, a delete stops at the read-only switch, a port forward FortiOS would reject stops at the pre-write checks, and set_config stops at the dry run" width="100%"></p>

Arguments are checked against each tool's schema, the read-only switch refuses writes before they leave your machine, known FortiOS traps are caught before a request is sent, and schema-driven changes dry-run first. See the [safety model](#safety-model).

## Quick start

**You need** Python 3.10+ with [uv](https://docs.astral.sh/uv/), a FortiGate running FortiOS 7.6 (appliance or VM, licensed; see [zero to firewall](#zero-to-firewall) to deploy a free one), and a REST API token.

### 1. Create an API token on the FortiGate

In the GUI: **System > Administrators > Create New > REST API Admin**. Pick an administrator profile (`super_admin` to allow changes, or a read-only profile so FortiOS also refuses writes), set **Trusted Hosts** to the machine that runs this server, and save. The key is shown once.

Or on the CLI (FortiOS asks for your admin password before it creates an admin):

```text
config system api-user
    edit mcp-api
        set accprofile super_admin
        set vdom root
        config trusthost
            edit 1
                set ipv4-trusthost 192.168.1.50 255.255.255.255
            next
        end
    next
end
execute api-user generate-key mcp-api
```

### 2. Add it to Claude Code

```bash
claude mcp add fortigate --scope user \
  -e FORTIGATE_HOST=192.168.1.99 \
  -e FORTIGATE_API_TOKEN=your-token \
  -e FORTIGATE_READ_ONLY=true \
  -- uvx --from git+https://github.com/ry-ops/fortigate-mcp-server@v2.0.0 fortigate-mcp-server
```

On macOS you can keep the token in your Keychain instead of in Claude's config:

```bash
security add-generic-password -a mcp-api -s fortigate-api-token -w   # paste the token when asked

claude mcp add fortigate --scope user -e FORTIGATE_HOST=192.168.1.99 -e FORTIGATE_READ_ONLY=true -- \
  sh -c 'FORTIGATE_API_TOKEN="$(security find-generic-password -a mcp-api -s fortigate-api-token -w)" exec uvx --from git+https://github.com/ry-ops/fortigate-mcp-server@v2.0.0 fortigate-mcp-server'
```

**TLS.** The server verifies the FortiGate's certificate by default. A factory certificate won't pass, so either:
- give the FortiGate an admin certificate from a CA you trust (`config system global` → `set admin-server-cert`) whose name or IP matches `FORTIGATE_HOST`, and set `FORTIGATE_VERIFY_SSL=/path/to/your-ca.pem` unless the CA is already in the system store; or
- in a lab only, set `FORTIGATE_VERIFY_SSL=false`. The server then prints a warning at startup, and anyone on the network path can read the API token.

Trusting the FortiGate's own `Fortinet_CA_SSL` doesn't work on evaluation VMs: it has a 512-bit key, and Python rejects it as too weak.

<details><summary><b>Claude Desktop</b></summary>

```json
{
  "mcpServers": {
    "fortigate": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/ry-ops/fortigate-mcp-server@v2.0.0", "fortigate-mcp-server"],
      "env": {
        "FORTIGATE_HOST": "192.168.1.99",
        "FORTIGATE_API_TOKEN": "your-token",
        "FORTIGATE_READ_ONLY": "true"
      }
    }
  }
}
```
</details>

<details><summary><b>Cursor, VS Code, Windsurf and other MCP clients</b></summary>

Any client that starts stdio MCP servers can run it with the same command. Only Claude Code is tested.

**Cursor** (`~/.cursor/mcp.json`) and **Windsurf** (`~/.codeium/windsurf/mcp_config.json`) use the Claude Desktop format above. **VS Code** (`.vscode/mcp.json`):

```json
{
  "servers": {
    "fortigate": {
      "type": "stdio",
      "command": "uvx",
      "args": ["--from", "git+https://github.com/ry-ops/fortigate-mcp-server@v2.0.0", "fortigate-mcp-server"],
      "env": {
        "FORTIGATE_HOST": "192.168.1.99",
        "FORTIGATE_API_TOKEN": "${input:fortigate-token}",
        "FORTIGATE_READ_ONLY": "true"
      }
    }
  },
  "inputs": [
    {"id": "fortigate-token", "type": "promptString", "description": "FortiGate REST API token", "password": true}
  ]
}
```

Clients that connect to remote servers can use the [HTTP transport](#running-over-http) instead.
</details>

<details><summary><b>From a clone</b></summary>

```bash
git clone https://github.com/ry-ops/fortigate-mcp-server && cd fortigate-mcp-server
uv sync
cp .env.example .env   # fill in FORTIGATE_HOST and FORTIGATE_API_TOKEN
uv run fortigate-mcp-server
```
</details>

### 3. Ask

Start read-only and look around:

- *"What's the license status, and how many policies can I still add?"*
- *"Show the firewall policies and how often each one is hit."*
- *"Who is using the most bandwidth right now?"*
- *"Which HTTPS sites did 192.168.150.11 visit in the last few minutes?"*
- *"Run a hardening audit and tell me what to fix first."*
- *"Here's a Fortinet PSIRT advisory. Is this FortiGate affected, and do the logs show anything?"*
- *"Would 10.0.0.5 reach 8.8.8.8 on port 443? Which policy and route would it use?"*
- *"What changed since the last saved config revision?"*
- *"Are all my IPsec tunnels and SD-WAN members healthy?"*
- *"Back up the running config."* (allowed in read-only mode; it writes a local file)

When you want Claude to make changes, set `FORTIGATE_READ_ONLY=false`.

## Zero to firewall

<p align="center"><img src="docs/zero-to-firewall.svg" alt="Five steps: deploy_fortigate_vm, activate_vm_eval_license, forticonverter_setup_prompt, DHCP/DNS/policies, k8s_sync_ingress_dns" width="100%"></p>

With [proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server) (v2.3.0+) alongside, Claude can take an empty Proxmox host to a working firewall:

1. **Deploy.** Download Fortinet's FortiGate-VM KVM image (the `.qcow2` inside the `.zip` from the Fortinet support site) and serve it over HTTP. `deploy_fortigate_vm` (proxmox-mcp-server) imports it, creates the VM with port1 (WAN) and port2 (LAN) on the bridges and VLANs you choose, and returns each port's MAC.
2. **License.** On the VM console, log in as `admin` with an empty password and set a new one (12+ characters with upper, lower, number and symbol). port1 comes up as a DHCP client. An unlicensed VM refuses most API calls and its GUI goes blank after login, so run `activate_vm_eval_license` with session auth (`FORTIGATE_USERNAME`/`FORTIGATE_PASSWORD`) and your FortiCloud account in `FORTICLOUD_ACCOUNT`/`FORTICLOUD_PASSWORD`. The FortiGate reboots with the free permanent license. Then create the API token (step 1 of the quick start) and switch to it.
3. **Hide the setup popup.** The GUI's "FortiGate Setup" popup waits on a FortiConverter eligibility check that evaluation VMs never pass, so it comes back at every login. `forticonverter_setup_prompt` with `hide=true` turns it off.
4. **Build the lab network.** Give port2 an address, then `set_dns_server`, `create_dns_zone`, `update_dhcp_server` and `add_dhcp_reservation` for DNS and DHCP, and `create_firewall_policy` for egress and ingress.
5. **Name the apps.** `k8s_sync_ingress_dns` turns every Ingress hostname in your cluster into FortiGate DNS records.

## Built for the free license

<p align="center"><img src="docs/free-license.svg" alt="Free license meters (policies 3/3, interfaces 2/3, routes 0/3, 1 vCPU, 2 GB) with what works and what does not" width="100%"></p>

The FortiGate-VM permanent evaluation license (FortiOS 7.2.1+) is free with a FortiCloud account and never expires. Its limits, and how this server deals with them:

| Limit | What the tools do |
|---|---|
| 3 firewall policies | `get_license_limits` counts them. `create_port_forward` attaches to an existing policy (`attach_to_policy`) and says so when no slot is free. Service groups let one policy cover several ports. |
| 3 interfaces, 3 static routes | Counted by `get_license_limits`. |
| 1 vCPU, 2 GB RAM | `deploy_fortigate_vm` (proxmox-mcp-server) defaults to exactly that and warns above it. |
| No FortiGuard services (AV, IPS, web filter) or FortiCare | App control works with the signatures bundled in FortiOS. Category blocking needs a subscription. |
| Low-encryption mode | **Certificate inspection works**: the app-ctrl log names every HTTPS site without decrypting anything. **Deep inspection does not**: the factory CA is 512-bit, and even with your own 2048-bit CA, sites with RSA keys are re-signed with 512-bit keys that curl, Go and containerd reject (container image pulls fail). `list_certificates` flags those weak keys. |

### On a licensed FortiGate

The same server works on licensed FortiGate-VMs and hardware units ([ADR-0002](docs/adr/0002-license-aware-tooling.md)). The tools read the license, apply the evaluation limits only on the evaluation license, and say which FortiGuard service is missing instead of failing with a 401.

- `get_license_features` reports the edition, which FortiGuard services are licensed or expiring, and how old each signature database is.
- `get_fortiguard_status`, `update_fortiguard` and `get_firmware_status` show whether updates are actually arriving, refresh them, and list newer firmware with its upgrade path.
- `get_log_targets`, `set_syslog_target`, `get_ha_status`, `list_fortitokens` and `set_admin_mfa` cover log shipping, HA clusters and administrator two-factor.
- `list_security_profiles` and `audit_policy_protection` show which profiles policies really use, and flag WAN-facing traffic without IPS, profiles that never run, and profiles whose FortiGuard service has lapsed.
- The schema-driven tools (`search_api`, `describe_config`, `get_config`, `set_config`, `get_monitor`) reach every setting the firmware has, including HA, VDOMs, SD-WAN and VPN.

> **Not yet verified on a licensed unit.** These tools are tested against the evaluation VM and against fixtures built from FortiOS 7.6's schema. If you run a licensed FortiGate, a read-only run of `get_license_features` and `get_fortiguard_status` with the output attached to an issue would help confirm them.

## Integrations

Both are optional. They switch on when their variables are set, and their tools only appear then.

**k3s / Kubernetes** (`K8S_KUBECONFIG`, optional `K8S_CONTEXT`). The cluster is only read; kubeconfigs with certificate, token or basic users work (not exec plugins).

- `k8s_cluster_overview`: nodes, LoadBalancer services (such as Traefik on k3s ServiceLB) and every Ingress or Traefik IngressRoute hostname.
- `k8s_sync_ingress_dns`: FortiOS local DNS zones cannot hold a wildcard like `*.lab`, so this creates one A record per ingress IP for each hostname inside the zone. Wildcard, apex and out-of-zone hosts are skipped and listed. `prune=true` removes stale records that point at ingress IPs.
- `k8s_sync_node_addresses`: keeps the address object your policies use (default `K3S-NODES`) matched to the node IPs: a range when they are contiguous, otherwise one /32 address per node in an address group.

Both sync tools return their plan with `dry_run=true` (the default) and change the FortiGate only with `dry_run=false`.

**Proxmox VE** (`PROXMOX_HOST`, `PROXMOX_USER`, `PROXMOX_TOKEN_NAME`, `PROXMOX_TOKEN_VALUE`; the same names as [proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server)). Only GET requests are made, so create the token with privilege separation and just the `PVEAuditor` role.

- `identify_clients`: every DHCP lease and ARP entry on the FortiGate, matched by MAC to the Proxmox VM or container behind it (VMID, name, node, bridge, VLAN tag).
- `resolve_vms=true` on `get_logs`, `list_sessions`, `get_top_traffic` and `list_dhcp_leases` adds labels such as `srcip_vm: "112 k3s-worker2 (qemu on pve01)"`.

## Tools

<p align="center"><img src="docs/toolsets.svg" alt="The FortiGate MCP server's 180 tools in 23 toolsets, from firewall policies and NAT to IPsec, SD-WAN, logs, firmware and the schema-driven set_config" width="100%"></p>

<!-- TOOLS:START -->

**180 tools** in 23 areas. Expand an area for one line per tool; your MCP client shows each tool's full description and input schema.

<details><summary><b>System, license and interfaces</b> · 18</summary>

| Tool | What it does |
|---|---|
| `get_system_status` | FortiGate model, serial, firmware version/build, hostname and uptime. |
| `get_license_status` | License and FortiGuard contract status. |
| `get_license_limits` | How much of the license's object limits is used. |
| `get_license_features` | What this FortiGate is licensed for: free evaluation VM, licensed VM or hardware; whether it reaches FortiGuard; which FortiGuard services (IPS, antivirus, web filter, application control, Internet Service Database, FortiCloud logging...) are licensed, not licensed or expiring within 30 days; and the version and age of each signature database. |
| `get_resource_usage` | Current CPU, memory, disk and session usage. |
| `list_interfaces` | List interface configuration (IP, mode, role, alias, allowaccess). |
| `get_interface` | Get one interface's full configuration. |
| `get_interface_status` | Live interface state: link, speed, IP and traffic counters. |
| `update_interface` | Update an interface. |
| `list_admin_sessions` | Administrators currently logged in (GUI, SSH, API) and where from. |
| `audit_admin_access` | Read-only audit of how the FortiGate can be administered: admins without trusted hosts or MFA, the default 'admin' account, API keys, HTTPS/SSH/HTTP/telnet admin access on WAN interfaces, local-in policies, and admin passwords still stored as legacy SHA-256 instead of PBKDF2. |
| `audit_hardening` | Read-only hardening audit: everything audit_admin_access checks, plus admin access on LAN interfaces, local-in coverage, telnet, FortiCloud SSO, crypto and TLS settings, SSL VPN, logging (implicit deny, local-in denies, remote targets, cleartext syslog), password policy, NTP, FortiGuard updates and stale signatures, whether accept policies are protected by security profiles, and HA heartbeat hardening. |
| `backup_config` | Back up the full running configuration (FortiOS CLI text) to a file in FORTIGATE_BACKUP_DIR (default: the server's working directory) and return its path and size. |
| `forticonverter_setup_prompt` | Show or hide the 'Migrate Config with FortiConverter' step of the GUI's FortiGate Setup popup. |
| `activate_vm_eval_license` | Activate the free permanent evaluation license on an unlicensed FortiGate-VM by logging in to FortiCloud from the FortiGate (the same call the GUI makes). |
| `get_ha_status` | High availability: the mode (standalone, active-passive, active-active), group, heartbeat interfaces and monitored interfaces, each cluster member with its role, priority and uptime, and whether members' configurations are in sync. |
| `list_fortitokens` | FortiTokens on the FortiGate (serial, status, license) and which administrators use two-factor authentication, by which method and token. |
| `set_admin_mfa` | Turn on two-factor authentication for an administrator: fortitoken (needs an activated token serial), email (needs email_to and a working email server) or sms (needs sms_phone and SMS service); or disable it. |

</details>

<details><summary><b>FortiGuard and firmware</b> · 3</summary>

| Tool | What it does |
|---|---|
| `get_fortiguard_status` | Whether FortiGuard updates are actually reaching this FortiGate: connection state, each FortiGuard server's reachability and packet loss, the update schedule, which services are licensed, and how old each signature database is. |
| `update_fortiguard` | Ask the FortiGate to contact FortiGuard now and refresh its entitlements and signature packages (the GUI's 'Check update now'). |
| `get_firmware_status` | Running firmware (version, build, maturity, release notes), newer images FortiGuard offers, the supported upgrade path, and the automatic firmware upgrade settings. |

</details>

<details><summary><b>Firewall policies, addresses and services</b> · 26</summary>

| Tool | What it does |
|---|---|
| `list_firewall_policies` | List IPv4 firewall policies in evaluation order. |
| `get_firewall_policy` | Get one firewall policy. |
| `create_firewall_policy` | Create a firewall policy. |
| `update_firewall_policy` | Update a firewall policy. |
| `delete_firewall_policy` | Delete a firewall policy. |
| `move_firewall_policy` | Move a policy before or after another one (policies match top-down). |
| `get_policy_stats` | Hit counts, bytes, packets and last-used time per policy. |
| `list_sessions` | Current sessions through the firewall, optionally filtered, with the matched and total session counts. |
| `list_addresses` | List firewall address objects. |
| `get_address` | Get one firewall address object. |
| `create_address` | Create a firewall address: a subnet/host, an IP range, or an FQDN. |
| `update_address` | Update a firewall address object. |
| `delete_address` | Delete a firewall address (fails while a policy or group still uses it). |
| `list_address_groups` | List firewall address groups and their members. |
| `create_address_group` | Create an address group. |
| `update_address_group` | Update an address group. members replaces the whole member list. |
| `delete_address_group` | Delete an address group (fails while a policy still uses it). |
| `list_services` | List custom firewall services (port definitions). |
| `create_service` | Create a custom TCP/UDP service. |
| `get_service` | One custom service with its protocol, port ranges and category. |
| `update_service` | Change a custom service's ports or comment. |
| `list_service_groups` | List service groups and their members. |
| `create_service_group` | Create a service group, e.g. K3S-MGMT = [SSH, K8S-API, PING]. |
| `update_service_group` | Update a service group. members replaces the whole member list. |
| `delete_service_group` | Delete a service group (fails while a policy still uses it). |
| `delete_service` | Delete a custom service (fails while a policy still uses it). |

</details>

<details><summary><b>Port forwards (VIPs)</b> · 4</summary>

| Tool | What it does |
|---|---|
| `list_port_forwards` | List virtual IPs (port forwards / static NAT) and the policies that use each one. |
| `create_port_forward` | Create a port forward (VIP): traffic arriving on extintf at extip:extport goes to mappedip:mappedport. |
| `update_port_forward` | Change a port forward (VIP): external or internal IP and ports, protocol, interface or comment. |
| `delete_port_forward` | Delete a VIP. |

</details>

<details><summary><b>Application control</b> · 5</summary>

| Tool | What it does |
|---|---|
| `search_applications` | Search application-control signatures by name (contains, case-insensitive) and/or category, e.g. query=YouTube or category=P2P. |
| `list_app_categories` | Application-control categories (id and name), e.g. P2P, Proxy, Game, Video/Audio. |
| `list_app_control_profiles` | App-control profiles with their rules, showing application and category names instead of ids. |
| `add_app_control_rule` | Add a rule to an app-control profile matching applications and/or categories by name (or id). |
| `delete_app_control_rule` | Remove a rule from an app-control profile by its id (see list_app_control_profiles). |

</details>

<details><summary><b>Security profiles and policy protection</b> · 2</summary>

| Tool | What it does |
|---|---|
| `list_security_profiles` | Security profiles by kind (ips, antivirus, webfilter, dnsfilter, application, emailfilter, dlp, file-filter, waf, videofilter, ssh-filter, virtual-patch), each with the firewall policies that use it, and whether the FortiGuard service behind the kind is licensed (and what the profile can still do if not). |
| `audit_policy_protection` | Check that accept policies are actually protected: traffic from or to a WAN interface with no IPS sensor, profiles attached while security profiles are disabled on the policy, antivirus/DLP/file filter with an inspection profile that can't see inside HTTPS, profiles whose FortiGuard service isn't licensed, and policies that don't log. |

</details>

<details><summary><b>Inspection profiles and certificates</b> · 4</summary>

| Tool | What it does |
|---|---|
| `list_ssl_ssh_profiles` | List SSL/SSH inspection profiles with the CA each one re-signs with. |
| `update_ssl_ssh_profile` | Update an SSL/SSH inspection profile, e.g. the CA used to re-sign certificates during deep inspection. |
| `list_certificates` | List local and CA certificates with key type and size, validity and usage flags. |
| `download_certificate` | Download a certificate's PEM (public part only), e.g. the deep-inspection CA Fortinet_CA_SSL so clients can be told to trust it. |

</details>

<details><summary><b>Live traffic</b> · 2</summary>

| Tool | What it does |
|---|---|
| `get_top_traffic` | Live FortiView summary of the sessions passing through right now, grouped by source, destination, application, country, interface, policy or protocol. |
| `get_arp_table` | IPv4 ARP table: which MAC answers for which IP on each interface. |

</details>

<details><summary><b>Logs</b> · 3</summary>

| Tool | What it does |
|---|---|
| `get_logs` | Read FortiGate logs, newest first. |
| `get_log_targets` | Where logs go: each syslog server (up to 4), FortiAnalyzer (up to 3), FortiGuard Cloud, local disk and memory, with transport and encryption. |
| `set_syslog_target` | Send logs to a syslog server: sets server, port and transport on one of the four syslog slots and enables it. mode is udp (default), reliable (TCP) or legacy-reliable; with reliable, enc_algorithm (high, high-medium, low) adds TLS. |

</details>

<details><summary><b>Routing</b> · 5</summary>

| Tool | What it does |
|---|---|
| `get_routing_table` | Active IPv4 routing table (connected, static, DHCP-learned and dynamic routes). |
| `list_static_routes` | List configured static routes. |
| `create_static_route` | Add a static route. |
| `update_static_route` | Change a static route by its sequence number (seq_num from list_static_routes): destination, gateway, interface, distance, comment, or enable/disable it. |
| `delete_static_route` | Delete a static route by its sequence number (seq-num from list_static_routes). |

</details>

<details><summary><b>Daily operations: lookups, sessions, counters, VDOMs</b> · 5</summary>

| Tool | What it does |
|---|---|
| `policy_lookup` | Which firewall policy a flow would match: give the incoming interface, source IP, destination and protocol (and port). |
| `route_lookup` | Which route the FortiGate uses to reach a destination (longest match, as forwarding would). |
| `clear_sessions` | Close sessions through the firewall, e.g. after changing a policy so existing connections pick up the change. |
| `reset_policy_stats` | Reset hit counts, byte and packet counters of one firewall policy, or of all policies with all=true. |
| `list_vdoms` | List the VDOMs this token can see. |

</details>

<details><summary><b>Access and identity: local-in policies, API keys, users, bans</b> · 12</summary>

| Tool | What it does |
|---|---|
| `list_local_in_policies` | Local-in policies: rules for traffic to the FortiGate itself (admin GUI/API, SSH, DNS, VPN). |
| `create_local_in_policy` | Add a local-in policy. |
| `update_local_in_policy` | Change a local-in policy by policyid, with the same lockout check as create_local_in_policy. dry_run (the default) shows the change. |
| `delete_local_in_policy` | Delete a local-in policy by policyid. |
| `list_api_users` | REST API administrators: profile, trusted hosts, VDOMs. |
| `rotate_api_key` | Generate a new key for a REST API administrator. |
| `list_admin_profiles` | Administrator profiles (accprofile) and their access per area (system, firewall, VPN, logs...). |
| `list_firewall_users` | Users currently authenticated through the firewall (captive portal, FSSO, RSSO...). |
| `deauth_firewall_users` | Log out firewall-authenticated users: those at one IP, or all=true for everyone. |
| `list_banned_ips` | IPs the FortiGate has quarantined (banned) — by IPS, DoS policy, antivirus or an administrator — with the cause and expiry. |
| `ban_ips` | Quarantine (ban) IP addresses, optionally for a limited time. |
| `unban_ips` | Lift the ban on IP addresses, or on every banned IP with all=true. |

</details>

<details><summary><b>Connectivity: IPsec, SD-WAN, routing neighbours, IPv6</b> · 12</summary>

| Tool | What it does |
|---|---|
| `get_ipsec_status` | IPsec VPN tunnels: each phase 1 with its remote gateway and each phase 2 selector, up or down, with bytes in and out. |
| `ipsec_tunnel_action` | Bring an IPsec phase 2 tunnel up or down, or reset a tunnel's counters. |
| `get_sdwan_status` | SD-WAN: member interfaces with their state, gateway and traffic, and each performance SLA health check with latency, jitter and packet loss per member. |
| `get_routing_neighbors` | BGP peers and OSPF neighbours with their state (Established/Full or not). |
| `get_routing_table6` | Active IPv6 routing table. |
| `list_static_routes6` | IPv6 static routes. |
| `create_static_route6` | Add an IPv6 static route. |
| `delete_static_route6` | Delete an IPv6 static route by seq_num. |
| `list_addresses6` | IPv6 firewall addresses. |
| `create_address6` | Create an IPv6 address: a prefix, a range or an FQDN. |
| `delete_address6` | Delete an IPv6 address (fails while a policy or group uses it). |
| `list_policy_routes` | Policy routes (router/policy): forwarding decisions by source, destination, protocol or port that override the routing table. |

</details>

<details><summary><b>Protection on any license: threat feeds, URL and DNS lists, ACME</b> · 14</summary>

| Tool | What it does |
|---|---|
| `list_threat_feeds` | External threat feeds (system/external-resource): IP, domain, URL-category or malware-hash lists the FortiGate downloads on a schedule. |
| `create_threat_feed` | Add an external threat feed from a URL (a plain-text list, one entry per line). type address makes an address object to block in policies; domain a DNS filter category; category a web filter category. |
| `refresh_threat_feed` | Download a threat feed now instead of waiting for its refresh interval. |
| `get_threat_feed_entries` | The entries a threat feed currently holds, as the FortiGate last downloaded them. |
| `delete_threat_feed` | Delete a threat feed (fails while a policy or profile still uses it). |
| `list_url_filters` | Web filter URL lists (webfilter/urlfilter) with their entries. |
| `add_url_filter_entries` | Add URLs to a web filter URL list, creating the list if it doesn't exist. |
| `remove_url_filter_entries` | Remove URLs from a web filter URL list. |
| `list_dns_filters` | DNS filter domain lists (dnsfilter/domain-filter) with their entries. |
| `add_dns_filter_entries` | Add domains to a DNS filter domain list, creating the list if it doesn't exist. |
| `remove_dns_filter_entries` | Remove domains from a DNS filter domain list. |
| `request_acme_certificate` | Get a free certificate from Let's Encrypt (ACME) for the FortiGate, the clean fix for untrusted admin certificates. |
| `get_acme_status` | Status of an ACME certificate request: pending, issued (with expiry) or failed. |
| `use_admin_certificate` | Serve the admin GUI and REST API with a local certificate (system/global admin-server-cert). |

</details>

<details><summary><b>Lifecycle: revisions, diffs, restore, reboot, firmware, Security Rating</b> · 8</summary>

| Tool | What it does |
|---|---|
| `list_config_revisions` | Saved configuration revisions on the FortiGate (id, time, admin, comment), and whether the running configuration has unsaved changes since the last one. |
| `save_config_revision` | Save the running configuration as a new revision on the FortiGate, with a comment. |
| `diff_config_revisions` | Compare two configuration revisions, or a revision with the running configuration, as a unified diff. |
| `restore_config_revision` | Replace the running configuration with a saved revision. |
| `reboot_fortigate` | Reboot the FortiGate. |
| `upgrade_firmware` | Upgrade FortiOS to an image FortiGuard offers (an id from get_firmware_status). |
| `run_security_rating` | Run Fortinet's Security Rating checks (best-practice posture, coverage, optimisation). |
| `get_security_rating` | Results of the last Security Rating run for a report type, or whether a run is still going. |

</details>

<details><summary><b>Infrastructure: VLANs, zones, DHCP servers, IP pools, schedules, shaping</b> · 20</summary>

| Tool | What it does |
|---|---|
| `create_vlan` | Create a VLAN subinterface on a physical port, with its address and admin access. |
| `delete_vlan` | Delete a VLAN interface (only type vlan; FortiOS refuses while a policy, zone or DHCP server uses it). |
| `list_zones` | Interface zones: their member interfaces and whether traffic between members is allowed. |
| `create_zone` | Group interfaces into a zone so one policy covers all of them. |
| `update_zone` | Change a zone's members (replaces the list), intrazone setting or description. |
| `delete_zone` | Delete a zone (FortiOS refuses while a policy uses it). |
| `create_dhcp_server` | Serve DHCP on an interface. |
| `delete_dhcp_server` | Delete a DHCP server and its reservations. |
| `revoke_dhcp_leases` | Revoke DHCP leases so the addresses can be handed out again (the clients aren't told). |
| `list_ip_pools` | Source NAT IP pools (firewall/ippool), used by policies with nat enabled and ippool set. |
| `create_ip_pool` | Create a source NAT pool so outbound traffic leaves from addresses other than the egress interface's. type overload (default) shares the addresses with port translation; one-to-one maps each internal address to one external address. |
| `delete_ip_pool` | Delete an IP pool (FortiOS refuses while a policy uses it). |
| `list_schedules` | Firewall schedules, recurring (weekly) and one-time, that policies can be limited to. |
| `create_schedule` | Create a schedule for policies. recurring: days plus start/end as hh:mm (end before start runs overnight). onetime: start/end as yyyy/mm/dd hh:mm. |
| `delete_schedule` | Delete a schedule (FortiOS refuses while a policy uses it). |
| `list_traffic_shaping` | Shared traffic shapers and the shaping policies that apply them. |
| `create_traffic_shaper` | Create a shared traffic shaper: a bandwidth cap (and optional guarantee) that create_shaping_policy applies to matching traffic. |
| `create_shaping_policy` | Apply a traffic shaper to matching traffic (firewall/shaping-policy). |
| `delete_traffic_shaper` | Delete a traffic shaper (FortiOS refuses while a shaping policy uses it). |
| `delete_shaping_policy` | Delete a shaping policy. |

</details>

<details><summary><b>Administration: admins, SSL VPN sessions, automation, HA sync, certificate import</b> · 11</summary>

| Tool | What it does |
|---|---|
| `list_admins` | Administrator accounts: profile, trusted hosts, two-factor method and VDOMs. |
| `create_admin` | Create an administrator account. trusted_hosts is required (the audits flag admins reachable from anywhere); 0.0.0.0/0 needs allow_any_host. |
| `delete_admin` | Delete an administrator account. |
| `list_ssl_vpn_sessions` | Users connected through SSL VPN (web mode and tunnel), with their addresses and duration. |
| `disconnect_ssl_vpn_session` | Disconnect an SSL VPN session, by its index from list_ssl_vpn_sessions. |
| `list_automation_stitches` | Automation stitches (trigger → actions), whether each is enabled, and how often it has fired. |
| `test_automation_stitch` | Fire an automation stitch now, as if its trigger happened. |
| `get_ha_sync_status` | Whether HA cluster members have the same configuration: compares each member's configuration checksums and names the parts that differ. |
| `generate_csr` | Generate a key pair on the FortiGate and return a certificate signing request (PEM) to send to a CA. |
| `import_certificate` | Import a certificate from files on this machine (contents are sent to the FortiGate and never shown). kind pem: certificate plus private key files; kind pkcs12: one .p12/.pfx file with its password; kind signed: the CA-signed certificate for a generate_csr request. |
| `import_ca_certificate` | Import a CA certificate (PEM file on this machine) so the FortiGate trusts it, e.g. an internal CA for LDAPS or a remote IPsec peer. |

</details>

<details><summary><b>Devices: the FortiGates this server manages (FORTIGATE_DEVICES)</b> · 1</summary>

| Tool | What it does |
|---|---|
| `list_devices` | The FortiGates this server manages: name, address, VDOM, auth method, whether it is read-only and which is the default for the device argument. check=true also asks each one for its hostname and firmware. |

</details>

<details><summary><b>DNS and DHCP</b> · 15</summary>

| Tool | What it does |
|---|---|
| `get_dns_settings` | System DNS settings: upstream resolvers the FortiGate itself uses and forwards to. |
| `list_dns_servers` | Interfaces where the FortiGate answers DNS queries, and in which mode. |
| `set_dns_server` | Serve DNS on an interface. |
| `delete_dns_server` | Stop serving DNS on an interface. |
| `list_dns_zones` | List local DNS zones (dns-database) with their records. |
| `create_dns_zone` | Create a local DNS zone. view=shadow serves internal clients. |
| `delete_dns_zone` | Delete a local DNS zone and all its records. |
| `add_dns_record` | Add a record to a local DNS zone. |
| `update_dns_record` | Change a record in a local DNS zone in place, by its id (see list_dns_zones), instead of deleting and re-adding it. |
| `delete_dns_record` | Delete a record from a local DNS zone by its id (see list_dns_zones). |
| `list_dhcp_servers` | List DHCP servers with their ranges, options and reservations. |
| `list_dhcp_leases` | Current DHCP leases handed out by the FortiGate. |
| `update_dhcp_server` | Update a DHCP server. |
| `add_dhcp_reservation` | Reserve an IP for a MAC address on a DHCP server (the IP may sit outside the pool). |
| `delete_dhcp_reservation` | Remove a DHCP reservation by its id (see list_dhcp_servers). |

</details>

<details><summary><b>Kubernetes (optional, `K8S_KUBECONFIG`)</b> · 3</summary>

| Tool | What it does |
|---|---|
| `k8s_cluster_overview` | Read the Kubernetes cluster from K8S_KUBECONFIG: nodes with IPs and readiness, LoadBalancer services with their IPs (e.g. Traefik on k3s ServiceLB) and every Ingress or Traefik IngressRoute hostname. |
| `k8s_sync_ingress_dns` | Create FortiGate DNS records for the cluster's Ingress hostnames that fall inside a local zone (e.g. whoami.lab in zone 'lab'), pointing at the IPs the ingress is served on. |
| `k8s_sync_node_addresses` | Keep a FortiGate address object in step with the cluster's node IPs so policies follow the cluster. |

</details>

<details><summary><b>Proxmox VE (optional, `PROXMOX_*`)</b> · 1</summary>

| Tool | What it does |
|---|---|
| `identify_clients` | Every client the FortiGate knows (DHCP leases and ARP entries) matched by MAC address to the Proxmox VM or container that owns it: VMID, name, node, status, bridge and VLAN tag. |

</details>

<details><summary><b>Any FortiOS setting (schema-driven)</b> · 5</summary>

| Tool | What it does |
|---|---|
| `search_api` | Find FortiOS API endpoints by keyword, from the FortiGate's own schema: configuration (cmdb, e.g. 'bgp' -> router/bgp) and live state (monitor, e.g. 'ha peer' -> system/ha-peer). |
| `describe_config` | Describe a configuration endpoint from the FortiGate's schema: whether it is a table (many entries, keyed by mkey) or a single settings object, and each field's type, allowed values, range and default. |
| `get_config` | Read any configuration endpoint: a whole settings object, every entry of a table, or one entry by mkey. |
| `set_config` | Change any configuration endpoint, validated against the FortiGate's schema first: field names, option values, integer ranges, string lengths, and table vs single-object rules. action is update (default), create or delete. |
| `get_monitor` | Read any monitor (live state) endpoint, e.g. system/ha-peer, router/ipv4, vpn/ipsec, user/firewall. |

</details>

<details><summary><b>Raw API</b> · 1</summary>

| Tool | What it does |
|---|---|
| `fortigate_api` | Call any FortiOS REST endpoint directly. path must start with /api/v2/ (cmdb/... for configuration, monitor/... for live state). |

</details>

<!-- TOOLS:END -->

Tools take friendly arguments and build the FortiOS body for you: CIDR (`10.0.0.0/24`) instead of `ip mask`, plain lists (`["port1"]`) instead of `[{"name": "port1"}]`, and booleans instead of `enable`/`disable`. Create and update tools also accept `extra`, merged into the request body as-is, for attributes a tool does not model. Anything without a dedicated tool is reachable through `fortigate_api`.

## Resources and prompts

Besides tools, the server offers MCP **resources** a client can attach without a tool call:

| URI | What |
|---|---|
| `fortigate://status` | Model, serial, firmware, hostname, uptime |
| `fortigate://audit/hardening` | The hardening audit, findings in fix order |
| `fortigate://schema/index` | Every cmdb and monitor endpoint (token must be allowed to list them) |
| `fortigate://config/running` | Running configuration as CLI text, secrets masked (makes a logged backup) |

And **prompts** for the common workflows: `harden_fortigate`, `check_advisory` (paste an advisory), `troubleshoot_flow` (source, destination, port) and `zero_to_firewall`. In Claude Code they appear as `/mcp__fortigate__<name>`.

The audits, `policy_lookup` and `get_system_status` declare an output schema, and every tool result also comes back as `structuredContent` (lists wrapped as `{"results": [...]}`).

## Several FortiGates

<p align="center"><img src="docs/multi-device.svg" alt="One fortigate-mcp-server routing tool calls to lab, branch and prod FortiGates by a device argument; a delete aimed at the read-only prod FortiGate is refused by the server" width="100%"></p>

One server can manage several FortiGates, for example an HA pair's management addresses or a lab beside production. List them in a file and point `FORTIGATE_DEVICES` at it:

```yaml
default: lab
devices:
  lab:
    host: 192.168.150.1
    token_env: FGT_LAB_TOKEN          # read the token from this environment variable
    verify_ssl: ~/.config/fgt-lab-ca.pem
  prod:
    host: fgt.example.com
    token_env: FGT_PROD_TOKEN
    vdom: root
    read_only: true                   # writes to prod are refused, whatever the client asks
```

Every tool then takes an optional `device` argument (the default device when left out), and `list_devices` shows them; `check=true` asks each for its hostname and firmware. Each device has its own read-only switch; `FORTIGATE_READ_ONLY=true` still makes them all read-only, and write tools are hidden only when no device can be written to. Settings: `host`, `port`, `token_env` or `token`, `username` with `password_env` or `password`, `vdom`, `verify_ssl`, `read_only`. A file that holds a token or password inline must be `chmod 600`. Resources read the default device.

## Running over HTTP

stdio is the default and the right choice when Claude and the server run on the same machine. To run the server next to the firewall instead, use Streamable HTTP:

```bash
export FORTIGATE_MCP_TRANSPORT=http
export FORTIGATE_MCP_HTTP_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvx --from git+https://github.com/ry-ops/fortigate-mcp-server@v2.0.0 fortigate-mcp-server
# Streamable HTTP on http://127.0.0.1:8765/mcp (bearer token required)

claude mcp add --transport http fortigate http://127.0.0.1:8765/mcp \
  --header "Authorization: Bearer $FORTIGATE_MCP_HTTP_TOKEN"
```

Every request without the token gets 401. The server listens on loopback unless `FORTIGATE_MCP_HOST` says otherwise, and it won't listen on another address over plain HTTP: give it `FORTIGATE_MCP_TLS_CERT` and `FORTIGATE_MCP_TLS_KEY`, or set `FORTIGATE_MCP_ALLOW_PLAINTEXT=true` when a TLS proxy terminates in front of it. Anyone holding the token can do whatever the FortiGate API token allows, so keep `FORTIGATE_READ_ONLY=true` unless the clients need to write.

## Safety model

| Guard | What it does |
|---|---|
| `FORTIGATE_READ_ONLY=true` | The client refuses every POST, PUT and DELETE before it reaches the FortiGate. The only exception is `backup_config`, whose POST only reads. Tools that can only write aren't listed at all, so they don't take up the client's context; tools that dry-run by default (`set_config`, the sync tools) stay, as does `fortigate_api` for GETs. Pair it with a read-only admin profile so FortiOS enforces the same thing. |
| TLS verification | Certificates are verified by default (`FORTIGATE_VERIFY_SSL`, `PROXMOX_VERIFY_SSL`), optionally against your own CA bundle. Turning it off prints a warning at startup. |
| Argument validation | Every tool call is checked against the tool's input schema before any request is made. |
| Per-device read-only | With `FORTIGATE_DEVICES`, each FortiGate has its own `read_only`; `FORTIGATE_READ_ONLY=true` still applies to all of them. |
| Tool annotations | Every tool declares `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`, so a client can auto-approve reads and ask before deletes. |
| Dry runs | `set_config`, `set_syslog_target`, `set_admin_mfa`, `update_fortiguard`, `create_local_in_policy`, `update_local_in_policy`, `request_acme_certificate`, `upgrade_firmware` and the Kubernetes sync tools show their plan unless `dry_run=false`. `set_config` also validates every field against the FortiGate's own schema first. |
| Confirmation | Steps that are hard to undo need `confirm=true`: `reboot_fortigate`, `restore_config_revision`, `upgrade_firmware`, `rotate_api_key`, `use_admin_certificate`, clearing every session, creating a super_admin, deleting an admin, running an automation stitch's actions, and `activate_vm_eval_license` (which also does nothing on a licensed VM). |
| Backups first | `restore_config_revision`, `reboot_fortigate` and `upgrade_firmware` save a local backup before they act. |
| Checks before writes | `create_port_forward` checks the target policy's interface and destinations before creating the VIP; local-in deny rules that would cut off admin access are refused (`allow_lockout=true` overrides); `delete_admin` refuses the server's own account and the last super_admin; `create_admin` needs trusted hosts; `upgrade_firmware` checks the image is newer and on the upgrade path; wildcard DNS records and edits to read-only built-in profiles are refused up front. |
| Rollback | A VIP that its policy refuses is deleted again, and `delete_port_forward` checks every policy before it changes any and restores them if a later step fails, so nothing is left half-done. |
| Backups on disk | `backup_config` writes only inside `FORTIGATE_BACKUP_DIR`, with mode 600, and never overwrites a file unless asked. |
| HTTP transport | Every request needs the bearer token (32+ characters, compared in constant time); loopback by default, and no plain HTTP on another address without TLS or an explicit opt-in. |
| Secrets | API tokens and the FortiCloud login come from environment variables (or a keychain, see the quick start), never from tool arguments, so they do not end up in chat transcripts. |

## FortiOS 7.6 field notes

Things this server handles because they bit us on a real FortiGate-VM:

- **7.6 dropped `/logincheck`.** Session login is a JSON `POST /api/v2/authentication`, and the CSRF cookie is named `ccsrf_token_<port>_<hash>`. The client does both and logs in again once if the session times out.
- **VIPs cannot share a policy's destinations with ordinary addresses** ("Addresses/groups cannot be mixed with virtual IPs").
- **App-control profiles start with a catch-all pass rule**, so rules appended after it never match. New rules go to the top.
- **DHCP reservations need `action=reserved`.** With the default `assign` the `ip` field does not exist.
- **New DHCP servers can default to `vci-match`** for FortiSwitch/FortiExtender vendor classes, which silently ignores ordinary clients. `update_dhcp_server` takes `vci_match=false`.
- **Local DNS zones cannot hold `*` records.** `add_dns_record` refuses them; `k8s_sync_ingress_dns` writes one record per name instead.
- **An SSL inspection profile does nothing on its own in flow mode.** Traffic is only inspected once a security profile (e.g. application control `default`) is attached; policy tools warn when that is missing.
- **Endpoints moved in 7.6.** FortiView is `monitor/fortiview/realtime-statistics` (the old `statistics` is gone), sessions are `monitor/firewall/sessions`, and config backups are a POST.
- **The setup popup on evaluation VMs** never completes its FortiConverter step. The undocumented `POST /api/v2/monitor/forticonverter/show-in-startup/set` with `{"hide": true}` hides it (`forticonverter_setup_prompt`).
- **Unlicensed VMs** answer most calls with 401, and the GUI goes blank after login, so activate the license through the API (`activate_vm_eval_license`).
- **Log filters fail silently.** FortiOS ignores a comma OR across different fields (`dstip==X,dstport==Y`) or an `&` in a filter, and returns unfiltered rows. `event/<subtype>` endpoints are not scoped to their subtype either. `get_logs` refuses the bad filters and adds the subtype term itself. [docs/threat-hunting.md](docs/threat-hunting.md) shows how to check the FortiGate against a security advisory with the existing tools.

## Configuration

| Variable | Default | |
|---|---|---|
| `FORTIGATE_HOST` | (required) | Hostname or IP |
| `FORTIGATE_PORT` | `443` | HTTPS admin port |
| `FORTIGATE_API_TOKEN` | | REST API admin token (recommended) |
| `FORTIGATE_USERNAME` / `FORTIGATE_PASSWORD` | | Session login, used when no token is set (needed on an unlicensed VM) |
| `FORTIGATE_VDOM` | `root` | VDOM for every call (tools also take `vdom`) |
| `FORTIGATE_VERIFY_SSL` | `true` | Verify the TLS certificate: `true`, `false` (warns at startup) or the path to a CA bundle |
| `FORTIGATE_READ_ONLY` | `false` | Refuse every POST/PUT/DELETE before it reaches the FortiGate. Takes `true`/`false`, `1`/`0`, `yes`/`no` or `on`/`off`; any other value stops the server at startup |
| `FORTIGATE_TIMEOUT` | `30` | Request timeout in seconds |
| `FORTIGATE_TOOLSETS` | all | Offer only some toolsets, comma-separated: `system`, `devices`, `fortiguard`, `firewall`, `nat`, `appctrl`, `profiles`, `security`, `traffic`, `logs`, `network`, `infrastructure`, `identity`, `admin`, `connectivity`, `protection`, `lifecycle`, `operations`, `dns_dhcp`, `config`, `raw`, `k8s`, `pve`. Fewer tools leave the client more context |
| `FORTIGATE_DEVICES` | — | YAML or JSON file listing several FortiGates; every tool then takes a `device` argument (see below). Replaces `FORTIGATE_HOST` and the auth variables |
| `FORTIGATE_MCP_TRANSPORT` | `stdio` | `http` serves MCP over Streamable HTTP instead (see below) |
| `FORTIGATE_MCP_HTTP_TOKEN` | — | Bearer token every HTTP request must carry; 32+ characters, required for `http` |
| `FORTIGATE_MCP_HOST` / `FORTIGATE_MCP_PORT` | `127.0.0.1` / `8765` | Where the HTTP transport listens |
| `FORTIGATE_MCP_TLS_CERT` / `FORTIGATE_MCP_TLS_KEY` | — | Serve HTTPS; required for a non-loopback host unless `FORTIGATE_MCP_ALLOW_PLAINTEXT=true` (a TLS proxy in front) |
| `FORTIGATE_BACKUP_DIR` | working directory | Where `backup_config` writes. Backups are created with mode 600 and never overwrite a file unless asked |
| `K8S_KUBECONFIG` / `K8S_CONTEXT` | | Enables the Kubernetes tools |
| `PROXMOX_HOST`, `PROXMOX_USER`, `PROXMOX_TOKEN_NAME`, `PROXMOX_TOKEN_VALUE`, `PROXMOX_PORT`, `PROXMOX_VERIFY_SSL` | | Enables the Proxmox tools. `PROXMOX_VERIFY_SSL` works like `FORTIGATE_VERIFY_SSL` and defaults to `true` |
| `FORTICLOUD_ACCOUNT` / `FORTICLOUD_PASSWORD` | | Only for `activate_vm_eval_license` (main FortiCloud account, 2FA off) |

Variables can also go in a `.env` file next to the server; see [`.env.example`](.env.example).

## Compatibility

| | Tested | Expected to work |
|---|---|---|
| FortiOS | 7.6.7 (build 3704), FortiGate-VM on KVM/Proxmox, permanent evaluation license | Other 7.6 builds and licensed FortiGate-VMs or appliances. 7.4 and older have not been tested; a few endpoints differ (see the field notes). |
| Python | 3.10, 3.11, 3.12, 3.13, 3.14 (CI) | |
| MCP clients | Claude Code | Claude Desktop, Cursor, VS Code, Windsurf and other MCP clients over stdio or Streamable HTTP |
| Integrations | k3s v1.36 with Traefik; Proxmox VE 9.2 | Other Kubernetes distributions (standard Ingress); Proxmox VE 8.x |

## FAQ

### What is the FortiGate MCP server?
An open-source server that connects AI assistants to Fortinet FortiGate firewalls through the [Model Context Protocol](https://modelcontextprotocol.io). It runs on your machine (or next to the firewall), talks to the FortiGate's REST API with an API token, and gives the assistant 180 tools for reading and changing the firewall. You ask in plain language ("which policy lets this host out?") and the assistant calls the tools.

### Which AI clients does it work with?
Claude Code is tested. Claude Desktop, Cursor, VS Code, Windsurf and any other client that runs stdio MCP servers use the same command (see [other clients](#2-add-it-to-claude-code)), and clients that connect to remote MCP servers can use the [Streamable HTTP transport](#running-over-http).

### Is it safe to let an AI change my firewall?
Start with `FORTIGATE_READ_ONLY=true`: every write is refused before it leaves your machine and write-only tools aren't even listed. Pair it with a read-only admin profile on the FortiGate so FortiOS enforces the same thing. When you allow writes, arguments are schema-checked, risky changes dry-run or need `confirm=true`, known FortiOS traps are refused up front, and a failed port forward rolls back. Your MCP client also asks before each tool call unless you allow it. Details in the [safety model](#safety-model).

### Does it work with the free FortiGate-VM evaluation license?
Yes; that is what it was built on. The permanent evaluation license allows 3 policies, 3 interfaces and 3 static routes, with no FortiGuard services. The tools count what is left, work around the limits (port forwards attach to existing policies, service groups fold ports into one policy) and tell you up front what can't work there. See [built for the free license](#built-for-the-free-license).

### Which FortiOS versions and FortiGate models are supported?
It is tested on FortiOS 7.6.7 on a FortiGate-VM and expected to work on other 7.6 builds, licensed VMs and hardware appliances. FortiOS 7.4 and older haven't been tested; a few endpoints moved in 7.6. See [compatibility](#compatibility).

### Do I need FortiManager or FortiAnalyzer?
No. It talks to each FortiGate's own REST API. To manage several FortiGates from one server, list them in a [devices file](#several-fortigates).

### Can it change a setting that has no dedicated tool?
Yes. `search_api` and `describe_config` find any endpoint and its fields in the FortiGate's own schema, `set_config` validates a change against that schema and dry-runs it first, and `fortigate_api` makes raw REST calls. BGP, SD-WAN rules, VDOMs and HA settings are all reachable that way.

### Where does my firewall data go?
The server talks only to your FortiGate (and, if configured, your Kubernetes and Proxmox APIs). Tool results go to your MCP client and from there to the model it uses, like any MCP server's output. API tokens and passwords come from environment variables or your keychain, never from tool arguments, and the running-config resource masks secrets. Use read-only mode and `FORTIGATE_TOOLSETS` to limit what the assistant can see and do.

### How do I create a FortiGate REST API token?
In the GUI: **System > Administrators > Create New > REST API Admin**, pick a profile, set trusted hosts, and copy the key. The [quick start](#1-create-an-api-token-on-the-fortigate) has the CLI version.

### Is this an official Fortinet product?
No. It is an independent open-source project, not affiliated with or endorsed by Fortinet.

## Releases and versioning

Versions follow [Semantic Versioning](https://semver.org). Every release is tagged and listed on the [releases page](https://github.com/ry-ops/fortigate-mcp-server/releases), and [CHANGELOG.md](CHANGELOG.md) records what changed. Pin a release with `git+https://github.com/ry-ops/fortigate-mcp-server@v2.0.0`; drop the `@v…` to track `main`. The version is in `pyproject.toml` and `fortigate_mcp.__version__`. Pushing a `v*` tag runs the release workflow, which checks that the tag, `pyproject.toml`, this README's pin and the changelog agree, runs the tests and publishes the GitHub release with the changelog section as its notes. Upgrading from 1.x? See [the 2.0.0 notes](CHANGELOG.md#200---2026-12-06) for the few breaking changes.

## Development

```bash
uv sync
uv run pytest
uv run ruff check .
uv run ruff format --check .
FORTIGATE_LIVE=1 uv run pytest -m live    # read-only run against the FortiGate in your .env
python3 scripts/gen_tool_catalog.py        # refresh the tool catalog above
python3 scripts/build_demo_svg.py          # rebuild docs/demo.svg
python3 scripts/build_readme_svgs.py       # rebuild the other animated graphics in docs/
```

CI runs `ruff check`, `ruff format --check`, the tests on Python 3.10 to 3.14, and checks that the tool catalog and the README graphics match the code. Each tool module (`fortigate_mcp/tools/*.py`) has a `TOOLS` list and a `handle()` function; `server.py` registers them, and the Kubernetes and Proxmox modules only when configured.

## Related

- [proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server): the Proxmox VE API as MCP tools, including `deploy_fortigate_vm`.

## Disclaimer

This is an independent project, not affiliated with or endorsed by Fortinet. Fortinet, FortiGate, FortiOS, FortiGuard, FortiCare and FortiCloud are trademarks of Fortinet, Inc.

## License

[MIT](LICENSE)

<!-- org-footer -->
---

<p align="center"><sub>Part of <a href="https://github.com/ry-ops">ry-ops</a> · building the pipes between infrastructure, automation, and observability · built by <a href="https://github.com/ry-ops">ry-ops</a></sub></p>
