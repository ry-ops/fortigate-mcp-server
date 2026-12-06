"""Phase 1 tools: policy and route lookups, sessions, counters, VDOMs and the update tools."""

import pytest

from fortigate_mcp.tools import dns_dhcp, firewall, nat, network, operations

LOOKUP = "/api/v2/monitor/firewall/policy-lookup"


async def test_policy_lookup_builds_fortios_params(fgt):
    c, rec = fgt
    rec.respond("GET", LOOKUP, 200, {"results": {"success": True, "match": True, "policy_id": 1}})
    out = await operations.handle(
        "policy_lookup",
        {"srcintf": "port2", "sourceip": "192.168.150.10", "dest": "1.1.1.1", "destport": 443},
        c,
    )
    assert out["policy_id"] == 1
    p = rec.requests[0].url.params
    assert (p["srcintf"], p["protocol"], p["destport"], p["ipv6"]) == ("port2", "6", "443", "false")


async def test_policy_lookup_explains_no_match_and_needs_a_port(fgt):
    c, rec = fgt
    rec.respond("GET", LOOKUP, 200, {"results": {"success": True, "match": False}})
    out = await operations.handle(
        "policy_lookup",
        {"srcintf": "port2", "sourceip": "10.0.0.1", "dest": "1.1.1.1", "protocol": "icmp"},
        c,
    )
    assert "implicit deny" in out["note"]
    assert rec.requests[0].url.params["icmptype"] == "8"
    with pytest.raises(ValueError, match="needs destport"):
        await operations.handle("policy_lookup", {"srcintf": "port2", "sourceip": "10.0.0.1", "dest": "x"}, c)


async def test_clear_sessions_filters_or_all_with_confirm(fgt):
    c, rec = fgt
    out = await operations.handle("clear_sessions", {"saddr": "10.0.0.5", "protocol": "tcp", "dport": 22}, c)
    assert rec.requests[-1].url.path.endswith("/firewall/session/close-multiple")
    assert (
        rec.body() == {"saddr": "10.0.0.5", "dport": 22, "proto": 6} and out["cleared"]["saddr"] == "10.0.0.5"
    )
    with pytest.raises(ValueError, match="confirm=true"):
        await operations.handle("clear_sessions", {"all": True}, c)
    with pytest.raises(ValueError, match="at least one filter"):
        await operations.handle("clear_sessions", {}, c)
    with pytest.raises(ValueError, match="don't combine"):
        await operations.handle("clear_sessions", {"all": True, "confirm": True, "saddr": "1.1.1.1"}, c)
    await operations.handle("clear_sessions", {"all": True, "confirm": True}, c)
    assert rec.requests[-1].url.path.endswith("/firewall/session/clear_all")


async def test_reset_policy_stats(fgt):
    c, rec = fgt
    await operations.handle("reset_policy_stats", {"policyid": 3}, c)
    assert rec.requests[-1].url.path.endswith("/firewall/policy/clear_counters") and rec.body() == {
        "policy": 3
    }
    await operations.handle("reset_policy_stats", {"all": True}, c)
    assert rec.requests[-1].url.path.endswith("/firewall/policy/reset")
    with pytest.raises(ValueError):
        await operations.handle("reset_policy_stats", {}, c)


async def test_route_lookup_and_vdoms(fgt):
    c, rec = fgt
    rec.respond("GET", "/api/v2/cmdb/system/vdom", 200, {"results": [{"name": "root"}]})
    assert await operations.handle("list_vdoms", {}, c) == [{"name": "root"}]
    await operations.handle("route_lookup", {"destination": "1.1.1.1"}, c)
    assert rec.requests[-1].url.params["destination"] == "1.1.1.1"


async def test_update_tools_send_only_what_changes(fgt):
    c, rec = fgt
    await network.handle("update_static_route", {"seq_num": 2, "dst": "10.1.0.0/16", "status": "disable"}, c)
    assert rec.requests[-1].url.path.endswith("/router/static/2")
    assert rec.body() == {"dst": "10.1.0.0 255.255.0.0", "status": "disable"}
    await firewall.handle("update_service", {"name": "K8S-API", "tcp_portrange": "6443 6444"}, c)
    assert rec.body() == {"tcp-portrange": "6443 6444"}
    await dns_dhcp.handle("update_dns_record", {"zone": "lab", "id": 4, "ip": "192.168.150.20"}, c)
    assert rec.requests[-1].url.path.endswith("/dns-database/lab/dns-entry/4") and rec.body() == {
        "ip": "192.168.150.20"
    }
    with pytest.raises(ValueError, match="wildcard"):
        await dns_dhcp.handle("update_dns_record", {"zone": "lab", "id": 4, "hostname": "*.lab"}, c)
    with pytest.raises(ValueError, match="Nothing to change"):
        await network.handle("update_static_route", {"seq_num": 2}, c)


async def test_update_port_forward_guards_interface_changes(fgt):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/cmdb/firewall/policy",
        200,
        {"results": [{"policyid": 3, "srcintf": [{"name": "port1"}], "dstaddr": [{"name": "VIP-WEB"}]}]},
    )
    with pytest.raises(ValueError, match="Policies \\[3\\]"):
        await nat.handle("update_port_forward", {"name": "VIP-WEB", "extintf": "port3"}, c)
    await nat.handle(
        "update_port_forward", {"name": "VIP-WEB", "mappedport": 8443, "mappedip": "10.0.0.9"}, c
    )
    assert rec.body() == {"mappedip": [{"range": "10.0.0.9"}], "mappedport": "8443"}
