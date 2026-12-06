"""Connectivity tools: IPsec, SD-WAN, routing neighbours, IPv6 and policy routes."""

import pytest

from fortigate_mcp.tools import connectivity


async def test_ipsec_status_flags_down_selectors(fgt):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/monitor/vpn/ipsec",
        200,
        {
            "results": [
                {
                    "name": "to-dc",
                    "rgwy": "203.0.113.1",
                    "proxyid": [{"p2name": "a", "status": "up"}, {"p2name": "b", "status": "down"}],
                }
            ]
        },
    )
    out = await connectivity.handle("get_ipsec_status", {}, c)
    assert out["tunnels"][0]["remote_gateway"] == "203.0.113.1"
    assert out["findings"] == [{"tunnel": "to-dc", "detail": "phase 2 down: b"}]


async def test_tunnel_actions(fgt):
    c, rec = fgt
    await connectivity.handle("ipsec_tunnel_action", {"phase1": "to-dc", "phase2": "a", "action": "down"}, c)
    assert rec.requests[-1].url.path.endswith("/vpn/ipsec/tunnel_down") and rec.body() == {
        "p1name": "to-dc",
        "p2name": "a",
    }
    await connectivity.handle("ipsec_tunnel_action", {"phase1": "to-dc", "action": "reset_stats"}, c)
    assert rec.body() == {"p1name": "to-dc"}
    with pytest.raises(ValueError, match="needs phase2"):
        await connectivity.handle("ipsec_tunnel_action", {"phase1": "to-dc", "action": "up"}, c)


async def test_sdwan_and_neighbors_findings(fgt):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/monitor/virtual-wan/members",
        200,
        {"results": [{"interface": "wan2", "link": "down", "status": "up"}]},
    )
    rec.respond(
        "GET",
        "/api/v2/monitor/virtual-wan/health-check",
        200,
        {"results": {"google": {"wan1": {"status": "up", "latency": 9, "sla_targets_met": []}}}},
    )
    out = await connectivity.handle("get_sdwan_status", {}, c)
    assert {f.get("member") for f in out["findings"]} == {"wan1", "wan2"} and "note" not in out
    rec.respond(
        "GET",
        "/api/v2/monitor/router/bgp/neighbors",
        200,
        {"results": [{"neighbor_ip": "10.0.0.2", "state": "Active"}]},
    )
    out = await connectivity.handle("get_routing_neighbors", {}, c)
    assert out["findings"] == [{"bgp_peer": "10.0.0.2", "state": "Active"}]


async def test_ipv6_objects(fgt):
    c, rec = fgt
    await connectivity.handle("create_address6", {"name": "V6-LAN", "ip6": "2001:db8::/64"}, c)
    assert rec.body() == {"name": "V6-LAN", "type": "ipprefix", "ip6": "2001:db8::/64"}
    with pytest.raises(ValueError, match="exactly one"):
        await connectivity.handle("create_address6", {"name": "x", "ip6": "::/0", "fqdn": "a.lab"}, c)
    await connectivity.handle(
        "create_static_route6", {"dst": "::/0", "gateway": "2001:db8::1", "device": "port1"}, c
    )
    assert rec.body() == {"dst": "::/0", "device": "port1", "gateway": "2001:db8::1"}
