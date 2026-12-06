"""Infrastructure tools: VLANs, zones, DHCP servers, IP pools, schedules, shaping."""

import pytest

from fortigate_mcp.tools import infrastructure as infra

IFACE = "/api/v2/cmdb/system/interface"
LICENSE = "/api/v2/monitor/license/status"
EVAL = {"results": {"vm": {"status": "vm_eval", "valid": True}}}


def posts(rec):
    return [(r.url.path, rec.body(i)) for i, r in enumerate(rec.requests) if r.method == "POST"]


async def test_vlan_refuses_when_eval_interface_slots_are_full(fgt):
    c, rec = fgt
    rec.respond("GET", LICENSE, 200, EVAL)
    ifaces = [
        {"name": "port1", "type": "physical", "mode": "dhcp", "ip": "0.0.0.0 0.0.0.0", "vdom": "root"},
        {"name": "port2", "type": "physical", "ip": "192.168.150.1 255.255.255.0", "vdom": "root"},
        {"name": "vlan10", "type": "vlan", "interface": "port2", "vlanid": 10},
    ]
    rec.respond("GET", IFACE, 200, {"results": ifaces})
    with pytest.raises(ValueError, match="already exists on port2 as vlan10"):
        await infra.handle("create_vlan", {"name": "v10b", "parent": "port2", "vlan_id": 10}, c)
    with pytest.raises(ValueError, match="allows 3 interfaces"):
        await infra.handle("create_vlan", {"name": "vlan20", "parent": "port2", "vlan_id": 20}, c)
    assert posts(rec) == []


async def test_vlan_body_and_weak_access_warning(fgt):
    c, rec = fgt
    rec.respond("GET", LICENSE, 200, {"results": {"vm": {"status": "vm_valid", "valid": True}}})
    rec.respond("GET", IFACE, 200, {"results": [{"name": "port2", "type": "physical", "vdom": "root"}]})
    out = await infra.handle(
        "create_vlan",
        {
            "name": "vlan20",
            "parent": "port2",
            "vlan_id": 20,
            "ip": "192.168.20.1/24",
            "allowaccess": ["ping", "http"],
        },
        c,
    )
    assert posts(rec)[-1] == (
        IFACE,
        {
            "name": "vlan20",
            "type": "vlan",
            "interface": "port2",
            "vlanid": 20,
            "vdom": "root",
            "role": "lan",
            "ip": "192.168.20.1 255.255.255.0",
            "allowaccess": "ping http",
        },
    )
    assert "http" in out["warning"]


async def test_delete_vlan_only_deletes_vlans(fgt):
    c, rec = fgt
    rec.respond("GET", f"{IFACE}/port2", 200, {"results": [{"name": "port2", "type": "physical"}]})
    with pytest.raises(ValueError, match="not a VLAN"):
        await infra.handle("delete_vlan", {"name": "port2"}, c)


async def test_zone_names_policies_that_block_it(fgt):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/cmdb/firewall/policy",
        200,
        {
            "results": [
                {
                    "policyid": 1,
                    "name": "LAN-to-WAN",
                    "srcintf": [{"name": "port2"}],
                    "dstintf": [{"name": "port1"}],
                }
            ]
        },
    )
    with pytest.raises(ValueError, match="port2 in policies 1:LAN-to-WAN"):
        await infra.handle("create_zone", {"name": "inside", "interfaces": ["port2", "vlan20"]}, c)
    await infra.handle("create_zone", {"name": "inside", "interfaces": ["vlan20", "vlan30"]}, c)
    assert posts(rec)[-1][1] == {
        "name": "inside",
        "intrazone": "deny",
        "interface": [{"interface-name": "vlan20"}, {"interface-name": "vlan30"}],
    }


async def test_dhcp_server_checks_subnet_and_duplicates(fgt):
    c, rec = fgt
    rec.respond(
        "GET", f"{IFACE}/vlan20", 200, {"results": [{"name": "vlan20", "ip": "192.168.20.1 255.255.255.0"}]}
    )
    with pytest.raises(ValueError, match="inside vlan20's subnet"):
        await infra.handle(
            "create_dhcp_server",
            {"interface": "vlan20", "start_ip": "192.168.20.100", "end_ip": "192.168.21.5"},
            c,
        )
    with pytest.raises(ValueError, match="own address"):
        await infra.handle(
            "create_dhcp_server",
            {"interface": "vlan20", "start_ip": "192.168.20.1", "end_ip": "192.168.20.50"},
            c,
        )
    rec.respond("GET", "/api/v2/cmdb/system.dhcp/server", 200, {"results": [{"id": 1, "interface": "port2"}]})
    out = await infra.handle(
        "create_dhcp_server",
        {"interface": "vlan20", "start_ip": "192.168.20.100", "end_ip": "192.168.20.200"},
        c,
    )
    body = posts(rec)[-1][1]
    assert (
        body["id"] == 2 and body["netmask"] == "255.255.255.0" and body["default-gateway"] == "192.168.20.1"
    )
    assert body["ip-range"] == [{"id": 1, "start-ip": "192.168.20.100", "end-ip": "192.168.20.200"}]
    assert body["dns-service"] == "local" and out["subnet"] == "192.168.20.0/24"
    rec.respond(
        "GET", "/api/v2/cmdb/system.dhcp/server", 200, {"results": [{"id": 2, "interface": "vlan20"}]}
    )
    with pytest.raises(ValueError, match="already has DHCP server 2"):
        await infra.handle(
            "create_dhcp_server",
            {"interface": "vlan20", "start_ip": "192.168.20.100", "end_ip": "192.168.20.200"},
            c,
        )


async def test_schedules_validate_times(fgt):
    c, rec = fgt
    with pytest.raises(ValueError, match="hh:mm"):
        await infra.handle(
            "create_schedule", {"name": "s", "kind": "recurring", "start": "9am", "end": "17:00"}, c
        )
    with pytest.raises(ValueError, match="after start"):
        await infra.handle(
            "create_schedule",
            {"name": "s", "kind": "onetime", "start": "2027/01/02 10:00", "end": "2027/01/01 10:00"},
            c,
        )
    out = await infra.handle(
        "create_schedule",
        {
            "name": "nights",
            "kind": "recurring",
            "days": ["friday", "saturday"],
            "start": "22:00",
            "end": "06:00",
        },
        c,
    )
    assert rec.body() == {"name": "nights", "start": "22:00", "end": "06:00", "day": "friday saturday"}
    assert "midnight" in out["note"]


async def test_shaping_policy_needs_an_existing_shaper(fgt):
    c, rec = fgt
    with pytest.raises(ValueError, match="guaranteed"):
        await infra.handle("create_traffic_shaper", {"name": "x", "maximum": 10, "guaranteed": 20}, c)
    rec.respond("GET", "/api/v2/cmdb/firewall.shaper/traffic-shaper", 200, {"results": [{"name": "50M"}]})
    with pytest.raises(ValueError, match="No traffic shaper named nope"):
        await infra.handle("create_shaping_policy", {"name": "p", "dstintf": ["port1"], "shaper": "nope"}, c)
    await infra.handle(
        "create_shaping_policy", {"name": "p", "dstintf": ["port1"], "reverse_shaper": "50M"}, c
    )
    body = rec.body()
    assert (
        body["traffic-shaper-reverse"] == "50M"
        and body["srcaddr"] == [{"name": "all"}]
        and "traffic-shaper" not in body
    )
