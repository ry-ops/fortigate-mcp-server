"""Access and identity tools: local-in lockout guard, API keys, firewall users, bans."""

import pytest

from fortigate_mcp import client as client_mod
from fortigate_mcp.tools import identity

LOCAL_IN = "/api/v2/cmdb/firewall/local-in-policy"


@pytest.fixture
def mgmt(fgt, monkeypatch):
    c, rec = fgt
    monkeypatch.setattr(client_mod, "FORTIGATE_HOST", "10.88.145.214")
    rec.respond(
        "GET",
        "/api/v2/cmdb/system/interface",
        200,
        {
            "results": [
                {"name": "port1", "ip": "10.88.145.214 255.255.255.0"},
                {"name": "port2", "ip": "192.168.150.1 255.255.255.0"},
            ]
        },
    )
    rec.respond(
        "GET",
        "/api/v2/cmdb/firewall/address/MGMT",
        200,
        {"results": [{"name": "MGMT", "type": "ipmask", "subnet": "10.88.145.0 255.255.255.0"}]},
    )
    return c, rec


def _writes(rec):
    return [r for r in rec.requests if r.method in ("POST", "PUT", "DELETE")]


async def test_deny_from_everywhere_on_the_management_interface_is_refused(mgmt):
    c, rec = mgmt
    out = await identity.handle(
        "create_local_in_policy",
        {"intf": ["port1"], "srcaddr": ["all"], "service": ["HTTPS"], "dry_run": False},
        c,
    )
    assert "refused" in out and "every address on interface port1" in out["lockout_risk"][0]
    assert _writes(rec) == []


async def test_management_ip_is_checked_against_address_objects(mgmt):
    c, rec = mgmt
    covered = await identity.handle(
        "create_local_in_policy", {"intf": ["port1"], "srcaddr": ["MGMT"], "management_ip": "10.88.145.50"}, c
    )
    assert "refused" in covered
    elsewhere = await identity.handle(
        "create_local_in_policy",
        {"intf": ["port1"], "srcaddr": ["MGMT"], "management_ip": "172.16.0.9", "dry_run": False},
        c,
    )
    assert "refused" not in elsewhere and rec.requests[-1].method == "POST"
    assert rec.body()["srcaddr"] == [{"name": "MGMT"}] and rec.body()["action"] == "deny"


async def test_other_interfaces_services_accepts_and_dry_run_are_safe(mgmt):
    c, rec = mgmt
    for rule in (
        {"intf": ["port2"], "srcaddr": ["all"]},
        {"intf": ["port1"], "srcaddr": ["all"], "service": ["DNS"]},
        {"intf": ["port1"], "srcaddr": ["all"], "action": "accept"},
    ):
        out = await identity.handle("create_local_in_policy", rule, c)
        assert out.get("dry_run") is True and "lockout_risk" not in out
    assert _writes(rec) == []
    forced = await identity.handle(
        "create_local_in_policy",
        {"intf": ["any"], "srcaddr": ["all"], "allow_lockout": True, "dry_run": False},
        c,
    )
    assert forced["lockout_risk"] and _writes(rec)


async def test_editing_a_comment_skips_the_check(mgmt):
    c, rec = mgmt
    rec.respond(
        "GET",
        f"{LOCAL_IN}/1",
        200,
        {
            "results": [
                {
                    "policyid": 1,
                    "intf": [{"name": "any"}],
                    "srcaddr": [{"name": "all"}],
                    "action": "deny",
                    "service": [{"name": "ALL"}],
                }
            ]
        },
    )
    out = await identity.handle(
        "update_local_in_policy", {"policyid": 1, "comments": "x", "dry_run": False}, c
    )
    assert "refused" not in out and rec.requests[-1].method == "PUT"
    out = await identity.handle("update_local_in_policy", {"policyid": 1, "status": "enable"}, c)
    assert "refused" in out


async def test_rotate_key_needs_confirm_and_lists_say_what_is_hidden(fgt):
    c, rec = fgt
    with pytest.raises(ValueError, match="confirm=true"):
        await identity.handle("rotate_api_key", {"api_user": "mcp-api"}, c)
    rec.respond(
        "POST", "/api/v2/monitor/system/api-user/generate-key", 200, {"results": {"access_token": "new"}}
    )
    out = await identity.handle("rotate_api_key", {"api_user": "mcp-api", "confirm": True, "expiry": 90}, c)
    assert out["result"] == {"access_token": "new"} and rec.body() == {"api-user": "mcp-api", "expiry": 90}
    rec.respond("GET", "/api/v2/cmdb/system/api-user", 200, {"matched_count": 2, "results": [{"name": "a"}]})
    assert (await identity.handle("list_api_users", {}, c))["hidden"] == 1


async def test_bans_and_deauth(fgt):
    c, rec = fgt
    await identity.handle("ban_ips", {"ips": ["203.0.113.9"], "expiry": 3600}, c)
    assert rec.body() == {"ip_addresses": ["203.0.113.9"], "expiry": 3600}
    await identity.handle("unban_ips", {"all": True}, c)
    assert rec.requests[-1].url.path.endswith("/user/banned/clear_all")
    with pytest.raises(ValueError, match="Give ips"):
        await identity.handle("unban_ips", {}, c)
    rec.respond(
        "GET",
        "/api/v2/monitor/user/firewall",
        200,
        {"results": [{"type": "auth_user", "id": 7, "ipaddr": "10.0.0.5", "username": "bob"}]},
    )
    out = await identity.handle("deauth_firewall_users", {"ip": "10.0.0.5"}, c)
    assert out["logged_out"] == ["bob"] and rec.body() == {
        "user_type": "auth_user",
        "id": 7,
        "ip": "10.0.0.5",
        "ip_version": "ip4",
    }
    with pytest.raises(ValueError, match="No authenticated"):
        await identity.handle("deauth_firewall_users", {"ip": "10.0.0.9"}, c)
