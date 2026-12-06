"""Edge cases from the 2026-12 review: argument checks before writes, address types, filters, caches."""

import json

import httpx
import pytest

from fortigate_mcp.tools import appctrl, config, firewall, raw, traffic

ADDRESS = "/api/v2/cmdb/firewall/address"


async def test_app_control_position_is_checked_before_anything_is_created(fgt):
    c, rec = fgt
    with pytest.raises(ValueError, match="position must be top or bottom"):
        await appctrl.handle(
            "add_app_control_rule", {"profile": "default", "categories": ["P2P"], "position": "middle"}, c
        )
    assert not any(r.method in ("POST", "PUT") for r in rec.requests)


async def test_update_address_changes_its_type(fgt):
    c, rec = fgt
    await firewall.handle("update_address", {"name": "WEB", "subnet": "10.0.0.0/24"}, c)
    assert rec.body() == {"type": "ipmask", "subnet": "10.0.0.0 255.255.255.0"}
    await firewall.handle("update_address", {"name": "WEB", "end_ip": "10.0.0.9"}, c)
    assert rec.body() == {"type": "iprange", "end-ip": "10.0.0.9"}
    with pytest.raises(ValueError, match="not subnet and fqdn"):
        await firewall.handle("update_address", {"name": "WEB", "subnet": "10.0.0.0/24", "fqdn": "x.lab"}, c)
    with pytest.raises(ValueError, match="both start_ip and end_ip"):
        await firewall.handle("create_address", {"name": "R", "start_ip": "10.0.0.1"}, c)


async def test_move_policy_checks_before_and_after_by_presence(fgt):
    c, rec = fgt
    with pytest.raises(ValueError, match="exactly one"):
        await firewall.handle("move_firewall_policy", {"policyid": 2, "before": 1, "after": 3}, c)
    await firewall.handle("move_firewall_policy", {"policyid": 2, "after": 0}, c)
    assert rec.requests[-1].url.params["after"] == "0"


async def test_fortiview_filter_values_are_json_encoded(fgt):
    c, rec = fgt
    rec.respond("GET", "/api/v2/monitor/fortiview/realtime-statistics", 200, {"results": {"details": []}})
    await traffic.handle("get_top_traffic", {"srcaddr": 'a"b'}, c)
    assert json.loads(rec.requests[0].url.params["srcaddr"]) == {"value": 'a"b'}


async def test_fortigate_api_masks_secrets_and_keeps_query_in_path(fgt):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/cmdb/system/admin",
        200,
        {"results": [{"name": "admin", "password": "ENC PB2abc", "comments": "ENCLOSED"}]},
    )
    out = await raw.handle(
        "fortigate_api", {"method": "GET", "path": "/api/v2/cmdb/system/admin?format=name"}, c
    )
    assert out["results"] == [{"name": "admin", "password": "<set>", "comments": "ENCLOSED"}]
    assert rec.requests[0].url.params["format"] == "name"
    with pytest.raises(ValueError, match="/api/v2/"):
        await raw.handle("fortigate_api", {"method": "GET", "path": "https://evil.test/api/v2/x"}, c)


async def test_schema_cache_expires(fgt, monkeypatch):
    c, rec = fgt
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(200, json={"results": [{"path": "log", "name": "setting", "schema": {}}]})

    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    clock = [1000.0]
    monkeypatch.setattr(config.time, "monotonic", lambda: clock[0])
    await config._cmdb_index(c, {})
    await config._cmdb_index(c, {})
    assert len(calls) == 1
    clock[0] += config.SCHEMA_TTL + 1
    await config._cmdb_index(c, {})
    assert len(calls) == 2


def test_kubeconfig_skipping_tls_checks_warns(tmp_path, capsys):
    from fortigate_mcp.integrations import kube

    cfg = tmp_path / "kubeconfig"
    cfg.write_text(
        "current-context: lab\n"
        "contexts: [{name: lab, context: {cluster: k3s, user: u}}]\n"
        "clusters: [{name: k3s, cluster: {server: 'https://10.0.0.1:6443', insecure-skip-tls-verify: true}}]\n"
        "users: [{name: u, user: {token: t}}]\n"
    )
    kube.KubeClient(str(cfg))
    assert "insecure-skip-tls-verify" in capsys.readouterr().err
