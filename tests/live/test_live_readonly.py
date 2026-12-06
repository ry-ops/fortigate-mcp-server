"""Every read tool against a real FortiGate. Opt-in and read-only.

Run with a FortiGate from the environment, in read-only mode:

    FORTIGATE_LIVE=1 FORTIGATE_READ_ONLY=true FORTIGATE_HOST=... FORTIGATE_API_TOKEN=... \
        uv run pytest -m live -v

Last passed: FortiOS 7.6.7 build 3704, FortiGate-VM64-KVM on the evaluation license, read-only
REST API profile (2026-12-06).
"""

import os

import jsonschema
import pytest

from fortigate_mcp import client as client_mod
from fortigate_mcp import registry
from fortigate_mcp.client import FortiGateClient

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.getenv("FORTIGATE_LIVE") != "1", reason="set FORTIGATE_LIVE=1 to run against a FortiGate"
    ),
]

# Arguments for read tools that need some; the rest run with {}.
ARGS = {
    "get_address": {"name": "all"},
    "get_interface": {"name": "port1"},
    "describe_config": {"endpoint": "router/bgp", "field": "as"},
    "get_config": {"endpoint": "system/global"},
    "get_monitor": {"endpoint": "router/ipv4"},
    "search_api": {"query": "bgp"},
    "search_applications": {"query": "youtube"},
    "get_logs": {"log_type": "event/system", "rows": 1},
    "audit_admin_access": {"check_hashes": False},
    "policy_lookup": {"srcintf": "port2", "sourceip": "192.168.150.10", "dest": "1.1.1.1", "destport": 443},
    "route_lookup": {"destination": "1.1.1.1"},
    "get_service": {"name": "HTTPS"},
    "get_ipsec_status": {},
    "audit_hardening": {"check_hashes": False},
    "get_acme_status": {"name": "Fortinet_Factory"},
}
# Answers that are correct for the unit's license or the token's profile, not failures.
EXPECTED_REFUSALS = ("isn't allowed to list", "needs a FortiGuard", "not licensed", "evaluation license")

READ_TOOLS = [
    (t["name"], mod, t["inputSchema"])
    for ts, mod in registry.TOOLSETS.items()
    if ts not in registry.OPTIONAL
    for t in mod.TOOLS
    if registry.kind(t["name"], t["inputSchema"]) == "read"
]


def test_args_name_read_tools():
    # An ARGS entry for a tool the registry doesn't class as a read never runs.
    assert set(ARGS) <= {name for name, _, _ in READ_TOOLS}


@pytest.fixture
async def fgt_live():
    assert client_mod.FORTIGATE_READ_ONLY, "the live suite only runs with FORTIGATE_READ_ONLY=true"
    c = FortiGateClient()
    await c.authenticate()
    yield c
    await c.close()


@pytest.mark.parametrize(("name", "mod", "schema"), READ_TOOLS, ids=[t[0] for t in READ_TOOLS])
async def test_read_tool(fgt_live, name, mod, schema):
    args = ARGS.get(name, {})
    if name == "get_firewall_policy":
        policies = await fgt_live.get("/api/v2/cmdb/firewall/policy", {"format": "policyid"})
        if not policies.get("results"):
            pytest.skip("no firewall policies")
        args = {"policyid": policies["results"][0]["policyid"]}
    if name == "get_threat_feed_entries":
        feeds = await fgt_live.get("/api/v2/cmdb/system/external-resource", {"format": "name"})
        if not feeds.get("results"):
            pytest.skip("no threat feeds")
        args = {"name": feeds["results"][0]["name"]}
    if name == "diff_config_revisions":
        revisions = (await fgt_live.get("/api/v2/monitor/system/config-revision")).get("results") or {}
        if not revisions.get("revisions"):
            pytest.skip("no saved configuration revisions")
        args = {"from_id": revisions["revisions"][0]["id"]}
    jsonschema.validate(args, schema)
    try:
        out = await mod.handle(name, args, fgt_live)
    except ValueError as e:
        if any(s in str(e) for s in EXPECTED_REFUSALS):
            pytest.skip(str(e))
        raise
    assert out is not None
