"""Tool registry: annotations, read-only hiding and toolsets."""

import pytest

from fortigate_mcp import registry


def _by_name(tools):
    return {t.name: t for t in tools}


def test_every_tool_is_annotated_and_reads_are_read_only():
    tools, owner, hidden = registry.build(False, list(registry.TOOLSETS))
    assert hidden == [] and len(owner) == len(tools)
    by = _by_name(tools)
    assert all(t.annotations is not None and t.annotations.title for t in tools)
    assert by["list_firewall_policies"].annotations.read_only_hint is True
    assert by["audit_hardening"].annotations.read_only_hint is True
    delete = by["delete_firewall_policy"].annotations
    assert delete.read_only_hint is False and delete.destructive_hint is True
    create = by["create_address"].annotations
    assert create.destructive_hint is False and create.idempotent_hint is False
    assert by["update_fortiguard"].annotations.open_world_hint is True
    assert by["get_system_status"].annotations.open_world_hint is False


def test_read_only_mode_hides_tools_that_can_only_write():
    tools, _, hidden = registry.build(True, list(registry.TOOLSETS))
    names = set(_by_name(tools))
    for kept in ("get_logs", "backup_config", "set_config", "fortigate_api", "forticonverter_setup_prompt"):
        assert kept in names
    for gone in (
        "create_firewall_policy",
        "delete_port_forward",
        "update_interface",
        "activate_vm_eval_license",
    ):
        assert gone not in names and gone in hidden
    assert all(registry.kind(t.name, t.input_schema) != "write" for t in tools)


def test_toolsets_limit_the_modules(monkeypatch):
    tools, _, _ = registry.build(False, registry.parse_toolsets("logs, NAT"))
    assert set(_by_name(tools)) == {t["name"] for t in registry.logs.TOOLS + registry.nat.TOOLS}
    assert registry.parse_toolsets("") == list(registry.TOOLSETS)
    with pytest.raises(ValueError, match="unknown toolset.*bogus"):
        registry.parse_toolsets("logs,bogus")


def test_unconfigured_integrations_are_left_out(monkeypatch):
    monkeypatch.setitem(registry.OPTIONAL, "k8s", lambda: False)
    tools, _, _ = registry.build(False, ["k8s", "logs"])
    assert not any(t.name.startswith("k8s_") for t in tools)


def test_lookups_stay_in_read_only_mode():
    # They only ask FortiOS a question; hiding them in read-only mode was a bug.
    tools, _, hidden = registry.build(True, list(registry.TOOLSETS))
    names = {t.name for t in tools}
    assert {"policy_lookup", "route_lookup"} <= names
    assert not {"policy_lookup", "route_lookup"} & set(hidden)
