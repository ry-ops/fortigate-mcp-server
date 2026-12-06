"""MCP resources, prompts and structured tool output."""

import json

import pytest

from fortigate_mcp import extras, registry, server


async def test_resources_list_and_mask_secrets(fgt, monkeypatch):
    c, _ = fgt

    async def backup(_client, _v):
        return 'config system admin\n    edit "admin"\n        set password ENC SH2secret\n    next\nend\n'

    monkeypatch.setattr(extras.system, "_backup_text", backup)
    assert {r.uri for r in extras.RESOURCES} >= {"fortigate://status", "fortigate://config/running"}
    out = await extras.read_resource("fortigate://config/running", c)
    assert "SH2secret" not in out.text and "set password <set>" in out.text
    with pytest.raises(ValueError, match="Unknown resource"):
        await extras.read_resource("fortigate://nope", c)


def test_prompts_fill_arguments_and_require_the_required_ones():
    assert set(extras.PROMPTS) == {
        "harden_fortigate",
        "check_advisory",
        "troubleshoot_flow",
        "zero_to_firewall",
    }
    text = extras.get_prompt(
        "troubleshoot_flow", {"source": "10.0.0.5", "destination": "1.1.1.1", "port": "443"}
    )
    body = text.messages[0].content.text
    assert "10.0.0.5" in body and "Incoming interface: (not given)" in body
    with pytest.raises(ValueError, match="needs advisory"):
        extras.get_prompt("check_advisory", {})


def test_prompts_name_only_real_tools():
    tools = {t["name"] for mod in registry.TOOLSETS.values() for t in mod.TOOLS}
    for _, template in extras.PROMPTS.values():
        for word in set(__import__("re").findall(r"\b[a-z]+_[a-z_0-9]+\b", template)):
            if word.startswith(("audit_", "get_", "list_", "create_", "update_", "add_", "set_", "diff_")):
                assert word in tools, word


def test_structured_output_wraps_lists_and_skips_errors():
    assert server._text([1, 2]).structured_content == {"results": [1, 2]}
    assert server._text({"a": 1}).structured_content == {"a": 1}
    assert server._text({"error": "x"}, error=True).structured_content is None
    assert json.loads(server._text([1]).content[0].text) == [1]


def test_output_schemas_attached_to_known_tools():
    tools, _, _ = registry.build(False, list(registry.TOOLSETS))
    by_name = {t.name: t for t in tools}
    for name in registry.OUTPUT_SCHEMAS:
        assert by_name[name].output_schema == registry.OUTPUT_SCHEMAS[name]
