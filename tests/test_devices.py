"""Several FortiGates from one server (FORTIGATE_DEVICES)."""

import json
import os

import httpx
import pytest
from mcp.types import CallToolRequestParams

from fortigate_mcp import client as client_mod
from fortigate_mcp import devices, registry, server
from fortigate_mcp.tools import devices as device_tools


def doc(**devs):
    return {"default": next(iter(devs)), "devices": devs}


def test_parse_reads_secrets_from_the_environment(monkeypatch):
    monkeypatch.setenv("LAB_TOKEN", "abc")
    configs, default = devices.parse(
        {
            "default": "lab",
            "devices": {
                "lab": {"host": "10.0.0.1", "token_env": "LAB_TOKEN", "read_only": True},
                "dc": {"host": "dc.example", "username": "mcp", "password": "pw"},
            },
        },
        inline_secrets_ok=True,
    )
    lab = configs[0]
    assert (
        default == "lab"
        and lab.token == "abc"
        and lab.read_only
        and lab.vdom == "root"
        and lab.verify_ssl is True
    )
    assert configs[1].username == "mcp" and configs[1].password == "pw"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"devices": {}}, "at least one device"),
        (doc(**{"bad name": {"host": "h", "token": "t"}}), "letters, digits"),
        (doc(lab={"token": "t"}), "host is required"),
        (doc(lab={"host": "h"}), "token_env"),
        (doc(lab={"host": "h", "token_env": "NOT_SET_ANYWHERE"}), "is empty"),
        (doc(lab={"host": "h", "token": "t", "colour": "blue"}), "unknown setting"),
        (doc(lab={"host": "h", "token": "t", "read_only": "yes"}), "true or false"),
        ({"default": "other", "devices": {"lab": {"host": "h", "token": "t"}}}, "isn't one of the devices"),
    ],
)
def test_parse_refuses_bad_files(data, message):
    with pytest.raises(ValueError, match=message):
        devices.parse(data, inline_secrets_ok=True)


def test_inline_secrets_need_a_private_file(tmp_path):
    f = tmp_path / "devices.yaml"
    f.write_text("devices:\n  lab:\n    host: 10.0.0.1\n    token: secret\n")
    os.chmod(f, 0o644)
    with pytest.raises(ValueError, match="chmod 600"):
        devices.load(str(f))
    os.chmod(f, 0o600)
    configs, _ = devices.load(str(f))
    assert configs[0].token == "secret"


def test_device_argument_added_to_every_tool():
    tools, _, _ = registry.build(False, ["system", "devices"], ["lab", "dc"], "lab")
    for t in tools:
        assert t.input_schema["properties"]["device"]["enum"] == ["lab", "dc"]
    tools, _, _ = registry.build(False, ["system"])
    assert all("device" not in t.input_schema["properties"] for t in tools)


def recorder_client(cfg):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(
            200, json={"status": "success", "version": "v7.6.7", "results": {"hostname": cfg.name}}
        )

    c = client_mod.FortiGateClient(cfg)
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return c, seen


async def test_calls_go_to_the_chosen_device_and_respect_its_read_only(monkeypatch):
    monkeypatch.setattr(client_mod, "FORTIGATE_READ_ONLY", False)
    lab, lab_seen = recorder_client(
        client_mod.DeviceConfig(name="lab", host="10.0.0.1", token="a", vdom="v1")
    )
    dc, dc_seen = recorder_client(
        client_mod.DeviceConfig(name="dc", host="10.0.0.2", token="b", read_only=True)
    )
    monkeypatch.setattr(server, "CLIENTS", {"lab": lab, "dc": dc})
    monkeypatch.setattr(server, "DEFAULT_DEVICE", "lab")
    for name in ("get_system_status", "delete_address"):
        monkeypatch.setitem(
            server.SCHEMAS, name, registry.with_device(server.SCHEMAS[name], ["lab", "dc"], "lab")
        )

    async def call(name, args):
        res = await server.call_tool(None, CallToolRequestParams(name=name, arguments=args))
        return res.is_error, json.loads(res.content[0].text)

    err, out = await call("get_system_status", {"device": "dc"})
    assert not err and out["hostname"] == "dc" and len(dc_seen) >= 1 and not lab_seen
    assert dc_seen[0].headers["authorization"] == "Bearer b"
    err, out = await call("get_system_status", {})
    assert out["hostname"] == "lab" and lab_seen[0].url.params["vdom"] == "v1"
    err, out = await call("delete_address", {"name": "x", "device": "dc"})
    assert err and "device dc" in out["error"]
    err, out = await call("get_system_status", {"device": "nope"})
    assert err and "Input validation error" in out["error"]


async def test_list_devices(monkeypatch):
    lab, _ = recorder_client(client_mod.DeviceConfig(name="lab", host="10.0.0.1", token="a"))
    dc, _ = recorder_client(
        client_mod.DeviceConfig(name="dc", host="10.0.0.2", username="u", password="p", read_only=True)
    )
    monkeypatch.setattr(device_tools, "CLIENTS", {"lab": lab, "dc": dc})
    monkeypatch.setattr(device_tools, "DEFAULT", "lab")
    rows = await device_tools.handle("list_devices", {"check": True}, lab)
    assert rows[0]["default"] and not rows[1]["default"] and rows[0]["host"] == "10.0.0.1:443"
    assert rows[1]["auth"] == "session" and rows[1]["read_only"] and rows[1]["hostname"] == "dc"
    assert rows[0]["version"] == "v7.6.7"
