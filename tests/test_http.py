"""Streamable HTTP transport: settings checks and the bearer-token gate."""

import httpx
import pytest

from fortigate_mcp import http

TOKEN = "t" * 40


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in (
        "FORTIGATE_MCP_TRANSPORT",
        "FORTIGATE_MCP_HOST",
        "FORTIGATE_MCP_PORT",
        "FORTIGATE_MCP_TLS_CERT",
        "FORTIGATE_MCP_TLS_KEY",
        "FORTIGATE_MCP_ALLOW_PLAINTEXT",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("FORTIGATE_MCP_HTTP_TOKEN", TOKEN)


def test_transport_defaults_to_stdio_and_rejects_unknown(monkeypatch):
    assert http.transport() == "stdio"
    monkeypatch.setenv("FORTIGATE_MCP_TRANSPORT", "sse")
    with pytest.raises(ValueError, match="stdio or http"):
        http.transport()


def test_defaults_are_loopback(monkeypatch):
    s = http.settings_from_env()
    assert s.loopback and s.url == "http://127.0.0.1:8765/mcp"


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"FORTIGATE_MCP_HTTP_TOKEN": "short"}, "at least 32"),
        ({"FORTIGATE_MCP_HOST": "0.0.0.0"}, "isn't loopback"),
        ({"FORTIGATE_MCP_HOST": "10.0.0.5", "FORTIGATE_MCP_TLS_CERT": "/c.pem"}, "both"),
        ({"FORTIGATE_MCP_PORT": "70000"}, "1-65535"),
        ({"FORTIGATE_MCP_PORT": "abc"}, "number"),
    ],
)
def test_unsafe_or_malformed_settings_refuse_to_start(monkeypatch, env, message):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ValueError, match=message):
        http.settings_from_env()


def test_remote_host_allowed_with_tls_or_an_explicit_proxy(monkeypatch):
    monkeypatch.setenv("FORTIGATE_MCP_HOST", "10.0.0.5")
    monkeypatch.setenv("FORTIGATE_MCP_ALLOW_PLAINTEXT", "true")
    assert not http.settings_from_env().loopback
    monkeypatch.delenv("FORTIGATE_MCP_ALLOW_PLAINTEXT")
    monkeypatch.setenv("FORTIGATE_MCP_TLS_CERT", "/c.pem")
    monkeypatch.setenv("FORTIGATE_MCP_TLS_KEY", "/k.pem")
    assert http.settings_from_env().url == "https://10.0.0.5:8765/mcp"


async def test_bearer_gate():
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    app = http.BearerAuth(inner, TOKEN)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
        assert (await c.post("/mcp")).status_code == 401
        assert (await c.post("/mcp", headers={"Authorization": "Bearer wrong"})).status_code == 401
        assert (await c.post("/mcp", headers={"Authorization": f"Bearer {TOKEN}x"})).status_code == 401
        ok = await c.post("/mcp", headers={"Authorization": f"Bearer {TOKEN}"})
        assert ok.status_code == 200 and ok.text == "ok"
