"""Client behaviour: read-only mode, auth headers, VDOM, error details, session login."""

import httpx
import pytest

from fortigate_mcp import client as client_mod
from fortigate_mcp.client import FortiGateAPIError


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
async def test_read_only_blocks_writes(monkeypatch, fgt, method):
    c, rec = fgt
    monkeypatch.setattr(client_mod, "FORTIGATE_READ_ONLY", True)
    with pytest.raises(PermissionError, match="Read-only mode"):
        await c.request(method, "/api/v2/cmdb/firewall/policy/1")
    assert rec.requests == []


async def test_read_only_allows_get(monkeypatch, fgt):
    c, rec = fgt
    monkeypatch.setattr(client_mod, "FORTIGATE_READ_ONLY", True)
    await c.get("/api/v2/cmdb/firewall/policy")
    assert [r.method for r in rec.requests] == ["GET"]


async def test_token_header_and_default_vdom(fgt):
    c, rec = fgt
    await c.get("/api/v2/monitor/system/status")
    req = rec.requests[0]
    assert req.headers["Authorization"] == "Bearer tok"
    assert req.url.params["vdom"] == "root"


async def test_explicit_vdom_and_none_params_dropped(fgt):
    c, rec = fgt
    await c.get("/api/v2/cmdb/firewall/address", {"vdom": "lab", "filter": None})
    params = rec.requests[0].url.params
    assert params["vdom"] == "lab"
    assert "filter" not in params


async def test_error_includes_fortios_cli_error(fgt):
    c, rec = fgt
    rec.respond(
        "POST",
        "/api/v2/cmdb/system/dns-database",
        500,
        {"status": "error", "error": -651, "cli_error": ["hostname is not a valid dns name."]},
    )
    with pytest.raises(FortiGateAPIError) as exc:
        await c.post("/api/v2/cmdb/system/dns-database", {"name": "lab"})
    assert exc.value.status == 500
    assert "hostname is not a valid dns name" in str(exc.value)
    assert "error=-651" in str(exc.value)


async def test_session_login_uses_json_auth_and_csrf_cookie(monkeypatch):
    monkeypatch.setattr(client_mod, "FORTIGATE_HOST", "fgt.test")
    monkeypatch.setattr(client_mod, "FORTIGATE_API_TOKEN", "")
    monkeypatch.setattr(client_mod, "FORTIGATE_USERNAME", "admin")
    monkeypatch.setattr(client_mod, "FORTIGATE_PASSWORD", "pw")
    monkeypatch.setattr(client_mod, "FORTIGATE_READ_ONLY", False)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/api/v2/authentication" and request.method == "POST":
            return httpx.Response(
                200,
                json={"status": 6, "status_message": "LOGIN_SUCCESS"},
                headers={"set-cookie": 'ccsrf_token_443_abc="CSRF123"; path=/'},
            )
        return httpx.Response(200, json={"status": "success"})

    c = client_mod.FortiGateClient()
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await c.authenticate()
    await c.put("/api/v2/cmdb/firewall/policy/1", {"status": "disable"})
    assert seen[0].url.path == "/api/v2/authentication"
    assert seen[1].headers["X-CSRFTOKEN"] == "CSRF123"
    assert "Authorization" not in seen[1].headers


async def test_session_login_failure_raises(monkeypatch):
    monkeypatch.setattr(client_mod, "FORTIGATE_HOST", "fgt.test")
    monkeypatch.setattr(client_mod, "FORTIGATE_API_TOKEN", "")
    monkeypatch.setattr(client_mod, "FORTIGATE_USERNAME", "admin")
    monkeypatch.setattr(client_mod, "FORTIGATE_PASSWORD", "wrong")
    c = client_mod.FortiGateClient()
    c.client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"status": -1, "status_message": "LOGIN_FAILED"})
        )
    )
    with pytest.raises(FortiGateAPIError, match="LOGIN_FAILED"):
        await c.authenticate()


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, True),
        ("", True),
        ("true", True),
        ("1", True),
        ("false", False),
        ("FALSE", False),
        ("0", False),
        ("off", False),
        ("/etc/fgt-ca.pem", "/etc/fgt-ca.pem"),
    ],
)
def test_tls_verify_defaults_on(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv("X_VERIFY_SSL", raising=False)
    else:
        monkeypatch.setenv("X_VERIFY_SSL", value)
    assert client_mod.tls_verify("X_VERIFY_SSL") == expected


def test_ssl_verify_warns_when_off(capsys):
    assert client_mod.ssl_verify(False, "X_VERIFY_SSL") is False
    assert "X_VERIFY_SSL=false" in capsys.readouterr().err
    assert client_mod.ssl_verify(True, "X_VERIFY_SSL") is True
    assert capsys.readouterr().err == ""


def test_ssl_verify_ca_bundle(tmp_path):
    import certifi

    ctx = client_mod.ssl_verify(certifi.where(), "X_VERIFY_SSL")
    assert ctx.verify_mode.name == "CERT_REQUIRED" and ctx.check_hostname
    with pytest.raises(ValueError, match="CA bundle not found"):
        client_mod.ssl_verify(str(tmp_path / "missing.pem"), "X_VERIFY_SSL")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", False),
        ("true", True),
        ("1", True),
        ("YES", True),
        (" on ", True),
        ("false", False),
        ("0", False),
        ("no", False),
        ("Off", False),
    ],
)
def test_env_flag_accepts_the_usual_forms(monkeypatch, raw, expected):
    monkeypatch.setenv("X_FLAG", raw)
    assert client_mod.env_flag("X_FLAG", False) is expected


def test_env_flag_rejects_anything_else(monkeypatch):
    monkeypatch.setenv("X_FLAG", "maybe")
    with pytest.raises(ValueError, match="X_FLAG='maybe'"):
        client_mod.env_flag("X_FLAG", False)


@pytest.mark.parametrize(
    ("raw", "read_only", "starts"),
    [
        ("1", True, True),
        ("yes", True, True),
        ("false", False, True),
        ("maybe", True, False),
    ],
)
def test_read_only_setting_fails_closed(raw, read_only, starts):
    """FORTIGATE_READ_ONLY=1 used to leave writes on; an unknown value must refuse to start."""
    import os
    import subprocess
    import sys

    code = "import fortigate_mcp.client as c; print(c.FORTIGATE_READ_ONLY, flush=True); c._validate_config()"
    env = {**os.environ, "FORTIGATE_READ_ONLY": raw, "FORTIGATE_HOST": "fgt.test", "FORTIGATE_API_TOKEN": "t"}
    p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, cwd="/")
    assert p.stdout.strip() == str(read_only)
    assert (p.returncode == 0) is starts
    if not starts:
        assert "FORTIGATE_READ_ONLY='maybe'" in p.stderr
