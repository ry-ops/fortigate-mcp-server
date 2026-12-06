"""Administration tools: admins, SSL VPN, automation, HA sync, certificates."""

import base64

import pytest

from fortigate_mcp import client as client_mod
from fortigate_mcp.tools import administration as adm

ADMIN = "/api/v2/cmdb/system/admin"
POLICY = {
    "results": {
        "status": "enable",
        "minimum-length": 12,
        "min-lower-case-letter": 1,
        "min-upper-case-letter": 1,
        "min-number": 1,
        "min-non-alphanumeric": 1,
    }
}


@pytest.fixture
def admin_env(fgt):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/cmdb/system/accprofile",
        200,
        {"results": [{"name": "prof_admin"}, {"name": "mcp-readonly"}]},
    )
    rec.respond("GET", "/api/v2/cmdb/system/password-policy", 200, POLICY)
    return c, rec


async def test_create_admin_guards(admin_env):
    c, rec = admin_env
    base = {"name": "ops", "profile": "prof_admin"}
    with pytest.raises(ValueError, match="allow_any_host"):
        await adm.handle("create_admin", {**base, "trusted_hosts": ["0.0.0.0/0"]}, c)
    with pytest.raises(ValueError, match="No admin profile named 'nope'"):
        await adm.handle("create_admin", {**base, "profile": "nope", "trusted_hosts": ["10.0.0.0/24"]}, c)
    with pytest.raises(ValueError, match="confirm=true"):
        await adm.handle(
            "create_admin", {**base, "profile": "super_admin", "trusted_hosts": ["10.0.0.0/24"]}, c
        )
    with pytest.raises(ValueError, match="at least 12 characters"):
        await adm.handle("create_admin", {**base, "trusted_hosts": ["10.0.0.0/24"], "password": "Short1!"}, c)
    with pytest.raises(ValueError, match="needs email"):
        await adm.handle("create_admin", {**base, "trusted_hosts": ["10.0.0.0/24"], "two_factor": "email"}, c)
    assert not any(r.method == "POST" for r in rec.requests)


async def test_create_admin_generates_a_password_that_must_change(admin_env):
    c, rec = admin_env
    out = await adm.handle(
        "create_admin",
        {"name": "ops", "profile": "prof_admin", "trusted_hosts": ["10.0.0.5", "192.168.150.0/24"]},
        c,
    )
    body = rec.body()
    assert (
        body["trusthost1"] == "10.0.0.5 255.255.255.255"
        and body["trusthost2"] == "192.168.150.0 255.255.255.0"
    )
    assert body["force-password-change"] == "enable" and body["password"] == out["initial_password"]
    assert adm._policy_problems(out["initial_password"], POLICY["results"]) == []
    assert "two-factor" in out["warning"]


async def test_delete_admin_keeps_the_last_super_admin(fgt, monkeypatch):
    c, rec = fgt
    rec.respond(
        "GET",
        ADMIN,
        200,
        {
            "results": [
                {"name": "admin", "accprofile": "super_admin"},
                {"name": "ops", "accprofile": "prof_admin"},
            ]
        },
    )
    with pytest.raises(ValueError, match="confirm=true"):
        await adm.handle("delete_admin", {"name": "ops"}, c)
    with pytest.raises(ValueError, match="last super_admin"):
        await adm.handle("delete_admin", {"name": "admin", "confirm": True}, c)
    monkeypatch.setattr(client_mod, "FORTIGATE_USERNAME", "ops")
    with pytest.raises(ValueError, match="logs in as"):
        await adm.handle("delete_admin", {"name": "ops", "confirm": True}, c)
    monkeypatch.setattr(client_mod, "FORTIGATE_USERNAME", "")
    await adm.handle("delete_admin", {"name": "ops", "confirm": True}, c)
    assert rec.requests[-1].method == "DELETE" and rec.requests[-1].url.path == f"{ADMIN}/ops"


async def test_stitch_test_previews_without_confirm(fgt):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/cmdb/system/automation-stitch/Quarantine",
        200,
        {"results": [{"name": "Quarantine", "trigger": "IOC", "actions": [{"action": "quarantine"}]}]},
    )
    out = await adm.handle("test_automation_stitch", {"name": "Quarantine"}, c)
    assert out["actions_that_would_run"] == ["quarantine"]
    assert not any(r.method == "POST" for r in rec.requests)
    await adm.handle("test_automation_stitch", {"name": "Quarantine", "confirm": True}, c)
    assert rec.body() == {"mkey": "Quarantine"}


async def test_ha_sync_compares_checksums(fgt):
    c, rec = fgt
    members = [
        {"serial_no": "A", "is_manage_master": 1, "checksum": {"global": "1", "root": "2"}},
        {"serial_no": "B", "is_manage_master": 0, "checksum": {"global": "1", "root": "3"}},
    ]
    rec.respond("GET", "/api/v2/monitor/system/ha-checksums", 200, {"results": members})
    out = await adm.handle("get_ha_sync_status", {}, c)
    assert out["in_sync"] is False and out["out_of_sync"] == ["root"]


async def test_csr_and_certificate_import(fgt, tmp_path):
    c, rec = fgt
    rec.respond(
        "GET",
        "/api/v2/cmdb/vpn.certificate/local/web",
        200,
        {"results": [{"name": "web", "csr": "-----BEGIN CERTIFICATE REQUEST-----"}]},
    )
    out = await adm.handle(
        "generate_csr",
        {"name": "web", "subject": "fgt.example.com", "alt_names": ["fgt.example.com", "10.0.0.1"]},
        c,
    )
    assert rec.body(0) == {
        "certname": "web",
        "subject": "fgt.example.com",
        "keytype": "rsa",
        "keysize": 2048,
        "subject_alt_name": "DNS:fgt.example.com, IP:10.0.0.1",
    }
    assert out["csr"].startswith("-----BEGIN CERTIFICATE REQUEST")
    cert, key, other = tmp_path / "c.pem", tmp_path / "k.pem", tmp_path / "notes.txt"
    cert.write_text("-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n")
    key.write_text("-----BEGIN PRIVATE KEY-----\nxyz\n-----END PRIVATE KEY-----\n")
    other.write_text("not a key")
    with pytest.raises(ValueError, match="doesn't look like a PEM private key"):
        await adm.handle(
            "import_certificate",
            {"name": "web", "kind": "pem", "cert_path": str(cert), "key_path": str(other)},
            c,
        )
    out = await adm.handle(
        "import_certificate", {"name": "web", "kind": "pem", "cert_path": str(cert), "key_path": str(key)}, c
    )
    body = rec.body()
    assert body["type"] == "regular" and base64.b64decode(body["key_file_content"]).startswith(
        b"-----BEGIN PRIVATE KEY"
    )
    assert "xyz" not in str(out)
