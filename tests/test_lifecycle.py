"""Lifecycle tools: revisions, diffs, restore, reboot, firmware upgrade, Security Rating."""

import httpx
import pytest

from fortigate_mcp.tools import lifecycle

REV = "/api/v2/monitor/system/config-revision"
BACKUP = "/api/v2/monitor/system/config/backup"
CONF = '#config-version=FGVMK6-7.6.7\nconfig system global\n    set hostname "fgt-lab"\nend\n'


@pytest.fixture
def backups(monkeypatch, tmp_path, fgt):
    c, rec = fgt
    monkeypatch.setenv("FORTIGATE_BACKUP_DIR", str(tmp_path))
    rec.responses[("POST", BACKUP)] = httpx.Response(200, text=CONF)
    return c, rec, tmp_path


async def test_diff_masks_secrets_and_compares_with_running(backups):
    c, rec, _ = backups
    old = 'config system global\n    set hostname "old"\nend\nconfig system admin\n    set password ENC SH2abc\nend\n'
    rec.responses[("GET", f"{REV}/file")] = httpx.Response(200, text=old)
    out = await lifecycle.handle("diff_config_revisions", {"from_id": 3}, c)
    assert out["to"] == "running" and '-    set hostname "old"' in out["diff"]
    assert "SH2abc" not in out["diff"] and "set password <set>" in out["diff"]
    assert rec.requests[0].url.params["config_id"] == "3"


async def test_reboot_and_restore_need_confirm_and_back_up_first(backups):
    c, rec, tmp = backups
    with pytest.raises(ValueError, match="confirm=true"):
        await lifecycle.handle("reboot_fortigate", {}, c)
    with pytest.raises(ValueError, match="confirm=true"):
        await lifecycle.handle("restore_config_revision", {"config_id": 2}, c)
    assert not any(r.method == "POST" for r in rec.requests)
    out = await lifecycle.handle("restore_config_revision", {"config_id": 2, "confirm": True}, c)
    assert [r.url.path for r in rec.requests if r.method == "POST"] == [
        BACKUP,
        "/api/v2/monitor/system/config/restore",
    ]
    assert rec.body() == {"source": "revision", "config_id": 2, "scope": "global"}
    saved = list(tmp.glob("fortigate-before-restore-*.conf"))
    assert len(saved) == 1 and saved[0].read_text() == CONF and saved[0].stat().st_mode & 0o777 == 0o600
    assert out["backup"] == str(saved[0])


async def test_firmware_upgrade_refuses_eval_and_unknown_images(backups, monkeypatch):
    c, rec, _ = backups
    rec.respond(
        "GET",
        "/api/v2/monitor/license/status",
        200,
        {"results": {"vm": {"status": "vm_eval", "valid": True}}},
    )
    with pytest.raises(ValueError, match="evaluation license"):
        await lifecycle.handle("upgrade_firmware", {"image_id": "1"}, c)

    class Licensed:
        is_eval = False

    async def licensed(*_a, **_k):
        return Licensed()

    async def status(*_a, **_k):
        return {
            "current": {"version": "v7.6.5"},
            "newer_images": [{"id": "77", "version": "v7.6.7"}],
            "upgrade_path": None,
        }

    monkeypatch.setattr(lifecycle, "license_info", licensed)
    monkeypatch.setattr(lifecycle, "firmware_status", status)
    with pytest.raises(ValueError, match="isn't a newer image"):
        await lifecycle.handle("upgrade_firmware", {"image_id": "5"}, c)
    out = await lifecycle.handle("upgrade_firmware", {"image_id": "77"}, c)
    assert out["dry_run"] is True and out["target"]["version"] == "v7.6.7"
    with pytest.raises(ValueError, match="confirm=true"):
        await lifecycle.handle("upgrade_firmware", {"image_id": "77", "dry_run": False}, c)
    await lifecycle.handle("upgrade_firmware", {"image_id": "77", "dry_run": False, "confirm": True}, c)
    assert rec.body() == {"source": "fortiguard", "filename": "77"}


async def test_security_rating_without_results(fgt):
    c, rec = fgt
    rec.respond("GET", "/api/v2/monitor/system/security-rating", 404, {"status": "error"})
    out = await lifecycle.handle("get_security_rating", {"report_type": "PostureReport"}, c)
    assert out["report"] is None and "run_security_rating" in out["note"]
