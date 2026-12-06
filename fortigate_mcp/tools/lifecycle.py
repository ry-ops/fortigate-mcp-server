"""Configuration lifecycle: revisions and diffs, restore, reboot, firmware upgrade, Security Rating.

Everything that replaces the running configuration or restarts the FortiGate needs confirm=true
and saves a local backup first (in FORTIGATE_BACKUP_DIR, mode 600).
"""

from __future__ import annotations

import difflib
import os
import re
import time
from typing import Any

from ..client import FortiGateAPIError, FortiGateClient
from ._common import BOOL, INT, STR, STR_LIST, results, schema, vdom_param, write_result
from ._license import license_info
from .fortiguard import firmware_status
from .system import _backup_path, _backup_text

REVISION = "/api/v2/monitor/system/config-revision"
SECRET_LINE = re.compile(r'^(\s*set \S+ )(ENC |"ENC ).*$')
MAX_DIFF_LINES = 400

TOOLS = [
    {
        "name": "list_config_revisions",
        "description": (
            "Saved configuration revisions on the FortiGate (id, time, admin, comment), and whether "
            "the running configuration has unsaved changes since the last one."
        ),
        "inputSchema": schema({}),
    },
    {
        "name": "save_config_revision",
        "description": "Save the running configuration as a new revision on the FortiGate, with a comment.",
        "inputSchema": schema({"comments": STR("What this revision is, e.g. 'before VPN change'")}),
    },
    {
        "name": "diff_config_revisions",
        "description": (
            "Compare two configuration revisions, or a revision with the running configuration, as a "
            "unified diff. Encrypted secrets are masked. Long diffs are cut at 400 lines."
        ),
        "inputSchema": schema(
            {
                "from_id": INT("Older revision id"),
                "to_id": INT("Newer revision id (default: the running configuration)"),
            },
            ["from_id"],
        ),
    },
    {
        "name": "restore_config_revision",
        "description": (
            "Replace the running configuration with a saved revision. The FortiGate reboots. A "
            "backup of the current configuration is saved locally first. Needs confirm=true."
        ),
        "inputSchema": schema(
            {"config_id": INT("Revision id"), "confirm": BOOL("Required: the FortiGate reboots")},
            ["config_id"],
        ),
    },
    {
        "name": "reboot_fortigate",
        "description": (
            "Reboot the FortiGate. Every session through it drops until it is back (usually a few "
            "minutes). A local configuration backup is saved first. Needs confirm=true."
        ),
        "inputSchema": schema(
            {"reason": STR("Logged in the event log"), "confirm": BOOL("Required: the FortiGate reboots")}
        ),
    },
    {
        "name": "upgrade_firmware",
        "description": (
            "Upgrade FortiOS to an image FortiGuard offers (an id from get_firmware_status). Checks "
            "that the image is newer and on the supported upgrade path, saves a local backup, then "
            "starts the upgrade; the FortiGate reboots. dry_run (the default) only runs the checks. "
            "Needs a FortiGuard license and confirm=true."
        ),
        "inputSchema": schema(
            {
                "image_id": STR("Image id from get_firmware_status newer_images"),
                "dry_run": BOOL("Only check (default true)"),
                "confirm": BOOL("Required to upgrade"),
            },
            ["image_id"],
        ),
    },
    {
        "name": "run_security_rating",
        "description": (
            "Run Fortinet's Security Rating checks (best-practice posture, coverage, optimisation). "
            "Results appear in get_security_rating once the run finishes. Needs the Security "
            "Rating service, which the evaluation license doesn't include."
        ),
        "inputSchema": schema(
            {"report_types": STR_LIST("Reports to run (default all); see get_security_rating")}
        ),
    },
    {
        "name": "get_security_rating",
        "description": (
            "Results of the last Security Rating run for a report type, or whether a run is still "
            "going. Without report_type, lists the report types this FortiGate supports."
        ),
        "inputSchema": schema({"report_type": STR("e.g. PostureReport")}),
    },
]


def _mask(text: str) -> list[str]:
    return [SECRET_LINE.sub(r"\1<set>", line) for line in text.splitlines()]


async def _revision_text(client: FortiGateClient, v: dict[str, Any], config_id: int | None) -> str:
    if config_id is None:
        return await _backup_text(client, v)
    text = await client.get(f"{REVISION}/file", {**v, "config_id": config_id})
    if not isinstance(text, str):
        raise ValueError(f"Revision {config_id} could not be read: {str(text)[:200]}")
    return text


async def _save_backup(client: FortiGateClient, v: dict[str, Any], label: str) -> str:
    text = await _backup_text(client, v)
    path = _backup_path(f"fortigate-{label}-{time.strftime('%Y%m%d-%H%M%S')}.conf")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    return str(path)


async def handle(name: str, args: dict[str, Any], client: FortiGateClient) -> Any:
    v = vdom_param(args)

    if name == "list_config_revisions":
        return results(await client.get(REVISION, v))

    elif name == "save_config_revision":
        body = {"comments": args["comments"]} if args.get("comments") else None
        return write_result(await client.post(f"{REVISION}/save", body, v))

    elif name == "diff_config_revisions":
        old = await _revision_text(client, v, args["from_id"])
        new = await _revision_text(client, v, args.get("to_id"))
        to_label = f"revision {args['to_id']}" if args.get("to_id") is not None else "running"
        diff = list(
            difflib.unified_diff(
                _mask(old), _mask(new), f"revision {args['from_id']}", to_label, lineterm="", n=2
            )
        )
        changed = sum(1 for d in diff if d[:1] in "+-" and d[:3] not in ("+++", "---"))
        out: dict[str, Any] = {"from": args["from_id"], "to": to_label, "changed_lines": changed}
        out["diff"] = "\n".join(diff[:MAX_DIFF_LINES]) if diff else ""
        if len(diff) > MAX_DIFF_LINES:
            out["truncated"] = f"{len(diff) - MAX_DIFF_LINES} more diff lines not shown"
        return out

    elif name == "restore_config_revision":
        if args.get("confirm") is not True:
            raise ValueError("Set confirm=true: restoring a revision replaces the configuration and reboots")
        backup = await _save_backup(client, v, "before-restore")
        body = {"source": "revision", "config_id": args["config_id"], "scope": "global"}
        resp = await client.post("/api/v2/monitor/system/config/restore", body, v)
        return {
            "restored": args["config_id"],
            "backup": backup,
            **write_result(resp),
            "note": "The FortiGate reboots.",
        }

    elif name == "reboot_fortigate":
        if args.get("confirm") is not True:
            raise ValueError("Set confirm=true: every session through the FortiGate drops while it reboots")
        backup = await _save_backup(client, v, "before-reboot")
        body = {"event_log_message": args.get("reason") or "Reboot requested through fortigate-mcp-server"}
        resp = await client.post("/api/v2/monitor/system/os/reboot", body, v)
        return {"rebooting": True, "backup": backup, **write_result(resp)}

    elif name == "upgrade_firmware":
        info = await license_info(client, v)
        if info.is_eval:
            raise ValueError(
                "The evaluation license can't download firmware from FortiGuard; upload an image by hand"
            )
        status = await firmware_status(client, v)
        newer = {str(i.get("id")): i for i in status.get("newer_images") or []}
        image = newer.get(str(args["image_id"]))
        if image is None:
            raise ValueError(
                f"{args['image_id']} isn't a newer image FortiGuard offers; get_firmware_status lists them"
            )
        checks: dict[str, Any] = {"current": status.get("current"), "target": image}
        path = status.get("upgrade_path")
        if isinstance(path, list) and path:
            steps = [p for p in path if isinstance(p, dict)]
            checks["upgrade_path"] = steps
            direct = not steps or any(str(p.get("id")) == str(args["image_id"]) for p in steps[:1])
            if not direct:
                checks["warning"] = (
                    "FortiOS recommends intermediate versions before this one; upgrade along upgrade_path"
                )
        if args.get("dry_run", True) is not False:
            return {"dry_run": True, **checks, "note": "Set dry_run=false and confirm=true to upgrade."}
        if args.get("confirm") is not True:
            raise ValueError("Set confirm=true: the FortiGate upgrades and reboots")
        if checks.get("warning"):
            raise ValueError(checks["warning"])
        backup = await _save_backup(client, v, "before-upgrade")
        body = {"source": "fortiguard", "filename": str(args["image_id"])}
        resp = await client.post("/api/v2/monitor/system/firmware/upgrade", body, v)
        return {
            **checks,
            "backup": backup,
            **write_result(resp),
            "note": "The FortiGate upgrades and reboots.",
        }

    elif name == "run_security_rating":
        body = {"report_types": args["report_types"]} if args.get("report_types") else None
        return write_result(await client.post("/api/v2/monitor/system/security-rating/trigger", body, v))

    elif name == "get_security_rating":
        if not args.get("report_type"):
            reports = results(await client.get("/api/v2/monitor/system/security-rating/supported-reports", v))
            return {"supported_reports": reports}
        params = {**v, "report_type": args["report_type"]}
        status = results(await client.get("/api/v2/monitor/system/security-rating/status", params))
        try:
            report = results(await client.get("/api/v2/monitor/system/security-rating", params))
        except FortiGateAPIError as e:
            if e.status != 404:
                raise
            report = None
        out = {"status": status, "report": report}
        if report is None:
            out["note"] = "No results for this report yet; start a run with run_security_rating."
        return out

    raise ValueError(f"Unknown tool: {name}")
