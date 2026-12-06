"""Several FortiGates from one server: FORTIGATE_DEVICES names a YAML or JSON file.

    default: lab
    devices:
      lab:
        host: 10.0.0.1
        token_env: FGT_LAB_TOKEN      # the token's environment variable (preferred)
        vdom: root
        verify_ssl: /etc/ssl/fgt-ca.pem   # true (default), false, or a CA bundle
        read_only: true
      branch:
        host: fgt-branch.example.com
        username: mcp
        password_env: FGT_BRANCH_PASSWORD

Every tool then takes an optional device argument (default: the default device). Secrets come
from environment variables; a file holding token or password inline must not be readable by
group or others. Without FORTIGATE_DEVICES the FORTIGATE_* variables describe the one FortiGate.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

import yaml

from .client import DeviceConfig, FortiGateClient, tls_verify

NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
FIELDS = {
    "host",
    "port",
    "token",
    "token_env",
    "username",
    "password",
    "password_env",
    "vdom",
    "verify_ssl",
    "read_only",
}


def _secret(name: str, entry: dict[str, Any], key: str, inline_ok: bool) -> str:
    env_key = f"{key}_env"
    if entry.get(env_key):
        value = os.getenv(str(entry[env_key]), "")
        if not value:
            raise ValueError(f"FORTIGATE_DEVICES {name}: environment variable {entry[env_key]} is empty")
        return value
    if entry.get(key):
        if not inline_ok:
            raise ValueError(
                f"FORTIGATE_DEVICES {name}: {key} is written in a file group or others can read; "
                f"use {env_key} or chmod 600 the file"
            )
        return str(entry[key])
    return ""


def _bool(name: str, key: str, value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    raise ValueError(f"FORTIGATE_DEVICES {name}: {key} must be true or false")


def _verify(value: Any) -> bool | str:
    if value is None or value is True:
        return True
    if value is False:
        return False
    os.environ["_FGT_DEVICE_VERIFY"] = str(value)
    try:
        return tls_verify("_FGT_DEVICE_VERIFY")
    finally:
        del os.environ["_FGT_DEVICE_VERIFY"]


def parse(data: Any, inline_secrets_ok: bool) -> tuple[list[DeviceConfig], str]:
    """Device configs and the default device's name, from the file's parsed contents."""
    if not isinstance(data, dict) or not isinstance(data.get("devices"), dict) or not data["devices"]:
        raise ValueError("FORTIGATE_DEVICES: the file needs a devices: mapping with at least one device")
    configs = []
    for name, entry in data["devices"].items():
        name = str(name)
        if not NAME.match(name):
            raise ValueError(f"FORTIGATE_DEVICES: device name {name!r} must be letters, digits, - or _")
        if not isinstance(entry, dict):
            raise ValueError(f"FORTIGATE_DEVICES {name}: expected a mapping")
        unknown = set(entry) - FIELDS
        if unknown:
            raise ValueError(f"FORTIGATE_DEVICES {name}: unknown setting(s) {', '.join(sorted(unknown))}")
        if not entry.get("host"):
            raise ValueError(f"FORTIGATE_DEVICES {name}: host is required")
        token = _secret(name, entry, "token", inline_secrets_ok)
        password = _secret(name, entry, "password", inline_secrets_ok)
        username = str(entry.get("username") or "")
        if not token and not (username and password):
            raise ValueError(
                f"FORTIGATE_DEVICES {name}: give token_env (or token), or username and password_env"
            )
        configs.append(
            DeviceConfig(
                name=name,
                host=str(entry["host"]),
                port=str(entry.get("port") or "443"),
                token=token,
                username=username,
                password=password,
                vdom=str(entry.get("vdom") or "root"),
                verify_ssl=_verify(entry.get("verify_ssl")),
                read_only=_bool(name, "read_only", entry.get("read_only"), False),
            )
        )
    default = str(data.get("default") or configs[0].name)
    if default not in {c.name for c in configs}:
        raise ValueError(f"FORTIGATE_DEVICES: default {default!r} isn't one of the devices")
    return configs, default


def load(path: str) -> tuple[list[DeviceConfig], str]:
    p = Path(path).expanduser()
    if not p.is_file():
        raise ValueError(f"FORTIGATE_DEVICES: {path} isn't a file")
    text = p.read_text()
    data = json.loads(text) if p.suffix == ".json" else yaml.safe_load(text)
    private = not (p.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO))
    return parse(data, inline_secrets_ok=private)


def clients_from_env() -> tuple[dict[str, FortiGateClient], str, bool]:
    """The clients by name, the default name, and whether FORTIGATE_DEVICES configured them."""
    path = os.getenv("FORTIGATE_DEVICES")
    if not path:
        return {"default": FortiGateClient()}, "default", False
    configs, default = load(path)
    return {c.name: FortiGateClient(c) for c in configs}, default, True
