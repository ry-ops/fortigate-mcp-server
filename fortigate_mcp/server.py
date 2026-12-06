#!/usr/bin/env python3
"""
FortiGate MCP Server

Configuration (environment variables):
    FORTIGATE_HOST        FortiGate hostname or IP (required)
    FORTIGATE_PORT        HTTPS admin port (default: 443)
    FORTIGATE_API_TOKEN   REST API admin token (recommended)
    FORTIGATE_USERNAME    Admin username (alternative to a token)
    FORTIGATE_PASSWORD    Admin password (alternative to a token)
    FORTIGATE_VDOM        VDOM for every call (default: root)
    FORTIGATE_VERIFY_SSL  Verify the TLS certificate: true (default), false, or a CA bundle path
    FORTIGATE_READ_ONLY   Block all writes (POST/PUT/DELETE); GET only (default: false)
    FORTIGATE_TIMEOUT     Request timeout in seconds (default: 30)
    FORTIGATE_BACKUP_DIR  Directory backup_config writes to (default: the working directory)
    FORTIGATE_TOOLSETS    Comma-separated toolsets to offer, e.g. firewall,nat,logs (default: all)
    FORTIGATE_MCP_TRANSPORT  stdio (default) or http (Streamable HTTP; see fortigate_mcp/http.py)
    FORTIGATE_DEVICES     YAML/JSON file listing several FortiGates (see fortigate_mcp/devices.py);
                          every tool then takes a device argument
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

import jsonschema
import mcp.server.stdio
from mcp.server import Server, ServerRequestContext
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    GetPromptRequestParams,
    GetPromptResult,
    ListPromptsResult,
    ListResourcesResult,
    ListToolsResult,
    PaginatedRequestParams,
    ReadResourceRequestParams,
    ReadResourceResult,
    TextContent,
)

from . import __version__, devices, extras, registry
from . import http as http_transport
from .client import FORTIGATE_READ_ONLY, FortiGateClient, _validate_config
from .integrations import pve as pve_integration
from .tools import devices as device_tools
from .tools import k8s

# --- Build unified tool registry ---

try:
    TOOLSETS = registry.toolsets_from_env()
    _TOOLSETS_ERROR = ""
except ValueError as e:
    TOOLSETS, _TOOLSETS_ERROR = [], str(e)
try:
    CLIENTS, DEFAULT_DEVICE, MULTI_DEVICE = devices.clients_from_env()
    _DEVICES_ERROR = ""
except ValueError as e:
    CLIENTS, DEFAULT_DEVICE, MULTI_DEVICE = {"default": FortiGateClient()}, "default", False
    _DEVICES_ERROR = str(e)
# Write-only tools are hidden only when no device can be written to.
ALL_READ_ONLY = FORTIGATE_READ_ONLY or all(c.read_only for c in CLIENTS.values())
ALL_TOOLS, TOOL_MODULE, HIDDEN_TOOLS = registry.build(
    ALL_READ_ONLY, TOOLSETS, list(CLIENTS) if MULTI_DEVICE else None, DEFAULT_DEVICE
)
device_tools.CLIENTS, device_tools.DEFAULT = CLIENTS, DEFAULT_DEVICE

# --- MCP server setup ---

fortigate = CLIENTS[DEFAULT_DEVICE]  # resources read the default device
SCHEMAS = {t.name: t.input_schema for t in ALL_TOOLS}


def _text(payload: Any, error: bool = False) -> CallToolResult:
    content = [TextContent(type="text", text=json.dumps(payload, indent=2))]
    if error:
        return CallToolResult(content=content, is_error=True)
    # structuredContent must be an object: lists are wrapped.
    structured = payload if isinstance(payload, dict) else {"results": payload}
    return CallToolResult(content=content, structured_content=structured)


async def list_tools(ctx: ServerRequestContext, params: PaginatedRequestParams | None) -> ListToolsResult:
    return ListToolsResult(tools=ALL_TOOLS)


async def call_tool(ctx: ServerRequestContext, params: CallToolRequestParams) -> CallToolResult:
    name, arguments = params.name, params.arguments or {}
    try:
        mod = TOOL_MODULE.get(name)
        if mod is None:
            if name in HIDDEN_TOOLS:
                raise PermissionError(
                    f"Read-only mode (FORTIGATE_READ_ONLY): {name} only writes, so it is off"
                )
            raise ValueError(f"Unknown tool: {name}")
        # mcp 1.x checked arguments against the tool's inputSchema before calling it; 2.x leaves it to us.
        try:
            jsonschema.validate(arguments, SCHEMAS[name])
        except jsonschema.ValidationError as e:
            raise ValueError(f"Input validation error: {e.message}") from None
        arguments = dict(arguments)
        client = CLIENTS[arguments.pop("device", None) or DEFAULT_DEVICE]
        if client.read_only and registry.kind(name, SCHEMAS[name]) == "write":
            raise PermissionError(f"Read-only mode ({client._read_only_source()}): {name} only writes")
        return _text(await mod.handle(name, arguments, client))
    except Exception as e:
        return _text({"error": str(e), "tool": name}, error=True)


async def list_resources(
    ctx: ServerRequestContext, params: PaginatedRequestParams | None
) -> ListResourcesResult:
    return ListResourcesResult(resources=extras.RESOURCES)


async def read_resource(ctx: ServerRequestContext, params: ReadResourceRequestParams) -> ReadResourceResult:
    return ReadResourceResult(contents=[await extras.read_resource(str(params.uri), fortigate)])


async def list_prompts(ctx: ServerRequestContext, params: PaginatedRequestParams | None) -> ListPromptsResult:
    return ListPromptsResult(prompts=[p for p, _ in extras.PROMPTS.values()])


async def get_prompt(ctx: ServerRequestContext, params: GetPromptRequestParams) -> GetPromptResult:
    return extras.get_prompt(params.name, params.arguments)


app = Server(
    "fortigate-mcp-server",
    version=__version__,
    on_list_tools=list_tools,
    on_call_tool=call_tool,
    on_list_resources=list_resources,
    on_read_resource=read_resource,
    on_list_prompts=list_prompts,
    on_get_prompt=get_prompt,
)


async def main() -> None:
    _validate_config()
    for error in (_TOOLSETS_ERROR, _DEVICES_ERROR):
        if error:
            print(f"Error: {error}", file=sys.stderr)
            sys.exit(1)
    try:
        transport = http_transport.transport()
        http_settings = http_transport.settings_from_env() if transport == "http" else None
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    print("=" * 60, file=sys.stderr)
    print("FortiGate MCP Server", file=sys.stderr)
    if FORTIGATE_READ_ONLY:
        mode = "read-only: writes are refused"
    elif ALL_READ_ONLY:
        mode = "read-only: every device is read_only"
    else:
        mode = "read-write: FORTIGATE_READ_ONLY is off"
    print(f"Tools: {len(ALL_TOOLS)}  ({mode})", file=sys.stderr)
    if MULTI_DEVICE:
        for n, c in CLIENTS.items():
            flags = ", ".join(
                f for f in ("default" if n == DEFAULT_DEVICE else "", "read-only" if c.read_only else "") if f
            )
            print(
                f"  Device {n}: {c.host}:{c.port} vdom {c.vdom}" + (f" ({flags})" if flags else ""),
                file=sys.stderr,
            )
    if HIDDEN_TOOLS:
        print(f"  {len(HIDDEN_TOOLS)} write-only tools hidden in read-only mode", file=sys.stderr)
    if len(TOOLSETS) < len(registry.TOOLSETS):
        print(f"  Toolsets: {', '.join(TOOLSETS)}", file=sys.stderr)
    print("=" * 60, file=sys.stderr)

    # Close the HTTP client in this event loop: its connections are bound to it.
    try:
        for n, c in CLIENTS.items():
            try:
                await c.authenticate()
            except Exception as e:
                if not MULTI_DEVICE:
                    raise
                # One unreachable FortiGate shouldn't take the others down; its calls will fail.
                print(f"! Device {n}: login failed: {e}", file=sys.stderr)

        print(f"✓ Ready — {len(ALL_TOOLS)} tools available", file=sys.stderr)
        print("=" * 60, file=sys.stderr)

        if http_settings is not None:
            print(f"Streamable HTTP on {http_settings.url} (bearer token required)", file=sys.stderr)
            if not http_settings.loopback and not http_settings.tls_cert:
                print(
                    "! Plain HTTP on a non-loopback address: keep the TLS proxy in front of it",
                    file=sys.stderr,
                )
            await http_transport.serve(app, http_settings)
            return
        async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
            await app.run(
                read_stream,
                write_stream,
                app.create_initialization_options(),
            )
    finally:
        for c in CLIENTS.values():
            await c.close()
        await k8s.aclose()
        await pve_integration.aclose()


def run() -> None:
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n✓ Server stopped", file=sys.stderr)
    except Exception as e:
        print(f"\n✗ Fatal: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    run()
