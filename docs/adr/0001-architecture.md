# ADR-0001: Architecture: tool modules, a guarded client and schema-driven access

**Status:** Accepted (recorded 2026-12-05; describes decisions made from the first release on)
**Deciders:** ry-ops (maintainer)

This record was written after ADR-0002, to document the original design the later decisions build on.

## Context

An MCP server for FortiGate has to cover a large API (FortiOS 7.6.7's schema lists 666
configuration and 269 monitor endpoints) while staying small enough for a model to use well and
safe enough to point at a production firewall.

## Decision

1. **Tool modules with one shape.** Each `fortigate_mcp/tools/*.py` module exports a `TOOLS`
   list (name, description, JSON-schema input) and an async `handle(name, args, client)`.
   `registry.py` collects them, annotates each tool, and lets `FORTIGATE_TOOLSETS` and read-only
   mode decide which are listed. Underscore modules (`_license.py`, `_hardening.py`, ...) hold
   shared logic and register no tools of their own.
2. **One client, guarded before the network.** `FortiGateClient` is the only path to the
   FortiGate. Read-only mode refuses every POST, PUT and DELETE in the client, before a request
   is built, except the few POST endpoints that only read (config backup). TLS is verified by
   default. Credentials come only from the environment, never from tool arguments.
3. **Dedicated tools where they add safety; schema-driven tools for everything else.** A
   dedicated tool exists where the generic path is unsafe, needs several calls, or hits a
   FortiOS trap the server can check up front (VIPs mixed with addresses, DHCP reservations
   needing `action=reserved`). Every other endpoint is reached through `search_api`,
   `describe_config`, `get_config`, `set_config` and `get_monitor`, which read the FortiGate's
   own schema so they match its firmware, validate writes against it, and dry-run by default.
   `fortigate_api` remains as the unvalidated escape hatch.
4. **Arguments are checked before anything is sent.** The server validates every call against
   the tool's input schema; handlers check what the schema can't express.
5. **Errors carry FortiOS's reason.** `FortiGateAPIError` includes `cli_error` and friends from the
   response body, so the model sees why a request failed.

## Consequences

- Adding a tool is local to one module plus the README catalog (checked in CI).
- A dedicated tool per endpoint is explicitly not a goal; see ROADMAP.md.
- Behaviour that depends on the license is handled by ADR-0002.
