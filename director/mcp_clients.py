"""
Manages connections to the MCP servers the Director talks to. Every server is
ours now (EdgeConnect, Proxmox, the Junos gateway), and all are treated
identically here: same transport, same tool-discovery, same call path, same
`write_` rule for what stops for a human.

That uniformity is recent. This module used to carry three hand-maintained
lists keyed on the tool names of a vendored third-party server -- which of its
tools counted as writes, which to hide from the model, and which of its
descriptions to rewrite. Retiring that server retired all three; see
the README for why, and what was deliberately kept.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass
from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from redaction import redact_result


# Servers we build ourselves and name with the `write_` convention. For these,
# the prefix is authoritative. Cisco (wrapping scrapli) and Linux join this set
# once built -- keep applying the same `write_` discipline when you write them.
# Proxmox is ours too: its read/write split is deterministic (GET vs
# POST/PUT/DELETE), and the server exposes writes as `write_`-prefixed tools.
_OWN_SERVERS = {"edgeconnect", "proxmox", "cisco", "linux", "junosgw"}

# Convention for putting something human-readable on the approval prompt. A
# server that can explain a pending write in better terms than its own raw
# arguments exposes a read-only tool by this name; the Director calls it at
# staging time. Servers that do not implement it are unaffected -- the prompt
# falls back to the arguments, exactly as before.
#
# junosgw uses it to put the device's own `show | compare` in front of the human
# instead of an opaque preview_id. Our other servers could adopt it later (e.g.
# Proxmox rendering "this deletes VM 200 (prod-db)"), which is why it is a
# convention rather than a junosgw special case.
DESCRIBE_TOOL = "describe_pending_change"


class UndescribableWrite(Exception):
    """The describe hook ran fine and said the pending write is not describable.

    Distinct from the hook being absent or broken, which degrades the approval
    prompt to raw arguments. This means the hook worked and reported that the
    thing being referenced -- an expired preview_id, say -- does not exist, so
    there is nothing to put in front of the human. A write like that must not
    be staged: an approval prompt whose description is an error message asks
    someone to authorise a change nobody can see.
    """


def _error_message(text: str) -> str | None:
    """The message from an `{"error": ...}` payload, or None if this is not one.

    Deliberately narrow: only a JSON object whose sole meaningful key is
    `error` counts. A describe hook legitimately returns free text -- a `show |
    compare` diff, a command list -- and a diff that merely mentions the word
    error must not be mistaken for a failure.
    """
    if not text.startswith("{"):
        return None
    try:
        payload = json.loads(text)
    except ValueError:
        return None
    if not isinstance(payload, dict) or "error" not in payload:
        return None
    return str(payload["error"])


@dataclass
class ServerConfig:
    name: str  # short id used as a prefix, e.g. "edgeconnect", "junosgw"
    url: str   # e.g. http://edgeconnect-mcp:8001/mcp
    # Extra HTTP headers for the Director -> MCP server hop. Nothing sets
    # these today: every server is ours, sits on the compose network with no
    # published port, and trusts anything that reaches it (the credentials they
    # hold are for the hop OUT to the device). Kept as the hook to hang auth on
    # every server the day this stack splits across hosts and the hop crosses a
    # real network. See _HEADER_BUILDERS.
    headers: dict[str, str] | None = None


class MCPServerPool:
    """Holds one live session per configured MCP server and exposes a
    unified tool list + call interface to the Director loop."""

    def __init__(self, servers: list[ServerConfig]) -> None:
        self._servers = servers
        self._sessions: dict[str, ClientSession] = {}
        # Input schemas of every tool each server exposes, including the
        # describe hook the model never sees. Populated by list_all_tools; used
        # by describe_call to work out what to pass to a server's describe hook.
        self._tool_schemas: dict[str, dict[str, Any]] = {}
        # One long-lived task per server owns that server's MCP connection for
        # its whole lifetime. `_stop` signals every holder task to close.
        self._stop = asyncio.Event()
        self._holders: list[asyncio.Task] = []

    async def connect_all(self) -> None:
        """Open every configured server concurrently and return once each has
        either connected or failed. A server that is unreachable is logged and
        skipped -- it must never take the Director down.

        Each connection is opened AND closed inside its own task (`_serve_one`).
        That matters: the MCP streamable-http client sets up an anyio cancel
        scope that must be torn down in the same task that entered it. The old
        design shared one AsyncExitStack across servers, so a failed connection's
        half-open context got unwound from a different task at shutdown, raising
        "cancel scope in a different task" and crashing startup. Per-task
        ownership removes that whole failure mode.
        """
        ready: list[asyncio.Event] = []
        for server in self._servers:
            settled = asyncio.Event()
            ready.append(settled)
            self._holders.append(asyncio.create_task(self._serve_one(server, settled)))
        # Wait until each server's attempt has settled (connected or failed).
        if ready:
            await asyncio.gather(*(e.wait() for e in ready))

    async def _serve_one(self, server: ServerConfig, settled: asyncio.Event) -> None:
        """Own one server's session from open to close, all in this task."""
        try:
            async with streamablehttp_client(server.url, headers=server.headers) as (read, write, _), \
                    ClientSession(read, write) as session:
                await session.initialize()
                self._sessions[server.name] = session
                settled.set()          # connected -- let connect_all proceed
                await self._stop.wait()  # hold the session open until shutdown
        except Exception as exc:  # noqa: BLE001 -- one server's failure must not abort the others
            logging.warning(
                "Could not connect to MCP server '%s' at %s: %s",
                server.name, server.url, exc,
            )
        finally:
            # Always unblock connect_all, even if we failed before connecting.
            settled.set()
            self._sessions.pop(server.name, None)

    async def close(self) -> None:
        self._stop.set()
        if self._holders:
            await asyncio.gather(*self._holders, return_exceptions=True)
        self._holders.clear()
        self._sessions.clear()

    async def list_all_tools(self) -> list[dict[str, Any]]:
        """Returns Anthropic-format tool definitions, each tagged with which
        server it came from so we can route calls back correctly, and
        namespaced (server__toolname) so names never collide across servers."""
        tools: list[dict[str, Any]] = []
        for server_name, session in self._sessions.items():
            result = await session.list_tools()
            for tool in result.tools:
                namespaced = f"{server_name}__{tool.name}"
                # describe_call needs schemas for tools the model never sees, so
                # record everything the server has before filtering.
                self._tool_schemas.setdefault(server_name, {})[tool.name] = tool.inputSchema

                # The describe hook is not for the model: the Director calls it
                # when building an approval prompt, and the model already holds
                # the diff from the preview it just ran.
                if tool.name == DESCRIBE_TOOL:
                    continue

                tools.append(
                    {
                        "name": namespaced,
                        "description": tool.description or "",
                        "input_schema": tool.inputSchema,
                    }
                )
        return tools

    async def describe_call(self, namespaced_name: str, arguments: dict[str, Any]) -> str | None:
        """Human-readable description of a pending gated call, for the approval
        prompt. Returns None when the owning server has no describe hook, which
        is every server except junosgw today.

        A BROKEN hook degrades the prompt to raw arguments and never blocks an
        approval: losing the diff is bad, losing the ability to approve anything
        because a description lookup broke is worse.

        A WORKING hook that reports it cannot describe the call is the opposite
        case and raises UndescribableWrite. There the missing description is the
        finding -- the write refers to something that no longer exists, so there
        is nothing for the human to review and the write must not be staged.
        """
        server_name, _, _tool = namespaced_name.partition("__")
        session = self._sessions.get(server_name)
        schema = self._tool_schemas.get(server_name, {}).get(DESCRIBE_TOOL)
        if session is None or schema is None:
            return None

        # Pass only the arguments the hook actually declares -- the gated tool
        # and the hook are different tools with different signatures, and FastMCP
        # rejects unexpected keyword arguments.
        wanted = set((schema or {}).get("properties", {}))
        payload = {k: v for k, v in arguments.items() if k in wanted}
        if not payload:
            return None

        try:
            result = await session.call_tool(DESCRIBE_TOOL, payload)
        except Exception as exc:  # noqa: BLE001 -- prompt degrades, approval still works
            logging.warning("describe_pending_change failed for %s: %s", namespaced_name, exc)
            return None

        text = "\n".join(
            block.text for block in result.content if getattr(block, "type", None) == "text"
        ).strip()
        # Our servers report a refusal as a normal result carrying {"error": ...},
        # not as a transport failure, so the call above succeeds and the error
        # text would otherwise sail through and become the approval prompt.
        message = _error_message(text)
        if message is not None:
            raise UndescribableWrite(message)
        # This does not go through call_tool, so scrub it here as well. A
        # `show | compare` diff is exactly where a new pre-shared key or SNMP
        # community would appear. The keyword survives redaction, so the
        # approver still sees THAT a secret is being set -- which is the part
        # they need to review -- without its value.
        return redact_result(text) if text else None

    async def call_tool(self, namespaced_name: str, arguments: dict[str, Any]) -> str:
        server_name, _, tool_name = namespaced_name.partition("__")
        session = self._sessions.get(server_name)
        if session is None:
            raise ValueError(f"Unknown MCP server '{server_name}' for tool '{namespaced_name}'")
        result = await session.call_tool(tool_name, arguments)
        # MCP tool results are a list of content blocks; join any text parts.
        text = "\n".join(
            block.text for block in result.content if getattr(block, "type", None) == "text"
        )
        # Single chokepoint for secret scrubbing: everything the model, the
        # event trail and the log ever see about a tool result passes through
        # here. Applied to EVERY server, including our own -- their server-side
        # redaction is key-based and cannot see a secret sitting in a line of
        # config text. See redaction.py.
        return redact_result(text)

    @staticmethod
    def is_write_tool(namespaced_name: str) -> bool:
        """Decide whether a tool call must go through the approval gate.

        One rule, no exceptions: on a server we author, a `write_` prefix means
        the call stops for a human. We control every tool name those servers
        expose, so the prefix is authoritative.

        It used to be two rules. Juniper's server was theirs, its write tools
        did not carry our prefix (`load_and_commit_config`), and classifying it
        needed a hand-maintained allowlist of its reads keyed on upstream names
        -- a list that would silently stop matching if a release renamed one.
        Retiring that server retired the second rule with it; see
        the README.

        Keeping this function to a single prefix check is deliberate. It is the
        one decision separating "answer inline" from "stop for a human", so
        complexity here costs more than it does anywhere else in the system.
        If a future tool changes device state without changing configuration
        (`clear security ipsec security-associations` drops live SAs and touches
        no config), give it the `write_` prefix rather than adding a branch here.

        Unknown server -> treated as a write. Fail closed.
        """
        server_name, _, tool_name = namespaced_name.partition("__")

        if server_name in _OWN_SERVERS:
            return tool_name.startswith("write_")

        # Unknown server -> fail closed: require approval.
        return True


# Per-server header builders for the Director -> MCP hop.
#
# EMPTY ON PURPOSE, and deliberately not deleted. Every server we talk to today
# is ours, sits on the compose network with no published port, and trusts
# anything that reaches it -- so none of them needs a header. Juniper's server
# did (Bearer token), and this dict is what carried it; retiring that server
# left the mechanism with nothing to do.
#
# It stays because the moment this stack splits across hosts -- a stated
# direction, the MCP servers on one VM and the Director on another -- that hop
# crosses a real network and plain HTTP with no auth stops being defensible.
# This is where the credential goes. Re-adding it then is one entry; rebuilding
# the plumbing from scratch is not.
_HEADER_BUILDERS: dict[str, Any] = {}


def default_pool() -> MCPServerPool:
    # Only servers with a configured URL are included -- attempting to connect
    # to a placeholder or unreachable URL would take the whole Director down at
    # startup rather than just failing that one server.
    candidates = {
        "edgeconnect": os.environ.get("EDGECONNECT_MCP_URL"),
        "proxmox": os.environ.get("PROXMOX_MCP_URL"),
        # Owns the Junos path end to end: named operational reads, and the
        # config-change path (preview -> approve -> commit confirmed).
        "junosgw": os.environ.get("JUNOSGW_MCP_URL"),
        # Owns the Cisco IOS-XE path: named operational reads, and the
        # config-change path (preview -> approve -> apply under a revert timer).
        "cisco": os.environ.get("CISCO_MCP_URL"),
    }
    return MCPServerPool(
        [
            ServerConfig(
                name=name,
                url=url,
                headers=_HEADER_BUILDERS[name]() if name in _HEADER_BUILDERS else None,
            )
            for name, url in candidates.items()
            if url
        ]
    )
