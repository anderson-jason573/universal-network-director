"""
Standalone check that the approval gate never stages a write it cannot
describe. No live servers needed -- the MCP session is faked.

Run it in-container (matches the other test_ scripts in this repo):

    docker compose run --rm --no-deps \
        --entrypoint python director test_describe_gate.py

Why this exists: our MCP servers report a refusal as an ordinary result
carrying {"error": ...}, not as a transport failure. So a describe hook that
says "unknown or expired preview" returns SUCCESSFULLY, and that error text
used to sail straight through and become the approval prompt -- the human was
asked to authorise a config change whose entire description was an error
message. Found live, after a container restart dropped the in-memory previews.

The distinction these checks pin is the whole point: a BROKEN hook still
degrades to raw arguments (never block an approval over a cosmetic lookup),
while a WORKING hook reporting it cannot describe the call refuses to stage.
"""

from __future__ import annotations

import asyncio

from mcp_clients import (
    DESCRIBE_TOOL,
    MCPServerPool,
    UndescribableWrite,
    _error_message,
)

failures: list[str] = []


def check(label: str, got, expected) -> None:
    ok = got == expected
    print(f"  [{'ok' if ok else 'FAIL'}] {label}: {got!r} (expected {expected!r})")
    if not ok:
        failures.append(label)


class FakeBlock:
    type = "text"

    def __init__(self, text: str) -> None:
        self.text = text


class FakeResult:
    def __init__(self, text: str) -> None:
        self.content = [FakeBlock(text)]


class FakeSession:
    """Returns a canned describe result, or raises to simulate a broken hook."""

    def __init__(self, text: str | None = None, raises: Exception | None = None) -> None:
        self._text = text
        self._raises = raises

    async def call_tool(self, name, payload):
        if self._raises is not None:
            raise self._raises
        return FakeResult(self._text)


def pool_with(session) -> MCPServerPool:
    pool = MCPServerPool([])
    pool._sessions["cisco"] = session
    pool._tool_schemas["cisco"] = {DESCRIBE_TOOL: {"properties": {"preview_id": {}}}}
    return pool


def describe(session):
    pool = pool_with(session)
    return asyncio.run(
        pool.describe_call("cisco__write_apply_config_block", {"preview_id": "abc"})
    )


print("\n_error_message -- only a real error payload counts")
check("error payload", _error_message('{"error": "Unknown or expired preview \'abc\'."}'),
      "Unknown or expired preview 'abc'.")
check("ordinary json result", _error_message('{"device": "csr-lab"}'), None)
# A `show | compare` diff is free text and may well contain the word error --
# a config block setting up error logging, for one. It must not be mistaken
# for a failure and cost the human their description.
check("diff mentioning the word error",
      _error_message("[edit system syslog]\n+  file errors any error;"), None)
check("plain text", _error_message("Device: csr-lab\n\nCommands to be applied:"), None)
check("empty text", _error_message(""), None)
check("malformed json", _error_message('{"error": '), None)
check("json list", _error_message('[{"error": "x"}]'), None)

print("\nA working hook that CANNOT describe the call refuses to stage")
try:
    describe(FakeSession(text='{"error": "Unknown or expired preview \'abc\'."}'))
    check("raises UndescribableWrite", False, True)
except UndescribableWrite as exc:
    check("raises UndescribableWrite", True, True)
    # The model has to be told what to do about it, not just that it failed.
    check("reason names the expired preview", "expired preview" in str(exc), True)

print("\nA BROKEN hook still degrades to raw arguments -- it must not block")
check("hook raises -> None", describe(FakeSession(raises=RuntimeError("connection reset"))), None)
check("hook returns nothing -> None", describe(FakeSession(text="")), None)

print("\nA hook with a real description still returns it")
diff = "Device: csr-lab\n\nCommands to be applied:\n\n  interface Loopback0"
check("description passes through", describe(FakeSession(text=diff)), diff)

print("\nNo describe hook at all -> None, exactly as before")
pool = MCPServerPool([])
pool._sessions["proxmox"] = FakeSession(text="never called")
check("server without the hook",
      asyncio.run(pool.describe_call("proxmox__write_delete_vm", {"vmid": 200})), None)

print()
if failures:
    print(f"FAILED ({len(failures)}): {', '.join(failures)}")
    raise SystemExit(1)
print("All describe-gate checks passed.")
