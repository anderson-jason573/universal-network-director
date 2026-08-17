"""
Standalone check for the approval-gate's write classification and the
per-server auth headers. No live servers needed -- this is pure logic.

Run it in-container (matches the other test_ scripts in this repo):

    docker compose run --rm --no-deps \
        --entrypoint python director test_classification.py

Why this exists: `is_write_tool` is the single decision that separates "answer
inline" from "stage for a human". It is now one prefix check with no
exceptions, and these checks exist to keep it that way -- a regression here
does not throw, it silently executes something that should have stopped.

This file used to be much longer. It pinned every tool name of a vendored
third-party server against three hand-maintained lists, because that server's
names were ours to track and a rename would have silently changed what was
gated. Retiring that server removed the lists and the reason for those checks;
see the README.
"""

from __future__ import annotations

import os

import mcp_clients
from mcp_clients import MCPServerPool

failures: list[str] = []


def check(label: str, got, expected) -> None:
    ok = got == expected
    print(f"  [{'ok' if ok else 'FAIL'}] {label}: {got} (expected {expected})")
    if not ok:
        failures.append(label)


print("\nOur own servers -- the write_ prefix is authoritative")
for server in sorted(mcp_clients._OWN_SERVERS):
    check(f"{server}__list_things", MCPServerPool.is_write_tool(f"{server}__list_things"), False)
    check(f"{server}__write_thing", MCPServerPool.is_write_tool(f"{server}__write_thing"), True)

print("\nThe Junos gateway -- two writes: the config apply and the SA clear")
JUNOSGW_TOOLS = {
    # Reads. Each hardcodes its command or fills a validated argument into a
    # fixed template; none of them lets the model supply a command string.
    "list_devices": False,
    "get_interface_status": False,
    "get_interface_details": False,
    "get_config": False,
    "get_device_facts": False,
    "get_rollback_diff": False,
    "get_security_policies": False,
    "get_security_zones": False,
    "get_address_book": False,
    "get_ipsec_status": False,
    "ping_from_device": False,
    # The preview loads a candidate and rolls it back -- it commits nothing, so
    # it must NOT cost an approval. If this ever flips to True the two-step flow
    # deadlocks: you would be approving the thing whose whole job is to produce
    # what you approve.
    "preview_config_change": False,
    "describe_pending_change": False,
    # Writes. The config apply takes a preview_id and no config text, so it
    # cannot commit anything the human did not read. The SA clear changes no
    # configuration at all -- it is gated because traffic stops when it runs,
    # which is the distinction the prefix actually encodes here.
    "write_apply_previewed_config": True,
    "write_clear_ipsec_sa": True,
}
for tool, expected in sorted(JUNOSGW_TOOLS.items()):
    check(tool, MCPServerPool.is_write_tool(f"junosgw__{tool}"), expected)

# Pin the write set itself, not just its size. A new gated tool should be a
# deliberate edit here rather than something that appears because a name
# happened to start with `write_`; and a tool that QUIETLY LOSES the prefix
# stops needing approval with nothing to notice it.
check(
    "junosgw write set",
    sorted(t for t, w in JUNOSGW_TOOLS.items() if w),
    ["write_apply_previewed_config", "write_clear_ipsec_sa"],
)

print("\nNo free-form command channel survives on any server")
# Dropped deliberately in the consolidation: the escape hatch was the only tool
# where the model supplied the command string. If something reintroduces one,
# it must at least be gated -- but prefer a named tool. See C2 in
# the README.
for name in ("junosgw__run_operational_command", "junosgw__execute_junos_command"):
    check(f"{name} would be ungated if added", MCPServerPool.is_write_tool(name), False)

print("\nUnknown server -- fail closed")
for name in ("mystery__list_things", "mystery__write_thing", "no_separator", "juniper__anything"):
    check(name, MCPServerPool.is_write_tool(name), True)

print("\nAuth headers on the Director -> MCP server hop")
# Nothing sets headers today; the plumbing is kept for the split-host case.
# Clear the whole family rather than a hand-listed subset. These checks run
# inside the director container, which has a URL set for every server that
# exists, so anything not cleared here leaks into the expected values below.
# The old hardcoded list of three silently went stale the moment cisco-mcp was
# added to compose, and this file started failing for a reason that had nothing
# to do with what it tests. Linux joins the set next; it must not break again.
for var in [v for v in os.environ if v.endswith("_MCP_URL")]:
    os.environ.pop(var, None)
os.environ["PROXMOX_MCP_URL"] = "http://proxmox-mcp:8002/mcp"
pool = mcp_clients.default_pool()
check("configured servers", sorted(s.name for s in pool._servers), ["proxmox"])
check("proxmox headers", pool._servers[0].headers, None)
check("header builders empty", dict(mcp_clients._HEADER_BUILDERS), {})

print("\nServers with no URL are still excluded")
os.environ.pop("PROXMOX_MCP_URL", None)
check("no servers configured", [s.name for s in mcp_clients.default_pool()._servers], [])

print()
if failures:
    print(f"FAILED ({len(failures)}): {', '.join(failures)}")
    raise SystemExit(1)
print("All classification + header checks passed.")
