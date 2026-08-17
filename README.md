# universal-network-director

A chat-driven manager for a multi-vendor network — HPE Aruba EdgeConnect
(SD-WAN), Juniper Junos (SRX firewalls), Cisco IOS-XE, and Proxmox VE — with
**a human approval gate on every action that changes state.**

You ask a question in plain language. Claude picks tools across all four
platforms and answers. You ask for a change, and it stops: the write is staged,
described in the device's own terms, and nothing reaches the network until a
person approves it.

```
                    ┌────────────────────────────────────────┐
   you ── /chat ───▶│  Director  (FastAPI + Claude tool loop) │
                    │  ─────────────────────────────────────  │
   you ─ /approve ─▶│  approval gate · redaction · event trail│
                    └───────┬──────────┬──────────┬──────────┬┘
                            │          │          │          │
                    ┌───────▼──┐ ┌─────▼────┐ ┌───▼─────┐ ┌──▼──────┐
                    │edgeconnect│ │ proxmox │ │ junosgw │ │  cisco  │
                    │   MCP     │ │   MCP   │ │   MCP   │ │   MCP   │
                    └─────┬─────┘ └────┬────┘ └────┬────┘ └────┬────┘
                          │            │           │           │
                    Orchestrator   PVE hosts     SRX        IOS-XE
```

Each vendor server is its own public repo — see [Repositories](#repositories).
The Director is the orchestration layer and the home of the gate.

---

## The design decision that matters

**The Director does not route.** It hands Claude one flat list of every tool on
every server and Claude picks. The Director's only job is to decide whether the
chosen tool runs inline or stops for a human.

That makes the tool list the only steering there is — so the list is curated at
the source, by choosing which tools exist and writing docstrings that name the
question each one answers. There is no filtering layer, no routing heuristic,
and no prompt telling the model which platform to use. If the model reaches for
the wrong thing, the fix is the tool surface, not a rule in the middle.

### The gate is one rule with no exceptions

```python
def is_write_tool(namespaced_name: str) -> bool:
    server_name, _, tool_name = namespaced_name.partition("__")
    if server_name in _OWN_SERVERS:
        return tool_name.startswith("write_")
    return True            # unknown server -> fail closed
```

A `write_` prefix means the call stops for a human. An unrecognised server fails
closed — everything it offers is treated as a write. That's the whole
classifier, and keeping it to a single prefix check is deliberate: it is the one
decision separating "answer inline" from "stop for a human", and it should be
readable at a glance.

This is only possible because every MCP server in the stack is one we wrote to
that convention. An earlier version vendored a third-party server and needed
three hand-maintained lists keyed on *its* tool names — which of its tools
counted as writes, which to hide from the model, which descriptions to rewrite.
Any of the three would silently stop matching if an upstream release renamed a
tool. Retiring that server retired all three lists.

**`write_` means "a human must approve this", not "this edits configuration."**
Those are different sets. `write_clear_ipsec_sa` changes no configuration at all
— it tears down a live security association — and it is gated because traffic
stops when it runs. `write_save_config` adds no configuration either; it makes
the running config survive a reload. The gate is drawn around consequences.

### Config changes are two steps, because a router isn't a REST API

For Junos and IOS-XE, a change is never a single call:

1. `preview_config_change` loads the change and returns what would actually
   happen — on Junos, the device's own `show | compare`.
2. A human approves **that diff**, not the model's description of it.
3. `write_apply_previewed_config` takes **only a preview id**, so it cannot
   commit anything that was not reviewed.
4. The commit goes in under an auto-revert timer (`commit confirmed` on Junos,
   `configure terminal revert timer` on IOS-XE).
5. The server reconnects on a **new session** to prove the device still answers,
   and confirms only if it does.

**A change that severs management reverts itself.**

Note the asymmetry this leaves. Reads are bounded by construction — every
operational read runs a command the server chose, so the model picks a *tool*,
never a *command*, and there is no guessed syntax. **Config changes are not
bounded that way: the model writes the `set` lines.** What protects that side is
the diff coming from the device, not from the model.

### Secrets are scrubbed at one chokepoint

Everything the model, the event trail and the logs ever see about a tool result
passes through `redaction.py` — including results from our own servers, whose
server-side redaction is key-based.

That belt-and-braces exists because of a real leak. A plain read through the
vendored Juniper server —

```
show configuration | display set
```

— returned `set system root-authentication encrypted-password "$6$..."`, the
SHA-512 crypt of the device's root password, straight into the model context,
the event trail and the container log. Nothing was misconfigured. There was
simply no scrubber on that path, because a key-based denylist looks for a JSON
field named `password` and a device config is a flat blob of `set` lines with no
key to match on. `redaction.py` handles both shapes; `test_redaction.py` pins
the exact line that got through.

---

## Repositories

| Repo | What it wraps | Tools (read / write) |
|---|---|---|
| [`hpe-edgeconnect-mcp`](https://github.com/anderson-jason573/hpe-edgeconnect-mcp) | HPE Aruba EdgeConnect Orchestrator (REST) | 11 (9 / 2) |
| [`proxmox-ve-mcp`](https://github.com/anderson-jason573/proxmox-ve-mcp) | Proxmox VE across N standalone hosts (REST) | 24 (12 / 12) |
| [`juniper-junos-mcp`](https://github.com/anderson-jason573/juniper-junos-mcp) | Junos / SRX (NETCONF over SSH, `junos-eznc`) | 15 (13 / 2) |
| [`cisco-iosxe-mcp`](https://github.com/anderson-jason573/cisco-iosxe-mcp) | Cisco IOS-XE (CLI over SSH, `scrapli`) | 19 (16 / 3) |

The compose file builds all four straight from GitHub, so a clone of this repo
is the only checkout you need. To hack on a server locally, point its `build:`
at a relative path instead of the URL.

---

## Running it

```bash
git clone https://github.com/anderson-jason573/universal-network-director
cd universal-network-director
cp .env.example .env          # fill in real values
docker compose up --build     # first build pulls the four server repos
```

Then:

```bash
# Read-only query — runs inline and answers
curl -X POST localhost:8000/chat -H 'content-type: application/json' \
  -d '{"message": "What is the tunnel status across all EdgeConnect appliances?"}'

# A request that triggers a write tool — comes back with pending_approvals
# instead of executing
curl -X POST localhost:8000/chat -H 'content-type: application/json' \
  -d '{"message": "Disable tunnel X on appliance Y"}'

# Inspect what is staged
curl localhost:8000/pending/<conversation_id>

# Approve (or reject) it
curl -X POST localhost:8000/approve -H 'content-type: application/json' \
  -d '{"approval_id": "<id from pending_approvals>", "approve": true}'
```

You'll also need, for whichever platforms you're using:

- `secrets/juniper/devices.json` and `secrets/cisco/devices.json` — plaintext
  device SSH credentials, `chmod 600`, owned by uid 1000. Schemas are in each
  server's README. **Separate files on purpose:** separate containers holding
  separate credentials is the reason the servers are split at all, so a bug in
  the Cisco path cannot reach the SRX.
- `config/protected-vms.json` — the Proxmox guests write tools must refuse to
  touch. Ships with **examples**; replace them before pointing at real hosts.

### Why the MCP servers publish no ports

The Director reaches them over the compose network by service name. Publishing
them to the host would let anything that can reach the host call an MCP server
**directly — bypassing the Director and therefore the approval gate entirely**,
e.g. `write_delete_vm` with a full-admin Proxmox token. To poke at one by hand,
use `docker compose run --rm --no-deps <svc> ...`, which joins the same network.

---

## What is not production-ready

Stated plainly, because the gate is worth nothing if the things around it are
assumed rather than checked:

- **No auth on the Director API.** `/chat` and `/approve` are open to anyone who
  can reach port 8000. Add authentication before this leaves localhost —
  preferably per-person, so the audit trail records *who* approved what.
- **In-memory state.** Conversations and staged approvals reset on restart. Fine
  for local development; swap in Redis or Postgres before you'd trust it with
  real changes.
- **No frontend.** `/chat`, `/approve` and `/pending/{id}` are plain JSON. The
  event trail already emits typed blocks (text / table / diagram / approval) for
  a UI to render, and a loud LAB/LIVE banner is the first thing that UI should
  have.
- **`edgeconnect_client.py` endpoint paths are illustrative.** They follow the
  general shape of the Orchestrator API; check them against your Orchestrator
  version's docs before relying on them. Exact paths and payloads vary by
  release.
- **Run every hop over TLS.** The only plain-HTTP hop baked into the compose
  file is Director → MCP servers, and it is acceptable *only* because both sit
  on one isolated internal network. Move it to https the moment those containers
  are on separate hosts or segments. ("Streamable HTTP transport" means
  network-reachable rather than a local subprocess — it is orthogonal to
  http-vs-https.)
- **Keep lab and live as entirely separate stacks.** Separate `.env`, separate
  everything, top to bottom.

## Layout

```
director/           FastAPI backend: Claude tool-use loop, approval gate,
                    redaction, event trail  ("the Director" -- distinct from
                    the EdgeConnect *Orchestrator*, which is HPE's SD-WAN
                    controller and a different thing entirely)
config/             protected-vms.json -- Proxmox guest denylist (tracked)
docs/               architecture, approval-flow and container-zone diagrams
docker-compose.yml  wires the Director to the four MCP servers
.env.example        copy to .env and fill in
```

## Tests

```bash
docker compose run --rm --no-deps --entrypoint python director test_classification.py
docker compose run --rm --no-deps --entrypoint python director test_describe_gate.py
docker compose run --rm --no-deps --entrypoint python director test_redaction.py
```

Standalone scripts, no pytest. `test_classification.py` pins the gate's
read/write split; `test_describe_gate.py` covers the approval-card rendering;
`test_redaction.py` includes the exact config line that leaked a password hash.

> These run the image's copy of the code — `docker compose build director`
> first, or you're testing a stale layer.

## License

Apache-2.0. See [LICENSE](LICENSE).
