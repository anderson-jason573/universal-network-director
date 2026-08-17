"""
Structured per-stage event trail for a chat turn.

Every stage of handling a `/chat` (and `/approve`) request emits one event:
the model call, each tool call and its result, a write being staged for
approval, and that write's eventual resolution. Each event shares a common
envelope and carries a small stage-specific `data` payload.

The SAME event objects are used three ways:
  1. logged live to stdout (visible in `docker compose logs -f director`);
  2. returned to the caller as the `events` array on the HTTP response;
  3. (future) pushed frame-by-frame over an SSE `/chat/stream` endpoint --
     `stage` becomes the SSE `event:` name, `data` the `data:` payload.

So the transport can change later without the payload changing.

State (the per-conversation `seq` counter) is in-memory and resets on
restart, same as the rest of this starter Director.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

# ---------------------------------------------------------------------------
# Redaction lives in redaction.py, shared with the tool-result path in
# mcp_clients.py -- one denylist, one set of rules, applied to arguments on
# their way in and results on their way out. It used to be defined here and
# cover arguments only, on the assumption that results arrived pre-scrubbed by
# our own MCP servers. That assumption did not hold for the vendored Juniper
# server: see redaction.py.
#
# Re-exported rather than imported directly by callers so `from event_trail
# import redact_args` keeps working.
# ---------------------------------------------------------------------------

from redaction import redact_args  # noqa: F401,E402  (re-export)


# ---------------------------------------------------------------------------
# Logging. Guarantee our events reach stdout even under uvicorn's own logging
# config, by attaching a dedicated handler once and not propagating to root.
# ---------------------------------------------------------------------------

logger = logging.getLogger("director.events")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(_handler)
    logger.propagate = False
logger.setLevel(logging.INFO)

_LOG_PREVIEW = 120  # chars; the JSON event keeps the full result, the log line truncates


def _truncate(text: Any) -> str:
    s = str(text)
    return s if len(s) <= _LOG_PREVIEW else f"{s[:_LOG_PREVIEW]}...(+{len(s) - _LOG_PREVIEW})"


def _format(event: dict[str, Any]) -> str:
    """Render one event as a compact, human-scannable log line."""
    stage = event["stage"]
    d = event["data"]
    if stage == "claude_call":
        return (
            f"claude {d['model']} stop={d['stop_reason']} "
            f"{d['input_tokens']}in/{d['output_tokens']}out {d['ms']}ms "
            f"tools={d['num_tool_calls']}"
        )
    if stage == "assistant_text":
        return f"text: {_truncate(d['text'])}"
    if stage == "tool_call":
        kind = "WRITE" if d["is_write"] else "read"
        return f"{kind} call {d['tool']} {json.dumps(d['args'])}"
    if stage == "tool_result":
        return f"result {d['tool']} {'ok' if d['ok'] else 'ERR'} {d['ms']}ms -> {_truncate(d['result'])}"
    if stage == "approval_staged":
        # `context` (junosgw's `show | compare` for the pending change) is
        # deliberately NOT written to the log line -- only noted as present. A
        # config diff can carry pre-shared keys, SNMP communities or RADIUS
        # secrets, and arg-name redaction cannot reach inside a freeform diff
        # string. The approver still sees it in full on the HTTP response, which
        # is the one place it is actually needed; this keeps it out of the
        # container's stdout. Same reasoning as the ncclient log-level clamp in
        # junos-gateway-mcp-server/junos_client.py.
        has_context = " +diff" if d.get("context") else ""
        return (
            f"STAGE {d['tool']} -> approval {d['approval_id']} "
            f"{json.dumps(d['args'])}{has_context}"
        )
    if stage == "approval_resolved":
        return (
            f"RESOLVE {d['approval_id']} {d['decision']} "
            f"{'ok' if d['ok'] else 'ERR'} {d['ms']}ms -> {_truncate(d['result'])}"
        )
    if stage == "error":
        return f"ERROR at {d['where']}: {d['message']}"
    return json.dumps(d)


# ---------------------------------------------------------------------------
# Collector. One per HTTP request; seq is monotonic per conversation so the
# trails from a `/chat` and its follow-up `/approve` concatenate cleanly.
# ---------------------------------------------------------------------------

_seq_counters: dict[str, int] = {}


def _next_seq(conversation_id: str) -> int:
    n = _seq_counters.get(conversation_id, 0)
    _seq_counters[conversation_id] = n + 1
    return n


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class EventCollector:
    """Accumulates the events emitted while handling a single request, and
    logs each one as it happens. Return `.events` on the HTTP response."""

    def __init__(self, conversation_id: str) -> None:
        self.conversation_id = conversation_id
        self.events: list[dict[str, Any]] = []

    def emit(self, stage: str, data: dict[str, Any]) -> dict[str, Any]:
        event = {
            "seq": _next_seq(self.conversation_id),
            "ts": _now_iso(),
            "conversation_id": self.conversation_id,
            "stage": stage,
            "data": data,
        }
        self.events.append(event)
        logger.info("[chat %s#%d] %s", self.conversation_id[:8], event["seq"], _format(event))
        return event
