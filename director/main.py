"""
Director API.

POST /chat     -- send a user message, get back assistant text plus any
                   tool calls that are staged and awaiting approval.
POST /approve  -- resolve one staged tool call (approve or reject). Once
                   every tool call from a given assistant turn is
                   resolved, the Director sends the results back to
                   Claude and continues the conversation automatically.
GET  /pending/{conversation_id} -- list what's currently awaiting approval.

This is a starter implementation: conversation state and staged
approvals are in-memory (module-level dicts) and reset on restart. Swap
in a real store (Redis/Postgres) before this handles anything you care
about persisting, and add real auth before exposing it beyond localhost.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any

import anthropic
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from approval import ApprovalStore
from event_trail import EventCollector, redact_args
from mcp_clients import MCPServerPool, UndescribableWrite, default_pool

MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-opus-4-8")

mcp_pool: MCPServerPool
approvals = ApprovalStore()
anthropic_client = anthropic.AsyncAnthropic()

# conversation_id -> Anthropic-format message history
conversations: dict[str, list[dict[str, Any]]] = {}
# conversation_id -> {tool_use_id: resolved tool_result text or None if still pending}
in_flight_turns: dict[str, dict[str, str | None]] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    global mcp_pool
    mcp_pool = default_pool()
    await mcp_pool.connect_all()
    yield
    await mcp_pool.close()


app = FastAPI(lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten before this leaves your laptop
    allow_methods=["*"],
    allow_headers=["*"],
)


class ChatRequest(BaseModel):
    conversation_id: str | None = None
    message: str


class ChatResponse(BaseModel):
    conversation_id: str
    text: str
    pending_approvals: list[dict[str, Any]]
    # Ordered play-by-play of every stage handled during THIS request
    # (model call, tool calls + results, staged writes, resolutions). The
    # trail from a /chat and its follow-up /approve concatenate by `seq`.
    events: list[dict[str, Any]] = []


class ApproveRequest(BaseModel):
    approval_id: str
    approve: bool  # False = reject


SYSTEM_PROMPT = (
    "You are a network and infrastructure operations assistant with tools to "
    "inspect and manage EdgeConnect SD-WAN appliances, Juniper SRX firewalls, "
    "and Proxmox VE virtualization hosts, across both a live network and a lab "
    "network. Proxmox hosts are selected by a `host` label (e.g. server1, "
    "server2) and guests by their numeric vmid; use list_hosts/list_vms to "
    "discover them. Prefer read/status tools freely. Write/config-changing "
    "tools require human approval and will be paused automatically -- explain "
    "what you're proposing and why when you call one, so the approval card "
    "makes sense to the reviewer. "
    # Junos config changes are two steps, and the model has to know that the
    # first one is free. This is guidance, NOT the control: no tool exists that
    # commits in one shot, and write_apply_previewed_config takes only a
    # preview_id -- there is no parameter it could smuggle unreviewed config
    # through. Wording here only saves it a wrong turn; the tool signatures are
    # what make the wrong turn impossible.
    "For Juniper configuration changes, always call preview_config_change first "
    "-- it commits nothing and returns the device's own `show | compare` -- then "
    "write_apply_previewed_config with the preview_id it returned. Show the "
    "reviewer the diff you got back. If the diff is not what you intended, "
    "preview again rather than applying."
)


async def _run_turn(conversation_id: str, events: EventCollector) -> ChatResponse:
    """Calls Claude with the current history + tools, executes read tools
    inline, stages write tools, and returns as soon as either the model
    is done talking or a write tool needs a human. Emits a stage event for
    each step into `events`."""
    history = conversations[conversation_id]
    tools = await mcp_pool.list_all_tools()

    t0 = time.monotonic()
    response = await anthropic_client.messages.create(
        model=MODEL,
        max_tokens=2000,
        system=SYSTEM_PROMPT,
        messages=history,
        tools=tools,
    )
    call_ms = int((time.monotonic() - t0) * 1000)
    history.append({"role": "assistant", "content": response.content})

    text_parts = [b.text for b in response.content if b.type == "text"]
    tool_use_blocks = [b for b in response.content if b.type == "tool_use"]

    events.emit(
        "claude_call",
        {
            "model": MODEL,
            "stop_reason": response.stop_reason,
            "input_tokens": response.usage.input_tokens,
            "output_tokens": response.usage.output_tokens,
            "ms": call_ms,
            "num_tool_calls": len(tool_use_blocks),
        },
    )
    if text_parts:
        events.emit("assistant_text", {"text": "\n".join(text_parts)})

    if not tool_use_blocks:
        return ChatResponse(
            conversation_id=conversation_id,
            text="\n".join(text_parts),
            pending_approvals=[],
            events=events.events,
        )

    resolved: dict[str, str | None] = {}
    for block in tool_use_blocks:
        is_write = mcp_pool.is_write_tool(block.name)
        events.emit(
            "tool_call",
            {
                "tool": block.name,
                "server": block.name.split("__", 1)[0],
                "is_write": is_write,
                "args": redact_args(block.input),
            },
        )
        if is_write:
            # Ask the owning server to describe this call in terms the human can
            # actually review. junosgw returns the device's own `show | compare`
            # for the previewed change; every other server returns None today and
            # the prompt falls back to the raw arguments, as it always has.
            try:
                context = await mcp_pool.describe_call(block.name, block.input)
            except UndescribableWrite as exc:
                # The owning server can describe this kind of write but cannot
                # describe THIS one -- an expired preview_id, typically. Staging
                # it anyway would put an error message in front of the human as
                # the description of a change they are being asked to authorise.
                # Refuse to stage, and hand the reason back to the model so it
                # can re-preview; the write itself never reaches the device.
                result = f"ERROR calling {block.name}: {exc}"
                resolved[block.id] = result
                events.emit(
                    "approval_refused",
                    {"tool": block.name, "args": redact_args(block.input), "reason": str(exc)},
                )
                events.emit(
                    "tool_result", {"tool": block.name, "ok": False, "ms": 0, "result": result}
                )
                continue
            staged = approvals.stage(
                conversation_id, block.name, block.input, block.id, context=context
            )
            resolved[block.id] = None  # awaiting human
            events.emit(
                "approval_staged",
                {
                    "approval_id": staged.id,
                    "tool": block.name,
                    "args": redact_args(block.input),
                    "context": context,
                },
            )
        else:
            # A tool error (device down, wrong endpoint, timeout) must NOT
            # crash the turn: if it did, this assistant message would be left
            # with a tool_use that has no matching tool_result, which breaks
            # the Anthropic message ordering on the next call. Feed the error
            # back to Claude as a normal (error) result instead.
            t1 = time.monotonic()
            try:
                result = await mcp_pool.call_tool(block.name, block.input)
                ok = True
            except Exception as exc:  # noqa: BLE001 -- surface any tool failure to the model
                result = f"ERROR calling {block.name}: {exc}"
                ok = False
            resolved[block.id] = result
            events.emit(
                "tool_result",
                {
                    "tool": block.name,
                    "ok": ok,
                    "ms": int((time.monotonic() - t1) * 1000),
                    "result": result,
                },
            )

    in_flight_turns[conversation_id] = resolved

    if all(v is not None for v in resolved.values()):
        # No writes were staged this turn -- feed results back and continue.
        return await _submit_tool_results(conversation_id, events)

    pending = [
        {
            "approval_id": a.id,
            "tool_name": a.tool_name,
            "arguments": a.arguments,
            "context": a.context,
        }
        for a in approvals.pending_for_conversation(conversation_id)
    ]
    return ChatResponse(
        conversation_id=conversation_id,
        text="\n".join(text_parts),
        pending_approvals=pending,
        events=events.events,
    )


async def _submit_tool_results(conversation_id: str, events: EventCollector) -> ChatResponse:
    resolved = in_flight_turns.pop(conversation_id)
    tool_result_content = [
        {"type": "tool_result", "tool_use_id": tool_use_id, "content": content}
        for tool_use_id, content in resolved.items()
    ]
    conversations[conversation_id].append({"role": "user", "content": tool_result_content})
    return await _run_turn(conversation_id, events)


@app.post("/chat", response_model=ChatResponse)
async def chat(req: ChatRequest) -> ChatResponse:
    conversation_id = req.conversation_id or str(uuid.uuid4())
    conversations.setdefault(conversation_id, [])

    if conversation_id in in_flight_turns and any(
        v is None for v in in_flight_turns[conversation_id].values()
    ):
        raise HTTPException(409, "This conversation has pending approvals -- resolve them before sending a new message.")

    conversations[conversation_id].append({"role": "user", "content": req.message})
    return await _run_turn(conversation_id, EventCollector(conversation_id))


@app.post("/approve", response_model=ChatResponse)
async def approve(req: ApproveRequest) -> ChatResponse:
    pending = approvals.get(req.approval_id)
    if pending is None:
        raise HTTPException(404, "Unknown approval_id")
    if pending.status != "pending":
        raise HTTPException(409, f"Approval already resolved as '{pending.status}'")

    conversation_id = pending.conversation_id
    events = EventCollector(conversation_id)
    t0 = time.monotonic()
    if req.approve:
        # Same rule as inline reads: an execution failure comes back as an
        # error result rather than crashing, so the conversation stays valid
        # and Claude can react to the failure.
        try:
            result_text = await mcp_pool.call_tool(pending.tool_name, pending.arguments)
            status = "executed"
            ok = True
        except Exception as exc:  # noqa: BLE001
            result_text = f"ERROR executing approved action {pending.tool_name}: {exc}"
            status = "failed"
            ok = False
        decision = "approved"
    else:
        result_text = "Rejected by human reviewer. This action was not executed."
        status = "rejected"
        decision = "rejected"
        ok = True  # nothing failed -- the action was intentionally not run
    approvals.mark(pending.id, status)

    # Three vocabularies describe one approval, deliberately -- they answer
    # different questions, so don't collapse them:
    #   approve   (request, bool)  what the human clicked
    #   decision  (event, str)     approved | rejected -- the human's choice
    #   ok        (event, bool)    did the approved action then succeed
    #   status    (event + store)  pending | rejected | executed | failed
    # `status` is the pair (decision, ok) as a single word, and is the SAME word
    # the approval store holds. It is emitted so a consumer -- a frontend, an
    # audit log -- can filter the trail for "failed" directly instead of
    # rederiving it from two fields and hoping it got the combination right.
    # Note approved-but-failed is a real state: the gate let it through and the
    # backend refused. That is why `ok` cannot be folded into `decision`.
    events.emit(
        "approval_resolved",
        {
            "approval_id": pending.id,
            "tool": pending.tool_name,
            "decision": decision,
            "ok": ok,
            "status": status,
            "ms": int((time.monotonic() - t0) * 1000),
            "result": result_text,
        },
    )

    in_flight_turns[conversation_id][pending.anthropic_tool_use_id] = result_text

    if all(v is not None for v in in_flight_turns[conversation_id].values()):
        return await _submit_tool_results(conversation_id, events)

    pending_list = [
        {
            "approval_id": a.id,
            "tool_name": a.tool_name,
            "arguments": a.arguments,
            "context": a.context,
        }
        for a in approvals.pending_for_conversation(conversation_id)
    ]
    return ChatResponse(
        conversation_id=conversation_id,
        text="",
        pending_approvals=pending_list,
        events=events.events,
    )


@app.get("/pending/{conversation_id}")
async def pending(conversation_id: str) -> list[dict[str, Any]]:
    return [
        {
            "approval_id": a.id,
            "tool_name": a.tool_name,
            "arguments": a.arguments,
            "context": a.context,
        }
        for a in approvals.pending_for_conversation(conversation_id)
    ]
