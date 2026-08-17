"""
The approval gate. Any tool call flagged as a write (see
MCPServerPool.is_write_tool) gets staged here instead of executed
immediately. The frontend renders staged calls as a confirmation card;
only a POST to /approve actually runs them.

In-memory store for a starter project. Swap for Redis/a DB before this
goes anywhere near production -- you'll want staged approvals to survive
a restart and to be auditable.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class PendingApproval:
    id: str
    conversation_id: str
    tool_name: str
    arguments: dict[str, Any]
    anthropic_tool_use_id: str
    # What to SHOW the human, when the raw arguments are not reviewable on their
    # own. junosgw's apply tool takes only a preview_id, so its arguments say
    # nothing useful -- this carries the device's own `show | compare` output
    # instead. None for every other server today, and the prompt falls back to
    # the arguments exactly as before.
    context: str | None = None
    created_at: datetime = field(default_factory=_now)
    status: str = "pending"  # pending | rejected | executed | failed


class ApprovalStore:
    def __init__(self) -> None:
        self._pending: dict[str, PendingApproval] = {}

    def stage(
        self,
        conversation_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        anthropic_tool_use_id: str,
        context: str | None = None,
    ) -> PendingApproval:
        approval = PendingApproval(
            id=str(uuid.uuid4()),
            conversation_id=conversation_id,
            tool_name=tool_name,
            arguments=arguments,
            anthropic_tool_use_id=anthropic_tool_use_id,
            context=context,
        )
        self._pending[approval.id] = approval
        return approval

    def get(self, approval_id: str) -> PendingApproval | None:
        return self._pending.get(approval_id)

    def mark(self, approval_id: str, status: str) -> None:
        if approval_id in self._pending:
            self._pending[approval_id].status = status

    def pending_for_conversation(self, conversation_id: str) -> list[PendingApproval]:
        return [
            a for a in self._pending.values()
            if a.conversation_id == conversation_id and a.status == "pending"
        ]
