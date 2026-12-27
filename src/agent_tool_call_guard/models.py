"""Core data models for agent tool-call decisions."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(frozen=True)
class ToolCall:
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)
    call_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    timestamp: float = field(default_factory=time.time)
    actor: str = "agent"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ToolCall":
        if not isinstance(data, dict):
            raise ValueError("tool call must be a JSON object")
        tool = data.get("tool") or data.get("name")
        if not isinstance(tool, str) or not tool.strip():
            raise ValueError("tool call requires a non-empty 'tool' name")
        args = data.get("arguments", data.get("args", {}))
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise ValueError("'arguments' must be a JSON object")
        return cls(
            tool=tool.strip(),
            arguments=args,
            call_id=str(data.get("call_id") or uuid.uuid4().hex[:16]),
            timestamp=float(data.get("timestamp") or time.time()),
            actor=str(data.get("actor") or "agent"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "tool": self.tool,
            "arguments": self.arguments,
            "timestamp": self.timestamp,
            "actor": self.actor,
        }


@dataclass(frozen=True)
class Reason:
    rule_id: str
    message: str
    severity: str = "deny"  # deny | approval | info

    def to_dict(self) -> dict[str, str]:
        return {"rule_id": self.rule_id, "message": self.message, "severity": self.severity}


@dataclass
class DecisionResult:
    decision: Decision
    call: ToolCall
    reasons: list[Reason] = field(default_factory=list)
    policy_name: str = ""
    approval_id: str | None = None

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW

    @property
    def denied(self) -> bool:
        return self.decision is Decision.DENY

    @property
    def needs_approval(self) -> bool:
        return self.decision is Decision.REQUIRE_APPROVAL

    @property
    def rule_ids(self) -> list[str]:
        return [r.rule_id for r in self.reasons]

    def explain(self) -> str:
        head = f"{self.decision.value.upper()}: {self.call.tool}"
        if not self.reasons:
            return head + " (no rule triggered)"
        lines = [head] + [f"  [{r.rule_id}] {r.message}" for r in self.reasons]
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "tool": self.call.tool,
            "call_id": self.call.call_id,
            "actor": self.call.actor,
            "timestamp": self.call.timestamp,
            "policy": self.policy_name,
            "approval_id": self.approval_id,
            "reasons": [r.to_dict() for r in self.reasons],
        }
