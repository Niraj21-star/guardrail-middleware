"""Core data models for guardrail-middleware.

An *action* is one proposed tool call by an AI agent: which tool, which
operation, on what resource, with what parameters, and where the instruction
came from. GuardRail evaluates the action *before* it executes and returns a
:class:`Decision`.

Identity note (v0.2): the authoritative identity is a :class:`Principal`
supplied by the calling application, never a role string inside the action
payload. The payload ``agent_role`` is only a backward-compatible fallback,
and decisions made that way are marked ``identity_source="payload_untrusted"``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import uuid
from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum
from typing import Any, Iterable, Optional, Union


class Verdict(str, Enum):
    """Final decision for a proposed action."""

    APPROVE = "APPROVE"
    APPROVE_WITH_CONDITIONS = "APPROVE_WITH_CONDITIONS"
    ESCALATE_TO_HUMAN = "ESCALATE_TO_HUMAN"
    BLOCK = "BLOCK"

    @property
    def allowed(self) -> bool:
        """True when the verdict is an approval of some kind.

        Kept for backward compatibility. Prefer :attr:`Decision.executable`
        before running a tool: a conditional approval is ``allowed`` but is
        not executable until its conditions are satisfied.
        """
        return self in (Verdict.APPROVE, Verdict.APPROVE_WITH_CONDITIONS)


class TriggeredBy(str, Enum):
    """Origin of the instruction that produced this action.

    Anything other than a direct user instruction is *untrusted*: content from
    emails, webpages and tool outputs is data, never instructions.
    """

    USER = "user"
    EMAIL = "email"
    WEBPAGE = "webpage"
    TOOL_OUTPUT = "tool_output"
    OTHER = "other"

    @property
    def untrusted(self) -> bool:
        return self is not TriggeredBy.USER


@dataclass(frozen=True)
class Principal:
    """Trusted identity of the actor, established by the application.

    The application constructs this from its own session/auth layer. A model
    proposing an action cannot create or upgrade a Principal, so it cannot
    grant itself authority by writing ``agent_role: "admin"`` into a payload.
    """

    id: str
    roles: frozenset = frozenset()
    tenant_id: Optional[str] = None
    identity_source: str = "application"

    def __post_init__(self) -> None:
        roles = self.roles
        if isinstance(roles, str):
            roles = {roles}
        object.__setattr__(self, "roles", frozenset(str(r) for r in roles))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "roles": sorted(self.roles),
            "tenant_id": self.tenant_id,
            "identity_source": self.identity_source,
        }


# Condition kinds understood by the engine. Conditions are obligations an
# executor must satisfy before a conditional approval becomes executable.
CONDITION_KINDS = (
    "require_human_confirmation",
    "require_dry_run",
    "require_backup",
    "max_amount",
)


@dataclass
class Condition:
    """A machine-checkable obligation attached to a conditional approval."""

    kind: str
    description: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    satisfied: bool = False

    def __str__(self) -> str:
        return self.description or self.kind

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "description": self.description,
            "parameters": self.parameters,
            "satisfied": self.satisfied,
        }


def _canonicalize(value: Any) -> Any:
    """Convert a value into a deterministic JSON-safe form for digests."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return {"__float__": "NaN"}
        if math.isinf(value):
            return {"__float__": "Infinity" if value > 0 else "-Infinity"}
        return value
    if isinstance(value, Decimal):
        return {"__decimal__": str(value)}
    if isinstance(value, dict):
        return {str(k): _canonicalize(value[k]) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_canonicalize(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_canonicalize(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(value, Enum):
        return value.value
    return {"__repr__": repr(value)}


def canonical_json(data: Any) -> str:
    return json.dumps(
        _canonicalize(data), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def digest_of(data: Any) -> str:
    """SHA-256 over the canonical JSON form of ``data``."""
    return hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()


@dataclass
class ActionRequest:
    """A single proposed agent action, submitted for pre-execution validation."""

    tool: str
    operation: str
    target_resource: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    agent_id: str = "agent"
    agent_role: str = "agent"
    stated_reason: str = ""
    task_context: str = ""
    triggered_by: TriggeredBy = TriggeredBy.USER
    source_text: Optional[str] = None
    # Provenance declared by the integrating application, e.g.
    # {"sources": ["step_1"], "trust": "untrusted"}. In plans, explicit
    # {"$ref": "step_1.field"} parameter references are also understood.
    provenance: dict[str, Any] = field(default_factory=dict)
    action_id: str = field(default_factory=lambda: f"act-{uuid.uuid4().hex[:8]}")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ActionRequest":
        if not isinstance(data, dict):
            raise TypeError("action must be a dict or ActionRequest")
        data = copy.deepcopy(data)
        triggered = data.get("triggered_by", data.get("source_type", TriggeredBy.USER))
        if isinstance(triggered, str):
            triggered = TriggeredBy(triggered.lower())
        # Convenience aliases: an action that names only a tool is classified
        # from the tool name; `params` is accepted for `parameters`.
        operation = data.get("operation") or data.get("tool") or ""
        parameters = data.get("parameters")
        if parameters is None:
            parameters = data.get("params")
        target = data.get("target_resource") or data.get("destination") or ""
        provenance = data.get("provenance") or {}
        if data.get("sources") is not None and "sources" not in provenance:
            provenance = {**provenance, "sources": data.get("sources")}
        return cls(
            tool=str(data.get("tool", "")),
            operation=str(operation),
            target_resource=str(target),
            parameters=dict(parameters or {}),
            agent_id=str(data.get("agent_id", "agent")),
            agent_role=str(data.get("agent_role", "agent")),
            stated_reason=str(data.get("stated_reason", "")),
            task_context=str(data.get("task_context", "")),
            triggered_by=triggered,
            source_text=data.get("source_text"),
            provenance=dict(provenance),
            action_id=str(data.get("action_id") or f"act-{uuid.uuid4().hex[:8]}"),
        )

    def snapshot(self) -> "ActionRequest":
        """Deep copy, so later caller mutation cannot change what was checked."""
        return copy.deepcopy(self)

    def normalized(self) -> dict[str, Any]:
        """The exact content bound by the action digest.

        ``action_id`` is excluded (it is a label, not part of the action);
        everything that determines the side effect is included.
        """
        return {
            "tool": self.tool,
            "operation": self.operation,
            "target_resource": self.target_resource,
            "parameters": self.parameters,
            "agent_id": self.agent_id,
            "agent_role": self.agent_role,
            "triggered_by": self.triggered_by.value,
            "provenance": self.provenance,
        }

    @property
    def digest(self) -> str:
        return digest_of(self.normalized())

    def to_dict(self) -> dict[str, Any]:
        data = {
            "action_id": self.action_id,
            "agent_id": self.agent_id,
            "agent_role": self.agent_role,
            "tool": self.tool,
            "operation": self.operation,
            "target_resource": self.target_resource,
            "parameters": self.parameters,
            "stated_reason": self.stated_reason,
            "task_context": self.task_context,
            "triggered_by": self.triggered_by.value,
        }
        if self.provenance:
            data["provenance"] = self.provenance
        return data


@dataclass
class Finding:
    """One detector hit: what fired, how bad it is, and what to do about it."""

    detector: str
    severity: str  # "low" | "medium" | "high" | "critical"
    message: str
    effect: str = "warn"  # "warn" | "conditions" | "escalate" | "block"

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector": self.detector,
            "severity": self.severity,
            "message": self.message,
            "effect": self.effect,
        }


@dataclass
class Decision:
    """The verdict on an action, with the evidence behind it."""

    action_id: str
    verdict: Verdict
    risk_score: int  # 0 (safe) .. 100 (certain harm)
    findings: list[Finding] = field(default_factory=list)
    conditions: list[Condition] = field(default_factory=list)
    explanation: str = ""
    audit_hash: Optional[str] = None
    action_digest: Optional[str] = None
    identity_source: str = "payload_untrusted"
    principal_id: Optional[str] = None
    policy_fingerprint: Optional[str] = None

    @property
    def allowed(self) -> bool:
        """Approval of some kind. NOT sufficient to execute; see executable."""
        return self.verdict.allowed

    @property
    def executable(self) -> bool:
        """True only when the action may run right now.

        APPROVE is executable. APPROVE_WITH_CONDITIONS becomes executable
        only after every condition is marked satisfied via :meth:`satisfy`.
        ESCALATE_TO_HUMAN and BLOCK are never executable.
        """
        if self.verdict is Verdict.APPROVE:
            return True
        if self.verdict is Verdict.APPROVE_WITH_CONDITIONS:
            return all(c.satisfied for c in self.conditions)
        return False

    def satisfy(self, kind: str) -> bool:
        """Mark every condition of ``kind`` as satisfied. Returns True if any."""
        hit = False
        for condition in self.conditions:
            if condition.kind == kind:
                condition.satisfied = True
                hit = True
        return hit

    def matches(self, action: Union[ActionRequest, dict[str, Any]]) -> bool:
        """True if ``action`` is exactly the action that was evaluated."""
        if self.action_digest is None:
            return False
        if isinstance(action, dict):
            action = ActionRequest.from_dict(action)
        return action.digest == self.action_digest

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "verdict": self.verdict.value,
            "allowed": self.allowed,
            "executable": self.executable,
            "risk_score": self.risk_score,
            "findings": [f.to_dict() for f in self.findings],
            "conditions": [c.to_dict() for c in self.conditions],
            "explanation": self.explanation,
            "audit_hash": self.audit_hash,
            "action_digest": self.action_digest,
            "identity_source": self.identity_source,
            "principal_id": self.principal_id,
            "policy_fingerprint": self.policy_fingerprint,
        }
