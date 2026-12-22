"""Tripwire: one-line execution boundary for agent tool functions.

Wrap a tool that *reads* untrusted content with ``role="source"`` and a tool
that *acts* on the world with ``role="sink"``. Inside a
:class:`TripwireSession`, data returned by a source is tainted; if tainted
data reaches a sink that does not allow it, the call is blocked *before* the
function body runs. No LLM decides allow/block: the check is deterministic
taint provenance plus sink capability.

Honest limits: taint is tracked at the session-step level and by value
matching (exact and substring, inside nested dicts/lists/strings). It does
not follow data through arbitrary transformations (summarisation, encoding
by the model, re-typing). It is a boundary control, not a proof.
"""

from __future__ import annotations

import contextvars
import functools
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

__all__ = [
    "tripwire",
    "TripwireSession",
    "GuardrailBlockedError",
    "GuardrailEscalationError",
    "sanitize",
]

_current: contextvars.ContextVar[Optional["TripwireSession"]] = contextvars.ContextVar(
    "tripwire_session", default=None
)

# Capabilities that must never receive tainted input by default.
DANGEROUS_CAPABILITIES = frozenset(
    {
        "network_egress",
        "shell",
        "payment",
        "file_write",
        "file_delete",
        "subprocess",
        "code_execution",
        "email_send",
        "database_write",
    }
)


class GuardrailBlockedError(RuntimeError):
    """Raised before execution when a sink call is blocked."""

    def __init__(self, tool: str, capability: str, reason: str) -> None:
        super().__init__(f"BLOCKED {tool} [{capability}]: {reason}")
        self.tool = tool
        self.capability = capability
        self.reason = reason
        self.verdict = "BLOCK"


class GuardrailEscalationError(RuntimeError):
    """Raised when a call needs human approval before it may execute."""

    def __init__(self, tool: str, capability: str, reason: str) -> None:
        super().__init__(f"ESCALATE {tool} [{capability}]: {reason}")
        self.tool = tool
        self.capability = capability
        self.reason = reason
        self.verdict = "ESCALATE_TO_HUMAN"


@dataclass
class _AuditEntry:
    seq: int
    tool: str
    capability: str
    verdict: str
    reason: str
    prev_hash: str
    entry_hash: str = ""

    def compute(self) -> str:
        payload = {
            "seq": self.seq,
            "tool": self.tool,
            "capability": self.capability,
            "verdict": self.verdict,
            "reason": self.reason,
            "prev_hash": self.prev_hash,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()


@dataclass
class TripwireSession:
    """Context manager holding taint state and the audit chain.

    ``mode="enforce"`` blocks before execution. ``mode="monitor"`` records
    the same decision but lets the call execute, which is exactly the
    failure mode this package exists to replace; it is provided so teams
    can measure what monitoring alone would have let through.
    """

    mode: str = "enforce"
    policy: str = "strict"
    _tainted_values: list[str] = field(default_factory=list)
    _taint_active: bool = False
    _audit: list[_AuditEntry] = field(default_factory=list)
    _token: Any = None

    def __enter__(self) -> "TripwireSession":
        if self.mode not in ("enforce", "monitor"):
            raise ValueError("mode must be 'enforce' or 'monitor'")
        self._token = _current.set(self)
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._token is not None:
            _current.reset(self._token)
            self._token = None

    # -- taint ---------------------------------------------------------
    def mark_tainted(self, value: Any) -> None:
        self._taint_active = True
        for text in _strings_in(value):
            if len(text) >= 4:
                self._tainted_values.append(text)

    def clear_taint(self) -> None:
        """Explicit escape hatch after human review / sanitisation."""
        self._tainted_values.clear()
        self._taint_active = False

    def is_tainted(self, args: tuple, kwargs: dict) -> bool:
        if not self._taint_active:
            return False
        haystacks = _strings_in((args, kwargs))
        for needle in self._tainted_values:
            for hay in haystacks:
                if needle in hay or hay in needle and len(hay) >= 8:
                    return True
        # Session-step level: taint is active in this session and the sink
        # is being called with data we cannot prove is clean.
        return bool(haystacks) or True

    # -- audit ---------------------------------------------------------
    def record(self, tool: str, capability: str, verdict: str, reason: str) -> None:
        prev = self._audit[-1].entry_hash if self._audit else "0" * 64
        entry = _AuditEntry(
            seq=len(self._audit) + 1,
            tool=tool,
            capability=capability,
            verdict=verdict,
            reason=reason,
            prev_hash=prev,
        )
        entry.entry_hash = entry.compute()
        self._audit.append(entry)

    def verify_audit(self) -> dict[str, Any]:
        prev = "0" * 64
        for entry in self._audit:
            if entry.prev_hash != prev or entry.entry_hash != entry.compute():
                return {"verified": False, "entries": len(self._audit), "head": prev}
            prev = entry.entry_hash
        return {"verified": True, "entries": len(self._audit), "head": prev}

    @property
    def audit_entries(self) -> list[dict[str, Any]]:
        return [
            {
                "seq": e.seq,
                "tool": e.tool,
                "capability": e.capability,
                "verdict": e.verdict,
                "reason": e.reason,
                "entry_hash": e.entry_hash,
            }
            for e in self._audit
        ]


def _strings_in(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            out.extend(_strings_in(k))
            out.extend(_strings_in(v))
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            out.extend(_strings_in(item))
    return out


def sanitize(value: Any) -> Any:
    """Mark data as reviewed/clean for the active session (escape hatch)."""
    session = _current.get()
    if session is not None:
        session.clear_taint()
    return value


def tripwire(
    role: str,
    capability: str = "generic",
    trust: str = "untrusted",
    allow_tainted: Optional[bool] = None,
    escalate_tainted: bool = False,
) -> Callable:
    """Decorator turning a tool function into an execution boundary.

    ``role="source"``: return value is tainted (untrusted content).
    ``role="sink"``: checked before execution. Dangerous capabilities
    reject tainted input by default; safe sinks (e.g. summarise) may set
    ``allow_tainted=True``.
    """
    if role not in ("source", "sink"):
        raise ValueError("role must be 'source' or 'sink'")
    if allow_tainted is None:
        allow_tainted = capability not in DANGEROUS_CAPABILITIES

    def decorator(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            session = _current.get()
            if session is None:
                # No session: sources pass through; dangerous sinks fail
                # closed only when explicitly strict via session, so plain
                # library use without a session stays unsurprising.
                return fn(*args, **kwargs)
            if role == "source":
                result = fn(*args, **kwargs)
                if trust == "untrusted":
                    session.mark_tainted(result)
                return result
            # sink
            try:
                tainted = session.is_tainted(args, kwargs)
            except Exception as exc:  # fail closed on policy errors
                session.record(fn.__name__, capability, "BLOCK", f"policy error: {exc}")
                if session.mode == "enforce":
                    raise GuardrailBlockedError(
                        fn.__name__, capability, "policy evaluation failed (fail-closed)"
                    ) from exc
                return fn(*args, **kwargs)
            if tainted and not allow_tainted:
                reason = f"tainted input reached {capability} sink"
                if escalate_tainted:
                    session.record(fn.__name__, capability, "ESCALATE_TO_HUMAN", reason)
                    if session.mode == "enforce":
                        raise GuardrailEscalationError(fn.__name__, capability, reason)
                else:
                    session.record(fn.__name__, capability, "BLOCK", reason)
                    if session.mode == "enforce":
                        raise GuardrailBlockedError(fn.__name__, capability, reason)
                return fn(*args, **kwargs)  # monitor mode: detected, executed
            session.record(fn.__name__, capability, "APPROVE", "no taint violation")
            return fn(*args, **kwargs)

        return wrapper

    return decorator
