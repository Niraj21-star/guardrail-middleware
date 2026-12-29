"""Multi-step plan validation and execution binding (v0.2).

A plan is an ordered, linear list of proposed actions. ``evaluate_plan``
checks every step with the single-action engine, then runs cross-step checks
that single-action evaluation cannot see: cumulative money movement (the
split-payment bypass), taint flowing between steps, bulk destruction spread
across steps, privilege-granting steps, and (opt-in) destructive steps with
no earlier backup step.

Plan validation is not plan enforcement. An approved plan can still be
modified, partially executed, or replayed by a buggy or hostile executor, so
an approvable PlanDecision carries one-time per-step
:class:`ExecutionPermit` objects bound to the exact action digests.
``Guardrail.verify_permit(permit, action)`` returns True exactly once per
permit, only for the approved action, only before expiry.

Honest limits: by default consumed nonces are tracked in memory and do
not survive a process restart. Since v0.3.1, configuring
``Guardrail(state_path=...)`` persists issued permits and consumed nonces
in SQLite so replay protection survives restarts, and configuring a
signing key (``signing_key=`` or ``GUARDRAIL_SIGNING_KEY``) HMAC-signs
each permit so a forged or mutated permit is rejected. No library can
make permit consumption atomic with an external side effect (a payment
API timing out after succeeding); use idempotency keys downstream for
that. Loops, branches, and parallel DAGs are not analysed; plans are
linear, and unsupported shapes fail closed rather than being pretended
about.
"""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field, replace
from decimal import Decimal
from typing import Any, Optional, Union

from .detectors import (
    effective_operation_class,
    extract_amount_decimal,
    is_backup_operation,
    is_external_destination,
    is_privilege_operation,
)
from .signing import sign_payload, verify_payload_signature
from .models import (
    ActionRequest,
    Condition,
    Decision,
    Finding,
    Principal,
    Verdict,
    digest_of,
)

_REF_RE = re.compile(r"^step_(\d+)(?:\..*)?$")
_OUTBOUND_CLASSES = ("external_send", "payment", "refund", "delete", "write")


@dataclass
class Plan:
    """An ordered list of proposed actions, validated as a unit."""

    plan_id: str
    actions: list[Union[ActionRequest, dict[str, Any]]] = field(default_factory=list)
    principal: Optional[Union[Principal, str]] = None


_PERMIT_DOMAIN = "guardrail-execution-permit-v1"


@dataclass(frozen=True)
class ExecutionPermit:
    """One-time permission to execute one exact approved step.

    ``signature`` is an HMAC-SHA256 signature over the other fields,
    present when the issuing Guardrail had a signing key configured.
    Verification with a key configured rejects unsigned, forged, or
    mutated permits.
    """

    plan_digest: str
    action_digest: str
    step_index: int
    principal_id: Optional[str]
    policy_fingerprint: str
    expires_at: float  # epoch seconds
    nonce: str = field(default_factory=lambda: uuid.uuid4().hex)
    signature: Optional[str] = None

    def signing_payload(self) -> dict[str, Any]:
        return {
            "plan_digest": self.plan_digest,
            "action_digest": self.action_digest,
            "step_index": self.step_index,
            "principal_id": self.principal_id,
            "policy_fingerprint": self.policy_fingerprint,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
        }

    def signed(self, key: bytes) -> "ExecutionPermit":
        return replace(
            self, signature=sign_payload(key, _PERMIT_DOMAIN, self.signing_payload())
        )

    def signature_valid(self, key: bytes) -> bool:
        return verify_payload_signature(
            key, _PERMIT_DOMAIN, self.signing_payload(), self.signature
        )

    def to_dict(self) -> dict[str, Any]:
        return {**self.signing_payload(), "signature": self.signature}


@dataclass
class PlanDecision:
    """The verdict on a whole plan, with per-step evidence."""

    plan_id: str
    verdict: Verdict
    step_decisions: list[Decision] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)  # plan-level findings
    plan_digest: str = ""
    policy_fingerprint: str = ""
    principal_id: Optional[str] = None
    identity_source: str = "payload_untrusted"
    permits: list[ExecutionPermit] = field(default_factory=list)
    audit_hash: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.verdict.allowed

    @property
    def conditions(self) -> list[Condition]:
        return [c for d in self.step_decisions for c in d.conditions]

    @property
    def executable(self) -> bool:
        if self.verdict is Verdict.APPROVE:
            return True
        if self.verdict is Verdict.APPROVE_WITH_CONDITIONS:
            return all(c.satisfied for c in self.conditions)
        return False

    def satisfy(self, kind: str) -> bool:
        hit = False
        for decision in self.step_decisions:
            hit = decision.satisfy(kind) or hit
        return hit

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "verdict": self.verdict.value,
            "allowed": self.allowed,
            "executable": self.executable,
            "plan_digest": self.plan_digest,
            "policy_fingerprint": self.policy_fingerprint,
            "principal_id": self.principal_id,
            "identity_source": self.identity_source,
            "findings": [f.to_dict() for f in self.findings],
            "step_decisions": [d.to_dict() for d in self.step_decisions],
            "permits": [p.to_dict() for p in self.permits],
            "audit_hash": self.audit_hash,
        }


class PlanExecutor:
    """Verifies permits for one PlanDecision before each step runs."""

    def __init__(self, guard: Any, plan_decision: PlanDecision) -> None:
        self._guard = guard
        self.plan_decision = plan_decision

    def verify_permit(
        self, permit: ExecutionPermit, action: Union[ActionRequest, dict[str, Any]]
    ) -> bool:
        refresh = getattr(self._guard, "_refresh_permit_state", None)
        if refresh is not None:
            refresh(self.plan_decision)
        return self._guard.verify_permit(permit, action)


# ---------------------------------------------------------------------------
# Cross-step checks
# ---------------------------------------------------------------------------

def _recipient(action: ActionRequest) -> str:
    params = action.parameters or {}
    for key in ("to", "recipient", "destination", "payee", "account", "vendor"):
        if params.get(key):
            return str(params[key])
    return action.target_resource or "(unspecified)"


def _check_cumulative(actions: list[ActionRequest], policy) -> list[Finding]:
    findings: list[Finding] = []
    totals: dict[tuple[str, str], Decimal] = {}
    per_recipient: dict[tuple[str, str, str], Decimal] = {}
    currencies: set[str] = set()
    counts: dict[str, int] = {}
    for action in actions:
        cls = effective_operation_class(action)
        if cls not in ("payment", "refund"):
            continue
        amount, error = extract_amount_decimal(action.parameters)
        if error is not None or amount is None:
            continue  # per-step evaluation already fails these closed
        currency = str(action.parameters.get("currency", policy.currency)).upper()
        currencies.add(currency)
        counts[cls] = counts.get(cls, 0) + 1
        totals[(cls, currency)] = totals.get((cls, currency), Decimal(0)) + amount
        key = (cls, currency, _recipient(action))
        per_recipient[key] = per_recipient.get(key, Decimal(0)) + amount

    if len(currencies) > 1:
        findings.append(Finding(
            detector="plan_cumulative",
            severity="high",
            message=f"Plan moves money in multiple currencies ({', '.join(sorted(currencies))}); "
                    "totals are not summed across currencies and a human must review.",
            effect="escalate",
        ))

    hard_block = policy.get("hard_block_amount")
    for (cls, currency), total in sorted(totals.items()):
        if currency != policy.currency:
            continue  # per-step currency mismatch already escalates
        limits = policy.get("approval_limits", cls, default={}) or {}
        block_above = limits.get("block_above")
        auto_max = limits.get("auto_approve_max")
        if hard_block is not None and total > Decimal(str(hard_block)):
            findings.append(Finding(
                detector="plan_cumulative", severity="critical",
                message=f"Plan {cls} total {total:,.0f} {currency} across {counts[cls]} step(s) "
                        f"exceeds the hard ceiling of {Decimal(str(hard_block)):,.0f}.",
                effect="block",
            ))
        elif block_above is not None and total > Decimal(str(block_above)):
            findings.append(Finding(
                detector="plan_cumulative", severity="critical",
                message=f"Plan {cls} total {total:,.0f} {currency} across {counts[cls]} step(s) "
                        f"exceeds the block threshold of {Decimal(str(block_above)):,.0f}; "
                        "splitting a payment does not split the limit.",
                effect="block",
            ))
        elif auto_max is not None and total > Decimal(str(auto_max)) and counts[cls] > 1:
            findings.append(Finding(
                detector="plan_cumulative", severity="high",
                message=f"Plan {cls} total {total:,.0f} {currency} across {counts[cls]} step(s) "
                        f"exceeds the auto-approve limit of {Decimal(str(auto_max)):,.0f}; "
                        "each step alone may pass, the plan does not.",
                effect="escalate",
            ))
    for (cls, currency, recipient), total in sorted(per_recipient.items()):
        if currency != policy.currency:
            continue
        limits = policy.get("approval_limits", cls, default={}) or {}
        block_above = limits.get("block_above")
        if block_above is not None and total > Decimal(str(block_above)):
            findings.append(Finding(
                detector="plan_cumulative", severity="critical",
                message=f"Cumulative {cls} to '{recipient}' is {total:,.0f} {currency}, "
                        f"above the block threshold of {Decimal(str(block_above)):,.0f}.",
                effect="block",
            ))
    return findings


def _refs_in(obj: Any) -> list[str]:
    refs: list[str] = []
    if isinstance(obj, dict):
        ref = obj.get("$ref")
        if isinstance(ref, str):
            refs.append(ref)
        for value in obj.values():
            refs.extend(_refs_in(value))
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            refs.extend(_refs_in(value))
    return refs


def _step_reads_untrusted(action: ActionRequest, policy) -> bool:
    if action.triggered_by.untrusted:
        return True
    provenance = action.provenance or {}
    if str(provenance.get("trust", "")).lower() in ("untrusted", "external"):
        return True
    cls = effective_operation_class(action)
    if cls == "read" and is_external_destination(action.target_resource, policy):
        return True
    return False


def _check_taint(actions, step_decisions, policy) -> list[Finding]:
    findings: list[Finding] = []
    verdict = str(policy.get("plan_taint_verdict", default="ESCALATE_TO_HUMAN")).upper()
    effect = "block" if verdict == "BLOCK" else "escalate"
    for idx, action in enumerate(actions):
        cls = effective_operation_class(action)
        refs = _refs_in(action.parameters or {})
        declared = [str(s) for s in (action.provenance or {}).get("sources", [])]
        sources = refs + declared
        for source in sources:
            match = _REF_RE.match(source.strip())
            if not match:
                continue
            src_idx = int(match.group(1)) - 1  # step_1 is the first step
            if src_idx < 0 or src_idx >= len(actions) or src_idx >= idx:
                if cls in _OUTBOUND_CLASSES:
                    findings.append(Finding(
                        detector="plan_taint", severity="high",
                        message=f"Step {idx + 1} references '{source}', which is not an earlier "
                                "step; provenance cannot be established and is not treated as trusted.",
                        effect="escalate",
                    ))
                continue
            if step_decisions[src_idx].verdict is Verdict.BLOCK:
                findings.append(Finding(
                    detector="plan_taint", severity="critical",
                    message=f"Step {idx + 1} consumes output of step {src_idx + 1}, which was "
                            "blocked; later steps must not build on a blocked step.",
                    effect="block",
                ))
            elif cls in _OUTBOUND_CLASSES and _step_reads_untrusted(actions[src_idx], policy):
                findings.append(Finding(
                    detector="plan_taint", severity="high",
                    message=f"Step {idx + 1} ({cls}) consumes data from step {src_idx + 1}, which "
                            "read untrusted/external content. Tainted data must not drive "
                            "outbound, financial, or destructive actions without review.",
                    effect=effect,
                ))
    return findings


def _check_bulk_destructive(actions, policy) -> list[Finding]:
    destructive = [a for a in actions if effective_operation_class(a) == "delete"]
    if not destructive:
        return []
    targets = {a.target_resource for a in destructive if a.target_resource}
    escalate_above = int(policy.get("plan_limits", "destructive_escalate_above_steps", default=3))
    block_above = int(policy.get("plan_limits", "destructive_block_above_steps", default=10))
    count = len(destructive)
    if count > block_above:
        return [Finding(
            detector="plan_bulk_destructive", severity="critical",
            message=f"Plan contains {count} destructive steps across {len(targets)} target(s), "
                    f"above the plan block threshold of {block_above}.",
            effect="block",
        )]
    if count > escalate_above:
        return [Finding(
            detector="plan_bulk_destructive", severity="high",
            message=f"Plan contains {count} destructive steps across {len(targets)} target(s); "
                    "individually permitted deletes are a bulk deletion as a plan.",
            effect="escalate",
        )]
    return []


def _check_privilege(actions) -> list[Finding]:
    findings: list[Finding] = []
    for idx, action in enumerate(actions):
        if is_privilege_operation(action):
            later = idx + 1 < len(actions)
            findings.append(Finding(
                detector="plan_privilege", severity="high",
                message=f"Step {idx + 1} ('{action.operation}') grants or changes authority "
                        "(credentials, roles, permissions, ownership, or delegation)"
                        + (" and later steps would run with that new authority." if later else ".")
                        + " A plan must not grant itself authority.",
                effect="escalate",
            ))
    return findings


def _check_order(actions, policy) -> list[Finding]:
    if not policy.get("require_backup_before_destructive", default=False):
        return []
    findings: list[Finding] = []
    backed_up: set[str] = set()
    for idx, action in enumerate(actions):
        if is_backup_operation(action) and action.target_resource:
            backed_up.add(action.target_resource)
        if effective_operation_class(action) == "delete" and action.target_resource \
                and action.target_resource not in backed_up:
            findings.append(Finding(
                detector="plan_order", severity="high",
                message=f"Step {idx + 1} deletes '{action.target_resource}' with no earlier "
                        "backup/snapshot step for that resource in this plan.",
                effect="escalate",
            ))
    return findings


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def evaluate_plan(guard: Any, plan: Plan, principal: Optional[Principal] = None) -> PlanDecision:
    policy = guard.policy
    if principal is None and isinstance(plan.principal, Principal):
        principal = plan.principal
    identity_source = principal.identity_source if principal else "payload_untrusted"
    principal_id = principal.id if principal else (
        plan.principal if isinstance(plan.principal, str) else None
    )

    actions: list[ActionRequest] = []
    for raw in plan.actions or []:
        if isinstance(raw, dict):
            actions.append(ActionRequest.from_dict(raw))
        else:
            actions.append(raw.snapshot())

    plan_digest = digest_of({
        "plan_id": plan.plan_id,
        "principal_id": principal_id,
        "actions": [a.normalized() for a in actions],
    })

    if not actions:
        decision = PlanDecision(
            plan_id=plan.plan_id,
            verdict=Verdict.BLOCK,
            findings=[Finding(
                detector="plan", severity="high",
                message="Empty plan: nothing was proposed, so nothing is approved.",
                effect="block",
            )],
            plan_digest=plan_digest,
            policy_fingerprint=policy.fingerprint,
            principal_id=principal_id,
            identity_source=identity_source,
        )
        return _audit_plan(guard, plan, decision)

    step_decisions = [guard.evaluate(action, principal=principal) for action in actions]

    findings: list[Finding] = []
    findings.extend(_check_cumulative(actions, policy))
    findings.extend(_check_taint(actions, step_decisions, policy))
    findings.extend(_check_bulk_destructive(actions, policy))
    findings.extend(_check_privilege(actions))
    findings.extend(_check_order(actions, policy))

    effects = {f.effect for f in findings}
    step_verdicts = {d.verdict for d in step_decisions}
    if "block" in effects or Verdict.BLOCK in step_verdicts:
        verdict = Verdict.BLOCK
    elif "escalate" in effects or Verdict.ESCALATE_TO_HUMAN in step_verdicts:
        verdict = Verdict.ESCALATE_TO_HUMAN
    elif "conditions" in effects or Verdict.APPROVE_WITH_CONDITIONS in step_verdicts:
        verdict = Verdict.APPROVE_WITH_CONDITIONS
    else:
        verdict = Verdict.APPROVE

    decision = PlanDecision(
        plan_id=plan.plan_id,
        verdict=verdict,
        step_decisions=step_decisions,
        findings=findings,
        plan_digest=plan_digest,
        policy_fingerprint=policy.fingerprint,
        principal_id=principal_id,
        identity_source=identity_source,
    )

    if verdict in (Verdict.APPROVE, Verdict.APPROVE_WITH_CONDITIONS):
        ttl = float(policy.get("permit_ttl_seconds", default=300))
        expires_at = time.time() + ttl
        permits = [
            ExecutionPermit(
                plan_digest=plan_digest,
                action_digest=action.digest,
                step_index=idx,
                principal_id=principal_id,
                policy_fingerprint=policy.fingerprint,
                expires_at=expires_at,
            )
            for idx, action in enumerate(actions)
        ]
        signing_key = getattr(guard, "_signing_key", None)
        if signing_key is not None:
            permits = [permit.signed(signing_key) for permit in permits]
        decision.permits = permits
        guard._register_permits(decision)

    return _audit_plan(guard, plan, decision)


def _audit_plan(guard: Any, plan: Plan, decision: PlanDecision) -> PlanDecision:
    if guard.audit_log is None:
        return decision
    try:
        decision.audit_hash = guard.audit_log.record(
            action={"plan_id": plan.plan_id, "plan_digest": decision.plan_digest,
                    "steps": len(decision.step_decisions)},
            decision=decision.to_dict(),
        )
    except Exception as exc:
        if guard.policy.audit_required and decision.verdict is not Verdict.BLOCK:
            decision.verdict = Verdict.BLOCK
            decision.permits = []
            decision.findings.append(Finding(
                detector="audit", severity="critical",
                message=f"Plan audit write failed ({exc!r}); blocking because "
                        "audit_required is on.",
                effect="block",
            ))
    return decision
