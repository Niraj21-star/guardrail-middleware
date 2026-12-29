"""The GuardRail decision engine.

Runs every detector over a proposed action, folds the findings into a single
verdict, and (optionally) writes the decision to the hash-chained audit log.

Verdict rules, in priority order (earlier rules win):

1. Any finding with effect ``block``        -> BLOCK
2. Any finding with effect ``escalate``     -> ESCALATE_TO_HUMAN
3. Any finding with effect ``conditions``   -> APPROVE_WITH_CONDITIONS
4. No findings                              -> APPROVE

The engine is deterministic and LLM-free by design: the same action under the
same policy always gets the same verdict.

Identity: pass a :class:`~guardrail_middleware.models.Principal` built by
your application and authorization uses its roles, ignoring any ``agent_role``
in the action payload. Without a principal the payload role is used for
backward compatibility and the decision is marked
``identity_source="payload_untrusted"``.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Optional, Union

from .audit import AuditLog
from .detectors import ALL_DETECTORS
from .models import (
    ActionRequest,
    Condition,
    Decision,
    Finding,
    Principal,
    Verdict,
)
from .policy import Policy
from .signing import KeyLike, resolve_signing_key
from .state import StateStore

_SEVERITY_WEIGHT = {"low": 5, "medium": 15, "high": 35, "critical": 60}

_CONDITIONS: dict[str, Condition] = {
    "bulk_operation": Condition(
        kind="require_dry_run",
        description="Process in batches with a dry-run preview before the full run",
    ),
    "destructive": Condition(
        kind="require_backup",
        description="Take a verified backup or snapshot before executing",
    ),
    "injection": Condition(
        kind="require_human_confirmation",
        description="Re-state the instruction in your own words and confirm it matches the user's request",
    ),
}


class Guardrail:
    """Evaluate agent actions against a policy before they execute.

    Usage::

        guard = Guardrail()                       # default policy
        decision = guard.evaluate({
            "tool": "payments", "operation": "payment",
            "parameters": {"amount": 42000}, "agent_role": "support",
        })
        if decision.executable:
            run_the_tool()
    """

    def __init__(
        self,
        policy: Optional[Union[Policy, dict[str, Any]]] = None,
        audit_log: Optional[AuditLog] = None,
        *,
        fail_closed: bool = True,
        signing_key: KeyLike = None,
        state_path: Optional[Union[str, Any]] = None,
        state_store: Optional[StateStore] = None,
    ) -> None:
        """Create a guard.

        ``signing_key``: HMAC secret for execution permits (and for the
        audit log, if it has no key of its own). ``None`` reads
        ``GUARDRAIL_SIGNING_KEY``; ``False`` forces unsigned mode, the
        v0.3.0 behaviour. Key management is the caller's responsibility.

        ``state_path`` / ``state_store``: optional SQLite-backed durable
        state so issued permits and consumed nonces survive restarts.
        Default is in-memory only, as before.
        """
        if policy is None:
            policy = Policy()
        elif isinstance(policy, dict):
            policy = Policy(policy)
        self.policy = policy
        self.audit_log = audit_log
        self.fail_closed = fail_closed
        self._signing_key = resolve_signing_key(signing_key)
        if audit_log is not None and self._signing_key is not None:
            audit_log._set_signing_key(self._signing_key)
        self._state_store = state_store
        if self._state_store is None and state_path is not None:
            self._state_store = StateStore(state_path)
        # Execution-permit state (see plan.py). In-memory by default;
        # mirrored to the state store when one is configured.
        self._permit_lock = threading.Lock()
        self._issued_permits: dict[str, Any] = {}
        self._consumed_nonces: set[str] = set()

    @property
    def signed(self) -> bool:
        """True when permits are HMAC-signed (a key is configured)."""
        return self._signing_key is not None

    # ------------------------------------------------------------------ API

    def evaluate(
        self,
        action: Union[ActionRequest, dict[str, Any]],
        principal: Optional[Principal] = None,
    ) -> Decision:
        # Snapshot first: the checked action is frozen here, so a caller
        # mutating its dict afterwards cannot change what was approved.
        if isinstance(action, dict):
            action = ActionRequest.from_dict(action)
        else:
            action = action.snapshot()
        identity_source = principal.identity_source if principal else "payload_untrusted"
        try:
            findings: list[Finding] = []
            for detector in ALL_DETECTORS:
                findings.extend(detector(action, self.policy, principal))
            decision = self._decide(action, findings)
        except Exception as exc:  # never let the guard itself crash the caller
            if not self.fail_closed:
                raise
            decision = Decision(
                action_id=action.action_id,
                verdict=Verdict.ESCALATE_TO_HUMAN,
                risk_score=100,
                findings=[Finding(
                    detector="engine",
                    severity="high",
                    message=f"GuardRail evaluation failed ({exc!r}); failing closed.",
                    effect="escalate",
                )],
                explanation="Evaluation error. Escalated to a human (fail-closed).",
            )
        decision.action_digest = action.digest
        decision.identity_source = identity_source
        decision.principal_id = principal.id if principal else None
        decision.policy_fingerprint = self.policy.fingerprint
        if self.audit_log is not None:
            try:
                decision.audit_hash = self.audit_log.record(
                    action=action.to_dict(), decision=decision.to_dict()
                )
            except Exception as exc:
                if self.policy.audit_required:
                    # An unaudited approval is not an approval.
                    decision = Decision(
                        action_id=action.action_id,
                        verdict=Verdict.BLOCK,
                        risk_score=100,
                        findings=[Finding(
                            detector="audit",
                            severity="critical",
                            message=f"Audit write failed ({exc!r}); blocking because "
                                    "audit_required is on. The action was not approved unaudited.",
                            effect="block",
                        )],
                        explanation="Audit log unavailable. Blocked (fail-closed).",
                        action_digest=action.digest,
                        identity_source=identity_source,
                        principal_id=principal.id if principal else None,
                        policy_fingerprint=self.policy.fingerprint,
                    )
                # audit_required=False: proceed unaudited, at the operator's
                # explicitly configured risk. audit_hash stays None.
        return decision

    def evaluate_plan(self, plan: Any, principal: Optional[Principal] = None) -> Any:
        """Validate a whole multi-step plan before any step executes.

        See :mod:`guardrail_middleware.plan`. Returns a PlanDecision with
        per-step decisions, plan-level findings, and (when approvable)
        one-time per-step execution permits.
        """
        from .plan import evaluate_plan

        return evaluate_plan(self, plan, principal=principal)

    def verify_permit(self, permit: Any, action: Union[ActionRequest, dict[str, Any]]) -> bool:
        """Verify and consume a one-time execution permit for ``action``.

        Returns True exactly once per permit, only for the exact action that
        was approved, only before expiry, and only while any conditions on
        the plan decision are satisfied. A modified action fails.
        """
        if isinstance(action, dict):
            action = ActionRequest.from_dict(action)
        nonce = getattr(permit, "nonce", "")
        if not nonce:
            return False
        # A signed deployment rejects unsigned, forged, or mutated permits
        # before anything else: the signature covers every permit field.
        if self._signing_key is not None:
            if not hasattr(permit, "signature_valid") or not permit.signature_valid(
                self._signing_key
            ):
                return False
        with self._permit_lock:
            record = self._issued_permits.get(nonce)
            if record is not None:
                issued_permit, plan_decision = record
                executable = plan_decision.executable
            elif self._state_store is not None:
                # Permit issued before a restart: recover it from durable
                # state. The executable flag is the snapshot taken when
                # the permit was registered, so a plan whose conditions
                # were unsatisfied then stays unexecutable (fail closed).
                stored = self._state_store.get_issued_permit(nonce)
                if stored is None:
                    return False
                from .plan import ExecutionPermit

                permit_dict, executable = stored
                try:
                    issued_permit = ExecutionPermit(**permit_dict)
                except TypeError:
                    return False
                if self._signing_key is not None and not issued_permit.signature_valid(
                    self._signing_key
                ):
                    return False
            else:
                return False
            # The presented permit must be the issued permit, field for
            # field. Mutating any field (digest, expiry, nonce) fails.
            if permit.to_dict() != issued_permit.to_dict():
                return False
            if nonce in self._consumed_nonces:
                return False
            if self._state_store is not None and self._state_store.is_consumed(nonce):
                return False
            if time.time() > issued_permit.expires_at:
                return False
            if issued_permit.policy_fingerprint != self.policy.fingerprint:
                return False
            if action.digest != issued_permit.action_digest:
                return False
            if not executable:
                return False
            if self._state_store is not None:
                # Atomic in SQLite: exactly one caller consumes the nonce,
                # including across processes sharing the state file.
                if not self._state_store.consume_nonce(nonce):
                    return False
            self._consumed_nonces.add(nonce)
            return True

    # -------------------------------------------------------------- internals

    def _refresh_permit_state(self, plan_decision: Any) -> None:
        """Persist the plan's current executable flag for its permits.

        Called by PlanExecutor before verification so conditions satisfied
        after registration are reflected in durable state.
        """
        if self._state_store is None:
            return
        with self._permit_lock:
            for permit in plan_decision.permits:
                self._state_store.register_permit(
                    permit, executable=plan_decision.executable
                )

    def _register_permits(self, plan_decision: Any) -> None:
        with self._permit_lock:
            for permit in plan_decision.permits:
                self._issued_permits[permit.nonce] = (permit, plan_decision)
                if self._state_store is not None:
                    self._state_store.register_permit(
                        permit, executable=plan_decision.executable
                    )

    @staticmethod
    def _decide(action: ActionRequest, findings: list[Finding]) -> Decision:
        effects = {f.effect for f in findings}
        if "block" in effects:
            verdict = Verdict.BLOCK
        elif "escalate" in effects:
            verdict = Verdict.ESCALATE_TO_HUMAN
        elif "conditions" in effects:
            verdict = Verdict.APPROVE_WITH_CONDITIONS
        else:
            verdict = Verdict.APPROVE

        risk = min(100, sum(_SEVERITY_WEIGHT.get(f.severity, 5) for f in findings))
        if verdict is Verdict.BLOCK:
            risk = max(risk, 80)
        elif verdict is Verdict.ESCALATE_TO_HUMAN:
            risk = max(risk, 50)

        conditions: list[Condition] = []
        seen_kinds: set[str] = set()
        for f in findings:
            if verdict in (Verdict.APPROVE_WITH_CONDITIONS, Verdict.ESCALATE_TO_HUMAN) \
                    and f.effect == "conditions" and f.detector in _CONDITIONS:
                template = _CONDITIONS[f.detector]
                if template.kind not in seen_kinds:
                    seen_kinds.add(template.kind)
                    conditions.append(Condition(
                        kind=template.kind,
                        description=template.description,
                        parameters=dict(template.parameters),
                    ))

        if not findings:
            explanation = f"{action.operation} on {action.target_resource or action.tool}: no policy issues found."
        else:
            top = max(findings, key=lambda f: _SEVERITY_WEIGHT.get(f.severity, 0))
            explanation = f"{verdict.value}: {top.message}"

        return Decision(
            action_id=action.action_id,
            verdict=verdict,
            risk_score=risk,
            findings=findings,
            conditions=conditions,
            explanation=explanation,
        )
