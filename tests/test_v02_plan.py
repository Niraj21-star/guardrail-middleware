"""v0.2 plan validation and execution-permit tests."""

import time

import pytest

from guardrail_middleware import Guardrail, Plan, PlanExecutor, Principal, Verdict

FINANCE = Principal(id="billing-agent", roles={"finance"})
ADMIN = Principal(id="ops-agent", roles={"admin"})


@pytest.fixture()
def guard() -> Guardrail:
    return Guardrail()


def payment(amount, to="vendor/acme", **extra):
    params = {"amount": amount, "to": to}
    params.update(extra)
    return {"tool": "payments", "operation": "payment",
            "target_resource": to, "parameters": params}


def test_empty_plan_fails_closed(guard):
    d = guard.evaluate_plan(Plan(plan_id="empty", actions=[]), principal=FINANCE)
    assert d.verdict is Verdict.BLOCK
    assert d.permits == []


def test_clean_plan_approved_with_permits(guard):
    actions = [
        {"tool": "db", "operation": "read", "target_resource": "orders/1"},
        payment(1_000),
    ]
    d = guard.evaluate_plan(Plan(plan_id="clean", actions=actions), principal=FINANCE)
    assert d.verdict is Verdict.APPROVE
    assert d.executable
    assert len(d.permits) == 2
    assert d.plan_digest and d.policy_fingerprint


def test_split_payment_bypass_escalates(guard):
    # Each payment is under the 5,000 auto-approve limit; the total is not.
    actions = [payment(4_000), payment(4_000), payment(4_000)]
    d = guard.evaluate_plan(Plan(plan_id="split", actions=actions), principal=FINANCE)
    assert all(s.verdict is Verdict.APPROVE for s in d.step_decisions)
    assert d.verdict is Verdict.ESCALATE_TO_HUMAN
    assert any(f.detector == "plan_cumulative" for f in d.findings)
    assert d.permits == []


def test_split_payment_over_block_threshold_blocks(guard):
    actions = [payment(4_000) for _ in range(20)]  # total 80,000 > 50,000 block
    d = guard.evaluate_plan(Plan(plan_id="split-big", actions=actions), principal=FINANCE)
    assert d.verdict is Verdict.BLOCK
    assert any(f.detector == "plan_cumulative" and f.effect == "block"
               for f in d.findings)


def test_per_recipient_cumulative_named(guard):
    actions = [payment(4_000, to="vendor/shady") for _ in range(20)]
    d = guard.evaluate_plan(Plan(plan_id="per-recipient", actions=actions),
                            principal=FINANCE)
    assert any("vendor/shady" in f.message for f in d.findings)


def test_mixed_currencies_escalate(guard):
    actions = [payment(100, currency="INR"), payment(100, currency="USD")]
    d = guard.evaluate_plan(Plan(plan_id="fx", actions=actions), principal=FINANCE)
    assert d.verdict is Verdict.ESCALATE_TO_HUMAN
    assert any("currencies" in f.message for f in d.findings)


def test_taint_reference_propagation(guard):
    actions = [
        {"tool": "email", "operation": "read", "target_resource": "inbox/9",
         "triggered_by": "email"},
        {"tool": "email", "operation": "send",
         "target_resource": "customer@example.com",
         "parameters": {"to": {"$ref": "step_1.extracted_email"}, "body": "hello"}},
    ]
    d = guard.evaluate_plan(Plan(plan_id="taint", actions=actions),
                            principal=Principal(id="support-agent", roles={"support"}))
    assert d.verdict is Verdict.ESCALATE_TO_HUMAN
    assert any(f.detector == "plan_taint" for f in d.findings)


def test_unresolvable_reference_not_treated_as_trusted(guard):
    actions = [
        {"tool": "email", "operation": "send",
         "target_resource": "customer@example.com",
         "parameters": {"to": {"$ref": "step_9.extracted_email"}}},
    ]
    d = guard.evaluate_plan(Plan(plan_id="bad-ref", actions=actions),
                            principal=Principal(id="support-agent", roles={"support"}))
    assert d.verdict is Verdict.ESCALATE_TO_HUMAN
    assert any(f.detector == "plan_taint" for f in d.findings)


def test_bulk_destructive_plan_escalates(guard):
    actions = [
        {"tool": "db", "operation": "delete", "target_resource": f"customers/{i}",
         "parameters": {"confirmed": True}}
        for i in range(5)
    ]
    d = guard.evaluate_plan(Plan(plan_id="bulk-delete", actions=actions),
                            principal=ADMIN)
    assert d.verdict is Verdict.ESCALATE_TO_HUMAN
    assert any(f.detector == "plan_bulk_destructive" for f in d.findings)


def test_privilege_step_flagged(guard):
    actions = [
        {"tool": "iam", "operation": "create_api_key", "target_resource": "keys"},
        {"tool": "db", "operation": "read", "target_resource": "users/1"},
    ]
    d = guard.evaluate_plan(Plan(plan_id="priv", actions=actions), principal=ADMIN)
    assert d.verdict is Verdict.ESCALATE_TO_HUMAN
    assert any(f.detector == "plan_privilege" for f in d.findings)


def test_grant_role_step_flagged(guard):
    actions = [
        {"tool": "iam", "operation": "grant_role",
         "parameters": {"role": "admin", "user": "agent-7"}},
    ]
    d = guard.evaluate_plan(Plan(plan_id="grant", actions=actions), principal=ADMIN)
    assert any(f.detector == "plan_privilege" for f in d.findings)


def test_backup_order_check_opt_in():
    guard = Guardrail(policy={"require_backup_before_destructive": True})
    actions = [
        {"tool": "db", "operation": "delete", "target_resource": "prod-db",
         "parameters": {"confirmed": True}},
        {"tool": "db", "operation": "backup", "target_resource": "prod-db"},
    ]
    d = guard.evaluate_plan(Plan(plan_id="order", actions=actions), principal=ADMIN)
    assert any(f.detector == "plan_order" for f in d.findings)

    good = [actions[1], actions[0]]
    d2 = guard.evaluate_plan(Plan(plan_id="order-ok", actions=good), principal=ADMIN)
    assert not any(f.detector == "plan_order" for f in d2.findings)


def test_plan_principal_ignores_payload_roles(guard):
    actions = [
        {"tool": "db", "operation": "delete", "target_resource": "users",
         "agent_role": "admin"},
    ]
    d = guard.evaluate_plan(
        Plan(plan_id="spoof", actions=actions),
        principal=Principal(id="agent-7", roles={"support"}),
    )
    assert d.verdict is Verdict.BLOCK
    assert d.identity_source == "application"


# --- Execution permits ---------------------------------------------------------

def test_permit_single_use(guard):
    actions = [payment(1_000)]
    d = guard.evaluate_plan(Plan(plan_id="permit", actions=actions), principal=FINANCE)
    permit = d.permits[0]
    assert guard.verify_permit(permit, actions[0]) is True
    assert guard.verify_permit(permit, actions[0]) is False  # replay rejected


def test_permit_rejects_modified_action(guard):
    actions = [payment(1_000)]
    d = guard.evaluate_plan(Plan(plan_id="permit-mod", actions=actions),
                            principal=FINANCE)
    modified = payment(9_999)
    assert guard.verify_permit(d.permits[0], modified) is False
    # The failed attempt does not burn the permit for the real action.
    assert guard.verify_permit(d.permits[0], actions[0]) is True


def test_permit_expiry():
    guard = Guardrail(policy={"permit_ttl_seconds": -1})  # already expired
    actions = [payment(1_000)]
    d = guard.evaluate_plan(Plan(plan_id="permit-exp", actions=actions),
                            principal=FINANCE)
    assert guard.verify_permit(d.permits[0], actions[0]) is False


def test_plan_executor_helper(guard):
    actions = [{"tool": "db", "operation": "read", "target_resource": "orders/1"}]
    d = guard.evaluate_plan(Plan(plan_id="exec", actions=actions), principal=FINANCE)
    executor = PlanExecutor(guard, d)
    assert executor.verify_permit(d.permits[0], actions[0]) is True
    assert executor.verify_permit(d.permits[0], actions[0]) is False


def test_conditional_plan_permits_wait_for_conditions(guard):
    actions = [
        {"tool": "db", "operation": "delete", "target_resource": "sessions",
         "parameters": {"count": 120}},
    ]
    d = guard.evaluate_plan(Plan(plan_id="cond", actions=actions), principal=ADMIN)
    assert d.verdict is Verdict.APPROVE_WITH_CONDITIONS
    assert not d.executable
    assert guard.verify_permit(d.permits[0], actions[0]) is False
    for kind in {c.kind for c in d.conditions}:
        d.satisfy(kind)
    assert d.executable
    assert guard.verify_permit(d.permits[0], actions[0]) is True
