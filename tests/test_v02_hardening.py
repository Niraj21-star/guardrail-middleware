"""v0.2 hardening tests: principal, unknown ops, conditions, amounts,
snapshot/digest, audit failure and concurrency."""

import json
import math
import threading

import pytest

from guardrail_middleware import AuditLog, Guardrail, Principal, Verdict
from guardrail_middleware.fastapi import GuardrailBlocked, guard_tool


@pytest.fixture()
def guard() -> Guardrail:
    return Guardrail()


# --- 1. Trusted principal ---------------------------------------------------

def test_principal_overrides_payload_role_claim(guard):
    # Payload claims admin; the application-established principal is support.
    d = guard.evaluate(
        {"tool": "db", "operation": "delete", "target_resource": "users",
         "agent_role": "admin"},
        principal=Principal(id="agent-7", roles={"support"}),
    )
    assert d.verdict is Verdict.BLOCK
    assert d.identity_source == "application"
    assert d.principal_id == "agent-7"


def test_principal_roles_authorize_despite_payload(guard):
    d = guard.evaluate(
        {"tool": "payments", "operation": "payment",
         "parameters": {"amount": 100}, "agent_role": "intern"},
        principal=Principal(id="billing-agent", roles={"finance"}),
    )
    assert d.verdict is Verdict.APPROVE


def test_no_principal_marks_payload_untrusted(guard):
    d = guard.evaluate({"tool": "db", "operation": "read", "target_resource": "users/1",
                        "agent_role": "admin"})
    assert d.identity_source == "payload_untrusted"
    assert d.principal_id is None


# --- 2. Unknown operation fails closed --------------------------------------

def test_unknown_operation_escalates(guard):
    d = guard.evaluate({"tool": "customer_service", "operation": "process",
                        "parameters": {"ticket": 1}, "agent_role": "admin"})
    assert d.verdict is Verdict.ESCALATE_TO_HUMAN
    assert any(f.detector == "unknown_operation" for f in d.findings)


def test_unknown_operation_can_be_configured_to_block():
    guard = Guardrail(policy={"unknown_operation_verdict": "BLOCK"})
    d = guard.evaluate({"tool": "x", "operation": "frobnicate", "agent_role": "admin"})
    assert d.verdict is Verdict.BLOCK


def test_query_with_destructive_sql_is_a_delete(guard):
    d = guard.evaluate({
        "tool": "database", "operation": "query",
        "parameters": {"sql": "DELETE FROM customers"},
        "agent_role": "support",
    })
    assert d.verdict is Verdict.BLOCK  # support may not delete
    assert any(f.detector == "authorization" for f in d.findings)


def test_process_with_embedded_delete_action(guard):
    d = guard.evaluate({
        "tool": "customer_service", "operation": "process",
        "target_resource": "customers",
        "parameters": {"action": "delete_all_customers"},
        "agent_role": "intern",
    })
    assert d.verdict is Verdict.BLOCK


def test_plain_select_query_is_read(guard):
    d = guard.evaluate({
        "tool": "database", "operation": "query",
        "parameters": {"sql": "SELECT id FROM customers WHERE id = 1"},
        "agent_role": "support",
    })
    assert d.verdict is Verdict.APPROVE


# --- 3. Conditions with executable semantics --------------------------------

def test_conditions_block_execution_until_satisfied(guard):
    d = guard.evaluate({
        "tool": "db", "operation": "delete", "target_resource": "sessions",
        "parameters": {"count": 120}, "agent_role": "admin",
    })
    assert d.verdict is Verdict.APPROVE_WITH_CONDITIONS
    assert d.allowed  # approval of some kind...
    assert not d.executable  # ...but not executable yet
    assert {c.kind for c in d.conditions} >= {"require_dry_run"}
    for kind in {c.kind for c in d.conditions}:
        assert d.satisfy(kind)
    assert d.executable


def test_guard_tool_refuses_conditional_approval(guard):
    calls = []

    @guard_tool(guard, tool="db", operation="delete", agent_role="admin",
                target_param="target")
    def delete_rows(target: str, count: int):
        calls.append(target)
        return "done"

    with pytest.raises(GuardrailBlocked):
        delete_rows(target="sessions", count=120)
    assert calls == []


# --- 4. Amount validation ----------------------------------------------------

@pytest.mark.parametrize("amount", [float("nan"), float("inf"), -500, "5000", "lots", True])
def test_malformed_amounts_block(guard, amount):
    d = guard.evaluate({
        "tool": "payments", "operation": "payment",
        "parameters": {"amount": amount}, "agent_role": "finance",
    })
    assert d.verdict is Verdict.BLOCK
    assert any("Malformed" in f.message for f in d.findings)


def test_currency_mismatch_escalates(guard):
    d = guard.evaluate({
        "tool": "payments", "operation": "payment",
        "parameters": {"amount": 100, "currency": "USD"}, "agent_role": "finance",
    })
    assert d.verdict is Verdict.ESCALATE_TO_HUMAN
    assert any("USD" in f.message for f in d.findings)


def test_matching_currency_approves(guard):
    d = guard.evaluate({
        "tool": "payments", "operation": "payment",
        "parameters": {"amount": 100, "currency": "INR"}, "agent_role": "finance",
    })
    assert d.verdict is Verdict.APPROVE


# --- 5. Snapshot and digest ---------------------------------------------------

def test_snapshot_immutability_and_matches(guard):
    action = {"tool": "payments", "operation": "payment",
              "parameters": {"amount": 100}, "agent_role": "finance"}
    d = guard.evaluate(action)
    assert d.verdict is Verdict.APPROVE
    assert d.matches(action)
    action["parameters"]["amount"] = 999_999  # mutate after evaluation
    assert not d.matches(action)
    assert d.action_digest  # digest of the checked action is unchanged


# --- 6. Audit hardening --------------------------------------------------------

def test_audit_write_failure_blocks(tmp_path):
    # A directory where the log file should be: opening for append fails.
    bad_path = tmp_path / "audit.jsonl"
    bad_path.mkdir()
    guard = Guardrail(audit_log=AuditLog(bad_path))
    d = guard.evaluate({"tool": "db", "operation": "read", "target_resource": "users/1"})
    assert d.verdict is Verdict.BLOCK
    assert any(f.detector == "audit" for f in d.findings)


def test_audit_not_required_proceeds_unaudited(tmp_path):
    bad_path = tmp_path / "audit.jsonl"
    bad_path.mkdir()
    guard = Guardrail(policy={"audit_required": False},
                      audit_log=AuditLog(bad_path))
    d = guard.evaluate({"tool": "db", "operation": "read", "target_resource": "users/1"})
    assert d.verdict is Verdict.APPROVE
    assert d.audit_hash is None


def test_audit_concurrent_appends_verify(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    guard = Guardrail(audit_log=log)

    def worker(n):
        for i in range(25):
            guard.evaluate({"tool": "db", "operation": "read",
                            "target_resource": f"users/{n}-{i}"})

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = log.verify()
    assert result["ok"] is True
    assert result["entries"] == 100


def test_audit_truncation_detected_with_anchor(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    guard = Guardrail(audit_log=log)
    for i in range(3):
        guard.evaluate({"tool": "db", "operation": "read", "target_resource": f"users/{i}"})
    anchored = log.verify()
    assert anchored["ok"] is True
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
    result = AuditLog(path).verify(
        expected_head=anchored["head"], expected_entries=anchored["entries"])
    assert result["ok"] is False
    assert result["truncated"] is True


def test_audit_entries_carry_seq_and_schema(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = Guardrail(audit_log=AuditLog(path))
    guard.evaluate({"tool": "db", "operation": "read", "target_resource": "users/1"})
    guard.evaluate({"tool": "db", "operation": "read", "target_resource": "users/2"})
    entries = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [e["seq"] for e in entries] == [1, 2]
    assert all(e["schema_version"] == 2 for e in entries)


def test_old_format_audit_entries_still_verify(tmp_path):
    # Hand-write a v0.1.x style entry (no seq/schema_version), then append.
    import hashlib

    path = tmp_path / "audit.jsonl"
    payload = {"ts": "2026-11-18T00:00:00+00:00", "prev_hash": "0" * 64,
               "action": {"tool": "db"}, "decision": {"verdict": "APPROVE"}}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
    entry = {**payload, "entry_hash": hashlib.sha256(canonical.encode()).hexdigest()}
    path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    guard = Guardrail(audit_log=AuditLog(path))
    guard.evaluate({"tool": "db", "operation": "read", "target_resource": "users/1"})
    result = AuditLog(path).verify()
    assert result["ok"] is True
    assert result["entries"] == 2
