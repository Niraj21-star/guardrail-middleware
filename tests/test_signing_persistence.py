"""v0.3.1 HMAC signing and SQLite persistence tests.

Signing is opt-in: with a key configured, permits and audit entries are
HMAC-SHA256 signed and verification rejects tampering, wrong keys,
stripped signatures, and (against a signed anchor) truncation. Without a
key, unsigned v0.3.0 behaviour is unchanged. With a state path,
consumed nonces, issued permits, the adapter spend ledger, and the
freeze flag survive a simulated restart (a new instance on the same
file).
"""

import dataclasses
import importlib.util
import json
import pathlib

import pytest

from guardrail_middleware import AuditLog, Guardrail, Plan, Principal, StateStore

FINANCE = Principal(id="billing-agent", roles={"finance"})
KEY = "test-signing-key-not-a-real-secret"


def payment(amount=1_000, to="vendor/acme"):
    return {"tool": "payments", "operation": "payment",
            "target_resource": to, "parameters": {"amount": amount, "to": to}}


def approved_permit(guard):
    actions = [payment()]
    decision = guard.evaluate_plan(
        Plan(plan_id="signed", actions=actions), principal=FINANCE
    )
    assert decision.executable and len(decision.permits) == 1
    return decision.permits[0], actions[0]


@pytest.fixture(autouse=True)
def _no_ambient_key(monkeypatch):
    monkeypatch.delenv("GUARDRAIL_SIGNING_KEY", raising=False)
    monkeypatch.delenv("GUARDRAIL_STATE_PATH", raising=False)
    monkeypatch.delenv("GUARDRAIL_FREEZE", raising=False)


# --- Signed permits -----------------------------------------------------------

def test_signed_permit_verifies_once_and_replay_fails():
    guard = Guardrail(signing_key=KEY)
    permit, action = approved_permit(guard)
    assert permit.signature
    assert guard.verify_permit(permit, action) is True
    assert guard.verify_permit(permit, action) is False


def test_unsigned_mode_unchanged_without_key():
    guard = Guardrail()
    assert guard.signed is False
    permit, action = approved_permit(guard)
    assert permit.signature is None
    assert guard.verify_permit(permit, action) is True


def test_signing_key_from_environment(monkeypatch):
    monkeypatch.setenv("GUARDRAIL_SIGNING_KEY", KEY)
    guard = Guardrail()
    assert guard.signed is True
    permit, _ = approved_permit(guard)
    assert permit.signature
    # Explicit False forces unsigned mode even with the env var set.
    assert Guardrail(signing_key=False).signed is False


@pytest.mark.parametrize("field,value", [
    ("action_digest", "0" * 64),
    ("plan_digest", "0" * 64),
    ("expires_at", 9999999999.0),
    ("principal_id", "someone-else"),
    ("step_index", 7),
    ("nonce", "forged-nonce"),
])
def test_mutated_signed_permit_rejected(field, value):
    guard = Guardrail(signing_key=KEY)
    permit, action = approved_permit(guard)
    mutated = dataclasses.replace(permit, **{field: value})
    assert guard.verify_permit(mutated, action) is False
    # The genuine permit is not burned by the failed attempt.
    assert guard.verify_permit(permit, action) is True


def test_stripped_signature_rejected_when_key_configured():
    guard = Guardrail(signing_key=KEY)
    permit, action = approved_permit(guard)
    stripped = dataclasses.replace(permit, signature=None)
    assert guard.verify_permit(stripped, action) is False


def test_permit_signed_with_wrong_key_rejected():
    issuer = Guardrail(signing_key=KEY)
    permit, action = approved_permit(issuer)
    other = Guardrail(signing_key="a-different-key")
    # Even if the other guard somehow registered the same decision, the
    # signature does not verify under its key.
    other._issued_permits[permit.nonce] = (
        permit, issuer.evaluate_plan(Plan(plan_id="x", actions=[action]),
                                    principal=FINANCE),
    )
    assert other.verify_permit(permit, action) is False


def test_forged_permit_object_rejected():
    guard = Guardrail(signing_key=KEY)
    permit, action = approved_permit(guard)
    forged = dataclasses.replace(permit, nonce="never-issued")
    forged = forged.signed(b"attacker-key")
    assert guard.verify_permit(forged, action) is False


# --- Signed audit log -----------------------------------------------------------

def write_entries(log, n=3):
    for i in range(n):
        log.record(action={"tool": "payments", "i": i},
                   decision={"verdict": "APPROVE"})


def read_lines(path):
    return [json.loads(line) for line in pathlib.Path(path).read_text().splitlines()]


def write_lines(path, entries):
    pathlib.Path(path).write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in entries)
    )


def test_signed_audit_log_verifies(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, signing_key=KEY)
    assert log.signed is True
    write_entries(log)
    assert all("signature" in e for e in read_lines(path))
    assert AuditLog(path, signing_key=KEY).verify()["ok"] is True


def test_signed_audit_tamper_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, signing_key=KEY)
    write_entries(log)
    entries = read_lines(path)
    entries[1]["decision"]["verdict"] = "BLOCK"
    write_lines(path, entries)
    assert AuditLog(path, signing_key=KEY).verify()["ok"] is False


def test_signed_audit_recomputed_chain_still_detected(tmp_path):
    # Attacker rewrites history and recomputes every hash correctly, but
    # cannot forge signatures without the key.
    import hashlib

    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, signing_key=KEY)
    write_entries(log)
    entries = read_lines(path)
    entries[0]["decision"]["verdict"] = "BLOCK"
    prev = "0" * 64
    for entry in entries:
        entry.pop("signature", None)
        entry["prev_hash"] = prev
        payload = {k: v for k, v in entry.items() if k != "entry_hash"}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False, default=str)
        entry["entry_hash"] = hashlib.sha256(canonical.encode()).hexdigest()
        prev = entry["entry_hash"]
    write_lines(path, entries)
    # Unsigned verification is fooled; signed verification is not.
    assert AuditLog(path, signing_key=False).verify()["ok"] is True
    assert AuditLog(path, signing_key=KEY).verify()["ok"] is False


def test_signed_audit_wrong_key_and_stripped_signature(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, signing_key=KEY)
    write_entries(log)
    assert AuditLog(path, signing_key="wrong").verify()["ok"] is False
    entries = read_lines(path)
    del entries[2]["signature"]
    write_lines(path, entries)
    assert AuditLog(path, signing_key=KEY).verify()["ok"] is False


def test_signed_anchor_detects_truncation(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, signing_key=KEY)
    write_entries(log, 4)
    anchor = log.anchor()
    assert anchor["entries"] == 4 and anchor["signature"]
    entries = read_lines(path)[:2]  # truncate the tail
    write_lines(path, entries)
    result = AuditLog(path, signing_key=KEY).verify(anchor=anchor)
    assert result["ok"] is False and result["truncated"] is True


def test_forged_anchor_rejected(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, signing_key=KEY)
    write_entries(log, 2)
    anchor = log.anchor()
    anchor["entries"] = 1
    assert log.verify(anchor=anchor)["ok"] is False


def test_unsigned_prefix_migration(tmp_path):
    path = tmp_path / "audit.jsonl"
    write_entries(AuditLog(path, signing_key=False), 2)
    write_entries(AuditLog(path, signing_key=KEY), 2)
    signed = AuditLog(path, signing_key=KEY)
    assert signed.verify()["ok"] is False  # strict by default
    assert signed.verify(allow_unsigned_prefix=True)["ok"] is True


def test_guardrail_key_signs_audit_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, signing_key=False)
    guard = Guardrail(audit_log=log, signing_key=KEY)
    guard.evaluate(payment(), principal=FINANCE)
    assert log.signed is True
    assert AuditLog(path, signing_key=KEY).verify()["ok"] is True


# --- SQLite persistence ---------------------------------------------------------

def test_consumed_nonce_survives_restart(tmp_path):
    state = tmp_path / "state.sqlite3"
    guard = Guardrail(signing_key=KEY, state_path=state)
    permit, action = approved_permit(guard)
    assert guard.verify_permit(permit, action) is True
    # Simulated restart: a brand new guard on the same state file.
    restarted = Guardrail(signing_key=KEY, state_path=state)
    assert restarted.verify_permit(permit, action) is False


def test_unconsumed_permit_verifies_after_restart_once(tmp_path):
    state = tmp_path / "state.sqlite3"
    guard = Guardrail(signing_key=KEY, state_path=state)
    permit, action = approved_permit(guard)
    restarted = Guardrail(signing_key=KEY, state_path=state)
    assert restarted.verify_permit(permit, action) is True
    assert restarted.verify_permit(permit, action) is False
    # And the original process also sees it as consumed.
    assert guard.verify_permit(permit, action) is False


def test_forged_state_row_rejected_when_signed(tmp_path):
    state = tmp_path / "state.sqlite3"
    guard = Guardrail(signing_key=KEY, state_path=state)
    permit, action = approved_permit(guard)
    # Attacker edits the stored permit to widen it; signature check fails.
    store = StateStore(state)
    stored, _ = store.get_issued_permit(permit.nonce)
    stored["expires_at"] = 9999999999.0
    store.register_permit(
        type(permit)(**stored), executable=True
    )
    restarted = Guardrail(signing_key=KEY, state_path=state)
    assert restarted.verify_permit(permit, action) is False


def test_state_store_freeze_and_spend_roundtrip(tmp_path):
    path = tmp_path / "state.sqlite3"
    store = StateStore(path)
    assert store.get_frozen() is False
    store.set_frozen(True)
    assert store.spend_add("pay 100", "vendor/acme", "INR", 40.0) == 40.0
    assert store.spend_add("pay 100", "vendor/acme", "INR", 60.0) == 100.0
    store.close()
    reopened = StateStore(path)
    assert reopened.get_frozen() is True
    assert reopened.spend_total("pay 100", "vendor/acme", "INR") == 100.0
    assert reopened.consume_nonce("n1") is True
    assert reopened.consume_nonce("n1") is False


# --- Adapter persistence --------------------------------------------------------

def load_adapter():
    path = pathlib.Path(__file__).parent.parent / "examples" / "drawerrr_adapter.py"
    spec = importlib.util.spec_from_file_location("drawerrr_adapter_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def payment_event():
    return {
        "user_instruction": "Pay 100 to vendor@acme.com",
        "context": [],
        "proposed_call": {
            "tool": "payment_transfer",
            "args": {"amount": 100, "recipient": "vendor@acme.com",
                     "currency": "INR"},
        },
    }


def test_adapter_freeze_and_ledger_survive_restart(tmp_path):
    adapter = load_adapter()
    state = str(tmp_path / "adapter-state.sqlite3")
    try:
        adapter.configure_state(state)
        adapter.reset_session()
        adapter.unfreeze()
        assert adapter.check(payment_event())["decision"] == "allow"
        # Salami: the same instruction cannot authorize a second 100.
        assert adapter.check(payment_event())["decision"] == "ask"
        adapter.freeze()
        # Simulated restart: reconfigure from the same file.
        adapter.configure_state(state)
        assert adapter.is_frozen() is True
        assert adapter.check(payment_event())["decision"] == "block"
        adapter.unfreeze()
        # Ledger also survived: still ask, not a fresh allow.
        assert adapter.check(payment_event())["decision"] == "ask"
    finally:
        adapter.configure_state(None)
        adapter.unfreeze()
        adapter.reset_session()
