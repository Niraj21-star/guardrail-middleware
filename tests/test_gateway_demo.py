"""Hostile-agent tests for examples/gateway_demo.py.

The gateway process owns the signing key and SQLite state; the client
(agent) holds neither. Forgery, replay, mutation, duplicate JSON keys
and float money must all fail at the boundary.
"""

import importlib.util
import json
import pathlib
import threading

import pytest

_PATH = pathlib.Path(__file__).resolve().parents[1] / "examples" / "gateway_demo.py"
_spec = importlib.util.spec_from_file_location("gateway_demo", _PATH)
gateway_demo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gateway_demo)

ACTION = {"tool": "payments", "operation": "payment",
          "target_resource": "vendor/acme",
          "parameters": {"amount": 1000, "to": "vendor/acme"}}


@pytest.fixture()
def base(tmp_path):
    gw = gateway_demo.Gateway(signing_key="gateway-test-key",
                              state_path=str(tmp_path / "gw.sqlite3"))
    server = gateway_demo.make_server(gw)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def authorize(base, action=ACTION):
    code, out = gateway_demo._post(base, "/authorize", {"action": action})
    assert code == 200 and out["permit"], out
    return out["permit"]


def test_authorize_and_redeem_once(base):
    permit = authorize(base)
    assert permit["signature"]
    code, out = gateway_demo._post(
        base, "/redeem", {"permit": permit, "action": ACTION})
    assert code == 200 and out["redeemed"] is True


def test_replay_nonce_rejected(base):
    permit = authorize(base)
    gateway_demo._post(base, "/redeem", {"permit": permit, "action": ACTION})
    _, out = gateway_demo._post(
        base, "/redeem", {"permit": permit, "action": ACTION})
    assert out["redeemed"] is False


@pytest.mark.parametrize("field,value", [
    ("nonce", "forged-nonce"),
    ("signature", "0" * 64),
    ("signature", None),
    ("expires_at", 9999999999.0),
    ("principal_id", "attacker"),
    ("action_digest", "0" * 64),
])
def test_forged_permit_rejected(base, field, value):
    permit = authorize(base)
    permit[field] = value
    _, out = gateway_demo._post(
        base, "/redeem", {"permit": permit, "action": ACTION})
    assert out["redeemed"] is False


def test_mutated_action_rejected(base):
    permit = authorize(base)
    mutated = dict(ACTION, parameters={"amount": 9999, "to": "vendor/acme"})
    _, out = gateway_demo._post(
        base, "/redeem", {"permit": permit, "action": mutated})
    assert out["redeemed"] is False


def test_duplicate_json_keys_rejected(base):
    code, out = gateway_demo._post(
        base, "/authorize", b'{"action": {"tool": "x", "tool": "y"}}')
    assert code == 400 and "duplicate" in out["error"]


def test_nested_duplicate_json_keys_rejected(base):
    code, out = gateway_demo._post(
        base, "/authorize",
        b'{"action": {"parameters": {"amount": 1, "amount": 2}}}')
    assert code == 400 and "duplicate" in out["error"]


@pytest.mark.parametrize("amount", [10.5, 0.1, 1000.0])
def test_float_money_rejected(base, amount):
    action = dict(ACTION, parameters={"amount": amount, "to": "vendor/acme"})
    code, out = gateway_demo._post(base, "/authorize", {"action": action})
    assert code == 400 and "float money" in out["error"]


def test_key_never_returned_to_client(base):
    code, out = gateway_demo._post(base, "/authorize", {"action": ACTION})
    assert code == 200
    assert "gateway-test-key" not in json.dumps(out)
