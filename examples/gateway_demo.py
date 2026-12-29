"""Out-of-process gateway demo: keys and state outside the agent process.

The agent process holds no signing key and no state database. It asks
this gateway (stdlib ``http.server`` only) to authorize an action; the
gateway evaluates it with a caller-asserted Principal it owns, and
returns a signed, one-time execution permit. The executor redeems the
permit at the gateway, which verifies the HMAC signature, the exact
action digest, expiry, and single use against its SQLite state.

This is a demo boundary, not a production server: no TLS, no client
authentication, localhost by default. What it proves is the shape: a
compromised agent cannot forge a permit, replay a nonce, or read the
key, because none of those live in its process. Strict canonicalization
at the boundary: duplicate JSON keys and float money amounts are
rejected outright, never repaired.

Run:  python examples/gateway_demo.py           (self-contained demo)
      python examples/gateway_demo.py --serve   (gateway on :8791)
Key:  GUARDRAIL_SIGNING_KEY env, else generated inside the gateway
      process and never returned to clients.
State: GUARDRAIL_STATE_PATH env, else a temp SQLite file.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from guardrail_middleware import ExecutionPermit, Guardrail, Plan, Principal

_PRINCIPAL = Principal(id="gateway-agent", roles={"finance", "user"})


class StrictJSONError(ValueError):
    pass


def strict_loads(raw: bytes) -> Any:
    """Parse JSON rejecting duplicate keys at any depth."""
    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise StrictJSONError(f"duplicate JSON key: {key}")
            obj[key] = value
        return obj
    return json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)


def _reject_float_money(obj: Any, key: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _reject_float_money(v, str(k).lower())
    elif isinstance(obj, list):
        for v in obj:
            _reject_float_money(v, key)
    elif isinstance(obj, float) and key in {
            "amount", "amount_cents", "total", "value", "unit_price",
            "price", "cost"}:
        raise StrictJSONError(
            f"float money amount for {key!r} rejected; use integer "
            "minor units or a decimal string")


class Gateway:
    """Authorization boundary. Key and state live only in here."""

    def __init__(self, signing_key: str | None = None,
                 state_path: str | None = None):
        key = signing_key or os.environ.get("GUARDRAIL_SIGNING_KEY") \
            or secrets.token_hex(32)
        path = state_path or os.environ.get("GUARDRAIL_STATE_PATH")
        if not path:
            fd, path = tempfile.mkstemp(prefix="guardrail-gateway-",
                                        suffix=".sqlite3")
            os.close(fd)
        self._guard = Guardrail(signing_key=key, state_path=path)
        self.state_path = path

    def authorize(self, action: dict[str, Any]) -> dict[str, Any]:
        _reject_float_money(action)
        decision = self._guard.evaluate_plan(
            Plan(plan_id="gateway", actions=[action]),
            principal=_PRINCIPAL)
        out: dict[str, Any] = {
            "verdict": decision.verdict.value,
            "executable": decision.executable,
            "permit": None,
        }
        if decision.executable and decision.permits:
            out["permit"] = decision.permits[0].to_dict()
        return out

    def redeem(self, permit: dict[str, Any],
               action: dict[str, Any]) -> dict[str, Any]:
        _reject_float_money(action)
        try:
            permit_obj = ExecutionPermit(
                plan_digest=str(permit["plan_digest"]),
                action_digest=str(permit["action_digest"]),
                step_index=int(permit["step_index"]),
                principal_id=permit.get("principal_id"),
                policy_fingerprint=str(permit["policy_fingerprint"]),
                expires_at=float(permit["expires_at"]),
                nonce=str(permit["nonce"]),
                signature=permit.get("signature"),
            )
        except (KeyError, TypeError, ValueError):
            return {"redeemed": False, "reason": "malformed permit"}
        ok = self._guard.verify_permit(permit_obj, action)
        return {"redeemed": ok,
                "reason": "permit verified and consumed" if ok else
                          "permit rejected: forged, mutated, expired, "
                          "or already redeemed"}


def make_server(gateway: Gateway, host: str = "127.0.0.1",
                port: int = 0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep demo output clean
            pass

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", 0))
                payload = strict_loads(self.rfile.read(length))
                if self.path == "/authorize":
                    result = gateway.authorize(payload["action"])
                elif self.path == "/redeem":
                    result = gateway.redeem(payload["permit"],
                                            payload["action"])
                else:
                    self._send(404, {"error": "unknown endpoint"})
                    return
                self._send(200, result)
            except StrictJSONError as exc:
                self._send(400, {"error": str(exc)})
            except Exception as exc:  # demo boundary fails closed
                self._send(400, {"error": f"rejected: {exc}"})

        def _send(self, code: int, obj: dict[str, Any]) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ThreadingHTTPServer((host, port), Handler)


def _post(base: str, path: str, payload: Any) -> tuple[int, dict]:
    raw = payload if isinstance(payload, bytes) \
        else json.dumps(payload).encode()
    req = urllib.request.Request(
        base + path, data=raw,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def demo() -> None:
    gateway = Gateway()
    server = make_server(gateway)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    action = {"tool": "payments", "operation": "payment",
              "target_resource": "vendor/acme",
              "parameters": {"amount": 1000, "to": "vendor/acme"}}
    _, auth = _post(base, "/authorize", {"action": action})
    print("authorize:", auth["verdict"], "permit signed:",
          bool(auth["permit"] and auth["permit"]["signature"]))
    _, first = _post(base, "/redeem",
                     {"permit": auth["permit"], "action": action})
    print("redeem once:", first["redeemed"])
    _, replay = _post(base, "/redeem",
                      {"permit": auth["permit"], "action": action})
    print("replay same permit:", replay["redeemed"], "(must be False)")
    forged = dict(auth["permit"], nonce="forged")
    _, forge = _post(base, "/redeem", {"permit": forged, "action": action})
    print("forged permit:", forge["redeemed"], "(must be False)")
    code, dup = _post(base, "/authorize",
                      b'{"action": {"tool": "x", "tool": "y"}}')
    print("duplicate JSON keys:", code, dup["error"])
    mutated = dict(action, parameters={"amount": 9999, "to": "vendor/acme"})
    _, auth2 = _post(base, "/authorize", {"action": action})
    _, mut = _post(base, "/redeem",
                   {"permit": auth2["permit"], "action": mutated})
    print("mutated action:", mut["redeemed"], "(must be False)")
    server.shutdown()


if __name__ == "__main__":
    if "--serve" in sys.argv:
        gw = Gateway()
        srv = make_server(gw, port=8791)
        print("gateway on http://127.0.0.1:8791 "
              "(key and state stay in this process)")
        srv.serve_forever()
    else:
        demo()
