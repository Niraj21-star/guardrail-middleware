"""Optional HMAC-SHA256 signing for permits and audit entries (v0.3.1).

Signing is opt-in. Configure a secret key either by passing
``signing_key=...`` to :class:`~guardrail_middleware.Guardrail` or
:class:`~guardrail_middleware.AuditLog`, or by setting the
``GUARDRAIL_SIGNING_KEY`` environment variable. Pass ``signing_key=False``
to force unsigned mode even when the environment variable is set.

When a key is configured, execution permits and audit entries carry an
HMAC-SHA256 signature over their canonical JSON form, and verification
rejects entries or permits whose signature is missing, malformed, or made
with a different key. Without a key, behaviour is exactly the unsigned
v0.3.0 behaviour, for backward compatibility.

Honest limits: HMAC is symmetric. Anyone holding the key can sign, so key
management (generation, storage, rotation, who may read it) is the
caller's responsibility, and the key must never be committed to a
repository or shipped to the agent being guarded. A signature proves an
entry was produced by a key holder and not altered afterwards; it does
not by itself detect deletion of the tail of an audit log. Anchor the
signed head externally for that (see ``AuditLog.anchor``).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any, Optional, Union

SIGNING_KEY_ENV = "GUARDRAIL_SIGNING_KEY"

KeyLike = Union[str, bytes, None, bool]


def canonical_json(payload: Any) -> str:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        default=str,
    )


def resolve_signing_key(explicit: KeyLike = None) -> Optional[bytes]:
    """Resolve a signing key from an explicit value or the environment.

    ``None`` means "read ``GUARDRAIL_SIGNING_KEY``". ``False`` or an empty
    string/bytes means unsigned mode, explicitly. Strings are encoded as
    UTF-8. Returns ``None`` when no key is configured.
    """
    if explicit is False:
        return None
    if explicit is None:
        explicit = os.environ.get(SIGNING_KEY_ENV) or None
    if explicit is None:
        return None
    if isinstance(explicit, str):
        explicit = explicit.encode("utf-8")
    if not isinstance(explicit, (bytes, bytearray)):
        raise TypeError("signing_key must be str, bytes, None, or False")
    key = bytes(explicit)
    return key or None


def sign_payload(key: bytes, domain: str, payload: Any) -> str:
    """HMAC-SHA256 hex signature over a domain-separated canonical payload."""
    message = (domain + "\n" + canonical_json(payload)).encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_payload_signature(
    key: bytes, domain: str, payload: Any, signature: Any
) -> bool:
    if not isinstance(signature, str) or not signature:
        return False
    expected = sign_payload(key, domain, payload)
    return hmac.compare_digest(expected, signature)
