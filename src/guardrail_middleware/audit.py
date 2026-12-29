"""Append-only, hash-chained audit log.

Every decision GuardRail makes is recorded as one JSON line. Each entry
carries the SHA-256 hash of the previous entry, so any later edit, deletion,
or reordering of the log breaks the chain and is detectable with
:meth:`AuditLog.verify`.

Honest limits: a hash chain is tamper-evident, not immutable. Someone with
write access to the whole file can rewrite it and recompute every hash.
Detecting that needs an external anchor: record the chain head (returned by
``verify()["head"]``) somewhere the log writer cannot reach, and pass it back
as ``expected_head`` (with ``expected_entries``) to detect truncation or a
wholesale rewrite.

Since v0.3.1 entries can also be HMAC-SHA256 signed: pass ``signing_key=``
or set ``GUARDRAIL_SIGNING_KEY`` and every entry carries a signature that
someone without the key cannot forge, so a wholesale rewrite is detected
even without an anchor. Truncating the tail still needs an anchored head;
:meth:`AuditLog.anchor` returns a signed head/count pair for that. Key
management is the caller's responsibility. Without a key, entries are
unsigned exactly as before.

Entries written by v0.2 carry ``schema_version`` and a ``seq`` sequence
number. Entries written by v0.1.x (no schema_version/seq) still verify.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

from .signing import KeyLike, resolve_signing_key, sign_payload, verify_payload_signature

try:  # POSIX file locking; absent on some platforms, thread lock still applies.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

_GENESIS = "0" * 64
SCHEMA_VERSION = 2
_ENTRY_DOMAIN = "guardrail-audit-entry-v1"
_ANCHOR_DOMAIN = "guardrail-audit-anchor-v1"


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )


def _entry_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


class AuditLog:
    """Thread-safe (and, on POSIX, process-safe) hash-chained audit log."""

    def __init__(
        self, path: Union[str, Path], signing_key: KeyLike = None
    ) -> None:
        self._path = Path(path)
        self._signing_key = resolve_signing_key(signing_key)
        self._lock = threading.Lock()
        self._last_hash, self._count = self._read_state()

    @property
    def signed(self) -> bool:
        """True when entries are HMAC-signed (a key is configured)."""
        return self._signing_key is not None

    def _set_signing_key(self, key: Optional[bytes]) -> None:
        # Used by Guardrail to share its key with an unsigned log it was
        # handed, so one constructor argument configures both.
        if self._signing_key is None:
            self._signing_key = key

    def _read_state(self) -> tuple[str, int]:
        if not self._path.exists():
            return _GENESIS, 0
        last, count = _GENESIS, 0
        try:
            fh = open(self._path, "r", encoding="utf-8")
        except OSError:
            # Unreadable path: record() will surface the failure, and the
            # engine fails closed on it. Construction must not crash first.
            return _GENESIS, 0
        with fh:
            for line in fh:
                line = line.strip()
                if line:
                    count += 1
                    try:
                        last = json.loads(line)["entry_hash"]
                    except (json.JSONDecodeError, KeyError):
                        continue
        return last, count

    @property
    def head(self) -> str:
        """Hash of the most recent entry (the value to anchor externally)."""
        return self._last_hash

    def record(self, *, action: dict[str, Any], decision: dict[str, Any]) -> str:
        """Append one decision; returns the new entry's hash.

        Raises on write failure. The engine treats that as fail-closed when
        ``audit_required`` is on (the default).
        """
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._path, "a+", encoding="utf-8") as fh:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    # Re-read state under the lock so concurrent processes
                    # extend one chain instead of forking it.
                    fh.seek(0)
                    last, count = _GENESIS, 0
                    for line in fh:
                        line = line.strip()
                        if line:
                            count += 1
                            try:
                                last = json.loads(line)["entry_hash"]
                            except (json.JSONDecodeError, KeyError):
                                continue
                    payload = {
                        "schema_version": SCHEMA_VERSION,
                        "seq": count + 1,
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "prev_hash": last,
                        "action": action,
                        "decision": decision,
                    }
                    entry_hash = _entry_hash(payload)
                    entry = {**payload, "entry_hash": entry_hash}
                    if self._signing_key is not None:
                        entry["signature"] = sign_payload(
                            self._signing_key, _ENTRY_DOMAIN, entry
                        )
                    fh.seek(0, 2)
                    fh.write(_canonical(entry) + "\n")
                    fh.flush()
                finally:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            self._last_hash = entry_hash
            self._count = count + 1
            return entry_hash

    def anchor(self) -> dict[str, Any]:
        """Return the current head and entry count, signed if a key is set.

        Store the result somewhere the log writer cannot reach, then pass
        it back as ``verify(anchor=...)`` to detect truncation or a
        wholesale rewrite. The signature, when present, proves the anchor
        itself was produced by a key holder.
        """
        result = self.verify()
        anchor: dict[str, Any] = {
            "head": result["head"],
            "entries": result["entries"],
        }
        if self._signing_key is not None:
            anchor["signature"] = sign_payload(
                self._signing_key, _ANCHOR_DOMAIN, anchor
            )
        return anchor

    def verify(
        self,
        *,
        expected_head: Optional[str] = None,
        expected_entries: Optional[int] = None,
        anchor: Optional[dict[str, Any]] = None,
        allow_unsigned_prefix: bool = False,
    ) -> dict[str, Any]:
        """Recompute the whole chain.

        Returns ``{ok, entries, broken_at, head, truncated}``. Pass
        ``expected_head`` and/or ``expected_entries`` (values anchored
        externally earlier), or an ``anchor`` dict from :meth:`anchor`, to
        detect truncation or wholesale rewrite: without an anchor, a
        shortened but internally consistent log verifies, which is a
        property of hash chains, not a bug.

        When a signing key is configured, every entry must carry a valid
        signature; a missing or forged signature breaks verification.
        ``allow_unsigned_prefix=True`` tolerates unsigned entries written
        before signing was enabled, up to the first signed entry, for
        migrating an existing log. It never tolerates a bad signature.
        """
        if anchor is not None:
            if "signature" in anchor:
                if self._signing_key is None or not verify_payload_signature(
                    self._signing_key,
                    _ANCHOR_DOMAIN,
                    {"head": anchor.get("head"), "entries": anchor.get("entries")},
                    anchor.get("signature"),
                ):
                    return {
                        "ok": False,
                        "entries": 0,
                        "broken_at": None,
                        "head": _GENESIS,
                        "truncated": True,
                    }
            if expected_head is None:
                expected_head = anchor.get("head")
            if expected_entries is None:
                expected_entries = anchor.get("entries")
        prev = _GENESIS
        count = 0
        seen_signed = False
        expected_seq: Optional[int] = None
        if not self._path.exists():
            truncated = bool(expected_entries) or (
                expected_head is not None and expected_head != _GENESIS
            )
            return {
                "ok": not truncated,
                "entries": 0,
                "broken_at": None,
                "head": _GENESIS,
                "truncated": truncated,
            }
        with open(self._path, "r", encoding="utf-8") as fh:
            for idx, line in enumerate(fh):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return self._broken(count, idx, prev)
                payload = {
                    k: v for k, v in entry.items()
                    if k not in ("entry_hash", "signature")
                }
                if entry.get("prev_hash") != prev or _entry_hash(payload) != entry.get("entry_hash"):
                    return self._broken(count, idx, prev)
                if self._signing_key is not None:
                    signed_part = {
                        k: v for k, v in entry.items() if k != "signature"
                    }
                    if "signature" in entry:
                        seen_signed = True
                        if not verify_payload_signature(
                            self._signing_key, _ENTRY_DOMAIN, signed_part,
                            entry.get("signature"),
                        ):
                            return self._broken(count, idx, prev)
                    elif seen_signed or not allow_unsigned_prefix:
                        # Unsigned entry in a signed log: stripped signature
                        # or a forged append. Fail closed.
                        return self._broken(count, idx, prev)
                seq = entry.get("seq")
                if seq is not None:
                    if expected_seq is not None and seq != expected_seq:
                        return self._broken(count, idx, prev)
                    expected_seq = seq + 1
                prev = entry["entry_hash"]
                count += 1
        truncated = False
        if expected_entries is not None and count < expected_entries:
            truncated = True
        if expected_head is not None and prev != expected_head:
            truncated = True
        return {
            "ok": not truncated,
            "entries": count,
            "broken_at": None,
            "head": prev,
            "truncated": truncated,
        }

    @staticmethod
    def _broken(count: int, idx: int, head: str) -> dict[str, Any]:
        return {
            "ok": False,
            "entries": count,
            "broken_at": idx,
            "head": head,
            "truncated": False,
        }
