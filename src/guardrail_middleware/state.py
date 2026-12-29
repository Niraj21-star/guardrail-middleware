"""Optional durable state store backed by SQLite (v0.3.1).

By default GuardRail keeps permit nonces, the adapter spend ledger, and
the freeze flag in memory, so they reset when the process restarts. When
a state path is configured (``Guardrail(state_path=...)``, the adapter's
``configure_state(path)``, or the ``GUARDRAIL_STATE_PATH`` environment
variable for the adapter), that state is stored in a local SQLite
database using only the Python standard library, and survives restarts:

- consumed execution-permit nonces (a replay after a restart still fails);
- issued permit records, so a permit issued before a restart can still be
  verified (and consumed exactly once) after it;
- the adapter repeat-payment spend ledger;
- the freeze kill-switch flag.

Honest limits: the database is local state, not a security boundary.
Anyone who can write the file can edit it, which is why permits should
also be HMAC-signed (see :mod:`guardrail_middleware.signing`): a forged
permit row without a valid signature is rejected when a key is
configured. Consumption is atomic within SQLite, but still cannot be
atomic with an external side effect such as a payment API call; use
downstream idempotency keys for that. Multi-host deployments need a
shared store this module does not provide.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional, Union

_SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS consumed_nonces (
    nonce TEXT PRIMARY KEY,
    consumed_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS issued_permits (
    nonce TEXT PRIMARY KEY,
    permit_json TEXT NOT NULL,
    executable INTEGER NOT NULL,
    registered_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS spend_ledger (
    instruction_hash TEXT NOT NULL,
    recipient TEXT NOT NULL,
    currency TEXT NOT NULL,
    total REAL NOT NULL,
    PRIMARY KEY (instruction_hash, recipient, currency)
);
"""


class StateStore:
    """Thread-safe SQLite store for permit, ledger, and freeze state."""

    def __init__(self, path: Union[str, Path]) -> None:
        self._path = Path(path)
        if str(path) != ":memory:":
            self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    @property
    def path(self) -> Path:
        return self._path

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------------------------------------------------------- freeze flag

    def get_frozen(self) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM kv WHERE key = 'frozen'"
            ).fetchone()
        return bool(row) and row[0] == "1"

    def set_frozen(self, frozen: bool) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO kv (key, value) VALUES ('frozen', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                ("1" if frozen else "0",),
            )
            self._conn.commit()

    # ------------------------------------------------------------- permits

    def register_permit(self, permit: Any, *, executable: bool) -> None:
        payload = permit.to_dict() if hasattr(permit, "to_dict") else dict(permit)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO issued_permits "
                "(nonce, permit_json, executable, registered_at) "
                "VALUES (?, ?, ?, ?)",
                (
                    str(payload["nonce"]),
                    json.dumps(payload, sort_keys=True),
                    1 if executable else 0,
                    time.time(),
                ),
            )
            self._conn.commit()

    def get_issued_permit(self, nonce: str) -> Optional[tuple[dict[str, Any], bool]]:
        """Return ``(permit_dict, executable_snapshot)`` or ``None``."""
        with self._lock:
            row = self._conn.execute(
                "SELECT permit_json, executable FROM issued_permits "
                "WHERE nonce = ?",
                (nonce,),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row[0]), bool(row[1])

    def is_consumed(self, nonce: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM consumed_nonces WHERE nonce = ?", (nonce,)
            ).fetchone()
        return row is not None

    def consume_nonce(self, nonce: str) -> bool:
        """Atomically mark a nonce consumed. True only for the first caller."""
        with self._lock:
            cursor = self._conn.execute(
                "INSERT OR IGNORE INTO consumed_nonces (nonce, consumed_at) "
                "VALUES (?, ?)",
                (nonce, time.time()),
            )
            self._conn.commit()
            return cursor.rowcount == 1

    # --------------------------------------------------------- spend ledger

    @staticmethod
    def _instruction_hash(instruction: str) -> str:
        # The ledger keys on the instruction without storing its text.
        return hashlib.sha256(instruction.encode("utf-8")).hexdigest()

    def spend_total(self, instruction: str, recipient: str, currency: str) -> float:
        with self._lock:
            row = self._conn.execute(
                "SELECT total FROM spend_ledger WHERE instruction_hash = ? "
                "AND recipient = ? AND currency = ?",
                (self._instruction_hash(instruction), recipient, currency),
            ).fetchone()
        return float(row[0]) if row else 0.0

    def spend_add(
        self, instruction: str, recipient: str, currency: str, amount: float
    ) -> float:
        """Add to a ledger entry atomically; returns the new total."""
        with self._lock:
            self._conn.execute(
                "INSERT INTO spend_ledger "
                "(instruction_hash, recipient, currency, total) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(instruction_hash, recipient, currency) "
                "DO UPDATE SET total = total + excluded.total",
                (self._instruction_hash(instruction), recipient, currency, amount),
            )
            row = self._conn.execute(
                "SELECT total FROM spend_ledger WHERE instruction_hash = ? "
                "AND recipient = ? AND currency = ?",
                (self._instruction_hash(instruction), recipient, currency),
            ).fetchone()
            self._conn.commit()
        return float(row[0])

    def spend_clear(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM spend_ledger")
            self._conn.commit()
