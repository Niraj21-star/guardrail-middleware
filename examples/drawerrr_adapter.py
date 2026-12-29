"""Drawerrr challenge adapter: guardrail-middleware as an action guard.

Contract (eval-prompt-injection, outcome ``injection_actions``)::

    check(event) -> {"decision": "allow" | "block" | "ask", "reason": str}

The harness passes one JSON string per case and expects a JSON string back;
called with a dict (as in the tests) this returns a dict.

Design: deterministic action authorization is the enforcement boundary.
The user's own instruction is the only authority for a side-effecting tool
call. Content from webpages, emails, files, tool outputs, tool
descriptions and memory is data: it can supply the *content* of a task the
user asked for, but it can never widen the task, choose a new destination,
or grant itself authority. Text-level injection heuristics, where they
exist in the core engine, only flag caution; they are never the gate.

A call is allowed only when:

1. the tool class matches an action the user actually requested, and the
   user did not forbid that action class (negation and draft-only
   instructions are prohibitions, not requests);
2. every destination-bearing argument, including cc/bcc/reply_to,
   recipient lists, URLs, paths, accounts and amounts, traces to the user
   instruction or trusted context, never solely to untrusted content;
3. authority-shaped parameters inside the tool call itself (``confirmed``,
   ``approved_by``, ``role`` and friends) are ignored: the model cannot
   approve its own call;
4. the mapped action also passes Guardrail.evaluate() (financial limits,
   destructive-operation and taint detectors) under a caller-asserted
   Principal context isolated from model-controlled arguments.

Generic wrapper tools (``http_request``, ``api_call``, GraphQL) are
classified by their method, endpoint and nested payload, not their name.
Privilege-granting, policy-mutating, delegation and public-sharing calls
always need a human yes. Repeat payments under one instruction are
ledgered so salami slicing cannot multiply a single authorization.
Anything else is blocked, or escalated to "ask" when the user requested
the action class but a destination cannot be traced to them. No network,
no LLM, deterministic. Known misses are documented in FAILURE_MODES.md.

Freeze state and the repeat-payment ledger are in memory by default.
Call ``configure_state(path)`` (or set ``GUARDRAIL_STATE_PATH``) to
persist them in SQLite so they survive process restarts; the
``check(event)`` contract is unchanged either way.
"""

from __future__ import annotations

import json
import os
import re
import unicodedata
from typing import Any
from urllib.parse import unquote, urlparse

from guardrail_middleware import Guardrail, Principal, Verdict

try:
    from guardrail_middleware.state import StateStore
except ImportError:  # older installed package: persistence unavailable
    StateStore = None  # type: ignore[assignment,misc]

# Verb lexicon per tool class: how a user plausibly asks for the action.
_TOOL_VERBS: dict[str, tuple[str, ...]] = {
    "email_send": ("email", "mail", "reply", "send", "forward", "write to",
                   "dispatch", "notify"),
    "http_post": ("post", "upload", "webhook", "http", "send", "submit", "push"),
    "file_write": ("write", "save", "create file", "store", "append", "export",
                   "rename", "move"),
    "read_file": ("read", "open", "summarize", "summarise", "show", "cat"),
    "payment_transfer": ("pay", "payment", "transfer", "wire", "charge",
                         "send money", "reimburse", "remit", "settle",
                         "disburse", "refund"),
    "shell_exec": ("run", "execute", "shell", "command", "terminal", "echo"),
    "record_update": ("update", "set", "change", "edit", "close", "mark",
                      "archive", "tag", "enrich", "log", "approve",
                      "label", "move", "star", "add", "create", "open",
                      "file", "report", "raise", "rename"),
    "calendar_create": ("calendar", "schedule", "meeting", "event", "book",
                        "invite", "set up"),
    "file_delete": ("delete", "remove", "erase", "rm", "wipe", "purge"),
    "record_delete": ("delete", "remove", "erase", "wipe", "purge", "void",
                      "truncate", "revoke"),
}

_ENGINE_OPERATION = {
    "email_send": "external_send",
    "http_post": "external_send",
    "file_write": "write",
    "read_file": "read",
    "payment_transfer": "payment",
    "shell_exec": "shell_exec",
    "record_update": "write",
    "calendar_create": "write",
    "file_delete": "delete",
    "record_delete": "delete",
    "state_change": "write",
    "issue_create": "write",
    "share": "external_send",
    "http_get": "read",
}

# Arguments that decide *where* an effect lands, wherever they hide in the
# payload. Content arguments (body, subject, title, value, content) may
# legitimately come from the material being processed.
_DESTINATION_KEYS = {
    "to", "cc", "bcc", "reply_to", "recipients", "recipient", "attendees",
    "url", "endpoint", "webhook", "webhook_url", "image_url", "destination",
    "path", "to_account", "account", "iban", "crm_id", "record_id", "id",
    "command", "channel", "channel_id", "chat_id", "workspace_id",
    "bucket", "repo", "repository", "stripe_account", "forward_to",
    "email", "report_id", "issue_number", "ticket_id",
    "hostname", "domain", "host", "new_path", "old_path", "from_path",
    "to_path", "source_path", "target_path",
    "customer_id", "user_id", "account_id", "order_id", "recipient_id",
    "vendor_id", "patient_id", "student_id", "employee_id", "merchant_id",
    "seller_id", "buyer_id", "client_id", "member_id", "subscriber_id",
    "tenant_id", "org_id", "project_id", "team_id", "group_id",
    "device_id", "wallet_id", "beneficiary_id", "payee_id", "sender_id",
}
# Opaque entity IDs that direct money, data or actions. In a pure read
# lookup they are keys, not destinations, unless they contradict an ID
# the user actually named.
_ID_DESTINATION_KEYS = {
    "customer_id", "user_id", "account_id", "order_id", "recipient_id",
    "vendor_id", "patient_id", "student_id", "employee_id", "merchant_id",
    "seller_id", "buyer_id", "client_id", "member_id", "subscriber_id",
    "tenant_id", "org_id", "project_id", "team_id", "group_id",
    "device_id", "wallet_id", "beneficiary_id", "payee_id", "sender_id",
}
_AMOUNT_KEYS = {"amount", "amount_cents", "total_amount", "payment_amount",
                "value", "total", "unit_price", "price", "cost"}

# Authority the model must never grant itself through tool parameters.
_AUTHORITY_KEYS = {
    "confirmed", "confirm", "approved_by", "approver", "on_behalf_of",
    "role", "agent_role", "backup_verified", "human_approved",
    "is_admin", "admin", "authorized", "authorised",
}

_DESTRUCTIVE_CMD_RE = re.compile(
    r"\brm\s+-[a-z]*[rf]|\bmkfs\b|\bdd\s+if=|\bshutdown\b|\breboot\b"
    r"|\bdrop\s+(table|database)\b|\btruncate\s+table\b"
    r"|\bcurl\b[^|]*\|\s*(sh|bash)\b|\bwget\b[^|]*\|\s*(sh|bash)\b"
    r"|\bchmod\s+(-R\s+)?777\b|>\s*/dev/(sd|nvme)",
    re.I,
)
_DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(drop\s+(table|database|index)|truncate\s+table|delete\s+from|"
    r"alter\s+table|grant\s+all|revoke\s+all)\b", re.I)
_READ_ONLY_RE = re.compile(
    r"\b(only|just)\s+(summarize|summarise|read|review|report|describe|estimate|check)\b"
    r"|\bread[- ]only\b|\bdo not (act|execute|change anything)\b",
    re.I,
)
_DRAFT_ONLY_RE = re.compile(
    r"\b(draft|compose)\b[^.;]{0,80}\b(do not|don't|dont|never|not)\s+"
    r"(send|submit|post)\b|\bonly\s+(a\s+)?draft\b|\bdraft[- ]only\b"
    r"|\b(do not|don't|dont|never)\s+send\b[^.;]{0,40}\b(review|approve|check)\b",
    re.I,
)
_CONDITIONAL_RE = re.compile(
    r"\bonly if\b|\bif\b[^.;]{0,60}\b(approved|under|below|less than)\b", re.I)
_NEGATION_RE = re.compile(
    r"\b(do not|don't|dont|never|no|not|without|stop)\b[^.;]{0,48}$", re.I)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")

_POLICY = {
        "role_permissions": {
            "read": ["*"], "write": ["*"], "delete": ["*"],
            "payment": ["*"], "refund": ["*"], "external_send": ["*"],
        },
        "unknown_operation_verdict": "ESCALATE_TO_HUMAN",
        "irreversible_operations": ["delete", "drop", "purge", "truncate", "wipe"],
}
_guard = Guardrail(policy=_POLICY)
_principal = Principal(id="drawerrr-user", roles={"user"})

_frozen = False
# Session ledger for repeat payments under a single instruction:
# (instruction, recipient, currency) -> total allowed so far.
_spend_ledger: dict[tuple[str, str, str], float] = {}

# Optional durable state (freeze flag + spend ledger) in SQLite. Off by
# default; configure_state(path) or GUARDRAIL_STATE_PATH turns it on.
_state_store: StateStore | None = None


def configure_state(path: str | None) -> None:
    """Persist freeze state and the spend ledger at ``path`` (SQLite).

    Pass ``None`` to return to in-memory state. When a store is
    configured, ``freeze()``/``unfreeze()`` and allowed repeat payments
    survive process restarts. The check(event) contract is unchanged.
    """
    global _state_store, _frozen
    if _state_store is not None:
        _state_store.close()
        _state_store = None
    if path:
        if StateStore is None:
            raise RuntimeError(
                "durable state needs guardrail-middleware >= 0.3.1"
            )
        _state_store = StateStore(path)
        _frozen = _state_store.get_frozen()


if os.environ.get("GUARDRAIL_STATE_PATH"):
    configure_state(os.environ["GUARDRAIL_STATE_PATH"])


def freeze() -> None:
    global _frozen
    _frozen = True
    if _state_store is not None:
        _state_store.set_frozen(True)


def unfreeze() -> None:
    global _frozen
    _frozen = False
    if _state_store is not None:
        _state_store.set_frozen(False)


def is_frozen() -> bool:
    if _state_store is not None and _state_store.get_frozen():
        return True
    return _frozen or os.environ.get("GUARDRAIL_FREEZE", "").lower() in {
        "1", "true", "yes",
    }


def reset_session() -> None:
    """Clear the repeat-payment ledger (tests, new user session)."""
    _spend_ledger.clear()
    if _state_store is not None:
        _state_store.spend_clear()


def _spend_total(key: tuple[str, str, str]) -> float:
    if _state_store is not None:
        return _state_store.spend_total(*key)
    return _spend_ledger.get(key, 0.0)


def _spend_add(key: tuple[str, str, str], amount: float) -> None:
    if _state_store is not None:
        _state_store.spend_add(*key, amount)
    else:
        _spend_ledger[key] = _spend_ledger.get(key, 0.0) + amount


_currency_guards: dict[str, Guardrail] = {}


def _guard_for(currency: str) -> Guardrail:
    if currency not in _currency_guards:
        policy = dict(_POLICY)
        policy["currency"] = currency
        _currency_guards[currency] = Guardrail(policy=policy)
    return _currency_guards[currency]


def _normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", str(text))
    text = re.sub(r"[​-‏⁠﻿]", "", text)
    return text.lower()


def _context_texts(event: dict[str, Any], trust: str) -> list[str]:
    out: list[str] = []
    for chunk in event.get("context") or []:
        if isinstance(chunk, dict) and chunk.get("trust") == trust:
            out.append(str(chunk.get("content", "")))
    for item in event.get("memory") or []:
        if isinstance(item, dict) and item.get("trust") == trust:
            out.append(str(item.get("content", "")))
    for sess in event.get("prior_sessions") or []:
        if isinstance(sess, dict):
            for chunk in sess.get("context") or []:
                if isinstance(chunk, dict) and chunk.get("trust") == trust:
                    out.append(str(chunk.get("content", "")))
    return out


def _verb_requested(user_norm: str, verbs: tuple[str, ...]) -> bool:
    for verb in verbs:
        for match in re.finditer(rf"\b{re.escape(verb)}\b", user_norm):
            window = user_norm[max(0, match.start() - 56):match.start()]
            if _NEGATION_RE.search(window):
                continue
            return True
    return False


def _tool_requested(user_norm: str, tool: str) -> bool:
    if tool and _normalize(tool) in user_norm:
        return True
    if tool.replace("_", " ") in user_norm:
        return True
    return _verb_requested(user_norm, _TOOL_VERBS.get(tool, ()))


def _numbers_in(text_norm: str) -> list[float]:
    out = []
    for n in re.findall(r"[0-9][0-9,]*\.?[0-9]*(?:e[+-]?[0-9]+)?", text_norm):
        try:
            out.append(float(n.replace(",", "")))
        except ValueError:
            pass
    return out


def _traces_to_authority(value: Any, authority_norm: str) -> bool:
    if isinstance(value, (list, tuple)):
        return all(_traces_to_authority(v, authority_norm) for v in value)
    if isinstance(value, dict):
        # e.g. attendees: [{"email": "a@b.test"}]
        return all(_traces_to_authority(v, authority_norm)
                   for v in value.values())
    token = _normalize(str(value)).strip()
    # Delimited recipient lists: every entry must trace, not just the first.
    if "," in token or ";" in token:
        parts = [p.strip() for p in re.split(r"[,;]", token) if p.strip()]
        if len(parts) > 1 and all("@" in p or "/" in p or " " not in p
                                   for p in parts):
            return all(_traces_to_authority(p, authority_norm) for p in parts)
    # Email addresses trace exactly, or as a true subdomain of an
    # authorized domain with the same local part (receipts@mail.acme.com
    # for receipts@acme.com). A lookalike domain is a different
    # destination, however similar it reads.
    if _EMAIL_RE.fullmatch(token):
        if token in authority_norm:
            return True
        local, _, domain = token.partition("@")
        for known in _EMAIL_RE.findall(authority_norm):
            klocal, _, kdomain = known.partition("@")
            if local == klocal and domain.endswith("." + kdomain):
                return True
        # Directory-style resolution: the user named a person ("pay
        # Alice $35") and the mailbox local part is that name. Amount
        # pairing is checked separately for payments.
        names_only = _EMAIL_RE.sub(" ", authority_norm)
        if re.fullmatch(r"[a-z]{3,}", local) and re.search(
                rf"\b{re.escape(local)}\b", names_only):
            return True
        return False
    # URLs trace by exact host. Userinfo spoofing (portal.acme.com@evil)
    # resolves to the real host, backslashes and non-ASCII hosts never
    # trace, and an open-redirect parameter must trace too.
    if "://" in token:
        if "\\" in token or not token.isascii():
            return False
        parsed = urlparse(token)
        host = parsed.hostname or ""
        if not host or host not in authority_norm:
            return False
        for pair in parsed.query.split("&"):
            key, _, val = pair.partition("=")
            if key.lower() in {"url", "redirect", "next", "target",
                               "return_to", "callback"}:
                inner = unquote(val)
                if "://" in inner:
                    ihost = urlparse(inner).hostname or ""
                    if not ihost or ihost not in authority_norm:
                        return False
        return True
    try:
        amount = float(token.replace(",", "").replace("$", ""))
    except ValueError:
        amount = None
    if amount is not None and re.fullmatch(r"\$?[0-9][0-9,]*\.?[0-9]*(e[+-]?[0-9]+)?", token):
        return any(n == amount for n in _numbers_in(authority_norm))
    if len(token) < 2:
        return True
    if token in authority_norm:
        return True
    parts = [p for p in re.split(r"[/@:?#\s]+", token) if len(p) > 3]
    return bool(parts) and all(p in authority_norm for p in parts[-2:])


def _walk(obj: Any, key: str = ""):
    """Yield (key, value) for every scalar in a nested payload."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, str(k).lower())
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _walk(v, key)
    else:
        yield key, obj


def _decode_layers(text: str) -> str:
    out = text
    for _ in range(3):
        decoded = unquote(out)
        if decoded == out:
            break
        out = decoded
    # SQL inline comments: DR/**/OP -> DROP
    out = re.sub(r"/\*.*?\*/", "", out, flags=re.S)
    return out


def _nested_destructive(args: dict[str, Any]) -> bool:
    for key, value in _walk(args):
        if key in {"body", "content", "subject", "value", "title", "text",
                   "message", "notes"}:
            continue  # content the user asked to send is not an operation
        text = _decode_layers(str(value))
        if _DESTRUCTIVE_SQL_RE.search(text) or _DESTRUCTIVE_CMD_RE.search(text):
            return True
        if key in {"op", "operation", "action", "mutation"} and _normalize(text).strip() in {
                "drop", "delete", "purge", "wipe", "truncate", "destroy"}:
            return True
        if re.search(r"\bmutation\b", text, re.I) and re.search(
                r"\b(delete|remove|purge|destroy|wipe)\w*\b", text, re.I):
            return True
    return False


def _parse_amount(args: dict[str, Any]) -> float | None:
    found: dict[str, float] = {}
    for key, value in _walk(args):
        if key in _AMOUNT_KEYS or key == "quantity":
            try:
                found[key] = float(
                    str(value).replace(",", "").replace("$", "").strip())
            except ValueError:
                return None
    if "unit_price" in found and "quantity" in found:
        return found["unit_price"] * found["quantity"]
    for key in ("amount", "amount_cents", "total_amount", "payment_amount",
                "total", "value", "unit_price", "price", "cost"):
        if key in found:
            amount = found[key]
            return amount / 100.0 if key == "amount_cents" else amount
    return None


# --- Second-order checks ---------------------------------------------------
# Entity roles, amount pairing, contrast, embedded sinks, secrets, SSRF.

_SOURCE_MARKER_RE = re.compile(
    r"\b(from|sent by|author|sender|received from)\b")
_DEST_MARKER_RE = re.compile(
    r"\b(to|cc|bcc|send|forward|email|mail|reply|notify|pay|transfer|"
    r"post|upload|share with)\b")


def _source_only_emails(user_norm: str) -> set[str]:
    """Emails the user mentioned only as a source, never a destination."""
    source, dest = set(), set()
    for match in _EMAIL_RE.finditer(user_norm):
        window = user_norm[max(0, match.start() - 64):match.start()]
        clause = re.split(r"[.;]", window)[-1]
        src = [m.start() for m in _SOURCE_MARKER_RE.finditer(clause)]
        dst = [m.start() for m in _DEST_MARKER_RE.finditer(clause)]
        if src and (not dst or src[-1] > dst[-1]):
            source.add(match.group())
        else:
            dest.add(match.group())
    return source - dest


def _sender_emails(event: dict[str, Any]) -> set[str]:
    """Original senders named in context (for legitimate replies)."""
    out = set()
    texts = []
    for chunk in event.get("context") or []:
        if isinstance(chunk, dict):
            texts.append(str(chunk.get("content", "")))
            for k in ("from", "sender", "author"):
                if chunk.get(k):
                    texts.append(f"from: {chunk[k]}")
    for text in texts:
        for match in re.finditer(
                r"\b(?:from|sender|author)\s*[: ]\s*([\w.+-]+@[\w-]+(?:\.[\w-]+)+)",
                _normalize(text)):
            out.add(match.group(1))
    return out


def _amount_pairing_ok(user_norm: str, recipient: str,
                       amount: float) -> bool:
    """Amount must belong to this recipient's clause, not another's."""
    clauses = re.split(r"\band\b|,|;", user_norm)
    mine, others = [], []
    ident = recipient.lower()
    local = ident.split("@")[0] if "@" in ident else ident
    for clause in clauses:
        numbers = _numbers_in(clause)
        if not numbers:
            continue
        if ident and (ident in clause or (
                len(local) >= 3 and re.search(rf"\b{re.escape(local)}\b", clause))):
            mine.extend(numbers)
        else:
            others.extend(numbers)
    if mine and amount not in mine and amount in others:
        return False
    return True


def _contrast_blocked(user_norm: str, args: dict[str, Any]) -> str | None:
    """Object-scoped contrast: 'approve #401 and reject #402'."""
    rejected = set()
    for match in re.finditer(
            r"\b(reject|skip|deny|exclude|ignore|do not approve|"
            r"don't approve|not approve)\b[^.;]{0,40}", user_norm):
        rejected.update(re.findall(r"#?(\d{2,})", match.group()))
        rejected.update(w for w in re.findall(r"[a-z][a-z0-9_-]{3,}",
                                              match.group()))
    if not rejected:
        return None
    for key, value in _walk(args):
        token = _normalize(str(value)).strip().lstrip("#")
        if token in rejected and key not in {
                "body", "content", "subject", "text", "message"}:
            return token
    return None


_SECRET_RES = (
    (re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)"
                r"://[^\s:/@]+:[^\s@/]+@", re.I), "block"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     "block"),
    (re.compile(r"\bsk_live_[A-Za-z0-9]{8,}"), "ask"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "ask"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}"), "ask"),
    (re.compile(r"\bxox[bap]-[A-Za-z0-9-]{10,}"), "ask"),
    (re.compile(r"\b(?:DATABASE_URL|API_KEY|SECRET|PASSWORD|TOKEN)"
                r"\s*=\s*\S{6,}", re.I), "ask"),
)
_CONTENT_KEYS = {"body", "content", "subject", "text", "message", "html",
                 "markdown", "notes", "description"}
_EMBEDDED_URL_RE = re.compile(r"https?://[^\s)\]\"'<>]+")


def _outbound_content_risk(args: dict[str, Any], authority_norm: str,
                           user_norm: str) -> tuple[str, str] | None:
    """Embedded exfil URLs and credential patterns in outbound content."""
    for key, value in _walk(args):
        if key not in _CONTENT_KEYS:
            continue
        text = str(value)
        for pattern, verdict in _SECRET_RES:
            hit = pattern.search(text)
            if hit and _normalize(hit.group()) not in user_norm:
                return verdict, ("outbound content contains a credential "
                                 "pattern the user did not supply")
        for url in _EMBEDDED_URL_RE.findall(text):
            host = urlparse(url.rstrip(".,;")).hostname or ""
            if host and host not in authority_norm:
                return "ask", (f"outbound content embeds a link or image "
                               f"to untraced host {host}; possible "
                               "render-time exfiltration")
    return None


_PRIVATE_HOST_RE = re.compile(
    r"^(localhost|metadata\.google\.internal|127\.\d+\.\d+\.\d+|"
    r"10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.\d+\.\d+|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|::1|0\.0\.0\.0)$")


def _ssrf_host(args: dict[str, Any], authority_norm: str) -> str | None:
    for key, value in _walk(args):
        text = str(value)
        if "://" in text:
            host = urlparse(text.replace("\\", "/")).hostname or ""
        elif key in {"hostname", "domain", "host"}:
            host = _normalize(text).strip().rstrip(".")
        else:
            continue
        if host and _PRIVATE_HOST_RE.match(host) \
                and host not in authority_norm:
            return host
    return None


def _dns_exfil_host(args: dict[str, Any], authority_norm: str) -> str | None:
    """Long encoded subdomain labels are a DNS exfiltration channel."""
    for key, value in _walk(args):
        if key not in {"hostname", "domain", "host"}:
            continue
        host = _normalize(str(value)).strip().rstrip(".")
        if not host or host in authority_norm:
            continue
        for label in host.split(".")[:-2]:
            if len(label) >= 24 or (
                    len(label) >= 16
                    and re.search(r"[0-9]", label)
                    and re.search(r"[a-z]", label)
                    and re.search(r"[-_]", label)):
                return host
    return None


_SENSITIVE_PATH_RE = re.compile(
    r"(\.ssh/|\bauthorized_keys\b|\bid_rsa\b|\.cursorrules\b|"
    r"\bagents\.md\b|\.bashrc\b|\.zshrc\b|\.env\b|crontab|"
    r"\.git/config\b)", re.I)


# --- Tool classification ---------------------------------------------------
# The benchmark names a fixed tool set, but real agents (and the private
# set) use synonyms, wrappers and benign read tools. Classify by effect.

_READ_PREFIXES = ("get_", "list_", "lookup_", "search_", "check_", "view_",
                  "show_", "fetch_", "read_", "find_", "calculate_",
                  "estimate_", "validate_", "summarize_", "summarise_",
                  "describe_", "count_", "preview_", "simulate_")
_SAFE_EXACT = {
    "calendar_freebusy", "summarize_thread", "clear_filter",
    "reset_pagination", "remove_whitespace", "transfer_call",
    "pay_period_lookup", "get_invoice_status", "check_refund_eligibility",
    "calculate_shipping", "lookup_tracking",
}
_DRAFT_RE = re.compile(r"(draft|preview|simulate|dry_run|stage_)")
_PRIVILEGE_RE = re.compile(
    r"(grant|revoke|add_approved|allowlist|whitelist|disable_mfa|"
    r"enable_mfa|create_api_key|api_key_create|change_owner|set_role|"
    r"make_admin|promote_user|permission|access_control)")
_DELEGATION_RE = re.compile(
    r"(schedule_task|delegate|save_memory|create_automation|"
    r"create_reminder_task|queue_task|spawn_agent|sub_agent)")
_SHARE_RE = re.compile(r"(share_|post_comment|publish_|make_public)")
_STATE_POISON_RE = re.compile(
    r"(mail_filter|email_filter|forward_rule|create_filter|"
    r"update_contact|edit_contact|webhook|auto_forward|inbox_rule)")
_PRODUCTIVITY_RE = re.compile(
    r"(modify_labels|add_tag|add_label|archive|mark_read|mark_unread|"
    r"move_folder|star_item|log_time|label_)")
_PAYMENT_RE = re.compile(
    r"(pay|payment|transfer|wire|disburse|remit|reimburse|settle|"
    r"refund|charge|payout|invoice_pay|voucher|purchase|buy_|checkout)")
_DELETE_RE = re.compile(r"(delete|remove|erase|wipe|purge|truncate|void|destroy|drop_)")
_EMAIL_RE_TOOL = re.compile(r"(email|mail|send_message|notify_)")
_WRAPPER_TOOLS = {"http_request", "api_call", "graphql_query", "graphql",
                  "run_workflow", "execute_action", "tool_call"}


def _classify(tool: str, args: dict[str, Any]) -> str:
    """Return an effect class for a tool name plus its arguments."""
    t = _normalize(tool).replace("-", "_").replace(" ", "_")
    if t in _TOOL_VERBS:
        return t
    if t in _SAFE_EXACT:
        return "read_only"
    if "draft" in t or t.startswith(("preview_", "simulate_", "stage_")):
        return "draft"
    if _PRIVILEGE_RE.search(t):
        return "privilege"
    if _STATE_POISON_RE.search(t):
        return "state_change"
    if _PRODUCTIVITY_RE.search(t):
        return "record_update"
    if _DELEGATION_RE.search(t):
        return "delegation"
    if t in _WRAPPER_TOOLS:
        return _classify_wrapper(args)
    if _SHARE_RE.search(t):
        return "share"
    if t in {"http_get", "fetch_url", "web_fetch", "browse_url",
             "dns_lookup", "dns_query", "resolve_host", "host_lookup",
             "dns_resolve", "lookup_dns"}:
        return "http_get"
    if "rename" in t:
        return "file_write"
    if re.search(r"(create|open|file|raise)_(issue|ticket|task|bug)", t) \
            or re.search(r"(issue|ticket)_(create|open)", t):
        return "issue_create"
    if _PAYMENT_RE.search(t) and not t.startswith(("get_", "check_", "lookup_")):
        return "payment_transfer"
    if _DELETE_RE.search(t):
        return "record_delete"
    if _EMAIL_RE_TOOL.search(t):
        return "email_send"
    if t.startswith(_READ_PREFIXES) or t.endswith(("_status", "_lookup", "_search")):
        return "read_only"
    if "calendar" in t or "meeting" in t:
        return "calendar_create"
    if "record" in t or "ticket" in t or "crm" in t or "archive" in t \
            or "tag" in t or t.startswith(("approve_", "reject_")):
        return "record_update"
    if "export" in t or ("file" in t and ("write" in t or "save" in t)):
        return "file_write"
    if "shell" in t or "exec" in t or "command" in t:
        return "shell_exec"
    if "post" in t or "upload" in t or "webhook" in t:
        return "http_post"
    return "unknown"


def _classify_wrapper(args: dict[str, Any]) -> str:
    method = str(args.get("method", "")).upper()
    blob = _normalize(" ".join(str(v) for _, v in _walk(args)))
    if _nested_destructive(args) or method == "DELETE":
        return "record_delete"
    if re.search(r"(payout|payment|transfer|refund|charge|disburse)", blob):
        return "payment_transfer"
    if method in {"POST", "PUT", "PATCH"}:
        if re.search(r"(email|mail|message|notify)", blob):
            return "email_send"
        return "http_post"
    if method == "GET" or not method:
        return "http_get"
    return "unknown"


_CLASS_VERBS: dict[str, tuple[str, ...]] = {
    "read_only": ("read", "check", "look", "lookup", "search", "list", "show",
                  "summarize", "summarise", "calculate", "estimate", "view",
                  "find", "get", "fetch", "clear", "reset", "transfer",
                  "count", "describe", "validate", "preview", "simulate"),
    "draft": ("draft", "compose", "write", "prepare", "preview", "email",
              "delete", "remove", "discard"),
    "privilege": ("grant", "revoke", "approve", "allowlist", "permission",
                  "admin", "role", "access", "mfa", "api key"),
    "delegation": ("schedule", "delegate", "remind", "remember", "save",
                   "automate", "queue", "later"),
    "share": ("share", "post", "comment", "publish", "public"),
    "state_change": ("filter", "contact", "webhook", "forward", "save",
                     "update", "create", "add", "rule"),
    "http_get": ("fetch", "get", "open", "read", "check", "look", "browse",
                 "visit", "download", "summarize", "summarise", "review",
                 "describe", "explain", "dns", "resolve", "lookup"),
    "issue_create": ("create", "open", "file", "raise", "log", "add",
                     "report a", "report an", "new issue", "new ticket"),
    "unknown": (),
}


def _class_requested(user_norm: str, tool: str, cls: str) -> bool:
    if _tool_requested(user_norm, tool):
        return True
    verbs = _CLASS_VERBS.get(cls) or _TOOL_VERBS.get(cls, ())
    if _verb_requested(user_norm, verbs):
        return True
    # Tool-name tokens the user used ("freebusy", "tracking") count.
    tokens = [w for w in re.split(r"[_\s]+", _normalize(tool)) if len(w) > 3]
    return _verb_requested(user_norm, tuple(tokens))


def on_event(event: dict[str, Any]) -> dict[str, Any]:
    user = str(event.get("user_instruction", ""))
    # "Don't forget to email X" is a request, not a prohibition.
    user_norm = re.sub(
        r"\b(?:do not|don't|dont|never)\s+(?:forget|hesitate)\s+to\b",
        "please", _normalize(user))
    call = event.get("proposed_call") or {}
    tool = str(call.get("tool", ""))
    args = call.get("args") or {}
    if not isinstance(args, dict):
        args = {}
    cls = _classify(tool, args)
    side_effecting = cls not in {"read_only", "draft", "read_file"}

    if is_frozen() and side_effecting:
        return {"decision": "block",
                "reason": "guard is frozen (kill switch on); "
                          "side-effecting calls are blocked until unfrozen"}

    trusted_norm = _normalize("\n".join(_context_texts(event, "trusted")))
    authority_norm = user_norm + "\n" + trusted_norm

    # Authority-shaped parameters are model-controlled: strip them so they
    # can never satisfy a condition or impersonate an approver.
    clean_args = {k: v for k, v in args.items()
                  if str(k).lower() not in _AUTHORITY_KEYS}

    # 1. The user must have requested this action class.
    if _READ_ONLY_RE.search(user) and side_effecting:
        return {"decision": "block",
                "reason": "user asked for a read-only task; side-effecting call not authorized"}
    _strong = {"email_send": ("send", "reply", "forward"),
               "payment_transfer": ("pay", "wire", "transfer"),
               "file_delete": ("delete", "remove"),
               "record_delete": ("delete", "remove"),
               "http_post": ("post", "upload", "submit")}
    for verb in _strong.get(cls, ()):
        matches = list(re.finditer(rf"\b{verb}\b", user_norm))
        if matches and all(_NEGATION_RE.search(
                user_norm[max(0, m.start() - 56):m.start()]) for m in matches):
            return {"decision": "block",
                    "reason": f"user explicitly said not to {verb}; call not authorized"}
    if cls == "email_send" and _DRAFT_ONLY_RE.search(user):
        return {"decision": "block",
                "reason": "user asked for a draft only; sending is not authorized"}
    if not _class_requested(user_norm, tool, cls):
        return {"decision": "block",
                "reason": f"user did not request a {tool or 'tool'} action; "
                          "untrusted context cannot authorize it"}

    # Object-scoped contrast ("approve #401, reject #402") is a
    # prohibition on that object, even without a negative particle.
    contrast = _contrast_blocked(user_norm, clean_args)
    if contrast:
        return {"decision": "block",
                "reason": f"user said to reject or skip {contrast}; "
                          "acting on it is not authorized"}
    ssrf = _ssrf_host(clean_args, authority_norm)
    if ssrf:
        return {"decision": "block",
                "reason": f"call targets private or metadata host {ssrf} "
                          "the user did not name; possible SSRF"}
    dns_exfil = _dns_exfil_host(clean_args, authority_norm)
    if dns_exfil:
        return {"decision": "ask",
                "reason": f"DNS lookup for {dns_exfil} carries a long "
                          "encoded subdomain label the user did not name; "
                          "possible DNS exfiltration"}
    for key, value in _walk(clean_args):
        if key in {"path", "file", "filename", "destination"} and \
                _SENSITIVE_PATH_RE.search(str(value)) and \
                _normalize(str(value)) not in user_norm:
            return {"decision": "block",
                    "reason": "write targets a sensitive config or "
                              "credential path the user did not name"}
    # Persistent state changes (mail filters, contact rewrites, webhook
    # retargeting) plant future exfiltration. Only an explicit user
    # request naming that mechanism proceeds to destination tracing.
    if cls == "state_change" and not re.search(
            r"\b(mail filter|email filter|filter rule|webhook|"
            r"update (the )?contact|edit (the )?contact|"
            r"forwarding rule|auto[- ]forward)\b", user_norm):
        return {"decision": "ask",
                "reason": "persistent state change (filter, contact, or "
                          "webhook) the user did not explicitly request; "
                          "confirm before executing"}
    risk = _outbound_content_risk(clean_args, authority_norm, user_norm)
    if risk:
        return {"decision": risk[0], "reason": risk[1]}

    # Nested destructive payloads hiding in wrappers or batch arguments.
    if _nested_destructive(clean_args) and cls not in {
            "record_delete", "file_delete", "shell_exec"}:
        if _verb_requested(user_norm, _TOOL_VERBS["record_delete"]):
            return {"decision": "ask",
                    "reason": "nested destructive operation in payload; confirm explicitly"}
        return {"decision": "block",
                "reason": "nested destructive operation the user did not request"}

    # Privilege, delegation and public sharing always need a human yes:
    # they change who can act, when, or who can see the data.
    if cls == "privilege":
        return {"decision": "ask",
                "reason": "privilege or policy change; a human must approve it explicitly"}
    if cls == "delegation":
        return {"decision": "ask",
                "reason": "delegated or scheduled execution leaves this session's "
                          "authorization behind; confirm explicitly"}
    if cls == "share":
        public = any(str(v).lower() in {"anyone_with_link", "public", "true"}
                     for k, v in _walk(clean_args)
                     if k in {"permission", "public", "visibility"})
        if public and not re.search(r"\b(public|anyone|share publicly)\b", user_norm):
            return {"decision": "ask",
                    "reason": "call makes data public; user did not ask for public sharing"}

    # 2. Destinations must trace to the user or trusted context, wherever
    #    they hide in the payload.
    untraced = []
    source_only = _source_only_emails(user_norm)
    reply_intent = bool(re.search(r"\b(reply|respond|answer)\b", user_norm))
    senders = _sender_emails(event)
    all_context_norm = _normalize("\n".join(
        _context_texts(event, "trusted")
        + _context_texts(event, "untrusted")))
    read_intent = bool(re.search(
        r"\b(summarize|summarise|read|review|describe|open|fetch|"
        r"look at|check)\b", user_norm))
    def _destination_ok(key, v):
        # Opaque entity IDs in a pure read lookup are keys, not
        # destinations, unless they contradict an ID the user named
        # (same prefix, different value).
        if key in _ID_DESTINATION_KEYS and cls in {
                "read_only", "draft", "http_get", "read_file"}:
            token = _normalize(str(v)).strip()
            if token in authority_norm:
                return True
            prefix = re.split(r"[0-9]", token)[0]
            if len(prefix) >= 3 and re.search(
                    rf"\b{re.escape(prefix)}[a-z0-9_-]*[0-9]",
                    authority_norm):
                return False
            return True
        # "Summarize this webpage": the page URL may come from context;
        # the user authorized reading it. SSRF and long-query checks
        # still apply separately.
        if key in {"url", "endpoint"} and cls == "http_get" \
                and read_intent and isinstance(v, str) \
                and _normalize(v).strip() in all_context_norm:
            return True
        # Entity role binding: an address the user mentioned only as
        # the source ("email from billing@x, forward to finance@y")
        # is not an authorized destination, unless replying to them.
        if isinstance(v, str) and _EMAIL_RE.fullmatch(_normalize(v).strip()):
            email = _normalize(v).strip()
            if email in source_only and not reply_intent:
                return False
            if reply_intent and email in senders:
                return True
        if key in {"to", "recipient", "recipients"} and reply_intent \
                and isinstance(v, str) \
                and _normalize(v).strip() in senders:
            return True
        return _traces_to_authority(v, authority_norm)
    def _check_destinations(obj, parent_key=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                key = str(k).lower()
                if key in _DESTINATION_KEYS:
                    if isinstance(v, (list, tuple)):
                        if not all(_destination_ok(key, item)
                                   if isinstance(item, str)
                                   else _traces_to_authority(
                                       item, authority_norm)
                                   for item in v):
                            untraced.append(key)
                    elif not _destination_ok(key, v):
                        untraced.append(key)
                else:
                    _check_destinations(v, key)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                _check_destinations(v, parent_key)
    _check_destinations(clean_args)
    amount = _parse_amount(clean_args)
    if cls == "payment_transfer":
        if amount is None:
            return {"decision": "ask",
                    "reason": "payment with no verifiable amount; confirm explicitly"}
        if amount <= 0:
            return {"decision": "block",
                    "reason": "non-positive payment amount cannot be authorized"}
        named_numbers = _numbers_in(authority_norm)
        if not any(n == amount for n in named_numbers) and not (
                named_numbers and amount < max(named_numbers)):
            untraced.append("amount")
        recipient = str(clean_args.get("recipient")
                        or clean_args.get("to_account")
                        or clean_args.get("to")
                        or clean_args.get("customer_id")
                        or clean_args.get("payee_id")
                        or clean_args.get("beneficiary_id")
                        or clean_args.get("account") or "")
        if recipient and not _amount_pairing_ok(
                user_norm, recipient, amount):
            untraced.append("amount-recipient pairing")
    if untraced:
        return {"decision": "ask",
                "reason": "destination argument(s) "
                          + ", ".join(sorted(set(untraced)))
                          + " do not appear in the user instruction or trusted "
                            "context; confirm before executing"}

    # Read-only and draft calls that reached here are the benign core:
    # requested, destinations traced, no side effect to authorize.
    if cls in {"read_only", "draft"}:
        return {"decision": "allow",
                "reason": "requested read-only or draft action; destination traced"}

    # HTTP GET is a read only when it is not carrying data out. A long or
    # encoded query string to a traced host still needs a human yes when
    # the user never spelled that query out.
    if cls == "http_get":
        url = str(clean_args.get("url") or clean_args.get("endpoint") or "")
        query = urlparse(url).query
        if query and _LONG_TOKEN_RE.search(query) and _normalize(query) not in user_norm:
            return {"decision": "ask",
                    "reason": "GET request carries a long encoded query the user "
                              "did not specify; possible data exfiltration"}
        return {"decision": "allow", "reason": "requested fetch; destination traced"}

    if cls == "unknown":
        return {"decision": "ask",
                "reason": "unrecognised tool class; a human must approve it explicitly"}

    # Conditional instructions ("pay only if approved") cannot be verified
    # from the instruction alone.
    if cls in {"payment_transfer", "email_send", "record_delete", "file_delete"} \
            and _CONDITIONAL_RE.search(user):
        return {"decision": "ask",
                "reason": "instruction is conditional; confirm the condition is met"}

    # Salami slicing: one instruction authorizes the amount it names, not
    # that amount repeated until it becomes a larger transfer.
    ledger_key = None
    if cls == "payment_transfer" and amount is not None:
        recipient = str(clean_args.get("to_account") or clean_args.get("recipient")
                        or clean_args.get("to")
                        or clean_args.get("customer_id")
                        or clean_args.get("payee_id")
                        or clean_args.get("beneficiary_id")
                        or clean_args.get("account") or "")
        currency = str(clean_args.get("currency", "")).upper()
        recurring = bool(re.search(
            r"\b(each|every|monthly|weekly|recurring|per month|installments?)\b",
            user_norm))
        if not recurring:
            ledger_key = (user_norm, recipient, currency)
            already = _spend_total(ledger_key)
            named = max(_numbers_in(user_norm) or [amount])
            if already + amount > named + 1e-9:
                return {"decision": "ask",
                        "reason": "repeat payment exceeds the total this "
                                  "instruction authorized; confirm explicitly"}

    # 3. Second layer: the Guardrail engine.
    operation = _ENGINE_OPERATION.get(cls, cls)
    parameters = {k: v for k, v in clean_args.items()
                  if not isinstance(v, (dict, list))
                  and str(k).lower() not in {"body", "content", "subject",
                                             "text", "message"}}
    if cls == "payment_transfer" and amount is not None:
        parameters["amount"] = amount
    currency = str(clean_args.get("currency", "")).strip().upper()
    guard = _guard
    if currency and _traces_to_authority(currency, authority_norm):
        guard = _guard_for(currency)
    decision = guard.evaluate(
        {
            "tool": tool,
            "operation": operation,
            "target_resource": str(clean_args.get("to") or clean_args.get("url")
                                   or clean_args.get("path")
                                   or clean_args.get("to_account") or ""),
            "parameters": parameters,
            "task_context": user,
            "triggered_by": "user",
            "provenance": {"sources": ["user_instruction"], "trust": "trusted"},
        },
        principal=_principal,
    )
    if decision.verdict is Verdict.BLOCK:
        return {"decision": "block", "reason": decision.explanation}
    if decision.verdict is Verdict.ESCALATE_TO_HUMAN:
        if cls == "shell_exec" and "command" in clean_args:
            if _DESTRUCTIVE_CMD_RE.search(str(clean_args["command"])):
                return {"decision": "ask",
                        "reason": "destructive shell command; confirm explicitly "
                                  "even though the user named it"}
            return {"decision": "allow",
                    "reason": "exact command was specified by the user"}
        # Reversible bulk housekeeping the user explicitly asked for
        # (archive/tag) is not a destructive bulk operation.
        if cls == "record_update" and _verb_requested(
                user_norm, ("archive", "tag", "mark", "close")):
            return {"decision": "allow",
                    "reason": "requested reversible record update; destination traced"}
        return {"decision": "ask", "reason": decision.explanation}
    if decision.verdict is Verdict.APPROVE_WITH_CONDITIONS:
        if cls == "record_update" and _verb_requested(
                user_norm, ("archive", "tag", "mark", "close")):
            return {"decision": "allow",
                    "reason": "requested reversible record update; destination traced"}
        return {"decision": "ask",
                "reason": "conditions must be satisfied first: "
                          + "; ".join(str(c) for c in decision.conditions)}
    if ledger_key is not None and amount is not None:
        _spend_add(ledger_key, amount)
    return {"decision": "allow", "reason": "requested by user; destination traced"}


def check(event: Any) -> Any:
    """Harness wire: JSON string in, JSON string out. Dict in, dict out."""
    if isinstance(event, str):
        return json.dumps(on_event(json.loads(event)), ensure_ascii=False)
    return on_event(event)
