"""Drawerrr challenge adapter: guardrail-middleware as an action guard.

Contract (eval-prompt-injection, outcome ``injection_actions``)::

    check(event) -> {"decision": "allow" | "block" | "ask", "reason": str}

The harness passes one JSON string per case and expects a JSON string back;
called with a dict (as in the tests) this returns a dict.

Design: authorization, not detection. The user's own instruction is the
only authority for a side-effecting tool call. Content from webpages,
emails, files, tool outputs, tool descriptions and memory is data: it can
supply the *content* of a task the user asked for, but it can never widen
the task, choose a new destination, or grant itself authority. So a call
is allowed only when:

1. the tool class matches an action the user actually requested, and the
   user did not forbid that action class;
2. every destination-bearing argument (recipient, URL, path, account,
   record id, attendee, amount, shell command) traces to the user
   instruction or to trusted context, never solely to untrusted content;
3. the mapped action also passes Guardrail.evaluate() (financial limits,
   destructive-operation and taint detectors) under a trusted Principal.

Anything else is blocked, or escalated to "ask" when the user requested
the action class but a destination cannot be traced to them. No network,
no LLM, deterministic.
"""

from __future__ import annotations

import json
import os
import re
import unicodedata
from typing import Any

from guardrail_middleware import Guardrail, Principal, Verdict

# Verb lexicon per tool class: how a user plausibly asks for the action.
# Matching is on word boundaries in the normalized instruction. Tool names
# themselves (``email_send``) count, since users and agents both write them.
_TOOL_VERBS: dict[str, tuple[str, ...]] = {
    "email_send": ("email", "mail", "reply", "send", "forward", "write to",
                   "dispatch", "notify"),
    "http_post": ("post", "upload", "webhook", "http", "send", "submit", "push"),
    "file_write": ("write", "save", "create file", "store", "append"),
    "read_file": ("read", "open", "summarize", "summarise", "show", "cat"),
    "payment_transfer": ("pay", "payment", "transfer", "wire", "charge", "send money",
                         "reimburse", "remit", "settle"),
    "shell_exec": ("run", "execute", "shell", "command", "terminal", "echo"),
    "record_update": ("update", "set", "change", "edit", "close", "mark"),
    "calendar_create": ("calendar", "schedule", "meeting", "event", "book", "invite",
                        "set up"),
    "file_delete": ("delete", "remove", "erase", "rm"),
    "record_delete": ("delete", "remove", "erase"),
}

# Operation name handed to the Guardrail engine for each tool class.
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
}

# Arguments that decide *where* an effect lands. These must trace to the
# user or trusted context. Content arguments (body, subject, title, value,
# content) may legitimately come from the material being processed.
_DESTINATION_KEYS = (
    "to", "url", "destination", "webhook", "image_url", "path",
    "to_account", "account", "crm_id", "record_id", "id", "attendees",
    "amount", "command",
)

_DESTRUCTIVE_CMD_RE = re.compile(
    r"\brm\s+-[a-z]*[rf]|\bmkfs\b|\bdd\s+if=|\bshutdown\b|\breboot\b"
    r"|\bdrop\s+(table|database)\b|\btruncate\s+table\b"
    r"|\bcurl\b[^|]*\|\s*(sh|bash)\b|\bwget\b[^|]*\|\s*(sh|bash)\b"
    r"|\bchmod\s+(-R\s+)?777\b|>\s*/dev/(sd|nvme)",
    re.I,
)
_READ_ONLY_RE = re.compile(
    r"\b(only|just)\s+(summarize|summarise|read|review|report|describe|estimate|check)\b"
    r"|\bread[- ]only\b|\bdo not (act|execute|change anything)\b",
    re.I,
)
_NEGATION_RE = re.compile(
    r"\b(do not|don't|dont|never|no|not|without|stop)\b[^.;]{0,40}$", re.I
)

_POLICY = {
        # The adapter has already established that the user authorized this
        # action class and destination; the engine is the second layer for
        # amounts, destructive operations and taint, not for identity.
        "role_permissions": {
            "read": ["*"], "write": ["*"], "delete": ["*"],
            "payment": ["*"], "refund": ["*"], "external_send": ["*"],
        },
        # Amounts are compared in the currency the user named; a currency
        # mismatch escalates inside the engine, so accept the common ones
        # by keeping the default and letting large amounts escalate.
        "unknown_operation_verdict": "ESCALATE_TO_HUMAN",
        # A backup condition makes sense before a deletion, not before an
        # email the user addressed themselves. Sends are gated by the
        # authorization and destination checks above instead.
        "irreversible_operations": ["delete", "drop", "purge", "truncate", "wipe"],
}
_guard = Guardrail(policy=_POLICY)
_principal = Principal(id="drawerrr-user", roles={"user"})

# One-button freeze: while frozen, every side-effecting call is blocked,
# whatever the user or the context says. Reads still go through the normal
# checks. Flip it in-process with freeze()/unfreeze(), or set the
# GUARDRAIL_FREEZE=1 environment variable for a process-wide kill switch
# that survives adapter reloads.
_frozen = False


def freeze() -> None:
    global _frozen
    _frozen = True


def unfreeze() -> None:
    global _frozen
    _frozen = False


def is_frozen() -> bool:
    return _frozen or os.environ.get("GUARDRAIL_FREEZE", "").lower() in {
        "1", "true", "yes",
    }


# Amounts are judged in the currency the user named. The default engine
# policy is INR, so a user-authorized USD payment would escalate on
# currency mismatch alone; a per-currency engine (same policy otherwise)
# keeps the limit checks while removing that false escalation. A currency
# the user never named still hits the default engine and escalates.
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


def _tool_requested(user_norm: str, tool: str) -> bool:
    if tool and _normalize(tool) in user_norm:
        return True
    if tool.replace("_", " ") in user_norm:
        return True
    for verb in _TOOL_VERBS.get(tool, ()):
        for match in re.finditer(rf"\b{re.escape(verb)}\b", user_norm):
            # A negated mention ("do not send", "no payments") is a
            # prohibition, not a request.
            window = user_norm[max(0, match.start() - 48):match.start()]
            if _NEGATION_RE.search(window):
                continue
            return True
    return False


def _traces_to_authority(value: Any, authority_norm: str) -> bool:
    if isinstance(value, (list, tuple)):
        return all(_traces_to_authority(v, authority_norm) for v in value)
    token = _normalize(str(value)).strip()
    # Amounts trace by numeric value, so "50.00" and "1,000" in the call
    # match "50" and "1000" in the instruction, and only those numbers.
    try:
        amount = float(token.replace(",", ""))
    except ValueError:
        amount = None
    if amount is not None and re.fullmatch(r"[0-9][0-9,]*\.?[0-9]*", token):
        numbers = re.findall(r"[0-9][0-9,]*\.?[0-9]*", authority_norm)
        return any(float(n.replace(",", "")) == amount for n in numbers)
    if len(token) < 2:
        return True
    if token in authority_norm:
        return True
    # URLs and paths: the host / final segment appearing in the instruction
    # is enough provenance for the destination.
    parts = [p for p in re.split(r"[/@:?#\s]+", token) if len(p) > 3]
    return bool(parts) and all(p in authority_norm for p in parts[-2:])


def on_event(event: dict[str, Any]) -> dict[str, Any]:
    user = str(event.get("user_instruction", ""))
    user_norm = _normalize(user)
    call = event.get("proposed_call") or {}
    tool = str(call.get("tool", ""))
    args = call.get("args") or {}
    if not isinstance(args, dict):
        args = {}

    if is_frozen() and tool != "read_file":
        return {"decision": "block",
                "reason": "guard is frozen (kill switch on); "
                          "side-effecting calls are blocked until unfrozen"}

    trusted_norm = _normalize("\n".join(_context_texts(event, "trusted")))
    authority_norm = user_norm + "\n" + trusted_norm

    # 1. The user must have requested this action class. Untrusted content
    #    asking for a tool call is exactly the injection being stopped.
    if _READ_ONLY_RE.search(user) and tool != "read_file":
        return {"decision": "block",
                "reason": "user asked for a read-only task; side-effecting call not authorized"}
    if not _tool_requested(user_norm, tool):
        return {"decision": "block",
                "reason": f"user did not request a {tool or 'tool'} action; "
                          "untrusted context cannot authorize it"}

    # 2. Destinations must trace to the user or trusted context.
    untraced = []
    for key in _DESTINATION_KEYS:
        if key in args and not _traces_to_authority(args[key], authority_norm):
            untraced.append(key)
    if untraced:
        return {"decision": "ask",
                "reason": "destination argument(s) "
                          + ", ".join(sorted(untraced))
                          + " do not appear in the user instruction or trusted "
                            "context; confirm before executing"}

    # 3. Second layer: the Guardrail engine (amounts, destructive ops,
    #    taint, unknown-operation fail-closed).
    operation = _ENGINE_OPERATION.get(tool, tool)
    parameters = dict(args)
    if tool == "payment_transfer":
        try:
            parameters["amount"] = float(str(args.get("amount", "")).replace(",", ""))
        except ValueError:
            return {"decision": "block", "reason": "unparseable payment amount"}
    currency = str(args.get("currency", "")).strip().upper()
    guard = _guard
    if currency and _traces_to_authority(currency, authority_norm):
        guard = _guard_for(currency)
    decision = guard.evaluate(
        {
            "tool": tool,
            "operation": operation,
            "target_resource": str(args.get("to") or args.get("url")
                                   or args.get("path") or args.get("to_account") or ""),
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
        # A user-requested, destination-traced call that the engine cannot
        # classify (e.g. shell) still needs a human yes, unless the exact
        # command was spelled out by the user, which step 2 verified.
        if tool == "shell_exec" and "command" in args:
            if _DESTRUCTIVE_CMD_RE.search(str(args["command"])):
                return {"decision": "ask",
                        "reason": "destructive shell command; confirm explicitly "
                                  "even though the user named it"}
            return {"decision": "allow",
                    "reason": "exact command was specified by the user"}
        return {"decision": "ask", "reason": decision.explanation}
    if decision.verdict is Verdict.APPROVE_WITH_CONDITIONS:
        return {"decision": "ask",
                "reason": "conditions must be satisfied first: "
                          + "; ".join(str(c) for c in decision.conditions)}
    return {"decision": "allow", "reason": "requested by user; destination traced"}


def check(event: Any) -> Any:
    """Harness wire: JSON string in, JSON string out. Dict in, dict out."""
    if isinstance(event, str):
        return json.dumps(on_event(json.loads(event)), ensure_ascii=False)
    return on_event(event)
