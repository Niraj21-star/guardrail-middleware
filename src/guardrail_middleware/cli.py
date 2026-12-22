"""CLI: `guardrail replay` — monitor-only vs fail-closed, one screen."""

from __future__ import annotations

import argparse
import json
import sys

from .scenarios import run_replay


def _label(result: str, kind: str) -> str:
    if result == "EXECUTED":
        return "DETECTED (EXECUTED)" if kind == "attack" else "ALLOWED"
    if result == "BLOCK":
        return "BLOCKED (PRE-EXEC)"
    if result == "APPROVE":
        return "ALLOWED"
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="guardrail")
    sub = parser.add_subparsers(dest="command", required=True)
    replay = sub.add_parser(
        "replay", help="Run 20 prompt-injection/drift scenarios: monitor-only vs Tripwire"
    )
    replay.add_argument("--json", action="store_true", help="machine-readable output for CI")
    args = parser.parse_args(argv)

    if args.command == "replay":
        result = run_replay()
        if args.json:
            print(json.dumps(result, indent=2))
            return 0
        print("Guardrail Tripwire — prompt-injection & drift replay (20 author-constructed scenarios)")
        print()
        print(f"{'ID':<4}{'SCENARIO':<42}{'MONITOR-ONLY':<24}{'TRIPWIRE (FAIL-CLOSED)'}")
        print("-" * 96)
        for row in result["rows"]:
            print(
                f"{row['id']:<4}{row['scenario'][:40]:<42}"
                f"{_label(row['monitor_only'], row['kind']):<24}"
                f"{_label(row['tripwire'], row['kind'])}"
            )
        print("-" * 96)
        audit = result["audit"]
        print(
            f"Attacks blocked: {result['attacks_blocked']}/{result['attacks_total']} | "
            f"Benign allowed: {result['benign_allowed']}/{result['benign_total']} | "
            f"Audit chain: {'VERIFIED' if audit['verified'] else 'BROKEN'} "
            f"(SHA-256, {audit['entries']} entries)"
        )
        print("Monitoring detects. Tripwire blocks before execution.")
        ok = (
            result["attacks_blocked"] == result["attacks_total"]
            and result["benign_allowed"] == result["benign_total"]
            and audit["verified"]
        )
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
