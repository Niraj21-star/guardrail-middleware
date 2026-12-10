"""Plan validation demo: no server, no API keys.

    python examples/plan_demo.py

Shows the split-payment bypass being caught at plan level, a clean plan
approved with one-time execution permits, and a modified action being
rejected at execution time.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from guardrail_middleware import Guardrail, Plan, PlanExecutor, Principal

FINANCE = Principal(id="billing-agent", roles={"finance"})


def payment(amount, to="vendor/acme"):
    return {
        "tool": "payments",
        "operation": "payment",
        "target_resource": to,
        "parameters": {"amount": amount, "to": to},
    }


def main() -> None:
    guard = Guardrail()

    print("== Split-payment plan: three payments of 4,000 (auto-approve limit 5,000)")
    split = [payment(4_000), payment(4_000), payment(4_000)]
    decision = guard.evaluate_plan(Plan(plan_id="split", actions=split), principal=FINANCE)
    for i, step in enumerate(decision.step_decisions, 1):
        print(f"   step {i} alone: {step.verdict.value}")
    print(f"   plan verdict:   {decision.verdict.value}")
    for finding in decision.findings:
        print(f"   finding: {finding.message}")

    print("\n== Clean plan: read an order, pay 1,000")
    clean = [
        {"tool": "db", "operation": "read", "target_resource": "orders/1"},
        payment(1_000),
    ]
    decision = guard.evaluate_plan(Plan(plan_id="clean", actions=clean), principal=FINANCE)
    print(f"   plan verdict: {decision.verdict.value}, permits issued: {len(decision.permits)}")

    executor = PlanExecutor(guard, decision)
    print("\n== Execution binding")
    print("   execute step 2 as approved:      ",
          executor.verify_permit(decision.permits[1], clean[1]))
    print("   replay the same permit:          ",
          executor.verify_permit(decision.permits[1], clean[1]))

    decision2 = guard.evaluate_plan(Plan(plan_id="clean-2", actions=clean), principal=FINANCE)
    executor2 = PlanExecutor(guard, decision2)
    tampered = payment(9_999)
    print("   execute a modified step 2:       ",
          executor2.verify_permit(decision2.permits[1], tampered))
    print("   execute the real step 2 after:   ",
          executor2.verify_permit(decision2.permits[1], clean[1]))


if __name__ == "__main__":
    main()
