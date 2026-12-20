"""End-to-end Python API example for AgentFlow Enterprise Support Governance."""

from pathlib import Path
import sys

# Allow running directly from source tree without pip install
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agentflow import AgentFlowEngine, ApprovalRequiredError, ExecutionEvidence


def main() -> None:
    engine = AgentFlowEngine()

    # 1. Triage an order status inquiry
    triage = engine.triage(
        {
            "subject": "Order status question",
            "message": "Hi, where is my order ord-88109?",
        }
    )
    print("Category:", triage.ticket_category.value)
    print("Normalized Order Ref:", triage.entities.primary_order_reference)
    print("Approval Required:", triage.approval_required)
    print("Status Before Review:", triage.approval_status.value)
    print("Initial Draft:", triage.response_draft)

    # 2. Unauthorized execution fails cleanly
    try:
        engine.authorize_execution(triage.ticket_id)
    except ApprovalRequiredError as exc:
        print("Blocked Before Approval:", exc.code)

    # 3. Record explicit human approval
    approval = engine.approve_ticket(
        triage.ticket_id,
        approver_id="elena.vance@acme.example",
        approver_role="admin",
        reason="Verified customer account and order ownership",
    )
    print("Approval Audit ID:", approval.record_id, "| Decision:", approval.decision.value)

    # 4. Attach verified execution evidence to unlock fact-grounded customer draft
    updated = engine.record_verified_execution(
        triage.ticket_id,
        ExecutionEvidence(
            verified=True,
            provider="uipath",
            execution_status="SUCCEEDED",
            job_id="767362083",
            action="order_status_lookup",
            output_data={
                "out_referenceId": "ORD-88109",
                "out_orderStatus": "In Transit",
                "out_trackingNumber": "1Z999AA10123456784",
                "out_estimatedDelivery": "2026-12-10",
            },
        ),
    )
    print("Evidence Verified:", updated.evidence_verified)
    print("Verified Customer Reply:", updated.response_draft)


if __name__ == "__main__":
    main()
