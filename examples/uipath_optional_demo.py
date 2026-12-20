"""Example demonstrating optional UiPath dry-run dispatch after explicit human approval."""

from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agentflow import AgentFlowEngine
from agentflow.integrations.uipath_optional import OptionalUiPathAdapter


def main() -> None:
    engine = AgentFlowEngine()
    triage = engine.triage(
        {
            "subject": "Order tracking request",
            "message": "Where is my order ORD-88109?",
        }
    )

    engine.approve_ticket(
        triage.ticket_id,
        approver_id="admin@acme.example",
        approver_role="admin",
        reason="Approved for UiPath order status lookup",
    )
    authorized = engine.authorize_execution(triage.ticket_id, action="order_status_lookup")

    adapter = OptionalUiPathAdapter()
    dry_run_payload = adapter.dispatch_dry_run(
        authorized,
        action="order_status_lookup",
        approver_email="admin@acme.example",
    )
    print(json.dumps(dry_run_payload, indent=2))


if __name__ == "__main__":
    main()
