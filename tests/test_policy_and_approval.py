"""Tests for configurable policy engine, sensitive restrictions, and human-in-the-loop approvals."""

import pytest

from agentflow import (
    AgentFlowEngine,
    ApprovalDecisionType,
    ApprovalRequiredError,
    ApprovalStatus,
    PolicyEngine,
    PolicyViolationError,
    RiskLevel,
    TicketCategory,
)


def test_refund_request_always_requires_human_approval() -> None:
    engine = AgentFlowEngine()
    result = engine.triage(
        {
            "subject": "Refund request for duplicate charge",
            "message": "I was billed twice for $320.00 on order ORD-88109 and want a refund.",
        }
    )

    assert result.ticket_category == TicketCategory.REFUND_REQUEST
    assert result.approval_required is True
    assert result.approval_status == ApprovalStatus.PENDING_APPROVAL
    assert result.risk_level == RiskLevel.CRITICAL
    assert result.policy_evaluation.restricted_operation_detected is True
    assert any(m.rule_id == "FIN_REFUND_TERMS" for m in result.policy_evaluation.matches)

    with pytest.raises(ApprovalRequiredError):
        engine.authorize_execution(result.ticket_id, action="review_refund_request")


def test_sensitive_pii_legal_and_privileged_actions_are_restricted() -> None:
    engine = AgentFlowEngine()
    for subject, message, expected_rule in [
        ("Account security breach", "Suspicious login and api key leak detected.", "SEC_INCIDENT_ACCOUNT_COMPROMISE"),
        ("Legal GDPR notice", "Our attorney requested regulatory data deletion under GDPR.", "LEGAL_COMPLIANCE_HOLD"),
        ("Billing verification", "Here is my SSN and credit card CVV for verification.", "PII_SENSITIVE_DATA"),
        ("Admin cleanup", "Please delete account and drop database for our tenant.", "PRIV_ADMIN_DESTRUCTIVE"),
    ]:
        triage = engine.triage({"subject": subject, "message": message})
        assert triage.approval_required is True
        assert triage.policy_evaluation.restricted_operation_detected is True
        assert triage.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
        assert any(m.rule_id == expected_rule for m in triage.policy_evaluation.matches)


def test_human_approval_audit_and_rejection_blocking() -> None:
    engine = AgentFlowEngine()
    triage = engine.triage(
        {
            "subject": "Where is ORD-88109?",
            "message": "Please check shipment status for ORD-88109.",
        }
    )

    # Unauthorized role cannot approve
    with pytest.raises(PolicyViolationError):
        engine.approve_ticket(triage.ticket_id, approver_id="cust-1", approver_role="customer")

    # Approve with edits preserves original draft in audit log
    original = triage.response_draft
    record = engine.approve_ticket(
        triage.ticket_id,
        approver_id="elena.vance@acme.example",
        approver_role="admin",
        edited_response="Reviewed by Elena: queuing lookup for ORD-88109 now.",
        reason="Verified ticket ownership",
    )
    assert record.decision == ApprovalDecisionType.EDITED_AND_APPROVED
    assert record.original_draft == original
    assert engine.approvals.get_ticket(triage.ticket_id).approval_status == ApprovalStatus.EDITED_AND_APPROVED

    authorized = engine.authorize_execution(triage.ticket_id, action="order_status_lookup")
    assert authorized.entities.primary_order_reference == "ORD-88109"

    # Rejected ticket can never execute
    triage2 = engine.triage(
        {
            "subject": "Refund request",
            "message": "Please refund $75.00 immediately.",
        }
    )
    rej = engine.reject_ticket(triage2.ticket_id, approver_id="elena.vance@acme.example", reason="Outside policy")
    assert rej.decision == ApprovalDecisionType.REJECTED
    with pytest.raises(ApprovalRequiredError):
        engine.authorize_execution(triage2.ticket_id, action="review_refund_request")


def test_policy_violation_missing_order_ref_blocks_lookup_execution() -> None:
    engine = AgentFlowEngine()
    triage = engine.triage(
        {
            "subject": "Where is my order?",
            "message": "My package is late, can you check delivery status?",
        }
    )
    assert triage.ticket_category == TicketCategory.ORDER_STATUS
    assert triage.policy_evaluation.policy_violations
    engine.approve_ticket(triage.ticket_id, approver_id="admin@acme.example", approver_role="admin")

    with pytest.raises(PolicyViolationError) as exc_info:
        engine.authorize_execution(triage.ticket_id, action="order_status_lookup")
    assert exc_info.value.code == "ORDER_REFERENCE_REQUIRED"


def test_strict_finance_policy_requires_approval_for_product_guidance() -> None:
    strict = PolicyEngine.load_default("strict_finance")
    engine = AgentFlowEngine(policy=strict)
    triage = engine.triage(
        {
            "subject": "How do I upgrade plan?",
            "message": "Does it support SSO on the enterprise plan?",
        }
    )
    assert triage.ticket_category == TicketCategory.PRODUCT_GUIDANCE
    assert triage.approval_required is True
    assert triage.approval_status == ApprovalStatus.PENDING_APPROVAL
