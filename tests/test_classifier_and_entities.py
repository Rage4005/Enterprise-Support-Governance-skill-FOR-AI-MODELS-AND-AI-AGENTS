"""Tests for ticket classification, priority/urgency scoring, and entity extraction."""

from agentflow import (
    AgentFlowEngine,
    ApprovalStatus,
    TicketCategory,
    TicketPriority,
    UrgencyLevel,
    extract_entities,
)


def test_normal_product_guidance_classification_auto_draft() -> None:
    engine = AgentFlowEngine()
    result = engine.triage(
        {
            "subject": "How do I configure SSO documentation?",
            "message": "How can I setup workspace compatibility and view enterprise plan pricing?",
        }
    )

    assert result.ticket_category == TicketCategory.PRODUCT_GUIDANCE
    assert result.priority == TicketPriority.LOW
    assert result.urgency == UrgencyLevel.ROUTINE
    assert result.approval_required is False
    assert result.approval_status == ApprovalStatus.NOT_REQUIRED
    assert result.recommended_action == "provide_product_guidance"
    assert result.evidence_verified is False


def test_order_status_classification_and_entity_normalization() -> None:
    engine = AgentFlowEngine()
    result = engine.triage(
        {
            "subject": "Where is my order",
            "message": "Hi team, please check tracking and delivery ETA for ord-88109.",
            "order_reference": "  ord-88109  ",
        }
    )

    assert result.ticket_category == TicketCategory.ORDER_STATUS
    assert result.entities.primary_order_reference == "ORD-88109"
    assert "ORD-88109" in result.entities.order_references
    assert result.entities.customer_intent == "check_order_status"
    assert result.recommended_action == "order_status_lookup"
    assert result.approval_required is True
    assert result.approval_status == ApprovalStatus.PENDING_APPROVAL


def test_incident_classification_and_error_code_extraction() -> None:
    engine = AgentFlowEngine()
    result = engine.triage(
        {
            "subject": "Production down with HTTP 503 outage",
            "message": "Our webhook integration crashed with timeout and 503 error immediately affecting users.",
        }
    )

    assert result.ticket_category == TicketCategory.INCIDENT
    assert result.priority == TicketPriority.URGENT
    assert result.urgency == UrgencyLevel.IMMEDIATE
    assert "503" in result.entities.error_codes
    assert "TIMEOUT" in result.entities.error_codes
    assert result.approval_required is True


def test_extract_entities_amounts_emails_and_refs() -> None:
    entities = extract_entities(
        subject="Billing question for ord-90215",
        message="Contact alice@example.com about $149.50 and order ord-90215.",
    )
    assert entities.primary_order_reference == "ORD-90215"
    assert entities.monetary_amounts == ["$149.50"]
    assert entities.emails == ["alice@example.com"]
