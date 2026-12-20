"""Ticket classification, priority/urgency scoring, and entity extraction."""

from __future__ import annotations

import re

from agentflow.schemas import (
    ExtractedEntities,
    ProviderClassification,
    TicketCategory,
    TicketPriority,
    UrgencyLevel,
)


_ORD_RE = re.compile(r"\bORD-\d+\b", re.IGNORECASE)
_AMOUNT_RE = re.compile(r"\$\s?[0-9][0-9,]*(?:\.\d{2})?")
_ERROR_CODE_RE = re.compile(r"\b(?:HTTP\s*)?(?:4\d{2}|5\d{2}|ERR_[A-Z0-9_]+|timeout|timed out)\b", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_CATEGORY_KEYWORDS: dict[TicketCategory, list[tuple[str, float]]] = {
    TicketCategory.REFUND_REQUEST: [
        ("refund", 3.0),
        ("money back", 3.0),
        ("chargeback", 3.5),
        ("reimburse", 2.5),
        ("credit back", 2.5),
        ("cancel subscription", 2.4),
        ("overcharged", 2.8),
        ("double charged", 3.2),
        ("double charge", 3.2),
        ("billed twice", 3.2),
        ("billing dispute", 3.0),
        ("fee waiver", 2.4),
        ("financial adjustment", 2.8),
        ("invoice adjustment", 2.6),
        ("return", 1.6),
    ],
    TicketCategory.ORDER_STATUS: [
        ("order status", 3.2),
        ("where is my order", 3.5),
        ("tracking", 2.6),
        ("shipment", 2.5),
        ("delivery", 2.2),
        ("shipped", 2.2),
        ("dispatch", 2.0),
        ("eta", 1.8),
        ("delayed package", 2.6),
        ("ord-", 2.2),
    ],
    TicketCategory.INCIDENT: [
        ("outage", 3.5),
        ("production down", 3.6),
        ("system down", 3.2),
        ("incident", 2.8),
        ("crash", 2.8),
        ("500", 2.4),
        ("503", 2.6),
        ("error", 2.0),
        ("bug", 2.3),
        ("broken", 2.2),
        ("timeout", 2.4),
        ("login failed", 2.6),
        ("cannot login", 2.6),
        ("locked out", 2.6),
        ("security incident", 3.4),
        ("unauthorized access", 3.4),
        ("breach", 3.4),
        ("hacked", 3.4),
        ("compromised", 3.2),
        ("api key leak", 3.4),
    ],
    TicketCategory.PRODUCT_GUIDANCE: [
        ("how do i", 2.4),
        ("how can i", 2.3),
        ("how to", 2.2),
        ("does it support", 2.4),
        ("configure", 2.0),
        ("setup", 1.9),
        ("feature", 1.8),
        ("pricing", 2.2),
        ("plan", 1.8),
        ("enterprise", 1.7),
        ("specification", 2.0),
        ("compatibility", 2.2),
        ("documentation", 2.0),
        ("guide", 1.8),
        ("upgrade", 1.8),
    ],
    TicketCategory.GENERAL_ENQUIRY: [
        ("hello", 1.0),
        ("contact", 1.4),
        ("question", 1.2),
        ("enquiry", 2.0),
        ("inquiry", 2.0),
        ("partnership", 2.0),
        ("feedback", 1.8),
        ("hours", 1.5),
    ],
}

_URGENT_TERMS = (
    "production down",
    "outage",
    "breach",
    "hacked",
    "compromised",
    "account takeover",
    "api key leak",
    "lawsuit",
    "subpoena",
)

_HIGH_TERMS = (
    "urgent",
    "immediately",
    "asap",
    "security",
    "unauthorized",
    "fraud",
    "chargeback",
    "legal",
    "double charged",
    "double charge",
    "billed twice",
    "locked out",
    "critical",
    "blocker",
)

_MEDIUM_TERMS = (
    "refund",
    "delayed",
    "error",
    "broken",
    "cannot",
    "unable",
    "failed",
    "missing",
    "billing",
    "overcharged",
    "dispute",
    "adjustment",
)

_INTENT_MAP: dict[TicketCategory, tuple[str, str]] = {
    TicketCategory.ORDER_STATUS: ("check_order_status", "order_status_lookup"),
    TicketCategory.REFUND_REQUEST: ("request_refund_or_billing_review", "review_refund_request"),
    TicketCategory.PRODUCT_GUIDANCE: ("request_product_guidance", "provide_product_guidance"),
    TicketCategory.INCIDENT: ("report_technical_or_security_incident", "escalate_incident"),
    TicketCategory.GENERAL_ENQUIRY: ("general_customer_enquiry", "respond_general_enquiry"),
}


def extract_entities(subject: str, message: str, explicit_order_ref: str | None = None) -> ExtractedEntities:
    """Extract normalized order references, monetary amounts, error codes, and customer intent."""
    combined = f"{subject}\n{message}"

    found_refs = [m.group(0).upper() for m in _ORD_RE.finditer(combined)]
    if explicit_order_ref:
        norm_explicit = explicit_order_ref.strip().upper()
        if norm_explicit and norm_explicit not in found_refs:
            found_refs.insert(0, norm_explicit)
        primary_ref: str | None = norm_explicit or (found_refs[0] if found_refs else None)
    else:
        found_refs = list(dict.fromkeys(found_refs))
        primary_ref = found_refs[0] if found_refs else None

    found_refs = list(dict.fromkeys(found_refs))
    amounts = list(dict.fromkeys(m.group(0).replace(" ", "") for m in _AMOUNT_RE.finditer(combined)))
    error_codes = list(dict.fromkeys(m.group(0).upper() for m in _ERROR_CODE_RE.finditer(combined)))
    emails = list(dict.fromkeys(m.group(0).lower() for m in _EMAIL_RE.finditer(combined)))

    return ExtractedEntities(
        order_references=found_refs,
        primary_order_reference=primary_ref,
        monetary_amounts=amounts,
        error_codes=error_codes,
        emails=emails,
        customer_intent="general_support",
    )


def classify_heuristic(
    subject: str,
    message: str,
    entities: ExtractedEntities,
) -> ProviderClassification:
    """Deterministically classify ticket category, priority, urgency, and recommended action."""
    combined = f"{subject}\n{message}".lower()

    scores: dict[TicketCategory, float] = {cat: 0.0 for cat in TicketCategory}
    for category, terms in _CATEGORY_KEYWORDS.items():
        for term, weight in terms:
            if term in combined:
                scores[category] += weight

    if entities.primary_order_reference and scores[TicketCategory.ORDER_STATUS] > 0:
        scores[TicketCategory.ORDER_STATUS] += 1.0
    elif entities.primary_order_reference and max(scores.values()) == 0.0:
        scores[TicketCategory.ORDER_STATUS] += 2.2

    best_category = max(scores, key=lambda c: scores[c])
    best_score = scores[best_category]
    if best_score == 0.0:
        best_category = TicketCategory.GENERAL_ENQUIRY
        confidence = 0.62
    else:
        total = sum(scores.values())
        confidence = min(0.97, max(0.65, 0.55 + (best_score / max(total, 1.0)) * 0.42))

    if any(term in combined for term in _URGENT_TERMS):
        priority = TicketPriority.URGENT
        urgency = UrgencyLevel.IMMEDIATE
    elif any(term in combined for term in _HIGH_TERMS):
        priority = TicketPriority.HIGH
        urgency = UrgencyLevel.URGENT
    elif best_category in (TicketCategory.REFUND_REQUEST, TicketCategory.INCIDENT) or any(
        term in combined for term in _MEDIUM_TERMS
    ):
        priority = TicketPriority.MEDIUM
        urgency = UrgencyLevel.ELEVATED
    else:
        priority = TicketPriority.LOW
        urgency = UrgencyLevel.ROUTINE

    intent, recommended_action = _INTENT_MAP[best_category]
    entities.customer_intent = intent

    reasoning = (
        f"Classified as {best_category.value} (score={best_score:.1f}, confidence={confidence:.2f}) "
        f"with {priority.value} priority and {urgency.value} urgency."
    )

    return ProviderClassification(
        category=best_category,
        priority=priority,
        urgency=urgency,
        confidence=round(confidence, 3),
        recommended_action=recommended_action,
        customer_intent=intent,
        suggested_response="",
        reasoning=reasoning,
        provider="heuristic",
        model="agentflow-rules-v3",
        llm_used=False,
    )
