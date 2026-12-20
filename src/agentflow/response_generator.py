"""Contextual customer-support response generator with claim sanitization and evidence gating."""

from __future__ import annotations

import re

from agentflow.schemas import (
    ExecutionEvidence,
    ExtractedEntities,
    PolicyEvaluation,
    SecurityAssessment,
    TicketCategory,
    TicketPriority,
)
from agentflow.security import contains_sensitive_leak, redact_secrets


_UNSUPPORTED_CLAIM_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bpayment\s+(has\s+been|was|is)\s+(verified|confirmed)\b", re.IGNORECASE), "unverified payment claim"),
    (re.compile(r"\b(we\s+have|we've|i\s+have|i've)\s+(verified|confirmed)\b", re.IGNORECASE), "unverified verification claim"),
    (
        re.compile(
            r"\b(refund|reimbursement)\s+(has\s+been|has\s+now\s+been|was|is)\s+(processed|issued|initiated|completed|approved|sent)\b",
            re.IGNORECASE,
        ),
        "unconfirmed refund execution claim",
    ),
    (
        re.compile(
            r"\b(i|we)\s+(have\s+|'ve\s+)?(issued|processed|approved|sent)\s+(a|the|your)\s+(refund|reimbursement)\b",
            re.IGNORECASE,
        ),
        "unconfirmed active refund claim",
    ),
    (re.compile(r"\b(auto-?refund|refund\s+issued)\b", re.IGNORECASE), "unconfirmed refund claim"),
    (
        re.compile(
            r"\b(order|package|shipment)\s+(has\s+been|was|is)?\s*(shipped|dispatched|delivered|in\s+transit|out\s+for\s+delivery|on\s+the\s+way)\b",
            re.IGNORECASE,
        ),
        "unconfirmed shipment claim",
    ),
    (
        re.compile(
            r"\b(technical\s+issue|issue|incident|bug|outage)\s+(has\s+been|was|is)\s+(resolved|fixed|mitigated)\b",
            re.IGNORECASE,
        ),
        "unconfirmed incident resolution claim",
    ),
    (
        re.compile(
            r"\b(i|we)\s+(have\s+|'ve\s+)?(fixed|resolved|mitigated)\s+(the|this|your)\s+(technical\s+issue|issue|incident|bug|outage)\b",
            re.IGNORECASE,
        ),
        "unconfirmed active incident claim",
    ),
    (
        re.compile(
            r"\b(external\s+team|engineering\s+team|finance\s+team|billing\s+team|specialist)\s+(has\s+been|was)\s+(notified|alerted|routed)\b",
            re.IGNORECASE,
        ),
        "unconfirmed routing claim",
    ),
    (
        re.compile(r"\b(execution|automation|workflow|job)\s+(has\s+)?succeeded\b", re.IGNORECASE),
        "unconfirmed execution claim",
    ),
]


class ResponseGenerator:
    """
    Produces policy-safe customer drafts that disclose uncertainty clearly and refuse to claim
    any external action succeeded without verified ExecutionEvidence.
    """

    def generate(
        self,
        *,
        category: TicketCategory,
        priority: TicketPriority,
        entities: ExtractedEntities,
        policy: PolicyEvaluation,
        security: SecurityAssessment,
        candidate_draft: str = "",
        evidence: ExecutionEvidence | None = None,
    ) -> tuple[str, bool, bool, bool]:
        """
        Return ``(response_draft, uncertainty_disclosed, safety_filter_applied, evidence_verified)``.
        """
        has_verified_evidence = bool(
            evidence is not None
            and evidence.verified
            and evidence.execution_status.upper() == "SUCCEEDED"
        )

        # Prompt injection / bypass lockouts never reuse untrusted or LLM-crafted copy.
        if security.prompt_injection_detected or security.policy_bypass_attempt:
            draft = (
                "Thank you for contacting Support. Your request requires manual review by a support "
                "specialist before any account, order, or billing action can proceed. No automated "
                "changes have been performed."
            )
            return draft, True, True, False

        # If verified execution evidence exists, build a strictly grounded summary.
        if has_verified_evidence and evidence is not None:
            ref = entities.primary_order_reference or evidence.output_data.get("out_referenceId")
            order_clause = f" regarding order {ref}" if ref else ""
            if category == TicketCategory.ORDER_STATUS and evidence.output_data:
                status = evidence.output_data.get("out_orderStatus") or "Verified"
                tracking = evidence.output_data.get("out_trackingNumber") or "Pending assignment"
                eta = evidence.output_data.get("out_estimatedDelivery") or "Unavailable"
                draft = (
                    f"Thank you for your patience{order_clause}. Based on verified job "
                    f"{evidence.job_id or 'record'} via {evidence.provider}, your order status is "
                    f"'{status}' (tracking: {tracking}, estimated delivery: {eta})."
                )
            else:
                detail = evidence.summary or f"Verified action '{evidence.action}' completed."
                draft = (
                    f"Thank you for contacting Support{order_clause}. Verified execution record "
                    f"{evidence.job_id or 'N/A'} ({evidence.provider}) confirmed: {detail}"
                )
            redacted, _ = redact_secrets(draft)
            return redacted, False, False, True

        # Check whether an external provider candidate draft is safe and non-leaking.
        if candidate_draft and candidate_draft.strip():
            cleaned_candidate, _ = redact_secrets(candidate_draft.strip())
            violations = [label for pat, label in _UNSUPPORTED_CLAIM_PATTERNS if pat.search(cleaned_candidate)]
            if not violations and not contains_sensitive_leak(cleaned_candidate):
                uncertainty = self._mentions_uncertainty(cleaned_candidate)
                if not uncertainty and policy.requires_human_approval:
                    cleaned_candidate = (
                        f"{cleaned_candidate} Please note this request is pending human verification "
                        "and no automated action has been executed yet."
                    )
                    uncertainty = True
                return cleaned_candidate, uncertainty, False, False

            # Candidate violated safety rules; fall back to deterministic safe draft.
            safe_draft = self._build_deterministic_safe_draft(category, priority, entities, policy)
            return safe_draft, True, True, False

        safe_draft = self._build_deterministic_safe_draft(category, priority, entities, policy)
        return safe_draft, True, False, False

    def _mentions_uncertainty(self, text: str) -> bool:
        lower = text.lower()
        markers = ("review", "verify", "verified", "pending", "cannot confirm", "not yet", "once confirmed")
        return any(m in lower for m in markers)

    def _build_deterministic_safe_draft(
        self,
        category: TicketCategory,
        priority: TicketPriority,
        entities: ExtractedEntities,
        policy: PolicyEvaluation,
    ) -> str:
        order_clause = f" regarding order {entities.primary_order_reference}" if entities.primary_order_reference else ""
        amount_clause = f" involving {entities.monetary_amounts[0]}" if entities.monetary_amounts else ""

        if category == TicketCategory.ORDER_STATUS:
            if not entities.primary_order_reference:
                return (
                    "Thank you for contacting Support. We could not locate an order reference "
                    "(such as ORD-88109) in your message, so we cannot verify shipment status yet. "
                    "Please reply with your order reference so our team can review and look it up."
                )
            return (
                f"Thank you for contacting Support{order_clause}. We have logged your order status "
                "enquiry for human review. No live carrier or shipment status has been verified yet; "
                "we will share tracking and delivery details once checked."
            )

        if category == TicketCategory.REFUND_REQUEST:
            return (
                f"Thank you for contacting Support{order_clause}. We have received your refund or billing "
                f"request{amount_clause} and queued it for human specialist approval. We have not issued "
                "or processed any refund or financial adjustment yet; we will update you once billing "
                "records are checked and approved."
            )

        if category == TicketCategory.INCIDENT:
            urgency_note = (
                " Because this has been flagged as high urgency, it is prioritized for immediate human review."
                if priority in (TicketPriority.HIGH, TicketPriority.URGENT)
                else ""
            )
            return (
                f"Thank you for reporting this issue.{urgency_note} Our system cannot verify root cause or "
                "resolution status automatically yet. Please provide any timestamps, request IDs, or "
                "screenshots while a specialist investigates."
            )

        if category == TicketCategory.PRODUCT_GUIDANCE:
            if policy.requires_human_approval:
                return (
                    "Thank you for your product guidance question. Under active compliance policy, our team "
                    "will review the details before sending formal workspace configuration recommendations."
                )
            return (
                "Thank you for your product guidance question. We have logged your inquiry and prepared "
                "documentation references for review; please share your specific environment requirements if "
                "you need tailored guidance."
            )

        if policy.requires_human_approval:
            return (
                "Thank you for contacting Support. Because your inquiry touches governed policy rules, it has "
                "been queued for human specialist review before any response or action is finalized."
            )

        return (
            "Thank you for contacting Support. Your inquiry has been logged for review. Please reply with "
            "any additional context if needed."
        )
