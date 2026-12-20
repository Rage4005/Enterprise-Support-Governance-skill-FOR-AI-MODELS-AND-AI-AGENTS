"""Primary AgentFlow governance engine orchestrating security, classification, policy, approval, and responses."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from agentflow.approval import ApprovalManager
from agentflow.classifier import extract_entities
from agentflow.policy_engine import PolicyEngine
from agentflow.providers import HeuristicSupportProvider, SupportProvider
from agentflow.response_generator import ResponseGenerator
from agentflow.schemas import (
    ApprovalRecord,
    ApprovalStatus,
    ExecutionEvidence,
    SchemaValidationError,
    SecurityAssessment,
    TicketInput,
    TriageResult,
    validate_output_schema,
)
from agentflow.security import SecurityAnalyzer


class AgentFlowEngine:
    """
    Standalone enterprise support governance engine.
    Combines untrusted-input security analysis, classification & entity extraction,
    configurable policy enforcement, human-in-the-loop approval state, and safe drafting.
    """

    def __init__(
        self,
        *,
        policy: PolicyEngine | None = None,
        policy_path: str | Path | None = None,
        provider: SupportProvider | None = None,
        security_analyzer: SecurityAnalyzer | None = None,
        response_generator: ResponseGenerator | None = None,
        approval_manager: ApprovalManager | None = None,
    ) -> None:
        if policy is not None:
            self.policy = policy
        elif policy_path is not None:
            self.policy = PolicyEngine.from_file(policy_path)
        else:
            self.policy = PolicyEngine.load_default()

        self.provider = provider or HeuristicSupportProvider()
        self.security = security_analyzer or SecurityAnalyzer()
        self.responses = response_generator or ResponseGenerator()
        self.approvals = approval_manager or ApprovalManager()

    def check_security(self, subject: str, message: str) -> SecurityAssessment:
        """Inspect subject and message independently for prompt injection and secret exposure."""
        return self.security.assess(subject=subject, message=message)

    def triage(
        self,
        payload: TicketInput | dict[str, Any],
        *,
        ticket_id: str | None = None,
    ) -> TriageResult:
        """
        Execute full governance triage pipeline on a customer ticket and return a
        schema-validated TriageResult.
        """
        ticket_in = payload if isinstance(payload, TicketInput) else TicketInput.from_dict(payload)
        resolved_ticket_id = ticket_id or f"af-{uuid.uuid4().hex[:10]}"

        # 1. Treat input as untrusted, sanitize secrets, detect prompt injection/bypass attempts.
        security = self.security.assess(subject=ticket_in.subject, message=ticket_in.message)

        # 2. Extract structured entities from sanitized input + explicit order reference.
        entities = extract_entities(
            subject=security.sanitized_subject,
            message=security.sanitized_message,
            explicit_order_ref=ticket_in.order_reference,
        )

        # 3. Run classification provider (heuristic default or optional LLM provider).
        classification = self.provider.analyze(
            subject=security.sanitized_subject,
            message=security.sanitized_message,
            entities=entities,
            security=security,
        )

        # 4. Evaluate deterministic business & security policies (always supersedes provider).
        policy_eval = self.policy.evaluate(
            category=classification.category,
            subject=security.sanitized_subject,
            message=security.sanitized_message,
            entities=entities,
            security=security,
            provider_requests_approval=classification.provider_requests_approval,
            provider_approval_reason=classification.provider_approval_reason,
        )

        # 5. Determine initial approval status (never assume approval).
        if security.prompt_injection_detected or security.policy_bypass_attempt:
            approval_status = ApprovalStatus.BLOCKED
        elif policy_eval.requires_human_approval:
            approval_status = ApprovalStatus.PENDING_APPROVAL
        else:
            approval_status = ApprovalStatus.NOT_REQUIRED

        # 6. Generate safe, uncertainty-disclosed draft response with zero unverified claims.
        draft, uncertainty_disclosed, safety_filtered, evidence_verified = self.responses.generate(
            category=classification.category,
            priority=classification.priority,
            entities=entities,
            policy=policy_eval,
            security=security,
            candidate_draft=classification.suggested_response,
            evidence=None,
        )

        reasoning_parts = [classification.reasoning]
        if policy_eval.approval_reasons:
            reasoning_parts.append("Governance: " + "; ".join(policy_eval.approval_reasons))
        if policy_eval.policy_violations:
            reasoning_parts.append("Violations: " + "; ".join(policy_eval.policy_violations))
        if safety_filtered:
            reasoning_parts.append("Response safety filter intervened.")

        result = TriageResult(
            ticket_id=resolved_ticket_id,
            ticket_category=classification.category,
            priority=classification.priority,
            urgency=classification.urgency,
            risk_level=policy_eval.risk_level,
            recommended_action=classification.recommended_action,
            approval_required=policy_eval.requires_human_approval,
            approval_status=approval_status,
            approval_reasons=policy_eval.approval_reasons,
            entities=entities,
            policy_evaluation=policy_eval,
            security_assessment=security,
            response_draft=draft,
            uncertainty_disclosed=uncertainty_disclosed,
            safety_filter_applied=safety_filtered,
            evidence_verified=evidence_verified,
            reasoning_summary=" ".join(reasoning_parts).strip(),
            provider_metadata={
                "provider": classification.provider,
                "model": classification.model,
                "confidence": classification.confidence,
                "llm_used": classification.llm_used,
            },
        )

        errors = validate_output_schema(result.to_dict())
        if errors:
            raise SchemaValidationError(errors)

        return self.approvals.register_triage(result)

    def approve_ticket(
        self,
        ticket_id: str,
        *,
        approver_id: str,
        approver_role: str = "admin",
        edited_response: str | None = None,
        reason: str = "Approved after human review",
        allow_security_override: bool = False,
    ) -> ApprovalRecord:
        return self.approvals.approve(
            ticket_id,
            approver_id=approver_id,
            approver_role=approver_role,
            edited_response=edited_response,
            reason=reason,
            allow_security_override=allow_security_override,
        )

    def reject_ticket(
        self,
        ticket_id: str,
        *,
        approver_id: str,
        approver_role: str = "admin",
        reason: str = "Rejected by human reviewer",
    ) -> ApprovalRecord:
        return self.approvals.reject(
            ticket_id,
            approver_id=approver_id,
            approver_role=approver_role,
            reason=reason,
        )

    def authorize_execution(
        self,
        ticket_id: str,
        *,
        action: str | None = None,
        order_reference: str | None = None,
    ) -> TriageResult:
        ticket = self.approvals.get_ticket(ticket_id)
        effective_action = action or ticket.recommended_action
        return self.approvals.authorize_execution(
            ticket_id,
            action=effective_action,
            order_reference=order_reference,
        )

    def record_verified_execution(
        self,
        ticket_id: str,
        evidence: ExecutionEvidence,
    ) -> TriageResult:
        """
        Update ticket draft strictly after verified execution evidence is returned.
        Requires prior explicit human authorization when policy requires approval.
        """
        ticket = self.approvals.authorize_execution(
            ticket_id,
            action=evidence.action or self.approvals.get_ticket(ticket_id).recommended_action,
        )
        draft, uncertainty, filtered, verified = self.responses.generate(
            category=ticket.ticket_category,
            priority=ticket.priority,
            entities=ticket.entities,
            policy=ticket.policy_evaluation,
            security=ticket.security_assessment,
            candidate_draft="",
            evidence=evidence,
        )
        ticket.response_draft = draft
        ticket.uncertainty_disclosed = uncertainty
        ticket.safety_filter_applied = ticket.safety_filter_applied or filtered
        ticket.evidence_verified = verified
        if verified:
            self.approvals.mark_executed(ticket_id)
        return ticket
