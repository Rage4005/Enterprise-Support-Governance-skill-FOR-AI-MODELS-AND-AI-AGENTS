"""
Human-in-the-loop approval state machine, execution gate, and immutable audit ledger.

NOTE — In-Memory Demo Mode vs Production Persistence:
`ApprovalManager` defaults to an in-memory ledger (supplemented by explicit JSON state
snapshots for multi-step CLI demos). In production multi-worker environments, back or
replace this manager with an ACID database (e.g., PostgreSQL / SQLite WAL / Supabase),
atomic compare-and-swap execution claims, authenticated SSO/RBAC identity checks,
and append-only WORM audit tables.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from agentflow.schemas import (
    ApprovalDecisionType,
    ApprovalRecord,
    ApprovalRequiredError,
    ApprovalStatus,
    InputValidationError,
    PolicyViolationError,
    TriageResult,
    utc_now_iso,
)


_AUTHORIZED_APPROVER_ROLES = {"admin", "agent", "supervisor", "security_officer"}


class ApprovalManager:
    """
    Enforces explicit human-in-the-loop governance:
    - Never assumes approval.
    - Blocks unauthorized automation dispatch.
    - Preserves immutable append-only approval and rejection audit records.
    """

    def __init__(self) -> None:
        self._tickets: dict[str, TriageResult] = {}
        self._audits: dict[str, list[ApprovalRecord]] = {}
        self._executed: set[str] = set()

    def register_triage(self, result: TriageResult) -> TriageResult:
        """Store or update a triaged ticket snapshot in the governance ledger."""
        self._tickets[result.ticket_id] = result
        self._audits.setdefault(result.ticket_id, [])
        return result

    def get_ticket(self, ticket_id: str) -> TriageResult:
        if ticket_id not in self._tickets:
            raise InputValidationError(f"Unknown ticket_id '{ticket_id}'.")
        return self._tickets[ticket_id]

    def get_audit_history(self, ticket_id: str) -> list[ApprovalRecord]:
        return list(self._audits.get(ticket_id, []))

    def approve(
        self,
        ticket_id: str,
        *,
        approver_id: str,
        approver_role: str = "admin",
        edited_response: str | None = None,
        reason: str = "Approved after human review",
        allow_security_override: bool = False,
    ) -> ApprovalRecord:
        ticket = self.get_ticket(ticket_id)
        role = approver_role.strip().lower()
        if role not in _AUTHORIZED_APPROVER_ROLES:
            raise PolicyViolationError(
                f"Role '{approver_role}' is not authorized to approve support actions.",
                code="UNAUTHORIZED_APPROVER",
            )
        if not approver_id or not approver_id.strip():
            raise InputValidationError("approver_id must be a non-empty string.")

        if ticket.approval_status == ApprovalStatus.BLOCKED and not allow_security_override:
            raise PolicyViolationError(
                "Ticket is BLOCKED by security/policy guardrails and requires explicit security override review.",
                code="SECURITY_BLOCKED",
            )

        if ticket.approval_status == ApprovalStatus.BLOCKED and allow_security_override:
            if role not in {"admin", "security_officer"}:
                raise PolicyViolationError(
                    "Only 'admin' or 'security_officer' may override a security-blocked ticket.",
                    code="UNAUTHORIZED_SECURITY_OVERRIDE",
                )
            if len((reason or "").strip()) < 8 or reason.strip() == "Approved after human review":
                raise PolicyViolationError(
                    "Overriding a security-blocked ticket requires an explicit justification reason (>= 8 chars).",
                    code="SECURITY_OVERRIDE_REASON_REQUIRED",
                )

        final_response = (edited_response if edited_response is not None else ticket.response_draft).strip()
        if not final_response:
            raise InputValidationError("Approved response cannot be empty.")

        original_before_edit = ticket.response_draft
        was_edited = final_response != original_before_edit.strip()
        decision = ApprovalDecisionType.EDITED_AND_APPROVED if was_edited else ApprovalDecisionType.APPROVED

        ticket.approval_status = (
            ApprovalStatus.EDITED_AND_APPROVED if was_edited else ApprovalStatus.APPROVED
        )
        ticket.response_draft = final_response

        prior_audits = self._audits.get(ticket.ticket_id, [])
        original_draft_value = prior_audits[0].original_draft if (was_edited and prior_audits) else original_before_edit

        record = ApprovalRecord(
            record_id=f"apr-{uuid.uuid4().hex[:12]}",
            ticket_id=ticket.ticket_id,
            decision=decision,
            approver_id=approver_id.strip(),
            approver_role=role,
            original_draft=original_draft_value,
            final_response=final_response,
            reason=reason.strip() or "Approved after human review",
            policy_pack=ticket.policy_evaluation.policy_pack,
            recommended_action=ticket.recommended_action,
            decided_at=utc_now_iso(),
        )

        self._audits.setdefault(ticket.ticket_id, []).append(record)
        return record

    def approve_with_draft(
        self,
        ticket_id: str,
        *,
        approver_id: str,
        approver_role: str = "admin",
        edited_response: str | None = None,
        reason: str = "Approved after human review",
        allow_security_override: bool = False,
    ) -> ApprovalRecord:
        """Explicit approval preserving the pre-edit draft verbatim in audit history."""
        ticket = self.get_ticket(ticket_id)
        original_before_edit = ticket.response_draft
        record = self.approve(
            ticket_id,
            approver_id=approver_id,
            approver_role=approver_role,
            edited_response=edited_response,
            reason=reason,
            allow_security_override=allow_security_override,
        )
        record.original_draft = original_before_edit
        return record

    def reject(
        self,
        ticket_id: str,
        *,
        approver_id: str,
        approver_role: str = "admin",
        reason: str = "Rejected by human reviewer",
    ) -> ApprovalRecord:
        ticket = self.get_ticket(ticket_id)
        role = approver_role.strip().lower()
        if role not in _AUTHORIZED_APPROVER_ROLES:
            raise PolicyViolationError(
                f"Role '{approver_role}' is not authorized to reject support actions.",
                code="UNAUTHORIZED_APPROVER",
            )
        if not approver_id or not approver_id.strip():
            raise InputValidationError("approver_id must be a non-empty string.")

        ticket.approval_status = ApprovalStatus.REJECTED
        record = ApprovalRecord(
            record_id=f"apr-{uuid.uuid4().hex[:12]}",
            ticket_id=ticket.ticket_id,
            decision=ApprovalDecisionType.REJECTED,
            approver_id=approver_id.strip(),
            approver_role=role,
            original_draft=ticket.response_draft,
            final_response="",
            reason=reason.strip() or "Rejected by human reviewer",
            policy_pack=ticket.policy_evaluation.policy_pack,
            recommended_action=ticket.recommended_action,
            decided_at=utc_now_iso(),
        )
        self._audits.setdefault(ticket.ticket_id, []).append(record)
        return record

    def authorize_execution(
        self,
        ticket_id: str,
        *,
        action: str,
        order_reference: str | None = None,
    ) -> TriageResult:
        """
        Verify explicit human authorization and action preconditions prior to any external dispatch.
        Never assumes approval.
        """
        ticket = self.get_ticket(ticket_id)

        if ticket.approval_status == ApprovalStatus.REJECTED:
            raise ApprovalRequiredError(
                f"Ticket '{ticket_id}' was explicitly REJECTED; execution is permanently forbidden.",
                details={"ticket_id": ticket_id, "approval_status": ticket.approval_status.value},
            )

        if ticket.approval_status == ApprovalStatus.BLOCKED:
            raise PolicyViolationError(
                f"Ticket '{ticket_id}' is BLOCKED by security/policy guardrails; execution prevented.",
                code="SECURITY_BLOCKED",
                details={"ticket_id": ticket_id},
            )

        if ticket.approval_required:
            audits = self.get_audit_history(ticket_id)
            approved_statuses = (ApprovalStatus.APPROVED, ApprovalStatus.EDITED_AND_APPROVED)
            latest_audit = audits[-1] if audits else None
            if (
                ticket.approval_status not in approved_statuses
                or latest_audit is None
                or latest_audit.decision not in (ApprovalDecisionType.APPROVED, ApprovalDecisionType.EDITED_AND_APPROVED)
                or latest_audit.ticket_id != ticket_id
                or latest_audit.approver_role.strip().lower() not in _AUTHORIZED_APPROVER_ROLES
                or not latest_audit.approver_id.strip()
            ):
                raise ApprovalRequiredError(
                    f"Explicit human approval record is required before executing action '{action}'.",
                    details={"ticket_id": ticket_id, "approval_status": ticket.approval_status.value},
                )
            if (
                ticket.security_assessment.prompt_injection_detected
                or ticket.security_assessment.policy_bypass_attempt
            ) and (
                latest_audit.approver_role.strip().lower() not in {"admin", "security_officer"}
                or len(latest_audit.reason.strip()) < 8
            ):
                raise PolicyViolationError(
                    "Security-flagged ticket lacks valid admin/security_officer override justification.",
                    code="SECURITY_BLOCKED",
                    details={"ticket_id": ticket_id},
                )

        if action == "order_status_lookup":
            effective_ref = (order_reference or ticket.entities.primary_order_reference or "").strip()
            if not effective_ref:
                raise PolicyViolationError(
                    "Cannot execute 'order_status_lookup' without a valid order reference.",
                    code="ORDER_REFERENCE_REQUIRED",
                    details={"ticket_id": ticket_id},
                )

        if ticket_id in self._executed:
            raise PolicyViolationError(
                f"Execution already completed for ticket '{ticket_id}'; duplicate execution blocked.",
                code="DUPLICATE_EXECUTION_BLOCKED",
            )

        return ticket

    def mark_executed(self, ticket_id: str) -> None:
        self._executed.add(ticket_id)

    def export_state(self, ticket_id: str) -> dict[str, Any]:
        ticket = self.get_ticket(ticket_id)
        return {
            "ticket": ticket.to_dict(),
            "audits": [a.to_dict() for a in self.get_audit_history(ticket_id)],
            "executed": ticket_id in self._executed,
        }

    def save_state_file(self, ticket_id: str, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.export_state(ticket_id), indent=2), encoding="utf-8")
        return target
