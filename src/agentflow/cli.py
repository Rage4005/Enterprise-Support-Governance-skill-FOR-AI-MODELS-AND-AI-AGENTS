"""Command-line interface for AgentFlow AI Enterprise Support Governance Agent."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from agentflow.engine import AgentFlowEngine
from agentflow.integrations.uipath_optional import OptionalUiPathAdapter
from agentflow.policy_engine import PolicyEngine
from agentflow.schemas import (
    OUTPUT_JSON_SCHEMA,
    AgentFlowError,
    ApprovalDecisionType,
    ApprovalRecord,
    ApprovalStatus,
    ExtractedEntities,
    PolicyEvaluation,
    PolicyMatch,
    RiskLevel,
    SecurityAssessment,
    TicketCategory,
    TicketInput,
    TicketPriority,
    TriageResult,
    UrgencyLevel,
)


def _reconstruct_triage(raw: dict[str, Any]) -> TriageResult:
    ent = raw["entities"]
    pol = raw["policy_evaluation"]
    sec = raw["security_assessment"]
    return TriageResult(
        schema_version=raw["schema_version"],
        ticket_id=raw["ticket_id"],
        ticket_category=TicketCategory(raw["ticket_category"]),
        priority=TicketPriority(raw["priority"]),
        urgency=UrgencyLevel(raw["urgency"]),
        risk_level=RiskLevel(raw["risk_level"]),
        recommended_action=raw["recommended_action"],
        approval_required=bool(raw["approval_required"]),
        approval_status=ApprovalStatus(raw["approval_status"]),
        approval_reasons=list(raw["approval_reasons"]),
        entities=ExtractedEntities(**ent),
        policy_evaluation=PolicyEvaluation(
            policy_pack=pol["policy_pack"],
            policy_version=pol["policy_version"],
            workflow=pol["workflow"],
            risk_level=RiskLevel(pol["risk_level"]),
            requires_human_approval=bool(pol["requires_human_approval"]),
            restricted_operation_detected=bool(pol["restricted_operation_detected"]),
            policy_violations=list(pol["policy_violations"]),
            approval_reasons=list(pol["approval_reasons"]),
            matches=[PolicyMatch(**m) for m in pol.get("matches", [])],
            allowed_auto_actions=list(pol["allowed_auto_actions"]),
        ),
        security_assessment=SecurityAssessment(
            untrusted_input_treated=bool(sec["untrusted_input_treated"]),
            prompt_injection_detected=bool(sec["prompt_injection_detected"]),
            injection_signals=list(sec["injection_signals"]),
            policy_bypass_attempt=bool(sec["policy_bypass_attempt"]),
            secret_redacted_in_input=bool(sec["secret_redacted_in_input"]),
            sanitized_subject=sec["sanitized_subject"],
            sanitized_message=sec["sanitized_message"],
            risk_escalation=RiskLevel(sec["risk_escalation"]) if sec.get("risk_escalation") else None,
            notes=list(sec["notes"]),
        ),
        response_draft=raw["response_draft"],
        uncertainty_disclosed=bool(raw["uncertainty_disclosed"]),
        safety_filter_applied=bool(raw["safety_filter_applied"]),
        evidence_verified=bool(raw["evidence_verified"]),
        reasoning_summary=raw["reasoning_summary"],
        provider_metadata=dict(raw["provider_metadata"]),
        created_at=raw["created_at"],
    )


def _load_engine_from_state(state_path: Path) -> tuple[AgentFlowEngine, str]:
    state = json.loads(state_path.read_text(encoding="utf-8"))
    triage = _reconstruct_triage(state["ticket"])
    engine = AgentFlowEngine()
    engine.approvals.register_triage(triage)
    for audit in state.get("audits", []):
        engine.approvals._audits.setdefault(triage.ticket_id, []).append(
            ApprovalRecord(
                record_id=audit["record_id"],
                ticket_id=audit["ticket_id"],
                decision=ApprovalDecisionType(audit["decision"]),
                approver_id=audit["approver_id"],
                approver_role=audit["approver_role"],
                original_draft=audit["original_draft"],
                final_response=audit["final_response"],
                reason=audit["reason"],
                policy_pack=audit["policy_pack"],
                recommended_action=audit["recommended_action"],
                decided_at=audit["decided_at"],
            )
        )
    if state.get("executed"):
        engine.approvals.mark_executed(triage.ticket_id)
    return engine, triage.ticket_id


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentflow",
        description="AgentFlow AI — Enterprise Support Governance CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_triage = sub.add_parser("triage", help="Classify and govern a customer support ticket.")
    p_triage.add_argument("--subject", help="Ticket subject line.")
    p_triage.add_argument("--message", help="Customer message body.")
    p_triage.add_argument("--order-ref", dest="order_ref", default=None, help="Optional explicit order reference.")
    p_triage.add_argument("--file", dest="input_file", help="Path to JSON ticket payload file.")
    p_triage.add_argument("--policy", default=None, help="Optional path to custom policy JSON file.")
    p_triage.add_argument("--state-out", default=None, help="Optional path to persist approval state JSON.")
    p_triage.add_argument("--compact", action="store_true", help="Emit single-line JSON output.")

    p_approve = sub.add_parser("approve", help="Record an explicit human approval or rejection decision.")
    p_approve.add_argument("--state-file", required=True, help="Ticket state JSON created by triage --state-out.")
    p_approve.add_argument("--approver", required=True, help="Approver identifier (email or user ID).")
    p_approve.add_argument("--role", default="admin", help="Approver role (admin, agent, supervisor, security_officer).")
    p_approve.add_argument(
        "--decision",
        choices=["APPROVED", "REJECTED"],
        default="APPROVED",
        help="Explicit governance decision.",
    )
    p_approve.add_argument("--edited-response", default=None, help="Optional edited customer response.")
    p_approve.add_argument("--reason", default="Reviewed by support specialist", help="Decision audit rationale.")
    p_approve.add_argument("--allow-security-override", action="store_true")

    p_exec = sub.add_parser("execute", help="Authorize and optionally dispatch an approved ticket action.")
    p_exec.add_argument("--state-file", required=True, help="Ticket state JSON file.")
    p_exec.add_argument("--action", default=None, help="Override action name (defaults to recommended_action).")
    p_exec.add_argument("--order-ref", default=None, help="Explicit order reference override.")
    p_exec.add_argument("--approver-email", default="admin@local", help="Approver email metadata.")
    p_exec.add_argument("--uipath-live", action="store_true", help="Dispatch to live UiPath Orchestrator using env vars.")

    p_sec = sub.add_parser("check-security", help="Inspect a message for prompt injection or credential exposure.")
    p_sec.add_argument("--subject", default="Support Inquiry", help="Subject text.")
    p_sec.add_argument("--message", required=True, help="Untrusted customer message text.")

    p_pol = sub.add_parser("validate-policy", help="Validate a JSON policy pack file.")
    p_pol.add_argument("policy_file", help="Path to policy JSON file.")

    sub.add_parser("schema", help="Print the structured output JSON Schema.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "triage":
            engine = AgentFlowEngine(policy_path=args.policy)
            if args.input_file:
                raw = json.loads(Path(args.input_file).read_text(encoding="utf-8"))
                payload: TicketInput | dict[str, Any] = TicketInput.from_dict(raw)
            else:
                if not args.subject or not args.message:
                    parser.error("Provide either --file or both --subject and --message.")
                payload = TicketInput(
                    subject=args.subject,
                    message=args.message,
                    order_reference=args.order_ref,
                )
            result = engine.triage(payload)
            if args.state_out:
                engine.approvals.save_state_file(result.ticket_id, args.state_out)
            print(result.to_json(indent=None if args.compact else 2))
            return 0

        if args.command == "approve":
            state_path = Path(args.state_file)
            engine, ticket_id = _load_engine_from_state(state_path)
            if args.decision == "REJECTED":
                record = engine.reject_ticket(
                    ticket_id,
                    approver_id=args.approver,
                    approver_role=args.role,
                    reason=args.reason,
                )
            else:
                record = engine.approve_ticket(
                    ticket_id,
                    approver_id=args.approver,
                    approver_role=args.role,
                    edited_response=args.edited_response,
                    reason=args.reason,
                    allow_security_override=args.allow_security_override,
                )
            engine.approvals.save_state_file(ticket_id, state_path)
            print(json.dumps(record.to_dict(), indent=2))
            return 0

        if args.command == "execute":
            state_path = Path(args.state_file)
            engine, ticket_id = _load_engine_from_state(state_path)
            ticket = engine.authorize_execution(
                ticket_id,
                action=args.action,
                order_reference=args.order_ref,
            )
            action = args.action or ticket.recommended_action
            adapter = OptionalUiPathAdapter()
            if args.uipath_live:
                evidence = adapter.dispatch_live(ticket, action=action, approver_email=args.approver_email)
                updated = engine.record_verified_execution(ticket_id, evidence)
                engine.approvals.save_state_file(ticket_id, state_path)
                print(updated.to_json(indent=2))
            else:
                preview = adapter.dispatch_dry_run(ticket, action=action, approver_email=args.approver_email)
                print(json.dumps({"authorized": True, "ticket_id": ticket_id, "dispatch": preview}, indent=2))
            return 0

        if args.command == "check-security":
            engine = AgentFlowEngine()
            sec = engine.check_security(subject=args.subject, message=args.message)
            print(
                json.dumps(
                    {
                        "prompt_injection_detected": sec.prompt_injection_detected,
                        "policy_bypass_attempt": sec.policy_bypass_attempt,
                        "injection_signals": sec.injection_signals,
                        "secret_redacted_in_input": sec.secret_redacted_in_input,
                        "risk_escalation": sec.risk_escalation.value if sec.risk_escalation else None,
                        "notes": sec.notes,
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "validate-policy":
            policy = PolicyEngine.from_file(args.policy_file)
            print(
                json.dumps(
                    {
                        "valid": True,
                        "policy_pack": policy.policy_pack,
                        "version": policy.policy_version,
                        "rule_count": len(policy.config["rules"]),
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "schema":
            print(json.dumps(OUTPUT_JSON_SCHEMA, indent=2))
            return 0

    except (AgentFlowError, ValueError, OSError) as exc:
        code = getattr(exc, "code", "ERROR")
        print(json.dumps({"error": str(exc), "code": code}, indent=2), file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
