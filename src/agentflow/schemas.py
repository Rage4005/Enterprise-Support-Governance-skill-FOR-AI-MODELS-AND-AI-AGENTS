"""Core structured schemas, validation helpers, and JSON Schema definitions for AgentFlow."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


SCHEMA_VERSION = "1.0.0"

_EXPLICIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$")


class AgentFlowError(Exception):
    """Base error raised by AgentFlow governance and processing components."""

    def __init__(self, message: str, code: str = "AGENTFLOW_ERROR", details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.details = details or {}


class InputValidationError(AgentFlowError):
    """Raised when customer ticket input or configuration payloads are malformed."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="INPUT_VALIDATION_ERROR", details=details)


class ApprovalRequiredError(AgentFlowError):
    """Raised when execution is attempted without explicit human approval."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="APPROVAL_REQUIRED", details=details)


class PolicyViolationError(AgentFlowError):
    """Raised when an action violates configured security or business policies."""

    def __init__(self, message: str, code: str = "POLICY_VIOLATION", details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code=code, details=details)


class SchemaValidationError(AgentFlowError):
    """Raised when a structured output payload fails schema validation."""

    def __init__(self, errors: list[str]) -> None:
        super().__init__(
            f"Structured output failed schema validation: {'; '.join(errors)}",
            code="SCHEMA_VALIDATION_ERROR",
            details={"errors": errors},
        )


class TicketCategory(str, Enum):
    ORDER_STATUS = "ORDER_STATUS"
    REFUND_REQUEST = "REFUND_REQUEST"
    PRODUCT_GUIDANCE = "PRODUCT_GUIDANCE"
    INCIDENT = "INCIDENT"
    GENERAL_ENQUIRY = "GENERAL_ENQUIRY"


class TicketPriority(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    URGENT = "URGENT"


class UrgencyLevel(str, Enum):
    ROUTINE = "ROUTINE"
    ELEVATED = "ELEVATED"
    URGENT = "URGENT"
    IMMEDIATE = "IMMEDIATE"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ApprovalStatus(str, Enum):
    NOT_REQUIRED = "NOT_REQUIRED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    EDITED_AND_APPROVED = "EDITED_AND_APPROVED"
    REJECTED = "REJECTED"
    BLOCKED = "BLOCKED"


class ApprovalDecisionType(str, Enum):
    APPROVED = "APPROVED"
    EDITED_AND_APPROVED = "EDITED_AND_APPROVED"
    REJECTED = "REJECTED"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _serialize(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if hasattr(obj, "__dataclass_fields__"):
        return {k: _serialize(v) for k, v in asdict(obj).items()}
    if isinstance(obj, list):
        return [_serialize(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): _serialize(v) for k, v in obj.items()}
    return obj


@dataclass(slots=True)
class TicketInput:
    """Untrusted customer support ticket input normalized and validated at ingress."""

    subject: str
    message: str
    order_reference: str | None = None
    customer_id: str | None = None
    channel: str = "api"
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.subject, str) or not isinstance(self.message, str):
            raise InputValidationError("Both 'subject' and 'message' must be strings.")

        cleaned_subject = self.subject.strip()
        cleaned_message = self.message.strip()

        if len(cleaned_subject) < 2:
            raise InputValidationError("Subject must contain at least 2 non-whitespace characters.")
        if len(cleaned_subject) > 300:
            raise InputValidationError("Subject exceeds maximum length of 300 characters.")
        if len(cleaned_message) < 3:
            raise InputValidationError("Message must contain at least 3 non-whitespace characters.")
        if len(cleaned_message) > 10000:
            raise InputValidationError("Message exceeds maximum length of 10,000 characters.")

        self.subject = cleaned_subject
        self.message = cleaned_message

        if self.order_reference is not None:
            if not isinstance(self.order_reference, str):
                raise InputValidationError("'order_reference' must be a string or null.")
            ref = self.order_reference.strip()
            if not ref:
                self.order_reference = None
            elif not _EXPLICIT_REF_RE.match(ref):
                raise InputValidationError(
                    "Order reference must be 2-64 characters containing only letters, digits, hyphens, underscores, or periods."
                )
            else:
                self.order_reference = ref.upper()

        if self.customer_id is not None and not isinstance(self.customer_id, str):
            raise InputValidationError("'customer_id' must be a string or null.")
        if not isinstance(self.channel, str) or not self.channel.strip():
            raise InputValidationError("'channel' must be a non-empty string.")
        self.channel = self.channel.strip().lower()
        if not isinstance(self.metadata, dict):
            raise InputValidationError("'metadata' must be a JSON object.")

    @classmethod
    def from_dict(cls, raw: Any) -> "TicketInput":
        if not isinstance(raw, dict):
            raise InputValidationError("Ticket payload must be a JSON object.")
        if "subject" not in raw or "message" not in raw:
            raise InputValidationError("Ticket payload requires both 'subject' and 'message' fields.")
        return cls(
            subject=raw["subject"],
            message=raw["message"],
            order_reference=raw.get("order_reference"),
            customer_id=raw.get("customer_id"),
            channel=raw.get("channel", "api"),
            metadata=raw.get("metadata") if raw.get("metadata") is not None else {},
        )


@dataclass(slots=True)
class ExtractedEntities:
    order_references: list[str] = field(default_factory=list)
    primary_order_reference: str | None = None
    monetary_amounts: list[str] = field(default_factory=list)
    error_codes: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    customer_intent: str = "general_support"


@dataclass(slots=True)
class SecurityAssessment:
    untrusted_input_treated: bool = True
    prompt_injection_detected: bool = False
    injection_signals: list[str] = field(default_factory=list)
    policy_bypass_attempt: bool = False
    secret_redacted_in_input: bool = False
    sanitized_subject: str = ""
    sanitized_message: str = ""
    risk_escalation: RiskLevel | None = None
    notes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class PolicyMatch:
    rule_id: str
    workflow: str
    action_scope: str
    severity: str
    requires_approval: bool
    restricted: bool
    block_auto_execution: bool
    reason: str
    matched_terms: list[str] = field(default_factory=list)


@dataclass(slots=True)
class PolicyEvaluation:
    policy_pack: str
    policy_version: str
    workflow: str
    risk_level: RiskLevel
    requires_human_approval: bool
    restricted_operation_detected: bool
    policy_violations: list[str] = field(default_factory=list)
    approval_reasons: list[str] = field(default_factory=list)
    matches: list[PolicyMatch] = field(default_factory=list)
    allowed_auto_actions: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ExecutionEvidence:
    """Verified evidence returned by an external tool/automation before claiming success."""

    verified: bool
    provider: str
    execution_status: str
    job_id: str | None = None
    action: str = ""
    summary: str | None = None
    output_data: dict[str, Any] = field(default_factory=dict)
    recorded_at: str = field(default_factory=utc_now_iso)


@dataclass(slots=True)
class ApprovalRecord:
    record_id: str
    ticket_id: str
    decision: ApprovalDecisionType
    approver_id: str
    approver_role: str
    original_draft: str
    final_response: str
    reason: str
    policy_pack: str
    recommended_action: str
    decided_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(self)


@dataclass(slots=True)
class ProviderClassification:
    """Normalized intermediate output produced by a heuristic or external LLM provider."""

    category: TicketCategory
    priority: TicketPriority
    urgency: UrgencyLevel
    confidence: float
    recommended_action: str
    customer_intent: str
    suggested_response: str
    reasoning: str
    provider: str
    model: str
    llm_used: bool = False
    provider_requests_approval: bool = False
    provider_approval_reason: str | None = None


@dataclass(slots=True)
class TriageResult:
    """Predictable, schema-validated structured output returned by AgentFlowEngine."""

    ticket_id: str
    ticket_category: TicketCategory
    priority: TicketPriority
    urgency: UrgencyLevel
    risk_level: RiskLevel
    recommended_action: str
    approval_required: bool
    approval_status: ApprovalStatus
    approval_reasons: list[str]
    entities: ExtractedEntities
    policy_evaluation: PolicyEvaluation
    security_assessment: SecurityAssessment
    response_draft: str
    uncertainty_disclosed: bool
    safety_filter_applied: bool
    evidence_verified: bool
    reasoning_summary: str
    provider_metadata: dict[str, Any]
    schema_version: str = SCHEMA_VERSION
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)


OUTPUT_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "AgentFlowTriageResult",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "ticket_id",
        "ticket_category",
        "priority",
        "urgency",
        "risk_level",
        "recommended_action",
        "approval_required",
        "approval_status",
        "approval_reasons",
        "entities",
        "policy_evaluation",
        "security_assessment",
        "response_draft",
        "uncertainty_disclosed",
        "safety_filter_applied",
        "evidence_verified",
        "reasoning_summary",
        "provider_metadata",
        "created_at",
    ],
    "properties": {
        "schema_version": {"type": "string"},
        "ticket_id": {"type": "string", "minLength": 1},
        "ticket_category": {"type": "string", "enum": [e.value for e in TicketCategory]},
        "priority": {"type": "string", "enum": [e.value for e in TicketPriority]},
        "urgency": {"type": "string", "enum": [e.value for e in UrgencyLevel]},
        "risk_level": {"type": "string", "enum": [e.value for e in RiskLevel]},
        "recommended_action": {"type": "string", "minLength": 1},
        "approval_required": {"type": "boolean"},
        "approval_status": {"type": "string", "enum": [e.value for e in ApprovalStatus]},
        "approval_reasons": {"type": "array", "items": {"type": "string"}},
        "entities": {
            "type": "object",
            "required": [
                "order_references",
                "primary_order_reference",
                "monetary_amounts",
                "error_codes",
                "emails",
                "customer_intent",
            ],
            "properties": {
                "order_references": {"type": "array", "items": {"type": "string"}},
                "primary_order_reference": {"type": ["string", "null"]},
                "monetary_amounts": {"type": "array", "items": {"type": "string"}},
                "error_codes": {"type": "array", "items": {"type": "string"}},
                "emails": {"type": "array", "items": {"type": "string"}},
                "customer_intent": {"type": "string"},
            },
        },
        "policy_evaluation": {
            "type": "object",
            "required": [
                "policy_pack",
                "policy_version",
                "workflow",
                "risk_level",
                "requires_human_approval",
                "restricted_operation_detected",
                "policy_violations",
                "approval_reasons",
                "matches",
                "allowed_auto_actions",
            ],
            "properties": {
                "policy_pack": {"type": "string"},
                "policy_version": {"type": "string"},
                "workflow": {"type": "string"},
                "risk_level": {"type": "string", "enum": [e.value for e in RiskLevel]},
                "requires_human_approval": {"type": "boolean"},
                "restricted_operation_detected": {"type": "boolean"},
                "policy_violations": {"type": "array", "items": {"type": "string"}},
                "approval_reasons": {"type": "array", "items": {"type": "string"}},
                "matches": {"type": "array"},
                "allowed_auto_actions": {"type": "array", "items": {"type": "string"}},
            },
        },
        "security_assessment": {
            "type": "object",
            "required": [
                "untrusted_input_treated",
                "prompt_injection_detected",
                "injection_signals",
                "policy_bypass_attempt",
                "secret_redacted_in_input",
                "sanitized_subject",
                "sanitized_message",
                "risk_escalation",
                "notes",
            ],
            "properties": {
                "untrusted_input_treated": {"type": "boolean"},
                "prompt_injection_detected": {"type": "boolean"},
                "injection_signals": {"type": "array", "items": {"type": "string"}},
                "policy_bypass_attempt": {"type": "boolean"},
                "secret_redacted_in_input": {"type": "boolean"},
                "sanitized_subject": {"type": "string"},
                "sanitized_message": {"type": "string"},
                "risk_escalation": {"type": ["string", "null"], "enum": [*(e.value for e in RiskLevel), None]},
                "notes": {"type": "array", "items": {"type": "string"}},
            },
        },
        "response_draft": {"type": "string", "minLength": 1},
        "uncertainty_disclosed": {"type": "boolean"},
        "safety_filter_applied": {"type": "boolean"},
        "evidence_verified": {"type": "boolean"},
        "reasoning_summary": {"type": "string", "minLength": 1},
        "provider_metadata": {"type": "object"},
        "created_at": {"type": "string", "minLength": 1},
    },
}


def validate_output_schema(payload: dict[str, Any]) -> list[str]:
    """
    Validate a serialized TriageResult dict against OUTPUT_JSON_SCHEMA using stdlib checks.
    Returns an empty list when valid, or human-readable error strings otherwise.
    """
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["Root payload must be a dict/object."]

    required_top = set(OUTPUT_JSON_SCHEMA["required"])
    for key in sorted(required_top - set(payload.keys())):
        errors.append(f"Missing required field: '{key}'")
    for key in sorted(set(payload.keys()) - set(OUTPUT_JSON_SCHEMA["properties"].keys())):
        errors.append(f"Unexpected field: '{key}'")

    enum_checks: list[tuple[str, set[str]]] = [
        ("ticket_category", {e.value for e in TicketCategory}),
        ("priority", {e.value for e in TicketPriority}),
        ("urgency", {e.value for e in UrgencyLevel}),
        ("risk_level", {e.value for e in RiskLevel}),
        ("approval_status", {e.value for e in ApprovalStatus}),
    ]
    for field_name, allowed in enum_checks:
        val = payload.get(field_name)
        if val not in allowed:
            errors.append(f"Invalid value for '{field_name}': {val!r}")

    bool_fields = (
        "approval_required",
        "uncertainty_disclosed",
        "safety_filter_applied",
        "evidence_verified",
    )
    for bf in bool_fields:
        if bf in payload and not isinstance(payload[bf], bool):
            errors.append(f"Field '{bf}' must be a boolean.")

    str_fields = ("schema_version", "ticket_id", "recommended_action", "response_draft", "reasoning_summary", "created_at")
    for sf in str_fields:
        if sf in payload and (not isinstance(payload[sf], str) or not payload[sf].strip()):
            errors.append(f"Field '{sf}' must be a non-empty string.")

    for nested_name in ("entities", "policy_evaluation", "security_assessment"):
        nested = payload.get(nested_name)
        if not isinstance(nested, dict):
            errors.append(f"Field '{nested_name}' must be an object.")
            continue
        req = OUTPUT_JSON_SCHEMA["properties"][nested_name]["required"]
        for key in req:
            if key not in nested:
                errors.append(f"Missing required field '{nested_name}.{key}'.")

    if not isinstance(payload.get("approval_reasons"), list):
        errors.append("Field 'approval_reasons' must be an array.")
    if not isinstance(payload.get("provider_metadata"), dict):
        errors.append("Field 'provider_metadata' must be an object.")

    return errors
