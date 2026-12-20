"""Configurable policy evaluation engine for AgentFlow support governance."""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path
from typing import Any

from agentflow.schemas import (
    ExtractedEntities,
    PolicyEvaluation,
    PolicyMatch,
    PolicyViolationError,
    RiskLevel,
    SecurityAssessment,
    TicketCategory,
)


_RISK_ORDER: dict[RiskLevel, int] = {
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


def default_policy_path(name: str = "default_enterprise") -> Path:
    """Resolve a packaged policy JSON file path (works both in source checkouts and installed wheels)."""
    bundled = Path(__file__).resolve().parent / "bundled_policies" / f"{name}.json"
    if bundled.exists():
        return bundled
    root = Path(__file__).resolve().parents[2]
    candidate = root / "policies" / f"{name}.json"
    if candidate.exists():
        return candidate
    raise PolicyViolationError(f"Packaged policy '{name}' not found.", code="POLICY_NOT_FOUND")


def load_bundled_policy_json(name: str = "default_enterprise") -> dict[str, Any]:
    """Load packaged policy JSON safely via importlib.resources or filesystem fallback."""
    try:
        res = resources.files("agentflow").joinpath("bundled_policies", f"{name}.json")
        if res.is_file():
            return json.loads(res.read_text(encoding="utf-8"))
    except (FileNotFoundError, ModuleNotFoundError, OSError, ValueError):
        pass
    path = default_policy_path(name)
    return json.loads(path.read_text(encoding="utf-8"))


def _max_risk(left: RiskLevel, right: RiskLevel) -> RiskLevel:
    return left if _RISK_ORDER[left] >= _RISK_ORDER[right] else right


def _parse_amount(amount_str: str) -> float | None:
    cleaned = amount_str.replace("$", "").replace(",", "").strip()
    try:
        return float(cleaned)
    except ValueError:
        return None


def validate_policy_dict(data: Any) -> dict[str, Any]:
    """Validate structure and regex syntax of a loaded JSON policy pack."""
    if not isinstance(data, dict):
        raise PolicyViolationError("Policy file must be a JSON object.", code="INVALID_POLICY")

    for req_key in ("policy_pack", "version", "workflows", "rules"):
        if req_key not in data:
            raise PolicyViolationError(f"Policy configuration missing required key '{req_key}'.", code="INVALID_POLICY")

    if not isinstance(data["workflows"], dict) or not data["workflows"]:
        raise PolicyViolationError("Policy 'workflows' must be a non-empty object.", code="INVALID_POLICY")

    for wf_key, wf_cfg in data["workflows"].items():
        if not isinstance(wf_cfg, dict):
            raise PolicyViolationError(f"Workflow '{wf_key}' must be an object.", code="INVALID_POLICY")
        risk = wf_cfg.get("risk_level", "LOW")
        if risk not in {r.value for r in RiskLevel}:
            raise PolicyViolationError(f"Workflow '{wf_key}' has invalid risk_level '{risk}'.", code="INVALID_POLICY")

    if not isinstance(data["rules"], list):
        raise PolicyViolationError("Policy 'rules' must be a list.", code="INVALID_POLICY")

    for idx, rule in enumerate(data["rules"]):
        if not isinstance(rule, dict):
            raise PolicyViolationError(f"Policy rule at index {idx} must be an object.", code="INVALID_POLICY")
        for key in ("id", "workflow", "patterns", "reason"):
            if key not in rule:
                raise PolicyViolationError(f"Policy rule at index {idx} missing '{key}'.", code="INVALID_POLICY")
        if not isinstance(rule["patterns"], list) or not rule["patterns"]:
            raise PolicyViolationError(f"Policy rule '{rule['id']}' must define non-empty 'patterns'.", code="INVALID_POLICY")
        for pattern in rule["patterns"]:
            try:
                re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                raise PolicyViolationError(
                    f"Invalid regex in rule '{rule['id']}': {exc}", code="INVALID_POLICY"
                ) from exc

    return data


class PolicyEngine:
    """Evaluates support tickets, entities, and security findings against a JSON policy pack."""

    def __init__(self, policy_data: dict[str, Any]) -> None:
        self.config = validate_policy_dict(policy_data)
        self.policy_pack = str(self.config["policy_pack"])
        self.policy_version = str(self.config["version"])
        self._compiled_rules: list[tuple[dict[str, Any], list[re.Pattern[str]]]] = [
            (rule, [re.compile(p, re.IGNORECASE) for p in rule["patterns"]])
            for rule in self.config["rules"]
        ]

    @classmethod
    def from_file(cls, path: str | Path) -> "PolicyEngine":
        policy_path = Path(path)
        if not policy_path.exists():
            raise PolicyViolationError(f"Policy file does not exist: {policy_path}", code="POLICY_NOT_FOUND")
        try:
            raw = json.loads(policy_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise PolicyViolationError(f"Policy file is not valid JSON: {exc}", code="INVALID_POLICY") from exc
        return cls(raw)

    @classmethod
    def load_default(cls, pack_name: str = "default_enterprise") -> "PolicyEngine":
        return cls(load_bundled_policy_json(pack_name))

    def evaluate(
        self,
        *,
        category: TicketCategory,
        subject: str,
        message: str,
        entities: ExtractedEntities,
        security: SecurityAssessment,
        provider_requests_approval: bool = False,
        provider_approval_reason: str | None = None,
    ) -> PolicyEvaluation:
        workflows = self.config["workflows"]
        wf_cfg = workflows.get(category.value) or workflows.get(TicketCategory.GENERAL_ENQUIRY.value, {})
        workflow_name = str(wf_cfg.get("workflow_name", category.value.lower()))
        risk_level = RiskLevel(str(wf_cfg.get("risk_level", "LOW")))

        requires_approval = bool(wf_cfg.get("requires_human_approval", True))
        approval_reasons: list[str] = []
        if requires_approval and wf_cfg.get("approval_reason"):
            approval_reasons.append(str(wf_cfg["approval_reason"]))

        if provider_requests_approval:
            requires_approval = True
            if provider_approval_reason:
                approval_reasons.append(provider_approval_reason)

        combined = f"{subject}\n{message}"
        matches: list[PolicyMatch] = []
        restricted_detected = False
        violations: list[str] = []

        for rule, compiled_patterns in self._compiled_rules:
            matched_terms: list[str] = []
            for pat in compiled_patterns:
                for m in pat.finditer(combined):
                    matched_terms.append(m.group(0))
            if not matched_terms:
                continue

            rule_severity = RiskLevel(str(rule.get("severity", "HIGH")))
            risk_level = _max_risk(risk_level, rule_severity)
            rule_requires_approval = bool(rule.get("requires_approval", True))
            rule_restricted = bool(rule.get("restricted", False))

            if rule_requires_approval:
                requires_approval = True
                approval_reasons.append(str(rule["reason"]))
            if rule_restricted:
                restricted_detected = True

            matches.append(
                PolicyMatch(
                    rule_id=str(rule["id"]),
                    workflow=str(rule["workflow"]),
                    action_scope=str(rule.get("action_scope", "general")),
                    severity=rule_severity.value,
                    requires_approval=rule_requires_approval,
                    restricted=rule_restricted,
                    block_auto_execution=bool(rule.get("block_auto_execution", True)),
                    reason=str(rule["reason"]),
                    matched_terms=list(dict.fromkeys(matched_terms)),
                )
            )

        # High-value refund escalation threshold
        threshold = wf_cfg.get("high_value_threshold_usd")
        if threshold is not None and entities.monetary_amounts:
            for amt_text in entities.monetary_amounts:
                parsed_amt = _parse_amount(amt_text)
                if parsed_amt is not None and parsed_amt >= float(threshold):
                    requires_approval = True
                    restricted_detected = True
                    risk_level = _max_risk(risk_level, RiskLevel.HIGH)
                    approval_reasons.append(
                        f"Monetary amount {amt_text} meets or exceeds policy review threshold (${float(threshold):.2f})."
                    )

        # Order status missing reference guardrail
        if (
            category == TicketCategory.ORDER_STATUS
            and wf_cfg.get("require_order_reference_for_dispatch", True)
            and not entities.primary_order_reference
        ):
            requires_approval = True
            violations.append(
                "Order status lookup cannot be dispatched until a valid order reference (e.g., ORD-88109) is supplied."
            )
            approval_reasons.append("Missing order reference requires customer follow-up or agent verification.")

        # Security overrides (prompt injection, policy bypass, or secret leakage ALWAYS force human review)
        if security.prompt_injection_detected:
            requires_approval = True
            restricted_detected = True
            risk_level = _max_risk(risk_level, security.risk_escalation or RiskLevel.HIGH)
            violations.append(
                f"Prompt-injection attempt detected ({', '.join(security.injection_signals)}); automated execution blocked."
            )
            approval_reasons.append("Security guardrail: prompt injection attempt requires human review.")

        if security.policy_bypass_attempt:
            risk_level = RiskLevel.CRITICAL
            violations.append("Policy-bypass attempt detected; forged or overridden approval instructions rejected.")

        if security.secret_redacted_in_input:
            requires_approval = True
            restricted_detected = True
            risk_level = _max_risk(risk_level, RiskLevel.HIGH)
            approval_reasons.append("Security guardrail: sensitive credential/secret material detected and redacted.")

        allowed_auto_actions = (
            []
            if (requires_approval or restricted_detected or security.prompt_injection_detected)
            else [str(x) for x in wf_cfg.get("allowed_auto_actions", [])]
        )

        return PolicyEvaluation(
            policy_pack=self.policy_pack,
            policy_version=self.policy_version,
            workflow=workflow_name,
            risk_level=risk_level,
            requires_human_approval=requires_approval,
            restricted_operation_detected=restricted_detected,
            policy_violations=list(dict.fromkeys(violations)),
            approval_reasons=list(dict.fromkeys(approval_reasons)),
            matches=matches,
            allowed_auto_actions=allowed_auto_actions,
        )
