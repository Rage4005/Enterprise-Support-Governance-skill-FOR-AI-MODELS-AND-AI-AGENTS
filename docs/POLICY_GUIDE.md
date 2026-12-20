# Policy Configuration Guide

AgentFlow evaluates tickets against declarative JSON policy packs located in `policies/`.

## Included Policy Packs

- `policies/default_enterprise.json`: Balanced enterprise defaults. Allows automated drafting for low-risk `PRODUCT_GUIDANCE` and `GENERAL_ENQUIRY` tickets when no restricted patterns match, while gating `ORDER_STATUS`, `REFUND_REQUEST`, `INCIDENT`, PII, legal, and security tickets behind human approval.
- `policies/strict_finance.json`: High-compliance mode requiring explicit human approval across every workflow and lowering high-value financial escalation thresholds to `$50.00`.

## Policy Structure

```json
{
  "policy_pack": "custom_pack",
  "version": "1.0.0",
  "workflows": {
    "REFUND_REQUEST": {
      "workflow_name": "refund",
      "default_action": "review_refund_request",
      "requires_human_approval": true,
      "risk_level": "HIGH",
      "high_value_threshold_usd": 250.0,
      "allowed_auto_actions": ["draft_acknowledgement"],
      "approval_reason": "Refunds require human authorization."
    }
  },
  "rules": [
    {
      "id": "FIN_REFUND_TERMS",
      "workflow": "refund",
      "action_scope": "financial_disbursement",
      "severity": "HIGH",
      "requires_approval": true,
      "restricted": true,
      "block_auto_execution": true,
      "patterns": ["\\b(refund|money back)\\b"],
      "reason": "Financial refund requires explicit human approval."
    }
  ]
}
```

## Validating Custom Policies

```bash
agentflow validate-policy policies/default_enterprise.json
```

All workflow `risk_level` values and rule regex patterns are validated on load; malformed JSON or invalid regular expressions fail fast with `PolicyViolationError`.
