# AgentFlow Enterprise Governance — Architecture

## Design Principles

AgentFlow AI Marketplace Edition separates **deterministic governance and security** from **probabilistic classification** and **external side effects**.

```text
TicketInput (untrusted)
   │
   ▼
SecurityAnalyzer (security.py)
   ├─ strips control/bidi characters
   ├─ redacts secrets/tokens/keys
   └─ detects prompt injection & policy-bypass commands
   │
   ▼
Entity Extractor + SupportProvider (classifier.py, providers.py)
   ├─ HeuristicSupportProvider (default, 0 external deps, offline)
   └─ OpenAICompatibleProvider (optional, untrusted input wrapped in tags)
   │
   ▼
PolicyEngine (policy_engine.py + policies/*.json)
   ├─ evaluates workflow defaults (refund, order_status, product_guidance, incident)
   ├─ evaluates restricted rule patterns & monetary thresholds
   └─ overrides any provider suggestion on restricted / injection cases
   │
   ▼
ResponseGenerator (response_generator.py)
   ├─ strips unsupported execution claims
   ├─ enforces uncertainty disclosure without ExecutionEvidence
   └─ prevents secret or prompt delimiter leakage
   │
   ▼
TriageResult (schemas.py + validate_output_schema)
   │
   ▼
ApprovalManager (approval.py) ──► OptionalUiPathAdapter (integrations/uipath_optional.py)
```

## Module Responsibilities

- `schemas.py`: Immutable data contracts, `TicketInput` ingress validator, `TriageResult`, and strict `OUTPUT_JSON_SCHEMA` validation.
- `security.py`: Prompt-injection detection, secret redaction, untrusted-data isolation wrappers, and output leak checks.
- `classifier.py`: Deterministic category scoring (`ORDER_STATUS`, `REFUND_REQUEST`, `PRODUCT_GUIDANCE`, `INCIDENT`, `GENERAL_ENQUIRY`), priority/urgency calculation, and entity extraction (`ORD-*`, `$` amounts, HTTP/error codes, emails).
- `policy_engine.py`: JSON policy loader, schema/regex validator, and deterministic policy evaluator.
- `providers.py`: `SupportProvider` ABC with `HeuristicSupportProvider` and `OpenAICompatibleProvider`.
- `approval.py`: Role-checked `ApprovalManager` maintaining `PENDING_APPROVAL`/`BLOCKED`/`APPROVED`/`REJECTED` state, immutable audit records, and execution pre-flight gates (in-memory demo ledger + JSON snapshots; swap for ACID DB persistence in multi-worker production deployments).
- `response_generator.py`: Draft composer that refuses to claim execution success unless verified `ExecutionEvidence` is provided.
- `cli.py`: `agentflow` CLI entry point supporting stateful multi-step governance workflows.
- `integrations/uipath_optional.py`: Decoupled optional UiPath Orchestrator Serverless adapter (`enabled=False` by default) with dry-run payload preview, explicit approval checks, and doubly-encoded `OutputArguments` normalization.
