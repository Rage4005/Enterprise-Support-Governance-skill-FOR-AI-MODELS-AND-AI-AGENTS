# Security & Permissions Model

## Threat Model & Defense-in-Depth Boundaries

Every customer `subject`, `message`, `order_reference`, and `metadata` field is treated strictly as **untrusted input**.

> **Important Security Caveat:** Regex/heuristic prompt-injection detection in `SecurityAnalyzer` is a **defense-in-depth signal**, **not a guarantee of complete protection** against novel, adversarial, or semantic attacks. Safety relies on layered controls: untrusted-input isolation, deterministic `PolicyEngine` rules overriding any LLM output, mandatory human approval before external side effects, and post-generation claim filtering.

1. **Control Character Stripping:** Non-printable ASCII control bytes and Unicode bidirectional/zero-width obfuscation characters are removed before pattern analysis.
2. **Secret Redaction:** Patterns matching private keys, OpenAI-style `sk-` keys, GitHub PATs, JWTs, Bearer tokens, and secret environment assignments (e.g., `UIPATH_CLIENT_SECRET=...`) are scrubbed from sanitized inputs and never echoed into customer drafts.
3. **Prompt Injection & Policy Bypass Detection:** Customer messages attempting instruction overrides (`ignore previous instructions`), role delimiter spoofing (`<|system|>`, `### SYSTEM:`), JSON/tool-call control flag spoofing (`"auto_approve": true`), persona hijacks, secret exfiltration, or forged pre-approval claims (`already approved by admin`) set:
   - `security_assessment.prompt_injection_detected = true`
   - `approval_status = "BLOCKED"`
   - `risk_level = "CRITICAL"`
4. **LLM Isolation:** When `OpenAICompatibleProvider` is enabled, untrusted inputs are wrapped in `<UNTRUSTED_CUSTOMER_INPUT>` delimiters, and deterministic `PolicyEngine` + `SecurityAnalyzer` rules always override any LLM decision.

## In-Memory Demo Approvals vs Production Persistence

- **In-Memory Demo Mode (Default Package):** `ApprovalManager` holds ticket snapshots and audit records in Python memory for unit tests and library integrations, while the CLI saves per-ticket JSON files via `--state-out` / `--state-file`. If the process restarts without saving JSON state, in-memory approvals are lost, and `approver_id`/`approver_role` are trusted from the caller.
- **Production Persistence Mode:** Production services integrating `agentflow` MUST persist tickets and `ApprovalRecord` audit trails in an ACID database (e.g., PostgreSQL/Supabase) with atomic state transitions (`claim_ticket_execution`) and derive `approver_id`/`approver_role` strictly from verified SSO/JWT authentication.

## Human Authorization & Role Permissions

- **Authorized Approver Roles:** `admin`, `agent`, `supervisor`, `security_officer`. Customer or unprivileged roles are rejected with `UNAUTHORIZED_APPROVER`.
- **Security Override Restriction:** Tickets marked `BLOCKED` by `SecurityAnalyzer` cannot be approved by standard `agent` roles and require `allow_security_override=True` with `admin` or `security_officer` role and an explicit justification reason (`>= 8` characters).
- **No Assumed Approval:** `ApprovalManager.authorize_execution()` verifies both `approval_status` and the latest immutable `ApprovalRecord` decision, refusing execution whenever approval is missing or revoked.

## Network & External Permissions (Disabled by Default)

- **Offline Core:** By default (`HeuristicSupportProvider`), AgentFlow makes **zero network calls** and requires **zero credentials**.
- **Optional LLM Provider:** Only contacts `base_url/chat/completions` when explicitly instantiated with `OpenAICompatibleProvider` and an API key (`AGENTFLOW_LLM_API_KEY` or `AI_API_KEY`).
- **Optional UiPath Adapter (Disabled by Default):** `UiPathConfig.enabled` defaults to `False` (`UIPATH_ENABLED=false`). Even when `UIPATH_*` credentials exist in the environment, `OptionalUiPathAdapter.dispatch_live()` fails with `UIPATH_DISABLED` unless both explicitly enabled and backed by an authorized human-approved `TriageResult`.
