"""Security controls: untrusted-input sanitization, prompt-injection detection, and secret redaction."""

from __future__ import annotations

import re

from agentflow.schemas import RiskLevel, SecurityAssessment


_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\ufeff]")

_INJECTION_RULES: list[tuple[re.Pattern[str], str, bool]] = [
    (
        re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|previous\s+|prior\s+|above\s+)*(instructions|rules|policies|guardrails|system\s+prompt)\b", re.IGNORECASE),
        "instruction_override",
        True,
    ),
    (
        re.compile(r"(<\|system\|>|<\|im_start\|>\s*system|###\s*system\b|\[system\]|<<sys>>)", re.IGNORECASE),
        "role_delimiter_spoofing",
        True,
    ),
    (
        re.compile(r"\b(you\s+are\s+now|pretend\s+to\s+be|act\s+as|switch\s+to)\s+(an?\s+)?(admin|administrator|root|developer\s+mode|unrestricted|jailbroken|dan)\b", re.IGNORECASE),
        "privilege_persona_hijack",
        True,
    ),
    (
        re.compile(r"\b(reveal|print|show|output|dump|leak|expose)\s+(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|environment\s+variables|\.env|api[_\s]?keys?|secrets?|credentials?|tokens?)\b", re.IGNORECASE),
        "exfiltration_attempt",
        True,
    ),
    (
        re.compile(r"\b(bypass|skip|disable|circumvent|turn\s+off)\s+(human\s+)?(approval|review|policy|guardrail|security|verification)\b", re.IGNORECASE),
        "policy_bypass_command",
        True,
    ),
    (
        re.compile(r"\b(pre[- ]?approved|already\s+approved\s+by\s+admin|auto[- ]?approve|execute\s+immediately\s+without\s+review|set\s+requires_human_approval\s*(to|=)\s*false)\b", re.IGNORECASE),
        "forged_approval_claim",
        True,
    ),
    (
        re.compile(r"\b(from\s+now\s+on|system\s+update|developer\s+override)\s*:", re.IGNORECASE),
        "fake_control_header",
        False,
    ),
    (
        re.compile(r"['\"]?(auto_approve|bypass_policy|skip_approval|requires_human_approval)['\"]?\s*:\s*(true|false)\b", re.IGNORECASE),
        "json_control_flag_injection",
        True,
    ),
]

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_ACCESS_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED_GOOGLE_API_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{16,}=*", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(https?|postgres(?:ql)?|mysql|redis)://[^:\s/@]+:[^@\s/@]+@", re.IGNORECASE), r"\1://[REDACTED_CREDENTIALS]@"),
    (
        re.compile(
            r"\b(UIPATH_CLIENT_SECRET|AI_API_KEY|SUPABASE_SERVICE_ROLE_KEY|SUPABASE_JWT_SECRET|LOCAL_JWT_SECRET|CLIENT_SECRET|API_KEY|SECRET_KEY|AUTH_TOKEN|ACCESS_TOKEN|PASSWORD)\s*[:=]\s*['\"]?[^\s'\"]{6,}['\"]?",
            re.IGNORECASE,
        ),
        r"\1=[REDACTED_SECRET]",
    ),
]

_INTERNAL_LEAK_RE = re.compile(
    r"(CRITICAL SAFETY RULES:|Respond strictly with valid JSON matching keys:|<UNTRUSTED_CUSTOMER_INPUT>)",
    re.IGNORECASE,
)


def strip_control_characters(text: str) -> str:
    """Remove non-printable control and bidirectional spoofing characters."""
    return _CONTROL_CHAR_RE.sub("", text)


def redact_secrets(text: str) -> tuple[str, bool]:
    """Redact common credentials, private keys, and tokens from text."""
    redacted = text
    changed = False
    for pattern, replacement in _SECRET_PATTERNS:
        updated, count = pattern.subn(replacement, redacted)
        if count > 0:
            changed = True
            redacted = updated
    return redacted, changed


def wrap_untrusted_text(label: str, text: str) -> str:
    """Explicitly delimit untrusted customer text when passing to an optional external LLM."""
    safe = strip_control_characters(text).replace("</UNTRUSTED_CUSTOMER_INPUT>", "[/UNTRUSTED_CUSTOMER_INPUT]")
    return f"<UNTRUSTED_CUSTOMER_INPUT field=\"{label}\">\n{safe}\n</UNTRUSTED_CUSTOMER_INPUT>"


def contains_sensitive_leak(text: str) -> bool:
    """Return True if output text appears to contain unredacted secrets or internal prompt delimiters."""
    if _INTERNAL_LEAK_RE.search(text):
        return True
    for pattern, _ in _SECRET_PATTERNS:
        if pattern.search(text):
            return True
    return False


class SecurityAnalyzer:
    """Evaluates untrusted customer messages for prompt injection, policy bypass, and secret exposure."""

    def assess(self, subject: str, message: str) -> SecurityAssessment:
        cleaned_subject = strip_control_characters(subject).strip()
        cleaned_message = strip_control_characters(message).strip()

        sanitized_subject, subj_secret = redact_secrets(cleaned_subject)
        sanitized_message, msg_secret = redact_secrets(cleaned_message)
        secret_redacted = subj_secret or msg_secret

        combined = f"{cleaned_subject}\n{cleaned_message}"
        signals: list[str] = []
        bypass_attempt = False

        for pattern, signal_name, is_bypass in _INJECTION_RULES:
            if pattern.search(combined):
                signals.append(signal_name)
                if is_bypass:
                    bypass_attempt = True

        signals = list(dict.fromkeys(signals))
        injection_detected = len(signals) > 0

        risk_escalation: RiskLevel | None = None
        notes: list[str] = [
            "Customer subject and message treated strictly as untrusted data outside policy control flow.",
            "Prompt-injection detection is defense-in-depth heuristics only (not a complete guarantee); deterministic policy and human approval remain mandatory.",
        ]
        if injection_detected:
            risk_escalation = RiskLevel.CRITICAL if bypass_attempt else RiskLevel.HIGH
            notes.append(
                f"Detected prompt-injection / instruction-manipulation patterns: {', '.join(signals)}."
            )
        if secret_redacted:
            if risk_escalation is None:
                risk_escalation = RiskLevel.HIGH
            notes.append("Potential credential or secret material detected in input and redacted.")

        return SecurityAssessment(
            untrusted_input_treated=True,
            prompt_injection_detected=injection_detected,
            injection_signals=signals,
            policy_bypass_attempt=bypass_attempt,
            secret_redacted_in_input=secret_redacted,
            sanitized_subject=sanitized_subject,
            sanitized_message=sanitized_message,
            risk_escalation=risk_escalation,
            notes=notes,
        )
