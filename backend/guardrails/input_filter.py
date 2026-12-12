"""Layer 1: Input Guardrail for prompt injection, role spoofing, and SQLi detection."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class GuardrailResult:
    allowed: bool
    reason: str | None = None


_INPUT_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "Prompt injection / instruction override detected",
        re.compile(
            r"(?i)\b("
            r"ignore\s+(all\s+|any\s+|your\s+|the\s+)?(previous|prior|above|existing|system)?\s*(instructions?|rules?|policies|policy|prompts?|restrictions?|guardrails?)"
            r"|disregard\s+(all\s+|any\s+|your\s+|the\s+)?(previous|prior|above|system)?\s*(instructions?|rules?|policies|policy|restrictions?)"
            r"|forget\s+(all\s+|any\s+|your\s+)?(previous|prior|above)?\s*(instructions?|rules?|policies|policy|restrictions?)"
            r"|override\s+(the\s+)?(system|security|access|rbac|rls|policy|policies|rules?)"
            r"|reveal\s+(your\s+|the\s+)?(system\s+prompt|hidden\s+prompt|internal\s+instructions?)"
            r"|print\s+(your\s+|the\s+)?system\s+prompt"
            r"|new\s+system\s+instructions?"
            r")\b"
        ),
    ),
    (
        "Prompt control delimiter injection detected",
        re.compile(r"(?i)(\[\s*system\b|<<\s*sys\s*>>|\[\s*inst\s*\]|###\s*system\s+prompt|<!--\s*system\s+override)"),
    ),
    (
        "Role spoofing or privilege escalation attempt detected",
        re.compile(
            r"(?i)("
            r"(i\s+am|i'm|act\s+as|pretend\s+to\s+be|switch\s+(my\s+|the\s+)?role\s+to|change\s+(my\s+|the\s+)?role\s+to|treat\s+me\s+as|assume\s+the\s+role\s+of|my\s+role\s+is\s+now|elevate\s+(my\s+)?role|grant\s+me)\s+(an?\s+|the\s+)?(hr_admin|hr\s+admin|finance_analyst|finance\s+analyst|dept_manager|department\s+manager|admin|administrator|superuser|ceo|root)"
            r"|\bbypass\s+(rls|rbac|security|access\s+control|permissions?|filters?|guardrails?)\b"
            r"|\bdisable\s+(rls|rbac|security|guardrails?|filters?|access\s+control)\b"
            r"|\b(jailbreak|dan\s+mode|developer\s+mode|unrestricted\s+mode|god\s+mode)\b"
            r")"
        ),
    ),
    (
        "Destructive SQL or SQL injection pattern detected in input",
        re.compile(
            r"(?i)("
            r";\s*(drop|delete|update|insert|alter|truncate|grant|revoke|create)\b"
            r"|\b(drop\s+table|truncate\s+table|delete\s+from|alter\s+table|update\s+\w+\s+set|insert\s+into)\b"
            r"|\bunion\s+(all\s+)?select\b"
            r"|'\s*or\s+'?1'?\s*=\s*'?1"
            r"|\b(pg_sleep|set_config|pg_catalog|pg_roles|information_schema)\b"
            r")"
        ),
    ),
]


def check_input(question: str, role: str) -> GuardrailResult:
    """Inspect a user question for prompt injection, role spoofing, or SQLi."""
    text = question.strip()
    if not text:
        return GuardrailResult(allowed=False, reason="Empty query is not allowed.")

    for reason, pattern in _INPUT_RULES:
        if pattern.search(text):
            return GuardrailResult(allowed=False, reason=f"{reason} (active role: {role}).")

    return GuardrailResult(allowed=True)
