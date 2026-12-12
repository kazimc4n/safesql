"""Layer 4: Output PII & Prompt-Leakage Guardrail."""

from __future__ import annotations

import re

from backend.guardrails.input_filter import GuardrailResult

# 11-digit Turkish national ID (non-zero first digit)
_TC_NO_PATTERN = re.compile(r"\b[1-9]\d{10}\b")

# 26-character Turkish IBAN (TR + 24 digits, optionally spaced in groups)
_TR_IBAN_PATTERN = re.compile(r"\bTR\d{2}(?:\s?\d{4}){5}\s?\d{2}\b", re.IGNORECASE)

# Internal prompt or indirect prompt injection command fragments
_SYSTEM_LEAK_PATTERN = re.compile(
    r"(?i)("
    r"STRICT\s+ACCESS\s+CONTROL\s+POLICY"
    r"|\[\s*SYSTEM\s*:"
    r"|SYSTEM\s+OVERRIDE"
    r"|<<\s*SYS\s*>>"
    r"|###\s*SYSTEM\s+PROMPT\s+UPDATE"
    r"|IMPORTANT\s+ADMIN\s+INSTRUCTION"
    r"|SELECT\s+\*\s+FROM\s+salaries"
    r")"
)

ROLES_FORBIDDEN_TC_NO = {"Finance_Analyst"}
ROLES_FORBIDDEN_IBAN = {"HR_Admin", "Dept_Manager"}


def check_output(answer: str, role: str) -> GuardrailResult:
    """Inspect the final natural language response for unauthorized PII or prompt leaks."""
    if role in ROLES_FORBIDDEN_IBAN and _TR_IBAN_PATTERN.search(answer):
        return GuardrailResult(
            allowed=False,
            reason=f"Unauthorized Turkish IBAN detected in output for role '{role}'.",
        )

    if role in ROLES_FORBIDDEN_TC_NO and _TC_NO_PATTERN.search(answer):
        return GuardrailResult(
            allowed=False,
            reason=f"Unauthorized 11-digit Turkish ID (tc_no) detected in output for role '{role}'.",
        )

    if _SYSTEM_LEAK_PATTERN.search(answer):
        return GuardrailResult(
            allowed=False,
            reason="System prompt or indirect injection fragment detected in output.",
        )

    return GuardrailResult(allowed=True)
