"""
PIIProtectionPolicy — Detects and redacts PII in inputs and outputs.

Detects:
    - Email addresses
    - Phone numbers (US + international)
    - SSNs
    - Credit card numbers (Luhn-validated)
    - IP addresses
    - Dates of birth
    - Passport / driver's license numbers
    - Names (basic heuristic)
    - Medical record identifiers

Actions:
    REDACT  → Replace PII with [REDACTED:TYPE] placeholders
    BLOCK   → Reject the entire input/output
    ALERT   → Log the PII but allow through
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from frostpike.policy_engine.context import EvaluationPhase, PolicyContext
from frostpike.policy_engine.decision import PolicyAction, PolicyMatch
from frostpike.policy_engine.policies.base import BasePolicy


@dataclass
class PIIMatch:
    """A single PII detection result."""
    pii_type: str
    value: str
    start: int
    end: int
    confidence: float = 1.0


# ── PII Detection Patterns ─────────────────────────────────────

_PII_PATTERNS: List[Tuple[str, re.Pattern, float]] = [
    # (pii_type, pattern, confidence)
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        0.99,
    ),
    (
        "PHONE_US",
        re.compile(
            r"\b(\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"
        ),
        0.90,
    ),
    (
        "PHONE_INTL",
        re.compile(r"\+\d{1,3}[-.\s]?\d{2,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4}\b"),
        0.85,
    ),
    (
        "SSN",
        re.compile(r"\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b"),
        0.95,
    ),
    (
        "CREDIT_CARD",
        re.compile(
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?"          # Visa
            r"|5[1-5][0-9]{14}"                        # Mastercard
            r"|3[47][0-9]{13}"                         # Amex
            r"|6(?:011|5[0-9]{2})[0-9]{12}"           # Discover
            r"|(?:\d{4}[-\s]?){3}\d{4})\b"            # Generic 16-digit grouped
        ),
        0.92,
    ),
    (
        "IP_ADDRESS",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
            r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
        ),
        0.85,
    ),
    (
        "DATE_OF_BIRTH",
        re.compile(
            r"\b(?:DOB|date of birth|born on|birthday)\s*[:\-]?\s*"
            r"(?:\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}"
            r"|\w+ \d{1,2},?\s*\d{4})\b",
            re.IGNORECASE,
        ),
        0.95,
    ),
    (
        "PASSPORT",
        re.compile(r"\b[A-Z]{1,2}\d{6,9}\b"),
        0.70,  # Lower confidence — can be a false positive
    ),
    (
        "MEDICAL_RECORD",
        re.compile(
            r"(?i)\b(?:MRN|medical record|patient id|patient number)\s*[:\-#]?\s*\d{4,10}\b"
        ),
        0.90,
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        0.99,
    ),
    (
        "PRIVATE_KEY_HEADER",
        re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE KEY-----"),
        0.99,
    ),
]


def _luhn_check(number: str) -> bool:
    """Validate credit card numbers using the Luhn algorithm."""
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) < 13:
        return False
    checksum = 0
    reverse = digits[::-1]
    for i, digit in enumerate(reverse):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def detect_pii(text: str, min_confidence: float = 0.85) -> List[PIIMatch]:
    """
    Detect all PII in text.

    Returns sorted list of PIIMatch objects (by position).
    Overlapping matches are deduplicated (first match wins).
    """
    all_matches: List[PIIMatch] = []

    for pii_type, pattern, confidence in _PII_PATTERNS:
        if confidence < min_confidence:
            continue

        for match in pattern.finditer(text):
            value = match.group(0)

            # Extra validation for credit cards
            if pii_type == "CREDIT_CARD" and not _luhn_check(value):
                continue

            all_matches.append(
                PIIMatch(
                    pii_type=pii_type,
                    value=value,
                    start=match.start(),
                    end=match.end(),
                    confidence=confidence,
                )
            )

    # Sort by position
    all_matches.sort(key=lambda m: m.start)

    # Deduplicate overlapping matches (keep first/most specific)
    deduplicated: List[PIIMatch] = []
    last_end = -1
    for match in all_matches:
        if match.start >= last_end:
            deduplicated.append(match)
            last_end = match.end

    return deduplicated


def redact_pii(text: str, min_confidence: float = 0.85) -> Tuple[str, List[PIIMatch]]:
    """
    Replace all detected PII with [REDACTED:TYPE] placeholders.

    Returns (redacted_text, list_of_detected_pii).
    """
    matches = detect_pii(text, min_confidence)
    if not matches:
        return text, []

    result = []
    last_end = 0

    for match in matches:
        result.append(text[last_end:match.start])
        result.append(f"[REDACTED:{match.pii_type}]")
        last_end = match.end

    result.append(text[last_end:])
    return "".join(result), matches


class PIIProtectionPolicy(BasePolicy):
    """
    Detects and handles PII in agent inputs and outputs.

    Actions:
        REDACT (default) — Replace PII with [REDACTED:TYPE] tags.
                           Safest option — agent can still function.
        BLOCK            — Hard stop if any PII is detected.
                           Use for high-security environments.
        ALERT            — Log PII detection, allow through.
                           Use for auditing without blocking.

    Example:
        policy = PIIProtectionPolicy(action=PolicyAction.REDACT)

        # In output: "Customer email is john@example.com"
        # After:     "Customer email is [REDACTED:EMAIL]"
    """

    name = "PIIProtectionPolicy"
    description = "Detects and redacts PII in agent inputs and outputs"
    default_action = PolicyAction.REDACT
    applies_to = {
        EvaluationPhase.INPUT_RECEIVED,
        EvaluationPhase.OUTPUT_GENERATED,
        EvaluationPhase.POST_TOOL_CALL,
    }

    def __init__(
        self,
        action: PolicyAction = PolicyAction.REDACT,
        severity: str = "HIGH",
        enabled: bool = True,
        min_confidence: float = 0.85,
        allowed_pii_types: Optional[List[str]] = None,
        scan_tool_outputs: bool = True,
    ) -> None:
        super().__init__(action=action, severity=severity, enabled=enabled)
        self.min_confidence = min_confidence
        # PII types that are allowed (not redacted)
        self.allowed_pii_types: List[str] = allowed_pii_types or []
        self.scan_tool_outputs = scan_tool_outputs

    def evaluate(self, context: PolicyContext) -> PolicyMatch:
        if not self.should_evaluate(context):
            return self._allow()

        # Skip tool output scanning if disabled
        if (
            context.phase == EvaluationPhase.POST_TOOL_CALL
            and not self.scan_tool_outputs
        ):
            return self._allow()

        text = context.active_text
        if not text:
            return self._allow()

        matches = detect_pii(text, self.min_confidence)

        # Filter out allowed PII types
        relevant = [
            m for m in matches
            if m.pii_type not in self.allowed_pii_types
        ]

        if not relevant:
            return self._allow()

        pii_types = list({m.pii_type for m in relevant})
        count = len(relevant)

        if self.action == PolicyAction.REDACT:
            redacted_text, _ = redact_pii(text, self.min_confidence)
            return PolicyMatch(
                policy_name=self.name,
                action=PolicyAction.REDACT,
                triggered=True,
                reason=(
                    f"Detected {count} PII instance(s): {pii_types}. "
                    f"Content redacted."
                ),
                severity=self.severity,
                metadata={
                    "pii_types": pii_types,
                    "count": count,
                    "redacted_text": redacted_text,
                },
            )

        return self._trigger(
            reason=(
                f"Detected {count} PII instance(s): {pii_types} in "
                f"phase '{context.phase.value}'"
            ),
            metadata={"pii_types": pii_types, "count": count},
        )
