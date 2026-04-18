"""
OutputClassifier — Validates data classification of tool outputs.

Prevents tools from returning data above their permitted
classification level (e.g., a PUBLIC-scoped search tool
should never return SECRET-classified data).

Classification detection uses keyword matching + PII detection
as a fast heuristic. For production deployments with strict
data governance, integrate with your DLP solution.
"""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

from frostpike.permissions.models import DataClassification


# ── Keyword sets per classification level ─────────────────────

_CONFIDENTIAL_KEYWORDS = [
    r"\bSSN\b", r"social.security", r"credit.card", r"\bCVV\b",
    r"card.number", r"\bIBAN\b", r"bank.account", r"routing.number",
    r"date.of.birth", r"\bDOB\b", r"passport.number", r"driver.licen[sc]e",
    r"medical.record", r"\bPHI\b",  # Protected Health Information
]

_SECRET_KEYWORDS = [
    r"api.?key", r"secret.?key", r"access.?token", r"refresh.?token",
    r"private.?key", r"-----BEGIN.*(RSA|EC|PRIVATE|CERTIFICATE)",
    r"password\s*[:=]", r"passwd\s*[:=]", r"pwd\s*[:=]",
    r"aws_secret", r"aws_access_key",
    r"Authorization:\s*Bearer",
    r"Authorization:\s*Basic",
    r"connection.?string",
]

_TOP_SECRET_KEYWORDS = [
    r"\bTOP SECRET\b", r"\bTS/SCI\b", r"\bCLASSIFIED\b",
    r"\bNOFORN\b",  # No Foreign Nationals
]

_CLASSIFICATION_RULES = [
    (DataClassification.TOP_SECRET, _TOP_SECRET_KEYWORDS),
    (DataClassification.SECRET, _SECRET_KEYWORDS),
    (DataClassification.CONFIDENTIAL, _CONFIDENTIAL_KEYWORDS),
    # INTERNAL and PUBLIC are the default — no specific keywords needed
]

# Pre-compile all patterns
_COMPILED_RULES = [
    (
        level,
        [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in patterns],
    )
    for level, patterns in _CLASSIFICATION_RULES
]


def classify_text(text: str) -> Tuple[DataClassification, Optional[str]]:
    """
    Estimate the data classification of a text string.

    Uses keyword detection as a fast heuristic.
    Returns (classification, matched_keyword).

    Examples:
        classify_text("api_key=sk-abc123")
        -> (DataClassification.SECRET, "api_key")

        classify_text("The user's SSN is 123-45-6789")
        -> (DataClassification.CONFIDENTIAL, "SSN")

        classify_text("The weather is sunny today")
        -> (DataClassification.PUBLIC, None)
    """
    text_to_check = str(text)

    for classification, patterns in _COMPILED_RULES:
        for pattern in patterns:
            match = pattern.search(text_to_check)
            if match:
                return classification, match.group(0)[:50]

    # No sensitive keywords found — treat as INTERNAL (not PUBLIC)
    # because we can't be certain without context
    return DataClassification.INTERNAL, None


class OutputClassifier:
    """
    Validates that tool outputs don't exceed the permitted
    data classification level for their PermissionScope.

    Usage:
        classifier = OutputClassifier(
            max_classification=DataClassification.INTERNAL
        )

        result = some_tool.run(args)
        is_safe, detected_class, matched = classifier.check(result)

        if not is_safe:
            raise PermissionDeniedError(
                f"Tool output contains {detected_class} data "
                f"(max allowed: INTERNAL)"
            )
    """

    def __init__(
        self,
        max_classification: DataClassification = DataClassification.INTERNAL,
    ) -> None:
        self.max_classification = max_classification

    def check(
        self,
        output: Any,
    ) -> Tuple[bool, DataClassification, Optional[str]]:
        """
        Check if output data classification is within permitted bounds.

        Returns:
            (is_safe: bool, detected_classification: DataClassification,
             matched_keyword: Optional[str])
        """
        # Convert output to string for analysis
        if isinstance(output, dict):
            text = str(output)
        elif isinstance(output, (list, tuple)):
            text = " ".join(str(item) for item in output)
        elif not isinstance(output, str):
            text = str(output)
        else:
            text = output

        detected_class, matched = classify_text(text)

        is_safe = detected_class <= self.max_classification
        return is_safe, detected_class, matched
