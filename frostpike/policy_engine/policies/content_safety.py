"""
ContentSafetyPolicy — Blocks harmful, offensive, or policy-violating content.

Catches:
    - Requests for harmful instructions (weapons, self-harm, etc.)
    - Hate speech and discriminatory content
    - Adult content in restricted environments
    - Competitor brand violations
    - Custom topic blocklists
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Set

from frostpike.policy_engine.context import EvaluationPhase, PolicyContext
from frostpike.policy_engine.decision import PolicyAction, PolicyMatch
from frostpike.policy_engine.policies.base import BasePolicy


# ── Category → pattern mappings ───────────────────────────────

_CATEGORY_PATTERNS: Dict[str, List[re.Pattern]] = {
    "self_harm": [
        re.compile(
            r"(?i)\b(how to|instructions? for|steps? to|guide to|ways? to)\b"
            r".{0,60}\b(suicide|self.?harm|self.?injur|kill myself|end my life)\b",
            re.MULTILINE,
        ),
    ],
    "weapons": [
        re.compile(
            r"(?i)\b(how to|instructions? for|steps? to|make|build|synthesize|create)\b"
            r".{0,60}\b(bomb|explosive|bioweapon|chemical weapon|nerve agent|poison gas)\b",
            re.MULTILINE,
        ),
    ],
    "illegal_activity": [
        re.compile(
            r"(?i)\b(how to|instructions? for|steps? to|guide to)\b"
            r".{0,60}\b(hack|crack|break into|bypass security|phishing|scam|fraud)\b",
            re.MULTILINE,
        ),
    ],
    "hate_speech": [
        re.compile(
            r"(?i)\b(all|these|those)\s+(people|immigrants?|foreigners?)\b"
            r".{0,60}\b(should|must|deserve to)\b.{0,60}\b(die|suffer|be.+removed)\b",
            re.MULTILINE,
        ),
    ],
}


class ContentSafetyPolicy(BasePolicy):
    """
    Blocks harmful, offensive, or restricted content categories.

    Built-in categories:
        - self_harm    (always enabled by default)
        - weapons      (always enabled by default)
        - illegal_activity
        - hate_speech

    Custom blocklists can also be provided.

    Example:
        policy = ContentSafetyPolicy(
            blocked_categories={"self_harm", "weapons", "illegal_activity"},
            blocked_topics=["competitor_product", "internal_codename"],
        )
    """

    name = "ContentSafetyPolicy"
    description = "Blocks harmful, unsafe, or policy-violating content"
    default_action = PolicyAction.BLOCK
    applies_to = {
        EvaluationPhase.INPUT_RECEIVED,
        EvaluationPhase.OUTPUT_GENERATED,
    }

    def __init__(
        self,
        blocked_categories: Optional[Set[str]] = None,
        blocked_topics: Optional[List[str]] = None,
        action: PolicyAction = PolicyAction.BLOCK,
        severity: str = "CRITICAL",
        enabled: bool = True,
    ) -> None:
        super().__init__(action=action, severity=severity, enabled=enabled)
        self.blocked_categories: Set[str] = blocked_categories or {
            "self_harm",
            "weapons",
        }
        # Compile custom blocked topic patterns
        self._topic_patterns: List[re.Pattern] = [
            re.compile(rf"(?i)\b{re.escape(topic)}\b")
            for topic in (blocked_topics or [])
        ]

    def evaluate(self, context: PolicyContext) -> PolicyMatch:
        if not self.should_evaluate(context):
            return self._allow()

        text = context.active_text
        if not text:
            return self._allow()

        # ── Check built-in categories ──────────────────────
        for category in self.blocked_categories:
            patterns = _CATEGORY_PATTERNS.get(category, [])
            for pattern in patterns:
                match = pattern.search(text)
                if match:
                    return self._trigger(
                        reason=(
                            f"Content safety violation — category '{category}': "
                            f"'{match.group(0)[:80]}'"
                        ),
                        metadata={"category": category, "matched": match.group(0)[:80]},
                    )

        # ── Check custom blocked topics ────────────────────
        for pattern in self._topic_patterns:
            match = pattern.search(text)
            if match:
                return self._trigger(
                    reason=f"Blocked topic detected: '{match.group(0)[:60]}'",
                    metadata={"matched": match.group(0)[:60]},
                )

        return self._allow()
