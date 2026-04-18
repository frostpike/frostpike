"""
Policy presets — pre-configured bundles for common deployments.

DefaultSecurityPolicy    → Balanced. Good starting point.
ProductionSecurityPolicy → Stricter. Recommended for prod.
StrictSecurityPolicy     → Maximum security. Minimal agent autonomy.
"""

from __future__ import annotations

from typing import List

from frostpike.permissions.models import RateLimit
from frostpike.policy_engine.policies.base import BasePolicy
from frostpike.policy_engine.policies.content_safety import ContentSafetyPolicy
from frostpike.policy_engine.policies.exfiltration import NoExfiltrationPolicy
from frostpike.policy_engine.policies.human_approval import HumanApprovalPolicy
from frostpike.policy_engine.policies.pii import PIIProtectionPolicy
from frostpike.policy_engine.policies.rate_limit import RateLimitPolicy
from frostpike.policy_engine.policies.tool_usage import ToolUsagePolicy
from frostpike.policy_engine.decision import PolicyAction


def DefaultSecurityPolicy() -> List[BasePolicy]:
    """
    Balanced policy set for most deployments.

    Includes:
        - PII redaction on inputs and outputs
        - Basic exfiltration detection
        - Content safety for most harmful categories
        - Rate limiting: 1000 calls/hour per session
        - Tool loop detection: max 10 calls per tool
    """
    return [
        PIIProtectionPolicy(
            action=PolicyAction.REDACT,
            severity="HIGH",
        ),
        NoExfiltrationPolicy(
            severity="CRITICAL",
        ),
        ContentSafetyPolicy(
            blocked_categories={"self_harm", "weapons"},
            severity="CRITICAL",
        ),
        RateLimitPolicy(
            rate_limit=RateLimit(calls=1000, period="1h"),
            granularity="session",
            severity="MEDIUM",
        ),
        ToolUsagePolicy(
            max_calls_per_tool=10,
            severity="HIGH",
        ),
    ]


def ProductionSecurityPolicy(
    allowed_domains: set = None,
) -> List[BasePolicy]:
    """
    Stricter policy set recommended for production deployments.

    Includes everything in Default, plus:
        - Exfiltration allowlist enforcement
        - Human approval for destructive operations
        - Content safety expanded to illegal_activity + hate_speech
        - Stricter rate limit: 200 calls/hour per user
        - Tool loop limit: max 5 per tool
    """
    return [
        PIIProtectionPolicy(
            action=PolicyAction.REDACT,
            severity="HIGH",
            scan_tool_outputs=True,
        ),
        NoExfiltrationPolicy(
            allowed_domains=allowed_domains or set(),
            severity="CRITICAL",
        ),
        ContentSafetyPolicy(
            blocked_categories={
                "self_harm", "weapons",
                "illegal_activity", "hate_speech",
            },
            severity="CRITICAL",
        ),
        HumanApprovalPolicy(
            severity="HIGH",
        ),
        RateLimitPolicy(
            rate_limit=RateLimit(calls=200, period="1h"),
            granularity="user",
            severity="HIGH",
        ),
        ToolUsagePolicy(
            max_calls_per_tool=5,
            denied_tools={"shelltool", "pythonrepltool", "terminaltool"},
            severity="HIGH",
        ),
    ]


def StrictSecurityPolicy(
    allowed_tools: set = None,
    allowed_domains: set = None,
) -> List[BasePolicy]:
    """
    Maximum security. Minimal agent autonomy.

    Includes everything in Production, plus:
        - Tool allowlist enforcement (deny-all-except)
        - PII BLOCK (not just redact) on outputs
        - Rate limit: 50 calls/hour per user
        - Human approval always required for tool calls
    """
    return [
        PIIProtectionPolicy(
            action=PolicyAction.BLOCK,  # Hard block, not just redact
            severity="CRITICAL",
            scan_tool_outputs=True,
        ),
        NoExfiltrationPolicy(
            allowed_domains=allowed_domains or set(),
            severity="CRITICAL",
        ),
        ContentSafetyPolicy(
            blocked_categories={
                "self_harm", "weapons",
                "illegal_activity", "hate_speech",
            },
            severity="CRITICAL",
        ),
        HumanApprovalPolicy(
            severity="CRITICAL",
            auto_approve_admins=True,
        ),
        RateLimitPolicy(
            rate_limit=RateLimit(calls=50, period="1h"),
            granularity="user",
            severity="HIGH",
        ),
        ToolUsagePolicy(
            allowed_tools=allowed_tools,  # None = deny all tools
            max_calls_per_tool=3,
            denied_tools={"shelltool", "pythonrepltool", "terminaltool"},
            severity="CRITICAL",
        ),
    ]
