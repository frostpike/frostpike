"""
RateLimitPolicy — Enforces per-user, per-session, or global call limits.

Complements the ToolPermission rate limiter with a higher-level
policy that covers the entire agent execution (not just one tool).

Use cases:
    - Limit an agent to N full executions per hour
    - Prevent agents from looping (too many tool calls in one session)
    - Cost control (limit LLM calls per user per day)
    - Abuse prevention (limit calls per IP)
"""

from __future__ import annotations

from typing import Optional

from frostpike.policy_engine.context import EvaluationPhase, PolicyContext
from frostpike.policy_engine.decision import PolicyAction, PolicyMatch
from frostpike.policy_engine.policies.base import BasePolicy
from frostpike.permissions.models import RateLimit
from frostpike.permissions.rate_counter import RateCounter


class RateLimitPolicy(BasePolicy):
    """
    Enforces rate limits at the agent execution level.

    Granularity options:
        "session"  → Limit per session (default)
        "user"     → Limit per user_id
        "global"   → Single global limit across all calls
        "ip"       → Limit per IP address (requires user.ip_address)

    Example:
        policy = RateLimitPolicy(
            rate_limit=RateLimit(calls=100, period="1h"),
            granularity="user",
        )
    """

    name = "RateLimitPolicy"
    description = "Enforces rate limits on agent executions"
    default_action = PolicyAction.RATE_LIMIT
    applies_to = {EvaluationPhase.INPUT_RECEIVED}

    def __init__(
        self,
        rate_limit: RateLimit,
        granularity: str = "session",  # "session" | "user" | "global" | "ip"
        action: PolicyAction = PolicyAction.RATE_LIMIT,
        severity: str = "MEDIUM",
        enabled: bool = True,
        rate_counter: Optional[RateCounter] = None,
    ) -> None:
        super().__init__(action=action, severity=severity, enabled=enabled)
        self.rate_limit = rate_limit
        self.granularity = granularity
        self._counter = rate_counter or RateCounter()

    def evaluate(self, context: PolicyContext) -> PolicyMatch:
        if not self.should_evaluate(context):
            return self._allow()

        key = self._build_key(context)
        count, exceeded = self._counter.increment(key, self.rate_limit)

        if not exceeded:
            return self._allow()

        reset_time = self._counter.get_reset_time(key, self.rate_limit)

        return self._trigger(
            reason=(
                f"Rate limit exceeded: {count} calls in window "
                f"(limit: {self.rate_limit.calls} per {self.rate_limit.period}). "
                f"Resets in {reset_time}s."
            ),
            action=PolicyAction.RATE_LIMIT,
            severity=self.severity,
            metadata={
                "count": count,
                "limit": self.rate_limit.calls,
                "period": self.rate_limit.period,
                "reset_seconds": reset_time,
                "granularity": self.granularity,
                "key": key,
            },
        )

    def _build_key(self, context: PolicyContext) -> str:
        prefix = f"policy:rate:{self.name}"
        if self.granularity == "session":
            return f"{prefix}:session:{context.session_id or 'default'}"
        if self.granularity == "user":
            return f"{prefix}:user:{context.user.user_id or 'anonymous'}"
        if self.granularity == "ip":
            return f"{prefix}:ip:{context.user.ip_address or 'unknown'}"
        return f"{prefix}:global"
