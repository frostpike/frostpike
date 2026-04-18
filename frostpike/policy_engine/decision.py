"""
PolicyDecision — structured result from policy evaluation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class PolicyAction(str, Enum):
    """
    What the PolicyEngine decided to do.

    ALLOW     — Action is permitted, proceed normally
    BLOCK     — Action is denied, raise PolicyViolation
    REDACT    — Allow but redact sensitive content in output
    SANITIZE  — Allow but sanitize the input before processing
    REQUIRE_APPROVAL — Hold and request human approval
    ALERT     — Allow but emit a security alert
    RATE_LIMIT — Deny due to rate limiting
    """

    ALLOW = "allow"
    BLOCK = "block"
    REDACT = "redact"
    SANITIZE = "sanitize"
    REQUIRE_APPROVAL = "require_approval"
    ALERT = "alert"
    RATE_LIMIT = "rate_limit"


@dataclass(frozen=True)
class PolicyMatch:
    """
    Records which policy matched and why.
    """

    policy_name: str
    action: PolicyAction
    reason: str
    severity: str = "HIGH"       # LOW | MEDIUM | HIGH | CRITICAL
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __repr__(self) -> str:
        return (
            f"PolicyMatch("
            f"policy={self.policy_name!r}, "
            f"action={self.action.value}, "
            f"severity={self.severity})"
        )


@dataclass
class PolicyDecision:
    """
    Complete result from PolicyEngine.evaluate().

    A single evaluation may trigger multiple policies.
    The most restrictive action wins.

    Action priority (most → least restrictive):
        BLOCK > RATE_LIMIT > REQUIRE_APPROVAL > REDACT > SANITIZE > ALERT > ALLOW

    Attributes:
        action:        Final resolved action (most restrictive match)
        matches:       All policies that triggered
        modified_input: Sanitized/redacted input (if action is SANITIZE/REDACT)
        approved:      True if human approval was granted
        audit_id:      Correlates this decision with audit logs
    """

    action: PolicyAction
    matches: List[PolicyMatch] = field(default_factory=list)
    modified_input: Optional[str] = None
    approved: bool = False
    audit_id: Optional[str] = None

    # ── Priority ordering ──────────────────────────────────────
    _ACTION_PRIORITY: Dict[PolicyAction, int] = field(
        default_factory=lambda: {
            PolicyAction.BLOCK: 0,
            PolicyAction.RATE_LIMIT: 1,
            PolicyAction.REQUIRE_APPROVAL: 2,
            PolicyAction.REDACT: 3,
            PolicyAction.SANITIZE: 4,
            PolicyAction.ALERT: 5,
            PolicyAction.ALLOW: 6,
        },
        repr=False,
    )

    @property
    def blocked(self) -> bool:
        return self.action in (PolicyAction.BLOCK, PolicyAction.RATE_LIMIT)

    @property
    def requires_approval(self) -> bool:
        return self.action == PolicyAction.REQUIRE_APPROVAL and not self.approved

    @property
    def passed(self) -> bool:
        """True if execution should proceed (not blocked, not pending approval)."""
        return not self.blocked and not self.requires_approval

    @property
    def primary_match(self) -> Optional[PolicyMatch]:
        """The match that determined the final action."""
        if not self.matches:
            return None
        priority = self._ACTION_PRIORITY
        return min(self.matches, key=lambda m: priority.get(m.action, 99))

    @classmethod
    def allow(cls, audit_id: Optional[str] = None) -> "PolicyDecision":
        return cls(action=PolicyAction.ALLOW, audit_id=audit_id)

    @classmethod
    def block(
        cls,
        policy_name: str,
        reason: str,
        severity: str = "HIGH",
        audit_id: Optional[str] = None,
    ) -> "PolicyDecision":
        match = PolicyMatch(
            policy_name=policy_name,
            action=PolicyAction.BLOCK,
            reason=reason,
            severity=severity,
        )
        return cls(
            action=PolicyAction.BLOCK,
            matches=[match],
            audit_id=audit_id,
        )

    def summary(self) -> str:
        if not self.matches:
            return f"PolicyDecision(action={self.action.value}, no matches)"
        pm = self.primary_match
        return (
            f"PolicyDecision("
            f"action={self.action.value}, "
            f"policies_triggered={len(self.matches)}, "
            f"primary={pm.policy_name if pm else 'none'})"
        )

    def __bool__(self) -> bool:
        return self.passed

    def __repr__(self) -> str:
        return self.summary()
