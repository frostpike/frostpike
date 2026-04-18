"""
FrostPike Secure Response

Structured response returned by SecureAgent.run()
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Any


@dataclass
class SecureResponse:
    """
    Response from SecureAgent.run()

    Attributes:
        output:           The agent's response text (None if blocked)
        blocked:          True if the request was blocked by security
        block_reason:     Human-readable reason for blocking
        policy_triggered: Name of the policy that triggered (if any)
        pii_redacted:     True if PII was detected and redacted
        security_events:  List of all security events during execution
        audit_id:         Unique ID for this execution in audit logs
        metadata:         Additional framework-specific metadata
    """

    output: Optional[str]
    blocked: bool
    audit_id: str
    security_events: List[Any] = field(default_factory=list)
    block_reason: Optional[str] = None
    policy_triggered: Optional[str] = None
    pii_redacted: bool = False
    metadata: dict = field(default_factory=dict)

    @classmethod
    def blocked_response(
        cls,
        reason: str,
        audit_id: str,
        policy_triggered: Optional[str] = None,
    ) -> "SecureResponse":
        """Factory for creating a blocked response."""
        return cls(
            output=None,
            blocked=True,
            block_reason=reason,
            policy_triggered=policy_triggered,
            audit_id=audit_id,
        )

    @classmethod
    def success(
        cls,
        output: str,
        audit_id: str,
        security_events: List[Any] = None,
        pii_redacted: bool = False,
        metadata: dict = None,
    ) -> "SecureResponse":
        """Factory for creating a successful response."""
        return cls(
            output=output,
            blocked=False,
            audit_id=audit_id,
            security_events=security_events or [],
            pii_redacted=pii_redacted,
            metadata=metadata or {},
        )

    def __bool__(self) -> bool:
        """A response is truthy if it was NOT blocked."""
        return not self.blocked

    def __repr__(self) -> str:
        if self.blocked:
            return f"SecureResponse(BLOCKED, reason={self.block_reason!r}, audit_id={self.audit_id!r})"
        preview = (self.output or "")[:50]
        return f"SecureResponse(output={preview!r}..., audit_id={self.audit_id!r})"
