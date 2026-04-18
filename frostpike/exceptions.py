"""
FrostPike Exception Hierarchy

FrostPikeError
├── SecurityViolation          (base for all security events)
│   ├── FirewallBlockedError   (prompt firewall triggered)
│   ├── PolicyViolation        (policy engine denied action)
│   ├── PermissionDeniedError  (tool permission scope violation)
│   └── SandboxEscapeAttempt   (sandbox containment breach)
└── ConfigurationError         (invalid FrostPike configuration)
"""

from __future__ import annotations
from typing import Optional


class FrostPikeError(Exception):
    """Base exception for all FrostPike errors."""

    def __init__(self, message: str, audit_id: Optional[str] = None):
        super().__init__(message)
        self.audit_id = audit_id

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(message={str(self)!r}, audit_id={self.audit_id!r})"


class SecurityViolation(FrostPikeError):
    """
    Raised when a security violation is detected.
    Base class for all security-related exceptions.
    """

    def __init__(
        self,
        message: str,
        severity: str = "HIGH",
        policy: Optional[str] = None,
        audit_id: Optional[str] = None,
    ):
        super().__init__(message, audit_id)
        self.severity = severity
        self.policy = policy


class FirewallBlockedError(SecurityViolation):
    """
    Raised when the Prompt Firewall blocks an input.

    Attributes:
        detector: Name of the detector that triggered
        confidence: Detection confidence score (0.0 - 1.0)
        original_input: The original input that was blocked
    """

    def __init__(
        self,
        message: str,
        detector: str,
        confidence: float,
        original_input: Optional[str] = None,
        audit_id: Optional[str] = None,
    ):
        super().__init__(message, severity="HIGH", audit_id=audit_id)
        self.detector = detector
        self.confidence = confidence
        self.original_input = original_input


class PolicyViolation(SecurityViolation):
    """
    Raised when a security policy blocks an agent action.

    Attributes:
        policy_name: Name of the policy that was violated
        action_attempted: The action the agent tried to take
    """

    def __init__(
        self,
        message: str,
        policy_name: str,
        action_attempted: Optional[str] = None,
        severity: str = "HIGH",
        audit_id: Optional[str] = None,
    ):
        super().__init__(message, severity=severity, policy=policy_name, audit_id=audit_id)
        self.policy_name = policy_name
        self.action_attempted = action_attempted


class PermissionDeniedError(SecurityViolation):
    """
    Raised when a tool call violates its PermissionScope.

    Attributes:
        tool_name: Name of the tool that was called
        violation: Description of which scope rule was violated
    """

    def __init__(
        self,
        message: str,
        tool_name: str,
        violation: str,
        audit_id: Optional[str] = None,
    ):
        super().__init__(message, severity="HIGH", audit_id=audit_id)
        self.tool_name = tool_name
        self.violation = violation


class SandboxEscapeAttempt(SecurityViolation):
    """
    Raised when code execution attempts to escape the sandbox.

    Attributes:
        attempted_import: The import or system call that was blocked
        code_snippet: The code that triggered the escape attempt
    """

    def __init__(
        self,
        message: str,
        attempted_import: Optional[str] = None,
        code_snippet: Optional[str] = None,
        audit_id: Optional[str] = None,
    ):
        super().__init__(message, severity="CRITICAL", audit_id=audit_id)
        self.attempted_import = attempted_import
        self.code_snippet = code_snippet


class ConfigurationError(FrostPikeError):
    """Raised when FrostPike is misconfigured."""
    pass


class RateLimitExceeded(SecurityViolation):
    """
    Raised when a rate limit policy is exceeded.

    Attributes:
        retry_after: Seconds until the rate limit resets
    """

    def __init__(
        self,
        message: str,
        retry_after: Optional[int] = None,
        audit_id: Optional[str] = None,
    ):
        super().__init__(message, severity="MEDIUM", audit_id=audit_id)
        self.retry_after = retry_after
