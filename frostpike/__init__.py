"""
FrostPike — The missing security layer for AI agents.

Like OAuth, but for LLMs.

Basic usage:
    from frostpike import SecureAgent
    from frostpike.policies import NoExfiltrationPolicy, PIIProtectionPolicy
    from frostpike.permissions import ToolPermission, PermissionScope

    agent = SecureAgent(
        model="gpt-4",
        policies=[
            NoExfiltrationPolicy(),
            PIIProtectionPolicy(action="redact"),
        ],
    )
    response = agent.run("Summarize the reports")

One-line LangChain upgrade:
    from frostpike.integrations.langchain import secure_langchain_agent
    secure = secure_langchain_agent(my_agent, preset="production")
"""

from importlib.metadata import version, PackageNotFoundError

try:
    __version__ = version("frostpike")
except PackageNotFoundError:
    __version__ = "0.0.0-dev"

__author__ = "FrostPike Contributors"
__license__ = "MIT"

# ── Core public API ────────────────────────────────────────
from frostpike.agent import SecureAgent
from frostpike.response import SecureResponse
from frostpike.exceptions import (
    FrostPikeError,
    SecurityViolation,
    PolicyViolation,
    FirewallBlockedError,
    PermissionDeniedError,
    SandboxEscapeAttempt,
)
from frostpike.config import FrostPikeConfig

# ── Submodule re-exports for convenience ───────────────────
from frostpike.firewall import PromptFirewall
from frostpike.policy_engine import PolicyEngine
from frostpike.permissions import ToolPermission, PermissionScope
from frostpike.sandbox import SecureSandbox
from frostpike.telemetry import AuditLogger

__all__ = [
    # Version
    "__version__",
    # Core
    "SecureAgent",
    "SecureResponse",
    "FrostPikeConfig",
    # Firewall
    "PromptFirewall",
    # Policy
    "PolicyEngine",
    # Permissions
    "ToolPermission",
    "PermissionScope",
    # Sandbox
    "SecureSandbox",
    # Telemetry
    "AuditLogger",
    # Exceptions
    "FrostPikeError",
    "SecurityViolation",
    "PolicyViolation",
    "FirewallBlockedError",
    "PermissionDeniedError",
    "SandboxEscapeAttempt",
]
