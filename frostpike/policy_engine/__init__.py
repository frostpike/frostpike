"""
FrostPike Policy Engine

Declarative security policy evaluation.

Usage:
    from frostpike.policy_engine import PolicyEngine
    from frostpike.policy_engine.policies import (
        NoExfiltrationPolicy,
        PIIProtectionPolicy,
        RateLimitPolicy,
        HumanApprovalPolicy,
    )

    engine = PolicyEngine(policies=[
        NoExfiltrationPolicy(allowed_domains=["api.mycompany.com"]),
        PIIProtectionPolicy(action="redact"),
    ])
"""

from frostpike.policy_engine.engine import PolicyEngine
from frostpike.policy_engine.decision import PolicyDecision, PolicyAction
from frostpike.policy_engine.policies.base import BasePolicy
from frostpike.policy_engine.policies.exfiltration import NoExfiltrationPolicy
from frostpike.policy_engine.policies.pii import PIIProtectionPolicy
from frostpike.policy_engine.policies.rate_limit import RateLimitPolicy
from frostpike.policy_engine.policies.human_approval import HumanApprovalPolicy
from frostpike.policy_engine.policies.presets import (
    DefaultSecurityPolicy,
    ProductionSecurityPolicy,
    StrictSecurityPolicy,
)
from frostpike.policy_engine.loader import PolicyLoader

__all__ = [
    "PolicyEngine",
    "PolicyDecision",
    "PolicyAction",
    "BasePolicy",
    "NoExfiltrationPolicy",
    "PIIProtectionPolicy",
    "RateLimitPolicy",
    "HumanApprovalPolicy",
    "DefaultSecurityPolicy",
    "ProductionSecurityPolicy",
    "StrictSecurityPolicy",
    "PolicyLoader",
]
