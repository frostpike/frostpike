"""
PolicyLoader — Loads and parses policy definitions from YAML files.

Supports full policy definitions in YAML:
    policies:
      - name: NoExfiltrationPolicy
        allowed_domains:
          - api.mycompany.com
          - reports.internal.io
        severity: CRITICAL

      - name: PIIProtectionPolicy
        action: redact
        min_confidence: 0.90

      - name: RateLimitPolicy
        calls: 100
        period: 1h
        granularity: user
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from frostpike.policy_engine.decision import PolicyAction
from frostpike.policy_engine.policies.base import BasePolicy
from frostpike.policy_engine.policies.content_safety import ContentSafetyPolicy
from frostpike.policy_engine.policies.exfiltration import NoExfiltrationPolicy
from frostpike.policy_engine.policies.human_approval import HumanApprovalPolicy
from frostpike.policy_engine.policies.pii import PIIProtectionPolicy
from frostpike.policy_engine.policies.rate_limit import RateLimitPolicy
from frostpike.policy_engine.policies.tool_usage import ToolUsagePolicy
from frostpike.permissions.models import RateLimit


# Registry of policy name → class
_POLICY_REGISTRY: Dict[str, type] = {
    "NoExfiltrationPolicy": NoExfiltrationPolicy,
    "PIIProtectionPolicy": PIIProtectionPolicy,
    "RateLimitPolicy": RateLimitPolicy,
    "HumanApprovalPolicy": HumanApprovalPolicy,
    "ContentSafetyPolicy": ContentSafetyPolicy,
    "ToolUsagePolicy": ToolUsagePolicy,
}


def _parse_action(action_str: Optional[str]) -> Optional[PolicyAction]:
    if not action_str:
        return None
    try:
        return PolicyAction(action_str.lower())
    except ValueError as e:
        raise ValueError(
            f"Unknown policy action: {action_str!r}. "
            f"Valid actions: {[a.value for a in PolicyAction]}"
        ) from e


def _build_policy(config: Dict[str, Any]) -> BasePolicy:
    """Build a single policy instance from its YAML config dict."""
    name = config.get("name")
    if not name:
        raise ValueError(f"Policy config missing 'name' field: {config}")

    policy_class = _POLICY_REGISTRY.get(name)
    if not policy_class:
        raise ValueError(
            f"Unknown policy: {name!r}. "
            f"Available: {list(_POLICY_REGISTRY.keys())}"
        )

    # ── Common fields ──────────────────────────────────────
    action = _parse_action(config.get("action"))
    severity = config.get("severity", "HIGH")
    enabled = config.get("enabled", True)

    # ── Policy-specific fields ─────────────────────────────

    if name == "NoExfiltrationPolicy":
        return NoExfiltrationPolicy(
            allowed_domains=set(config.get("allowed_domains", [])),
            action=action or PolicyAction.BLOCK,
            severity=severity,
            enabled=enabled,
        )

    elif name == "PIIProtectionPolicy":
        return PIIProtectionPolicy(
            action=action or PolicyAction.REDACT,
            severity=severity,
            enabled=enabled,
            min_confidence=float(config.get("min_confidence", 0.85)),
            allowed_pii_types=config.get("allowed_pii_types", []),
            scan_tool_outputs=config.get("scan_tool_outputs", True),
        )

    elif name == "RateLimitPolicy":
        rate_limit = RateLimit(
            calls=int(config["calls"]),
            period=str(config["period"]),
        )
        return RateLimitPolicy(
            rate_limit=rate_limit,
            granularity=config.get("granularity", "session"),
            action=action or PolicyAction.RATE_LIMIT,
            severity=severity,
            enabled=enabled,
        )

    elif name == "HumanApprovalPolicy":
        return HumanApprovalPolicy(
            high_risk_tools=set(config.get("high_risk_tools", [])),
            action=action or PolicyAction.HUMAN_APPROVAL,
            severity=severity,
            enabled=enabled,
            auto_approve_admins=config.get("auto_approve_admins", False),
        )

    elif name == "ContentSafetyPolicy":
        return ContentSafetyPolicy(
            blocked_categories=set(config.get("blocked_categories", ["self_harm", "weapons"])),
            blocked_topics=config.get("blocked_topics", []),
            action=action or PolicyAction.BLOCK,
            severity=severity,
            enabled=enabled,
        )

    elif name == "ToolUsagePolicy":
        allowed = config.get("allowed_tools")
        return ToolUsagePolicy(
            allowed_tools=set(allowed) if allowed else None,
            denied_tools=set(config.get("denied_tools", [])),
            max_calls_per_tool=int(config.get("max_calls_per_tool", 10)),
            action=action or PolicyAction.BLOCK,
            severity=severity,
            enabled=enabled,
        )

    # Fallback — shouldn't reach here
    raise ValueError(f"No builder for policy: {name!r}")


class PolicyLoader:
    """
    Loads FrostPike policies from YAML files or dicts.

    Usage:
        # From file
        loader = PolicyLoader()
        policies = loader.from_file("frostpike_policy.yaml")

        # From dict (e.g., from your app config)
        policies = loader.from_dict({
            "policies": [
                {"name": "PIIProtectionPolicy", "action": "redact"},
                {"name": "RateLimitPolicy", "calls": 100, "period": "1h"},
            ]
        })
    """

    def from_file(self, path: str | Path) -> List[BasePolicy]:
        """Load policies from a YAML file."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Policy file not found: {path}")

        with path.open("r") as f:
            data = yaml.safe_load(f)

        return self.from_dict(data)

    def from_dict(self, data: Dict[str, Any]) -> List[BasePolicy]:
        """Load policies from a parsed dict."""
        if not isinstance(data, dict):
            raise ValueError("Policy config must be a YAML mapping")

        policy_configs = data.get("policies", [])
        if not isinstance(policy_configs, list):
            raise ValueError("'policies' must be a list")

        policies: List[BasePolicy] = []
        for config in policy_configs:
            try:
                policy = _build_policy(config)
                policies.append(policy)
            except (ValueError, KeyError) as e:
                raise ValueError(
                    f"Failed to build policy from config {config}: {e}"
                ) from e

        return policies

    def from_yaml_string(self, yaml_string: str) -> List[BasePolicy]:
        """Load policies from a YAML string."""
        data = yaml.safe_load(yaml_string)
        return self.from_dict(data)

    @staticmethod
    def register_policy(name: str, policy_class: type) -> None:
        """Register a custom policy class for YAML loading."""
        _POLICY_REGISTRY[name] = policy_class
