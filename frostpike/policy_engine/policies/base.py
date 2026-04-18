"""
BasePolicy — Abstract base class for all security policies.

Every policy follows a single contract:
    policy.evaluate(context: PolicyContext) -> PolicyMatch

Policies are:
    - Stateless per-evaluation (context carries all state)
    - Composable — multiple policies run in sequence
    - Configurable — all settings are constructor params
    - Self-describing — name, description, phase are declared
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional, Set

from frostpike.policy_engine.context import EvaluationPhase, PolicyContext
from frostpike.policy_engine.decision import PolicyAction, PolicyMatch


class BasePolicy(ABC):
    """
    Abstract base class for all FrostPike policies.

    Subclasses must implement `evaluate()`.

    Class attributes:
        name:           Unique policy identifier (used in logs + YAML)
        description:    Human-readable description
        default_action: What to do when the policy triggers
        applies_to:     Which evaluation phases this policy runs in
    """

    name: str = "base_policy"
    description: str = "Base security policy"
    default_action: PolicyAction = PolicyAction.BLOCK
    applies_to: Set[EvaluationPhase] = {
        EvaluationPhase.INPUT_RECEIVED,
        EvaluationPhase.PRE_TOOL_CALL,
        EvaluationPhase.POST_TOOL_CALL,
        EvaluationPhase.OUTPUT_GENERATED,
    }

    def __init__(
        self,
        action: Optional[PolicyAction] = None,
        severity: str = "HIGH",
        enabled: bool = True,
    ) -> None:
        self.action = action or self.default_action
        self.severity = severity
        self.enabled = enabled

    def should_evaluate(self, context: PolicyContext) -> bool:
        """
        Returns True if this policy should run for the given context.

        Override to add custom phase/condition filtering.
        """
        if not self.enabled:
            return False
        return context.phase in self.applies_to

    @abstractmethod
    def evaluate(self, context: PolicyContext) -> PolicyMatch:
        """
        Evaluate the context against this policy.

        Must return a PolicyMatch — even if the policy
        doesn't trigger (triggered=False in that case).

        Args:
            context: Full evaluation context

        Returns:
            PolicyMatch describing the evaluation result.
        """
        ...

    def _allow(self) -> PolicyMatch:
        """Helper: return a non-triggered ALLOW match."""
        return PolicyMatch(
            policy_name=self.name,
            action=PolicyAction.ALLOW,
            triggered=False,
        )

    def _trigger(
        self,
        reason: str,
        action: Optional[PolicyAction] = None,
        severity: Optional[str] = None,
        metadata: Optional[dict] = None,
    ) -> PolicyMatch:
        """Helper: return a triggered match with the given reason."""
        return PolicyMatch(
            policy_name=self.name,
            action=action or self.action,
            triggered=True,
            reason=reason,
            severity=severity or self.severity,
            metadata=metadata or {},
        )

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"action={self.action.value}, "
            f"enabled={self.enabled})"
        )
