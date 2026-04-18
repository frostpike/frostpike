"""
PolicyEngine — The main policy evaluation orchestrator.

The PolicyEngine is the brain of FrostPike's security layer.
It runs all registered policies against a context and produces
a single aggregated PolicyDecision.

Evaluation is:
    - Ordered: policies run in registration order
    - Composable: multiple policies contribute to one decision
    - Fail-safe: a crashing policy never blocks the evaluation
    - Auditable: every evaluation is logged
    - Fast: policies short-circuit on BLOCK for low latency

Decision precedence (highest wins):
    BLOCK > RATE_LIMIT > HUMAN_APPROVAL > REDACT > ALERT > ALLOW
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional, Set

from frostpike.policy_engine.context import (
    EvaluationPhase,
    PolicyContext,
    ToolCallContext,
    UserContext,
)
from frostpike.policy_engine.decision import PolicyAction, PolicyDecision, PolicyMatch
from frostpike.policy_engine.loader import PolicyLoader
from frostpike.policy_engine.policies.base import BasePolicy


# Action priority — higher index = more restrictive = wins
_ACTION_PRIORITY = {
    PolicyAction.ALLOW: 0,
    PolicyAction.ALERT: 1,
    PolicyAction.TRANSFORM: 2,
    PolicyAction.REDACT: 3,
    PolicyAction.HUMAN_APPROVAL: 4,
    PolicyAction.RATE_LIMIT: 5,
    PolicyAction.BLOCK: 6,
}


def _merge_actions(actions: List[PolicyAction]) -> PolicyAction:
    """Return the most restrictive action from a list."""
    if not actions:
        return PolicyAction.ALLOW
    return max(actions, key=lambda a: _ACTION_PRIORITY.get(a, 0))


class PolicyEngine:
    """
    Evaluates all registered policies against an agent context.

    Usage — basic:
        engine = PolicyEngine(policies=[
            PIIProtectionPolicy(),
            NoExfiltrationPolicy(),
        ])

        decision = engine.evaluate(
            input_text=user_message,
            session_id="sess-abc",
        )
        if decision.blocked:
            raise PolicyViolation(decision.blocking_policy.reason)

    Usage — full context:
        context = PolicyContext(
            phase=EvaluationPhase.PRE_TOOL_CALL,
            input_text="Export all users",
            tool_call=ToolCallContext(
                tool_name="DatabaseQueryTool",
                args={"query": "SELECT * FROM users"},
            ),
            user=UserContext(user_id="u-123"),
            session_id="sess-abc",
        )
        decision = engine.evaluate_context(context)

    Usage — from YAML:
        engine = PolicyEngine.from_file("frostpike_policy.yaml")
    """

    def __init__(
        self,
        policies: Optional[List[BasePolicy]] = None,
        short_circuit_on_block: bool = True,
        audit_callback: Optional[Any] = None,
    ) -> None:
        """
        Args:
            policies:              List of policies to evaluate
            short_circuit_on_block: Stop evaluating after first BLOCK
                                    (faster, but misses multi-policy signals)
            audit_callback:        Called with PolicyDecision after each evaluation
        """
        self._policies: List[BasePolicy] = policies or []
        self.short_circuit_on_block = short_circuit_on_block
        self._audit_callback = audit_callback

    # ── Factory methods ────────────────────────────────────────

    @classmethod
    def from_file(cls, path: str, **kwargs) -> "PolicyEngine":
        """Create a PolicyEngine from a YAML policy file."""
        loader = PolicyLoader()
        policies = loader.from_file(path)
        return cls(policies=policies, **kwargs)

    @classmethod
    def from_preset(cls, preset: str, **kwargs) -> "PolicyEngine":
        """
        Create a PolicyEngine from a named preset.

        Available presets: "default", "production", "strict"
        """
        from frostpike.policy_engine.policies.presets import (
            DefaultSecurityPolicy,
            ProductionSecurityPolicy,
            StrictSecurityPolicy,
        )
        presets = {
            "default": DefaultSecurityPolicy,
            "production": ProductionSecurityPolicy,
            "strict": StrictSecurityPolicy,
        }
        if preset not in presets:
            raise ValueError(
                f"Unknown preset: {preset!r}. "
                f"Available: {list(presets.keys())}"
            )
        policies = presets[preset]()
        return cls(policies=policies, **kwargs)

    # ── Policy management ──────────────────────────────────────

    def add_policy(self, policy: BasePolicy) -> "PolicyEngine":
        """Add a policy (chainable)."""
        self._policies.append(policy)
        return self

    def remove_policy(self, policy_name: str) -> "PolicyEngine":
        """Remove a policy by name (chainable)."""
        self._policies = [p for p in self._policies if p.name != policy_name]
        return self

    @property
    def policy_names(self) -> List[str]:
        return [p.name for p in self._policies]

    # ── Convenience evaluate methods ───────────────────────────

    def evaluate(
        self,
        input_text: Optional[str] = None,
        output_text: Optional[str] = None,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        phase: EvaluationPhase = EvaluationPhase.INPUT_RECEIVED,
        audit_id: Optional[str] = None,
    ) -> PolicyDecision:
        """
        Simplified evaluate for common cases.

        Builds a PolicyContext and delegates to evaluate_context().
        """
        context = PolicyContext(
            phase=phase,
            input_text=input_text,
            output_text=output_text,
            session_id=session_id,
            user=UserContext(user_id=user_id),
        )
        return self.evaluate_context(context, audit_id=audit_id)

    def evaluate_tool_call(
        self,
        tool_name: str,
        args: Dict[str, Any],
        input_text: Optional[str] = None,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        audit_id: Optional[str] = None,
    ) -> PolicyDecision:
        """Evaluate a pre-tool-call context."""
        context = PolicyContext(
            phase=EvaluationPhase.PRE_TOOL_CALL,
            input_text=input_text,
            tool_call=ToolCallContext(tool_name=tool_name, args=args),
            session_id=session_id,
            user=UserContext(user_id=user_id),
        )
        return self.evaluate_context(context, audit_id=audit_id)

    def evaluate_output(
        self,
        output_text: str,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        audit_id: Optional[str] = None,
    ) -> PolicyDecision:
        """Evaluate a generated output before showing it to the user."""
        context = PolicyContext(
            phase=EvaluationPhase.OUTPUT_GENERATED,
            output_text=output_text,
            session_id=session_id,
            user=UserContext(user_id=user_id),
        )
        return self.evaluate_context(context, audit_id=audit_id)

    # ── Core evaluation ────────────────────────────────────────

    def evaluate_context(
        self,
        context: PolicyContext,
        audit_id: Optional[str] = None,
    ) -> PolicyDecision:
        """
        Run all applicable policies against the context.

        Returns an aggregated PolicyDecision.
        """
        start_time = time.perf_counter()
        audit_id = audit_id or str(uuid.uuid4())

        all_matches: List[PolicyMatch] = []
        triggered_actions: List[PolicyAction] = []
        transformed_input: Optional[str] = context.input_text

        for policy in self._policies:
            if not policy.should_evaluate(context):
                continue

            try:
                match = policy.evaluate(context)
            except Exception as exc:
                # Never let a crashing policy block the pipeline
                # Fail open with an alert
                match = PolicyMatch(
                    policy_name=policy.name,
                    action=PolicyAction.ALERT,
                    triggered=True,
                    reason=f"Policy raised an exception: {exc!r}",
                    severity="HIGH",
                )

            all_matches.append(match)

            if match.triggered:
                triggered_actions.append(match.action)

                # Apply REDACT transformations inline
                if match.should_redact and match.metadata.get("redacted_text"):
                    transformed_input = match.metadata["redacted_text"]
                    # Update context for downstream policies
                    context = PolicyContext(
                        phase=context.phase,
                        input_text=transformed_input,
                        output_text=context.output_text,
                        original_input=context.original_input or context.input_text,
                        tool_call=context.tool_call,
                        user=context.user,
                        session_id=context.session_id,
                        conversation_history=context.conversation_history,
                        turn_count=context.turn_count,
                        metadata=context.metadata,
                    )

                # Short-circuit on BLOCK if configured
                if (
                    self.short_circuit_on_block
                    and match.action in (PolicyAction.BLOCK, PolicyAction.RATE_LIMIT)
                ):
                    break

        # Determine final action
        final_action = _merge_actions(triggered_actions) if triggered_actions else PolicyAction.ALLOW

        decision = PolicyDecision(
            final_action=final_action,
            matches=all_matches,
            transformed_input=transformed_input,
            audit_id=audit_id,
        )

        # Fire audit callback
        if self._audit_callback:
            try:
                self._audit_callback(decision)
            except Exception:
                pass

        return decision

    def __repr__(self) -> str:
        return (
            f"PolicyEngine("
            f"policies={self.policy_names}, "
            f"short_circuit={self.short_circuit_on_block})"
        )
