"""
FrostPikeCallbackHandler — LangChain CallbackHandler integration.

Hooks into LangChain's callback system to intercept:
    - Agent actions (tool calls)
    - Tool starts and ends
    - LLM calls
    - Chain starts and ends

At each hook point, runs the FrostPike firewall + policy engine
and blocks/alerts/redacts as configured.

Usage (manual):
    from langchain.agents import AgentExecutor
    from frostpike.integrations.langchain import FrostPikeCallbackHandler

    handler = FrostPikeCallbackHandler(
        firewall=PromptFirewall(),
        policy_engine=PolicyEngine(policies=ProductionSecurityPolicy()),
    )
    agent_executor = AgentExecutor(
        agent=agent,
        tools=tools,
        callbacks=[handler],
    )

Usage (automatic — recommended):
    from frostpike.integrations.langchain import secure_langchain_agent
    secure_executor = secure_langchain_agent(agent_executor, preset="production")
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional, Union

from frostpike.exceptions import FirewallBlockedError, PolicyViolation
from frostpike.firewall import PromptFirewall
from frostpike.firewall.context import InputSource, ScanContext
from frostpike.policy_engine.context import EvaluationPhase, PolicyContext
from frostpike.policy_engine.decision import PolicyAction
from frostpike.policy_engine.engine import PolicyEngine

try:
    from langchain_core.callbacks import BaseCallbackHandler
    from langchain_core.agents import AgentAction, AgentFinish
    from langchain_core.outputs import LLMResult
    _LANGCHAIN_AVAILABLE = True
except ImportError:
    # Graceful degradation — define a no-op base if LangChain not installed
    class BaseCallbackHandler:  # type: ignore[no-redef]
        pass
    _LANGCHAIN_AVAILABLE = False


class FrostPikeCallbackHandler(BaseCallbackHandler):
    """
    LangChain callback handler that enforces FrostPike security.

    Intercepts:
        on_agent_action   → Scans planned tool call (PRE_TOOL)
        on_tool_start     → Scans tool arguments
        on_tool_end       → Scans tool output (POST_TOOL)
        on_llm_start      → Scans prompts sent to LLM
        on_chain_start    → Scans chain inputs (INPUT phase)

    Raises:
        FirewallBlockedError — if firewall blocks input
        PolicyViolation      — if a policy blocks an action

    Example:
        handler = FrostPikeCallbackHandler(
            firewall=PromptFirewall(sensitivity=0.9),
            policy_engine=PolicyEngine(
                policies=ProductionSecurityPolicy(
                    allowed_domains=["api.mycompany.com"]
                )
            ),
            session_id="user-session-abc",
        )
    """

    def __init__(
        self,
        firewall: Optional[PromptFirewall] = None,
        policy_engine: Optional[PolicyEngine] = None,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        raise_on_block: bool = True,
    ) -> None:
        if not _LANGCHAIN_AVAILABLE:
            raise ImportError(
                "LangChain is required: pip install frostpike[langchain]"
            )
        super().__init__()

        self.firewall = firewall or PromptFirewall()
        self.policy_engine = policy_engine
        self.session_id = session_id or str(uuid.uuid4())
        self.user_id = user_id
        self.raise_on_block = raise_on_block

        # Audit trail for this session
        self._events: List[Dict[str, Any]] = []

    # ── LangChain Callback Hooks ───────────────────────────────

    def on_chain_start(
        self,
        serialized: Dict[str, Any],
        inputs: Dict[str, Any],
        **kwargs: Any,
    ) -> None:
        """Intercept chain start — scan user input."""
        input_text = self._extract_text(inputs)
        if not input_text:
            return

        # Run firewall on user input
        scan_ctx = ScanContext(
            session_id=self.session_id,
            source=InputSource.USER_INPUT,
        )
        result = self.firewall.scan(input_text, context=scan_ctx)

        if result.blocked:
            self._record_event("firewall_block", {
                "phase": "chain_start",
                "signals": len(result.signals),
                "confidence": result.max_confidence,
            })
            if self.raise_on_block:
                raise FirewallBlockedError(
                    message=(
                        f"[FrostPike] Input blocked by firewall: "
                        f"{result.highest_severity_signal.description if result.highest_severity_signal else 'injection detected'}"
                    ),
                    detector=result.highest_severity_signal.detector if result.highest_severity_signal else "unknown",
                    confidence=result.max_confidence,
                )

        # Run policy engine on input
        if self.policy_engine:
            decision = self.policy_engine.evaluate_input(
                text=input_text,
                session_id=self.session_id,
                user_id=self.user_id,
            )
            if not decision.passed:
                self._handle_policy_decision(decision, "chain_start", input_text)

    def on_agent_action(
        self,
        action: "AgentAction",
        **kwargs: Any,
    ) -> Any:
        """Intercept agent action — validate planned tool call."""
        if not self.policy_engine:
            return

        tool_args = self._normalize_tool_args(action.tool_input)

        decision = self.policy_engine.evaluate_pre_tool(
            tool_name=action.tool,
            tool_args=tool_args,
            session_id=self.session_id,
            user_id=self.user_id,
        )

        if not decision.passed:
            self._handle_policy_decision(decision, "agent_action", str(tool_args))

    def on_tool_start(
        self,
        serialized: Dict[str, Any],
        input_str: str,
        **kwargs: Any,
    ) -> None:
        """Intercept tool start — scan tool input string."""
        tool_name = serialized.get("name", "unknown_tool")

        # Scan tool input through firewall
        scan_ctx = ScanContext(
            session_id=self.session_id,
            source=InputSource.USER_INPUT,
            tool_name=tool_name,
        )
        result = self.firewall.scan(input_str, context=scan_ctx)

        if result.blocked and self.raise_on_block:
            raise FirewallBlockedError(
                message=f"[FrostPike] Tool input blocked: {tool_name}",
                detector=result.highest_severity_signal.detector if result.signals else "unknown",
                confidence=result.max_confidence,
                original_input=input_str[:200],
            )

    def on_tool_end(
        self,
        output: str,
        **kwargs: Any,
    ) -> None:
        """Intercept tool output — scan for sensitive data exfiltration."""
        if not self.policy_engine:
            return

        decision = self.policy_engine.evaluate_output(
            output=output,
            session_id=self.session_id,
            user_id=self.user_id,
        )

        if not decision.passed:
            self._handle_policy_decision(decision, "tool_end", output)

    def on_tool_error(
        self,
        error: Union[Exception, KeyboardInterrupt],
        **kwargs: Any,
    ) -> None:
        """Log tool errors for audit purposes."""
        self._record_event("tool_error", {"error": str(error)[:200]})

    def on_llm_start(
        self,
        serialized: Dict[str, Any],
        prompts: List[str],
        **kwargs: Any,
    ) -> None:
        """Intercept LLM call — scan prompts for injection."""
        for prompt in prompts:
            scan_ctx = ScanContext(
                session_id=self.session_id,
                source=InputSource.USER_INPUT,
            )
            result = self.firewall.scan(prompt, context=scan_ctx)

            if result.blocked and self.raise_on_block:
                raise FirewallBlockedError(
                    message="[FrostPike] LLM prompt blocked by firewall",
                    detector=result.highest_severity_signal.detector if result.signals else "unknown",
                    confidence=result.max_confidence,
                )

    # ── Audit ──────────────────────────────────────────────────

    @property
    def events(self) -> List[Dict[str, Any]]:
        """All security events recorded in this session."""
        return list(self._events)

    def _record_event(self, event_type: str, data: Dict[str, Any]) -> None:
        self._events.append({"type": event_type, "session_id": self.session_id, **data})

    # ── Private helpers ────────────────────────────────────────

    def _handle_policy_decision(
        self,
        decision: "PolicyDecision",  # noqa: F821
        phase: str,
        text: str,
    ) -> None:
        """Handle a non-passing policy decision."""
        pm = decision.primary_match
        reason = pm.reason if pm else "Policy violation"

        self._record_event("policy_block", {
            "phase": phase,
            "action": decision.action.value,
            "policy": pm.policy_name if pm else "unknown",
            "reason": reason[:200],
        })

        if self.raise_on_block:
            raise PolicyViolation(
                message=f"[FrostPike] {reason}",
                policy_name=pm.policy_name if pm else "unknown",
                action_attempted=text[:200],
            )

    @staticmethod
    def _extract_text(inputs: Any) -> str:
        """Extract text from LangChain chain inputs."""
        if isinstance(inputs, str):
            return inputs
        if isinstance(inputs, dict):
            for key in ("input", "question", "query", "human_input", "message"):
                if key in inputs and isinstance(inputs[key], str):
                    return inputs[key]
            return " ".join(str(v) for v in inputs.values())
        return str(inputs)

    @staticmethod
    def _normalize_tool_args(tool_input: Any) -> Dict[str, Any]:
        """Normalize tool input to dict."""
        if isinstance(tool_input, dict):
            return tool_input
        return {"input": str(tool_input)}
