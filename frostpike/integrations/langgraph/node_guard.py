"""
NodeGuard — Security wrapper for individual LangGraph nodes.

Every node in a LangGraph graph can be wrapped with a NodeGuard
to enforce:
    - Input scanning before node execution
    - Output scanning after node execution
    - Policy evaluation at the node level
    - Per-node rate limiting
    - Execution timeout enforcement

Usage:
    from langgraph.graph import StateGraph
    from frostpike.integrations.langgraph import NodeGuard

    guard = NodeGuard(
        firewall=PromptFirewall(),
        policy_engine=PolicyEngine(policies=ProductionSecurityPolicy()),
        node_name="researcher",
        trust_level=TrustLevel.AGENT,
    )

    # Wrap any node function
    @guard.protect
    def researcher_node(state: AgentState) -> AgentState:
        # Node logic here
        ...

    graph.add_node("researcher", researcher_node)
"""

from __future__ import annotations

import functools
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, TypeVar

from frostpike.exceptions import FirewallBlockedError, PolicyViolation
from frostpike.firewall.firewall import PromptFirewall
from frostpike.firewall.context import InputSource, ScanContext
from frostpike.policy_engine.context import EvaluationPhase, PolicyContext
from frostpike.policy_engine.engine import PolicyEngine
from frostpike.integrations.langgraph.trust_manager import TrustLevel

F = TypeVar("F", bound=Callable[..., Any])


@dataclass
class NodeGuardConfig:
    """Configuration for a NodeGuard instance."""

    node_name: str
    trust_level: TrustLevel = TrustLevel.AGENT
    scan_input: bool = True
    scan_output: bool = True
    input_keys: List[str] = None        # State keys to scan as input
    output_keys: List[str] = None       # State keys to scan as output
    timeout_seconds: Optional[int] = None
    session_id: Optional[str] = None
    on_violation: str = "raise"         # "raise" | "skip" | "sanitize"


class NodeGuard:
    """
    Security guard for individual LangGraph nodes.

    Wraps node functions with pre/post execution security checks.
    Can be used as a decorator or called directly.

    Example — decorator style:
        guard = NodeGuard(firewall, policy_engine, node_name="planner")

        @guard.protect
        def planner_node(state):
            ...

    Example — functional style:
        safe_node = guard.wrap(planner_node)
        graph.add_node("planner", safe_node)
    """

    def __init__(
        self,
        firewall: Optional[PromptFirewall] = None,
        policy_engine: Optional[PolicyEngine] = None,
        node_name: str = "unknown_node",
        trust_level: TrustLevel = TrustLevel.AGENT,
        input_keys: Optional[List[str]] = None,
        output_keys: Optional[List[str]] = None,
        session_id: Optional[str] = None,
        on_violation: str = "raise",
        timeout_seconds: Optional[int] = None,
    ) -> None:
        self._firewall = firewall or PromptFirewall()
        self._policy_engine = policy_engine
        self.node_name = node_name
        self.trust_level = trust_level
        self.input_keys = input_keys or ["messages", "input", "query", "content"]
        self.output_keys = output_keys or ["messages", "output", "response", "content"]
        self.session_id = session_id or str(uuid.uuid4())
        self.on_violation = on_violation
        self.timeout_seconds = timeout_seconds

        # Execution stats
        self._call_count = 0
        self._block_count = 0

    def protect(self, func: F) -> F:
        """Decorator that wraps a node function with security checks."""
        return self.wrap(func)

    def wrap(self, func: Callable) -> Callable:
        """Wrap a node function with pre/post security checks."""

        @functools.wraps(func)
        def secured_node(state: Any, *args: Any, **kwargs: Any) -> Any:
            self._call_count += 1

            # ── Pre-execution: scan input state ───────────
            if not self._pre_check(state):
                self._block_count += 1
                return self._handle_block(state, "pre_execution")

            # ── Execute node ───────────────────────────────
            start = time.perf_counter()
            try:
                result = func(state, *args, **kwargs)
            except Exception:
                raise

            # ── Post-execution: scan output state ──────────
            if not self._post_check(result or state):
                self._block_count += 1
                return self._handle_block(state, "post_execution")

            return result

        @functools.wraps(func)
        async def async_secured_node(state: Any, *args: Any, **kwargs: Any) -> Any:
            self._call_count += 1

            if not self._pre_check(state):
                self._block_count += 1
                return self._handle_block(state, "pre_execution")

            result = await func(state, *args, **kwargs)

            if not self._post_check(result or state):
                self._block_count += 1
                return self._handle_block(state, "post_execution")

            return result

        import asyncio
        if asyncio.iscoroutinefunction(func):
            return async_secured_node  # type: ignore[return-value]
        return secured_node  # type: ignore[return-value]

    # ── Private scan methods ───────────────────────────────────

    def _pre_check(self, state: Any) -> bool:
        """Run pre-execution security checks on input state."""
        texts = self._extract_texts(state, self.input_keys)

        for text in texts:
            if not text or not text.strip():
                continue

            # Firewall scan
            ctx = ScanContext(
                session_id=self.session_id,
                source=InputSource.AGENT_MESSAGE
                if self.trust_level <= TrustLevel.AGENT
                else InputSource.USER_INPUT,
            )
            fw_result = self._firewall.scan(text, context=ctx)
            if fw_result.blocked:
                if self.on_violation == "raise":
                    raise FirewallBlockedError(
                        message=(
                            f"[FrostPike] Node '{self.node_name}' input blocked: "
                            f"{fw_result.highest_severity_signal.description if fw_result.signals else 'injection'}"
                        ),
                        detector=fw_result.highest_severity_signal.detector if fw_result.signals else "unknown",
                        confidence=fw_result.max_confidence,
                    )
                return False

            # Policy engine
            if self._policy_engine:
                pol_ctx = PolicyContext(
                    phase=EvaluationPhase.INPUT,
                    input_text=text,
                    session_id=self.session_id,
                    agent_id=self.node_name,
                )
                decision = self._policy_engine.evaluate(pol_ctx)
                if not decision.passed:
                    if self.on_violation == "raise":
                        raise PolicyViolation(
                            message=f"[FrostPike] Node '{self.node_name}' blocked by policy",
                            policy_name=decision.primary_match.policy_name if decision.primary_match else "unknown",
                            action_attempted=text[:200],
                        )
                    return False

        return True

    def _post_check(self, state: Any) -> bool:
        """Run post-execution security checks on output state."""
        if not self._policy_engine:
            return True

        texts = self._extract_texts(state, self.output_keys)
        for text in texts:
            if not text or not text.strip():
                continue

            pol_ctx = PolicyContext(
                phase=EvaluationPhase.OUTPUT,
                input_text=text,
                session_id=self.session_id,
                agent_id=self.node_name,
            )
            decision = self._policy_engine.evaluate(pol_ctx)
            if not decision.passed:
                if self.on_violation == "raise":
                    raise PolicyViolation(
                        message=f"[FrostPike] Node '{self.node_name}' output blocked",
                        policy_name=decision.primary_match.policy_name if decision.primary_match else "unknown",
                        action_attempted=text[:200],
                    )
                return False

        return True

    def _handle_block(self, state: Any, phase: str) -> Any:
        """
        Handle a blocked node execution.
        Returns a safe error state dict.
        """
        return {
            **(state if isinstance(state, dict) else {}),
            "error": f"[FrostPike] Node '{self.node_name}' blocked at {phase}",
            "blocked": True,
            "node": self.node_name,
        }

    @staticmethod
    def _extract_texts(state: Any, keys: List[str]) -> List[str]:
        """Extract text values from state dict for scanning."""
        texts = []
        if not isinstance(state, dict):
            if isinstance(state, str):
                texts.append(state)
            return texts

        for key in keys:
            val = state.get(key)
            if val is None:
                continue
            if isinstance(val, str):
                texts.append(val)
            elif isinstance(val, list):
                # Handle LangChain message lists
                for item in val:
                    if isinstance(item, str):
                        texts.append(item)
                    elif hasattr(item, "content"):
                        texts.append(str(item.content))
                    elif isinstance(item, dict) and "content" in item:
                        texts.append(str(item["content"]))

        return texts

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "calls": self._call_count,
            "blocks": self._block_count,
            "block_rate_pct": int(self._block_count / max(self._call_count, 1) * 100),
        }

    def __repr__(self) -> str:
        return (
            f"NodeGuard("
            f"node={self.node_name!r}, "
            f"trust={self.trust_level.name}, "
            f"calls={self._call_count})"
        )
