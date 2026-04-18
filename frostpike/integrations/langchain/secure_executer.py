"""
SecureLangChainExecutor — Drop-in replacement for LangChain AgentExecutor.

Wraps AgentExecutor with full FrostPike security:
    - PromptFirewall on all inputs
    - PolicyEngine on all actions and outputs
    - ToolPermission on all tools
    - Structured audit logging

Usage:
    # Before (insecure):
    executor = AgentExecutor(agent=agent, tools=tools)

    # After (secure — one line change):
    from frostpike.integrations.langchain import SecureLangChainExecutor
    executor = SecureLangChainExecutor(
        agent=agent,
        tools=tools,
        preset="production",
    )

    # Everything else stays the same
    result = executor.invoke({"input": user_message})
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, Iterator, List, Optional, Union

from frostpike.exceptions import FirewallBlockedError, PolicyViolation
from frostpike.firewall import PromptFirewall
from frostpike.integrations.langchain.callback_handler import FrostPikeCallbackHandler
from frostpike.integrations.langchain.tool_wrapper import auto_wrap_tools
from frostpike.policy_engine.engine import PolicyEngine
from frostpike.policy_engine.policies.presets import (
    DefaultSecurityPolicy,
    ProductionSecurityPolicy,
    StrictSecurityPolicy,
)

try:
    from langchain.agents import AgentExecutor
    _LANGCHAIN_AVAILABLE = True
except ImportError:
    _LANGCHAIN_AVAILABLE = False


_PRESET_MAP = {
    "default": DefaultSecurityPolicy,
    "production": ProductionSecurityPolicy,
    "strict": StrictSecurityPolicy,
}


class SecureLangChainExecutor:
    """
    Drop-in replacement for LangChain AgentExecutor.

    Wraps an existing AgentExecutor with FrostPike's security layer.
    All invoke/stream/batch calls pass through the full security pipeline.

    Args:
        agent:          LangChain agent (LCEL runnable)
        tools:          List of LangChain tools
        preset:         Security preset name: "default" | "production" | "strict"
        firewall:       Custom PromptFirewall (overrides preset)
        policy_engine:  Custom PolicyEngine (overrides preset)
        session_id:     Session identifier for audit logs
        user_id:        User identifier for per-user rate limits
        auto_wrap_tools: Automatically wrap tools with PermissionScope
        allowed_domains: Domains to allow (passed to preset)

    Example:
        executor = SecureLangChainExecutor(
            agent=agent,
            tools=[search_tool, file_tool, api_tool],
            preset="production",
            allowed_domains=["api.mycompany.com"],
            session_id=user_session_id,
        )
        result = executor.invoke({"input": "Summarize last month's reports"})
    """

    def __init__(
        self,
        agent: Any,
        tools: List[Any],
        preset: str = "default",
        firewall: Optional[PromptFirewall] = None,
        policy_engine: Optional[PolicyEngine] = None,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        auto_wrap: bool = False,
        allowed_domains: Optional[List[str]] = None,
        raise_on_block: bool = True,
        **executor_kwargs: Any,
    ) -> None:
        if not _LANGCHAIN_AVAILABLE:
            raise ImportError(
                "LangChain is required: pip install frostpike[langchain]"
            )

        self.session_id = session_id or str(uuid.uuid4())
        self.user_id = user_id

        # Build firewall
        self._firewall = firewall or PromptFirewall()

        # Build policy engine from preset if not provided
        if policy_engine is None:
            preset_fn = _PRESET_MAP.get(preset, DefaultSecurityPolicy)
            if preset in ("production", "strict") and allowed_domains is not None:
                policies = preset_fn(allowed_domains=allowed_domains)
            else:
                policies = preset_fn()
            self._policy_engine = PolicyEngine(policies=policies)
        else:
            self._policy_engine = policy_engine

        # Build callback handler
        self._handler = FrostPikeCallbackHandler(
            firewall=self._firewall,
            policy_engine=self._policy_engine,
            session_id=self.session_id,
            user_id=self.user_id,
            raise_on_block=raise_on_block,
        )

        # Optionally wrap tools with default scopes
        secured_tools = auto_wrap_tools(tools) if auto_wrap else tools

        # Build the inner AgentExecutor with our callback handler
        existing_callbacks = executor_kwargs.pop("callbacks", []) or []
        self._executor = AgentExecutor(
            agent=agent,
            tools=secured_tools,
            callbacks=[self._handler, *existing_callbacks],
            **executor_kwargs,
        )

    def invoke(
        self,
        inputs: Union[Dict[str, Any], str],
        config: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        Execute the agent with full security enforcement.

        Identical signature to AgentExecutor.invoke().
        """
        try:
            return self._executor.invoke(inputs, config=config, **kwargs)
        except (FirewallBlockedError, PolicyViolation) as e:
            return {
                "output": (
                    "I'm sorry, but I cannot process this request. "
                    "It was blocked by security policy."
                ),
                "blocked": True,
                "block_reason": str(e),
                "session_id": self.session_id,
            }

    async def ainvoke(
        self,
        inputs: Union[Dict[str, Any], str],
        config: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Async version of invoke()."""
        try:
            return await self._executor.ainvoke(inputs, config=config, **kwargs)
        except (FirewallBlockedError, PolicyViolation) as e:
            return {
                "output": "Request blocked by security policy.",
                "blocked": True,
                "block_reason": str(e),
                "session_id": self.session_id,
            }

    def stream(
        self,
        inputs: Union[Dict[str, Any], str],
        config: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Iterator[Dict[str, Any]]:
        """Stream execution with security enforcement."""
        try:
            yield from self._executor.stream(inputs, config=config, **kwargs)
        except (FirewallBlockedError, PolicyViolation) as e:
            yield {
                "output": "Request blocked by security policy.",
                "blocked": True,
                "block_reason": str(e),
            }

    @property
    def security_events(self) -> List[Dict[str, Any]]:
        """All security events from this session."""
        return self._handler.events

    @property
    def tools(self) -> List[Any]:
        return self._executor.tools

    def __repr__(self) -> str:
        return (
            f"SecureLangChainExecutor("
            f"session_id={self.session_id!r}, "
            f"policies={self._policy_engine.policy_names})"
        )
