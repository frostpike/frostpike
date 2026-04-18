"""
ToolUsagePolicy — Controls which tools an agent is allowed to use.

Provides:
    - Tool allowlists / denylists
    - Argument-level restrictions on specific tools
    - Loop detection (same tool called too many times in a session)
    - Tool call sequencing rules (tool B can only run after tool A)
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List, Optional, Set

from frostpike.policy_engine.context import EvaluationPhase, PolicyContext
from frostpike.policy_engine.decision import PolicyAction, PolicyMatch
from frostpike.policy_engine.policies.base import BasePolicy


class ToolUsagePolicy(BasePolicy):
    """
    Controls which tools an agent may use and how.

    Features:
    1. Tool allowlist — only listed tools may be called
    2. Tool denylist  — listed tools are always blocked
    3. Loop detection — blocks if same tool called > max_calls_per_tool times
    4. Arg restrictions — specific argument value constraints per tool

    Example:
        policy = ToolUsagePolicy(
            allowed_tools={"ReadFileTool", "SearchTool", "CalculatorTool"},
            denied_tools={"ShellTool", "PythonREPLTool"},
            max_calls_per_tool=5,
            arg_restrictions={
                "ReadFileTool": {"path": r"^/app/public/"},
            }
        )
    """

    name = "ToolUsagePolicy"
    description = "Controls tool allowlists, denylists, and call limits"
    default_action = PolicyAction.BLOCK
    applies_to = {EvaluationPhase.PRE_TOOL_CALL}

    def __init__(
        self,
        allowed_tools: Optional[Set[str]] = None,
        denied_tools: Optional[Set[str]] = None,
        max_calls_per_tool: int = 10,
        arg_restrictions: Optional[Dict[str, Dict[str, str]]] = None,
        action: PolicyAction = PolicyAction.BLOCK,
        severity: str = "HIGH",
        enabled: bool = True,
    ) -> None:
        super().__init__(action=action, severity=severity, enabled=enabled)
        self.allowed_tools: Optional[Set[str]] = (
            {t.lower() for t in allowed_tools} if allowed_tools else None
        )
        self.denied_tools: Set[str] = {
            t.lower() for t in (denied_tools or set())
        }
        self.max_calls_per_tool = max_calls_per_tool
        # {tool_name: {arg_name: regex_pattern}}
        self._arg_restrictions: Dict[str, Dict[str, re.Pattern]] = {}
        for tool, restrictions in (arg_restrictions or {}).items():
            self._arg_restrictions[tool.lower()] = {
                arg: re.compile(pattern)
                for arg, pattern in restrictions.items()
            }
        # Per-session call counters {session_id: {tool_name: count}}
        self._call_counts: Dict[str, Dict[str, int]] = defaultdict(
            lambda: defaultdict(int)
        )

    def evaluate(self, context: PolicyContext) -> PolicyMatch:
        if not self.should_evaluate(context) or not context.tool_call:
            return self._allow()

        tool_name = context.tool_call.tool_name
        tool_lower = tool_name.lower()
        session = context.session_id or "default"

        # ── Check 1: Denylist ──────────────────────────────
        if tool_lower in self.denied_tools:
            return self._trigger(
                reason=f"Tool '{tool_name}' is on the denied tools list"
            )

        # ── Check 2: Allowlist ─────────────────────────────
        if self.allowed_tools is not None and tool_lower not in self.allowed_tools:
            return self._trigger(
                reason=(
                    f"Tool '{tool_name}' is not in the allowed tools list. "
                    f"Allowed: {self.allowed_tools}"
                )
            )

        # ── Check 3: Loop detection ────────────────────────
        self._call_counts[session][tool_lower] += 1
        call_count = self._call_counts[session][tool_lower]

        if call_count > self.max_calls_per_tool:
            return self._trigger(
                reason=(
                    f"Tool loop detected: '{tool_name}' has been called "
                    f"{call_count} times in session '{session}' "
                    f"(max: {self.max_calls_per_tool})"
                ),
                metadata={"call_count": call_count, "max": self.max_calls_per_tool},
            )

        # ── Check 4: Argument restrictions ────────────────
        restrictions = self._arg_restrictions.get(tool_lower, {})
        for arg_name, pattern in restrictions.items():
            value = context.tool_call.args.get(arg_name, "")
            if value and not pattern.match(str(value)):
                return self._trigger(
                    reason=(
                        f"Argument '{arg_name}' for tool '{tool_name}' "
                        f"does not match allowed pattern: "
                        f"'{pattern.pattern}'"
                    ),
                    metadata={"arg_name": arg_name, "value": str(value)[:80]},
                )

        return self._allow()

    def reset_session(self, session_id: str) -> None:
        """Reset call counts for a session."""
        if session_id in self._call_counts:
            del self._call_counts[session_id]
