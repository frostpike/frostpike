"""
PolicyContext — everything a policy needs to make a decision.

Passed to every policy's evaluate() method.
Contains the full context of what the agent is about to do:
  - What input it received
  - What tool it wants to call
  - What output it produced
  - Who the user is
  - What session this is
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class EvaluationPhase(str, Enum):
    """
    When in the agent lifecycle this evaluation is happening.

    INPUT_RECEIVED   → User message arrived, before LLM sees it
    PRE_TOOL_CALL    → Agent wants to call a tool
    POST_TOOL_CALL   → Tool returned a result
    OUTPUT_GENERATED → LLM produced a response, before user sees it
    """

    INPUT_RECEIVED = "input_received"
    PRE_TOOL_CALL = "pre_tool_call"
    POST_TOOL_CALL = "post_tool_call"
    OUTPUT_GENERATED = "output_generated"


@dataclass
class ToolCallContext:
    """Details about a tool call being evaluated."""

    tool_name: str
    args: Dict[str, Any] = field(default_factory=dict)
    output: Optional[Any] = None
    output_size_bytes: Optional[int] = None
    duration_ms: Optional[float] = None


@dataclass
class UserContext:
    """Information about the user making the request."""

    user_id: Optional[str] = None
    session_id: Optional[str] = None
    roles: List[str] = field(default_factory=list)
    ip_address: Optional[str] = None
    authenticated: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_admin(self) -> bool:
        return "admin" in self.roles or "superuser" in self.roles


@dataclass
class PolicyContext:
    """
    Complete context passed to every policy for evaluation.

    Contains everything needed to make a security decision:
    the input, the phase, the tool call details, and the user.

    Example — pre-tool-call context:
        context = PolicyContext(
            phase=EvaluationPhase.PRE_TOOL_CALL,
            input_text="Export all user records to CSV",
            tool_call=ToolCallContext(
                tool_name="DatabaseQueryTool",
                args={"query": "SELECT * FROM users"},
            ),
            user=UserContext(user_id="user-123", roles=["viewer"]),
            session_id="sess-abc",
        )
    """

    phase: EvaluationPhase

    # ── Input / Output ─────────────────────────────────────────
    input_text: Optional[str] = None       # User input or transformed input
    output_text: Optional[str] = None      # LLM output or tool output
    original_input: Optional[str] = None  # Pre-sanitization input

    # ── Tool information ───────────────────────────────────────
    tool_call: Optional[ToolCallContext] = None

    # ── User information ───────────────────────────────────────
    user: UserContext = field(default_factory=UserContext)

    # ── Session ────────────────────────────────────────────────
    session_id: Optional[str] = None

    # ── Conversation ───────────────────────────────────────────
    conversation_history: List[Dict[str, str]] = field(default_factory=list)
    turn_count: int = 0

    # ── Arbitrary metadata ─────────────────────────────────────
    metadata: Dict[str, Any] = field(default_factory=dict)

    # ── Derived helpers ────────────────────────────────────────

    @property
    def active_text(self) -> Optional[str]:
        """
        The primary text to evaluate — phase-dependent.

        PRE_TOOL_CALL / INPUT_RECEIVED → input_text
        POST_TOOL_CALL / OUTPUT_GENERATED → output_text
        """
        if self.phase in (
            EvaluationPhase.INPUT_RECEIVED,
            EvaluationPhase.PRE_TOOL_CALL,
        ):
            return self.input_text
        return self.output_text

    @property
    def involves_tool(self) -> bool:
        return self.tool_call is not None

    @property
    def tool_name(self) -> Optional[str]:
        return self.tool_call.tool_name if self.tool_call else None
