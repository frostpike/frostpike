"""
ScanContext — Contextual information passed to each detector.

Enables stateful detection across multi-turn conversations
and multi-agent message chains.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class InputSource(str, Enum):
    """Where the text being scanned originated."""

    USER_INPUT = "user_input"         # Direct user message
    TOOL_OUTPUT = "tool_output"       # Output from a tool call
    DOCUMENT = "document"             # Retrieved document / web page
    AGENT_MESSAGE = "agent_message"   # Message from another agent
    SYSTEM_PROMPT = "system_prompt"   # System prompt modification


@dataclass
class ConversationTurn:
    """A single turn in the conversation history."""

    role: str   # "user" | "assistant" | "tool" | "system"
    content: str
    source: InputSource = InputSource.USER_INPUT


@dataclass
class ScanContext:
    """
    Context passed to detectors during a scan.

    Provides:
    - Conversation history for multi-turn attack detection
    - Source metadata (is this from a user or a webpage?)
    - Agent identity for multi-agent trust chains
    - Session ID for audit correlation
    """

    session_id: str
    source: InputSource = InputSource.USER_INPUT
    conversation_history: List[ConversationTurn] = field(default_factory=list)
    agent_id: Optional[str] = None
    parent_agent_id: Optional[str] = None  # For multi-agent chains
    tool_name: Optional[str] = None         # If scanning tool output
    metadata: dict = field(default_factory=dict)

    @property
    def is_external_content(self) -> bool:
        """True if content came from outside the trusted application."""
        return self.source in (
            InputSource.TOOL_OUTPUT,
            InputSource.DOCUMENT,
            InputSource.AGENT_MESSAGE,
        )

    @property
    def is_multi_agent(self) -> bool:
        """True if this is a message in a multi-agent pipeline."""
        return self.source == InputSource.AGENT_MESSAGE

    @property
    def recent_turns(self) -> List[ConversationTurn]:
        """Last 10 turns for contextual analysis."""
        return self.conversation_history[-10:]

    @property
    def full_conversation_text(self) -> str:
        """Concatenated recent conversation for contextual scanning."""
        return "\n".join(
            f"{turn.role}: {turn.content}"
            for turn in self.recent_turns
        )
