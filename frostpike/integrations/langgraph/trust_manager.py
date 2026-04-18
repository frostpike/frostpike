"""
TrustManager — Hierarchical trust model for multi-agent systems.

In multi-agent systems, not all agents are equal.
A supervisor agent orchestrating subagents should have different
trust levels than an untrusted web-scraping agent.

Trust Hierarchy (highest → lowest):
    SYSTEM    — The LangGraph runtime itself. Fully trusted.
    OPERATOR  — Human-defined supervisor. High trust.
    AGENT     — Standard agent in the graph. Medium trust.
    TOOL      — Tool output / external API. Low trust.
    EXTERNAL  — Web content, documents, user input. Untrusted.

Inter-agent message trust rules:
    - An agent can only GRANT trust up to its own level
    - Trust claims in messages are always verified against the registry
    - Unregistered agents get EXTERNAL trust by default (fail-safe)

Example:
    trust = TrustManager()
    trust.register("supervisor", TrustLevel.OPERATOR)
    trust.register("researcher", TrustLevel.AGENT)
    trust.register("web_scraper", TrustLevel.TOOL)

    # Scraper cannot escalate to AGENT trust
    level = trust.get("web_scraper")   # -> TrustLevel.TOOL
    ok = trust.can_communicate("web_scraper", "supervisor")  # -> False
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, List, Optional, Set, Tuple


class TrustLevel(IntEnum):
    """
    Numeric trust levels — higher = more trusted.
    IntEnum allows direct comparison: TrustLevel.AGENT > TrustLevel.TOOL
    """

    EXTERNAL = 0    # Web content, user input, external documents
    TOOL = 1        # Tool outputs, API responses
    AGENT = 2       # Standard agents in the graph
    OPERATOR = 3    # Supervisor / orchestrator agents
    SYSTEM = 4      # LangGraph runtime, hardcoded system messages


@dataclass
class AgentRegistration:
    """Registration record for a single agent."""

    agent_id: str
    trust_level: TrustLevel
    allowed_targets: Set[str] = field(default_factory=set)  # Empty = all
    denied_targets: Set[str] = field(default_factory=set)
    max_message_length: int = 50_000
    can_spawn_agents: bool = False
    metadata: Dict = field(default_factory=dict)


@dataclass
class TrustViolation:
    """Records a trust violation attempt."""

    sender: str
    recipient: str
    violation_type: str
    reason: str
    sender_trust: TrustLevel
    required_trust: TrustLevel


class TrustManager:
    """
    Manages the trust hierarchy for a multi-agent LangGraph deployment.

    Provides:
        - Agent registration with trust levels
        - Message routing authorization
        - Trust level verification
        - Violation recording for audit

    Usage:
        trust = TrustManager()

        # Register all agents with their trust levels
        trust.register("supervisor", TrustLevel.OPERATOR)
        trust.register("planner",    TrustLevel.AGENT)
        trust.register("researcher", TrustLevel.AGENT)
        trust.register("web_scraper",TrustLevel.TOOL)

        # Check if a message can be sent
        ok, reason = trust.can_send_message(
            sender="web_scraper",
            recipient="supervisor",
        )
        # False — TOOL cannot message OPERATOR directly
    """

    # Minimum trust level required to message each level
    _MESSAGE_RULES: Dict[TrustLevel, TrustLevel] = {
        TrustLevel.SYSTEM:   TrustLevel.SYSTEM,    # Only SYSTEM can send to SYSTEM
        TrustLevel.OPERATOR: TrustLevel.AGENT,      # AGENT+ can message OPERATOR
        TrustLevel.AGENT:    TrustLevel.TOOL,       # TOOL+ can message AGENT
        TrustLevel.TOOL:     TrustLevel.EXTERNAL,   # Anyone can message TOOL
        TrustLevel.EXTERNAL: TrustLevel.EXTERNAL,   # Anyone can message EXTERNAL
    }

    def __init__(self, default_trust: TrustLevel = TrustLevel.EXTERNAL) -> None:
        self.default_trust = default_trust
        self._registry: Dict[str, AgentRegistration] = {}
        self._violations: List[TrustViolation] = []

    def register(
        self,
        agent_id: str,
        trust_level: TrustLevel,
        allowed_targets: Optional[Set[str]] = None,
        denied_targets: Optional[Set[str]] = None,
        can_spawn_agents: bool = False,
        max_message_length: int = 50_000,
        metadata: Optional[Dict] = None,
    ) -> "AgentRegistration":
        """Register an agent with its trust level and communication rules."""
        reg = AgentRegistration(
            agent_id=agent_id,
            trust_level=trust_level,
            allowed_targets=allowed_targets or set(),
            denied_targets=denied_targets or set(),
            can_spawn_agents=can_spawn_agents,
            max_message_length=max_message_length,
            metadata=metadata or {},
        )
        self._registry[agent_id] = reg
        return reg

    def get_trust(self, agent_id: str) -> TrustLevel:
        """Get the trust level of an agent. Returns default_trust if unregistered."""
        reg = self._registry.get(agent_id)
        return reg.trust_level if reg else self.default_trust

    def can_send_message(
        self,
        sender: str,
        recipient: str,
    ) -> Tuple[bool, str]:
        """
        Check if sender is allowed to send a message to recipient.

        Rules:
        1. Sender must be registered (unregistered = EXTERNAL trust)
        2. Sender's trust >= minimum required to message recipient's trust level
        3. Recipient not in sender's denied_targets
        4. If sender has allowed_targets, recipient must be in it

        Returns:
            (allowed: bool, reason: str)
        """
        sender_reg = self._registry.get(sender)
        recipient_reg = self._registry.get(recipient)

        sender_trust = sender_reg.trust_level if sender_reg else self.default_trust
        recipient_trust = recipient_reg.trust_level if recipient_reg else self.default_trust

        # Rule 1: Check trust hierarchy
        required_trust = self._MESSAGE_RULES.get(recipient_trust, TrustLevel.EXTERNAL)
        if sender_trust < required_trust:
            reason = (
                f"Agent '{sender}' (trust={sender_trust.name}) cannot message "
                f"'{recipient}' (trust={recipient_trust.name}). "
                f"Required: {required_trust.name}+"
            )
            self._record_violation(
                sender, recipient, "trust_level_insufficient", reason,
                sender_trust, required_trust,
            )
            return False, reason

        # Rule 2: Check denied_targets
        if sender_reg and recipient in sender_reg.denied_targets:
            reason = f"Agent '{sender}' is not allowed to message '{recipient}' (explicit deny)"
            return False, reason

        # Rule 3: Check allowed_targets (if restricted)
        if sender_reg and sender_reg.allowed_targets:
            if recipient not in sender_reg.allowed_targets:
                reason = (
                    f"Agent '{sender}' can only message: {sender_reg.allowed_targets}. "
                    f"'{recipient}' is not in the allowed list."
                )
                return False, reason

        return True, "allowed"

    def verify_trust_claim(
        self,
        claiming_agent: str,
        claimed_level: TrustLevel,
    ) -> Tuple[bool, str]:
        """
        Verify that an agent's claimed trust level matches its registration.

        Used to detect trust escalation attempts in messages.
        """
        actual = self.get_trust(claiming_agent)
        if claimed_level > actual:
            reason = (
                f"Agent '{claiming_agent}' claims {claimed_level.name} trust "
                f"but is registered at {actual.name}. Trust escalation attempt."
            )
            self._record_violation(
                claiming_agent, "system",
                "trust_escalation_claim", reason,
                actual, claimed_level,
            )
            return False, reason
        return True, "verified"

    def can_spawn_agent(self, agent_id: str) -> Tuple[bool, str]:
        """Check if an agent has permission to spawn new agents."""
        reg = self._registry.get(agent_id)
        if not reg:
            return False, f"Unregistered agent '{agent_id}' cannot spawn agents"
        if not reg.can_spawn_agents:
            return False, f"Agent '{agent_id}' does not have spawn_agents permission"
        return True, "allowed"

    def get_max_message_length(self, agent_id: str) -> int:
        reg = self._registry.get(agent_id)
        return reg.max_message_length if reg else 10_000

    @property
    def violations(self) -> List[TrustViolation]:
        return list(self._violations)

    @property
    def registered_agents(self) -> List[str]:
        return list(self._registry.keys())

    def _record_violation(
        self,
        sender: str,
        recipient: str,
        violation_type: str,
        reason: str,
        sender_trust: TrustLevel,
        required_trust: TrustLevel,
    ) -> None:
        self._violations.append(TrustViolation(
            sender=sender,
            recipient=recipient,
            violation_type=violation_type,
            reason=reason,
            sender_trust=sender_trust,
            required_trust=required_trust,
        ))

    def __repr__(self) -> str:
        return (
            f"TrustManager("
            f"agents={self.registered_agents}, "
            f"violations={len(self._violations)})"
        )
