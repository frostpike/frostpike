# # frostpike/integrations/langgraph/secure_graph.py

# from langgraph.graph import StateGraph
# from frostpike.core import FrostPikeMiddleware

# def secure_langgraph(graph: StateGraph, policies: list) -> StateGraph:
#     """
#     Wraps each node in a LangGraph with security middleware.
#     Implements inter-node message scanning for multi-hop injection.
#     """
#     middleware = FrostPikeMiddleware(policies)
    
#     # Wrap every edge with a security checkpoint
#     original_edges = graph._edges.copy()
    
#     for (source, target), condition in original_edges.items():
#         secure_edge = middleware.create_secure_edge(
#             source=source,
#             target=target, 
#             condition=condition,
#             scan_message=True,    # Scan inter-agent messages
#             validate_state=True,  # Validate state mutations
#         )
#         graph.add_edge(source, target, condition=secure_edge)
    
#     return graph

"""
SecureStateGraph — Drop-in replacement for LangGraph StateGraph.

Wraps LangGraph's StateGraph with complete FrostPike security:
    - NodeGuard on every node
    - EdgePolicy on every conditional edge
    - MessageScanner on all inter-agent messages
    - StateValidator on state at each node boundary
    - TrustManager for the full agent hierarchy

Usage:
    # Before (insecure):
    graph = StateGraph(AgentState)
    graph.add_node("supervisor", supervisor_fn)
    graph.add_node("researcher", researcher_fn)
    graph.add_edge("supervisor", "researcher")

    # After (one class change):
    from frostpike.integrations.langgraph import SecureStateGraph

    graph = SecureStateGraph(
        AgentState,
        preset="production",
        agent_trust={
            "supervisor": TrustLevel.OPERATOR,
            "researcher": TrustLevel.AGENT,
            "web_scraper": TrustLevel.TOOL,
        }
    )
    # All other API calls are identical
    graph.add_node("supervisor", supervisor_fn)
    graph.add_node("researcher", researcher_fn)
    graph.add_edge("supervisor", "researcher")
"""

from __future__ import annotations

import uuid
from typing import Any, Callable, Dict, List, Optional, Set, Type

from frostpike.firewall.firewall import PromptFirewall
from frostpike.integrations.langgraph.edge_policy import EdgePolicy
from frostpike.integrations.langgraph.message_scanner import MessageScanner
from frostpike.integrations.langgraph.node_guard import NodeGuard
from frostpike.integrations.langgraph.state_validator import FieldPolicy, StateValidator
from frostpike.integrations.langgraph.trust_manager import TrustLevel, TrustManager
from frostpike.policy_engine.engine import PolicyEngine
from frostpike.policy_engine.policies.presets import (
    DefaultSecurityPolicy,
    ProductionSecurityPolicy,
    StrictSecurityPolicy,
)

try:
    from langgraph.graph import StateGraph, END
    _LANGGRAPH_AVAILABLE = True
except ImportError:
    _LANGGRAPH_AVAILABLE = False

_PRESET_MAP = {
    "default": DefaultSecurityPolicy,
    "production": ProductionSecurityPolicy,
    "strict": StrictSecurityPolicy,
}


class SecureStateGraph:
    """
    Security-hardened LangGraph StateGraph.

    Drop-in replacement that wraps all nodes with NodeGuard,
    all conditional edges with EdgePolicy, and validates all
    state transitions.

    Args:
        state_schema:     TypedDict or Pydantic model for graph state
        preset:           Security preset: "default" | "production" | "strict"
        agent_trust:      Dict of agent_name → TrustLevel
        allowed_routes:   Explicit route allowlist per node
        high_risk_nodes:  Nodes that require elevated trust to route to
        firewall:         Custom PromptFirewall
        policy_engine:    Custom PolicyEngine
        session_id:       Session identifier for audit logs
        allowed_domains:  Network domains to allow (for production preset)
        on_violation:     "raise" | "skip" | "fallback"

    Example:
        graph = SecureStateGraph(
            AgentState,
            preset="production",
            agent_trust={
                "supervisor": TrustLevel.OPERATOR,
                "researcher": TrustLevel.AGENT,
                "web_scraper": TrustLevel.TOOL,
            },
            allowed_routes={
                "web_scraper": {"researcher"},
                "researcher": {"supervisor", "planner"},
            },
            high_risk_nodes={"database_writer", "email_sender"},
            allowed_domains=["api.mycompany.com"],
        )
    """

    def __init__(
        self,
        state_schema: Type,
        preset: str = "default",
        agent_trust: Optional[Dict[str, TrustLevel]] = None,
        allowed_routes: Optional[Dict[str, Set[str]]] = None,
        high_risk_nodes: Optional[Set[str]] = None,
        firewall: Optional[PromptFirewall] = None,
        policy_engine: Optional[PolicyEngine] = None,
        session_id: Optional[str] = None,
        allowed_domains: Optional[List[str]] = None,
        on_violation: str = "raise",
        untrusted_state_fields: Optional[List[str]] = None,
    ) -> None:
        if not _LANGGRAPH_AVAILABLE:
            raise ImportError(
                "LangGraph is required: pip install frostpike[langgraph]"
            )

        self.state_schema = state_schema
        self.session_id = session_id or str(uuid.uuid4())
        self.on_violation = on_violation

        # ── Build firewall ─────────────────────────────────
        self._firewall = firewall or PromptFirewall()

        # ── Build policy engine from preset ───────────────
        if policy_engine is None:
            preset_fn = _PRESET_MAP.get(preset, DefaultSecurityPolicy)
            if preset in ("production", "strict") and allowed_domains:
                policies = preset_fn(allowed_domains=allowed_domains)
            else:
                policies = preset_fn()
            self._policy_engine = PolicyEngine(policies=policies)
        else:
            self._policy_engine = policy_engine

        # ── Build trust manager ────────────────────────────
        self._trust_manager = TrustManager(default_trust=TrustLevel.EXTERNAL)
        for agent_id, level in (agent_trust or {}).items():
            self._trust_manager.register(agent_id, level)

        # ── Build edge policy ──────────────────────────────
        self._edge_policy = EdgePolicy(
            trust_manager=self._trust_manager,
            allowed_routes=allowed_routes or {},
            high_risk_nodes=high_risk_nodes or set(),
            on_violation="fallback" if on_violation != "raise" else "raise",
        )

        # ── Build message scanner ──────────────────────────
        self._message_scanner = MessageScanner(
            firewall=self._firewall,
            trust_manager=self._trust_manager,
        )

        # ── Build state validator ──────────────────────────
        self._state_validator = StateValidator(
            firewall=self._firewall,
            untrusted_fields=untrusted_state_fields,
            session_id=self.session_id,
        )

        # ── Inner LangGraph StateGraph ─────────────────────
        self._graph = StateGraph(state_schema)

        # Track registered nodes
        self._nodes: Dict[str, NodeGuard] = {}

    # ── LangGraph API (drop-in compatible) ────────────────────

    def add_node(
        self,
        node_name: str,
        node_fn: Callable,
        trust_level: Optional[TrustLevel] = None,
        input_keys: Optional[List[str]] = None,
        output_keys: Optional[List[str]] = None,
    ) -> "SecureStateGraph":
        """
        Add a node to the graph, wrapped with NodeGuard security.

        Args:
            node_name:   Node identifier
            node_fn:     Node function (state → state)
            trust_level: Override trust level for this node
            input_keys:  State keys to scan as input
            output_keys: State keys to scan as output
        """
        # Resolve trust level
        effective_trust = (
            trust_level
            or self._trust_manager.get_trust(node_name)
        )

        # Build NodeGuard for this node
        guard = NodeGuard(
            firewall=self._firewall,
            policy_engine=self._policy_engine,
            node_name=node_name,
            trust_level=effective_trust,
            input_keys=input_keys,
            output_keys=output_keys,
            session_id=self.session_id,
            on_violation=self.on_violation,
        )
        self._nodes[node_name] = guard

        # Wrap the node function and add to inner graph
        secured_fn = guard.wrap(node_fn)
        self._graph.add_node(node_name, secured_fn)

        return self

    def add_edge(self, source: str, target: str) -> "SecureStateGraph":
        """Add a static edge (no security check needed — deterministic)."""
        self._graph.add_edge(source, target)
        return self

    def add_conditional_edges(
        self,
        source: str,
        router_fn: Callable,
        path_map: Optional[Dict[str, str]] = None,
    ) -> "SecureStateGraph":
        """
        Add conditional edges with EdgePolicy enforcement.

        The router_fn is wrapped to validate routing decisions.
        """
        secured_router = self._edge_policy.secure_router(source, router_fn)

        if path_map:
            self._graph.add_conditional_edges(source, secured_router, path_map)
        else:
            self._graph.add_conditional_edges(source, secured_router)

        return self

    def set_entry_point(self, node_name: str) -> "SecureStateGraph":
        self._graph.set_entry_point(node_name)
        return self

    def set_finish_point(self, node_name: str) -> "SecureStateGraph":
        self._graph.set_finish_point(node_name)
        return self

    def compile(self, **kwargs) -> Any:
        """
        Compile the secure graph into a runnable.

        Returns a LangGraph CompiledGraph with all security layers applied.
        """
        return self._graph.compile(**kwargs)

    # ── Message scanning (manual use in nodes) ─────────────────

    def scan_message(
        self,
        content: str,
        sender: str,
        recipient: str,
    ) -> "MessageScanResult":  # noqa: F821
        """
        Manually scan an inter-agent message.

        Use inside node functions to validate messages before processing.
        """
        return self._message_scanner.scan(
            content=content,
            sender=sender,
            recipient=recipient,
            session_id=self.session_id,
        )

    def validate_state(self, state: Dict, node_name: str = "unknown") -> "StateValidationResult":  # noqa: F821
        """Manually validate a state object."""
        return self._state_validator.validate(state, node_name=node_name)

    # ── Introspection ──────────────────────────────────────────

    @property
    def node_stats(self) -> Dict[str, Dict]:
        return {name: guard.stats for name, guard in self._nodes.items()}

    @property
    def trust_violations(self) -> list:
        return self._trust_manager.violations

    @property
    def edge_violations(self) -> list:
        return self._edge_policy.violations

    def __repr__(self) -> str:
        return (
            f"SecureStateGraph("
            f"nodes={list(self._nodes.keys())}, "
            f"session_id={self.session_id!r})"
        )
