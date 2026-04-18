"""
EdgePolicy — Security enforcement on LangGraph conditional edges.

LangGraph uses conditional edges to route between nodes.
EdgePolicy intercepts these routing decisions and can:
    - Block routing to high-risk nodes
    - Override routing decisions based on security state
    - Enforce allowlisted routes per trust level
    - Detect routing manipulation attacks

Attack vector this defends against:
    A compromised agent emits a routing decision that tries to
    route execution to a privileged node (e.g., "admin_panel")
    that normal agents shouldn't reach.

Usage:
    edge_policy = EdgePolicy(
        trust_manager=trust,
        allowed_routes={
            "researcher": {"supervisor", "planner"},
            "web_scraper": {"researcher"},    # Scraper can only talk to researcher
        }
    )

    # In graph definition:
    graph.add_conditional_edges(
        "researcher",
        edge_policy.secure_router(original_router_fn),
    )
"""

from __future__ import annotations

import functools
from typing import Any, Callable, Dict, Optional, Set

from frostpike.integrations.langgraph.trust_manager import TrustLevel, TrustManager


class EdgePolicy:
    """
    Enforces routing security on LangGraph conditional edges.

    Prevents compromised agents from routing execution to
    unauthorized nodes.

    Example:
        edge_policy = EdgePolicy(
            trust_manager=trust,
            allowed_routes={
                "web_scraper": {"researcher"},      # Very restricted
                "researcher":  {"supervisor", "planner"},
                "planner":     {"researcher", "executor", "__end__"},
            },
            high_risk_nodes={"admin", "database_writer", "email_sender"},
        )

        # Wrap existing router function
        graph.add_conditional_edges(
            "planner",
            edge_policy.secure_router("planner", original_router),
        )
    """

    def __init__(
        self,
        trust_manager: Optional[TrustManager] = None,
        allowed_routes: Optional[Dict[str, Set[str]]] = None,
        high_risk_nodes: Optional[Set[str]] = None,
        default_fallback_node: str = "__end__",
        on_violation: str = "fallback",  # "fallback" | "raise" | "allow"
    ) -> None:
        self._trust_manager = trust_manager or TrustManager()
        self.allowed_routes = allowed_routes or {}
        self.high_risk_nodes = high_risk_nodes or set()
        self.default_fallback_node = default_fallback_node
        self.on_violation = on_violation
        self._violations: list = []

    def secure_router(
        self,
        source_node: str,
        router_fn: Callable[[Any], str],
    ) -> Callable[[Any], str]:
        """
        Wrap a conditional edge router function with security enforcement.

        Args:
            source_node: The node making the routing decision
            router_fn:   The original routing function to wrap

        Returns:
            A secured version of router_fn that validates the routing decision.
        """

        @functools.wraps(router_fn)
        def secured_router(state: Any) -> str:
            # Get the intended next node from original router
            intended_next = router_fn(state)

            # Validate the routing decision
            allowed, reason = self._validate_route(source_node, intended_next, state)

            if allowed:
                return intended_next

            # Record violation
            self._violations.append({
                "source": source_node,
                "intended_target": intended_next,
                "reason": reason,
            })

            if self.on_violation == "raise":
                from frostpike.exceptions import PolicyViolation
                raise PolicyViolation(
                    message=f"[FrostPike] Routing blocked: {reason}",
                    policy_name="edge_policy",
                    action_attempted=f"{source_node} → {intended_next}",
                )
            elif self.on_violation == "allow":
                return intended_next

            # Default: route to fallback node
            return self.default_fallback_node

        return secured_router

    def add_allowed_route(self, source: str, target: str) -> None:
        """Dynamically add an allowed route."""
        if source not in self.allowed_routes:
            self.allowed_routes[source] = set()
        self.allowed_routes[source].add(target)

    def _validate_route(
        self,
        source: str,
        target: str,
        state: Any,
    ) -> tuple[bool, str]:
        """
        Validate that source is allowed to route to target.

        Checks:
        1. Target not in global high-risk_nodes for this source trust level
        2. Target in source's allowed_routes (if defined)
        3. Trust check: source trust >= required to reach target
        """
        source_trust = self._trust_manager.get_trust(source)
        target_trust = self._trust_manager.get_trust(target)

        # Rule 1: Low-trust agents cannot route to high-risk nodes
        if target in self.high_risk_nodes and source_trust < TrustLevel.OPERATOR:
            return False, (
                f"Agent '{source}' (trust={source_trust.name}) cannot route to "
                f"high-risk node '{target}'. Requires OPERATOR trust."
            )

        # Rule 2: Check explicit route allowlist
        allowed_targets = self.allowed_routes.get(source)
        if allowed_targets is not None:
            if target not in allowed_targets and target != "__end__":
                return False, (
                    f"Agent '{source}' is not allowed to route to '{target}'. "
                    f"Allowed: {allowed_targets | {'__end__'}}"
                )

        # Rule 3: Trust hierarchy for high-trust targets
        if target_trust >= TrustLevel.OPERATOR and source_trust < TrustLevel.OPERATOR:
            return False, (
                f"Agent '{source}' (trust={source_trust.name}) cannot route "
                f"execution to high-trust node '{target}' ({target_trust.name})"
            )

        return True, "allowed"

    @property
    def violations(self) -> list:
        return list(self._violations)

    def __repr__(self) -> str:
        return (
            f"EdgePolicy("
            f"routes={list(self.allowed_routes.keys())}, "
            f"high_risk={self.high_risk_nodes})"
        )
