"""
FrostPike LangGraph Integration.

Provides security hardening for LangGraph multi-agent systems.

Quick start:
    from frostpike.integrations.langgraph import (
        SecureStateGraph,
        SecureSupervisor,
        TrustLevel,
        NodeGuard,
        EdgePolicy,
    )

    graph = SecureStateGraph(
        AgentState,
        preset="production",
        agent_trust={
            "supervisor": TrustLevel.OPERATOR,
            "researcher": TrustLevel.AGENT,
            "web_scraper": TrustLevel.TOOL,
        },
    )
"""

from frostpike.integrations.langgraph.secure_graph import SecureStateGraph
from frostpike.integrations.langgraph.supervisor import SecureSupervisor
from frostpike.integrations.langgraph.node_guard import NodeGuard
from frostpike.integrations.langgraph.edge_policy import EdgePolicy
from frostpike.integrations.langgraph.trust_manager import TrustLevel, TrustManager
from frostpike.integrations.langgraph.message_scanner import MessageScanner
from frostpike.integrations.langgraph.state_validator import StateValidator, FieldPolicy

__all__ = [
    "SecureStateGraph",
    "SecureSupervisor",
    "NodeGuard",
    "EdgePolicy",
    "TrustLevel",
    "TrustManager",
    "MessageScanner",
    "StateValidator",
    "FieldPolicy",
]
