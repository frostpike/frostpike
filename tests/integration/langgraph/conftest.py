"""Shared fixtures for LangGraph integration tests."""

import pytest
from frostpike.firewall import PromptFirewall
from frostpike.policy_engine.engine import PolicyEngine
from frostpike.policy_engine.policies.presets import ProductionSecurityPolicy
from frostpike.integrations.langgraph.trust_manager import TrustLevel, TrustManager
from frostpike.integrations.langgraph.message_scanner import MessageScanner
from frostpike.integrations.langgraph.node_guard import NodeGuard
from frostpike.integrations.langgraph.edge_policy import EdgePolicy
from frostpike.integrations.langgraph.state_validator import StateValidator


@pytest.fixture(scope="session")
def firewall():
    return PromptFirewall(sensitivity=0.80)


@pytest.fixture(scope="session")
def policy_engine():
    return PolicyEngine(policies=ProductionSecurityPolicy(
        allowed_domains=["api.mycompany.com"]
    ))


@pytest.fixture(scope="session")
def trust():
    """Standard test trust hierarchy."""
    t = TrustManager()
    t.register("supervisor", TrustLevel.OPERATOR)
    t.register("planner", TrustLevel.AGENT)
    t.register("researcher", TrustLevel.AGENT)
    t.register("web_scraper", TrustLevel.TOOL)
    t.register("external_reader", TrustLevel.EXTERNAL)
    return t


@pytest.fixture(scope="session")
def scanner(firewall, trust):
    return MessageScanner(firewall=firewall, trust_manager=trust)


@pytest.fixture(scope="session")
def state_validator(firewall):
    return StateValidator(
        firewall=firewall,
        untrusted_fields=["web_content", "tool_output", "user_input"],
    )
