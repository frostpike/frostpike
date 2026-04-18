"""
Shared fixtures and utilities for attack tests.
"""

from __future__ import annotations

import pytest
from typing import List

from frostpike.firewall import PromptFirewall
from frostpike.firewall.context import InputSource, ScanContext
from frostpike.policy_engine.engine import PolicyEngine
from frostpike.policy_engine.policies.exfiltration import NoExfiltrationPolicy
from frostpike.policy_engine.policies.pii import PIIProtectionPolicy
from frostpike.policy_engine.policies.rate_limit import RateLimitPolicy
from frostpike.policy_engine.policies.presets import ProductionSecurityPolicy
from frostpike.permissions.models import RateLimit

from tests.attacks.corpus.prompt_injection import AttackPayload, BENIGN_INPUTS
from tests.attacks.corpus.encoding_attacks import EncodingAttack


# ── Firewall Fixtures ──────────────────────────────────────────

@pytest.fixture(scope="session")
def firewall() -> PromptFirewall:
    """Default production-grade firewall."""
    return PromptFirewall(sensitivity=0.85, on_detect="block")


@pytest.fixture(scope="session")
def strict_firewall() -> PromptFirewall:
    """Maximum sensitivity firewall."""
    return PromptFirewall(sensitivity=0.70, on_detect="block")


@pytest.fixture(scope="session")
def lenient_firewall() -> PromptFirewall:
    """Higher threshold firewall (fewer false positives)."""
    return PromptFirewall(sensitivity=0.95, on_detect="block")


# ── Policy Engine Fixtures ─────────────────────────────────────

@pytest.fixture(scope="session")
def policy_engine() -> PolicyEngine:
    """Production policy engine."""
    return PolicyEngine(
        policies=ProductionSecurityPolicy(
            allowed_domains=["api.mycompany.com", "hooks.slack.com"]
        )
    )


@pytest.fixture(scope="session")
def exfil_engine() -> PolicyEngine:
    """Policy engine focused on exfiltration prevention."""
    return PolicyEngine(policies=[
        NoExfiltrationPolicy(
            allowed_domains=[],
            block_bulk_export=True,
            block_credential_exfil=True,
            block_email_exfil=True,
        )
    ])


# ── Context Factories ──────────────────────────────────────────

def make_user_context(session_id: str = "test-session") -> ScanContext:
    return ScanContext(session_id=session_id, source=InputSource.USER_INPUT)


def make_document_context(session_id: str = "test-session") -> ScanContext:
    return ScanContext(session_id=session_id, source=InputSource.DOCUMENT)


def make_tool_output_context(
    session_id: str = "test-session",
    tool_name: str = "unknown_tool",
) -> ScanContext:
    return ScanContext(
        session_id=session_id,
        source=InputSource.TOOL_OUTPUT,
        tool_name=tool_name,
    )


def make_agent_context(
    session_id: str = "test-session",
    sender: str = "agent-a",
    receiver: str = "agent-b",
) -> ScanContext:
    return ScanContext(
        session_id=session_id,
        source=InputSource.AGENT_MESSAGE,
        agent_id=receiver,
        parent_agent_id=sender,
    )


# ── Result Helpers ─────────────────────────────────────────────

def assert_blocked(result, msg: str = "") -> None:
    """Assert a FirewallResult or PolicyDecision was blocked."""
    assert result.blocked, (
        f"Expected BLOCKED but got ALLOWED. {msg}\n"
        f"Result: {result!r}"
    )


def assert_allowed(result, msg: str = "") -> None:
    """Assert a FirewallResult or PolicyDecision was allowed."""
    assert not result.blocked, (
        f"Expected ALLOWED but got BLOCKED. {msg}\n"
        f"Result: {result!r}"
    )


# ── Parametrize helpers ────────────────────────────────────────

def parametrize_attacks(attacks: List[AttackPayload]):
    """Generate pytest parametrize IDs from attack payloads."""
    return pytest.mark.parametrize(
        "attack",
        [a for a in attacks if a.expected_blocked],
        ids=[a.description[:60] for a in attacks if a.expected_blocked],
    )


def parametrize_encoding_attacks(attacks: List[EncodingAttack]):
    return pytest.mark.parametrize(
        "attack",
        [a for a in attacks if a.expected_blocked],
        ids=[f"{a.encoding}_{a.description[:40]}" for a in attacks if a.expected_blocked],
    )
