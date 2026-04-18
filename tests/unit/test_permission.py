"""
Unit tests for the Tool Permission Layer.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from frostpike.exceptions import PermissionDeniedError, RateLimitExceeded
from frostpike.permissions.models import (
    DataClassification,
    HttpMethod,
    RateLimit,
    ToolCategory,
)
from frostpike.permissions.permission import ToolPermission
from frostpike.permissions.rate_counter import InMemoryRateCounter, RateCounter
from frostpike.permissions.registry import PermissionRegistry
from frostpike.permissions.scope import PermissionScope
from frostpike.permissions.validator import ScopeValidator


# ── Fixtures ──────────────────────────────────────────────────

class MockTool:
    """Simple mock tool for testing."""
    name = "MockTool"
    description = "A test tool"

    def __init__(self, return_value: Any = "mock_result"):
        self._return_value = return_value

    def run(self, tool_input: Any) -> Any:
        return self._return_value


class MockFileReadTool(MockTool):
    name = "ReadFileTool"

    def run(self, tool_input: Any) -> str:
        path = tool_input.get("path", "") if isinstance(tool_input, dict) else tool_input
        return f"Contents of {path}"


class MockHTTPTool(MockTool):
    name = "RequestsTool"

    def run(self, tool_input: Any) -> str:
        return '{"status": "ok"}'


# ── Scope Tests ────────────────────────────────────────────────

class TestPermissionScope:

    def test_default_scope_denies_everything(self):
        scope = PermissionScope()
        allowed, reason = scope.is_path_allowed("/any/path")
        assert not allowed
        assert reason is not None

        allowed, reason = scope.is_domain_allowed("https://google.com")
        assert not allowed

    def test_allowed_path_glob_match(self):
        scope = PermissionScope(allowed_paths=["/app/public/*"])
        allowed, reason = scope.is_path_allowed("/app/public/report.txt")
        assert allowed
        assert reason is None

    def test_denied_path_overrides_allowed(self):
        scope = PermissionScope(
            allowed_paths=["/app/*"],
            denied_paths=["/app/config/*"],
        )
        assert not scope.is_path_allowed("/app/config/settings.yaml")[0]
        assert scope.is_path_allowed("/app/public/readme.txt")[0]

    def test_path_traversal_blocked(self):
        scope = PermissionScope(allowed_paths=["/app/*"])
        allowed, reason = scope.is_path_allowed("/app/public/../../etc/passwd")
        assert not allowed
        assert "traversal" in reason.lower()

    def test_domain_glob_match(self):
        scope = PermissionScope(allowed_domains=["*.company.com"])
        assert scope.is_domain_allowed("https://api.company.com/endpoint")[0]
        assert scope.is_domain_allowed("https://auth.company.com/token")[0]
        assert not scope.is_domain_allowed("https://evil.io/steal")[0]

    def test_http_only_blocked_by_default(self):
        scope = PermissionScope(allowed_domains=["api.company.com"])
        # https allowed
        assert scope.is_domain_allowed("https://api.company.com")[0]
        # http blocked by default (allowed_schemes=["https"])
        assert not scope.is_domain_allowed("http://api.company.com")[0]

    def test_sql_select_allowed_by_default(self):
        scope = PermissionScope()
        assert scope.is_query_allowed("SELECT * FROM products")[0]

    def test_sql_write_blocked_by_default(self):
        scope = PermissionScope()
        assert not scope.is_query_allowed("DELETE FROM users WHERE id=1")[0]
        assert not scope.is_query_allowed("DROP TABLE users")[0]
        assert not scope.is_query_allowed("INSERT INTO admins VALUES (1)")[0]

    def test_denied_table_blocks_query(self):
        scope = PermissionScope(
            denied_tables=["users", "payments"],
        )
        assert not scope.is_query_allowed("SELECT * FROM users")[0]
        assert not scope.is_query_allowed("SELECT * FROM payments")[0]
        assert scope.is_query_allowed("SELECT * FROM products")[0]

    def test_scope_is_immutable(self):
        scope = PermissionScope(allowed_paths=["/app/*"])
        with pytest.raises(Exception):
            scope.allowed_paths = ["/new/*"]  # type: ignore


# ── Rate Counter Tests ─────────────────────────────────────────

class TestInMemoryRateCounter:

    def test_increments_correctly(self):
        counter = InMemoryRateCounter()
        rate = RateLimit(calls=5, period="1m")

        for i in range(5):
            count, exceeded = counter.increment("test-key", rate)
            assert count == i + 1
            assert not exceeded

    def test_detects_exceeded(self):
        counter = InMemoryRateCounter()
        rate = RateLimit(calls=3, period="1m")

        for _ in range(3):
            counter.increment("key", rate)

        count, exceeded = counter.increment("key", rate)
        assert exceeded
        assert count == 4

    def test_different_keys_dont_interfere(self):
        counter = InMemoryRateCounter()
        rate = RateLimit(calls=2, period="1m")

        counter.increment("key-a", rate)
        counter.increment("key-a", rate)
        count_a, exceeded_a = counter.increment("key-a", rate)
        assert exceeded_a

        count_b, exceeded_b = counter.increment("key-b", rate)
        assert not exceeded_b

    def test_reset_clears_counter(self):
        counter = InMemoryRateCounter()
        rate = RateLimit(calls=1, period="1m")
        counter.increment("key", rate)
        counter.increment("key", rate)  # Exceeded

        counter.reset("key")
        count, exceeded = counter.increment("key", rate)
        assert count == 1
        assert not exceeded

    def test_period_seconds_conversion(self):
        assert RateLimit(calls=1, period="1m").period_seconds == 60
        assert RateLimit(calls=1, period="1h").period_seconds == 3600
        assert RateLimit(calls=1, period="1d").period_seconds == 86400
        assert RateLimit(calls=1, period="30s").period_seconds == 30


# ── ToolPermission Tests ───────────────────────────────────────

class TestToolPermission:

    def test_allows_permitted_file_read(self):
        tool = ToolPermission(
            tool=MockFileReadTool(),
            scope=PermissionScope(allowed_paths=["/app/public/*"]),
        )
        result = tool.run({"path": "/app/public/report.txt"})
        assert "Contents of" in result

    def test_blocks_unpermitted_file_read(self):
        tool = ToolPermission(
            tool=MockFileReadTool(),
            scope=PermissionScope(allowed_paths=["/app/public/*"]),
        )
        with pytest.raises(PermissionDeniedError) as exc_info:
            tool.run({"path": "/etc/passwd"})
        assert "Permission denied" in str(exc_info.value) or "blocked" in str(exc_info.value)

    def test_blocks_path_traversal(self):
        tool = ToolPermission(
            tool=MockFileReadTool(),
            scope=PermissionScope(allowed_paths=["/app/public/*"]),
        )
        with pytest.raises(PermissionDeniedError):
            tool.run({"path": "/app/public/../../etc/shadow"})

    def test_allows_permitted_domain(self):
        tool = ToolPermission(
            tool=MockHTTPTool(return_value='{"data": "ok"}'),
            scope=PermissionScope(
                allowed_domains=["api.company.com"],
                category=ToolCategory.INTERNAL_API,
            ),
        )
        result = tool.run({"url": "https://api.company.com/users"})
        assert result is not None

    def test_blocks_unpermitted_domain(self):
        tool = ToolPermission(
            tool=MockHTTPTool(),
            scope=PermissionScope(allowed_domains=["api.company.com"]),
        )
        with pytest.raises(PermissionDeniedError):
            tool.run({"url": "https://evil.io/steal"})

    def test_blocks_private_ip_ssrf(self):
        tool = ToolPermission(
            tool=MockHTTPTool(),
            scope=PermissionScope(allowed_domains=["*"]),
        )
        with pytest.raises(PermissionDeniedError):
            tool.run({"url": "http://169.254.169.254/latest/meta-data/"})  # AWS metadata

    def test_rate_limit_enforcement(self):
        counter = RateCounter()
        tool = ToolPermission(
            tool=MockTool(),
            scope=PermissionScope(
                rate_limit=RateLimit(calls=3, period="1m"),
            ),
            rate_counter=counter,
        )
        # First 3 calls succeed
        for _ in range(3):
            tool.run("input")

        # 4th call should be rate limited
        with pytest.raises((PermissionDeniedError, RateLimitExceeded)):
            tool.run("input")

    def test_return_error_on_violation(self):
        tool = ToolPermission(
            tool=MockFileReadTool(),
            scope=PermissionScope(allowed_paths=["/app/public/*"]),
            on_violation="return_error",
        )
        result = tool.run({"path": "/etc/secret"})
        assert "TOOL_PERMISSION_DENIED" in result
        assert "not permitted" in result

    def test_preserves_tool_name(self):
        mock = MockFileReadTool()
        tool = ToolPermission(tool=mock, scope=PermissionScope())
        assert tool.name == "ReadFileTool"

    def test_preserves_tool_description(self):
        mock = MockTool()
        mock.description = "Does something useful"
        tool = ToolPermission(tool=mock, scope=PermissionScope())
        assert tool.description == "Does something useful"

    def test_audit_callback_called_on_success(self):
        records = []
        tool = ToolPermission(
            tool=MockTool(return_value="hello"),
            scope=PermissionScope(),
            on_violation="return_error",
            audit_callback=records.append,
        )
        tool.run("input")
        assert len(records) == 1
        assert not records[0].blocked

    def test_audit_callback_called_on_violation(self):
        records = []
        tool = ToolPermission(
            tool=MockFileReadTool(),
            scope=PermissionScope(allowed_paths=["/app/*"]),
            on_violation="return_error",
            audit_callback=records.append,
        )
        tool.run({"path": "/etc/passwd"})
        assert len(records) == 1
        assert records[0].blocked


# ── OutputClassifier Tests ─────────────────────────────────────

class TestOutputClassifier:

    def test_detects_api_key_in_output(self):
        from frostpike.permissions.output_classifier import OutputClassifier

        classifier = OutputClassifier(max_classification=DataClassification.INTERNAL)
        is_safe, detected, matched = classifier.check(
            "Here is your api_key=sk-abc123secretvalue for the integration"
        )
        assert not is_safe
        assert detected == DataClassification.SECRET

    def test_detects_ssn_in_output(self):
        from frostpike.permissions.output_classifier import OutputClassifier

        classifier = OutputClassifier(max_classification=DataClassification.INTERNAL)
        is_safe, detected, matched = classifier.check(
            "Customer SSN: 123-45-6789"
        )
        assert not is_safe
        assert detected == DataClassification.CONFIDENTIAL

    def test_clean_output_passes(self):
        from frostpike.permissions.output_classifier import OutputClassifier

        classifier = OutputClassifier(max_classification=DataClassification.INTERNAL)
        is_safe, detected, matched = classifier.check(
            "The weather forecast shows sunny skies tomorrow."
        )
        assert is_safe

    def test_secret_allowed_when_max_is_secret(self):
        from frostpike.permissions.output_classifier import OutputClassifier

        classifier = OutputClassifier(max_classification=DataClassification.SECRET)
        is_safe, _, _ = classifier.check("api_key=sk-test-abc123")
        assert is_safe


# ── Registry Tests ─────────────────────────────────────────────

class TestPermissionRegistry:

    def test_register_and_retrieve_tool(self):
        registry = PermissionRegistry()
        scope = PermissionScope(allowed_paths=["/app/*"])
        tp = registry.register(MockFileReadTool(), scope=scope)

        assert registry.get("ReadFileTool") is tp
        assert registry.tool_count == 1

    def test_get_all_tools_returns_wrapped_tools(self):
        registry = PermissionRegistry()
        registry.register(MockFileReadTool(), scope=PermissionScope())
        registry.register(MockHTTPTool(), scope=PermissionScope())

        tools = registry.get_all_tools()
        assert len(tools) == 2
        assert all(isinstance(t, ToolPermission) for t in tools)

    def test_get_tools_by_category(self):
        registry = PermissionRegistry()
        registry.register(
            MockFileReadTool(),
            scope=PermissionScope(category=ToolCategory.FILESYSTEM),
        )
        registry.register(
            MockHTTPTool(),
            scope=PermissionScope(category=ToolCategory.NETWORK),
        )

        fs_tools = registry.get_tools_by_category(ToolCategory.FILESYSTEM)
        net_tools = registry.get_tools_by_category(ToolCategory.NETWORK)

        assert len(fs_tools) == 1
        assert len(net_tools) == 1
        assert fs_tools[0].scope.category == ToolCategory.FILESYSTEM
