"""
PermissionRegistry — Central registry of all tool permissions.

Provides:
- Tool registration and lookup
- Bulk permission application
- Category-level permission policies
- Audit callbacks wired to all tools
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from frostpike.permissions.models import ToolCallRecord, ToolCategory
from frostpike.permissions.permission import ToolPermission
from frostpike.permissions.rate_counter import RateCounter
from frostpike.permissions.scope import PermissionScope


class PermissionRegistry:
    """
    Central registry for all ToolPermissions in an agent.

    Provides a single place to:
    - Register all tools with their scopes
    - Apply category-wide policies
    - Share rate counters across tools (for global limits)
    - Wire audit callbacks to all tools

    Example:
        registry = PermissionRegistry(session_id="session-abc")

        registry.register(
            ReadFileTool(),
            scope=PermissionScope(allowed_paths=["/app/public/*"]),
        )
        registry.register(
            RequestsTool(),
            scope=PermissionScope(
                allowed_domains=["api.company.com"],
                rate_limit=RateLimit(calls=100, period="1h"),
            ),
        )

        # Use all tools (pre-wrapped with permissions)
        tools = registry.get_all_tools()
        agent = SecureAgent(model="gpt-4", tools=tools)
    """

    def __init__(
        self,
        session_id: Optional[str] = None,
        shared_rate_counter: Optional[RateCounter] = None,
        audit_callback: Optional[Callable[[ToolCallRecord], None]] = None,
        on_violation: str = "raise",
    ) -> None:
        self.session_id = session_id
        self._audit_callback = audit_callback
        self._on_violation = on_violation

        # Shared rate counter allows global limits across tools
        self._rate_counter = shared_rate_counter or RateCounter()

        # {tool_name: ToolPermission}
        self._tools: Dict[str, ToolPermission] = {}

    def register(
        self,
        tool: Any,
        scope: PermissionScope,
        name_override: Optional[str] = None,
    ) -> "ToolPermission":
        """
        Register a tool with its permission scope.

        Returns the ToolPermission wrapper for direct use.
        """
        tool_perm = ToolPermission(
            tool=tool,
            scope=scope,
            session_id=self.session_id,
            rate_counter=self._rate_counter,
            on_violation=self._on_violation,
            audit_callback=self._audit_callback,
        )
        tool_name = name_override or tool_perm.name
        self._tools[tool_name] = tool_perm
        return tool_perm

    def get(self, tool_name: str) -> Optional[ToolPermission]:
        """Get a registered ToolPermission by tool name."""
        return self._tools.get(tool_name)

    def get_all_tools(self) -> List[ToolPermission]:
        """
        Return all registered ToolPermission wrappers.

        Pass this list directly to SecureAgent or LangChain AgentExecutor.
        """
        return list(self._tools.values())

    def get_tools_by_category(self, category: ToolCategory) -> List[ToolPermission]:
        """Return all tools of a specific category."""
        return [
            tp for tp in self._tools.values()
            if tp.scope.category == category
        ]

    def apply_rate_limit_to_category(
        self,
        category: ToolCategory,
        rate_limit: "RateLimit",  # noqa: F821
    ) -> None:
        """
        Apply a rate limit to all tools in a category.
        Note: Creates new PermissionScope with updated rate_limit
        (scopes are frozen/immutable).
        """
        for name, tool_perm in list(self._tools.items()):
            if tool_perm.scope.category == category:
                new_scope = tool_perm.scope.model_copy(
                    update={"rate_limit": rate_limit}
                )
                self._tools[name] = ToolPermission(
                    tool=tool_perm._tool,
                    scope=new_scope,
                    session_id=self.session_id,
                    rate_counter=self._rate_counter,
                    on_violation=self._on_violation,
                    audit_callback=self._audit_callback,
                )

    @property
    def registered_tool_names(self) -> List[str]:
        return list(self._tools.keys())

    @property
    def tool_count(self) -> int:
        return len(self._tools)

    def __repr__(self) -> str:
        return (
            f"PermissionRegistry("
            f"tools={self.registered_tool_names}, "
            f"session_id={self.session_id!r})"
        )
