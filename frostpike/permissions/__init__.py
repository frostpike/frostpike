"""
FrostPike Tool Permission Layer

OAuth-style permission scopes for agent tools.

Usage:
    from frostpike.permissions import ToolPermission, PermissionScope
    from langchain.tools import ReadFileTool

    secure_tool = ToolPermission(
        tool=ReadFileTool(),
        scope=PermissionScope(
            allowed_paths=["/app/public/*"],
            denied_paths=["/etc/*", "*.env"],
            rate_limit="50/hour",
        )
    )
"""

from frostpike.permissions.scope import PermissionScope
from frostpike.permissions.permission import ToolPermission
from frostpike.permissions.registry import PermissionRegistry
from frostpike.permissions.validator import ScopeValidator
from frostpike.permissions.rate_counter import RateCounter

__all__ = [
    "PermissionScope",
    "ToolPermission",
    "PermissionRegistry",
    "ScopeValidator",
    "RateCounter",
]
