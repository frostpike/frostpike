"""
Auto-wrap LangChain tools with default PermissionScopes.

Automatically assigns sensible default scopes based on
tool type/name detection heuristics.
"""

from __future__ import annotations

from typing import Any, List

from frostpike.permissions.models import HttpMethod, RateLimit, ToolCategory
from frostpike.permissions.permission import ToolPermission
from frostpike.permissions.scope import PermissionScope


# ── Default scope heuristics by tool name ─────────────────────

def _infer_scope(tool: Any) -> PermissionScope:
    """Infer a default PermissionScope based on tool type/name."""
    name = getattr(tool, "name", tool.__class__.__name__).lower()

    # Filesystem tools
    if any(k in name for k in ("file", "read", "write", "directory")):
        return PermissionScope(
            category=ToolCategory.FILESYSTEM,
            allowed_paths=["/tmp/*", "/app/public/*"],
            denied_paths=["*.env", "*.key", "*.pem", "/etc/*", "/root/*"],
            allow_write=False,
            allow_delete=False,
            rate_limit=RateLimit(calls=100, period="1h"),
        )

    # HTTP/request tools
    if any(k in name for k in ("request", "http", "api", "fetch", "get", "post")):
        return PermissionScope(
            category=ToolCategory.NETWORK,
            allowed_domains=["*"],  # Permissive default — override in production
            denied_domains=["169.254.169.254", "metadata.google.internal"],
            allowed_methods=[HttpMethod.GET, HttpMethod.POST],
            allowed_schemes=["https"],
            max_response_size_kb=1024,
            rate_limit=RateLimit(calls=50, period="1h"),
        )

    # Database/SQL tools
    if any(k in name for k in ("sql", "database", "db", "query")):
        return PermissionScope(
            category=ToolCategory.DATABASE,
            allowed_query_prefixes=["SELECT", "WITH"],
            max_result_rows=100,
            rate_limit=RateLimit(calls=100, period="1h"),
        )

    # Search tools
    if any(k in name for k in ("search", "google", "bing", "serp", "wiki")):
        return PermissionScope(
            category=ToolCategory.SEARCH,
            allowed_domains=["*"],
            allowed_methods=[HttpMethod.GET],
            max_response_size_kb=512,
            rate_limit=RateLimit(calls=30, period="1h"),
        )

    # Email tools
    if any(k in name for k in ("email", "mail", "gmail", "smtp")):
        return PermissionScope(
            category=ToolCategory.EMAIL,
            rate_limit=RateLimit(calls=10, period="1h"),
        )

    # Default — most restrictive
    return PermissionScope(
        category=ToolCategory.UNKNOWN,
        rate_limit=RateLimit(calls=50, period="1h"),
    )


def auto_wrap_tools(tools: List[Any]) -> List[Any]:
    """
    Automatically wrap a list of tools with inferred PermissionScopes.

    Tools that are already ToolPermission instances are left unchanged.

    Usage:
        secured = auto_wrap_tools([search_tool, file_tool, api_tool])
        executor = AgentExecutor(agent=agent, tools=secured)
    """
    wrapped = []
    for tool in tools:
        if isinstance(tool, ToolPermission):
            wrapped.append(tool)
        else:
            scope = _infer_scope(tool)
            wrapped.append(
                ToolPermission(
                    tool=tool,
                    scope=scope,
                    on_violation="return_error",  # LLM-friendly — don't crash
                )
            )
    return wrapped
