"""
PermissionScope — defines what a tool is allowed to do.

This is the core of the Tool Permission Layer.
Every tool wrapped with ToolPermission must have a PermissionScope
that explicitly declares its allowed operations.

Design philosophy:
    - Default DENY everything
    - Explicitly ALLOW only what is needed
    - Scope is immutable after creation (frozen Pydantic model)

Analogy: OAuth scopes for tools.
    read:files:/app/public/*   — like "read:profile"
    write:files:/app/output/*  — like "write:posts"
    http:GET:api.company.com   — like "read:feed"
"""

from __future__ import annotations

import fnmatch
import re
from typing import List, Optional, Set
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator, model_validator

from frostpike.permissions.models import (
    DataClassification,
    HttpMethod,
    RateLimit,
    ToolCategory,
)


class PermissionScope(BaseModel):
    """
    Defines the complete permission boundary for a single tool.

    All fields default to the most restrictive setting.
    You must explicitly grant permissions.

    Example — minimal read-only file tool:
        scope = PermissionScope(
            allowed_paths=["/app/public/*"],
        )

    Example — scoped HTTP tool:
        scope = PermissionScope(
            allowed_domains=["api.stripe.com", "api.sendgrid.com"],
            allowed_methods=[HttpMethod.POST],
            max_response_size_kb=256,
            rate_limit=RateLimit(calls=100, period="1h"),
        )

    Example — database query tool:
        scope = PermissionScope(
            allowed_query_prefixes=["SELECT"],   # No writes
            denied_tables=["users", "payments"],
            max_result_rows=100,
            max_data_classification=DataClassification.INTERNAL,
        )
    """

    model_config = {"frozen": True}  # Immutable after creation

    # ── Identity ───────────────────────────────────────────────
    name: Optional[str] = Field(
        default=None,
        description="Human-readable name for this scope (for logging)",
    )
    category: ToolCategory = Field(
        default=ToolCategory.UNKNOWN,
        description="Tool category for policy-level classification",
    )

    # ── Filesystem Permissions ─────────────────────────────────
    allowed_paths: List[str] = Field(
        default_factory=list,
        description=(
            "Glob patterns for allowed filesystem paths. "
            "Empty = no filesystem access."
        ),
    )
    denied_paths: List[str] = Field(
        default_factory=list,
        description=(
            "Glob patterns that are ALWAYS denied, even if in allowed_paths. "
            "Deny takes precedence over allow."
        ),
    )
    allow_read: bool = Field(default=True)
    allow_write: bool = Field(default=False)
    allow_delete: bool = Field(default=False)
    max_file_size_mb: int = Field(
        default=10,
        ge=0,
        description="Maximum file size the tool can read/write (MB)",
    )

    # ── Network Permissions ────────────────────────────────────
    allowed_domains: List[str] = Field(
        default_factory=list,
        description=(
            "Exact domains or glob patterns the tool can reach. "
            "Supports wildcards: '*.company.com'. "
            "Empty = no network access."
        ),
    )
    denied_domains: List[str] = Field(
        default_factory=list,
        description="Domains that are ALWAYS blocked.",
    )
    allowed_methods: List[HttpMethod] = Field(
        default_factory=lambda: [HttpMethod.GET],
        description="Allowed HTTP methods",
    )
    allowed_schemes: List[str] = Field(
        default_factory=lambda: ["https"],
        description="Allowed URL schemes (https only by default)",
    )
    max_response_size_kb: int = Field(
        default=512,
        ge=0,
        description="Maximum HTTP response size the tool can receive (KB)",
    )
    allow_redirects: bool = Field(
        default=False,
        description="Whether to follow HTTP redirects",
    )

    # ── Database Permissions ───────────────────────────────────
    allowed_query_prefixes: List[str] = Field(
        default_factory=lambda: ["SELECT"],
        description="SQL statement prefixes allowed (e.g. SELECT, WITH)",
    )
    denied_tables: List[str] = Field(
        default_factory=list,
        description="Table names the tool cannot access",
    )
    max_result_rows: int = Field(
        default=100,
        ge=0,
        description="Maximum rows a query can return",
    )

    # ── Argument Validation ────────────────────────────────────
    arg_schema: Optional[dict] = Field(
        default=None,
        description="JSON Schema to validate tool arguments against",
    )
    denied_arg_patterns: List[str] = Field(
        default_factory=list,
        description=(
            "Regex patterns that must NOT appear in any argument value. "
            "Useful for blocking path traversal, shell injection, etc."
        ),
    )
    max_arg_length: int = Field(
        default=10_000,
        ge=0,
        description="Maximum length of any single argument value",
    )

    # ── Rate Limiting ──────────────────────────────────────────
    rate_limit: Optional[RateLimit] = Field(
        default=None,
        description="Rate limit for this tool. None = unlimited.",
    )

    # ── Data Classification ────────────────────────────────────
    max_data_classification: DataClassification = Field(
        default=DataClassification.INTERNAL,
        description=(
            "Maximum data sensitivity this tool is permitted to handle. "
            "Tool outputs above this level will be blocked."
        ),
    )

    # ── Execution ──────────────────────────────────────────────
    require_sandbox: bool = Field(
        default=False,
        description="Whether tool execution must be sandboxed",
    )
    timeout_seconds: int = Field(
        default=30,
        ge=1,
        description="Maximum execution time for a single tool call",
    )

    # ── Validators ─────────────────────────────────────────────

    @field_validator("denied_arg_patterns")
    @classmethod
    def compile_arg_patterns(cls, patterns: List[str]) -> List[str]:
        """Validate that denied_arg_patterns are valid regex."""
        for pattern in patterns:
            try:
                re.compile(pattern)
            except re.error as e:
                raise ValueError(
                    f"Invalid regex in denied_arg_patterns {pattern!r}: {e}"
                ) from e
        return patterns

    @field_validator("allowed_schemes")
    @classmethod
    def validate_schemes(cls, schemes: List[str]) -> List[str]:
        safe_schemes = {"https", "http"}
        for scheme in schemes:
            if scheme not in safe_schemes:
                raise ValueError(
                    f"Unsupported scheme {scheme!r}. "
                    f"Only 'https' and 'http' are supported."
                )
        return schemes

    # ── Path permission checks ─────────────────────────────────

    def is_path_allowed(self, path: str) -> tuple[bool, Optional[str]]:
        """
        Check if a filesystem path is permitted by this scope.

        Returns:
            (allowed: bool, reason: Optional[str])
        """
        # Normalize path separators
        normalized = path.replace("\\", "/")

        # Check explicit denies first (deny overrides allow)
        for denied_pattern in self.denied_paths:
            if fnmatch.fnmatch(normalized, denied_pattern):
                return False, f"Path matches denied pattern: {denied_pattern!r}"

        # Check path traversal attempt
        if ".." in normalized:
            return False, "Path traversal attempt detected (..)"

        # Must match at least one allowed pattern
        if not self.allowed_paths:
            return False, "No filesystem paths are allowed by this scope"

        for allowed_pattern in self.allowed_paths:
            if fnmatch.fnmatch(normalized, allowed_pattern):
                return True, None

        return False, (
            f"Path {path!r} does not match any allowed pattern: "
            f"{self.allowed_paths}"
        )

    # ── Domain permission checks ───────────────────────────────

    def is_domain_allowed(self, url: str) -> tuple[bool, Optional[str]]:
        """
        Check if a URL's domain is permitted by this scope.

        Returns:
            (allowed: bool, reason: Optional[str])
        """
        try:
            parsed = urlparse(url)
        except Exception:
            return False, f"Could not parse URL: {url!r}"

        scheme = parsed.scheme.lower()
        domain = parsed.netloc.lower()

        # Remove port from domain for matching
        domain_no_port = domain.split(":")[0]

        # Check scheme
        if scheme not in self.allowed_schemes:
            return False, f"URL scheme {scheme!r} not allowed. Allowed: {self.allowed_schemes}"

        # Check explicit domain denies
        for denied in self.denied_domains:
            if fnmatch.fnmatch(domain_no_port, denied.lower()):
                return False, f"Domain {domain!r} is explicitly denied"

        # Must match an allowed domain
        if not self.allowed_domains:
            return False, "No network access is allowed by this scope"

        for allowed in self.allowed_domains:
            if fnmatch.fnmatch(domain_no_port, allowed.lower()):
                return True, None

        return False, (
            f"Domain {domain!r} not in allowed domains: {self.allowed_domains}"
        )

    def is_method_allowed(self, method: str) -> tuple[bool, Optional[str]]:
        """Check if an HTTP method is permitted."""
        try:
            http_method = HttpMethod(method.upper())
        except ValueError:
            return False, f"Unknown HTTP method: {method!r}"

        if http_method not in self.allowed_methods:
            return False, (
                f"HTTP method {method!r} not allowed. "
                f"Allowed: {[m.value for m in self.allowed_methods]}"
            )
        return True, None

    def is_query_allowed(self, query: str) -> tuple[bool, Optional[str]]:
        """Check if a SQL query is allowed by this scope."""
        query_stripped = query.strip().upper()

        # Check for denied tables
        for table in self.denied_tables:
            # Simple heuristic — proper SQL parsing in production
            if re.search(rf"\b{re.escape(table.upper())}\b", query_stripped):
                return False, f"Access to table {table!r} is denied by this scope"

        # Check allowed query prefixes
        if self.allowed_query_prefixes:
            allowed = any(
                query_stripped.startswith(prefix.upper())
                for prefix in self.allowed_query_prefixes
            )
            if not allowed:
                return False, (
                    f"Query type not allowed. "
                    f"Allowed prefixes: {self.allowed_query_prefixes}"
                )

        return True, None

    def __repr__(self) -> str:
        parts = []
        if self.allowed_paths:
            parts.append(f"paths={self.allowed_paths}")
        if self.allowed_domains:
            parts.append(f"domains={self.allowed_domains}")
        if self.rate_limit:
            parts.append(f"rate_limit={self.rate_limit}")
        return f"PermissionScope({', '.join(parts) or 'no_permissions'})"
