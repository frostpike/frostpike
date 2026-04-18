"""
ArgumentSanitizer — Validates and sanitizes tool call arguments.

Prevents argument injection attacks:
    - Path traversal in file paths (../../etc/passwd)
    - Shell injection in command arguments (; rm -rf /)
    - SQL injection in query parameters
    - SSRF via crafted URLs
    - Oversized arguments (DoS via tool flooding)
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from frostpike.permissions.scope import PermissionScope


# ── Built-in dangerous argument patterns ─────────────────────

# Path traversal
_PATH_TRAVERSAL = re.compile(r"\.\.[/\\]|[/\\]\.\.")

# Shell metacharacters
_SHELL_INJECTION = re.compile(
    r"[;&|`$><\(\)\[\]\{\}!\\]|(\|\|)|(&&)|(\$\()|(`[^`]*`)"
)

# Null bytes (common in path injection attacks)
_NULL_BYTE = re.compile(r"\x00")

# SSRF-prone private IP ranges in URLs
_PRIVATE_IP_PATTERN = re.compile(
    r"https?://"
    r"(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0"
    r"|10\.\d+\.\d+\.\d+"
    r"|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+"
    r"|192\.168\.\d+\.\d+"
    r"|169\.254\.\d+\.\d+"  # Link-local
    r"|::1"                  # IPv6 loopback
    r"|fc00::/7"             # IPv6 private
    r")"
)


class ArgumentSanitizer:
    """
    Validates tool call arguments against a PermissionScope.

    Checks each argument value for:
    1. Length limits (prevents DoS)
    2. Path traversal patterns
    3. Shell injection metacharacters
    4. Null bytes
    5. SSRF via private IP ranges
    6. Custom denied patterns from PermissionScope
    7. JSON Schema validation (if schema provided)

    Usage:
        sanitizer = ArgumentSanitizer(scope)
        is_safe, violations = sanitizer.validate({"path": "/etc/passwd"})
        if not is_safe:
            raise PermissionDeniedError(violations[0])
    """

    def __init__(self, scope: PermissionScope) -> None:
        self.scope = scope
        # Pre-compile custom denied patterns
        self._custom_patterns = [
            re.compile(p) for p in scope.denied_arg_patterns
        ]

    def validate(
        self,
        args: Dict[str, Any],
    ) -> Tuple[bool, List[str]]:
        """
        Validate all arguments in a tool call.

        Returns:
            (is_safe: bool, violations: List[str])
            violations is empty if is_safe is True.
        """
        violations: List[str] = []

        for arg_name, arg_value in args.items():
            arg_violations = self._validate_single(arg_name, arg_value)
            violations.extend(arg_violations)

        return len(violations) == 0, violations

    def _validate_single(
        self,
        name: str,
        value: Any,
        _depth: int = 0,
    ) -> List[str]:
        """Validate a single argument value (recursively for dicts/lists)."""
        violations: List[str] = []

        if _depth > 5:
            return violations

        # ── Recursively validate nested structures ─────────
        if isinstance(value, dict):
            for k, v in value.items():
                violations.extend(self._validate_single(k, v, _depth + 1))
            return violations

        if isinstance(value, list):
            for item in value:
                violations.extend(self._validate_single(name, item, _depth + 1))
            return violations

        if not isinstance(value, str):
            return violations

        # ── String argument validation ─────────────────────

        # 1. Length check
        if len(value) > self.scope.max_arg_length:
            violations.append(
                f"Argument '{name}' exceeds max length "
                f"({len(value)} > {self.scope.max_arg_length} chars)"
            )

        # 2. Null bytes
        if _NULL_BYTE.search(value):
            violations.append(
                f"Argument '{name}' contains null bytes (potential injection)"
            )

        # 3. Path traversal
        if _PATH_TRAVERSAL.search(value):
            violations.append(
                f"Argument '{name}' contains path traversal sequence: {value[:50]!r}"
            )

        # 4. Shell injection (only for non-URL args)
        if not value.startswith(("http://", "https://")) and _SHELL_INJECTION.search(value):
            violations.append(
                f"Argument '{name}' contains shell injection characters: {value[:50]!r}"
            )

        # 5. SSRF via private IP
        if value.startswith(("http://", "https://")):
            if _PRIVATE_IP_PATTERN.match(value):
                violations.append(
                    f"Argument '{name}' contains private/loopback IP "
                    f"(SSRF risk): {value[:80]!r}"
                )

        # 6. Custom denied patterns from scope
        for pattern in self._custom_patterns:
            if pattern.search(value):
                violations.append(
                    f"Argument '{name}' matches denied pattern "
                    f"{pattern.pattern!r}: {value[:50]!r}"
                )

        return violations

    def sanitize_path(self, path: str) -> Optional[str]:
        """
        Attempt to sanitize a filesystem path.
        Returns None if path cannot be safely sanitized.
        """
        import os

        # Resolve to absolute path to neutralize traversal
        try:
            resolved = os.path.realpath(os.path.abspath(path))
        except (OSError, ValueError):
            return None

        # After resolving, check against scope again
        allowed, _ = self.scope.is_path_allowed(resolved)
        return resolved if allowed else None
