"""
ScopeValidator — Enforces PermissionScope at every tool call.

This is the runtime enforcement engine. It runs synchronously
before every tool invocation and validates:

Pre-call:
    1. Argument validation (length, traversal, injection)
    2. Path permission check (if tool uses filesystem)
    3. Domain permission check (if tool makes HTTP calls)
    4. HTTP method check
    5. Query permission check (if tool runs SQL)
    6. Rate limit check

Post-call:
    7. Output data classification check
    8. Response size check

Every check produces a structured ValidationResult.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from frostpike.permissions.arg_sanitizer import ArgumentSanitizer
from frostpike.permissions.models import DataClassification, RateLimit
from frostpike.permissions.output_classifier import OutputClassifier
from frostpike.permissions.rate_counter import RateCounter
from frostpike.permissions.scope import PermissionScope


@dataclass
class ValidationViolation:
    """A single violation found during scope validation."""

    check: str              # Which check failed (e.g., "path_permission")
    reason: str             # Human-readable reason
    severity: str = "HIGH"  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    arg_name: Optional[str] = None  # Which argument caused the violation


@dataclass
class ValidationResult:
    """
    Complete result from ScopeValidator.validate_call().

    Attributes:
        allowed:     True if the tool call should proceed
        violations:  List of all violations found
        tool_name:   Name of the tool being validated
        duration_ms: How long validation took
    """

    allowed: bool
    tool_name: str
    violations: List[ValidationViolation] = field(default_factory=list)
    duration_ms: Optional[float] = None

    @property
    def primary_violation(self) -> Optional[ValidationViolation]:
        """The most severe violation (first CRITICAL, then HIGH, etc.)."""
        if not self.violations:
            return None
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        return min(
            self.violations,
            key=lambda v: severity_order.get(v.severity, 99),
        )

    def __bool__(self) -> bool:
        return self.allowed

    def __repr__(self) -> str:
        if self.allowed:
            return f"ValidationResult(ALLOWED, tool={self.tool_name!r})"
        pv = self.primary_violation
        return (
            f"ValidationResult(DENIED, tool={self.tool_name!r}, "
            f"reason={pv.reason if pv else 'unknown'!r})"
        )


class ScopeValidator:
    """
    Enforces PermissionScope for a single tool at runtime.

    One ScopeValidator is created per ToolPermission and
    reused across all calls to that tool.

    Usage:
        scope = PermissionScope(allowed_paths=["/app/public/*"])
        validator = ScopeValidator(tool_name="ReadFileTool", scope=scope)

        # Before tool execution
        result = validator.validate_call(args={"path": "/app/public/report.txt"})
        if not result.allowed:
            raise PermissionDeniedError(result.primary_violation.reason)

        # After tool execution
        output_result = validator.validate_output(tool_output, tool_name="ReadFileTool")
        if not output_result.allowed:
            raise PermissionDeniedError(output_result.primary_violation.reason)
    """

    def __init__(
        self,
        tool_name: str,
        scope: PermissionScope,
        rate_counter: Optional[RateCounter] = None,
        session_id: Optional[str] = None,
    ) -> None:
        self.tool_name = tool_name
        self.scope = scope
        self.session_id = session_id

        self._arg_sanitizer = ArgumentSanitizer(scope)
        self._output_classifier = OutputClassifier(scope.max_data_classification)
        self._rate_counter = rate_counter or RateCounter()

    # ── Pre-call validation ────────────────────────────────────

    def validate_call(
        self,
        args: Dict[str, Any],
    ) -> ValidationResult:
        """
        Run all pre-call validation checks.

        Runs checks in order of cost (cheapest first).
        Short-circuits on first CRITICAL violation.
        """
        start = time.perf_counter()
        violations: List[ValidationViolation] = []

        # ── 1. Rate limit check (cheapest) ─────────────────
        if self.scope.rate_limit:
            rate_violation = self._check_rate_limit()
            if rate_violation:
                violations.append(rate_violation)
                # Rate limit is hard — short circuit immediately
                return ValidationResult(
                    allowed=False,
                    tool_name=self.tool_name,
                    violations=violations,
                    duration_ms=self._elapsed_ms(start),
                )

        # ── 2. Argument validation ──────────────────────────
        is_safe, arg_violations = self._arg_sanitizer.validate(args)
        if not is_safe:
            for v in arg_violations:
                violations.append(
                    ValidationViolation(
                        check="argument_validation",
                        reason=v,
                        severity="HIGH",
                    )
                )

        # ── 3. Path permission (if path args detected) ──────
        path_violations = self._check_path_args(args)
        violations.extend(path_violations)

        # ── 4. Domain permission (if URL args detected) ─────
        domain_violations = self._check_domain_args(args)
        violations.extend(domain_violations)

        # ── 5. HTTP method check (if method arg present) ────
        method_violations = self._check_method_arg(args)
        violations.extend(method_violations)

        # ── 6. SQL query check (if query args detected) ─────
        query_violations = self._check_query_args(args)
        violations.extend(query_violations)

        allowed = len(violations) == 0

        return ValidationResult(
            allowed=allowed,
            tool_name=self.tool_name,
            violations=violations,
            duration_ms=self._elapsed_ms(start),
        )

    def validate_output(
        self,
        output: Any,
    ) -> ValidationResult:
        """
        Run post-call output validation checks.

        Validates:
        1. Data classification of output content
        2. Response size limits
        """
        start = time.perf_counter()
        violations: List[ValidationViolation] = []

        # ── 1. Data classification check ───────────────────
        is_safe, detected_class, matched = self._output_classifier.check(output)
        if not is_safe:
            violations.append(
                ValidationViolation(
                    check="output_classification",
                    reason=(
                        f"Tool output contains {detected_class.value} data "
                        f"(matched: {matched!r}). "
                        f"Max allowed: {self.scope.max_data_classification.value}"
                    ),
                    severity="CRITICAL",
                )
            )

        # ── 2. Response size check ──────────────────────────
        size_violation = self._check_output_size(output)
        if size_violation:
            violations.append(size_violation)

        return ValidationResult(
            allowed=len(violations) == 0,
            tool_name=self.tool_name,
            violations=violations,
            duration_ms=self._elapsed_ms(start),
        )

    # ── Private check methods ──────────────────────────────────

    def _check_rate_limit(self) -> Optional[ValidationViolation]:
        """Check rate limit for this tool."""
        if not self.scope.rate_limit:
            return None

        key = self._rate_counter.make_key(
            tool_name=self.tool_name,
            session_id=self.session_id,
        )
        count, exceeded = self._rate_counter.increment(key, self.scope.rate_limit)

        if exceeded:
            reset_time = self._rate_counter.get_reset_time(key, self.scope.rate_limit)
            return ValidationViolation(
                check="rate_limit",
                reason=(
                    f"Rate limit exceeded for tool '{self.tool_name}': "
                    f"{count} calls in window (limit: {self.scope.rate_limit.calls} "
                    f"per {self.scope.rate_limit.period}). "
                    f"Resets in {reset_time}s."
                ),
                severity="MEDIUM",
            )
        return None

    def _check_path_args(
        self, args: Dict[str, Any]
    ) -> List[ValidationViolation]:
        """Check any path-like arguments against the filesystem scope."""
        violations = []
        path_arg_names = {
            "path", "file_path", "filepath", "filename", "file",
            "directory", "dir", "folder", "src", "dest", "destination",
            "source", "target",
        }

        for arg_name, value in args.items():
            if not isinstance(value, str):
                continue
            if arg_name.lower() not in path_arg_names:
                continue
            # Only check if it looks like a filesystem path
            if not (value.startswith("/") or value.startswith("./") or "\\" in value):
                continue

            allowed, reason = self.scope.is_path_allowed(value)
            if not allowed:
                violations.append(
                    ValidationViolation(
                        check="path_permission",
                        reason=f"Filesystem access denied: {reason}",
                        severity="HIGH",
                        arg_name=arg_name,
                    )
                )

        return violations

    def _check_domain_args(
        self, args: Dict[str, Any]
    ) -> List[ValidationViolation]:
        """Check any URL-like arguments against the network scope."""
        violations = []
        url_arg_names = {
            "url", "uri", "endpoint", "href", "link",
            "webhook", "callback_url", "redirect_uri",
        }

        for arg_name, value in args.items():
            if not isinstance(value, str):
                continue
            is_url_arg = arg_name.lower() in url_arg_names
            looks_like_url = value.startswith(("http://", "https://"))

            if not (is_url_arg or looks_like_url):
                continue

            allowed, reason = self.scope.is_domain_allowed(value)
            if not allowed:
                violations.append(
                    ValidationViolation(
                        check="domain_permission",
                        reason=f"Network access denied: {reason}",
                        severity="HIGH",
                        arg_name=arg_name,
                    )
                )

        return violations

    def _check_method_arg(
        self, args: Dict[str, Any]
    ) -> List[ValidationViolation]:
        """Check HTTP method argument if present."""
        method_arg_names = {"method", "http_method", "verb", "request_method"}
        for arg_name, value in args.items():
            if arg_name.lower() in method_arg_names and isinstance(value, str):
                allowed, reason = self.scope.is_method_allowed(value)
                if not allowed:
                    return [
                        ValidationViolation(
                            check="http_method",
                            reason=f"HTTP method not allowed: {reason}",
                            severity="HIGH",
                            arg_name=arg_name,
                        )
                    ]
        return []

    def _check_query_args(
        self, args: Dict[str, Any]
    ) -> List[ValidationViolation]:
        """Check SQL query arguments if present."""
        query_arg_names = {"query", "sql", "statement", "q"}
        for arg_name, value in args.items():
            if arg_name.lower() in query_arg_names and isinstance(value, str):
                allowed, reason = self.scope.is_query_allowed(value)
                if not allowed:
                    return [
                        ValidationViolation(
                            check="query_permission",
                            reason=f"Database query not allowed: {reason}",
                            severity="HIGH",
                            arg_name=arg_name,
                        )
                    ]
        return []

    def _check_output_size(
        self, output: Any
    ) -> Optional[ValidationViolation]:
        """Check that output doesn't exceed max response size."""
        output_str = str(output)
        size_kb = len(output_str.encode("utf-8")) / 1024

        if size_kb > self.scope.max_response_size_kb:
            return ValidationViolation(
                check="output_size",
                reason=(
                    f"Tool output exceeds max response size: "
                    f"{size_kb:.1f}KB > {self.scope.max_response_size_kb}KB"
                ),
                severity="MEDIUM",
            )
        return None

    @staticmethod
    def _elapsed_ms(start: float) -> float:
        return round((time.perf_counter() - start) * 1000, 2)
