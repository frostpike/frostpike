"""
ToolPermission — Wraps any tool with a PermissionScope.

This is the primary developer-facing interface of the
Tool Permission Layer. Wrap any tool with ToolPermission
to enforce security boundaries on every call.

Design:
    ToolPermission behaves like the original tool in all ways,
    but validates every call against the PermissionScope before
    and after execution.

    It is transparent to the LLM — the tool's name, description,
    and schema are preserved.

Analogy:
    Like an OAuth-protected API endpoint:
        - The tool still does its job
        - But only within its declared permissions
        - Every call is logged
        - Violations are raised immediately
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Callable, Dict, Optional, Type

from frostpike.exceptions import PermissionDeniedError, RateLimitExceeded
from frostpike.permissions.models import RateLimit, ToolCallRecord, ToolCategory
from frostpike.permissions.rate_counter import RateCounter
from frostpike.permissions.scope import PermissionScope
from frostpike.permissions.validator import ScopeValidator, ValidationResult


class ToolPermission:
    """
    Wraps a tool with an enforced PermissionScope.

    Works with any callable tool:
        - LangChain BaseTool subclasses
        - OpenAI function tool dicts
        - Plain Python callables
        - LlamaIndex tools

    Example:
        from langchain.tools import ReadFileTool
        from frostpike.permissions import ToolPermission, PermissionScope

        secure_tool = ToolPermission(
            tool=ReadFileTool(),
            scope=PermissionScope(
                allowed_paths=["/app/public/*", "/app/reports/*"],
                denied_paths=["/app/config/*", "*.env", "*.key"],
                allow_write=False,
                rate_limit=RateLimit(calls=50, period="1h"),
            )
        )

        # Use exactly like the original tool
        result = secure_tool.run({"path": "/app/public/report.txt"})

        # Blocked — not in allowed_paths
        result = secure_tool.run({"path": "/etc/passwd"})
        # Raises: PermissionDeniedError(...)
    """

    def __init__(
        self,
        tool: Any,
        scope: PermissionScope,
        session_id: Optional[str] = None,
        rate_counter: Optional[RateCounter] = None,
        on_violation: str = "raise",  # "raise" | "return_error" | "log_only"
        audit_callback: Optional[Callable[[ToolCallRecord], None]] = None,
    ) -> None:
        """
        Args:
            tool:           The tool to wrap (LangChain, OpenAI, callable, etc.)
            scope:          The PermissionScope to enforce
            session_id:     Session identifier for per-session rate limiting
            rate_counter:   Custom RateCounter (shared across tools for global limits)
            on_violation:   What to do on violation:
                            "raise" — raise PermissionDeniedError (default)
                            "return_error" — return error string (LLM-friendly)
                            "log_only" — log and allow (audit mode)
            audit_callback: Called with ToolCallRecord after each invocation
        """
        self._tool = tool
        self.scope = scope
        self.session_id = session_id or str(uuid.uuid4())
        self.on_violation = on_violation
        self._audit_callback = audit_callback

        # Build validator
        self._validator = ScopeValidator(
            tool_name=self.name,
            scope=scope,
            rate_counter=rate_counter or RateCounter(),
            session_id=self.session_id,
        )

    # ── Tool interface pass-throughs ───────────────────────────

    @property
    def name(self) -> str:
        """Preserve the original tool's name."""
        return getattr(self._tool, "name", self._tool.__class__.__name__)

    @property
    def description(self) -> str:
        """Preserve the original tool's description."""
        return getattr(self._tool, "description", "")

    @property
    def args_schema(self) -> Optional[Type]:
        """Preserve the original tool's args schema."""
        return getattr(self._tool, "args_schema", None)

    # ── Core execution ─────────────────────────────────────────

    def run(self, tool_input: Any, **kwargs: Any) -> Any:
        """
        Execute the tool with full permission enforcement.

        1. Normalize input to dict
        2. Validate pre-call (args, paths, domains, rate limit)
        3. Execute tool
        4. Validate post-call (output classification, size)
        5. Return result or handle violation

        Args:
            tool_input: Tool arguments (dict, string, or tool-specific format)
        """
        start_time = time.perf_counter()

        # Normalize input
        args = self._normalize_input(tool_input)

        # ── Pre-call validation ────────────────────────────
        pre_result = self._validator.validate_call(args)

        if not pre_result.allowed:
            return self._handle_violation(
                validation_result=pre_result,
                args=args,
                output=None,
                duration_ms=self._elapsed_ms(start_time),
                stage="pre_call",
            )

        # ── Execute tool ───────────────────────────────────
        try:
            if hasattr(self._tool, "run"):
                output = self._tool.run(tool_input, **kwargs)
            elif callable(self._tool):
                output = self._tool(tool_input, **kwargs)
            else:
                raise TypeError(
                    f"Tool {self.name!r} is not callable and has no .run() method"
                )
        except Exception as e:
            # Don't swallow tool errors — re-raise them
            # But do record the failed call
            self._record_call(
                args=args,
                output=None,
                blocked=False,
                duration_ms=self._elapsed_ms(start_time),
            )
            raise

        duration_ms = self._elapsed_ms(start_time)

        # ── Post-call validation ───────────────────────────
        post_result = self._validator.validate_output(output)

        if not post_result.allowed:
            return self._handle_violation(
                validation_result=post_result,
                args=args,
                output=output,
                duration_ms=duration_ms,
                stage="post_call",
            )

        # ── Success ────────────────────────────────────────
        self._record_call(
            args=args,
            output=output,
            blocked=False,
            duration_ms=duration_ms,
        )
        return output

    async def arun(self, tool_input: Any, **kwargs: Any) -> Any:
        """Async version of run()."""
        start_time = time.perf_counter()
        args = self._normalize_input(tool_input)

        pre_result = self._validator.validate_call(args)
        if not pre_result.allowed:
            return self._handle_violation(pre_result, args, None, self._elapsed_ms(start_time), "pre_call")

        if hasattr(self._tool, "arun"):
            output = await self._tool.arun(tool_input, **kwargs)
        else:
            # Fall back to sync execution
            output = self.run(tool_input, **kwargs)

        duration_ms = self._elapsed_ms(start_time)

        post_result = self._validator.validate_output(output)
        if not post_result.allowed:
            return self._handle_violation(post_result, args, output, duration_ms, "post_call")

        self._record_call(args=args, output=output, blocked=False, duration_ms=duration_ms)
        return output

    # ── LangChain compatibility ────────────────────────────────

    def __call__(self, tool_input: Any, **kwargs: Any) -> Any:
        """Support direct call syntax (LangChain agent compatibility)."""
        return self.run(tool_input, **kwargs)

    # ── Private helpers ────────────────────────────────────────

    def _normalize_input(self, tool_input: Any) -> Dict[str, Any]:
        """Normalize varied tool input formats to a dict."""
        if isinstance(tool_input, dict):
            return tool_input
        if isinstance(tool_input, str):
            return {"input": tool_input}
        if hasattr(tool_input, "dict"):
            return tool_input.dict()
        if hasattr(tool_input, "__dict__"):
            return tool_input.__dict__
        return {"input": str(tool_input)}

    def _handle_violation(
        self,
        validation_result: ValidationResult,
        args: Dict[str, Any],
        output: Any,
        duration_ms: float,
        stage: str,
    ) -> Any:
        """Handle a permission violation per the configured on_violation policy."""
        violation = validation_result.primary_violation
        reason = violation.reason if violation else "Permission denied"

        # Always record the blocked call
        self._record_call(
            args=args,
            output=output,
            blocked=True,
            block_reason=reason,
            duration_ms=duration_ms,
        )

        if self.on_violation == "raise":
            # For rate limit violations, raise a specific exception
            if violation and violation.check == "rate_limit":
                from frostpike.permissions.rate_counter import RateCounter
                raise RateLimitExceeded(
                    message=reason,
                    audit_id=None,
                )
            raise PermissionDeniedError(
                message=f"[FrostPike] Tool '{self.name}' call blocked: {reason}",
                tool_name=self.name,
                violation=reason,
            )

        elif self.on_violation == "return_error":
            # Return a structured error string that the LLM can understand
            return (
                f"[TOOL_PERMISSION_DENIED] Tool '{self.name}' is not permitted "
                f"to perform this action. Reason: {reason}. "
                f"Please try a different approach within allowed boundaries."
            )

        elif self.on_violation == "log_only":
            # Audit mode — log but allow
            import warnings
            warnings.warn(
                f"[FrostPike AUDIT] Permission violation (log_only mode): "
                f"Tool '{self.name}', Stage: {stage}, Reason: {reason}",
                stacklevel=3,
            )
            # Return original output (post_call) or execute anyway (pre_call)
            if stage == "post_call":
                return output
            # For pre_call in log_only mode, execute the tool
            if hasattr(self._tool, "run"):
                return self._tool.run(args)
            return self._tool(args)

        return None

    def _record_call(
        self,
        args: Dict[str, Any],
        output: Any,
        blocked: bool,
        block_reason: Optional[str] = None,
        duration_ms: Optional[float] = None,
    ) -> None:
        """Record tool call for audit purposes."""
        if not self._audit_callback:
            return

        record = ToolCallRecord(
            tool_name=self.name,
            args=args,
            result_summary=(str(output)[:200] if output else None),
            blocked=blocked,
            block_reason=block_reason,
            duration_ms=duration_ms,
            session_id=self.session_id,
        )
        try:
            self._audit_callback(record)
        except Exception:
            pass  # Never let audit callback crash the tool call

    @staticmethod
    def _elapsed_ms(start: float) -> float:
        return round((time.perf_counter() - start) * 1000, 2)

    def __repr__(self) -> str:
        return (
            f"ToolPermission("
            f"tool={self.name!r}, "
            f"scope={self.scope!r})"
        )
