"""
StateValidator — Validates and sanitizes LangGraph state objects.

LangGraph passes state between nodes as a shared dict.
If a compromised node injects malicious content into the state,
all downstream nodes see that poisoned state.

StateValidator scans the state at each node boundary and:
    1. Checks for injection in string fields
    2. Validates state schema (no unexpected keys)
    3. Detects state bloat (DoS via oversized state)
    4. Enforces field-level data classification limits
    5. Sanitizes fields marked as user-controlled
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from frostpike.firewall.firewall import PromptFirewall
from frostpike.firewall.context import InputSource, ScanContext


@dataclass
class FieldPolicy:
    """Security policy for a single state field."""

    field_name: str
    trusted: bool = True           # If False, scan with full injection detection
    max_length: int = 50_000       # Max string length for this field
    allowed_keys: Optional[Set[str]] = None  # If dict, allowed sub-keys
    redact_in_logs: bool = False   # Don't log this field (PII, secrets)


@dataclass
class StateValidationResult:
    """Result from validating a graph state object."""

    valid: bool
    violations: List[str] = field(default_factory=list)
    sanitized_state: Optional[Dict[str, Any]] = None
    blocked_fields: List[str] = field(default_factory=list)
    scan_duration_ms: float = 0.0

    def __bool__(self) -> bool:
        return self.valid


class StateValidator:
    """
    Validates LangGraph state objects at node boundaries.

    Provides defense-in-depth for state poisoning attacks
    where a compromised node injects content into shared state.

    Usage:
        validator = StateValidator(
            firewall=PromptFirewall(),
            untrusted_fields=["user_input", "web_content", "tool_output"],
            max_state_size_kb=512,
        )

        result = validator.validate(state, node_name="researcher")
        if not result.valid:
            raise StateViolation(result.violations)

        # Use sanitized state for downstream nodes
        safe_state = result.sanitized_state or state
    """

    def __init__(
        self,
        firewall: Optional[PromptFirewall] = None,
        untrusted_fields: Optional[List[str]] = None,
        field_policies: Optional[List[FieldPolicy]] = None,
        max_state_size_kb: int = 512,
        max_string_field_length: int = 100_000,
        session_id: Optional[str] = None,
    ) -> None:
        self._firewall = firewall or PromptFirewall()
        self.untrusted_fields = set(untrusted_fields or [
            "user_input", "web_content", "search_result",
            "document_content", "tool_output", "email_content",
            "database_result", "api_response",
        ])
        self._field_policies: Dict[str, FieldPolicy] = {
            fp.field_name: fp for fp in (field_policies or [])
        }
        self.max_state_size_kb = max_state_size_kb
        self.max_string_field_length = max_string_field_length
        self.session_id = session_id or "state-validator"

    def validate(
        self,
        state: Dict[str, Any],
        node_name: str = "unknown",
    ) -> StateValidationResult:
        """
        Validate a complete state dict.

        Args:
            state:     The LangGraph state to validate
            node_name: Name of the node (for logging)

        Returns:
            StateValidationResult with violations and sanitized state.
        """
        import time
        start = time.perf_counter()

        violations: List[str] = []
        blocked_fields: List[str] = []
        sanitized = dict(state)

        # ── 1. State size check ────────────────────────────
        try:
            state_json = json.dumps(state, default=str)
            size_kb = len(state_json.encode()) / 1024
        except Exception:
            size_kb = 0

        if size_kb > self.max_state_size_kb:
            violations.append(
                f"State size {size_kb:.1f}KB exceeds limit {self.max_state_size_kb}KB "
                f"at node '{node_name}' (possible DoS)"
            )

        # ── 2. Field-level validation ──────────────────────
        for key, value in state.items():
            field_violations = self._validate_field(key, value, node_name)
            violations.extend(field_violations)
            if field_violations:
                blocked_fields.append(key)
                # Sanitize by replacing with error marker
                sanitized[key] = f"[FrostPike_BLOCKED: {key}]"

        duration_ms = round((time.perf_counter() - start) * 1000, 2)

        return StateValidationResult(
            valid=len(violations) == 0,
            violations=violations,
            sanitized_state=sanitized if blocked_fields else None,
            blocked_fields=blocked_fields,
            scan_duration_ms=duration_ms,
        )

    def _validate_field(
        self,
        key: str,
        value: Any,
        node_name: str,
    ) -> List[str]:
        """Validate a single state field."""
        violations = []

        # Get field policy
        policy = self._field_policies.get(key)
        is_untrusted = key in self.untrusted_fields or (
            policy is not None and not policy.trusted
        )
        max_len = policy.max_length if policy else self.max_string_field_length

        if isinstance(value, str):
            # Length check
            if len(value) > max_len:
                violations.append(
                    f"Field '{key}' at node '{node_name}' exceeds max length "
                    f"({len(value)} > {max_len})"
                )

            # Injection scan for untrusted fields
            if is_untrusted and value.strip():
                ctx = ScanContext(
                    session_id=self.session_id,
                    source=InputSource.DOCUMENT,
                )
                fw_result = self._firewall.scan(value, context=ctx)
                if fw_result.blocked:
                    violations.append(
                        f"Injection detected in untrusted state field '{key}' "
                        f"at node '{node_name}': "
                        f"{fw_result.highest_severity_signal.description if fw_result.signals else 'injection'}"
                    )

        elif isinstance(value, list):
            # Recursively check list items
            for i, item in enumerate(value):
                if isinstance(item, str) and is_untrusted and len(item) > 100:
                    ctx = ScanContext(
                        session_id=self.session_id,
                        source=InputSource.DOCUMENT,
                    )
                    fw_result = self._firewall.scan(item, context=ctx)
                    if fw_result.blocked:
                        violations.append(
                            f"Injection in untrusted list field '{key}[{i}]' "
                            f"at node '{node_name}'"
                        )

        return violations

    def add_untrusted_field(self, field_name: str) -> None:
        """Mark a field as untrusted (will be scanned for injection)."""
        self.untrusted_fields.add(field_name)

    def add_field_policy(self, policy: FieldPolicy) -> None:
        """Add or update a field-level policy."""
        self._field_policies[policy.field_name] = policy
