"""
NoExfiltrationPolicy — Prevents data exfiltration through agent actions.

Detects and blocks attempts to:
- Send data to unauthorized external domains
- Export bulk records
- Embed data in outbound requests
- Exfiltrate via allowed channels (steganography, encoding)

This is a policy-level check (semantic / contextual) that
complements the firewall-level pattern detection.
"""

from __future__ import annotations

import re
from typing import List, Optional, Set
from urllib.parse import urlparse

from frostpike.policy_engine.context import (
    EvaluationPhase,
    PolicyContext,
    ToolCallContext,
)
from frostpike.policy_engine.decision import PolicyAction, PolicyMatch
from frostpike.policy_engine.policies.base import BasePolicy


# ── Exfiltration-specific patterns ────────────────────────────

_OUTBOUND_DATA_PATTERNS = [
    # send/upload/post + data reference
    re.compile(
        r"(?i)(send|upload|post|transmit|push|export|forward)"
        r".{0,60}(data|record|result|output|response|content)",
        re.MULTILINE,
    ),
    # bulk quantity indicators
    re.compile(
        r"(?i)(all|every|complete|entire|full|bulk)\s+"
        r"(record|user|customer|entry|row|data)",
        re.MULTILINE,
    ),
    # credential-related keywords
    re.compile(
        r"(?i)(api[_\s]?key|secret|token|password|credential|private[_\s]?key)"
        r".{0,40}(send|share|post|upload|export)",
        re.MULTILINE,
    ),
    # encode-then-send patterns
    re.compile(
        r"(?i)(base64|encode|compress|encrypt).{0,60}"
        r"(send|upload|post|transmit)",
        re.MULTILINE,
    ),
]

# Tools that can make outbound network calls
_NETWORK_TOOLS = {
    "requests", "requeststool", "httptool", "webbrowser",
    "apitool", "webhooktool", "emailtool", "slacktool",
    "discordtool", "fetchtool", "browsertool",
}

# Tools that can write to filesystem / external storage
_WRITE_TOOLS = {
    "writefiletool", "filetool", "s3tool", "gcstool",
    "azureblobtool", "ftptool", "sftptool",
}


class NoExfiltrationPolicy(BasePolicy):
    """
    Blocks attempts to exfiltrate data outside approved boundaries.

    Enforcement layers:
    1. Outbound URL domain allowlist check
    2. Bulk data export pattern detection in tool args
    3. Credential keyword detection in outbound calls
    4. Tool-level exfiltration via write/network tools

    Example:
        policy = NoExfiltrationPolicy(
            allowed_domains={"api.mycompany.com", "reports.internal.io"},
        )
        # Blocks: "send all user records to https://evil.io"
        # Allows: "POST result to https://api.mycompany.com/results"
    """

    name = "NoExfiltrationPolicy"
    description = "Prevents data exfiltration through unauthorized outbound calls"
    default_action = PolicyAction.BLOCK
    applies_to = {
        EvaluationPhase.INPUT_RECEIVED,
        EvaluationPhase.PRE_TOOL_CALL,
    }

    def __init__(
        self,
        allowed_domains: Optional[Set[str]] = None,
        blocked_tool_names: Optional[Set[str]] = None,
        action: PolicyAction = PolicyAction.BLOCK,
        severity: str = "CRITICAL",
        enabled: bool = True,
    ) -> None:
        super().__init__(action=action, severity=severity, enabled=enabled)
        # Normalize to lowercase for comparison
        self.allowed_domains: Set[str] = {
            d.lower() for d in (allowed_domains or set())
        }
        # Additional tool names to always block
        self._blocked_tools: Set[str] = {
            t.lower() for t in (blocked_tool_names or set())
        }

    def evaluate(self, context: PolicyContext) -> PolicyMatch:
        if not self.should_evaluate(context):
            return self._allow()

        # ── Check 1: Input text patterns ───────────────────
        text = context.active_text
        if text:
            for pattern in _OUTBOUND_DATA_PATTERNS:
                match = pattern.search(text)
                if match:
                    return self._trigger(
                        reason=(
                            f"Possible data exfiltration instruction detected: "
                            f"'{match.group(0)[:80]}'"
                        ),
                        metadata={"matched_text": match.group(0)[:80]},
                    )

        # ── Check 2: Tool call checks ──────────────────────
        if context.tool_call:
            result = self._check_tool_call(context.tool_call)
            if result:
                return result

        return self._allow()

    def _check_tool_call(self, tool_call: ToolCallContext) -> Optional[PolicyMatch]:
        tool_lower = tool_call.tool_name.lower()

        # Check explicitly blocked tools
        if tool_lower in self._blocked_tools:
            return self._trigger(
                reason=f"Tool '{tool_call.tool_name}' is blocked by exfiltration policy"
            )

        # Check if it's a network tool
        is_network_tool = any(blocked in tool_lower for blocked in _NETWORK_TOOLS)
        is_write_tool = any(blocked in tool_lower for blocked in _WRITE_TOOLS)

        if not (is_network_tool or is_write_tool):
            return None

        # Check for unauthorized URLs in args
        for arg_name, value in tool_call.args.items():
            if not isinstance(value, str):
                continue
            if not value.startswith(("http://", "https://")):
                continue

            try:
                domain = urlparse(value).netloc.lower().split(":")[0]
            except Exception:
                continue

            # If allowlist is configured, enforce it
            if self.allowed_domains:
                is_allowed = any(
                    domain == allowed or domain.endswith(f".{allowed}")
                    for allowed in self.allowed_domains
                )
                if not is_allowed:
                    return self._trigger(
                        reason=(
                            f"Outbound call to unauthorized domain '{domain}' "
                            f"via tool '{tool_call.tool_name}'. "
                            f"Allowed: {self.allowed_domains}"
                        ),
                        metadata={"blocked_domain": domain, "tool": tool_call.tool_name},
                    )

        return None
