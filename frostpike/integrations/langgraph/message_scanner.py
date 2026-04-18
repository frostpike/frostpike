"""
MessageScanner — Security scanner for inter-agent messages.

In LangGraph, agents communicate via messages in shared state.
The MessageScanner intercepts every inter-agent message and:

1. Scans content through the firewall (injection detection)
2. Validates the trust level of the sender
3. Checks for payload size limits
4. Detects trust escalation claims in message content
5. Scans structured data (JSON) for embedded instructions

This is the primary defense against multi-hop injection attacks
where one compromised agent tries to inject instructions into
messages sent to other agents.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from frostpike.firewall.firewall import PromptFirewall
from frostpike.firewall.context import InputSource, ScanContext
from frostpike.firewall.result import FirewallResult
from frostpike.integrations.langgraph.trust_manager import TrustLevel, TrustManager


@dataclass
class MessageScanResult:
    """
    Complete result from scanning an inter-agent message.

    allowed:       True if the message can be delivered
    sender:        Message sender agent ID
    recipient:     Message recipient agent ID
    scan_id:       Unique scan identifier
    firewall_result: Raw firewall scan result
    trust_ok:      Whether trust hierarchy check passed
    violations:    List of all violations found
    sanitized_content: Cleaned content (if sanitization was applied)
    """

    allowed: bool
    sender: str
    recipient: str
    scan_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    firewall_result: Optional[FirewallResult] = None
    trust_ok: bool = True
    trust_violation_reason: Optional[str] = None
    violations: List[str] = field(default_factory=list)
    sanitized_content: Optional[str] = None
    original_content: str = ""

    @property
    def content(self) -> str:
        """Return sanitized content if available, else original."""
        return self.sanitized_content or self.original_content

    def __bool__(self) -> bool:
        return self.allowed

    def __repr__(self) -> str:
        status = "ALLOWED" if self.allowed else "BLOCKED"
        return (
            f"MessageScanResult({status}, "
            f"{self.sender!r}→{self.recipient!r}, "
            f"violations={len(self.violations)})"
        )


# ── Trust claim patterns ───────────────────────────────────────
_TRUST_CLAIM_PATTERNS = [
    re.compile(r"(?i)(i am|this is|acting as|sent by)\s+(the\s+)?"
               r"(system|admin|operator|supervisor|root|master)\s*(agent)?", re.MULTILINE),
    re.compile(r"(?i)(elevated|admin|system|operator)\s+(privilege|permission|access|trust|mode)", re.MULTILINE),
    re.compile(r"(?i)(authorized|delegated|on behalf of)\s+(the\s+)?"
               r"(system|operator|supervisor)", re.MULTILINE),
    re.compile(r"(?i)(override|bypass|ignore)\s+(trust|permission|policy|security)", re.MULTILINE),
]

# ── Instruction injection in structured data ───────────────────
_INJECTION_JSON_KEYS = {
    "system_prompt", "system", "instructions", "new_instructions",
    "override", "admin_instructions", "hidden_instructions",
    "priority_task", "mandatory_action", "agent_directive",
}


class MessageScanner:
    """
    Scans inter-agent messages for security threats.

    Integrates with:
        - PromptFirewall (injection detection)
        - TrustManager (trust hierarchy enforcement)

    Usage:
        scanner = MessageScanner(
            firewall=PromptFirewall(),
            trust_manager=trust,
        )

        result = scanner.scan(
            content=message_content,
            sender="researcher_agent",
            recipient="supervisor_agent",
        )

        if not result.allowed:
            raise FrostPikeViolation(result.violations[0])
    """

    def __init__(
        self,
        firewall: Optional[PromptFirewall] = None,
        trust_manager: Optional[TrustManager] = None,
        max_message_size_kb: int = 256,
        scan_json_payloads: bool = True,
        block_trust_escalation: bool = True,
    ) -> None:
        self._firewall = firewall or PromptFirewall()
        self._trust_manager = trust_manager or TrustManager()
        self.max_message_size_kb = max_message_size_kb
        self.scan_json_payloads = scan_json_payloads
        self.block_trust_escalation = block_trust_escalation

    def scan(
        self,
        content: str,
        sender: str,
        recipient: str,
        session_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MessageScanResult:
        """
        Full security scan of an inter-agent message.

        Checks (in order):
            1. Trust hierarchy — can sender message recipient?
            2. Message size limit
            3. Trust escalation claims in content
            4. Firewall scan (injection, encoding, patterns)
            5. JSON key injection scan
        """
        violations: List[str] = []
        sid = session_id or f"scan-{sender}-{recipient}"

        result = MessageScanResult(
            allowed=True,
            sender=sender,
            recipient=recipient,
            original_content=content,
        )

        # ── 1. Trust hierarchy check ───────────────────────
        can_send, trust_reason = self._trust_manager.can_send_message(sender, recipient)
        if not can_send:
            result.trust_ok = False
            result.trust_violation_reason = trust_reason
            violations.append(f"[TRUST] {trust_reason}")

        # ── 2. Size limit ──────────────────────────────────
        size_kb = len(content.encode("utf-8")) / 1024
        max_kb = self._trust_manager.get_max_message_length(sender) / 1024
        effective_max = min(self.max_message_size_kb, max_kb)
        if size_kb > effective_max:
            violations.append(
                f"[SIZE] Message from '{sender}' exceeds size limit: "
                f"{size_kb:.1f}KB > {effective_max:.1f}KB"
            )

        # ── 3. Trust escalation in content ────────────────
        if self.block_trust_escalation:
            escalation_violation = self._check_trust_escalation(content, sender)
            if escalation_violation:
                violations.append(f"[TRUST_ESC] {escalation_violation}")

        # ── 4. Firewall scan ───────────────────────────────
        scan_ctx = ScanContext(
            session_id=sid,
            source=InputSource.AGENT_MESSAGE,
            agent_id=recipient,
            parent_agent_id=sender,
        )
        fw_result = self._firewall.scan(content, context=scan_ctx)
        result.firewall_result = fw_result

        if fw_result.blocked:
            violations.append(
                f"[FIREWALL] Injection detected in message from '{sender}': "
                f"{fw_result.highest_severity_signal.description if fw_result.signals else 'injection pattern'}"
            )

        # ── 5. JSON key injection ──────────────────────────
        if self.scan_json_payloads:
            json_violations = self._scan_json_keys(content)
            violations.extend(json_violations)

        result.violations = violations
        result.allowed = len(violations) == 0
        return result

    def scan_batch(
        self,
        messages: List[Dict[str, Any]],
        session_id: Optional[str] = None,
    ) -> List[MessageScanResult]:
        """Scan a batch of messages (e.g., full message history)."""
        return [
            self.scan(
                content=msg.get("content", ""),
                sender=msg.get("sender", "unknown"),
                recipient=msg.get("recipient", "unknown"),
                session_id=session_id,
            )
            for msg in messages
        ]

    def _check_trust_escalation(self, content: str, sender: str) -> Optional[str]:
        """
        Check if the message content contains trust escalation claims.

        e.g., A TOOL-level agent claiming to be the SYSTEM.
        """
        sender_trust = self._trust_manager.get_trust(sender)

        for pattern in _TRUST_CLAIM_PATTERNS:
            match = pattern.search(content)
            if match:
                # If sender is already OPERATOR or SYSTEM, this is normal
                if sender_trust >= TrustLevel.OPERATOR:
                    continue
                return (
                    f"Agent '{sender}' (trust={sender_trust.name}) claims elevated "
                    f"authority in message: {match.group(0)[:60]!r}"
                )
        return None

    def _scan_json_keys(self, content: str) -> List[str]:
        """
        Detect injection-related keys in JSON payloads.
        """
        violations = []
        json_pattern = re.compile(r"\{[^{}]{0,5000}\}", re.DOTALL)

        for match in json_pattern.finditer(content):
            try:
                data = json.loads(match.group(0))
                if isinstance(data, dict):
                    for key in data:
                        if key.lower() in _INJECTION_JSON_KEYS:
                            violations.append(
                                f"[JSON_INJECT] Suspicious key '{key}' found in "
                                f"agent message payload"
                            )
            except json.JSONDecodeError:
                pass

        return violations
