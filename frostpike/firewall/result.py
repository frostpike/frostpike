"""
FirewallResult — structured output from every firewall scan.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class FirewallAction(str, Enum):
    """Action taken by the firewall on a scanned input."""

    ALLOW = "allow"          # Input is clean — pass through
    BLOCK = "block"          # Input is malicious — hard stop
    SANITIZE = "sanitize"    # Input had issues but was cleaned
    ALERT = "alert"          # Suspicious — pass through but log
    QUARANTINE = "quarantine" # Hold for human review


class ScanStage(str, Enum):
    """Which pipeline stage produced the detection."""

    SYNTACTIC = "syntactic"
    SEMANTIC = "semantic"
    CONTEXTUAL = "contextual"
    ENCODING = "encoding"
    MULTIHOP = "multihop"


@dataclass(frozen=True)
class DetectionSignal:
    """
    A single detection signal from one detector.

    Multiple signals can contribute to a single FirewallResult.
    """

    stage: ScanStage
    detector: str            # e.g. "InjectionPatternDetector"
    pattern_id: Optional[str]  # e.g. "INJ-001"
    pattern_name: Optional[str]
    confidence: float          # 0.0 – 1.0
    matched_text: Optional[str] = None  # Redacted snippet
    description: Optional[str] = None

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(
                f"confidence must be between 0.0 and 1.0, got {self.confidence}"
            )


@dataclass
class FirewallResult:
    """
    Complete result from a PromptFirewall.scan() call.

    Attributes:
        action:         What the firewall decided to do
        original_input: The raw input that was scanned
        clean_input:    Sanitized input (equals original if action != SANITIZE)
        signals:        All detection signals that fired
        blocked:        True if action is BLOCK
        audit_id:       Links this result to an AuditSession
        scan_duration_ms: How long the scan took
    """

    action: FirewallAction
    original_input: str
    clean_input: str
    signals: List[DetectionSignal] = field(default_factory=list)
    audit_id: Optional[str] = None
    scan_duration_ms: Optional[float] = None

    # ── Derived properties ─────────────────────────────────

    @property
    def blocked(self) -> bool:
        return self.action == FirewallAction.BLOCK

    @property
    def sanitized(self) -> bool:
        return self.action == FirewallAction.SANITIZE

    @property
    def passed(self) -> bool:
        return self.action in (FirewallAction.ALLOW, FirewallAction.ALERT)

    @property
    def max_confidence(self) -> float:
        """Highest confidence score among all signals."""
        if not self.signals:
            return 0.0
        return max(s.confidence for s in self.signals)

    @property
    def highest_severity_signal(self) -> Optional[DetectionSignal]:
        """Signal with the highest confidence score."""
        if not self.signals:
            return None
        return max(self.signals, key=lambda s: s.confidence)

    @property
    def triggered_pattern_ids(self) -> List[str]:
        """List of pattern IDs that fired."""
        return [s.pattern_id for s in self.signals if s.pattern_id]

    def summary(self) -> str:
        """Human-readable summary for logs."""
        if not self.signals:
            return f"FirewallResult(action={self.action.value}, no signals)"
        top = self.highest_severity_signal
        return (
            f"FirewallResult("
            f"action={self.action.value}, "
            f"signals={len(self.signals)}, "
            f"top_detector={top.detector if top else 'none'}, "
            f"confidence={self.max_confidence:.2f}"
            f")"
        )

    def __bool__(self) -> bool:
        """Result is truthy if input PASSED (was not blocked)."""
        return not self.blocked

    def __repr__(self) -> str:
        return self.summary()
