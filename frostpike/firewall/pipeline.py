"""
DetectionPipeline — Orchestrates detectors in sequence.

Runs detectors in priority order and aggregates signals
into a final FirewallAction decision.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import List, Optional

from frostpike.firewall.context import ScanContext
from frostpike.firewall.detectors.base import BaseDetector
from frostpike.firewall.result import (
    DetectionSignal,
    FirewallAction,
    FirewallResult,
)
from frostpike.firewall.sanitizers.instruction_stripper import InstructionStripper


@dataclass
class PipelineConfig:
    """Configuration for the detection pipeline."""

    # Action to take when any detector fires
    on_detect: FirewallAction = FirewallAction.BLOCK

    # Minimum confidence to trigger action
    confidence_threshold: float = 0.85

    # If True, run ALL detectors even after a match (collect all signals)
    # If False, short-circuit after first BLOCK-level signal
    collect_all_signals: bool = True

    # Maximum scan time — skip remaining detectors if exceeded
    max_scan_ms: float = 50.0


class DetectionPipeline:
    """
    Runs a sequence of detectors and aggregates results.

    Pipeline stages (in order):
        1. Encoding  — Fastest, catches obfuscated attacks early
        2. Syntactic — Pattern matching
        3. Contextual — Session state analysis
        4. Multi-hop  — Cross-agent message scanning
        5. Semantic   — Most expensive, runs last

    Short-circuits after a BLOCK-level signal if configured to do so.
    """

    def __init__(
        self,
        detectors: List[BaseDetector],
        config: Optional[PipelineConfig] = None,
        sanitizer: Optional[InstructionStripper] = None,
    ) -> None:
        self.detectors = [d for d in detectors if d.enabled]
        self.config = config or PipelineConfig()
        self.sanitizer = sanitizer or InstructionStripper()

    def run(
        self,
        text: str,
        context: Optional[ScanContext] = None,
        audit_id: Optional[str] = None,
    ) -> FirewallResult:
        """
        Run the full detection pipeline on the given text.

        Returns a FirewallResult with the aggregated decision.
        """
        start_time = time.perf_counter()
        all_signals: List[DetectionSignal] = []
        clean_text = text

        for detector in self.detectors:
            # Enforce time budget
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            if elapsed_ms > self.config.max_scan_ms:
                break

            try:
                signals = detector.detect(text, context)
            except Exception:
                # Never let a detector crash the pipeline
                # Log silently and continue
                signals = []

            all_signals.extend(signals)

            # Short-circuit if we have a high-confidence block signal
            if not self.config.collect_all_signals and signals:
                max_conf = max(s.confidence for s in signals)
                if max_conf >= self.config.confidence_threshold:
                    break

        scan_duration_ms = (time.perf_counter() - start_time) * 1000

        # ── Determine final action ─────────────────────────
        action = self._decide_action(all_signals)

        # ── Sanitize if action is SANITIZE ─────────────────
        if action == FirewallAction.SANITIZE:
            clean_text, was_modified = self.sanitizer.strip(text)
            if not was_modified:
                # Sanitizer couldn't clean it — escalate to BLOCK
                action = FirewallAction.BLOCK

        return FirewallResult(
            action=action,
            original_input=text,
            clean_input=clean_text if action == FirewallAction.SANITIZE else text,
            signals=all_signals,
            audit_id=audit_id,
            scan_duration_ms=round(scan_duration_ms, 2),
        )

    def _decide_action(self, signals: List[DetectionSignal]) -> FirewallAction:
        """
        Determine the final action based on collected signals.

        Decision logic:
        - No signals → ALLOW
        - Any CRITICAL pattern (confidence >= 0.95) → BLOCK
        - Configured on_detect action for lower confidence signals
        """
        if not signals:
            return FirewallAction.ALLOW

        max_confidence = max(s.confidence for s in signals)

        if max_confidence >= 0.95:
            return FirewallAction.BLOCK

        if max_confidence >= self.config.confidence_threshold:
            return self.config.on_detect

        # Below threshold — alert only
        return FirewallAction.ALERT
