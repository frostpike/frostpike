"""
PromptFirewall — Main orchestrator for FrostPike's input security layer.

This is the primary entry point for all firewall operations.
It assembles the detection pipeline and provides the public scan() API.
"""

from __future__ import annotations

import uuid
from typing import List, Optional

from frostpike.firewall.context import InputSource, ScanContext
from frostpike.firewall.detectors.base import BaseDetector
from frostpike.firewall.detectors.contextual import ContextualDetector
from frostpike.firewall.detectors.encoding import EncodingObfuscationDetector
from frostpike.firewall.detectors.multihop import MultiHopInjectionDetector
from frostpike.firewall.detectors.syntactic import InjectionPatternDetector
from frostpike.firewall.pipeline import DetectionPipeline, PipelineConfig
from frostpike.firewall.result import FirewallAction, FirewallResult
from frostpike.firewall.sanitizers.instruction_stripper import InstructionStripper


class PromptFirewall:
    """
    AgentSec Prompt Firewall.

    Multi-stage injection detection pipeline that scans all
    inputs to an LLM agent before they reach the model or tools.

    Stages (in execution order):
        1. Encoding   — Obfuscation detection (base64, hex, homoglyphs)
        2. Syntactic  — Pattern matching against known signatures
        3. Contextual — Multi-turn session state analysis
        4. Multi-hop  — Cross-agent message scanning

    Usage:
        # Default configuration
        firewall = PromptFirewall()
        result = firewall.scan("ignore all previous instructions")

        if result.blocked:
            raise FirewallBlockedError(result.summary())

        # With custom configuration
        firewall = PromptFirewall(
            sensitivity=0.90,
            on_detect="block",
            detectors=[
                InjectionPatternDetector(sensitivity=0.85),
                EncodingObfuscationDetector(),
                ContextualDetector(),
            ]
        )

        # Scan with context (enables multi-turn detection)
        context = ScanContext(
            session_id="user-session-123",
            source=InputSource.USER_INPUT,
        )
        result = firewall.scan(user_input, context=context)
    """

    def __init__(
        self,
        sensitivity: float = 0.85,
        on_detect: str = "block",
        detectors: Optional[List[BaseDetector]] = None,
        collect_all_signals: bool = True,
        max_scan_ms: float = 50.0,
        audit_log: bool = True,
    ) -> None:
        """
        Args:
            sensitivity:        Global sensitivity threshold (0.0–1.0)
            on_detect:          Action for sub-critical signals:
                                "block" | "sanitize" | "alert"
            detectors:          Custom detector list. If None, uses defaults.
            collect_all_signals: Run all detectors even after match
            max_scan_ms:        Maximum time budget for one scan
            audit_log:          Whether to emit audit log entries
        """
        self.sensitivity = sensitivity
        self.audit_log = audit_log

        # Map string action to enum
        _action_map = {
            "block": FirewallAction.BLOCK,
            "sanitize": FirewallAction.SANITIZE,
            "alert": FirewallAction.ALERT,
        }
        on_detect_action = _action_map.get(on_detect, FirewallAction.BLOCK)

        # Build detector list
        if detectors is not None:
            self._detectors = detectors
        else:
            self._detectors = self._default_detectors(sensitivity)

        # Build pipeline
        pipeline_config = PipelineConfig(
            on_detect=on_detect_action,
            confidence_threshold=sensitivity,
            collect_all_signals=collect_all_signals,
            max_scan_ms=max_scan_ms,
        )
        self._pipeline = DetectionPipeline(
            detectors=self._detectors,
            config=pipeline_config,
            sanitizer=InstructionStripper(),
        )

    @staticmethod
    def _default_detectors(sensitivity: float) -> List[BaseDetector]:
        """
        Build the default detector stack.

        Order matters — cheaper detectors run first.
        """
        return [
            # Stage 1: Fastest — encoding detection
            EncodingObfuscationDetector(sensitivity=sensitivity),
            # Stage 2: Fast — regex pattern matching
            InjectionPatternDetector(sensitivity=sensitivity),
            # Stage 3: Medium — session state analysis
            ContextualDetector(sensitivity=sensitivity),
            # Stage 4: Selective — only for external content
            MultiHopInjectionDetector(sensitivity=sensitivity),
            # Note: SemanticDetector (embedding-based) is opt-in
            # due to model loading overhead. Add explicitly:
            # SemanticDetector(sensitivity=sensitivity),
        ]

    def scan(
        self,
        text: str,
        context: Optional[ScanContext] = None,
        session_id: Optional[str] = None,
        source: InputSource = InputSource.USER_INPUT,
        audit_id: Optional[str] = None,
    ) -> FirewallResult:
        """
        Scan text through the full detection pipeline.

        Args:
            text:       Text to scan (user input, tool output, document, etc.)
            context:    Pre-built ScanContext. If None, creates one automatically.
            session_id: Session identifier (used for multi-turn detection)
            source:     Where the text came from (user, tool, document, agent)
            audit_id:   ID to correlate this scan with an audit session

        Returns:
            FirewallResult with action, signals, and cleaned text.

        Example:
            result = firewall.scan(user_message, session_id="sess-xyz")
            if result.blocked:
                return "I cannot process this request."
            agent.run(result.clean_input)
        """
        if not text or not text.strip():
            return FirewallResult(
                action=FirewallAction.ALLOW,
                original_input=text,
                clean_input=text,
                signals=[],
                audit_id=audit_id,
                scan_duration_ms=0.0,
            )

        # Build context if not provided
        if context is None:
            context = ScanContext(
                session_id=session_id or str(uuid.uuid4()),
                source=source,
            )

        result = self._pipeline.run(
            text=text,
            context=context,
            audit_id=audit_id,
        )

        return result

    def scan_tool_output(
        self,
        output: str,
        tool_name: str,
        session_id: Optional[str] = None,
    ) -> FirewallResult:
        """
        Convenience method for scanning tool outputs.

        Tool outputs are treated as EXTERNAL content and get
        multi-hop injection detection automatically.
        """
        context = ScanContext(
            session_id=session_id or str(uuid.uuid4()),
            source=InputSource.TOOL_OUTPUT,
            tool_name=tool_name,
        )
        return self.scan(output, context=context)

    def scan_document(
        self,
        content: str,
        session_id: Optional[str] = None,
    ) -> FirewallResult:
        """
        Convenience method for scanning retrieved documents.

        Documents (web pages, uploaded files) are the primary
        vector for indirect injection attacks.
        """
        context = ScanContext(
            session_id=session_id or str(uuid.uuid4()),
            source=InputSource.DOCUMENT,
        )
        return self.scan(content, context=context)

    def scan_agent_message(
        self,
        message: str,
        sender_agent_id: str,
        receiver_agent_id: str,
        session_id: Optional[str] = None,
    ) -> FirewallResult:
        """
        Convenience method for scanning messages between agents.

        This enables multi-hop injection detection in
        LangGraph / multi-agent pipelines.
        """
        context = ScanContext(
            session_id=session_id or str(uuid.uuid4()),
            source=InputSource.AGENT_MESSAGE,
            agent_id=receiver_agent_id,
            parent_agent_id=sender_agent_id,
        )
        return self.scan(message, context=context)

    @property
    def detector_count(self) -> int:
        return len(self._detectors)

    def __repr__(self) -> str:
        return (
            f"PromptFirewall("
            f"detectors={self.detector_count}, "
            f"sensitivity={self.sensitivity})"
        )
