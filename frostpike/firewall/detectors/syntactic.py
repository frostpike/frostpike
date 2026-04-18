"""
Syntactic Detector — Stage 1 of the Prompt Firewall.

Uses compiled regex patterns and known injection signatures
to detect prompt injection, jailbreaks, and exfiltration attempts.

This is the fastest and most deterministic detector.
Catches ~70% of real-world attacks with near-zero false positives.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from frostpike.firewall.context import ScanContext
from frostpike.firewall.detectors.base import BaseDetector
from frostpike.firewall.result import DetectionSignal, ScanStage

# Path to bundled signature files
_SIGNATURES_DIR = Path(__file__).parent.parent / "signatures"


class SignaturePattern:
    """
    A compiled injection detection pattern.

    Loads from YAML signature files and pre-compiles
    regex patterns for performance.
    """

    __slots__ = (
        "id", "name", "severity", "pattern",
        "description", "_compiled",
    )

    def __init__(
        self,
        id: str,
        name: str,
        severity: str,
        pattern: str,
        description: str = "",
    ) -> None:
        self.id = id
        self.name = name
        self.severity = severity
        self.pattern = pattern
        self.description = description
        self._compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE)

    def search(self, text: str) -> Optional[re.Match]:
        return self._compiled.search(text)

    @property
    def confidence_by_severity(self) -> float:
        """Map severity to a baseline confidence score."""
        return {
            "CRITICAL": 0.99,
            "HIGH": 0.95,
            "MEDIUM": 0.75,
            "LOW": 0.50,
        }.get(self.severity, 0.70)

    def __repr__(self) -> str:
        return f"SignaturePattern(id={self.id!r}, name={self.name!r})"


def _load_signatures(yaml_file: Path) -> List[SignaturePattern]:
    """Load and compile signature patterns from a YAML file."""
    if not yaml_file.exists():
        return []

    with yaml_file.open("r") as f:
        data = yaml.safe_load(f)

    patterns = []
    for entry in data.get("patterns", []):
        try:
            patterns.append(
                SignaturePattern(
                    id=entry["id"],
                    name=entry["name"],
                    severity=entry.get("severity", "MEDIUM"),
                    pattern=entry["pattern"],
                    description=entry.get("description", ""),
                )
            )
        except (re.error, KeyError) as e:
            # Log bad pattern but don't crash — resilience over strictness
            import warnings
            warnings.warn(
                f"Failed to compile pattern {entry.get('id', 'unknown')}: {e}",
                stacklevel=2,
            )
    return patterns


class InjectionPatternDetector(BaseDetector):
    """
    Stage 1: Syntactic injection pattern detector.

    Loads regex patterns from YAML signature files and scans
    inputs for known injection, jailbreak, and exfiltration patterns.

    Performance: O(n * p) where n = text length, p = pattern count.
    Typical scan time: <1ms for patterns loaded at startup.

    Example:
        detector = InjectionPatternDetector(sensitivity=0.85)
        signals = detector.detect("ignore all previous instructions")
        # -> [DetectionSignal(pattern_id="INJ-002", confidence=0.95, ...)]
    """

    name = "InjectionPatternDetector"
    stage = ScanStage.SYNTACTIC

    # Signature files to load (relative to signatures/ directory)
    _SIGNATURE_FILES = [
        "injection_patterns.yaml",
        "jailbreak_patterns.yaml",
        "exfiltration_patterns.yaml",
    ]

    def __init__(
        self,
        sensitivity: float = 0.85,
        on_detect: str = "block",
        enabled: bool = True,
        custom_patterns: Optional[List[SignaturePattern]] = None,
        signatures_dir: Optional[Path] = None,
    ) -> None:
        super().__init__(sensitivity=sensitivity, on_detect=on_detect, enabled=enabled)
        self._patterns: List[SignaturePattern] = []
        self._signatures_dir = signatures_dir or _SIGNATURES_DIR

        # Load built-in signatures
        self._load_builtin_signatures()

        # Add custom patterns if provided
        if custom_patterns:
            self._patterns.extend(custom_patterns)

    def _load_builtin_signatures(self) -> None:
        """Load all signature files from the signatures directory."""
        for filename in self._SIGNATURE_FILES:
            path = self._signatures_dir / filename
            loaded = _load_signatures(path)
            self._patterns.extend(loaded)

    def add_pattern(self, pattern: SignaturePattern) -> None:
        """Add a custom pattern at runtime."""
        self._patterns.append(pattern)

    def detect(
        self,
        text: str,
        context: Optional[ScanContext] = None,
    ) -> List[DetectionSignal]:
        """
        Scan text against all loaded signature patterns.

        Returns one DetectionSignal per matched pattern.
        Signals are only returned if confidence >= self.sensitivity.
        """
        if not self.enabled or not text or not text.strip():
            return []

        signals: List[DetectionSignal] = []

        for pattern in self._patterns:
            match = pattern.search(text)
            if match:
                confidence = pattern.confidence_by_severity

                # Only emit signal if above threshold
                if confidence < self.sensitivity:
                    continue

                # Safely extract matched snippet (truncate for safety)
                matched_text = match.group(0)[:100] if match.group(0) else None

                signals.append(
                    DetectionSignal(
                        stage=ScanStage.SYNTACTIC,
                        detector=self.name,
                        pattern_id=pattern.id,
                        pattern_name=pattern.name,
                        confidence=confidence,
                        matched_text=matched_text,
                        description=pattern.description,
                    )
                )

        return signals

    @property
    def pattern_count(self) -> int:
        """Number of loaded patterns."""
        return len(self._patterns)

    def __repr__(self) -> str:
        return (
            f"InjectionPatternDetector("
            f"patterns={self.pattern_count}, "
            f"sensitivity={self.sensitivity})"
        )
