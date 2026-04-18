"""
BaseDetector — Abstract base class for all firewall detectors.

Every detector follows a simple contract:
    detector.detect(text, context) -> List[DetectionSignal]

Detectors are stateless (per scan) and can be composed freely.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from frostpike.firewall.result import DetectionSignal
    from frostpike.firewall.context import ScanContext


class BaseDetector(ABC):
    """
    Abstract base class for prompt firewall detectors.

    Subclasses must implement `detect()`.
    Optionally override `name` and `stage`.
    """

    #: Human-readable name (used in logs and audit events)
    name: str = "base_detector"

    #: Pipeline stage this detector belongs to
    stage: str = "unknown"

    #: Whether this detector is enabled by default
    enabled_by_default: bool = True

    def __init__(
        self,
        sensitivity: float = 0.85,
        on_detect: str = "block",  # "block" | "alert" | "sanitize"
        enabled: bool = True,
    ) -> None:
        if not 0.0 <= sensitivity <= 1.0:
            raise ValueError(f"sensitivity must be 0.0–1.0, got {sensitivity}")
        self.sensitivity = sensitivity
        self.on_detect = on_detect
        self.enabled = enabled

    @abstractmethod
    def detect(
        self,
        text: str,
        context: Optional["ScanContext"] = None,
    ) -> "List[DetectionSignal]":
        """
        Scan text for security signals.

        Args:
            text:    The text to scan (user input, tool output, etc.)
            context: Optional scan context (session history, agent info)

        Returns:
            List of DetectionSignal objects. Empty list = clean.
        """
        ...

    def is_above_threshold(self, confidence: float) -> bool:
        """Check if a confidence score meets this detector's threshold."""
        return confidence >= self.sensitivity

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"sensitivity={self.sensitivity}, "
            f"enabled={self.enabled})"
        )
