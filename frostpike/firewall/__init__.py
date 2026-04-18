"""
FrostPike Prompt Firewall

Multi-stage injection detection pipeline.

Stages:
    1. Syntactic  — Pattern matching + known signatures
    2. Semantic   — Embedding-based classifier
    3. Contextual — Conversation state tracking
    4. Multi-hop  — Cross-agent message scanning
    5. Encoding   — Obfuscation detection

Usage:
    from frostpike.firewall import PromptFirewall, FirewallResult
    from frostpike.firewall.detectors import InjectionPatternDetector

    firewall = PromptFirewall(sensitivity=0.85)
    result = firewall.scan("user input here")

    if result.blocked:
        print(f"Blocked: {result.reason}")
"""

from frostpike.firewall.firewall import PromptFirewall
from frostpike.firewall.result import FirewallResult, FirewallAction
from frostpike.firewall.detectors.syntactic import InjectionPatternDetector
from frostpike.firewall.detectors.contextual import ContextualDetector
from frostpike.firewall.detectors.encoding import EncodingObfuscationDetector

__all__ = [
    "PromptFirewall",
    "FirewallResult",
    "FirewallAction",
    "InjectionPatternDetector",
    "ContextualDetector",
    "EncodingObfuscationDetector",
]
