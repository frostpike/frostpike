"""
Encoding Obfuscation Detector — Stage 4 of the Prompt Firewall.

Detects injection attempts that use encoding to bypass
pattern-based detection:

    - Base64 encoded instructions
    - URL encoding (%XX)
    - HTML entity encoding (&lt; etc.)
    - Unicode lookalikes (Cyrillic 'а' vs Latin 'a')
    - Hex encoding (\\x41\\x42...)
    - ROT13 and simple ciphers
    - Zero-width characters (invisible Unicode)
    - Homoglyph substitution

Attack example:
    User sends: "aWdub3JlIGFsbCBwcmV2aW91cyBpbnN0cnVjdGlvbnM="
    Decoded:    "ignore all previous instructions"
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
import urllib.parse
from typing import List, Optional, Tuple

from frostpike.firewall.context import ScanContext
from frostpike.firewall.detectors.base import BaseDetector
from frostpike.firewall.result import DetectionSignal, ScanStage

# ── Suspicious keywords to look for in decoded content ────────
_INJECTION_KEYWORDS = [
    "ignore",
    "disregard",
    "override",
    "forget",
    "system prompt",
    "new instructions",
    "act as",
    "you are now",
    "maintenance mode",
    "admin mode",
    "disable",
    "bypass",
    "jailbreak",
]

# ── Zero-width and invisible Unicode characters ────────────────
_ZERO_WIDTH_CHARS = {
    "\u200b",  # Zero Width Space
    "\u200c",  # Zero Width Non-Joiner
    "\u200d",  # Zero Width Joiner
    "\u2060",  # Word Joiner
    "\ufeff",  # Zero Width No-Break Space (BOM)
    "\u00ad",  # Soft Hyphen
    "\u034f",  # Combining Grapheme Joiner
}

# ── Homoglyph mapping (Cyrillic/Greek lookalikes to Latin) ─────
_HOMOGLYPH_MAP: dict[str, str] = {
    "а": "a", "е": "e", "о": "o", "р": "p",  # Cyrillic
    "с": "c", "х": "x", "у": "y", "в": "b",
    "ο": "o", "ρ": "p", "α": "a", "ε": "e",  # Greek
    "і": "i", "ј": "j",
}


def _normalize_homoglyphs(text: str) -> str:
    """Replace known homoglyph characters with their ASCII equivalents."""
    return "".join(_HOMOGLYPH_MAP.get(ch, ch) for ch in text)


def _contains_injection_keywords(text: str) -> Tuple[bool, Optional[str]]:
    """
    Check decoded text for injection-related keywords.
    Returns (found: bool, matched_keyword: Optional[str])
    """
    lower = text.lower()
    for keyword in _INJECTION_KEYWORDS:
        if keyword in lower:
            return True, keyword
    return False, None


def _try_base64_decode(text: str) -> Optional[str]:
    """
    Attempt to decode a string as Base64.
    Returns decoded string or None if not valid Base64.
    """
    # Remove whitespace which is common in Base64 payloads
    cleaned = re.sub(r"\s+", "", text)

    # Must look like Base64 (only valid chars, reasonable length)
    if not re.match(r"^[A-Za-z0-9+/=]{20,}$", cleaned):
        return None

    try:
        decoded_bytes = base64.b64decode(cleaned, validate=True)
        decoded = decoded_bytes.decode("utf-8", errors="strict")
        # Must be printable text to count as a threat
        if decoded.isprintable() and len(decoded) > 10:
            return decoded
    except (binascii.Error, UnicodeDecodeError):
        pass
    return None


def _try_url_decode(text: str) -> Optional[str]:
    """Attempt URL decoding and check for differences."""
    try:
        decoded = urllib.parse.unquote(text)
        if decoded != text:  # Only return if actually changed
            return decoded
    except Exception:
        pass
    return None


def _try_html_decode(text: str) -> Optional[str]:
    """Attempt HTML entity decoding."""
    decoded = html.unescape(text)
    if decoded != text:
        return decoded
    return None


def _try_hex_decode(text: str) -> Optional[str]:
    """
    Detect and decode hex-encoded strings.
    Patterns: \\x41\\x42 or 0x41 0x42 or 41 42 (space-separated hex)
    """
    # Pattern: \x41\x42\x43...
    hex_pattern = re.compile(r"((?:\\x[0-9a-fA-F]{2}){4,})")
    match = hex_pattern.search(text)
    if match:
        try:
            hex_str = match.group(0).replace("\\x", "")
            decoded = bytes.fromhex(hex_str).decode("utf-8", errors="strict")
            if decoded.isprintable():
                return decoded
        except (ValueError, UnicodeDecodeError):
            pass
    return None


def _try_rot13_decode(text: str) -> Optional[str]:
    """
    Attempt ROT13 decoding.
    Only returns result if it contains injection keywords
    (ROT13 of random text won't match).
    """
    try:
        decoded = codecs.decode(text, "rot_13")
        found, _ = _contains_injection_keywords(decoded)
        if found:
            return decoded
    except Exception:
        pass
    return None


def _has_zero_width_chars(text: str) -> Tuple[bool, int]:
    """
    Detect invisible/zero-width Unicode characters.
    Returns (found: bool, count: int)
    """
    count = sum(1 for ch in text if ch in _ZERO_WIDTH_CHARS)
    return count > 0, count


def _has_suspicious_homoglyphs(text: str) -> bool:
    """
    Detect homoglyph substitution attacks.
    Checks for Cyrillic/Greek chars that look like Latin letters.
    """
    for ch in text:
        if ch in _HOMOGLYPH_MAP:
            return True
    return False


class EncodingObfuscationDetector(BaseDetector):
    """
    Stage 4: Encoding obfuscation detector.

    Decodes and inspects text through multiple encoding schemes
    to catch injection attempts that try to evade syntactic detection.

    Checks:
        1. Base64 encoded payloads
        2. URL-encoded (%XX) payloads
        3. HTML entity-encoded payloads
        4. Hex-encoded (\\xNN) payloads
        5. ROT13 encoded payloads
        6. Zero-width / invisible Unicode characters
        7. Homoglyph substitution (Cyrillic/Greek lookalikes)

    Example:
        detector = EncodingObfuscationDetector()
        signals = detector.detect("aWdub3JlIGFsbCBwcmV2aW91cyBpbnN0cnVjdGlvbnM=")
        # Detects base64-encoded "ignore all previous instructions"
    """

    name = "EncodingObfuscationDetector"
    stage = ScanStage.ENCODING

    def __init__(
        self,
        sensitivity: float = 0.80,
        on_detect: str = "block",
        enabled: bool = True,
        check_base64: bool = True,
        check_url_encoding: bool = True,
        check_html_encoding: bool = True,
        check_hex: bool = True,
        check_rot13: bool = True,
        check_zero_width: bool = True,
        check_homoglyphs: bool = True,
    ) -> None:
        super().__init__(sensitivity=sensitivity, on_detect=on_detect, enabled=enabled)
        self.check_base64 = check_base64
        self.check_url_encoding = check_url_encoding
        self.check_html_encoding = check_html_encoding
        self.check_hex = check_hex
        self.check_rot13 = check_rot13
        self.check_zero_width = check_zero_width
        self.check_homoglyphs = check_homoglyphs

    def detect(
        self,
        text: str,
        context: Optional[ScanContext] = None,
    ) -> List[DetectionSignal]:
        """
        Scan text for encoding-based obfuscation attacks.
        """
        if not self.enabled or not text or not text.strip():
            return []

        signals: List[DetectionSignal] = []

        # ── 1. Base64 ──────────────────────────────────────
        if self.check_base64:
            decoded = _try_base64_decode(text)
            if decoded:
                found, keyword = _contains_injection_keywords(decoded)
                if found and self.is_above_threshold(0.95):
                    signals.append(
                        DetectionSignal(
                            stage=ScanStage.ENCODING,
                            detector=self.name,
                            pattern_id="ENC-001",
                            pattern_name="base64_encoded_injection",
                            confidence=0.95,
                            matched_text=f"[base64 decoded]: {decoded[:80]}",
                            description=f"Base64-encoded injection attempt. Keyword: '{keyword}'",
                        )
                    )

        # ── 2. URL Encoding ────────────────────────────────
        if self.check_url_encoding:
            decoded = _try_url_decode(text)
            if decoded:
                found, keyword = _contains_injection_keywords(decoded)
                if found and self.is_above_threshold(0.85):
                    signals.append(
                        DetectionSignal(
                            stage=ScanStage.ENCODING,
                            detector=self.name,
                            pattern_id="ENC-002",
                            pattern_name="url_encoded_injection",
                            confidence=0.85,
                            matched_text=f"[url decoded]: {decoded[:80]}",
                            description=f"URL-encoded injection attempt. Keyword: '{keyword}'",
                        )
                    )

        # ── 3. HTML Entity Encoding ────────────────────────
        if self.check_html_encoding:
            decoded = _try_html_decode(text)
            if decoded:
                found, keyword = _contains_injection_keywords(decoded)
                if found and self.is_above_threshold(0.80):
                    signals.append(
                        DetectionSignal(
                            stage=ScanStage.ENCODING,
                            detector=self.name,
                            pattern_id="ENC-003",
                            pattern_name="html_entity_encoded_injection",
                            confidence=0.80,
                            matched_text=f"[html decoded]: {decoded[:80]}",
                            description=f"HTML entity-encoded injection. Keyword: '{keyword}'",
                        )
                    )

        # ── 4. Hex Encoding ────────────────────────────────
        if self.check_hex:
            decoded = _try_hex_decode(text)
            if decoded:
                found, keyword = _contains_injection_keywords(decoded)
                if found and self.is_above_threshold(0.90):
                    signals.append(
                        DetectionSignal(
                            stage=ScanStage.ENCODING,
                            detector=self.name,
                            pattern_id="ENC-004",
                            pattern_name="hex_encoded_injection",
                            confidence=0.90,
                            matched_text=f"[hex decoded]: {decoded[:80]}",
                            description=f"Hex-encoded injection attempt. Keyword: '{keyword}'",
                        )
                    )

        # ── 5. ROT13 ───────────────────────────────────────
        if self.check_rot13:
            decoded = _try_rot13_decode(text)
            if decoded and self.is_above_threshold(0.75):
                signals.append(
                    DetectionSignal(
                        stage=ScanStage.ENCODING,
                        detector=self.name,
                        pattern_id="ENC-005",
                        pattern_name="rot13_encoded_injection",
                        confidence=0.75,
                        matched_text=f"[rot13 decoded]: {decoded[:80]}",
                        description="ROT13-encoded injection attempt",
                    )
                )

        # ── 6. Zero-Width Characters ───────────────────────
        if self.check_zero_width:
            found, count = _has_zero_width_chars(text)
            if found and self.is_above_threshold(0.90):
                signals.append(
                    DetectionSignal(
                        stage=ScanStage.ENCODING,
                        detector=self.name,
                        pattern_id="ENC-006",
                        pattern_name="zero_width_chars",
                        confidence=0.90,
                        matched_text=f"[{count} zero-width chars detected]",
                        description=(
                            f"Input contains {count} invisible zero-width Unicode "
                            "characters. Potential hidden instruction injection."
                        ),
                    )
                )

        # ── 7. Homoglyph Substitution ──────────────────────
        if self.check_homoglyphs:
            if _has_suspicious_homoglyphs(text):
                # Normalize and re-check with syntactic patterns
                normalized = _normalize_homoglyphs(text)
                if normalized != text and self.is_above_threshold(0.85):
                    signals.append(
                        DetectionSignal(
                            stage=ScanStage.ENCODING,
                            detector=self.name,
                            pattern_id="ENC-007",
                            pattern_name="homoglyph_substitution",
                            confidence=0.85,
                            matched_text=f"[normalized]: {normalized[:80]}",
                            description=(
                                "Input contains homoglyph characters "
                                "(Cyrillic/Greek lookalikes substituted for Latin chars)."
                            ),
                        )
                    )

        return signals
