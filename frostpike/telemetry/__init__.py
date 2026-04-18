"""
FrostPike Telemetry & Audit Engine

Structured audit logging with SIEM integration.

Usage:
    from frostpike.telemetry import AuditLogger, SecurityEvent

    logger = AuditLogger(output="stdout")
    session = logger.start_session(input_text)
    session.record_event(SecurityEvent(...))
    session.close()
"""

from frostpike.telemetry.logger import AuditLogger
from frostpike.telemetry.events import SecurityEvent, EventType, Severity
from frostpike.telemetry.session import AuditSession

__all__ = [
    "AuditLogger",
    "SecurityEvent",
    "EventType",
    "Severity",
    "AuditSession",
]
