"""
Shared models and enums for the Tool Permission Layer.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class DataClassification(str, Enum):
    """
    Data sensitivity classification levels.

    Tools can be restricted to only handle data up to a
    certain classification level.

    Hierarchy (lowest → highest):
        PUBLIC < INTERNAL < CONFIDENTIAL < SECRET < TOP_SECRET
    """

    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    SECRET = "SECRET"
    TOP_SECRET = "TOP_SECRET"

    def __le__(self, other: "DataClassification") -> bool:
        order = list(DataClassification)
        return order.index(self) <= order.index(other)

    def __lt__(self, other: "DataClassification") -> bool:
        order = list(DataClassification)
        return order.index(self) < order.index(other)

    def __ge__(self, other: "DataClassification") -> bool:
        return not self.__lt__(other)

    def __gt__(self, other: "DataClassification") -> bool:
        return not self.__le__(other)


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class ToolCategory(str, Enum):
    """
    Broad categories for classifying tools by risk level.
    Used by policies to apply category-wide rules.
    """

    FILESYSTEM = "filesystem"       # Read/write local files
    NETWORK = "network"             # HTTP/API calls
    DATABASE = "database"           # Database queries
    CODE_EXECUTION = "code_execution"  # Run code
    EXTERNAL_API = "external_api"   # Third-party APIs
    EMAIL = "email"                 # Send/read email
    MEMORY = "memory"               # Agent memory systems
    SEARCH = "search"               # Web/document search
    COMMUNICATION = "communication" # Slack, Teams, etc.
    INTERNAL_API = "internal_api"   # Internal services
    UNKNOWN = "unknown"


class RateLimit(BaseModel):
    """
    Rate limit configuration for a tool or scope.

    Supports common rate limit formats:
        RateLimit(calls=100, period="1h")
        RateLimit(calls=10, period="1m")
        RateLimit(calls=1000, period="1d")
    """

    calls: int = Field(gt=0, description="Maximum number of calls in the period")
    period: str = Field(description="Time period: '1m', '5m', '1h', '1d'")
    burst: Optional[int] = Field(
        default=None,
        description="Allow burst above limit (token bucket)",
    )

    @property
    def period_seconds(self) -> int:
        """Convert period string to seconds."""
        unit_map = {"s": 1, "m": 60, "h": 3600, "d": 86400}
        period = self.period.strip().lower()
        if len(period) < 2:
            raise ValueError(f"Invalid period format: {self.period!r}")
        try:
            value = int(period[:-1])
            unit = period[-1]
            if unit not in unit_map:
                raise ValueError(f"Unknown time unit: {unit!r}")
            return value * unit_map[unit]
        except (ValueError, IndexError) as e:
            raise ValueError(f"Invalid period format: {self.period!r}") from e

    def __str__(self) -> str:
        return f"{self.calls}/{self.period}"


class ToolCallRecord(BaseModel):
    """Record of a single tool invocation."""

    tool_name: str
    args: Dict[str, Any] = Field(default_factory=dict)
    result_summary: Optional[str] = None
    blocked: bool = False
    block_reason: Optional[str] = None
    duration_ms: Optional[float] = None
    session_id: Optional[str] = None
    timestamp: Optional[str] = None
