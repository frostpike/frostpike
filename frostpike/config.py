"""
FrostPike Configuration

Centralised configuration management with environment variable support.
"""

from __future__ import annotations

import os
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator
from pydantic_settings import BaseSettings


class LogLevel(str, Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class ViolationAction(str, Enum):
    BLOCK = "block"
    ALERT = "alert"
    SANITIZE = "sanitize"


class SandboxBackendEnum(str, Enum):
    RESTRICTED_PYTHON = "restrictedpython"
    DOCKER = "docker"
    GVISOR = "gvisor"


class FrostPikeConfig(BaseSettings):
    """
    FrostPike global configuration.

    All fields can be set via environment variables prefixed with FROSTPIKE_.

    Example:
        FROSTPIKE_LOG_LEVEL=DEBUG
        FROSTPIKE_DEFAULT_ACTION=block
    """

    model_config = {"env_prefix": "FROSTPIKE_", "env_file": ".env"}

    # ── Core ───────────────────────────────────────────────
    log_level: LogLevel = Field(
        default=LogLevel.INFO,
        description="Log level for FrostPike internal logs"
    )
    default_action: ViolationAction = Field(
        default=ViolationAction.BLOCK,
        description="Default action when a violation is detected"
    )
    policy_file: Optional[str] = Field(
        default=None,
        description="Path to YAML policy file"
    )
    telemetry_enabled: bool = Field(
        default=False,
        description="Enable anonymous usage telemetry"
    )

    # ── Firewall ───────────────────────────────────────────
    firewall_sensitivity: float = Field(
        default=0.85,
        ge=0.0,
        le=1.0,
        description="Semantic detector sensitivity threshold"
    )
    firewall_syntactic: bool = Field(default=True)
    firewall_semantic: bool = Field(default=True)
    firewall_contextual: bool = Field(default=True)
    firewall_encoding: bool = Field(default=True)

    # ── Sandbox ────────────────────────────────────────────
    sandbox_backend: SandboxBackendEnum = Field(
        default=SandboxBackendEnum.RESTRICTED_PYTHON
    )
    sandbox_memory_mb: int = Field(default=256, ge=32, le=4096)
    sandbox_cpu_time_seconds: int = Field(default=10, ge=1, le=300)

    # ── Rate Limiting ──────────────────────────────────────
    redis_url: Optional[str] = Field(
        default=None,
        description="Redis URL for distributed rate limiting"
    )

    # ── Audit Logging ──────────────────────────────────────
    audit_output: str = Field(default="stdout")
    audit_log_file: Optional[str] = Field(default=None)

    # ── Alerting ───────────────────────────────────────────
    slack_webhook: Optional[str] = Field(default=None)
    pagerduty_key: Optional[str] = Field(default=None)

    @field_validator("firewall_sensitivity")
    @classmethod
    def validate_sensitivity(cls, v: float) -> float:
        if not 0.0 <= v <= 1.0:
            raise ValueError("firewall_sensitivity must be between 0.0 and 1.0")
        return v


# ── Global singleton ──────────────────────────────────────
_config: Optional[FrostPikeConfig] = None


def get_config() -> FrostPikeConfig:
    """Get or create the global FrostPike configuration."""
    global _config
    if _config is None:
        _config = FrostPikeConfig()
    return _config


def configure(**kwargs) -> FrostPikeConfig:
    """Override global configuration programmatically."""
    global _config
    _config = FrostPikeConfig(**kwargs)
    return _config
