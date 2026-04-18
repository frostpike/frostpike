"""
FrostPike Sandbox Runtime

Isolated execution environment for agent code execution tools.

Backends:
    - restrictedpython: Lightweight Python restriction (default)
    - docker:           Container-level isolation (medium security)
    - gvisor:           OS-level isolation (high security / production)

Usage:
    from frostpike.sandbox import SecureSandbox, SandboxProfile

    sandbox = SecureSandbox(
        profile=SandboxProfile(
            network_access=False,
            allowed_imports=["math", "json", "re"],
            memory_limit_mb=256,
            cpu_time_limit_seconds=10,
        )
    )

    result = sandbox.execute("print(1 + 1)")
"""

from frostpike.sandbox.sandbox import SecureSandbox
from frostpike.sandbox.profiles import SandboxProfile, SandboxBackend
from frostpike.sandbox.result import SandboxResult

__all__ = [
    "SecureSandbox",
    "SandboxProfile",
    "SandboxBackend",
    "SandboxResult",
]
