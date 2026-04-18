"""
RateCounter — Thread-safe rate limiting for tool calls.

Supports two backends:
    - InMemoryRateCounter: Single-process, development/testing
    - RedisRateCounter:    Distributed, production multi-instance

Both implement the same interface: increment() + is_exceeded().
Uses a sliding window algorithm for accurate rate limiting.
"""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from typing import Deque, Dict, Optional, Tuple

from frostpike.permissions.models import RateLimit


class BaseRateCounter(ABC):
    """Abstract base for rate counter backends."""

    @abstractmethod
    def increment(self, key: str, rate_limit: RateLimit) -> Tuple[int, bool]:
        """
        Increment the counter for `key` and check if rate is exceeded.

        Returns:
            (current_count: int, is_exceeded: bool)
        """
        ...

    @abstractmethod
    def get_reset_time(self, key: str, rate_limit: RateLimit) -> Optional[int]:
        """
        Get seconds until the rate limit window resets for `key`.
        Returns None if no data for key.
        """
        ...

    @abstractmethod
    def reset(self, key: str) -> None:
        """Reset the counter for `key`."""
        ...


class InMemoryRateCounter(BaseRateCounter):
    """
    Sliding window rate counter backed by in-memory deques.

    Thread-safe via per-key locks.

    Suitable for:
        - Single-process deployments
        - Development and testing
        - Low-throughput production environments

    NOT suitable for:
        - Multi-process deployments
        - Kubernetes with multiple replicas

    Algorithm: Sliding window log
        - Stores timestamps of recent calls in a deque
        - Evicts timestamps older than the window on each check
        - Count of remaining timestamps = calls in window
    """

    def __init__(self) -> None:
        # {key: deque of timestamps}
        self._windows: Dict[str, Deque[float]] = defaultdict(deque)
        # Per-key locks for thread safety
        self._locks: Dict[str, threading.Lock] = defaultdict(threading.Lock)
        # Global lock for _locks dict itself
        self._global_lock = threading.Lock()

    def _get_lock(self, key: str) -> threading.Lock:
        with self._global_lock:
            return self._locks[key]

    def increment(self, key: str, rate_limit: RateLimit) -> Tuple[int, bool]:
        """
        Add current timestamp to window and return (count, exceeded).
        """
        lock = self._get_lock(key)
        window_seconds = rate_limit.period_seconds
        now = time.monotonic()
        cutoff = now - window_seconds

        with lock:
            window = self._windows[key]

            # Evict timestamps outside the sliding window
            while window and window[0] < cutoff:
                window.popleft()

            # Add current call
            window.append(now)
            current_count = len(window)

        is_exceeded = current_count > rate_limit.calls
        return current_count, is_exceeded

    def get_reset_time(self, key: str, rate_limit: RateLimit) -> Optional[int]:
        """
        Returns seconds until oldest call in window expires.
        """
        lock = self._get_lock(key)
        window_seconds = rate_limit.period_seconds

        with lock:
            window = self._windows.get(key)
            if not window:
                return None
            oldest = window[0]
            reset_at = oldest + window_seconds
            remaining = max(0, int(reset_at - time.monotonic()))
            return remaining

    def reset(self, key: str) -> None:
        """Clear all records for a key."""
        lock = self._get_lock(key)
        with lock:
            self._windows[key].clear()

    @property
    def tracked_keys(self) -> int:
        """Number of keys currently being tracked."""
        return len(self._windows)


class RedisRateCounter(BaseRateCounter):
    """
    Sliding window rate counter backed by Redis.

    Uses Redis sorted sets for O(log N) operations.
    Suitable for distributed deployments.

    Requires: pip install frostpike[redis]

    Implementation:
        - Key: frostpike:rate:{key}
        - Value: sorted set of timestamps (score = timestamp)
        - On increment: ZADD + ZREMRANGEBYSCORE + ZCARD
        - TTL set on each key to auto-expire unused counters
    """

    def __init__(self, redis_url: str, key_prefix: str = "frostpike:rate:") -> None:
        try:
            import redis
        except ImportError as e:
            raise ImportError(
                "Redis support requires: pip install frostpike[redis]"
            ) from e

        self._redis = redis.from_url(redis_url, decode_responses=True)
        self._key_prefix = key_prefix

    def _make_key(self, key: str) -> str:
        return f"{self._key_prefix}{key}"

    def increment(self, key: str, rate_limit: RateLimit) -> Tuple[int, bool]:
        """
        Atomically add timestamp and count calls in window.
        Uses a Lua script for atomicity.
        """
        import redis

        redis_key = self._make_key(key)
        now = time.time()
        window_seconds = rate_limit.period_seconds
        cutoff = now - window_seconds

        # Lua script for atomic sliding window increment
        lua_script = """
        local key = KEYS[1]
        local now = tonumber(ARGV[1])
        local cutoff = tonumber(ARGV[2])
        local ttl = tonumber(ARGV[3])

        -- Remove expired entries
        redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)

        -- Add current timestamp (use unique member to handle sub-ms precision)
        redis.call('ZADD', key, now, now .. ':' .. math.random(1000000))

        -- Set TTL to auto-clean unused keys
        redis.call('EXPIRE', key, ttl)

        -- Return current count
        return redis.call('ZCARD', key)
        """

        try:
            count = self._redis.eval(
                lua_script,
                1,
                redis_key,
                str(now),
                str(cutoff),
                str(window_seconds + 1),
            )
            is_exceeded = int(count) > rate_limit.calls
            return int(count), is_exceeded
        except redis.RedisError as e:
            # Fail open on Redis errors to avoid blocking all tool calls
            # In production, consider fail-closed depending on risk tolerance
            import warnings
            warnings.warn(f"Redis rate counter error (failing open): {e}", stacklevel=2)
            return 0, False

    def get_reset_time(self, key: str, rate_limit: RateLimit) -> Optional[int]:
        """Get time until oldest entry in window expires."""
        redis_key = self._make_key(key)
        now = time.time()
        window_seconds = rate_limit.period_seconds

        try:
            # Get oldest timestamp in window
            oldest = self._redis.zrange(redis_key, 0, 0, withscores=True)
            if not oldest:
                return None
            oldest_score = oldest[0][1]
            reset_at = oldest_score + window_seconds
            return max(0, int(reset_at - now))
        except Exception:
            return None

    def reset(self, key: str) -> None:
        redis_key = self._make_key(key)
        try:
            self._redis.delete(redis_key)
        except Exception:
            pass


class RateCounter:
    """
    Factory that selects the appropriate backend.

    Uses Redis if FROSTPIKE_REDIS_URL is configured,
    falls back to in-memory otherwise.

    Usage:
        counter = RateCounter()  # Auto-selects backend

        # Check + increment in one call
        count, exceeded = counter.increment(
            key="tool:RequestsTool:user-123",
            rate_limit=RateLimit(calls=100, period="1h")
        )
        if exceeded:
            raise RateLimitExceeded(...)
    """

    def __init__(self, redis_url: Optional[str] = None) -> None:
        if redis_url:
            self._backend: BaseRateCounter = RedisRateCounter(redis_url)
        else:
            # Check environment variable
            import os
            env_redis = os.getenv("FROSTPIKE_REDIS_URL")
            if env_redis:
                self._backend = RedisRateCounter(env_redis)
            else:
                self._backend = InMemoryRateCounter()

    def increment(self, key: str, rate_limit: RateLimit) -> Tuple[int, bool]:
        return self._backend.increment(key, rate_limit)

    def get_reset_time(self, key: str, rate_limit: RateLimit) -> Optional[int]:
        return self._backend.get_reset_time(key, rate_limit)

    def reset(self, key: str) -> None:
        self._backend.reset(key)

    def make_key(
        self,
        tool_name: str,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> str:
        """
        Build a consistent rate limit key.

        Supports per-tool, per-session, and per-user granularity.
        """
        parts = ["tool", tool_name]
        if session_id:
            parts.append(f"session:{session_id}")
        if user_id:
            parts.append(f"user:{user_id}")
        return ":".join(parts)
