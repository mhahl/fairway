"""Pooled Redis client, key prefixing, readiness ping, and Lua-backed distributed locks."""

from contextlib import contextmanager
import logging
import secrets
import time
from typing import Iterator

import redis

logger = logging.getLogger(__name__)

_REDIS_URL_PREFIXES = ("redis://", "rediss://", "unix://")

_LUA_RELEASE_LOCK = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
"""


def validate_redis_url(raw: str, *, env_name: str = "FAIRWAY_REDIS_URL") -> str:
    """Validate that a Redis connection URL is present and uses a supported scheme."""
    url = (raw or "").strip()
    if not url or not url.startswith(_REDIS_URL_PREFIXES):
        raise ValueError(
            f"{env_name} is required and must be a redis://, rediss://, or unix:// URL"
        )
    return url


class RedisStore:
    """Thread-safe pooled Redis store with namespace prefixing and distributed locks."""

    def __init__(
        self,
        url: str,
        *,
        prefix: str = "fairway",
        max_connections: int = 32,
        socket_timeout: float = 5.0,
        socket_connect_timeout: float = 5.0,
    ) -> None:
        self.url = validate_redis_url(url)
        self.prefix = (prefix or "fairway").strip().rstrip(":") or "fairway"
        self._pool = redis.ConnectionPool.from_url(
            self.url,
            max_connections=max_connections,
            socket_timeout=socket_timeout,
            socket_connect_timeout=socket_connect_timeout,
            health_check_interval=30,
            decode_responses=False,
        )
        self._client = redis.Redis(connection_pool=self._pool)
        self._release_lock_script = self._client.register_script(_LUA_RELEASE_LOCK)

    @property
    def client(self) -> redis.Redis:
        return self._client

    def key(self, *parts: str) -> str:
        """Build a prefixed Redis key: '<prefix>:<part1>:<part2>...'."""
        cleaned = [self.prefix]
        for part in parts:
            s = str(part)
            if s:
                cleaned.append(s)
        return ":".join(cleaned)

    def register_script(self, lua_source: str):
        """Register a Lua script on the underlying Redis client."""
        return self._client.register_script(lua_source)

    def ping(self) -> bool:
        """Verify Redis connectivity for readiness probes."""
        try:
            return bool(self._client.ping())
        except Exception as exc:
            logger.warning("Redis readiness check failed: %s", exc)
            return False

    def acquire_lock(
        self,
        name: str,
        *,
        ttl_sec: int = 30,
        wait_sec: float = 0.0,
        retry_interval: float = 0.05,
    ) -> str | None:
        """Acquire a distributed lock using SET NX PX, returning the lock token or None."""
        lock_key = self.key("lock", name)
        token = secrets.token_hex(16)
        ttl_ms = max(1000, int(ttl_sec * 1000))
        deadline = time.monotonic() + max(0.0, float(wait_sec))

        while True:
            if self._client.set(lock_key, token, nx=True, px=ttl_ms):
                return token
            if time.monotonic() >= deadline:
                return None
            time.sleep(min(retry_interval, max(0.005, deadline - time.monotonic())))

    def release_lock(self, name: str, token: str) -> bool:
        """Atomically release a distributed lock only if the caller still owns it."""
        if not token:
            return False
        lock_key = self.key("lock", name)
        try:
            return bool(self._release_lock_script(keys=[lock_key], args=[token]))
        except Exception as exc:
            logger.warning("Failed to release Redis lock %s: %s", lock_key, exc)
            return False

    @contextmanager
    def distributed_lock(
        self,
        name: str,
        *,
        ttl_sec: int = 30,
        wait_sec: float = 0.0,
    ) -> Iterator[bool]:
        """Context manager yielding True if the lock was acquired, False otherwise."""
        token = self.acquire_lock(name, ttl_sec=ttl_sec, wait_sec=wait_sec)
        try:
            yield token is not None
        finally:
            if token is not None:
                self.release_lock(name, token)

    def flush_prefix(self) -> int:
        """Delete all keys matching '<prefix>:*' (useful for isolated test cleanup)."""
        pattern = f"{self.prefix}:*"
        deleted = 0
        batch: list[bytes] = []
        for k in self._client.scan_iter(match=pattern, count=500):
            batch.append(k)
            if len(batch) >= 500:
                deleted += int(self._client.delete(*batch) or 0)
                batch.clear()
        if batch:
            deleted += int(self._client.delete(*batch) or 0)
        return deleted

    def close(self) -> None:
        """Close the Redis client and disconnect its connection pool."""
        try:
            self._client.close()
        finally:
            self._pool.disconnect()
