"""Redis cache with graceful degradation.

The platform must keep working if Redis is down: every operation fails soft
(cache miss / no-op) and readiness reports Redis as degraded.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from typing import Any

import redis
from redis.exceptions import RedisError

from app.shared.config import get_settings
from app.shared.observability.logging import get_logger

log = get_logger(__name__)
_NAMESPACE = "acme"


class Cache:
    def __init__(self, client: redis.Redis | None) -> None:
        self._client = client

    @property
    def available(self) -> bool:
        return self._client is not None

    @property
    def client(self) -> redis.Redis | None:
        return self._client

    def ping(self) -> bool:
        if self._client is None:
            return False
        try:
            return bool(self._client.ping())
        except RedisError:
            return False

    @staticmethod
    def key(*parts: str) -> str:
        return ":".join((_NAMESPACE, *parts))

    @staticmethod
    def fingerprint(payload: Any) -> str:
        """Stable hash of any JSON-able payload, for deterministic cache keys."""
        raw = json.dumps(payload, sort_keys=True, default=str).encode()
        return hashlib.sha256(raw).hexdigest()

    def get_json(self, key: str) -> Any | None:
        if self._client is None:
            return None
        try:
            raw = self._client.get(key)
            return json.loads(raw) if raw else None
        except (RedisError, ValueError) as exc:
            log.warning("cache.get_failed", key=key, error=str(exc))
            return None

    def set_json(self, key: str, value: Any, ttl_seconds: int = 3600) -> None:
        if self._client is None:
            return
        try:
            self._client.set(key, json.dumps(value, default=str), ex=ttl_seconds)
        except RedisError as exc:
            log.warning("cache.set_failed", key=key, error=str(exc))

    def delete(self, key: str) -> None:
        if self._client is None:
            return
        try:
            self._client.delete(key)
        except RedisError as exc:
            log.warning("cache.delete_failed", key=key, error=str(exc))


@lru_cache
def get_cache() -> Cache:
    settings = get_settings()
    if not settings.redis_enabled:
        return Cache(None)
    try:
        client = redis.Redis.from_url(settings.redis_url, socket_timeout=2, socket_connect_timeout=2,
                                      decode_responses=True)
        client.ping()
        return Cache(client)
    except RedisError as exc:
        log.warning("cache.redis_unavailable", url=settings.redis_url, error=str(exc))
        return Cache(None)
