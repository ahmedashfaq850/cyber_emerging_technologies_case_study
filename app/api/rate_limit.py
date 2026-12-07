"""Rate limiting (slowapi). Uses Redis when available so limits hold across
workers; falls back to in-memory storage otherwise."""

from __future__ import annotations

from slowapi import Limiter
from slowapi.util import get_remote_address

from app.shared.cache import get_cache
from app.shared.config import get_settings

_settings = get_settings()

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[_settings.rate_limit_default],
    storage_uri=_settings.redis_url if get_cache().available else "memory://",
    strategy="fixed-window",
    headers_enabled=False,
)
