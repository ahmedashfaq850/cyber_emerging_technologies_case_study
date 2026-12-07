"""LangGraph checkpointer factory (agent state + human-in-the-loop interrupts).

Redis is preferred (shared across API workers); SQLite and in-memory are
fallbacks so the platform still starts when Redis is unavailable.
"""

from __future__ import annotations

import sqlite3
from functools import lru_cache

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver

from app.shared.cache import get_cache
from app.shared.config import get_settings
from app.shared.config.settings import CheckpointerBackend
from app.shared.observability.logging import get_logger

log = get_logger(__name__)


@lru_cache
def get_checkpointer() -> BaseCheckpointSaver:
    s = get_settings()
    backend = s.checkpointer_backend

    if backend is CheckpointerBackend.REDIS:
        if get_cache().ping():
            try:
                from langgraph.checkpoint.redis import RedisSaver

                saver = RedisSaver(redis_url=s.redis_url)
                saver.setup()
                log.info("checkpointer.ready", backend="redis")
                return saver
            except Exception as exc:
                log.warning("checkpointer.redis_failed", error=str(exc))
        log.warning("checkpointer.fallback", wanted="redis", using="sqlite")
        backend = CheckpointerBackend.SQLITE

    if backend is CheckpointerBackend.SQLITE:
        from langgraph.checkpoint.sqlite import SqliteSaver

        s.checkpoint_sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        saver = SqliteSaver(sqlite3.connect(s.checkpoint_sqlite_path, check_same_thread=False))
        saver.setup()
        log.info("checkpointer.ready", backend="sqlite")
        return saver

    log.info("checkpointer.ready", backend="memory")
    return InMemorySaver()


def checkpointer_backend_name() -> str:
    return type(get_checkpointer()).__name__
