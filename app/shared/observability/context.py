"""Per-request context (request id, caller, IP) carried through contextvars, so
logs, audit events and traces can be correlated without passing it everywhere."""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class RequestContext:
    request_id: str | None = None
    client_ip: str | None = None
    user_id: int | None = None
    username: str | None = None


_ctx: ContextVar[RequestContext] = ContextVar("request_context", default=RequestContext())  # noqa: B039


def get_request_context() -> RequestContext:
    return _ctx.get()


def set_request_context(ctx: RequestContext) -> None:
    _ctx.set(ctx)


def bind_user(user_id: int, username: str) -> None:
    _ctx.set(replace(_ctx.get(), user_id=user_id, username=username))
