"""FastAPI dependencies: DB session, authentication and permission checks.

Authorization is enforced here, server-side, on every route. The Streamlit UI
hides what a role can't use, but the API is the security boundary.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlmodel import Session

from app.shared.audit import AuditAction, record_event
from app.shared.auth import Principal
from app.shared.auth.service import resolve_principal
from app.shared.db import get_session
from app.shared.errors import AuthenticationError, PermissionDeniedError
from app.shared.observability.context import bind_user

_bearer = HTTPBearer(auto_error=False)


def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: Session = Depends(get_session),
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Missing bearer token.")
    principal = resolve_principal(session, credentials.credentials)
    bind_user(principal.user_id, principal.username)
    request.state.username = principal.username  # for the access log
    return principal


def require_permission(*permissions: str) -> Callable[..., Principal]:
    """Dependency factory: caller must hold ALL listed permissions."""

    def _dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        missing = [p for p in permissions if not principal.has(p)]
        if missing:
            record_event(AuditAction.ACCESS_DENIED, outcome="denied", details={"missing": missing})
            raise PermissionDeniedError()
        return principal

    _dependency.__name__ = f"require_{'_'.join(p.replace(':', '_') for p in permissions)}"
    return _dependency


def require_any_permission(*permissions: str) -> Callable[..., Principal]:
    def _dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if not any(principal.has(p) for p in permissions):
            record_event(AuditAction.ACCESS_DENIED, outcome="denied", details={"any_of": list(permissions)})
            raise PermissionDeniedError()
        return principal

    return _dependency
