from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlmodel import Session

from app.api.deps import get_current_principal
from app.api.rate_limit import limiter
from app.api.schemas import ChangePasswordRequest, LoginRequest, LoginResponse, MeOut, UserOut
from app.projects.access import scope_departments
from app.shared.audit import AuditAction, record_event
from app.shared.auth import Principal
from app.shared.auth.service import authenticate, change_password, revoke_session
from app.shared.auth.users import UserView
from app.shared.config import get_settings
from app.shared.db import get_session
from app.shared.db.models import Department, User
from app.shared.errors import NotFoundError
from app.shared.rbac import get_user_permissions, get_user_roles

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _build_me(session: Session, user: User) -> MeOut:
    roles = get_user_roles(session, user.id)  # type: ignore[arg-type]
    perms = set(get_user_permissions(session, user.id))  # type: ignore[arg-type]
    dept = session.get(Department, user.department)
    return MeOut(user=UserOut.from_view(UserView(user, roles), sorted(scope_departments(session, user.id))),  # type: ignore[arg-type]
                 permissions=sorted(perms), department_name=dept.name if dept else None)


@router.post("/login", response_model=LoginResponse, summary="Sign in and receive a bearer token")
@limiter.limit(get_settings().rate_limit_login)
def login(request: Request, body: LoginRequest, session: Session = Depends(get_session)) -> LoginResponse:
    result = authenticate(
        session, body.username, body.password,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return LoginResponse(access_token=result.token.token, expires_at=result.token.expires_at,
                         me=_build_me(session, result.user))


@router.post("/logout", status_code=204, summary="Revoke the current session")
def logout(principal: Principal = Depends(get_current_principal), session: Session = Depends(get_session)) -> None:
    revoke_session(session, principal.session_jti)
    record_event(AuditAction.LOGOUT, resource_type="session", resource_id=principal.session_jti[:12])


@router.get("/me", response_model=MeOut, summary="Current user, permissions and review scopes")
def me(principal: Principal = Depends(get_current_principal), session: Session = Depends(get_session)) -> MeOut:
    user = session.get(User, principal.user_id)
    if user is None:
        raise NotFoundError("User not found.")
    return _build_me(session, user)


@router.post("/change-password", status_code=204, summary="Change own password")
def change_own_password(
    body: ChangePasswordRequest,
    principal: Principal = Depends(get_current_principal),
    session: Session = Depends(get_session),
) -> None:
    change_password(session, principal, body.current_password, body.new_password)
