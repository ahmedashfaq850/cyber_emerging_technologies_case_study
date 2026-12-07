"""Authentication: sign-in with lockout, token sessions, principal resolution."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from sqlmodel import Session, select

from app.shared.audit import AuditAction, record_event
from app.shared.auth.passwords import hash_password, validate_password_strength, verify_password
from app.shared.auth.principal import Principal
from app.shared.auth.tokens import IssuedToken, decode_access_token, issue_access_token
from app.shared.config import get_settings
from app.shared.db.models import AuthSession, User
from app.shared.db.models.base import as_utc, utcnow
from app.shared.errors import AccountLockedError, AuthenticationError, ValidationFailedError
from app.shared.rbac import get_user_permissions, get_user_roles


@dataclass(frozen=True)
class LoginResult:
    user: User
    token: IssuedToken


def authenticate(
    session: Session,
    username: str,
    password: str,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> LoginResult:
    settings = get_settings()
    username = username.strip().lower()
    user = session.exec(select(User).where(User.username == username)).first()

    # Always run a hash verification so timing does not leak which users exist.
    if user is None:
        verify_password(password, None)
        record_event(AuditAction.LOGIN_FAILURE, outcome="failure", actor_username=username,
                     details={"reason": "unknown_user"})
        raise AuthenticationError("Invalid username or password.")

    now = utcnow()
    locked_until = as_utc(user.locked_until)
    if locked_until and locked_until > now:
        record_event(AuditAction.LOGIN_LOCKED, outcome="denied", actor_id=user.id, actor_username=user.username)
        raise AccountLockedError()

    if not verify_password(password, user.hashed_password):
        user.failed_login_attempts += 1
        reason = "bad_password"
        if user.failed_login_attempts >= settings.login_max_attempts:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_attempts = 0
            reason = "locked_after_max_attempts"
        session.add(user)
        session.commit()
        record_event(AuditAction.LOGIN_FAILURE, outcome="failure", actor_id=user.id,
                     actor_username=user.username, details={"reason": reason})
        raise AuthenticationError("Invalid username or password.")

    if not user.is_active:
        record_event(AuditAction.LOGIN_FAILURE, outcome="denied", actor_id=user.id,
                     actor_username=user.username, details={"reason": "inactive"})
        raise AuthenticationError("Invalid username or password.")

    token = issue_access_token(user.id)  # type: ignore[arg-type]
    session.add(AuthSession(
        jti=token.jti, user_id=user.id, expires_at=token.expires_at,  # type: ignore[arg-type]
        ip_address=ip_address, user_agent=(user_agent or "")[:255] or None,
    ))
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    session.add(user)
    session.commit()
    session.refresh(user)
    record_event(AuditAction.LOGIN_SUCCESS, actor_id=user.id, actor_username=user.username,
                 resource_type="session", resource_id=token.jti[:12])
    return LoginResult(user=user, token=token)


def resolve_principal(session: Session, token: str) -> Principal:
    """Validate a bearer token against the DB: session live, user active, fresh permissions."""
    claims = decode_access_token(token)
    auth_session = session.get(AuthSession, claims["jti"])
    if auth_session is None or auth_session.revoked_at is not None:
        raise AuthenticationError("Session is no longer valid.")
    expires = as_utc(auth_session.expires_at)
    if expires is None or expires <= utcnow():
        raise AuthenticationError("Session expired.")
    user = session.get(User, int(claims["sub"]))
    if user is None or not user.is_active or user.id != auth_session.user_id:
        raise AuthenticationError("Session is no longer valid.")
    return Principal(
        user_id=user.id,  # type: ignore[arg-type]
        username=user.username,
        full_name=user.full_name,
        department=user.department,
        roles=frozenset(get_user_roles(session, user.id)),  # type: ignore[arg-type]
        permissions=frozenset(get_user_permissions(session, user.id)),  # type: ignore[arg-type]
        session_jti=auth_session.jti,
        must_change_password=user.must_change_password,
    )


def revoke_session(session: Session, jti: str) -> None:
    auth_session = session.get(AuthSession, jti)
    if auth_session and auth_session.revoked_at is None:
        auth_session.revoked_at = utcnow()
        session.add(auth_session)
        session.commit()


def revoke_all_sessions(session: Session, user_id: int) -> int:
    live = session.exec(
        select(AuthSession).where(AuthSession.user_id == user_id, AuthSession.revoked_at == None)  # noqa: E711
    ).all()
    now = utcnow()
    for s in live:
        s.revoked_at = now
        session.add(s)
    session.commit()
    return len(live)


def change_password(session: Session, principal: Principal, current: str, new: str) -> None:
    user = session.get(User, principal.user_id)
    if user is None or not verify_password(current, user.hashed_password):
        raise AuthenticationError("Current password is incorrect.")
    if current == new:
        raise ValidationFailedError("New password must differ from the current password.")
    validate_password_strength(new, username=user.username)
    user.hashed_password = hash_password(new)
    user.must_change_password = False
    user.password_changed_at = utcnow()
    user.updated_at = utcnow()
    session.add(user)
    session.commit()
    # Sign out every other session after a password change.
    for s in session.exec(select(AuthSession).where(AuthSession.user_id == user.id,
                                                    AuthSession.revoked_at == None)).all():  # noqa: E711
        if s.jti != principal.session_jti:
            s.revoked_at = utcnow()
            session.add(s)
    session.commit()
    record_event(AuditAction.PASSWORD_CHANGED, resource_type="user", resource_id=str(user.id))
