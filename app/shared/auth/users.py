"""User administration (admin only). Enforces separation-of-duties safeguards:
admins cannot lock themselves out, and the last active admin cannot be removed."""

from __future__ import annotations

from dataclasses import dataclass

from sqlmodel import Session, col, func, select

from app.shared.audit import AuditAction, record_event
from app.shared.auth.passwords import hash_password, validate_password_strength
from app.shared.auth.principal import Principal
from app.shared.auth.service import revoke_all_sessions
from app.shared.db.models import Role, User, UserRole
from app.shared.db.models.base import utcnow
from app.shared.errors import ConflictError, NotFoundError, ValidationFailedError
from app.shared.rbac import get_user_roles

ADMIN_ROLE = "admin"


@dataclass(frozen=True)
class UserView:
    user: User
    roles: list[str]


def _get_user(session: Session, user_id: int) -> User:
    user = session.get(User, user_id)
    if user is None:
        raise NotFoundError("User not found.")
    return user


def _resolve_roles(session: Session, names: list[str]) -> list[Role]:
    roles = session.exec(select(Role).where(col(Role.name).in_(names))).all()
    missing = set(names) - {r.name for r in roles}
    if missing:
        raise ValidationFailedError(f"Unknown roles: {sorted(missing)}")
    return list(roles)


def _active_admin_count(session: Session) -> int:
    stmt = (
        select(func.count())
        .select_from(User)
        .join(UserRole, col(UserRole.user_id) == col(User.id))
        .join(Role, col(Role.id) == col(UserRole.role_id))
        .where(Role.name == ADMIN_ROLE, User.is_active == True)  # noqa: E712
    )
    return int(session.exec(stmt).one())


def list_users(session: Session) -> list[UserView]:
    users = session.exec(select(User).order_by(col(User.username))).all()
    return [UserView(u, get_user_roles(session, u.id)) for u in users]  # type: ignore[arg-type]


def create_user(
    session: Session, actor: Principal, *, username: str, email: str, full_name: str,
    department: str, password: str, roles: list[str],
) -> UserView:
    username = username.strip().lower()
    if session.exec(select(User).where((User.username == username) | (User.email == email.lower()))).first():
        raise ConflictError("A user with this username or email already exists.")
    validate_password_strength(password, username=username)
    role_rows = _resolve_roles(session, roles)
    user = User(
        username=username, email=email.lower(), full_name=full_name, department=department,
        hashed_password=hash_password(password), must_change_password=True,
    )
    session.add(user)
    session.flush()
    for role in role_rows:
        session.add(UserRole(user_id=user.id, role_id=role.id, assigned_by=actor.user_id))  # type: ignore[arg-type]
    session.commit()
    session.refresh(user)
    record_event(AuditAction.USER_CREATED, resource_type="user", resource_id=str(user.id),
                 details={"username": username, "roles": sorted(roles)})
    return UserView(user, sorted(roles))


def update_user(
    session: Session, actor: Principal, user_id: int, *, full_name: str | None = None,
    department: str | None = None, is_active: bool | None = None,
) -> UserView:
    user = _get_user(session, user_id)
    changes: dict[str, object] = {}
    if is_active is False and user.is_active:
        if user.id == actor.user_id:
            raise ConflictError("You cannot deactivate your own account.")
        if ADMIN_ROLE in get_user_roles(session, user_id) and _active_admin_count(session) <= 1:
            raise ConflictError("Cannot deactivate the last active administrator.")
    for field, value in (("full_name", full_name), ("department", department), ("is_active", is_active)):
        if value is not None and getattr(user, field) != value:
            changes[field] = value
            setattr(user, field, value)
    if not changes:
        return UserView(user, get_user_roles(session, user_id))
    user.updated_at = utcnow()
    session.add(user)
    session.commit()
    if changes.get("is_active") is False:
        revoke_all_sessions(session, user_id)
    record_event(AuditAction.USER_UPDATED, resource_type="user", resource_id=str(user_id),
                 details={"changes": changes})
    return UserView(user, get_user_roles(session, user_id))


def set_user_roles(session: Session, actor: Principal, user_id: int, roles: list[str]) -> UserView:
    user = _get_user(session, user_id)
    if not roles:
        raise ValidationFailedError("A user must have at least one role.")
    before = get_user_roles(session, user_id)
    if ADMIN_ROLE in before and ADMIN_ROLE not in roles:
        if user_id == actor.user_id:
            raise ConflictError("You cannot remove your own administrator role.")
        if user.is_active and _active_admin_count(session) <= 1:
            raise ConflictError("Cannot remove the last active administrator.")
    role_rows = _resolve_roles(session, roles)
    for link in session.exec(select(UserRole).where(UserRole.user_id == user_id)).all():
        session.delete(link)
    session.flush()
    for role in role_rows:
        session.add(UserRole(user_id=user_id, role_id=role.id, assigned_by=actor.user_id))  # type: ignore[arg-type]
    session.commit()
    after = sorted(roles)
    record_event(AuditAction.USER_ROLES_CHANGED, resource_type="user", resource_id=str(user_id),
                 details={"before": before, "after": after})
    return UserView(user, after)


def unlock_user(session: Session, user_id: int) -> UserView:
    user = _get_user(session, user_id)
    user.locked_until = None
    user.failed_login_attempts = 0
    user.updated_at = utcnow()
    session.add(user)
    session.commit()
    record_event(AuditAction.USER_UNLOCKED, resource_type="user", resource_id=str(user_id))
    return UserView(user, get_user_roles(session, user_id))


def reset_password(session: Session, user_id: int, new_password: str) -> UserView:
    user = _get_user(session, user_id)
    validate_password_strength(new_password, username=user.username)
    user.hashed_password = hash_password(new_password)
    user.must_change_password = True
    user.password_changed_at = utcnow()
    user.updated_at = utcnow()
    session.add(user)
    session.commit()
    revoke_all_sessions(session, user_id)
    record_event(AuditAction.USER_PASSWORD_RESET, resource_type="user", resource_id=str(user_id))
    return UserView(user, get_user_roles(session, user_id))
