"""RBAC persistence: sync config/rbac.yaml into the DB and resolve user permissions."""

from __future__ import annotations

from sqlmodel import Session, col, delete, select

from app.shared.db.models import Permission, Role, RolePermission, UserRole
from app.shared.rbac.policy import RBACPolicy


def sync_rbac(session: Session, policy: RBACPolicy) -> None:
    """Idempotently make the DB match the policy file (the file is authoritative)."""
    perms = {p.code: p for p in session.exec(select(Permission)).all()}
    for code, description in policy.permissions.items():
        if code in perms:
            perms[code].description = description
        else:
            perms[code] = Permission(code=code, description=description)
            session.add(perms[code])

    roles = {r.name: r for r in session.exec(select(Role)).all()}
    for name, definition in policy.roles.items():
        role = roles.get(name) or Role(name=name, description="", department="")
        role.description = definition.description
        role.department = definition.department
        role.is_privileged = definition.privileged
        session.add(role)
        roles[name] = role
    session.flush()

    for name, definition in policy.roles.items():
        role_id = roles[name].id
        session.exec(delete(RolePermission).where(col(RolePermission.role_id) == role_id))  # type: ignore[call-overload]
        for code in definition.permissions:
            session.add(RolePermission(role_id=role_id, permission_id=perms[code].id))  # type: ignore[arg-type]

    # Roles removed from the policy lose all grants (kept as rows for history).
    for name, role in roles.items():
        if name not in policy.roles:
            session.exec(delete(RolePermission).where(col(RolePermission.role_id) == role.id))  # type: ignore[call-overload]
    session.flush()


def get_user_roles(session: Session, user_id: int) -> list[str]:
    stmt = select(Role.name).join(UserRole, col(UserRole.role_id) == col(Role.id)).where(UserRole.user_id == user_id)
    return sorted(session.exec(stmt).all())


def get_user_permissions(session: Session, user_id: int) -> list[str]:
    stmt = (
        select(Permission.code)
        .join(RolePermission, col(RolePermission.permission_id) == col(Permission.id))
        .join(UserRole, col(UserRole.role_id) == col(RolePermission.role_id))
        .where(UserRole.user_id == user_id)
        .distinct()
    )
    return sorted(session.exec(stmt).all())
