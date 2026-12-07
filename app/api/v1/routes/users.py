from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlmodel import Session, col, delete, select

from app.api.deps import require_permission
from app.api.schemas import PasswordReset, RoleOut, RolesUpdate, ScopesUpdate, UserCreate, UserOut, UserUpdate
from app.projects.access import scope_departments
from app.shared.audit import AuditAction, record_event
from app.shared.auth import Principal
from app.shared.auth import users as user_service
from app.shared.db import get_session
from app.shared.db.models import Department, Role, UserScope
from app.shared.errors import ValidationFailedError
from app.shared.rbac import get_rbac_policy

router = APIRouter(tags=["User & access management"])


@router.get("/users", response_model=list[UserOut], summary="List users")
def list_users(_: Principal = Depends(require_permission("users:read")),
               session: Session = Depends(get_session)) -> list[UserOut]:
    return [UserOut.from_view(v, list(scope_departments(session, v.user.id))) for v in user_service.list_users(session)]  # type: ignore[arg-type]


def _check_department(session: Session, code: str | None) -> None:
    if code is not None and session.get(Department, code) is None:
        raise ValidationFailedError(f"Unknown department '{code}'.")


@router.get("/departments", summary="Departments")
def departments(_: Principal = Depends(require_permission("projects:read")),
                session: Session = Depends(get_session)) -> list[dict[str, str]]:
    return [{"code": d.code, "name": d.name} for d in session.exec(select(Department).order_by(col(Department.name)))]


@router.put("/users/{user_id}/scopes", response_model=UserOut,
            summary="Set the departments a reviewer covers (data scope)")
def set_scopes(user_id: int, body: ScopesUpdate, actor: Principal = Depends(require_permission("users:manage")),
               session: Session = Depends(get_session)) -> UserOut:
    for code in body.departments:
        _check_department(session, code)
    view = next((v for v in user_service.list_users(session) if v.user.id == user_id), None)
    if view is None:
        raise ValidationFailedError("User not found.")
    before = sorted(scope_departments(session, user_id))
    session.exec(delete(UserScope).where(col(UserScope.user_id) == user_id))  # type: ignore[call-overload]
    for code in sorted(set(body.departments)):
        session.add(UserScope(user_id=user_id, department_code=code, assigned_by=actor.user_id))
    session.commit()
    record_event(AuditAction.USER_SCOPES_CHANGED, resource_type="user", resource_id=str(user_id),
                 details={"before": before, "after": sorted(set(body.departments))})
    return UserOut.from_view(view, sorted(set(body.departments)))


@router.post("/users", response_model=UserOut, status_code=201, summary="Create a user")
def create_user(body: UserCreate, actor: Principal = Depends(require_permission("users:manage")),
                session: Session = Depends(get_session)) -> UserOut:
    _check_department(session, body.department)
    view = user_service.create_user(session, actor, **body.model_dump())
    return UserOut.from_view(view)


@router.patch("/users/{user_id}", response_model=UserOut, summary="Update profile or activate/deactivate")
def update_user(user_id: int, body: UserUpdate, actor: Principal = Depends(require_permission("users:manage")),
                session: Session = Depends(get_session)) -> UserOut:
    _check_department(session, body.department)
    return UserOut.from_view(user_service.update_user(session, actor, user_id, **body.model_dump()))


@router.put("/users/{user_id}/roles", response_model=UserOut, summary="Replace a user's roles")
def set_roles(user_id: int, body: RolesUpdate, actor: Principal = Depends(require_permission("users:manage")),
              session: Session = Depends(get_session)) -> UserOut:
    return UserOut.from_view(user_service.set_user_roles(session, actor, user_id, body.roles))


@router.post("/users/{user_id}/unlock", response_model=UserOut, summary="Clear a sign-in lockout")
def unlock(user_id: int, _: Principal = Depends(require_permission("users:manage")),
           session: Session = Depends(get_session)) -> UserOut:
    return UserOut.from_view(user_service.unlock_user(session, user_id))


@router.post("/users/{user_id}/reset-password", response_model=UserOut,
             summary="Set a temporary password (user must change it at next sign-in)")
def reset_password(user_id: int, body: PasswordReset, _: Principal = Depends(require_permission("users:manage")),
                   session: Session = Depends(get_session)) -> UserOut:
    return UserOut.from_view(user_service.reset_password(session, user_id, body.new_password))


@router.get("/roles", response_model=list[RoleOut], summary="Roles and their permissions")
def list_roles(_: Principal = Depends(require_permission("users:read")),
               session: Session = Depends(get_session)) -> list[RoleOut]:
    policy = get_rbac_policy()
    rows = session.exec(select(Role).order_by(col(Role.name))).all()
    return [
        RoleOut(name=r.name, description=r.description, department=r.department, privileged=r.is_privileged,
                permissions=policy.roles[r.name].permissions if r.name in policy.roles else [])
        for r in rows
    ]
