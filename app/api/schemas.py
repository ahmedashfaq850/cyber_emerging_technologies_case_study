"""API request/response DTOs. Database models are never returned directly, so
sensitive columns (password hashes, lockout counters) can't leak by accident."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.shared.auth.users import UserView
from app.shared.db.models.base import as_utc

USERNAME_PATTERN = r"^[a-z][a-z0-9._-]{2,63}$"
DEPARTMENT_PATTERN = r"^[a-z][a-z_]{1,31}$"  # must also exist in the departments table


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    department: str
    is_active: bool
    is_locked: bool
    must_change_password: bool
    roles: list[str]
    scopes: list[str] = []
    last_login_at: datetime | None
    created_at: datetime

    @classmethod
    def from_view(cls, view: UserView, scopes: list[str] | None = None) -> UserOut:
        u = view.user
        locked_until = as_utc(u.locked_until)
        return cls(
            id=u.id, username=u.username, email=u.email, full_name=u.full_name,  # type: ignore[arg-type]
            department=u.department, is_active=u.is_active,
            is_locked=bool(locked_until and locked_until > datetime.now(locked_until.tzinfo)),
            must_change_password=u.must_change_password, roles=view.roles, scopes=sorted(scopes or []),
            last_login_at=as_utc(u.last_login_at), created_at=as_utc(u.created_at),  # type: ignore[arg-type]
        )


class MeOut(BaseModel):
    user: UserOut
    permissions: list[str]
    department_name: str | None = None


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    me: MeOut


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(pattern=USERNAME_PATTERN)
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=128)
    department: str = Field(pattern=DEPARTMENT_PATTERN)
    password: str = Field(min_length=1, max_length=256)
    roles: list[str] = Field(min_length=1)


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str | None = Field(default=None, min_length=2, max_length=128)
    department: str | None = Field(default=None, pattern=DEPARTMENT_PATTERN)
    is_active: bool | None = None


class RolesUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    roles: list[str] = Field(min_length=1)


class PasswordReset(BaseModel):
    model_config = ConfigDict(extra="forbid")
    new_password: str = Field(min_length=1, max_length=256)


class RoleOut(BaseModel):
    name: str
    description: str
    department: str
    privileged: bool
    permissions: list[str]


class ScopesUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    departments: list[str] = Field(max_length=20)


class AuditEventOut(BaseModel):
    id: int
    occurred_at: datetime
    request_id: str | None
    actor_username: str | None
    action: str
    resource_type: str | None
    resource_id: str | None
    department_code: str | None = None
    outcome: str
    ip_address: str | None
    details: dict[str, Any]
    hash: str


class Page[T](BaseModel):
    items: list[T]
    total: int
    limit: int
    offset: int


class ComplianceWarningOut(BaseModel):
    agent_id: str
    requirement: str
    message: str


class HealthComponent(BaseModel):
    status: str  # ok | degraded | down | disabled
    detail: str | None = None


class ReadinessOut(BaseModel):
    status: str
    components: dict[str, HealthComponent]
