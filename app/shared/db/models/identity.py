"""Identity & access tables: users, roles, permissions and sessions (AI-005)."""

from __future__ import annotations

from datetime import datetime

from sqlmodel import Field, SQLModel

from app.shared.db.models.base import utcnow


class Department(SQLModel, table=True):
    __tablename__ = "departments"

    code: str = Field(primary_key=True, max_length=32)
    name: str = Field(max_length=128)


class User(SQLModel, table=True):
    __tablename__ = "users"

    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True, max_length=64)
    email: str = Field(index=True, unique=True, max_length=255)
    full_name: str = Field(max_length=128)
    department: str = Field(foreign_key="departments.code", index=True, max_length=32)
    hashed_password: str = Field(max_length=255)
    is_active: bool = Field(default=True)
    must_change_password: bool = Field(default=False)
    failed_login_attempts: int = Field(default=0)
    locked_until: datetime | None = None
    last_login_at: datetime | None = None
    password_changed_at: datetime = Field(default_factory=utcnow)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class Role(SQLModel, table=True):
    __tablename__ = "roles"

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(index=True, unique=True, max_length=64)
    description: str = Field(max_length=255)
    department: str = Field(max_length=32)
    is_privileged: bool = Field(default=False)


class Permission(SQLModel, table=True):
    __tablename__ = "permissions"

    id: int | None = Field(default=None, primary_key=True)
    code: str = Field(index=True, unique=True, max_length=64)
    description: str = Field(max_length=255)


class RolePermission(SQLModel, table=True):
    __tablename__ = "role_permissions"

    role_id: int = Field(foreign_key="roles.id", primary_key=True, ondelete="CASCADE")
    permission_id: int = Field(foreign_key="permissions.id", primary_key=True, ondelete="CASCADE")


class UserRole(SQLModel, table=True):
    __tablename__ = "user_roles"

    user_id: int = Field(foreign_key="users.id", primary_key=True, ondelete="CASCADE")
    role_id: int = Field(foreign_key="roles.id", primary_key=True, ondelete="CASCADE")
    assigned_at: datetime = Field(default_factory=utcnow)
    assigned_by: int | None = Field(default=None, foreign_key="users.id")


class AuthSession(SQLModel, table=True):
    """One row per issued token, so tokens can be revoked server-side (logout, disable)."""

    __tablename__ = "auth_sessions"

    jti: str = Field(primary_key=True, max_length=64)
    user_id: int = Field(foreign_key="users.id", index=True, ondelete="CASCADE")
    issued_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
    revoked_at: datetime | None = None
    ip_address: str | None = Field(default=None, max_length=64)
    user_agent: str | None = Field(default=None, max_length=255)


class UserScope(SQLModel, table=True):
    """Departments whose projects an analyst or approver may see (data-level authorization)."""

    __tablename__ = "user_scopes"

    user_id: int = Field(foreign_key="users.id", primary_key=True, ondelete="CASCADE")
    department_code: str = Field(foreign_key="departments.code", primary_key=True, max_length=32)
    assigned_by: int | None = Field(default=None, foreign_key="users.id")
    assigned_at: datetime = Field(default_factory=utcnow)
