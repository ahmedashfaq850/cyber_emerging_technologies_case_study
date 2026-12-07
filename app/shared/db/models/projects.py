"""AI project submissions (PRD 12.1 projects, project_data_profiles, project_documents)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Column, UniqueConstraint
from sqlmodel import Field, SQLModel

from app.shared.db.models.base import utcnow


class Project(SQLModel, table=True):
    __tablename__ = "projects"

    id: int | None = Field(default=None, primary_key=True)
    ref: str = Field(unique=True, max_length=16)  # PRJ-0001
    project_name: str = Field(max_length=160)
    description: str
    department_code: str = Field(foreign_key="departments.code", index=True, max_length=32)
    submitted_by: int = Field(foreign_key="users.id", index=True)
    business_owner_name: str | None = Field(default=None, max_length=128)
    business_owner_title: str | None = Field(default=None, max_length=128)
    business_purpose: str | None = None
    intended_users: str | None = None
    deployment_environment: str | None = Field(default=None, max_length=160)
    llm_provider: str | None = Field(default=None, max_length=128)
    model_name: str | None = Field(default=None, max_length=128)
    data_classification: str | None = Field(default=None, max_length=16)
    architecture_details: str | None = None
    template: str | None = Field(default=None, max_length=8)  # A | B | C when started from a scenario
    project_status: str = Field(default="DRAFT", index=True, max_length=32)
    current_assessment_id: int | None = Field(default=None, index=True)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class ProjectDataProfile(SQLModel, table=True):
    """Structured answers from the submission form. None means 'not stated' - never assumed."""

    __tablename__ = "project_data_profiles"

    project_id: int = Field(foreign_key="projects.id", primary_key=True, ondelete="CASCADE")
    data_types: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    pii_usage: bool | None = None
    confidential_data_usage: bool | None = None
    external_processing: bool | None = None
    human_oversight: str | None = Field(default=None, max_length=255)
    ai_autonomy: str | None = Field(default=None, max_length=32)
    business_decision_impact: str | None = Field(default=None, max_length=255)
    autonomous_actions: bool | None = None
    external_integrations: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    user_count: int | None = None


class ProjectDocument(SQLModel, table=True):
    __tablename__ = "project_documents"

    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="projects.id", index=True)
    document_name: str = Field(max_length=255)
    storage_location: str = Field(max_length=255)  # relative path under upload_dir
    file_type: str = Field(max_length=16)
    size_bytes: int
    checksum: str = Field(max_length=64)  # sha256
    scan_status: str = Field(max_length=16)  # clean | flagged | rejected
    scan_findings: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    extracted_text: str | None = None  # redacted text used by agents
    uploaded_by: int = Field(foreign_key="users.id")
    uploaded_at: datetime = Field(default_factory=utcnow)


class ProjectAssignment(SQLModel, table=True):
    """Who reviews a project. Separation of duties is checked against these rows."""

    __tablename__ = "project_assignments"
    __table_args__ = (UniqueConstraint("project_id", "role"),)

    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="projects.id", index=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    role: str = Field(max_length=32)  # security_analyst | governance_approver
    assigned_by: int | None = Field(default=None, foreign_key="users.id")
    assigned_at: datetime = Field(default_factory=utcnow)
