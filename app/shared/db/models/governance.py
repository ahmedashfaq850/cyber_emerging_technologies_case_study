"""Platform governance tables: audit trail, guardrail events, agent executions."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.shared.db.models.base import utcnow


class AuditEvent(SQLModel, table=True):
    """Append-only, hash-chained audit trail (PRD audit_logs, AI-004).

    Database triggers reject UPDATE/DELETE, and each row stores the hash of the
    previous row, so any tampering breaks the chain (see app/shared/audit).
    """

    __tablename__ = "audit_events"

    id: int | None = Field(default=None, primary_key=True)
    occurred_at: datetime = Field(default_factory=utcnow, index=True)
    request_id: str | None = Field(default=None, max_length=64, index=True)
    actor_id: int | None = Field(default=None, index=True)
    actor_username: str | None = Field(default=None, max_length=64)
    action: str = Field(index=True, max_length=64)
    resource_type: str | None = Field(default=None, max_length=64, index=True)
    resource_id: str | None = Field(default=None, max_length=128, index=True)
    department_code: str | None = Field(default=None, max_length=32, index=True)  # for scoped audit reads
    outcome: str = Field(index=True, max_length=16)  # success | denied | failure | blocked
    ip_address: str | None = Field(default=None, max_length=64)
    details: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    prev_hash: str = Field(max_length=64)
    hash: str = Field(max_length=64, unique=True)


class GuardrailEvent(SQLModel, table=True):
    """A guardrail decision on a submission field, document or agent output."""

    __tablename__ = "guardrail_events"

    id: int | None = Field(default=None, primary_key=True)
    subject_type: str = Field(max_length=32)  # project_field | document | agent_output | answer
    subject_id: str = Field(max_length=128, index=True)
    project_id: int | None = Field(default=None, foreign_key="projects.id", index=True)
    stage: str = Field(max_length=16)  # input | output
    guard: str = Field(max_length=64)
    decision: str = Field(index=True, max_length=16)  # allow | redact | block
    severity: str = Field(max_length=16)
    details: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utcnow, index=True)


class AgentExecution(SQLModel, table=True):
    """One agent (or rules node) execution inside an assessment (PRD agent_executions)."""

    __tablename__ = "agent_executions"

    id: int | None = Field(default=None, primary_key=True)
    assessment_id: int = Field(foreign_key="assessments.id", index=True)
    version: int
    agent_name: str = Field(index=True, max_length=64)
    execution_status: str = Field(index=True, max_length=16)  # succeeded | fallback | failed | skipped
    model_name: str | None = Field(default=None, max_length=128)
    prompt_version: str | None = Field(default=None, max_length=96)  # name.vN#sha8
    input_reference: str | None = Field(default=None, max_length=255)  # e.g. sources sha256
    output: dict[str, Any] | None = Field(default=None, sa_column=Column(JSON))  # redacted structured output
    retrieved_chunks: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    input_tokens: int | None = None
    output_tokens: int | None = None
    duration_ms: int | None = None
    retries: int = 0
    validation: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    error_message: str | None = None
    trace_id: str | None = Field(default=None, max_length=64)
    created_at: datetime = Field(default_factory=utcnow, index=True)
