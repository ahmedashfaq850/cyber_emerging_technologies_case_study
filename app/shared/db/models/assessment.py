"""Assessments, versions, findings, evidence and the human review workflow (PRD 12.1)."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import JSON, Column, UniqueConstraint
from sqlmodel import Field, SQLModel

from app.shared.db.models.base import utcnow


class Assessment(SQLModel, table=True):
    """One assessment case for a project: the LangGraph thread and its lifecycle state.
    Results live in immutable ``assessment_versions``."""

    __tablename__ = "assessments"

    id: int | None = Field(default=None, primary_key=True)
    ref: str = Field(unique=True, max_length=24)  # ASSESSMENT-2026-0001
    project_id: int = Field(foreign_key="projects.id", index=True)
    thread_id: str = Field(unique=True, max_length=64)
    assessment_status: str = Field(index=True, max_length=32)
    current_version: int = 0
    clarification_rounds: int = 0
    progress: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    error_message: str | None = None
    final_decision: str | None = Field(default=None, max_length=32)
    started_by: int = Field(foreign_key="users.id")
    started_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None


class AssessmentVersion(SQLModel, table=True):
    """Immutable result of one pass through the graph (DB triggers block UPDATE/DELETE)."""

    __tablename__ = "assessment_versions"
    __table_args__ = (UniqueConstraint("assessment_id", "version"),)

    id: int | None = Field(default=None, primary_key=True)
    assessment_id: int = Field(foreign_key="assessments.id", index=True)
    version: int
    trigger: str = Field(max_length=32)  # initial | clarification | analyst_request | approver_request | rerun
    policy_version: str = Field(max_length=32)
    overall_risk_score: float
    overall_risk_level: str = Field(max_length=16)
    risk_dimensions: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    escalations: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    completeness: float
    profile: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    plan: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    report: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    contradictions: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    started_at: datetime
    completed_at: datetime = Field(default_factory=utcnow)


class AssessmentFinding(SQLModel, table=True):
    __tablename__ = "assessment_findings"

    id: int | None = Field(default=None, primary_key=True)
    version_id: int = Field(foreign_key="assessment_versions.id", index=True)
    policy_code: str = Field(index=True, max_length=16)
    policy_version: str = Field(max_length=32)
    category: str = Field(max_length=16)
    agent_name: str = Field(max_length=64)
    proposed_status: str = Field(max_length=24)  # what the agent proposed
    compliance_status: str = Field(index=True, max_length=24)  # set by the policy engine
    rule_applied: str = Field(max_length=64)
    finding_description: str
    gaps: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    risk_severity: str = Field(max_length=16)
    confidence: str = Field(max_length=8)  # High | Medium | Low
    coverage: float
    recommendation: str | None = None
    citations: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    review_required: bool = False


class AssessmentEvidence(SQLModel, table=True):
    __tablename__ = "assessment_evidence"

    id: int | None = Field(default=None, primary_key=True)
    finding_id: int = Field(foreign_key="assessment_findings.id", index=True)
    evidence_type: str = Field(max_length=16)  # supporting | violation
    evidence_key: str | None = Field(default=None, max_length=64)
    evidence_description: str  # the verified verbatim quote
    source_type: str = Field(max_length=16)  # field | document | answer
    source_reference: str = Field(max_length=128)
    source_document_id: int | None = Field(default=None, foreign_key="project_documents.id")
    evidence_status: str = Field(max_length=16)  # verified | rejected


class FindingOverride(SQLModel, table=True):
    """A human challenge to an AI finding, stored beside it - never over it."""

    __tablename__ = "finding_overrides"

    id: int | None = Field(default=None, primary_key=True)
    finding_id: int = Field(foreign_key="assessment_findings.id", index=True)
    assessment_id: int = Field(foreign_key="assessments.id", index=True)
    proposed_status: str = Field(max_length=24)
    justification: str
    proposed_by: int = Field(foreign_key="users.id")
    proposed_at: datetime = Field(default_factory=utcnow)
    decision: str = Field(default="pending", max_length=16)  # pending | accepted | rejected
    decided_by: int | None = Field(default=None, foreign_key="users.id")
    decided_at: datetime | None = None
    decision_comment: str | None = None


class ClarificationRequest(SQLModel, table=True):
    __tablename__ = "clarification_requests"

    id: int | None = Field(default=None, primary_key=True)
    assessment_id: int = Field(foreign_key="assessments.id", index=True)
    asked_in_version: int
    round: int
    policy_codes: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    evidence_key: str | None = Field(default=None, max_length=64)  # bank question -> deterministic mapping
    question: str
    options: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    rationale: str | None = None
    requested_by: int | None = Field(default=None, foreign_key="users.id")  # None = evidence agent
    requested_from: int = Field(foreign_key="users.id")
    response: str | None = None
    response_status: str = Field(default="pending", index=True, max_length=16)  # pending | answered | skipped
    responded_by: int | None = Field(default=None, foreign_key="users.id")
    created_at: datetime = Field(default_factory=utcnow)
    responded_at: datetime | None = None


class AssessmentReview(SQLModel, table=True):
    """Every human review action. Append-only (DB triggers)."""

    __tablename__ = "assessment_reviews"

    id: int | None = Field(default=None, primary_key=True)
    assessment_id: int = Field(foreign_key="assessments.id", index=True)
    version: int
    reviewer_id: int = Field(foreign_key="users.id", index=True)
    reviewer_role: str = Field(max_length=32)
    # comment | security_review | governance_decision | request_info | further_review | break_glass
    review_type: str = Field(max_length=32)
    decision: str | None = Field(default=None, max_length=32)
    comments: str | None = None
    conditions: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    policy_code: str | None = Field(default=None, max_length=16)
    reviewed_at: datetime = Field(default_factory=utcnow)


class RemediationAction(SQLModel, table=True):
    __tablename__ = "remediation_actions"

    id: int | None = Field(default=None, primary_key=True)
    assessment_id: int = Field(foreign_key="assessments.id", index=True)
    version: int
    finding_id: int | None = Field(default=None, foreign_key="assessment_findings.id")
    policy_code: str | None = Field(default=None, max_length=16)
    action_description: str
    priority: str = Field(max_length=4)  # P1 | P2 | P3
    source: str = Field(max_length=16)  # ai | analyst | approver
    created_by: int | None = Field(default=None, foreign_key="users.id")
    assigned_to: int | None = Field(default=None, foreign_key="users.id")
    status: str = Field(default="open", max_length=16)
    due_date: date | None = None
    created_at: datetime = Field(default_factory=utcnow)


class Notification(SQLModel, table=True):
    __tablename__ = "notifications"

    id: int | None = Field(default=None, primary_key=True)
    recipient_id: int = Field(foreign_key="users.id", index=True)
    notification_type: str = Field(max_length=48)
    message: str
    related_resource_id: str | None = Field(default=None, max_length=64)
    read_status: bool = Field(default=False, index=True)
    created_at: datetime = Field(default_factory=utcnow)
