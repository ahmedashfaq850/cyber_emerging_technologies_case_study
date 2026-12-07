"""Request bodies for the project and assessment APIs. ``extra="forbid"`` everywhere:
an unexpected field (e.g. a client trying to set ``compliance_status``) is rejected."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Status = Literal["COMPLIANT", "PARTIALLY_COMPLIANT", "NON_COMPLIANT", "UNKNOWN", "NOT_APPLICABLE"]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ProfileIn(_In):
    data_types: list[str] | None = Field(default=None, max_length=30)
    pii_usage: bool | None = None
    confidential_data_usage: bool | None = None
    external_processing: bool | None = None
    human_oversight: str | None = Field(default=None, max_length=255)
    ai_autonomy: Literal["informational", "drafts_human_acts", "primary_input", "autonomous"] | None = None
    business_decision_impact: str | None = Field(default=None, max_length=255)
    autonomous_actions: bool | None = None
    external_integrations: list[str] | None = Field(default=None, max_length=30)
    user_count: int | None = Field(default=None, ge=0, le=10_000_000)


class ProjectIn(_In):
    template: Literal["A", "B", "C"] | None = None
    project_name: str | None = Field(default=None, min_length=3, max_length=160)
    description: str | None = Field(default=None, max_length=20_000)
    department_code: str | None = Field(default=None, pattern=r"^[a-z][a-z_]{1,31}$")
    business_owner_name: str | None = Field(default=None, max_length=128)
    business_owner_title: str | None = Field(default=None, max_length=128)
    business_purpose: str | None = Field(default=None, max_length=4000)
    intended_users: str | None = Field(default=None, max_length=2000)
    deployment_environment: str | None = Field(default=None, max_length=160)
    llm_provider: str | None = Field(default=None, max_length=128)
    model_name: str | None = Field(default=None, max_length=128)
    data_classification: Literal["public", "internal", "confidential", "restricted"] | None = None
    architecture_details: str | None = Field(default=None, max_length=20_000)
    profile: ProfileIn | None = None


class ProjectUpdate(ProjectIn):
    template: None = None  # templates only at creation


class AssignmentIn(_In):
    role: Literal["security_analyst", "governance_approver"]
    user_id: int


class AnswerIn(_In):
    id: int
    response: str = Field(min_length=1, max_length=4000)


class AnswersIn(_In):
    answers: list[AnswerIn] = Field(default_factory=list, max_length=30)
    finish: bool = Field(default=True, description="Submit the round: unanswered questions are marked skipped "
                                                   "and the assessment continues.")


class CommentIn(_In):
    comment: str = Field(min_length=2, max_length=4000)
    policy_code: str | None = Field(default=None, pattern=r"^AI-\d{3}$")


class QuestionIn(_In):
    question: str = Field(min_length=10, max_length=1000)
    policy_codes: list[str] = Field(min_length=1, max_length=10)


class RequestInfoIn(_In):
    questions: list[QuestionIn] = Field(min_length=1, max_length=10)
    comment: str | None = Field(default=None, max_length=4000)


class OverrideIn(_In):
    finding_id: int
    proposed_status: Status
    justification: str = Field(min_length=20, max_length=4000)


class OverrideDecisionIn(_In):
    decision: Literal["accepted", "rejected"]
    comment: str = Field(min_length=2, max_length=4000)


class RemediationIn(_In):
    policy_code: str | None = Field(default=None, pattern=r"^AI-\d{3}$")
    action: str = Field(min_length=5, max_length=1000)
    priority: Literal["P1", "P2", "P3"]


class SecurityReviewIn(_In):
    action: Literal["complete", "rerun"]
    comments: str = Field(min_length=10, max_length=4000)
    recommendation: Literal["approve", "approve_with_conditions", "reject"] | None = None


class DecisionIn(_In):
    decision: Literal["approve", "approve_with_conditions", "reject", "further_review"]
    comments: str = Field(min_length=10, max_length=4000)
    conditions: list[str] = Field(default_factory=list, max_length=20)


class BreakGlassIn(_In):
    reason: str = Field(min_length=20, max_length=1000)
