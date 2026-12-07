"""Structured contracts between agents and code (Pydantic, validated on every call).

Agents can only return these shapes. Notice what is *absent*: no agent schema has
a field for a final status, a risk score or an approval - those are produced by
deterministic code (policy_engine, risk_engine) and by people.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Status = Literal["COMPLIANT", "PARTIALLY_COMPLIANT", "NON_COMPLIANT", "UNKNOWN", "NOT_APPLICABLE"]
STATUSES: tuple[str, ...] = ("COMPLIANT", "PARTIALLY_COMPLIANT", "NON_COMPLIANT", "UNKNOWN", "NOT_APPLICABLE")
Tri = Literal["yes", "no", "partial", "unknown"]


# --- Use-case understanding -------------------------------------------------------
class Fact(BaseModel):
    topic: str = Field(description="Short topic, e.g. 'data types', 'llm provider', 'human review'.")
    statement: str = Field(description="What the submission says, in your words.")
    quote: str = Field(description="Exact verbatim substring of the source text that supports the statement.")
    source_ref: str = Field(description="The source id the quote is copied from, e.g. 'field:description'.")


class ProjectProfile(BaseModel):
    application_name: str
    business_domain: str | None = None
    purpose: str | None = None
    intended_users: str | None = None
    user_count: int | None = None
    data_types: list[str] = Field(default_factory=list)
    data_classification: Literal["public", "internal", "confidential", "restricted", "unknown"] = "unknown"
    processes_pii: Tri = "unknown"
    processes_financial_data: Tri = "unknown"
    processes_employee_records: Tri = "unknown"
    external_llm_provider: Tri = Field("unknown", description="'yes' if a third-party hosted model or API is used.")
    provider_name: str | None = None
    deployment: str | None = None
    external_integrations: list[str] = Field(default_factory=list)
    ai_autonomy: Literal["informational", "drafts_human_acts", "primary_input", "autonomous", "unknown"] = "unknown"
    human_oversight: Tri = "unknown"
    decisions_about_individuals: Tri = Field(
        "unknown", description="'yes' if outputs influence decisions about specific people (employment, credit...).")
    exposure: Literal["internal", "internal_integrations", "third_party", "customer_facing", "unknown"] = "unknown"
    facts: list[Fact] = Field(default_factory=list)


# --- Orchestrator (rules) ---------------------------------------------------------
class AgentTask(BaseModel):
    agent_id: str
    controls: list[str]
    focus: list[str] = Field(default_factory=list)


class AgentPlan(BaseModel):
    tasks: list[AgentTask]
    rules_fired: list[str]
    skipped: dict[str, str] = Field(default_factory=dict)  # agent_id -> reason


# --- Specialists ------------------------------------------------------------------
class EvidenceQuote(BaseModel):
    quote: str = Field(description="Exact verbatim substring copied from one source. Never paraphrase.")
    source_ref: str = Field(description="Id of the source the quote was copied from.")
    evidence_key: str | None = Field(None, description="Which required-evidence key of the control this addresses.")
    kind: Literal["supporting", "violation"] = Field(
        description="'supporting' if it shows the control is (partly) met, 'violation' if it shows it is breached.")


class ControlAssessment(BaseModel):
    policy_code: str
    proposed_status: Status
    rationale: str = Field(description="2-4 sentences: what is known, what is missing, why this status.")
    evidence: list[EvidenceQuote] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list, description="Required-evidence keys that are missing or unclear.")
    citations: list[str] = Field(default_factory=list, description="Policy chunk ids you relied on.")
    recommendation: str | None = Field(None, description="One concrete remediation action, if any.")


class SpecialistOutput(BaseModel):
    assessments: list[ControlAssessment]


# --- Evidence & gap analysis --------------------------------------------------------
class Contradiction(BaseModel):
    policy_code: str
    quotes: list[str]
    explanation: str


class ClarificationQuestion(BaseModel):
    policy_codes: list[str]
    evidence_key: str | None = Field(None, description="Question-bank evidence key, if from the bank.")
    question: str
    options: list[str] = Field(default_factory=list)
    rationale: str


class GapAnalysis(BaseModel):
    contradictions: list[Contradiction] = Field(default_factory=list)
    questions: list[ClarificationQuestion] = Field(default_factory=list)
    notes: str = ""


# --- Risk -----------------------------------------------------------------------------
class DimensionProposal(BaseModel):
    level: int = Field(ge=1, le=4)
    reason: str


class RiskProposal(BaseModel):
    data_sensitivity: DimensionProposal
    business_impact: DimensionProposal
    ai_autonomy: DimensionProposal
    exposure: DimensionProposal
    risk_factors: list[str] = Field(default_factory=list)


# --- Report ---------------------------------------------------------------------------
class RemediationItem(BaseModel):
    policy_code: str | None = None
    action: str
    priority: Literal["P1", "P2", "P3"]


class ReportDraft(BaseModel):
    executive_summary: str
    key_risks: list[str] = Field(default_factory=list)
    remediation: list[RemediationItem] = Field(default_factory=list)
    deployment_prerequisites: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
