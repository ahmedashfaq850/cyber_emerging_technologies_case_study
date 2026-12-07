"""Pydantic schema for catalogue.yaml - the registry of this platform's own AI agents."""

from __future__ import annotations

from datetime import date
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DataClassification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"

    @property
    def rank(self) -> int:
        return list(DataClassification).index(self)


class AgentStatus(StrEnum):
    DEVELOPMENT = "development"
    APPROVED = "approved"
    SUSPENDED = "suspended"
    RETIRED = "retired"

    @property
    def runnable(self) -> bool:
        return self in (AgentStatus.DEVELOPMENT, AgentStatus.APPROVED)


class AgentKind(StrEnum):
    LLM = "llm"
    RULES = "rules"


class RiskTier(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class VendorAssessment(_Strict):
    status: str = Field(pattern="^(pending|approved|approved_with_conditions|rejected)$")
    reference: str
    assessed_on: date
    next_review: date
    conditions: list[str] = Field(default_factory=list)


class Vendor(_Strict):
    name: str
    type: str
    hosting: str
    assessment: VendorAssessment


class ModelProfile(_Strict):
    provider: str
    model: str
    fallbacks: list[str] = Field(default_factory=list)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, gt=0)
    max_data_classification: DataClassification


class Owner(_Strict):
    name: str
    role: str
    team: str


class Documentation(_Strict):
    model_card: str
    intended_use: str
    limitations: list[str] = Field(min_length=1)
    prohibited_uses: list[str] = Field(default_factory=list)


class HumanOversight(_Strict):
    required: bool
    mode: str = Field(pattern="^(human_in_the_loop|human_on_the_loop|none)$")
    description: str


class Logging(_Strict):
    audit_trail: bool
    tracing: bool
    prompt_storage: str = Field(pattern="^(none|redacted|full)$")


class Risk(_Strict):
    tier: RiskTier
    rationale: str
    additional_review_required: bool


class SystemEntry(_Strict):
    """The platform as one AI system (it is assessed like any submitted app)."""

    name: str
    version: str
    owner: Owner
    documentation: Documentation
    human_oversight: HumanOversight
    logging: Logging
    risk: Risk
    deployment: str
    vendors: list[str] = Field(default_factory=list)


class AgentEntry(_Strict):
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")
    name: str
    kind: AgentKind
    version: str
    status: AgentStatus
    purpose: str
    output_schema: str
    controls: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    prompt: str | None = None
    model_profile: str | None = None

    @model_validator(mode="after")
    def _llm_needs_prompt_and_model(self) -> AgentEntry:
        if self.kind is AgentKind.LLM and not (self.prompt and self.model_profile):
            raise ValueError(f"LLM agent '{self.id}' needs prompt and model_profile")
        return self


class Catalogue(_Strict):
    catalogue_version: str
    policy_version: str
    system: SystemEntry
    vendors: dict[str, Vendor] = Field(default_factory=dict)
    model_profiles: dict[str, ModelProfile]
    agents: list[AgentEntry] = Field(min_length=1)

    @field_validator("agents")
    @classmethod
    def _unique_ids(cls, agents: list[AgentEntry]) -> list[AgentEntry]:
        ids = [a.id for a in agents]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate agent ids: {sorted(dupes)}")
        return agents

    def get(self, agent_id: str) -> AgentEntry | None:
        return next((a for a in self.agents if a.id == agent_id), None)
