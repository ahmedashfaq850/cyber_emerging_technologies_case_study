"""Load, validate and policy-lint catalogue.yaml.

Two levels of checks:
  * **Structural errors** (unknown model profile, prompt file, tool, control or
    owner role; a control owned by no agent or by two) make the catalogue
    unusable -> ConfigurationError, the API won't start.
  * **Compliance warnings** are governance gaps of this platform itself against
    AI-001..AI-008 (dogfooding), surfaced on the admin catalogue page.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import ValidationError

from app.shared.catalogue.schema import AgentEntry, AgentKind, Catalogue, DataClassification, RiskTier
from app.shared.config import PROJECT_ROOT, get_settings
from app.shared.errors import ConfigurationError
from app.shared.policy import PolicyFramework, get_policy_framework
from app.shared.rbac.policy import RBACPolicy, get_rbac_policy

PROMPTS_DIR = PROJECT_ROOT / "app" / "assessment" / "prompts"
# Read-only tools an agent may be granted. Executed by code, never by the model.
KNOWN_TOOLS = frozenset({
    "read_submission", "read_profile", "read_findings", "read_question_bank", "search_policy",
})
# Controls whose status is set by a deterministic engine rather than a specialist.
ENGINE_OWNED = frozenset({"AI-008"})


@dataclass(frozen=True)
class ComplianceWarning:
    agent_id: str
    requirement: str
    message: str


@dataclass(frozen=True)
class LoadedCatalogue:
    catalogue: Catalogue
    content_hash: str
    warnings: list[ComplianceWarning] = field(default_factory=list)

    def control_owner(self) -> dict[str, str]:
        """control code -> specialist agent id."""
        return {c: a.id for a in self.catalogue.agents for c in a.controls if c not in ENGINE_OWNED}


def _structural_errors(cat: Catalogue, rbac: RBACPolicy, framework: PolicyFramework, root: Path) -> list[str]:
    errors: list[str] = []
    if cat.policy_version != framework.policy_version:
        errors.append(f"catalogue policy_version {cat.policy_version} != policies.yaml {framework.policy_version}")
    if cat.system.owner.role not in rbac.roles:
        errors.append(f"system owner role '{cat.system.owner.role}' is not a defined role")
    if not (root / cat.system.documentation.model_card).is_file():
        errors.append(f"model card not found at {cat.system.documentation.model_card}")
    for v in cat.system.vendors:
        if v not in cat.vendors:
            errors.append(f"system: unknown vendor '{v}'")
    known_controls = set(framework.codes)
    for agent in cat.agents:
        where = f"agent '{agent.id}'"
        if agent.model_profile and agent.model_profile not in cat.model_profiles:
            errors.append(f"{where}: unknown model_profile '{agent.model_profile}'")
        if agent.kind is AgentKind.LLM and not list(PROMPTS_DIR.glob(f"{agent.prompt}.v*.md")):
            errors.append(f"{where}: no prompt file {agent.prompt}.v<N>.md in {PROMPTS_DIR}")
        for tool in agent.tools:
            if tool not in KNOWN_TOOLS:
                errors.append(f"{where}: tool '{tool}' is not an allow-listed read-only tool")
        for control in agent.controls:
            if control not in known_controls:
                errors.append(f"{where}: unknown control '{control}'")
    owners = Counter(c for a in cat.agents for c in a.controls if c not in ENGINE_OWNED)
    for code in known_controls - ENGINE_OWNED:
        if owners[code] != 1:
            errors.append(f"control {code} must be owned by exactly one specialist agent (has {owners[code]})")
    return errors


def _compliance_warnings(cat: Catalogue, today: date) -> list[ComplianceWarning]:
    out: list[ComplianceWarning] = []
    s = cat.system
    if not s.human_oversight.required:
        out.append(ComplianceWarning("system", "AI-003", "No human oversight declared."))
    if not (s.logging.audit_trail and s.logging.tracing):
        out.append(ComplianceWarning("system", "AI-004", "Audit trail or tracing disabled."))
    if s.logging.prompt_storage == "full":
        out.append(ComplianceWarning("system", "AI-002", "Full prompts are stored; prefer redacted references."))
    for v in s.vendors:
        vendor = cat.vendors.get(v)
        if vendor is None:
            continue
        if vendor.assessment.status in ("pending", "rejected"):
            out.append(ComplianceWarning("system", "AI-006", f"Vendor '{v}' assessment is {vendor.assessment.status}."))
        if vendor.assessment.next_review < today:
            out.append(ComplianceWarning("system", "AI-006", f"Vendor '{v}' assessment is overdue for review."))
    if s.risk.tier == RiskTier.HIGH and not s.risk.additional_review_required:
        out.append(ComplianceWarning("system", "AI-008", "High-risk system without additional review flag."))
    for a in cat.agents:
        profile = cat.model_profiles.get(a.model_profile or "")
        if profile and profile.max_data_classification.rank > DataClassification.CONFIDENTIAL.rank:
            out.append(ComplianceWarning(a.id, "AI-002", "Model profile accepts restricted data."))
        if not a.status.runnable:
            out.append(ComplianceWarning(a.id, "AI-007", f"Agent is {a.status.value}; assessments will fail."))
    return out


def load_catalogue(path: Path, rbac: RBACPolicy, framework: PolicyFramework | None = None, *,
                   root: Path = PROJECT_ROOT) -> LoadedCatalogue:
    framework = framework or get_policy_framework()
    try:
        raw_bytes = path.read_bytes()
        catalogue = Catalogue.model_validate(yaml.safe_load(raw_bytes))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"Cannot read catalogue at {path}: {exc}") from exc
    except ValidationError as exc:
        raise ConfigurationError(f"Catalogue schema invalid: {exc}") from exc

    errors = _structural_errors(catalogue, rbac, framework, root)
    if errors:
        raise ConfigurationError("Catalogue invalid:\n  - " + "\n  - ".join(errors))
    return LoadedCatalogue(catalogue=catalogue, content_hash=hashlib.sha256(raw_bytes).hexdigest(),
                           warnings=_compliance_warnings(catalogue, date.today()))


@lru_cache
def get_catalogue() -> LoadedCatalogue:
    return load_catalogue(get_settings().catalogue_path, get_rbac_policy())


def get_agent_entry(agent_id: str) -> AgentEntry | None:
    return get_catalogue().catalogue.get(agent_id)
