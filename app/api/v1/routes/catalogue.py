"""The platform's own AI system registry (catalogue.yaml): it is governed like
the applications it assesses (system owner, model card, vendors, agents)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from app.api.deps import require_permission
from app.api.schemas import ComplianceWarningOut
from app.shared.auth import Principal
from app.shared.catalogue import get_catalogue
from app.shared.config import PROJECT_ROOT
from app.shared.errors import NotFoundError

router = APIRouter(prefix="/catalogue", tags=["AI catalogue"])


@router.get("", summary="System entry, vendors, model profiles and agents")
def overview(_: Principal = Depends(require_permission("catalogue:read"))) -> dict[str, Any]:
    loaded = get_catalogue()
    cat = loaded.catalogue
    return {"catalogue_version": cat.catalogue_version, "policy_version": cat.policy_version,
            "content_hash": loaded.content_hash, "system": cat.system.model_dump(mode="json"),
            "vendors": {k: v.model_dump(mode="json") for k, v in cat.vendors.items()},
            "model_profiles": {k: v.model_dump(mode="json") for k, v in cat.model_profiles.items()},
            "agents": [a.model_dump(mode="json") for a in cat.agents], "control_owner": loaded.control_owner()}


@router.get("/model-card", summary="The platform's model card (markdown)")
def model_card(_: Principal = Depends(require_permission("catalogue:read"))) -> dict[str, str]:
    path = PROJECT_ROOT / get_catalogue().catalogue.system.documentation.model_card
    return {"path": str(path.relative_to(PROJECT_ROOT)), "markdown": path.read_text(encoding="utf-8")}


@router.get("/agents/{agent_id}", summary="One agent's catalogue entry")
def get_agent(agent_id: str, _: Principal = Depends(require_permission("catalogue:read"))) -> dict[str, Any]:
    entry = get_catalogue().catalogue.get(agent_id)
    if entry is None:
        raise NotFoundError(f"Agent '{agent_id}' is not registered.")
    return entry.model_dump(mode="json")


@router.get("/compliance-warnings", response_model=list[ComplianceWarningOut],
            summary="Governance gaps of this platform itself (catalogue linted against the policy)")
def compliance_warnings(_: Principal = Depends(require_permission("catalogue:read"))) -> list[ComplianceWarningOut]:
    return [ComplianceWarningOut(agent_id=w.agent_id, requirement=w.requirement, message=w.message)
            for w in get_catalogue().warnings]
