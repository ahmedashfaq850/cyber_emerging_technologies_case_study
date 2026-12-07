"""Policy framework and knowledge base (PRD section 6, 12)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlmodel import Session, col, select

from app.api.deps import require_permission
from app.knowledge.ingest import sync_knowledge_base, sync_policies
from app.knowledge.search import search_policy
from app.shared.audit import AuditAction, record_event
from app.shared.auth import Principal
from app.shared.db import get_session
from app.shared.db.models import GovernancePolicy
from app.shared.errors import NotFoundError
from app.shared.policy import get_policy_framework

router = APIRouter(prefix="/policies", tags=["Policies & knowledge base"])


@router.get("", summary="Active policy framework (AI-001..AI-020)")
def list_policies(_: Principal = Depends(require_permission("policies:read"))) -> dict[str, Any]:
    fw = get_policy_framework()
    return {"policy_version": fw.policy_version, "effective_from": fw.effective_from.isoformat(),
            "controls": [c.model_dump() for c in fw.controls]}


@router.get("/versions", summary="Every stored version of every control")
def versions(_: Principal = Depends(require_permission("policies:read")),
             session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    rows = session.exec(select(GovernancePolicy).order_by(col(GovernancePolicy.policy_code),
                                                          col(GovernancePolicy.policy_version))).all()
    return [{"code": r.policy_code, "name": r.policy_name, "version": r.policy_version, "status": r.status,
             "effective_from": r.effective_from.isoformat(), "content_hash": r.content_hash[:12]} for r in rows]


@router.get("/search", summary="Hybrid (vector + keyword) search of the policy knowledge base")
def search(q: str = Query(min_length=3, max_length=300), controls: str | None = Query(default=None, max_length=200),
           _: Principal = Depends(require_permission("policies:read")),
           session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    codes = [c.strip() for c in controls.split(",")] if controls else []
    return [c.__dict__ for c in search_policy(session, codes, q, k=8)]


@router.get("/{code}", summary="One control with its evaluation criteria and question bank")
def get_policy(code: str, _: Principal = Depends(require_permission("policies:read"))) -> dict[str, Any]:
    try:
        return get_policy_framework().get(code).model_dump()
    except KeyError as exc:
        raise NotFoundError(f"Control {code} not found.") from exc


@router.post("/sync", summary="Re-sync policies.yaml and rebuild the knowledge base (admin)")
def sync(force: bool = False, _: Principal = Depends(require_permission("policies:manage")),
         session: Session = Depends(get_session)) -> dict[str, Any]:
    n = sync_policies(session)
    kb = sync_knowledge_base(session, force=force)
    session.commit()
    record_event(AuditAction.POLICY_SYNCED, details={"policies": n, **kb,
                                                      "policy_version": get_policy_framework().policy_version})
    return {"policies": n, **kb}
