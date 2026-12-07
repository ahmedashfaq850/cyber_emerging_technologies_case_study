from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_
from sqlmodel import Session, col, func, select

from app.api.deps import require_permission
from app.api.schemas import AuditEventOut, Page
from app.projects.access import scope_departments
from app.shared.audit import verify_chain
from app.shared.auth import Principal
from app.shared.db import get_session
from app.shared.db.models import AuditEvent
from app.shared.db.models.base import as_utc

router = APIRouter(prefix="/audit", tags=["Audit trail"])


@router.get("/events", response_model=Page[AuditEventOut], summary="Search the audit trail")
def list_events(
    action: str | None = Query(default=None, max_length=64),
    outcome: str | None = Query(default=None, pattern="^(success|denied|failure|blocked)$"),
    actor: str | None = Query(default=None, max_length=64),
    since: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    p: Principal = Depends(require_permission("audit:read")),
    session: Session = Depends(get_session),
) -> Page[AuditEventOut]:
    filters = []
    if not p.has("audit:read_all"):  # reviewers see events of their departments and their own actions
        depts = scope_departments(session, p.user_id)
        filters.append(or_(col(AuditEvent.department_code).in_(depts), AuditEvent.actor_id == p.user_id))
    if action:
        filters.append(col(AuditEvent.action).startswith(action))
    if outcome:
        filters.append(AuditEvent.outcome == outcome)
    if actor:
        filters.append(AuditEvent.actor_username == actor)
    if since:
        filters.append(col(AuditEvent.occurred_at) >= since)
    total = session.exec(select(func.count()).select_from(AuditEvent).where(*filters)).one()
    rows = session.exec(
        select(AuditEvent).where(*filters).order_by(col(AuditEvent.id).desc()).offset(offset).limit(limit)
    ).all()
    items = [AuditEventOut(**{**r.model_dump(), "occurred_at": as_utc(r.occurred_at)}) for r in rows]
    return Page[AuditEventOut](items=items, total=int(total), limit=limit, offset=offset)


@router.get("/verify", summary="Verify the audit hash chain has not been tampered with")
def verify(_: Principal = Depends(require_permission("audit:read_all")),
           session: Session = Depends(get_session)) -> dict[str, Any]:
    result = verify_chain(session)
    return {"valid": result.valid, "events_checked": result.events_checked,
            "first_broken_id": result.first_broken_id, "verified_at": result.verified_at}
