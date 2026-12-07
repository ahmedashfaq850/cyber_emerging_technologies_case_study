"""Role-aware dashboard: one endpoint, each section included only when the
caller's permissions allow it, always computed over the caller's visible projects."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends
from sqlmodel import Session, col, func, select

from app.api.deps import get_current_principal
from app.projects.access import visibility_filter
from app.shared.auth import Principal
from app.shared.catalogue import get_catalogue
from app.shared.db import get_session
from app.shared.db.models import (
    AgentExecution,
    AssessmentFinding,
    AssessmentVersion,
    AuditEvent,
    ClarificationRequest,
    GuardrailEvent,
    Notification,
    Project,
    ProjectAssignment,
    User,
)
from app.shared.db.models.base import as_utc, utcnow

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


def _latest_versions(session: Session, projects: list[Project]) -> list[AssessmentVersion]:
    out = []
    for pr in projects:
        if pr.current_assessment_id:
            v = session.exec(select(AssessmentVersion).where(
                AssessmentVersion.assessment_id == pr.current_assessment_id)
                .order_by(col(AssessmentVersion.version).desc())).first()
            if v:
                out.append(v)
    return out


@router.get("/summary", summary="Metrics and work queues the caller is allowed to see")
def summary(p: Principal = Depends(get_current_principal), session: Session = Depends(get_session)) -> dict[str, Any]:
    since = utcnow() - timedelta(hours=24)
    projects = list(session.exec(select(Project).where(visibility_filter(session, p))).all())
    out: dict[str, Any] = {
        "projects": {"total": len(projects), "by_status": dict(Counter(x.project_status for x in projects))},
        "unread_notifications": int(session.exec(select(func.count()).select_from(Notification).where(
            Notification.recipient_id == p.user_id, Notification.read_status == False)).one()),  # noqa: E712
    }
    queue: list[dict[str, Any]] = []
    mine = [x for x in projects if x.submitted_by == p.user_id]
    if "project_owner" in p.roles:
        pending_q = int(session.exec(select(func.count()).select_from(ClarificationRequest).where(
            ClarificationRequest.requested_from == p.user_id, ClarificationRequest.response_status == "pending")).one())
        out["owner"] = {"my_projects": len(mine), "open_questions": pending_q}
        queue += [{"project_id": x.id, "ref": x.ref, "name": x.project_name, "action": "Answer questions"}
                  for x in mine if x.project_status == "NEEDS_INFO"]
        queue += [{"project_id": x.id, "ref": x.ref, "name": x.project_name, "action": "Complete and submit"}
                  for x in mine if x.project_status == "DRAFT"]
    assigned = {a.project_id: a.role for a in session.exec(select(ProjectAssignment).where(
        ProjectAssignment.user_id == p.user_id)).all()}
    for x in projects:
        role = assigned.get(x.id)  # type: ignore[arg-type]
        if role == "security_analyst" and x.project_status == "SECURITY_REVIEW":
            queue.append({"project_id": x.id, "ref": x.ref, "name": x.project_name, "action": "Security review"})
        if role == "governance_approver" and x.project_status == "GOVERNANCE_REVIEW":
            queue.append({"project_id": x.id, "ref": x.ref, "name": x.project_name, "action": "Governance decision"})
    out["work_queue"] = queue

    if p.has("assessments:read") or p.has("projects:read_all"):
        versions = _latest_versions(session, projects)
        out["risk"] = {"by_level": dict(Counter(v.overall_risk_level for v in versions)),
                       "escalations": dict(Counter(e["id"] for v in versions for e in v.escalations))}
        if p.has("assessments:read"):
            ids = [v.id for v in versions]
            rows = session.exec(select(AssessmentFinding.policy_code, AssessmentFinding.compliance_status)
                                .where(col(AssessmentFinding.version_id).in_(ids))).all() if ids else []
            by_control: dict[str, Counter[str]] = {}
            for code, status in rows:
                by_control.setdefault(code, Counter())[status] += 1
            out["controls"] = {c: dict(v) for c, v in sorted(by_control.items())}

    if p.has("audit:read_all"):
        execs = session.exec(select(AgentExecution.execution_status, func.count())
                             .where(col(AgentExecution.created_at) >= since)
                             .group_by(AgentExecution.execution_status)).all()
        cat = get_catalogue()
        out["platform"] = {
            "agents_registered": len(cat.catalogue.agents), "compliance_warnings": len(cat.warnings),
            "agent_executions_24h": {s: int(n) for s, n in execs},
            "tokens_24h": int(session.exec(select(func.coalesce(func.sum(AgentExecution.input_tokens), 0)
                                                  + func.coalesce(func.sum(AgentExecution.output_tokens), 0))
                                           .where(col(AgentExecution.created_at) >= since)).one()),
            "guardrail_blocks_24h": int(session.exec(select(func.count()).select_from(GuardrailEvent).where(
                GuardrailEvent.decision == "block", col(GuardrailEvent.created_at) >= since)).one()),
            "access_denied_24h": int(session.exec(select(func.count()).select_from(AuditEvent).where(
                AuditEvent.outcome == "denied", col(AuditEvent.occurred_at) >= since)).one()),
            "failed_logins_24h": int(session.exec(select(func.count()).select_from(AuditEvent).where(
                AuditEvent.action == "auth.login.failure", col(AuditEvent.occurred_at) >= since)).one()),
        }
    if p.has("users:read"):
        now = utcnow()
        users = session.exec(select(User)).all()
        out["identity"] = {"users_total": len(users), "users_active": sum(1 for u in users if u.is_active),
                           "users_locked": sum(1 for u in users if (as_utc(u.locked_until) or now) > now)}
    return out
