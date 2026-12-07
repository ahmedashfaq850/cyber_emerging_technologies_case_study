"""Assessment lifecycle: start a run, resume it after a human step, retry a failure.

The graph runs in a small background worker pool (one thread per run, thread_id
per assessment), so API calls return immediately and the UI polls progress.
Human actions are validated and written by the API *before* the graph is
resumed; the graph only routes. ``ASSESSMENT_SYNC=true`` runs inline (tests).
"""

from __future__ import annotations

import contextvars
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from functools import lru_cache
from typing import Any

from langgraph.types import Command
from sqlmodel import Session, col, func, select

from app.shared.audit.service import AuditAction, record_event
from app.shared.auth import Principal
from app.shared.config import get_settings
from app.shared.db.engine import session_scope
from app.shared.db.models import Assessment, Project
from app.shared.db.models.base import utcnow
from app.shared.errors import ConflictError
from app.shared.notify import notify
from app.shared.observability import get_logger

log = get_logger(__name__)
ACTIVE = ("ANALYSING", "NEEDS_INFO", "SECURITY_REVIEW", "GOVERNANCE_REVIEW", "FAILED")
CLOSED = ("APPROVED", "APPROVED_WITH_CONDITIONS", "REJECTED")


@lru_cache
def _pool() -> ThreadPoolExecutor:
    return ThreadPoolExecutor(max_workers=get_settings().assessment_workers, thread_name_prefix="assessment")


def _config(a: Assessment) -> dict[str, Any]:
    return {"configurable": {"thread_id": a.thread_id}, "recursion_limit": 100}


def _execute(assessment_id: int, thread_id: str, payload: Any) -> None:
    from app.assessment.graph import get_graph

    try:
        get_graph().invoke(payload, {"configurable": {"thread_id": thread_id}, "recursion_limit": 100})
    except Exception as exc:  # any node failure -> FAILED, resumable from the last checkpoint
        log.exception("assessment.failed", assessment_id=assessment_id)
        with session_scope() as s:
            a = s.get(Assessment, assessment_id)
            if a is None:
                return
            project = s.get(Project, a.project_id)
            a.assessment_status = "FAILED"
            a.error_message = f"{type(exc).__name__}: {str(exc)[:900]}"
            a.updated_at = utcnow()
            if project:
                project.project_status = "FAILED"
                notify(s, project.submitted_by, "assessment_failed", f"{project.ref}: the assessment failed and "
                       "can be retried.", a.ref)
            ref, dept = a.ref, project.department_code if project else None
        record_event(AuditAction.ASSESSMENT_FAILED, outcome="failure", resource_type="assessment", resource_id=ref,
                     department_code=dept, details={"error": f"{type(exc).__name__}: {str(exc)[:300]}"})


def _dispatch(a: Assessment, payload: Any) -> Future[None] | None:
    ctx = contextvars.copy_context()  # keep request id / user for audit events in the worker
    if get_settings().assessment_sync:
        ctx.run(_execute, a.id, a.thread_id, payload)  # type: ignore[arg-type]
        return None
    return _pool().submit(ctx.run, _execute, a.id, a.thread_id, payload)


def _next_ref(session: Session) -> str:
    n = session.exec(select(func.count()).select_from(Assessment)).one()
    return f"ASSESSMENT-{utcnow().year}-{n + 1:04d}"


def active_assessment(session: Session, project: Project) -> Assessment | None:
    return session.exec(select(Assessment).where(Assessment.project_id == project.id,
                                                 col(Assessment.assessment_status).in_(ACTIVE))).first()


def start(session: Session, p: Principal, project: Project) -> Assessment:
    if project.project_status not in ("SUBMITTED", *CLOSED):
        raise ConflictError(f"An assessment can start only for a submitted project (status {project.project_status}).")
    if active_assessment(session, project):
        raise ConflictError("This project already has an assessment in progress.")
    a = Assessment(ref=_next_ref(session), project_id=project.id, thread_id=f"asmt-{uuid.uuid4().hex}",  # type: ignore[arg-type]
                   assessment_status="ANALYSING", started_by=p.user_id, progress={"stage": "queued"})
    session.add(a)
    session.flush()
    project.current_assessment_id = a.id
    project.project_status = "ANALYSING"
    project.updated_at = utcnow()
    session.commit()
    session.refresh(a)
    record_event(AuditAction.ASSESSMENT_STARTED, resource_type="assessment", resource_id=a.ref,
                 department_code=project.department_code, details={"project": project.ref})
    _dispatch(a, {"assessment_id": a.id, "trigger": "initial"})
    return a


def set_status(session: Session, a: Assessment, status: str, *, reason: str) -> None:
    project = session.get(Project, a.project_id)
    old = a.assessment_status
    a.assessment_status = status
    a.updated_at = utcnow()
    if status in CLOSED:
        a.completed_at = utcnow()
        a.final_decision = status
    if project:
        project.project_status = status
        project.updated_at = utcnow()
    session.add(a)
    record_event(AuditAction.ASSESSMENT_STATUS_CHANGED, resource_type="assessment", resource_id=a.ref,
                 department_code=project.department_code if project else None,
                 details={"from": old, "to": status, "reason": reason})


def resume(session: Session, a: Assessment, action: str, *, new_status: str, trigger: str | None = None) -> None:
    """Commit the status change the human action implies, then resume the graph."""
    set_status(session, a, new_status, reason=action)
    if new_status == "ANALYSING":
        a.progress = {"stage": "queued", "at": utcnow().isoformat()}
    session.commit()
    session.refresh(a)
    payload: dict[str, Any] = {"action": action}
    if trigger:
        payload["trigger"] = trigger
    _dispatch(a, Command(resume=payload))


def retry(session: Session, a: Assessment) -> None:
    if a.assessment_status != "FAILED":
        raise ConflictError("Only a failed assessment can be retried.")
    set_status(session, a, "ANALYSING", reason="retry")
    a.error_message = None
    session.commit()
    session.refresh(a)
    _dispatch(a, None)  # resume from the last successful checkpoint


def graph_stage(a: Assessment) -> str | None:
    """Which interrupt the graph is waiting at (owner_input / security_review / governance_decision)."""
    from app.assessment.graph import get_graph

    snap = get_graph().get_state(_config(a))
    return snap.next[0] if snap and snap.next else None
