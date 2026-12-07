"""Projects: submission, documents, assignment, and starting an assessment.

Every route resolves the project through ``get_visible_project`` (data scope),
so an ID outside the caller's scope is a 404, and then checks the action rule
(owner / assigned reviewer / admin) on top of the role permission.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Query, UploadFile
from sqlmodel import Session, col, func, select

from app.api.deps import require_permission
from app.api.dto import AssignmentIn, ProjectIn, ProjectUpdate
from app.assessment import service as assessments
from app.assessment import views
from app.projects import service
from app.projects.access import can_read_findings, get_visible_project, is_owner, require, visibility_filter
from app.projects.templates import TEMPLATES
from app.shared.audit import AuditAction, record_event
from app.shared.auth import Principal
from app.shared.config import get_settings
from app.shared.db import get_session
from app.shared.db.models import (
    Assessment,
    AssessmentVersion,
    Project,
    ProjectAssignment,
    ProjectDataProfile,
    ProjectDocument,
)
from app.shared.db.models.base import as_utc, utcnow
from app.shared.errors import ConflictError

router = APIRouter(prefix="/projects", tags=["Projects"])


def _doc(d: ProjectDocument) -> dict[str, Any]:
    return {"id": d.id, "name": d.document_name, "type": d.file_type, "size_bytes": d.size_bytes,
            "sha256": d.checksum, "scan_status": d.scan_status, "scan_findings": d.scan_findings,
            "uploaded_at": as_utc(d.uploaded_at).isoformat()}  # type: ignore[union-attr]


def _latest_risk(session: Session, project: Project) -> dict[str, Any] | None:
    if not project.current_assessment_id:
        return None
    v = session.exec(select(AssessmentVersion).where(AssessmentVersion.assessment_id == project.current_assessment_id)
                     .order_by(col(AssessmentVersion.version).desc())).first()
    return {"level": v.overall_risk_level, "score": v.overall_risk_score, "version": v.version} if v else None


def project_out(session: Session, p: Principal, project: Project, *, full: bool) -> dict[str, Any]:
    out: dict[str, Any] = {"id": project.id, "ref": project.ref, "project_name": project.project_name,
                           "department_code": project.department_code, "status": project.project_status,
                           "template": project.template, "is_mine": is_owner(p, project),
                           "current_assessment_id": project.current_assessment_id,
                           "risk": _latest_risk(session, project),
                           "created_at": as_utc(project.created_at).isoformat(),  # type: ignore[union-attr]
                           "updated_at": as_utc(project.updated_at).isoformat()}  # type: ignore[union-attr]
    if not full:
        return out  # department colleagues and admins without a reason see metadata only
    profile = session.get(ProjectDataProfile, project.id)
    assignments = session.exec(select(ProjectAssignment).where(ProjectAssignment.project_id == project.id)).all()
    names = views.usernames(session, {a.user_id for a in assignments} | {project.submitted_by})
    docs = session.exec(select(ProjectDocument).where(ProjectDocument.project_id == project.id)
                        .order_by(col(ProjectDocument.id))).all()
    runs = session.exec(select(Assessment).where(Assessment.project_id == project.id)
                        .order_by(col(Assessment.id).desc())).all()
    out.update({k: getattr(project, k) for k in service.PROJECT_FIELDS})
    out.update({"submitted_by": names.get(project.submitted_by), "profile": profile.model_dump() if profile else {},
                "documents": [_doc(d) for d in docs],
                "assignments": {a.role: {"user_id": a.user_id, "name": names.get(a.user_id)} for a in assignments},
                "assessments": [{"id": a.id, "ref": a.ref, "status": a.assessment_status,
                                 "version": a.current_version} for a in runs]})
    return out


@router.get("/templates", summary="The brief's example use cases A, B and C")
def templates(_: Principal = Depends(require_permission("projects:create"))) -> dict[str, Any]:
    return TEMPLATES


@router.get("", summary="Projects visible to the caller (scoped)")
def list_projects(status: str | None = Query(default=None, max_length=32), mine: bool = False,
                  limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
                  p: Principal = Depends(require_permission("projects:read")),
                  session: Session = Depends(get_session)) -> dict[str, Any]:
    filters = [visibility_filter(session, p)]
    if status:
        filters.append(Project.project_status == status)
    if mine:
        filters.append(Project.submitted_by == p.user_id)
    total = session.exec(select(func.count()).select_from(Project).where(*filters)).one()
    rows = session.exec(select(Project).where(*filters).order_by(col(Project.updated_at).desc())
                        .offset(offset).limit(limit)).all()
    return {"items": [project_out(session, p, r, full=False) for r in rows], "total": int(total)}


@router.post("", status_code=201, summary="Create a draft project (optionally from template A/B/C)")
def create(body: ProjectIn, p: Principal = Depends(require_permission("projects:create")),
           session: Session = Depends(get_session)) -> dict[str, Any]:
    data = body.model_dump(exclude_none=True)
    if "profile" in data:
        data["profile"] = {k: v for k, v in data["profile"].items() if v is not None}
    project = service.create_project(session, p, data)
    return project_out(session, p, project, full=True)


@router.get("/{project_id}", summary="Project detail (full detail for owner and in-scope reviewers)")
def get_project(project_id: int, p: Principal = Depends(require_permission("projects:read")),
                session: Session = Depends(get_session)) -> dict[str, Any]:
    project = get_visible_project(session, p, project_id)
    return project_out(session, p, project, full=can_read_findings(session, p, project))


@router.patch("/{project_id}", summary="Edit a draft project")
def update(project_id: int, body: ProjectUpdate, p: Principal = Depends(require_permission("projects:create")),
           session: Session = Depends(get_session)) -> dict[str, Any]:
    data = body.model_dump(exclude_unset=True)
    project = service.update_project(session, p, project_id, data)
    return project_out(session, p, project, full=True)


@router.post("/{project_id}/documents", status_code=201, summary="Upload supporting evidence (pdf, docx, md, txt)")
async def upload(project_id: int, file: UploadFile = File(...),
                 p: Principal = Depends(require_permission("evidence:provide")),
                 session: Session = Depends(get_session)) -> dict[str, Any]:
    data = await file.read(get_settings().max_upload_bytes + 1)
    doc = service.add_document(session, p, project_id, file.filename or "document", data)
    return _doc(doc)


@router.post("/{project_id}/submit", summary="Submit the project; assigns reviewers and starts the assessment")
def submit(project_id: int, p: Principal = Depends(require_permission("projects:create", "assessments:run")),
           session: Session = Depends(get_session)) -> dict[str, Any]:
    project = get_visible_project(session, p, project_id)
    require(is_owner(p, project), "Only the project owner can submit it.")
    if project.project_status != "DRAFT":
        raise ConflictError("The project has already been submitted.")
    service.validate_for_submission(session, project)
    project.project_status = "SUBMITTED"
    project.updated_at = utcnow()
    assigned = service.auto_assign(session, project)
    session.commit()
    record_event(AuditAction.PROJECT_SUBMITTED, resource_type="project", resource_id=project.ref,
                 department_code=project.department_code, details={"assigned": assigned})
    a = assessments.start(session, p, project)
    session.refresh(project)
    return {"project": project_out(session, p, project, full=True), "assessment": views.assessment_summary(session, a)}


@router.post("/{project_id}/assessments", status_code=201, summary="Start a new assessment (re-assessment)")
def start_assessment(project_id: int, p: Principal = Depends(require_permission("assessments:run")),
                     session: Session = Depends(get_session)) -> dict[str, Any]:
    project = get_visible_project(session, p, project_id)
    require(is_owner(p, project) or service.is_assigned(session, p, project, "security_analyst"))
    a = assessments.start(session, p, project)
    return views.assessment_summary(session, a)


@router.put("/{project_id}/assignments", summary="Assign the security analyst or governance approver (admin)")
def assign(project_id: int, body: AssignmentIn, p: Principal = Depends(require_permission("users:manage")),
           session: Session = Depends(get_session)) -> dict[str, Any]:
    row = service.assign(session, p, project_id, body.role, body.user_id)
    return {"project_id": row.project_id, "role": row.role, "user_id": row.user_id}
