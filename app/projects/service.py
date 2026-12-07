"""Project submission lifecycle: draft, edit, upload, submit, assign."""

from __future__ import annotations

from typing import Any

from sqlmodel import Session, col, func, select

from app.projects.access import get_visible_project, in_review_scope, is_assigned, is_owner, require
from app.projects.intake import process_upload
from app.projects.templates import TEMPLATES
from app.shared.audit import AuditAction, record_event
from app.shared.auth import Principal
from app.shared.db.models import (
    Department,
    Project,
    ProjectAssignment,
    ProjectDataProfile,
    ProjectDocument,
    Role,
    User,
    UserRole,
    UserScope,
)
from app.shared.db.models.base import utcnow
from app.shared.errors import ConflictError, ValidationFailedError
from app.shared.notify import notify

PROJECT_FIELDS = ("project_name", "description", "business_owner_name", "business_owner_title", "business_purpose",
                  "intended_users", "deployment_environment", "llm_provider", "model_name", "data_classification",
                  "architecture_details")
PROFILE_FIELDS = ("data_types", "pii_usage", "confidential_data_usage", "external_processing", "human_oversight",
                  "ai_autonomy", "business_decision_impact", "autonomous_actions", "external_integrations",
                  "user_count")


def _next_ref(session: Session) -> str:
    n = session.exec(select(func.count()).select_from(Project)).one()
    return f"PRJ-{int(n) + 1:04d}"


def create_project(session: Session, p: Principal, data: dict[str, Any]) -> Project:
    template = data.pop("template", None)
    if template:
        if template not in TEMPLATES:
            raise ValidationFailedError(f"Unknown template '{template}'.")
        base = {k: v for k, v in TEMPLATES[template].items() if k != "profile"}
        data = {**base, **{k: v for k, v in data.items() if v not in (None, "", [])},
                "profile": {**TEMPLATES[template]["profile"], **(data.get("profile") or {})}}
    profile = data.pop("profile", None) or {}
    dept = data.pop("department_code", None) or p.department
    if "project_owner" in p.roles and not p.has("projects:read_all") and dept != p.department:
        raise ValidationFailedError("Project owners can only submit projects for their own department.")
    if session.get(Department, dept) is None:
        raise ValidationFailedError(f"Unknown department '{dept}'.")
    fields = {k: data.get(k) for k in PROJECT_FIELDS if data.get(k) is not None}
    if not fields.get("project_name"):
        raise ValidationFailedError("A project name is required.")
    fields.setdefault("description", "")  # drafts may be incomplete; submission requires a full description
    project = Project(ref=_next_ref(session), department_code=dept, submitted_by=p.user_id, template=template,
                      **fields)
    session.add(project)
    session.flush()
    session.add(ProjectDataProfile(project_id=project.id, **{k: v for k, v in profile.items()  # type: ignore[arg-type]
                                                             if k in PROFILE_FIELDS and v is not None}))
    session.commit()
    session.refresh(project)
    record_event(AuditAction.PROJECT_CREATED, resource_type="project", resource_id=project.ref,
                 department_code=dept, details={"template": template})
    return project


def update_project(session: Session, p: Principal, project_id: int, data: dict[str, Any]) -> Project:
    project = get_visible_project(session, p, project_id)
    require(is_owner(p, project) or p.has("projects:read_all"))
    if project.project_status != "DRAFT":
        raise ConflictError("Only draft projects can be edited. Add evidence or answer questions instead.")
    profile_data = data.pop("profile", None) or {}
    changed = []
    for k in PROJECT_FIELDS:
        if k in data and data[k] is not None and getattr(project, k) != data[k]:
            setattr(project, k, data[k])
            changed.append(k)
    profile = session.get(ProjectDataProfile, project.id) or ProjectDataProfile(project_id=project.id)  # type: ignore[arg-type]
    for k in PROFILE_FIELDS:
        if k in profile_data:
            setattr(profile, k, profile_data[k])
            changed.append(f"profile.{k}")
    project.updated_at = utcnow()
    session.add(project)
    session.add(profile)
    session.commit()
    session.refresh(project)
    record_event(AuditAction.PROJECT_UPDATED, resource_type="project", resource_id=project.ref,
                 department_code=project.department_code, details={"fields": changed})
    return project


def can_add_evidence(session: Session, p: Principal, project: Project) -> bool:
    if not p.has("evidence:provide"):
        return False
    return (is_owner(p, project) or p.has("projects:read_all")
            or is_assigned(session, p, project, "security_analyst")
            or ("governance_approver" in p.roles and in_review_scope(session, p, project)))


def add_document(session: Session, p: Principal, project_id: int, filename: str, data: bytes) -> ProjectDocument:
    project = get_visible_project(session, p, project_id)
    require(can_add_evidence(session, p, project))
    if project.project_status in ("APPROVED", "APPROVED_WITH_CONDITIONS", "REJECTED"):
        raise ConflictError("The project has a final decision; start a new submission for changes.")
    try:
        result = process_upload(project.id, filename, data)  # type: ignore[arg-type]
    except ValidationFailedError as exc:
        record_event(AuditAction.DOCUMENT_REJECTED, outcome="blocked", resource_type="project",
                     resource_id=project.ref, department_code=project.department_code,
                     details={"filename": filename[:120], "reason": exc.message})
        raise
    doc = ProjectDocument(project_id=project.id, uploaded_by=p.user_id, **result.__dict__)  # type: ignore[arg-type]
    session.add(doc)
    session.commit()
    session.refresh(doc)
    record_event(AuditAction.DOCUMENT_UPLOADED, resource_type="project", resource_id=project.ref,
                 department_code=project.department_code,
                 details={"document_id": doc.id, "sha256": doc.checksum[:16], "scan_status": doc.scan_status,
                          "quarantined_lines": sum(1 for f in doc.scan_findings if "rule" in f)})
    if doc.scan_status == "flagged":
        record_event(AuditAction.GUARDRAIL_QUARANTINE, outcome="blocked", resource_type="document",
                     resource_id=str(doc.id), department_code=project.department_code,
                     details={"rules": sorted({f["rule"] for f in doc.scan_findings if "rule" in f})})
    return doc


def _least_loaded(session: Session, role: str, department: str, exclude: set[int]) -> int | None:
    candidates = session.exec(
        select(User.id).join(UserRole, col(UserRole.user_id) == col(User.id))
        .join(Role, col(Role.id) == col(UserRole.role_id))
        .join(UserScope, col(UserScope.user_id) == col(User.id))
        .where(Role.name == role, UserScope.department_code == department, User.is_active == True)  # noqa: E712
    ).all()
    best: tuple[int, int] | None = None
    for uid in candidates:
        if uid in exclude:
            continue
        load = int(session.exec(select(func.count()).select_from(ProjectAssignment)
                                .where(ProjectAssignment.user_id == uid, ProjectAssignment.role == role)).one())
        if best is None or load < best[1]:
            best = (uid, load)  # type: ignore[assignment]
    return best[0] if best else None


def auto_assign(session: Session, project: Project) -> dict[str, int | None]:
    """Assign an in-scope analyst and approver; nobody reviews a project they submitted."""
    out: dict[str, int | None] = {}
    taken = {project.submitted_by}
    for role in ("security_analyst", "governance_approver"):
        existing = session.exec(select(ProjectAssignment).where(ProjectAssignment.project_id == project.id,
                                                                ProjectAssignment.role == role)).first()
        if existing:
            out[role] = existing.user_id
            taken.add(existing.user_id)
            continue
        uid = _least_loaded(session, role, project.department_code, taken)
        out[role] = uid
        if uid is not None:
            taken.add(uid)
            session.add(ProjectAssignment(project_id=project.id, user_id=uid, role=role))  # type: ignore[arg-type]
            notify(session, uid, "assignment", f"You were assigned {project.ref} '{project.project_name}' as "
                   f"{role.replace('_', ' ')}.", project.ref)
    return out


def assign(session: Session, actor: Principal, project_id: int, role: str, user_id: int) -> ProjectAssignment:
    project = get_visible_project(session, actor, project_id)
    if role not in ("security_analyst", "governance_approver"):
        raise ValidationFailedError("Role must be security_analyst or governance_approver.")
    if user_id == project.submitted_by:
        raise ConflictError("The submitter of a project cannot review it.")
    from app.shared.rbac import get_user_roles

    if role not in get_user_roles(session, user_id):
        raise ValidationFailedError(f"User does not hold the {role} role.")
    other = "governance_approver" if role == "security_analyst" else "security_analyst"
    other_row = session.exec(select(ProjectAssignment).where(ProjectAssignment.project_id == project.id,
                                                             ProjectAssignment.role == other)).first()
    if other_row and other_row.user_id == user_id:
        raise ConflictError("The same person cannot be both analyst and approver of a project.")
    row = session.exec(select(ProjectAssignment).where(ProjectAssignment.project_id == project.id,
                                                       ProjectAssignment.role == role)).first()
    row = row or ProjectAssignment(project_id=project.id, user_id=user_id, role=role)  # type: ignore[arg-type]
    row.user_id, row.assigned_by, row.assigned_at = user_id, actor.user_id, utcnow()
    session.add(row)
    notify(session, user_id, "assignment", f"You were assigned {project.ref} as {role.replace('_', ' ')}.",
           project.ref)
    session.commit()
    record_event(AuditAction.PROJECT_ASSIGNED, resource_type="project", resource_id=project.ref,
                 department_code=project.department_code, details={"role": role, "user_id": user_id})
    return row


def validate_for_submission(session: Session, project: Project) -> None:
    missing = [f for f in ("project_name", "description") if not getattr(project, f)]
    if len(project.description or "") < 80:
        missing.append("description (at least 80 characters)")
    if missing:
        raise ValidationFailedError("Complete these fields before submitting: " + ", ".join(missing))
