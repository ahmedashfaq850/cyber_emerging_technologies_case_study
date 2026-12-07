"""Data-level authorization (PRD 4.3): which projects a caller may see or act on.

Role permissions (rbac.yaml) say WHAT a caller may do; this module says WHICH
projects. Every project query in the platform goes through ``scoped_projects``
so a user can never reach a project by changing an ID in the URL: an
out-of-scope ID is reported as 404 so its existence is not leaked.

Scope rules
  * project owner   - projects they submitted; metadata of their department's projects
  * security analyst - projects in their department scopes or assigned to them
  * governance approver - projects in their department scopes or assigned to them
  * admin           - metadata of every project; findings only via audited break-glass
"""

from __future__ import annotations

from sqlalchemy import ColumnElement, false, or_
from sqlmodel import Session, col, select

from app.shared.auth import Principal
from app.shared.db.models import Project, ProjectAssignment, UserScope
from app.shared.errors import NotFoundError, PermissionDeniedError

REVIEW_ROLES = ("security_analyst", "governance_approver")


def scope_departments(session: Session, user_id: int) -> set[str]:
    return set(session.exec(select(UserScope.department_code).where(UserScope.user_id == user_id)).all())


def assigned_project_ids(session: Session, user_id: int) -> set[int]:
    return set(session.exec(select(ProjectAssignment.project_id).where(ProjectAssignment.user_id == user_id)).all())


def visibility_filter(session: Session, p: Principal) -> ColumnElement[bool]:
    """SQL condition for projects the caller may list (metadata level)."""
    if p.has("projects:read_all"):
        return col(Project.id).is_not(None)
    conditions: list[ColumnElement[bool]] = []
    if "project_owner" in p.roles:
        conditions += [col(Project.submitted_by) == p.user_id, col(Project.department_code) == p.department]
    if p.has_any_role(REVIEW_ROLES):
        depts = scope_departments(session, p.user_id)
        ids = assigned_project_ids(session, p.user_id)
        in_scope = or_(col(Project.department_code).in_(depts), col(Project.id).in_(ids))
        conditions.append((col(Project.project_status) != "DRAFT") & in_scope)  # drafts are private
    return or_(*conditions) if conditions else false()


def get_visible_project(session: Session, p: Principal, project_id: int) -> Project:
    project = session.exec(select(Project).where(Project.id == project_id, visibility_filter(session, p))).first()
    if project is None:
        raise NotFoundError("Project not found.")
    return project


def is_owner(p: Principal, project: Project) -> bool:
    return project.submitted_by == p.user_id


def in_review_scope(session: Session, p: Principal, project: Project) -> bool:
    if not p.has_any_role(REVIEW_ROLES):
        return False
    return (project.department_code in scope_departments(session, p.user_id)
            or project.id in assigned_project_ids(session, p.user_id))


def is_assigned(session: Session, p: Principal, project: Project, role: str) -> bool:
    return session.exec(select(ProjectAssignment).where(
        ProjectAssignment.project_id == project.id, ProjectAssignment.user_id == p.user_id,
        ProjectAssignment.role == role)).first() is not None


def can_read_findings(session: Session, p: Principal, project: Project) -> bool:
    """Owner of the project, or a reviewer in scope. Admin needs break-glass (separate path)."""
    if is_owner(p, project):
        return True
    return p.has("assessments:read") and in_review_scope(session, p, project)


def require(condition: bool, message: str = "You are not authorized to perform this action on this project.") -> None:
    if not condition:
        raise PermissionDeniedError(message)
