"""Importing this package registers every table on SQLModel.metadata (used by Alembic)."""

from app.shared.db.models.assessment import (
    Assessment,
    AssessmentEvidence,
    AssessmentFinding,
    AssessmentReview,
    AssessmentVersion,
    ClarificationRequest,
    FindingOverride,
    Notification,
    RemediationAction,
)
from app.shared.db.models.governance import AgentExecution, AuditEvent, GuardrailEvent
from app.shared.db.models.identity import (
    AuthSession,
    Department,
    Permission,
    Role,
    RolePermission,
    User,
    UserRole,
    UserScope,
)
from app.shared.db.models.policy import GovernancePolicy, PolicyChunk
from app.shared.db.models.projects import Project, ProjectAssignment, ProjectDataProfile, ProjectDocument

__all__ = [
    "AgentExecution", "Assessment", "AssessmentEvidence", "AssessmentFinding", "AssessmentReview",
    "AssessmentVersion", "AuditEvent", "AuthSession", "ClarificationRequest", "Department", "FindingOverride",
    "GovernancePolicy", "GuardrailEvent", "Notification", "Permission", "PolicyChunk", "Project",
    "ProjectAssignment", "ProjectDataProfile", "ProjectDocument", "RemediationAction", "Role", "RolePermission",
    "User", "UserRole", "UserScope",
]
