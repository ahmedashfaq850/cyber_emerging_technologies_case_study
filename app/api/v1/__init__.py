from fastapi import APIRouter

from app.api.v1.routes import (
    assessments,
    audit,
    auth,
    catalogue,
    dashboard,
    health,
    notifications,
    policies,
    projects,
    users,
)

api_router = APIRouter()
for module in (health, auth, users, projects, assessments, policies, catalogue, audit, dashboard, notifications):
    api_router.include_router(module.router)

__all__ = ["api_router"]
