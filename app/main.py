"""FastAPI application factory for the Acme Trusted AI Workspace API."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from slowapi.middleware import SlowAPIMiddleware
from sqlmodel import Session

from app.api.errors import register_exception_handlers
from app.api.middleware import register_middleware
from app.api.rate_limit import limiter
from app.api.v1 import api_router
from app.shared.audit import AuditAction, record_event
from app.shared.bootstrap import sync_all
from app.shared.catalogue import get_catalogue
from app.shared.config import get_settings
from app.shared.db import get_engine
from app.shared.observability import configure_logging, get_logger, setup_tracing
from app.shared.rbac import get_rbac_policy

log = get_logger("app")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    # Fail fast: an invalid RBAC policy, policy framework or catalogue stops start-up.
    rbac = get_rbac_policy()
    loaded = get_catalogue()
    with Session(get_engine()) as session:
        counts = sync_all(session, settings, rbac, loaded)
    for warning in loaded.warnings:
        log.warning("catalogue.compliance_warning", agent=warning.agent_id,
                    requirement=warning.requirement, message=warning.message)
    tracing = setup_tracing(settings)
    if settings.guardrail_warmup and settings.guardrail_pii_redaction:
        from app.shared.guardrails import get_pii_redactor

        get_pii_redactor().warmup()
    record_event(AuditAction.SYSTEM_STARTUP, actor_username="system",
                 details={"version": settings.app_version, "catalogue_hash": loaded.content_hash[:12], **counts})
    log.info("app.started", env=settings.app_env.value, tracing=tracing.enabled, **counts)
    yield
    log.info("app.stopped")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level, json=settings.log_json)
    app = FastAPI(
        title=f"{settings.app_name} API",
        version=settings.app_version,
        description="Multi-agent assessment of proposed AI applications against Acme AI policies AI-001..AI-020, "
                    "with human security review and governance approval.",
        lifespan=lifespan,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/openapi.json",
    )
    app.state.limiter = limiter
    app.add_middleware(SlowAPIMiddleware)
    register_middleware(app, settings)
    register_exception_handlers(app)
    app.include_router(api_router, prefix=settings.api_prefix)
    return app


app = create_app()
