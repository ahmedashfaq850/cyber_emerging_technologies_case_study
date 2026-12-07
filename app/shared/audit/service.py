"""Tamper-evident audit trail (AI-004).

Every event stores ``hash = sha256(prev_hash + canonical(event))``. Editing or
deleting any row (already blocked by DB triggers) would break the chain, which
``verify_chain`` detects. Audit writes use their own session/transaction so an
event is kept even when the business transaction that triggered it rolls back
(e.g. a denied request must still be recorded).
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlmodel import Session, col, select

from app.shared.db.engine import get_engine
from app.shared.db.models import AuditEvent
from app.shared.db.models.base import as_utc, utcnow
from app.shared.observability.context import get_request_context

GENESIS_HASH = "0" * 64
_write_lock = threading.Lock()


class AuditAction:
    LOGIN_SUCCESS = "auth.login.success"
    LOGIN_FAILURE = "auth.login.failure"
    LOGIN_LOCKED = "auth.login.locked"
    LOGOUT = "auth.logout"
    PASSWORD_CHANGED = "auth.password.changed"
    ACCESS_DENIED = "authz.denied"
    USER_CREATED = "user.created"
    USER_UPDATED = "user.updated"
    USER_ROLES_CHANGED = "user.roles.changed"
    USER_UNLOCKED = "user.unlocked"
    USER_PASSWORD_RESET = "user.password.reset"
    USER_SCOPES_CHANGED = "user.scopes.changed"
    PROJECT_CREATED = "project.created"
    PROJECT_UPDATED = "project.updated"
    PROJECT_SUBMITTED = "project.submitted"
    PROJECT_ASSIGNED = "project.assigned"
    DOCUMENT_UPLOADED = "document.uploaded"
    DOCUMENT_REJECTED = "document.rejected"
    GUARDRAIL_QUARANTINE = "guardrail.quarantine"
    ASSESSMENT_STARTED = "assessment.started"
    ASSESSMENT_VERSION_CREATED = "assessment.version.created"
    ASSESSMENT_STATUS_CHANGED = "assessment.status.changed"
    ASSESSMENT_FAILED = "assessment.failed"
    AGENT_EXECUTED = "agent.executed"
    AGENT_FAILED = "agent.failed"
    CLARIFICATION_REQUESTED = "clarification.requested"
    CLARIFICATION_ANSWERED = "clarification.answered"
    REVIEW_COMMENT = "review.comment"
    REVIEW_REQUEST_INFO = "review.request_info"
    REVIEW_SECURITY_COMPLETE = "review.security.complete"
    OVERRIDE_PROPOSED = "review.override.proposed"
    OVERRIDE_DECIDED = "review.override.decided"
    REMEDIATION_ADDED = "review.remediation.added"
    GOVERNANCE_DECISION = "governance.decision"
    GOVERNANCE_FURTHER_REVIEW = "governance.further_review"
    FINDINGS_BREAK_GLASS = "findings.break_glass"
    REPORT_EXPORTED = "report.exported"
    POLICY_SYNCED = "policy.synced"
    SYSTEM_STARTUP = "system.startup"


def _canonical(event: AuditEvent) -> str:
    occurred = as_utc(event.occurred_at)
    payload = {
        "occurred_at": occurred.isoformat() if occurred else None,
        "request_id": event.request_id,
        "actor_id": event.actor_id,
        "actor_username": event.actor_username,
        "action": event.action,
        "resource_type": event.resource_type,
        "resource_id": event.resource_id,
        "department_code": event.department_code,
        "outcome": event.outcome,
        "ip_address": event.ip_address,
        "details": event.details,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _compute_hash(prev_hash: str, event: AuditEvent) -> str:
    return hashlib.sha256((prev_hash + _canonical(event)).encode()).hexdigest()


def record_event(
    action: str,
    *,
    outcome: str = "success",
    actor_id: int | None = None,
    actor_username: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    department_code: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    ctx = get_request_context()
    event = AuditEvent(
        occurred_at=utcnow().replace(microsecond=0),
        request_id=ctx.request_id,
        actor_id=actor_id if actor_id is not None else ctx.user_id,
        actor_username=actor_username or ctx.username,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        department_code=department_code,
        outcome=outcome,
        ip_address=ctx.client_ip,
        details=details or {},
        prev_hash=GENESIS_HASH,
        hash="",
    )
    with _write_lock, Session(get_engine()) as session:
        last = session.exec(select(AuditEvent.hash).order_by(col(AuditEvent.id).desc()).limit(1)).first()
        event.prev_hash = last or GENESIS_HASH
        event.hash = _compute_hash(event.prev_hash, event)
        session.add(event)
        session.commit()
        session.refresh(event)
    return event


@dataclass(frozen=True)
class ChainVerification:
    valid: bool
    events_checked: int
    first_broken_id: int | None
    verified_at: datetime


def verify_chain(session: Session) -> ChainVerification:
    prev = GENESIS_HASH
    count = 0
    for event in session.exec(select(AuditEvent).order_by(col(AuditEvent.id))):
        count += 1
        if event.prev_hash != prev or _compute_hash(prev, event) != event.hash:
            return ChainVerification(False, count, event.id, utcnow())
        prev = event.hash
    return ChainVerification(True, count, None, utcnow())
