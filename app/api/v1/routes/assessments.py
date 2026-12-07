"""Assessments: progress, versions and findings, owner clarification, security
review, governance decision, overrides, remediation and report export.

Rules enforced here (server-side, on top of role permissions):
  * data scope: the assessment's project must be visible to the caller (else 404);
  * findings: owner or in-scope reviewer; admin only via audited break-glass;
  * action ownership: only the *assigned* analyst completes the security review,
    only the *assigned* approver decides; the analyst who completed the review
    cannot also decide (separation of duties); nobody reviews their own project;
  * state: each action is valid only in its workflow state (409 otherwise);
  * ESC-004: a critical non-compliant finding blocks approval.
Each action is written to the database and audited before the graph is resumed.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from sqlmodel import Session, select

from app.api.deps import get_current_principal, require_permission
from app.api.dto import (
    AnswersIn,
    BreakGlassIn,
    CommentIn,
    DecisionIn,
    OverrideDecisionIn,
    OverrideIn,
    RemediationIn,
    RequestInfoIn,
    SecurityReviewIn,
)
from app.assessment import report as report_export
from app.assessment import service, views
from app.projects.access import can_read_findings, get_visible_project, in_review_scope, is_assigned, is_owner, require
from app.shared.audit import AuditAction, record_event
from app.shared.auth import Principal
from app.shared.db import get_session
from app.shared.db.models import (
    Assessment,
    AssessmentFinding,
    AssessmentReview,
    ClarificationRequest,
    FindingOverride,
    Project,
    ProjectAssignment,
    RemediationAction,
)
from app.shared.db.models.base import as_utc, utcnow
from app.shared.errors import ConflictError, NotFoundError, PermissionDeniedError, ValidationFailedError
from app.shared.notify import notify
from app.shared.policy import get_policy_framework

router = APIRouter(prefix="/assessments", tags=["Assessments & review"])
REVIEW_STATES = ("SECURITY_REVIEW", "GOVERNANCE_REVIEW")


def _load(session: Session, p: Principal, assessment_id: int) -> tuple[Assessment, Project]:
    a = session.get(Assessment, assessment_id)
    if a is None:
        raise NotFoundError("Assessment not found.")
    return a, get_visible_project(session, p, a.project_id)  # out of scope -> 404


def _require_findings(session: Session, p: Principal, project: Project) -> None:
    if not can_read_findings(session, p, project):
        raise PermissionDeniedError(
            "Findings are restricted to the project owner and assigned reviewers."
            + (" Use break-glass access with a reason." if p.has("findings:break_glass") else "")
        )


def _audit(session: Session, action: str, **kwargs: Any) -> None:
    """Audit writes use their own connection; commit first so SQLite never sees two writers."""
    session.commit()
    record_event(action, **kwargs)


def _state(a: Assessment, *allowed: str) -> None:
    if a.assessment_status not in allowed:
        raise ConflictError(f"Not possible while the assessment is {a.assessment_status}.")


def _assignee(session: Session, project: Project, role: str) -> int | None:
    row = session.exec(
        select(ProjectAssignment).where(ProjectAssignment.project_id == project.id, ProjectAssignment.role == role)
    ).first()
    return row.user_id if row else None


def _review(
    session: Session,
    p: Principal,
    a: Assessment,
    review_type: str,
    *,
    decision: str | None = None,
    comments: str | None = None,
    conditions: list[str] | None = None,
    policy_code: str | None = None,
) -> None:
    role = next(
        (r for r in ("governance_approver", "security_analyst", "project_owner", "admin") if r in p.roles), "unknown"
    )
    session.add(
        AssessmentReview(
            assessment_id=a.id,
            version=a.current_version,
            reviewer_id=p.user_id,  # type: ignore[arg-type]
            reviewer_role=role,
            review_type=review_type,
            decision=decision,
            comments=comments,
            conditions=conditions or [],
            policy_code=policy_code,
        )
    )


def capabilities(session: Session, p: Principal, a: Assessment, project: Project) -> dict[str, bool]:
    analyst = is_assigned(session, p, project, "security_analyst")
    approver = is_assigned(session, p, project, "governance_approver")
    st = a.assessment_status
    return {
        "read_findings": can_read_findings(session, p, project),
        "answer_questions": is_owner(p, project) and st == "NEEDS_INFO",
        "comment": p.has("review:comment") and (in_review_scope(session, p, project) or is_owner(p, project)),
        "security_review": analyst and p.has("review:security_complete") and st == "SECURITY_REVIEW",
        "request_info": p.has("review:request_info")
        and ((analyst and st == "SECURITY_REVIEW") or (approver and st == "GOVERNANCE_REVIEW")),
        "propose_override": analyst and p.has("review:override_propose") and st in REVIEW_STATES,
        "decide_override": approver and p.has("governance:override_decide") and st == "GOVERNANCE_REVIEW",
        "decide": approver and p.has("governance:decide") and st == "GOVERNANCE_REVIEW",
        "add_remediation": (analyst or approver) and st in REVIEW_STATES,
        "retry": st == "FAILED" and (is_owner(p, project) or analyst),
        "break_glass": p.has("findings:break_glass") and not can_read_findings(session, p, project),
        "export": p.has("reports:export") and can_read_findings(session, p, project),
    }


# --- read ----------------------------------------------------------------------------------
@router.get("/{assessment_id}", summary="Assessment status, progress and what the caller may do")
def get_assessment(
    assessment_id: int, p: Principal = Depends(get_current_principal), session: Session = Depends(get_session)
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    out = views.assessment_summary(session, a)
    out.update(
        project=views.project_header(session, project),
        project_id=project.id,
        capabilities=capabilities(session, p, a, project),
        assignments={r: _assignee(session, project, r) for r in ("security_analyst", "governance_approver")},
    )
    if not out["capabilities"]["read_findings"]:
        out["latest"] = None if out["latest"] is None else {k: out["latest"][k] for k in ("version", "completed_at")}
    return out


@router.get("/{assessment_id}/versions", summary="All versions (summary)")
def list_versions(
    assessment_id: int,
    p: Principal = Depends(require_permission("assessments:read")),
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    a, project = _load(session, p, assessment_id)
    _require_findings(session, p, project)
    out = []
    for n in range(a.current_version, 0, -1):
        v = views.get_version(session, a, n)
        if v:
            out.append(views.version_summary(v, views.findings_for(session, v)))
    return out


@router.get("/{assessment_id}/versions/{version}", summary="One version: profile, risk, findings, evidence, report")
def get_version(
    assessment_id: int,
    version: int,
    p: Principal = Depends(require_permission("assessments:read")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    _require_findings(session, p, project)
    v = views.get_version(session, a, version or None)
    if v is None:
        raise NotFoundError("Version not found.")
    return views.version_detail(session, a, v)


@router.post("/{assessment_id}/break-glass", summary="Admin emergency read of findings (reason required, audited)")
def break_glass(
    assessment_id: int,
    body: BreakGlassIn,
    p: Principal = Depends(require_permission("findings:break_glass")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    v = views.get_version(session, a)
    if v is None:
        raise NotFoundError("No completed version yet.")
    _review(session, p, a, "break_glass", comments=body.reason)
    session.commit()
    _audit(
        session,
        AuditAction.FINDINGS_BREAK_GLASS,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={"reason": body.reason, "version": v.version},
    )
    notify(
        session,
        _assignee(session, project, "governance_approver"),
        "break_glass",
        f"{p.full_name} used break-glass access on {a.ref}: {body.reason[:200]}",
        a.ref,
    )
    session.commit()
    return views.version_detail(session, a, v)


@router.get("/{assessment_id}/executions", summary="Agent executions (model, prompt, tokens, validation)")
def executions(
    assessment_id: int,
    version: int | None = None,
    p: Principal = Depends(get_current_principal),
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    a, project = _load(session, p, assessment_id)
    _require_findings(session, p, project)
    return views.executions(session, a, version)


@router.get("/{assessment_id}/reviews", summary="Human review history")
def list_reviews(
    assessment_id: int, p: Principal = Depends(get_current_principal), session: Session = Depends(get_session)
) -> list[dict[str, Any]]:
    a, project = _load(session, p, assessment_id)
    _require_findings(session, p, project)
    return views.reviews(session, a)


# --- owner clarification --------------------------------------------------------------------
@router.get("/{assessment_id}/clarifications", summary="Clarification questions and answers")
def list_clarifications(
    assessment_id: int, p: Principal = Depends(get_current_principal), session: Session = Depends(get_session)
) -> list[dict[str, Any]]:
    a, project = _load(session, p, assessment_id)
    _require_findings(session, p, project)
    # Owners see the options, not how each option maps to evidence.
    return views.clarifications(session, a, show_effects=not is_owner(p, project))


@router.post("/{assessment_id}/clarifications/answers", summary="Answer open questions (owner)")
def answer(
    assessment_id: int,
    body: AnswersIn,
    p: Principal = Depends(require_permission("evidence:provide")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    require(is_owner(p, project), "Only the project owner answers clarification questions.")
    _state(a, "NEEDS_INFO")
    pending = {
        r.id: r
        for r in session.exec(
            select(ClarificationRequest).where(
                ClarificationRequest.assessment_id == a.id, ClarificationRequest.response_status == "pending"
            )
        ).all()
    }
    for ans in body.answers:
        r = pending.get(ans.id)
        if r is None:
            raise ValidationFailedError(f"Question {ans.id} is not open.")
        options = [o["text"] for o in r.options]
        if options and ans.response not in options and not ans.response.lower().startswith("other:"):
            raise ValidationFailedError(f"Question {ans.id}: choose one of the options or answer 'Other: ...'.")
        r.response, r.response_status, r.responded_by, r.responded_at = ans.response, "answered", p.user_id, utcnow()
        session.add(r)
    answered_now = len(body.answers)
    if not body.finish:
        session.commit()
        return {"saved": answered_now, "resumed": False}
    for r in pending.values():
        if r.response_status == "pending":
            r.response_status = "skipped"
            session.add(r)
    session.flush()
    last = views.get_version(session, a)
    since = as_utc(last.completed_at) if last else None
    any_answer = any(
        r.response_status == "answered" and (since is None or as_utc(r.responded_at) > since)  # type: ignore[operator]
        for r in session.exec(select(ClarificationRequest).where(ClarificationRequest.assessment_id == a.id)).all()
    )
    _audit(
        session,
        AuditAction.CLARIFICATION_ANSWERED,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={
            "answered": sum(1 for r in pending.values() if r.response_status == "answered"),
            "skipped": sum(1 for r in pending.values() if r.response_status == "skipped"),
        },
    )
    if any_answer:
        service.resume(session, a, "answered", new_status="ANALYSING", trigger="clarification")
    else:
        service.resume(session, a, "skip", new_status="SECURITY_REVIEW")
        notify(
            session,
            _assignee(session, project, "security_analyst"),
            "review_ready",
            f"{a.ref}: the owner skipped the questions; ready for security review.",
            a.ref,
        )
        session.commit()
    session.refresh(a)
    return {"saved": answered_now, "resumed": True, "status": a.assessment_status}


# --- reviewer actions ---------------------------------------------------------------------------
@router.post("/{assessment_id}/comments", status_code=201, summary="Comment on the assessment or a control")
def comment(
    assessment_id: int,
    body: CommentIn,
    p: Principal = Depends(require_permission("review:comment")),
    session: Session = Depends(get_session),
) -> dict[str, str]:
    a, project = _load(session, p, assessment_id)
    require(in_review_scope(session, p, project) or is_owner(p, project))
    _review(session, p, a, "comment", comments=body.comment, policy_code=body.policy_code)
    session.commit()
    _audit(
        session,
        AuditAction.REVIEW_COMMENT,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={"policy_code": body.policy_code},
    )
    return {"status": "ok"}


@router.post("/{assessment_id}/request-info", summary="Ask the owner for more evidence (analyst or approver)")
def request_info(
    assessment_id: int,
    body: RequestInfoIn,
    p: Principal = Depends(require_permission("review:request_info")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    caps = capabilities(session, p, a, project)
    _state(a, *REVIEW_STATES)
    require(caps["request_info"], "Only the assigned reviewer for the current stage can request information.")
    codes = set(get_policy_framework().codes)
    for q in body.questions:
        bad = [c for c in q.policy_codes if c not in codes]
        if bad:
            raise ValidationFailedError(f"Unknown policy codes: {bad}")
        session.add(
            ClarificationRequest(
                assessment_id=a.id,
                asked_in_version=a.current_version,  # type: ignore[arg-type]
                round=a.clarification_rounds,
                policy_codes=q.policy_codes,
                question=q.question,
                requested_by=p.user_id,
                requested_from=project.submitted_by,
            )
        )
    _review(session, p, a, "request_info", comments=body.comment)
    notify(
        session,
        project.submitted_by,
        "clarification_requested",
        f"{a.ref}: {p.full_name} asked {len(body.questions)} question(s).",
        a.ref,
    )
    _audit(
        session,
        AuditAction.REVIEW_REQUEST_INFO,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={"questions": len(body.questions)},
    )
    service.resume(session, a, "request_info", new_status="NEEDS_INFO")
    return {"status": "NEEDS_INFO"}


def _current_finding(session: Session, a: Assessment, finding_id: int) -> AssessmentFinding:
    v = views.get_version(session, a)
    f = session.get(AssessmentFinding, finding_id)
    if f is None or v is None or f.version_id != v.id:
        raise NotFoundError("Finding not found in the current version.")
    return f


@router.post("/{assessment_id}/overrides", status_code=201, summary="Propose a status override (analyst)")
def propose_override(
    assessment_id: int,
    body: OverrideIn,
    p: Principal = Depends(require_permission("review:override_propose")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    require(
        capabilities(session, p, a, project)["propose_override"],
        "Only the assigned analyst can propose overrides during review.",
    )
    f = _current_finding(session, a, body.finding_id)
    if body.proposed_status == f.compliance_status:
        raise ValidationFailedError("The proposed status equals the current status.")
    o = FindingOverride(
        finding_id=f.id,
        assessment_id=a.id,
        proposed_status=body.proposed_status,  # type: ignore[arg-type]
        justification=body.justification,
        proposed_by=p.user_id,
    )
    session.add(o)
    notify(
        session,
        _assignee(session, project, "governance_approver"),
        "override_proposed",
        f"{a.ref}: override proposed for {f.policy_code} ({f.compliance_status} -> {body.proposed_status}).",
        a.ref,
    )
    session.commit()
    _audit(
        session,
        AuditAction.OVERRIDE_PROPOSED,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={"policy_code": f.policy_code, "from": f.compliance_status, "to": body.proposed_status},
    )
    return {"id": o.id, "decision": o.decision}


@router.post("/{assessment_id}/overrides/{override_id}/decision", summary="Accept or reject an override (approver)")
def decide_override(
    assessment_id: int,
    override_id: int,
    body: OverrideDecisionIn,
    p: Principal = Depends(require_permission("governance:override_decide")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    require(
        capabilities(session, p, a, project)["decide_override"],
        "Only the assigned approver decides overrides during governance review.",
    )
    o = session.get(FindingOverride, override_id)
    if o is None or o.assessment_id != a.id:
        raise NotFoundError("Override not found.")
    if o.decision != "pending":
        raise ConflictError("This override was already decided.")
    if o.proposed_by == p.user_id:
        raise PermissionDeniedError("You cannot decide your own override.")
    o.decision, o.decided_by, o.decided_at, o.decision_comment = body.decision, p.user_id, utcnow(), body.comment
    session.add(o)
    session.commit()
    _audit(
        session,
        AuditAction.OVERRIDE_DECIDED,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={"override_id": o.id, "decision": body.decision},
    )
    return {"id": o.id, "decision": o.decision}


@router.post("/{assessment_id}/remediation", status_code=201, summary="Add a remediation action (reviewer)")
def add_remediation(
    assessment_id: int,
    body: RemediationIn,
    p: Principal = Depends(require_permission("review:comment")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    require(capabilities(session, p, a, project)["add_remediation"])
    source = "approver" if is_assigned(session, p, project, "governance_approver") else "analyst"
    row = RemediationAction(
        assessment_id=a.id,
        version=a.current_version,
        policy_code=body.policy_code,  # type: ignore[arg-type]
        action_description=body.action,
        priority=body.priority,
        source=source,
        created_by=p.user_id,
        assigned_to=project.submitted_by,
    )
    session.add(row)
    session.commit()
    _audit(
        session,
        AuditAction.REMEDIATION_ADDED,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={"policy_code": body.policy_code, "priority": body.priority},
    )
    return {"id": row.id}


@router.post("/{assessment_id}/security-review", summary="Complete the security review or re-run the analysis")
def security_review(
    assessment_id: int,
    body: SecurityReviewIn,
    p: Principal = Depends(require_permission("review:security_complete")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    _state(a, "SECURITY_REVIEW")
    require(is_assigned(session, p, project, "security_analyst"), "Only the assigned security analyst can do this.")
    if body.action == "rerun":
        _review(session, p, a, "comment", comments=f"Re-run requested: {body.comments}")
        service.resume(session, a, "rerun", new_status="ANALYSING", trigger="analyst_request")
        return {"status": "ANALYSING"}
    _review(session, p, a, "security_review", decision=body.recommendation, comments=body.comments)
    _audit(
        session,
        AuditAction.REVIEW_SECURITY_COMPLETE,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={"recommendation": body.recommendation},
    )
    notify(
        session,
        _assignee(session, project, "governance_approver"),
        "decision_required",
        f"{a.ref} {project.project_name}: security review complete, governance decision required.",
        a.ref,
    )
    service.resume(session, a, "complete", new_status="GOVERNANCE_REVIEW")
    return {"status": "GOVERNANCE_REVIEW"}


@router.post("/{assessment_id}/decision", summary="Governance decision (approver)")
def decision(
    assessment_id: int,
    body: DecisionIn,
    p: Principal = Depends(require_permission("governance:decide")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    _state(a, "GOVERNANCE_REVIEW")
    require(is_assigned(session, p, project, "governance_approver"), "Only the assigned governance approver decides.")
    did_review = session.exec(
        select(AssessmentReview).where(
            AssessmentReview.assessment_id == a.id,
            AssessmentReview.reviewer_id == p.user_id,
            AssessmentReview.review_type == "security_review",
        )
    ).first()
    require(did_review is None, "Separation of duties: the security reviewer cannot also approve.")
    v = views.get_version(session, a)
    assert v is not None
    detail = views.version_detail(session, a, v)
    pending = sum(1 for f in detail["findings"] for o in f["overrides"] if o["decision"] == "pending")
    if body.decision in ("approve", "approve_with_conditions"):
        if detail["blocking"]:
            raise ConflictError(
                "ESC-004: critical non-compliant findings block approval: " + ", ".join(detail["blocking"])
            )
        if pending:
            raise ConflictError(f"Decide the {pending} pending override(s) first.")
        non_compliant = [f["policy_code"] for f in detail["findings"] if f["effective_status"] == "NON_COMPLIANT"]
        if body.decision == "approve" and non_compliant:
            raise ConflictError(
                "Non-compliant findings remain (" + ", ".join(non_compliant) + "); approve with conditions or reject."
            )
        if body.decision == "approve_with_conditions" and not body.conditions:
            raise ValidationFailedError("Approval with conditions needs at least one condition.")
    if body.decision == "further_review":
        _review(session, p, a, "further_review", comments=body.comments)
        _audit(
            session,
            AuditAction.GOVERNANCE_FURTHER_REVIEW,
            resource_type="assessment",
            resource_id=a.ref,
            department_code=project.department_code,
        )
        notify(
            session,
            _assignee(session, project, "security_analyst"),
            "further_review",
            f"{a.ref}: the approver returned the assessment for further review.",
            a.ref,
        )
        service.resume(session, a, "further_review", new_status="SECURITY_REVIEW")
        return {"status": "SECURITY_REVIEW"}
    final = {"approve": "APPROVED", "approve_with_conditions": "APPROVED_WITH_CONDITIONS", "reject": "REJECTED"}
    _review(
        session, p, a, "governance_decision", decision=body.decision, comments=body.comments, conditions=body.conditions
    )
    for cond in body.conditions:
        session.add(
            RemediationAction(
                assessment_id=a.id,
                version=a.current_version,
                action_description=cond,  # type: ignore[arg-type]
                priority="P1",
                source="approver",
                created_by=p.user_id,
                assigned_to=project.submitted_by,
            )
        )
    _audit(
        session,
        AuditAction.GOVERNANCE_DECISION,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={
            "decision": body.decision,
            "version": a.current_version,
            "conditions": len(body.conditions),
            "risk": v.overall_risk_level,
        },
    )
    for uid in (project.submitted_by, _assignee(session, project, "security_analyst")):
        notify(session, uid, "decision", f"{a.ref} {project.project_name}: {final[body.decision]}.", a.ref)
    service.resume(session, a, body.decision, new_status=final[body.decision])
    return {"status": final[body.decision]}


@router.post("/{assessment_id}/retry", summary="Retry a failed assessment from its last checkpoint")
def retry(
    assessment_id: int,
    p: Principal = Depends(require_permission("assessments:run")),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    a, project = _load(session, p, assessment_id)
    _state(a, "FAILED")
    require(capabilities(session, p, a, project)["retry"], "Only the owner or assigned analyst can retry.")
    service.retry(session, a)
    return {"status": "ANALYSING"}


@router.get("/{assessment_id}/report", summary="Export the report (json, md or pdf)")
def export(
    assessment_id: int,
    format: str = Query(default="json", pattern="^(json|md|pdf)$"),
    version: int | None = Query(default=None, ge=1),
    p: Principal = Depends(require_permission("reports:export")),
    session: Session = Depends(get_session),
) -> Response:
    a, project = _load(session, p, assessment_id)
    _require_findings(session, p, project)
    v = views.get_version(session, a, version)
    if v is None:
        raise NotFoundError("No completed version yet.")
    data = report_export.build(session, a, v)
    _audit(
        session,
        AuditAction.REPORT_EXPORTED,
        resource_type="assessment",
        resource_id=a.ref,
        department_code=project.department_code,
        details={"format": format, "version": v.version},
    )
    name = f"{a.ref}-v{v.version}"
    if format == "md":
        return PlainTextResponse(
            report_export.to_markdown(data),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{name}.md"'},
        )
    if format == "pdf":
        return Response(
            report_export.to_pdf(data),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{name}.pdf"'},
        )
    return JSONResponse(data)
