"""Read models for assessments: what the API returns and the report renders.

Human overrides never change an AI finding row (append-only); the *effective*
status is computed here: the latest accepted override, else the engine status.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from sqlmodel import Session, col, select

from app.shared.db.models import (
    AgentExecution,
    Assessment,
    AssessmentEvidence,
    AssessmentFinding,
    AssessmentReview,
    AssessmentVersion,
    ClarificationRequest,
    FindingOverride,
    Project,
    RemediationAction,
    User,
)
from app.shared.db.models.base import as_utc


def _iso(v: Any) -> str | None:
    return as_utc(v).isoformat() if v else None


def usernames(session: Session, ids: set[int | None]) -> dict[int, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return {u.id: u.full_name for u in session.exec(select(User).where(col(User.id).in_(ids))).all()}  # type: ignore[misc]


def get_version(session: Session, a: Assessment, version: int | None = None) -> AssessmentVersion | None:
    q = select(AssessmentVersion).where(AssessmentVersion.assessment_id == a.id)
    q = q.where(AssessmentVersion.version == version) if version else q.order_by(col(AssessmentVersion.version).desc())
    return session.exec(q).first()


def version_summary(v: AssessmentVersion, findings: list[AssessmentFinding] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"version": v.version, "trigger": v.trigger, "policy_version": v.policy_version,
                           "risk_score": v.overall_risk_score, "risk_level": v.overall_risk_level,
                           "completeness": v.completeness, "escalations": v.escalations,
                           "started_at": _iso(v.started_at), "completed_at": _iso(v.completed_at)}
    if findings is not None:
        out["status_counts"] = dict(Counter(f.compliance_status for f in findings))
    return out


def findings_for(session: Session, v: AssessmentVersion) -> list[AssessmentFinding]:
    return list(session.exec(select(AssessmentFinding).where(AssessmentFinding.version_id == v.id)
                             .order_by(col(AssessmentFinding.policy_code))).all())


def findings_payload(session: Session, v: AssessmentVersion) -> list[dict[str, Any]]:
    findings = findings_for(session, v)
    ids = [f.id for f in findings]
    evidence = session.exec(select(AssessmentEvidence).where(col(AssessmentEvidence.finding_id).in_(ids))).all()
    overrides = session.exec(select(FindingOverride).where(col(FindingOverride.finding_id).in_(ids))
                             .order_by(col(FindingOverride.id))).all()
    names = usernames(session, {o.proposed_by for o in overrides} | {o.decided_by for o in overrides})
    ev_by: dict[int, list[dict[str, Any]]] = {}
    for e in evidence:
        ev_by.setdefault(e.finding_id, []).append(
            {"type": e.evidence_type, "key": e.evidence_key, "quote": e.evidence_description,
             "source": e.source_reference, "source_type": e.source_type, "status": e.evidence_status})
    ov_by: dict[int, list[dict[str, Any]]] = {}
    for o in overrides:
        ov_by.setdefault(o.finding_id, []).append(
            {"id": o.id, "proposed_status": o.proposed_status, "justification": o.justification,
             "proposed_by": names.get(o.proposed_by), "proposed_at": _iso(o.proposed_at), "decision": o.decision,
             "decided_by": names.get(o.decided_by or 0), "decision_comment": o.decision_comment})
    out = []
    for f in findings:
        ovs = ov_by.get(f.id or 0, [])
        accepted = [o for o in ovs if o["decision"] == "accepted"]
        out.append({
            "id": f.id, "policy_code": f.policy_code, "category": f.category, "agent": f.agent_name,
            "proposed_status": f.proposed_status, "status": f.compliance_status,
            "effective_status": accepted[-1]["proposed_status"] if accepted else f.compliance_status,
            "overridden": bool(accepted), "rule": f.rule_applied, "description": f.finding_description,
            "gaps": f.gaps, "severity": f.risk_severity, "confidence": f.confidence, "coverage": f.coverage,
            "recommendation": f.recommendation, "citations": f.citations, "review_required": f.review_required,
            "evidence": ev_by.get(f.id or 0, []), "overrides": ovs})
    return out


def blocking_findings(session: Session, v: AssessmentVersion) -> list[str]:
    """ESC-004: critical non-compliant findings (after accepted overrides) block approval."""
    return [f["policy_code"] for f in findings_payload(session, v)
            if f["effective_status"] == "NON_COMPLIANT" and f["severity"] == "critical"]


def assessment_summary(session: Session, a: Assessment) -> dict[str, Any]:
    v = get_version(session, a)
    return {"id": a.id, "ref": a.ref, "project_id": a.project_id, "status": a.assessment_status,
            "current_version": a.current_version, "clarification_rounds": a.clarification_rounds,
            "progress": a.progress, "error": a.error_message, "final_decision": a.final_decision,
            "started_at": _iso(a.started_at), "updated_at": _iso(a.updated_at), "completed_at": _iso(a.completed_at),
            "latest": version_summary(v, findings_for(session, v)) if v else None}


def clarifications(session: Session, a: Assessment, *, show_effects: bool) -> list[dict[str, Any]]:
    rows = session.exec(select(ClarificationRequest).where(ClarificationRequest.assessment_id == a.id)
                        .order_by(col(ClarificationRequest.id))).all()
    names = usernames(session, {r.requested_by for r in rows} | {r.responded_by for r in rows})
    return [{"id": r.id, "round": r.round, "asked_in_version": r.asked_in_version, "policy_codes": r.policy_codes,
             "evidence_key": r.evidence_key, "question": r.question, "rationale": r.rationale,
             "options": [o if show_effects else {"text": o["text"]} for o in r.options],
             "requested_by": names.get(r.requested_by or 0, "Evidence & Gap Analysis Agent"),
             "status": r.response_status, "response": r.response, "responded_by": names.get(r.responded_by or 0),
             "created_at": _iso(r.created_at), "responded_at": _iso(r.responded_at)} for r in rows]


def reviews(session: Session, a: Assessment) -> list[dict[str, Any]]:
    rows = session.exec(select(AssessmentReview).where(AssessmentReview.assessment_id == a.id)
                        .order_by(col(AssessmentReview.id))).all()
    names = usernames(session, {r.reviewer_id for r in rows})
    return [{"id": r.id, "version": r.version, "reviewer": names.get(r.reviewer_id), "role": r.reviewer_role,
             "type": r.review_type, "decision": r.decision, "comments": r.comments, "conditions": r.conditions,
             "policy_code": r.policy_code, "at": _iso(r.reviewed_at)} for r in rows]


def remediation(session: Session, a: Assessment, version: int) -> list[dict[str, Any]]:
    rows = session.exec(select(RemediationAction).where(RemediationAction.assessment_id == a.id,
                                                        RemediationAction.version <= version)
                        .order_by(col(RemediationAction.priority), col(RemediationAction.id))).all()
    # AI items belong to their own version; human items carry forward.
    rows = [r for r in rows if r.version == version or r.source != "ai"]
    return [{"id": r.id, "policy_code": r.policy_code, "action": r.action_description, "priority": r.priority,
             "source": r.source, "status": r.status, "version": r.version} for r in rows]


def executions(session: Session, a: Assessment, version: int | None = None) -> list[dict[str, Any]]:
    q = select(AgentExecution).where(AgentExecution.assessment_id == a.id)
    if version:
        q = q.where(AgentExecution.version == version)
    rows = session.exec(q.order_by(col(AgentExecution.id))).all()
    return [{"id": r.id, "version": r.version, "agent": r.agent_name, "status": r.execution_status,
             "model": r.model_name, "prompt": r.prompt_version, "input_tokens": r.input_tokens,
             "output_tokens": r.output_tokens, "duration_ms": r.duration_ms, "retries": r.retries,
             "validation": r.validation, "retrieved_chunks": r.retrieved_chunks, "error": r.error_message,
             "trace_id": r.trace_id, "at": _iso(r.created_at)} for r in rows]


def version_detail(session: Session, a: Assessment, v: AssessmentVersion) -> dict[str, Any]:
    findings = findings_payload(session, v)
    return {**version_summary(v), "status_counts": dict(Counter(f["effective_status"] for f in findings)),
            "risk_dimensions": v.risk_dimensions, "profile": v.profile, "plan": v.plan, "report": v.report,
            "contradictions": v.contradictions, "findings": findings,
            "remediation": remediation(session, a, v.version),
            "blocking": [f["policy_code"] for f in findings
                         if f["effective_status"] == "NON_COMPLIANT" and f["severity"] == "critical"]}


def project_header(session: Session, project: Project) -> dict[str, Any]:
    owner = session.get(User, project.submitted_by)
    return {"ref": project.ref, "name": project.project_name, "department": project.department_code,
            "submitted_by": owner.full_name if owner else None, "business_owner": project.business_owner_name,
            "status": project.project_status}
