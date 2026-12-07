"""Database side of the assessment graph: load inputs for a pass, record progress,
and write one immutable assessment version with its findings, evidence,
remediation and clarification questions."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlmodel import Session, col, select

from app.assessment.sources import build_sources
from app.shared.audit.service import AuditAction, record_event
from app.shared.db.engine import session_scope
from app.shared.db.models import (
    Assessment,
    AssessmentEvidence,
    AssessmentFinding,
    AssessmentVersion,
    ClarificationRequest,
    GuardrailEvent,
    Project,
    ProjectAssignment,
    ProjectDataProfile,
    RemediationAction,
)
from app.shared.db.models.base import as_utc, utcnow
from app.shared.notify import notify
from app.shared.policy import get_policy_framework

_SOURCE_TYPE = {"field": "field", "form": "field", "doc": "document", "answer": "answer", "engine": "engine"}


def set_progress(assessment_id: int, stage: str, **extra: Any) -> None:
    with session_scope() as s:
        a = s.get(Assessment, assessment_id)
        if a is None:
            return
        progress = dict(a.progress or {})
        progress.update(stage=stage, at=utcnow().isoformat(), **extra)
        a.progress = progress
        a.updated_at = utcnow()


def load_context(s: Session, assessment_id: int, *, sources: bool = True) -> dict[str, Any]:
    a = s.get(Assessment, assessment_id)
    if a is None:
        raise LookupError(f"assessment {assessment_id} not found")
    project = s.get(Project, a.project_id)
    assert project is not None
    form = s.get(ProjectDataProfile, project.id)
    requests = s.exec(select(ClarificationRequest).where(ClarificationRequest.assessment_id == a.id)
                      .order_by(col(ClarificationRequest.id))).all()
    last = s.exec(select(AssessmentVersion).where(AssessmentVersion.assessment_id == a.id)
                  .order_by(col(AssessmentVersion.version).desc())).first()
    last_done = as_utc(last.completed_at) if last else None
    answered = [r for r in requests if r.response_status == "answered"]
    ctx: dict[str, Any] = {
        "project_id": project.id, "version": a.current_version + 1, "rounds": a.clarification_rounds,
        "classification": project.data_classification,
        "project": project.model_dump(mode="json"), "form": form.model_dump(mode="json") if form else None,
        "answers": [{"id": r.id, "policy_codes": r.policy_codes, "evidence_key": r.evidence_key,
                     "response": r.response} for r in answered],
        "affected_codes": sorted({c for r in answered
                                  if last_done is None or (r.responded_at and as_utc(r.responded_at) > last_done)
                                  for c in r.policy_codes}),
        "asked_keys": sorted({r.evidence_key for r in requests if r.evidence_key}),
    }
    if sources:
        bundle = build_sources(s, project, a.id)
        ctx.update(sources=bundle.sources, digest=bundle.digest)
        ctx["quarantine_events"] = []
        for n in bundle.notices:
            if n["source"].startswith("doc:"):
                continue  # recorded at upload
            s.add(GuardrailEvent(subject_type="project_field" if n["source"].startswith(("field", "form"))
                                 else "answer", subject_id=n["source"], project_id=project.id, stage="input",
                                 guard="injection_rules", decision="block", severity="high",
                                 details={"quarantined": n["quarantined"], "assessment_version": ctx["version"]}))
            ctx["quarantine_events"].append({"source": n["source"], "rules": [q.get("rule") for q in n["quarantined"]],
                                             "ref": project.ref, "dept": project.department_code})
    return ctx


def audit_quarantines(events: list[dict[str, Any]]) -> None:
    """Called after the loading transaction committed (audit uses its own connection)."""
    for e in events:
        record_event(AuditAction.GUARDRAIL_QUARANTINE, outcome="blocked", resource_type="project",
                     resource_id=e["ref"], department_code=e["dept"],
                     details={"source": e["source"], "rules": e["rules"]})


def _reviewer(s: Session, project_id: int, role: str) -> int | None:
    row = s.exec(select(ProjectAssignment).where(ProjectAssignment.project_id == project_id,
                                                 ProjectAssignment.role == role)).first()
    return row.user_id if row else None


def persist_version(state: dict[str, Any]) -> str:
    """Write version N. Idempotent: a resumed graph that re-enters persist does not duplicate it."""
    aid, version = state["assessment_id"], state["version"]
    fw = get_policy_framework()
    with session_scope() as s:
        a = s.get(Assessment, aid)
        assert a is not None
        project = s.get(Project, a.project_id)
        assert project is not None
        existing = s.exec(select(AssessmentVersion).where(AssessmentVersion.assessment_id == aid,
                                                          AssessmentVersion.version == version)).first()
        if existing is not None:
            return a.assessment_status
        risk, findings, report = state["risk"], state["findings"], state.get("report", {})
        v = AssessmentVersion(
            assessment_id=aid, version=version, trigger=state.get("trigger") or "initial",
            policy_version=fw.policy_version, overall_risk_score=risk["score"], overall_risk_level=risk["level"],
            risk_dimensions={**risk["dimensions"], "band": risk["band"], "method": risk["method"],
                             "factors": (state.get("risk_proposal") or {}).get("risk_factors", [])},
            escalations=risk["escalations"], completeness=state.get("completeness", 0.0),
            profile=state["profile"], plan=state.get("plan", {}),
            report={**report, "gap_notes": state.get("gap_notes", "")},
            contradictions=state.get("contradictions", []),
            started_at=datetime.fromisoformat(state["started_at"]) if state.get("started_at") else utcnow())
        s.add(v)
        s.flush()
        finding_ids: dict[str, int] = {}
        for code in fw.codes:
            f = findings.get(code)
            if f is None:
                continue
            row = AssessmentFinding(
                version_id=v.id, policy_code=code, policy_version=f["policy_version"], category=f["category"],
                agent_name=f["agent_name"], proposed_status=f["proposed_status"],
                compliance_status=f["compliance_status"], rule_applied=f["rule_applied"][:64],
                finding_description=f["finding_description"] or "-", gaps=f["gaps"],
                risk_severity=f["risk_severity"], confidence=f["confidence"], coverage=f["coverage"],
                recommendation=f.get("recommendation"), citations=f.get("citations", []),
                review_required=f.get("review_required", False))
            s.add(row)
            s.flush()
            finding_ids[code] = row.id  # type: ignore[assignment]
            for e in f.get("evidence", []):
                ref = e.get("source_ref") or "unknown"
                kind = ref.split(":", 1)[0]
                s.add(AssessmentEvidence(
                    finding_id=row.id, evidence_type=e.get("kind", "supporting"), evidence_key=e.get("evidence_key"),
                    evidence_description=(e.get("quote") or "")[:2000], source_type=_SOURCE_TYPE.get(kind, "field"),
                    source_reference=ref[:128],
                    source_document_id=int(ref.split(":")[1]) if kind == "doc" and ref.split(":")[1].isdigit()
                    else None,
                    evidence_status=e.get("status", "verified")))
        # Remediation: the report agent's plan, plus a P1 for every non-compliant control it missed.
        covered: set[str] = set()
        for item in report.get("remediation", []):
            code = item.get("policy_code")
            covered.add(code or "")
            s.add(RemediationAction(assessment_id=aid, version=version, finding_id=finding_ids.get(code or ""),
                                    policy_code=code, action_description=item["action"][:1000],
                                    priority=item["priority"], source="ai"))
        for code, f in findings.items():
            if f["compliance_status"] == "NON_COMPLIANT" and code not in covered:
                s.add(RemediationAction(assessment_id=aid, version=version, finding_id=finding_ids.get(code),
                                        policy_code=code, priority="P1", source="ai",
                                        action_description=f.get("recommendation") or
                                        f"Resolve the non-compliance with {code} before deployment."))
        questions = state.get("questions", [])
        if questions:
            a.clarification_rounds += 1
            for q in questions:
                s.add(ClarificationRequest(assessment_id=aid, asked_in_version=version, round=a.clarification_rounds,
                                           policy_codes=q["policy_codes"], evidence_key=q.get("evidence_key"),
                                           question=q["question"], options=q.get("options", []),
                                           rationale=q.get("rationale"), requested_from=project.submitted_by))
            status = "NEEDS_INFO"
            notify(s, project.submitted_by, "clarification_requested",
                   f"{project.ref} {project.project_name}: {len(questions)} question(s) need your answer.", a.ref)
        else:
            status = "SECURITY_REVIEW"
            notify(s, _reviewer(s, project.id, "security_analyst"), "review_ready",  # type: ignore[arg-type]
                   f"{project.ref} {project.project_name}: assessment v{version} is ready for security review.", a.ref)
            notify(s, project.submitted_by, "assessment_ready",
                   f"{project.ref}: assessment v{version} is complete and with the security analyst.", a.ref)
        old = a.assessment_status
        a.current_version = version
        a.assessment_status = status
        a.error_message = None
        a.updated_at = utcnow()
        a.progress = {"stage": "awaiting_owner" if status == "NEEDS_INFO" else "awaiting_security_review",
                      "at": utcnow().isoformat(), "version": version}
        project.project_status = status
        project.updated_at = utcnow()
        ref, dept, n_findings = a.ref, project.department_code, len(finding_ids)
    record_event(AuditAction.ASSESSMENT_VERSION_CREATED, resource_type="assessment", resource_id=ref,
                 department_code=dept, details={"version": version, "trigger": state.get("trigger"),
                                                "risk": risk["level"], "score": risk["score"],
                                                "findings": n_findings, "questions": len(questions)})
    record_event(AuditAction.ASSESSMENT_STATUS_CHANGED, resource_type="assessment", resource_id=ref,
                 department_code=dept, details={"from": old, "to": status})
    if questions:
        record_event(AuditAction.CLARIFICATION_REQUESTED, resource_type="assessment", resource_id=ref,
                     department_code=dept, details={"count": len(questions), "by": "evidence_gap_agent"})
    return status
