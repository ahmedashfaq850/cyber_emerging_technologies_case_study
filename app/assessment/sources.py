"""Build the sanitised source corpus the agents read and quote from.

Every piece of submitted information becomes a source with a stable id:
  field:<name>     free-text fields of the submission form
  form:<name>      structured answers of the form, rendered as sentences
  doc:<id>         an uploaded document (already sanitised at upload)
  answer:<id>      an owner's (or reviewer's) answer to a clarification question
The verifier checks every evidence quote against exactly these texts, so an agent
cannot cite something the submission does not say.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from sqlmodel import Session, col, select

from app.shared.db.models import ClarificationRequest, Project, ProjectDataProfile, ProjectDocument
from app.shared.guardrails.sanitize import sanitize

TEXT_FIELDS = ("project_name", "description", "business_purpose", "intended_users", "business_owner_name",
               "business_owner_title", "deployment_environment", "llm_provider", "model_name",
               "data_classification", "architecture_details")
_AUTONOMY = {"informational": "informational only", "drafts_human_acts": "drafts or recommendations a human acts on",
             "primary_input": "primary input to decisions", "autonomous": "acts autonomously"}


@dataclass
class SourceBundle:
    sources: dict[str, str]
    notices: list[dict[str, Any]] = field(default_factory=list)  # guardrail quarantines per source
    pii_counts: dict[str, int] = field(default_factory=dict)

    @property
    def digest(self) -> str:
        h = hashlib.sha256()
        for k in sorted(self.sources):
            h.update(k.encode() + b"\0" + self.sources[k].encode() + b"\0")
        return h.hexdigest()


def _yn(v: bool | None) -> str | None:
    return None if v is None else ("Yes" if v else "No")


def _form_sentences(p: ProjectDataProfile | None) -> dict[str, str]:
    if p is None:
        return {}
    out: dict[str, str] = {}
    if p.data_types:
        out["data_types"] = "Data types processed: " + ", ".join(p.data_types) + "."
    for name, label in (("pii_usage", "Processes personal data (PII)"),
                        ("confidential_data_usage", "Processes confidential information"),
                        ("external_processing", "Data is sent to an external AI provider or service"),
                        ("autonomous_actions", "The AI performs autonomous actions")):
        v = _yn(getattr(p, name))
        if v:
            out[name] = f"{label}: {v}."
    if p.human_oversight:
        out["human_oversight"] = f"Human oversight: {p.human_oversight}"
    if p.ai_autonomy:
        out["ai_autonomy"] = f"AI autonomy: {_AUTONOMY.get(p.ai_autonomy, p.ai_autonomy)}."
    if p.business_decision_impact:
        out["business_decision_impact"] = f"Business decision impact: {p.business_decision_impact}"
    if p.external_integrations:
        out["external_integrations"] = "External integrations: " + ", ".join(p.external_integrations) + "."
    if p.user_count:
        out["user_count"] = f"Number of users: {p.user_count}."
    return out


def build_sources(session: Session, project: Project, assessment_id: int | None) -> SourceBundle:
    bundle = SourceBundle(sources={})

    def add(ref: str, text: str, *, already_clean: bool = False) -> None:
        if not text or not text.strip():
            return
        if already_clean:
            bundle.sources[ref] = text
            return
        clean = sanitize(text)
        bundle.sources[ref] = clean.text
        if clean.quarantined:
            bundle.notices.append({"source": ref, "quarantined": clean.quarantined})
        for k, n in clean.pii_counts.items():
            bundle.pii_counts[k] = bundle.pii_counts.get(k, 0) + n

    for name in TEXT_FIELDS:
        value = getattr(project, name)
        if value:
            add(f"field:{name}", str(value))
    for name, sentence in _form_sentences(session.get(ProjectDataProfile, project.id)).items():
        add(f"form:{name}", sentence)
    docs = session.exec(select(ProjectDocument).where(ProjectDocument.project_id == project.id)
                        .order_by(col(ProjectDocument.id))).all()
    for d in docs:
        add(f"doc:{d.id}", f"[{d.document_name}]\n{d.extracted_text or ''}", already_clean=True)
        if d.scan_status == "flagged":
            bundle.notices.append({"source": f"doc:{d.id}", "quarantined": [f for f in d.scan_findings if "rule" in f]})
    if assessment_id is not None:
        answered = session.exec(select(ClarificationRequest).where(
            ClarificationRequest.assessment_id == assessment_id,
            ClarificationRequest.response_status == "answered").order_by(col(ClarificationRequest.id))).all()
        for q in answered:
            add(f"answer:{q.id}", f"Question: {q.question}\nAnswer: {q.response}")
    return bundle
