"""Assessment report export (PRD section 16): JSON, Markdown and PDF.

The report is assembled from stored, immutable data only - the version, its
findings and evidence, human reviews and the decision - so an exported report
can always be reproduced and traced back to the audit trail.
"""

from __future__ import annotations

from typing import Any

from sqlmodel import Session

from app.assessment import views
from app.shared.db.models import Assessment, AssessmentVersion, Project
from app.shared.db.models.base import utcnow

DISCLAIMER = ("AI-assisted assessment. Statuses are set by deterministic rules from verified evidence; the "
              "governance approver's decision is the authoritative outcome.")


def build(session: Session, a: Assessment, v: AssessmentVersion) -> dict[str, Any]:
    project = session.get(Project, a.project_id)
    assert project is not None
    detail = views.version_detail(session, a, v)
    return {"report_generated_at": utcnow().isoformat(), "disclaimer": DISCLAIMER,
            "assessment": {"ref": a.ref, "status": a.assessment_status, "final_decision": a.final_decision,
                           "version": v.version},
            "project": views.project_header(session, project), **detail,
            "reviews": [r for r in views.reviews(session, a) if r["version"] <= v.version],
            "clarifications": [q for q in views.clarifications(session, a, show_effects=False)
                               if q["asked_in_version"] <= v.version]}


def to_markdown(r: dict[str, Any]) -> str:
    p, rep = r["project"], r.get("report") or {}
    lines = [f"# AI Security & Compliance Assessment - {p['name']}", "",
             f"*{r['disclaimer']}*", "",
             "| | |", "|---|---|",
             f"| Project | {p['ref']} ({p['department']}) |", f"| Assessment | {r['assessment']['ref']} "
             f"v{r['version']} |", f"| Status | {r['assessment']['status']} |",
             f"| Final decision | {r['assessment']['final_decision'] or '-'} |",
             f"| Policy version | {r['policy_version']} |",
             f"| Overall risk | **{r['risk_level']}** ({r['risk_score']}/100) |",
             f"| Completeness | {round(r['completeness'] * 100)}% |", "",
             "## Executive summary", "", rep.get("executive_summary", "-"), ""]
    if r["escalations"]:
        lines += ["## Escalations", ""] + [f"- **{e['id']}** {e['text']}" for e in r["escalations"]] + [""]
    dims = r["risk_dimensions"]
    lines += ["## Risk dimensions", "", "| Dimension | Level | Agent reason | Floor applied |", "|---|---|---|---|"]
    for k in ("D", "B", "A", "E"):
        if k in dims:
            d = dims[k]
            lines.append(f"| {d['name']} | {d['level']} | {d['agent_reason']} | {d['floor_reason'] or '-'} |")
    lines += ["", "## Control findings", "", "| Control | Status | Severity | Confidence | Gaps |",
              "|---|---|---|---|---|"]
    for f in r["findings"]:
        status = f["effective_status"] + (" (override)" if f["overridden"] else "")
        lines.append(f"| {f['policy_code']} | {status} | {f['severity']} | {f['confidence']} | "
                     f"{', '.join(f['gaps']) or '-'} |")
    lines.append("")
    for f in r["findings"]:
        lines += [f"### {f['policy_code']} - {f['effective_status']}", "", f["description"], ""]
        for e in [e for e in f["evidence"] if e["status"] == "verified"]:
            lines.append(f"> \"{e['quote']}\" - `{e['source']}` ({e['type']})")
        if f["recommendation"]:
            lines += ["", f"**Recommendation:** {f['recommendation']}"]
        lines.append("")
    if r["remediation"]:
        lines += ["## Remediation plan", ""] + [f"- **{x['priority']}** {x['policy_code'] or ''} {x['action']} "
                                                 f"*({x['source']})*" for x in r["remediation"]] + [""]
    for title, key in (("Deployment prerequisites", "deployment_prerequisites"), ("Assumptions", "assumptions")):
        if rep.get(key):
            lines += [f"## {title}", ""] + [f"- {x}" for x in rep[key]] + [""]
    if r["reviews"]:
        lines += ["## Human review and decision", ""]
        for rv in r["reviews"]:
            cond = f" Conditions: {'; '.join(rv['conditions'])}." if rv["conditions"] else ""
            lines.append(f"- {rv['at'][:16]} **{rv['reviewer']}** ({rv['role']}) {rv['type']}"
                         f"{' - ' + rv['decision'] if rv['decision'] else ''}: {rv['comments'] or ''}{cond}")
    return "\n".join(lines) + "\n"


def to_pdf(r: dict[str, Any]) -> bytes:
    from fpdf import FPDF

    def t(s: Any) -> str:  # core fonts are latin-1
        return str(s or "").encode("latin-1", "replace").decode("latin-1")

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    w = pdf.epw
    p, rep = r["project"], r.get("report") or {}
    pdf.set_font("Helvetica", "B", 15)
    pdf.multi_cell(w, 8, t(f"AI Security & Compliance Assessment - {p['name']}"))
    pdf.set_font("Helvetica", "I", 8)
    pdf.multi_cell(w, 4, t(r["disclaimer"]))
    pdf.ln(2)
    pdf.set_font("Helvetica", "", 10)
    for k, val in (("Project", f"{p['ref']} ({p['department']})"),
                   ("Assessment", f"{r['assessment']['ref']} v{r['version']} - {r['assessment']['status']}"),
                   ("Final decision", r["assessment"]["final_decision"] or "-"),
                   ("Policy version", r["policy_version"]),
                   ("Overall risk", f"{r['risk_level']} ({r['risk_score']}/100)"),
                   ("Completeness", f"{round(r['completeness'] * 100)}%")):
        pdf.cell(40, 6, t(k))
        pdf.cell(0, 6, t(val), new_x="LMARGIN", new_y="NEXT")

    def heading(s: str) -> None:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.multi_cell(w, 7, t(s))
        pdf.set_font("Helvetica", "", 9)

    heading("Executive summary")
    pdf.multi_cell(w, 5, t(rep.get("executive_summary", "-")))
    if r["escalations"]:
        heading("Escalations")
        for e in r["escalations"]:
            pdf.multi_cell(w, 5, t(f"- {e['id']}: {e['text']}"))
    heading("Control findings")
    for f in r["findings"]:
        pdf.set_font("Helvetica", "B", 9)
        pdf.multi_cell(w, 5, t(f"{f['policy_code']}  {f['effective_status']}{' (override)' if f['overridden'] else ''}"
                               f"  |  severity {f['severity']}  |  confidence {f['confidence']}"))
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(w, 5, t(f["description"]))
        for e in [e for e in f["evidence"] if e["status"] == "verified"][:4]:
            pdf.set_font("Helvetica", "I", 8)
            pdf.multi_cell(w, 4, t(f"\"{e['quote'][:300]}\" [{e['source']}]"))
        pdf.set_font("Helvetica", "", 9)
        if f["gaps"]:
            pdf.multi_cell(w, 5, t("Gaps: " + ", ".join(f["gaps"])))
        pdf.ln(1)
    if r["remediation"]:
        heading("Remediation plan")
        for x in r["remediation"]:
            pdf.multi_cell(w, 5, t(f"{x['priority']} {x['policy_code'] or ''}: {x['action']} ({x['source']})"))
    if r["reviews"]:
        heading("Human review and decision")
        for rv in r["reviews"]:
            pdf.multi_cell(w, 5, t(f"{rv['at'][:16]} {rv['reviewer']} ({rv['role']}) {rv['type']} "
                                   f"{rv['decision'] or ''}: {rv['comments'] or ''}"
                                   + (f" Conditions: {'; '.join(rv['conditions'])}" if rv["conditions"] else "")))
    return bytes(pdf.output())
