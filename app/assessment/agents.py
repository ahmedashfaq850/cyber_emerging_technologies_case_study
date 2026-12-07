"""The LLM agents of the assessment team, each wrapped in deterministic checks.

Every function: build the agent's input (untrusted content fenced), call
``run_agent`` (catalogue, prompt, egress, retries/fallback, output guard, audit),
then verify/normalise the output in code before it enters the graph state.
"""

from __future__ import annotations

from typing import Any

from sqlmodel import Session

from app.assessment import stubs
from app.assessment.llm import RunContext, dumps, fence, run_agent
from app.assessment.schemas import GapAnalysis, ProjectProfile, ReportDraft, RiskProposal, SpecialistOutput
from app.assessment.verifier import find_quote, verify_assessment
from app.knowledge.search import search_policy
from app.shared.catalogue import get_agent_entry
from app.shared.policy import PolicyFramework

MAX_SOURCE_CHARS = 45_000
MAX_QUESTIONS = 6


def render_sources(sources: dict[str, str]) -> str:
    parts, total = [], 0
    for ref, text in sources.items():
        chunk = f"### source: {ref}\n{text}\n"
        if total + len(chunk) > MAX_SOURCE_CHARS:
            parts.append(f"### source: {ref}\n[truncated: source budget exhausted]\n")
            continue
        parts.append(chunk)
        total += len(chunk)
    return fence("submission", "\n".join(parts))


# --- Use-case understanding ------------------------------------------------------------
def understand(ctx: RunContext, sources: dict[str, str], name: str) -> dict[str, Any]:
    stats: dict[str, Any] = {}

    def validate(p: ProjectProfile) -> dict[str, Any]:
        kept = []
        for f in p.facts:
            ref = find_quote(f.quote, sources, f.source_ref)
            if ref:
                kept.append(f.model_copy(update={"source_ref": ref}))
        stats.update(facts_total=len(p.facts), facts_verified=len(kept))
        p.facts = kept
        return dict(stats)

    r = run_agent("use_case_understanding", ProjectProfile, ctx=ctx, variables={},
                  user=f"Application name: {name}\n\n{render_sources(sources)}\n\nReturn the project profile.",
                  stub=lambda: stubs.understanding(sources, name), validate=validate)
    return r.output


def apply_form_facts(profile: dict[str, Any], project: dict[str, Any], form: dict[str, Any] | None) -> dict[str, Any]:
    """Structured form answers are explicit owner declarations: they override extraction."""
    p = dict(profile)
    overrides: list[str] = []

    def setv(k: str, v: Any) -> None:
        if v is not None and p.get(k) != v:
            p[k] = v
            overrides.append(k)

    if form:
        if form.get("pii_usage") is not None:
            setv("processes_pii", "yes" if form["pii_usage"] else "no")
        if form.get("external_processing") is not None:
            setv("external_llm_provider", "yes" if form["external_processing"] else "no")
        if form.get("autonomous_actions"):
            setv("ai_autonomy", "autonomous")
        elif form.get("ai_autonomy"):
            setv("ai_autonomy", form["ai_autonomy"])
        if form.get("external_integrations"):
            merged = list(dict.fromkeys([*p.get("external_integrations", []), *form["external_integrations"]]))
            setv("external_integrations", merged)
        if form.get("user_count"):
            setv("user_count", form["user_count"])
        if form.get("confidential_data_usage") and p.get("data_classification") in ("unknown", "public", "internal"):
            setv("data_classification", "confidential")
    if project.get("data_classification"):
        setv("data_classification", project["data_classification"])
    p["form_overrides"] = overrides
    return p


# --- Specialists -------------------------------------------------------------------------
def _policy_context(framework: PolicyFramework, controls: list[str], chunks: list[Any]) -> str:
    lines = []
    for code in controls:
        c = framework.get(code)
        lines.append(f"## {c.code} {c.name} (severity {c.severity})\nRequirement: {c.requirement}\nCriteria:")
        lines += [f"- {x}" for x in c.evaluation_criteria]
        lines.append("Required evidence (key: label):")
        lines += [f"- {e.key}: {e.label}{' [mandatory]' if e.mandatory else ''}" for e in c.required_evidence]
    lines.append("\n## Retrieved policy chunks (cite by id)")
    lines += [f"[{ch.chunk_id}] {ch.text}" for ch in chunks]
    return "<policy_context>\n" + "\n".join(lines) + "\n</policy_context>"


def specialist(session: Session, ctx: RunContext, framework: PolicyFramework, task: dict[str, Any],
               sources: dict[str, str], profile: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    agent_id, controls = task["agent_id"], task["controls"]
    entry = get_agent_entry(agent_id)
    query = " ".join([*task.get("focus", []), profile.get("purpose") or "", " ".join(profile.get("data_types", []))])
    chunks = search_policy(session, controls, query)
    retrieved = [c.chunk_id for c in chunks]
    ctx.retrieved_chunks = retrieved
    verified: dict[str, dict[str, Any]] = {}

    def validate(o: SpecialistOutput) -> dict[str, Any]:
        rejected_q = rejected_c = dropped = 0
        for a in o.assessments:
            if a.policy_code not in controls or a.policy_code in verified:
                dropped += 1
                continue
            v = verify_assessment(a.model_dump(mode="json"), sources, set(retrieved))
            rejected_q += v["rejected_quotes"]
            rejected_c += len(v["rejected_citations"])
            verified[a.policy_code] = v
        return {"assessments": len(o.assessments), "rejected_quotes": rejected_q,
                "rejected_citations": rejected_c, "dropped_out_of_scope": dropped,
                "missing_controls": [c for c in controls if c not in verified]}

    profile_view = {k: v for k, v in profile.items() if k != "facts"}
    run_agent(agent_id, SpecialistOutput, ctx=ctx,
              variables={"agent_name": entry.name if entry else agent_id, "controls": ", ".join(controls),
                         "focus": "\n".join(f"- {f}" for f in task.get("focus", [])) or "- none"},
              user=(f"{_policy_context(framework, controls, chunks)}\n\n<project_profile>\n{dumps(profile_view)}\n"
                    f"</project_profile>\n\n{render_sources(sources)}\n\nAssess each assigned control."),
              stub=lambda: stubs.specialist(controls, framework, sources, retrieved), validate=validate)
    return verified, retrieved


# --- Evidence & gap analysis --------------------------------------------------------------
def evidence_gap(ctx: RunContext, framework: PolicyFramework, prelim: dict[str, dict[str, Any]],
                 sources: dict[str, str], asked: set[str], max_q: int) -> dict[str, Any]:
    view = {code: {"status": f["compliance_status"], "gaps": f["gaps"],
                   "evidence": [e["quote"] for e in f["evidence"] if e.get("status") == "verified"]}
            for code, f in prelim.items() if f["compliance_status"] != "NOT_APPLICABLE"}
    bank = [{"policy_code": c.code, "severity": c.severity, "evidence_key": e.key, "question": e.question}
            for c in framework.controls for e in c.required_evidence if e.question and e.key not in asked]
    r = run_agent("evidence_gap_agent", GapAnalysis, ctx=ctx,
                  variables={"max_questions": str(max_q), "already_asked": ", ".join(sorted(asked)) or "none"},
                  user=(f"<preliminary_findings>\n{dumps(view)}\n</preliminary_findings>\n\n<question_bank>\n"
                        f"{dumps(bank)}\n</question_bank>\n\n{render_sources(sources)}"),
                  stub=lambda: stubs.evidence_gap(prelim, framework, max_q))
    out = r.output
    contradictions = []
    for c in out.get("contradictions", []):
        if c.get("policy_code") in prelim and sum(1 for q in c.get("quotes", []) if find_quote(q, sources)) >= 2:
            contradictions.append(c)  # both sides must be real quotes
    return {"contradictions": contradictions,
            "questions": finalize_questions(out.get("questions", []), framework, prelim, asked, max_q),
            "notes": out.get("notes", "")}


def finalize_questions(raw: list[dict[str, Any]], framework: PolicyFramework, prelim: dict[str, dict[str, Any]],
                       asked: set[str], max_q: int) -> list[dict[str, Any]]:
    """Code decides which questions are asked: bank questions use the bank text and
    options (so answers map deterministically to evidence); only real gaps are asked;
    remaining slots are filled with bank questions for mandatory gaps by severity."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set(asked)

    def bank_q(code: str, key: str, rationale: str) -> None:
        item = framework.get(code).evidence(key)
        if not item or not item.question or key in seen or key not in prelim.get(code, {}).get("gaps", []):
            return
        seen.add(key)
        out.append({"policy_codes": [code], "evidence_key": key, "question": item.question,
                    "options": [o.model_dump() for o in item.options], "rationale": rationale})

    for q in raw:
        codes = [c for c in q.get("policy_codes", []) if c in prelim]
        if not codes or len(out) >= max_q:
            continue
        if q.get("evidence_key"):
            for c in codes:
                bank_q(c, q["evidence_key"], q.get("rationale", ""))
        elif len(q.get("question", "")) >= 15 and q["question"] not in seen:
            seen.add(q["question"])
            out.append({"policy_codes": codes, "evidence_key": None, "question": q["question"][:500],
                        "options": [], "rationale": q.get("rationale", "")})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    for code in sorted(prelim, key=lambda c: order[framework.get(c).severity]):
        for key in framework.get(code).mandatory_keys:
            if len(out) >= max_q:
                return out
            bank_q(code, key, "Mandatory evidence is missing (added by the gap rules).")
    return out[:max_q]


# --- Risk and report ---------------------------------------------------------------------------
def _findings_view(findings: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"code": c, "status": f["compliance_status"], "severity": f["risk_severity"], "gaps": f["gaps"],
             "summary": f["finding_description"][:400], "recommendation": f.get("recommendation")}
            for c, f in sorted(findings.items())]


def risk(ctx: RunContext, profile: dict[str, Any], findings: dict[str, dict[str, Any]]) -> dict[str, Any]:
    view = {k: v for k, v in profile.items() if k != "facts"}
    r = run_agent("risk_agent", RiskProposal, ctx=ctx, variables={},
                  user=f"{fence('profile', dumps(view))}\n\n<findings>\n{dumps(_findings_view(findings))}\n</findings>",
                  stub=lambda: stubs.risk(profile))
    return r.output


def report(ctx: RunContext, profile: dict[str, Any], findings: dict[str, dict[str, Any]],
           risk_result: dict[str, Any], codes: set[str]) -> dict[str, Any]:
    view = {k: v for k, v in profile.items() if k != "facts"}
    fixed = {"risk_score": risk_result["score"], "risk_level": risk_result["level"],
             "escalations": [e["id"] + ": " + e["text"] for e in risk_result["escalations"]]}

    def validate(d: ReportDraft) -> dict[str, Any]:
        bad = [i for i in d.remediation if i.policy_code and i.policy_code not in codes]
        d.remediation = [i for i in d.remediation if i not in bad]
        return {"remediation_items": len(d.remediation), "dropped_unknown_codes": len(bad)}

    r = run_agent("report_agent", ReportDraft, ctx=ctx, variables={},
                  user=(f"{fence('profile', dumps(view))}\n\n<fixed_results>\n{dumps(fixed)}\n</fixed_results>\n\n"
                        f"<findings>\n{dumps(_findings_view(findings))}\n</findings>"),
                  stub=lambda: stubs.report(profile, findings, risk_result), validate=validate)
    return r.output
