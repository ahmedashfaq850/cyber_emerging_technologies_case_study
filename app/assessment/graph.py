"""The assessment workflow as a LangGraph state machine (design-lock section 5).

prepare -> understand -> orchestrate -> [specialists in parallel via Send]
  -> evidence_gap -> policy_engine -> risk_agent -> risk_engine -> report -> persist
persist -> owner_input (interrupt)      when questions are open (NEEDS_INFO)
        -> security_review (interrupt)  otherwise
security_review -> governance_decision (interrupt) | owner_input | prepare (rerun)
governance_decision -> finalize | owner_input | security_review

Graph state holds plain JSON-able dicts only, so the checkpointer (Redis / SQLite)
can persist it and a failed run can resume from the last completed node.
Every human step is an ``interrupt``; the API validates the human action and
writes it to the database before it resumes the graph with ``Command(resume=...)``.
"""

from __future__ import annotations

import operator
from datetime import datetime
from functools import lru_cache
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send, interrupt

from app.assessment import agents, policy_engine, risk_engine
from app.assessment.llm import RunContext, record_rules_execution
from app.assessment.persistence import audit_quarantines, load_context, persist_version, set_progress
from app.assessment.routing import plan_agents
from app.shared.catalogue import get_catalogue
from app.shared.config import get_settings
from app.shared.db.engine import session_scope
from app.shared.db.models.base import utcnow
from app.shared.orchestrator import get_checkpointer
from app.shared.policy import get_policy_framework


def merge_dicts(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    """Reducer for parallel specialist results. ``{"__reset__": True}`` starts a fresh pass."""
    if b and b.get("__reset__"):
        return {k: v for k, v in b.items() if k != "__reset__"}
    return {**(a or {}), **(b or {})}


class AssessmentState(TypedDict, total=False):
    assessment_id: int
    project_id: int
    trigger: str
    version: int
    started_at: str
    rounds: int
    classification: str | None
    sources: dict[str, str]
    source_digest: str
    answers: list[dict[str, Any]]
    affected_codes: list[str]
    asked_keys: list[str]
    profile: dict[str, Any]
    plan: dict[str, Any]
    run_tasks: list[dict[str, Any]]
    assessments: Annotated[dict[str, Any], merge_dicts]
    retrieved: Annotated[dict[str, Any], merge_dicts]
    contradictions: list[dict[str, Any]]
    questions: list[dict[str, Any]]
    gap_notes: str
    findings: dict[str, Any]
    risk_proposal: dict[str, Any]
    risk: dict[str, Any]
    completeness: float
    report: dict[str, Any]
    status: str
    next: str
    errors: Annotated[list[str], operator.add]


def _ctx(state: AssessmentState) -> RunContext:
    return RunContext(assessment_id=state["assessment_id"], version=state["version"],
                      classification=state.get("classification"), input_reference=state.get("source_digest"))


# --- nodes -------------------------------------------------------------------------------
def prepare(state: AssessmentState) -> dict[str, Any]:
    with session_scope() as s:
        c = load_context(s, state["assessment_id"])
    audit_quarantines(c.pop("quarantine_events", []))
    trigger = state.get("trigger") or "initial"
    set_progress(state["assessment_id"], "prepare", version=c["version"], trigger=trigger)
    full = trigger != "clarification"
    return {"trigger": trigger, "version": c["version"], "started_at": utcnow().isoformat(), "rounds": c["rounds"],
            "classification": c["classification"], "sources": c["sources"], "source_digest": c["digest"],
            "answers": c["answers"], "affected_codes": [] if full else c["affected_codes"],
            "asked_keys": c["asked_keys"], "project_id": c["project_id"],
            **({"assessments": {"__reset__": True}, "retrieved": {"__reset__": True}} if full else {})}


def understand(state: AssessmentState) -> dict[str, Any]:
    set_progress(state["assessment_id"], "understanding")
    with session_scope() as s:
        c = load_context(s, state["assessment_id"], sources=False)
    profile = agents.understand(_ctx(state), state["sources"], c["project"]["project_name"])
    return {"profile": agents.apply_form_facts(profile, c["project"], c["form"])}


def orchestrate(state: AssessmentState) -> dict[str, Any]:
    plan = plan_agents(state["profile"]).model_dump()
    tasks = plan["tasks"]
    affected = set(state.get("affected_codes") or [])
    if affected:  # clarification pass: re-run only specialists that own an answered control
        tasks = [t for t in tasks if affected & set(t["controls"])]
        plan["rules_fired"].append("R-09 clarification pass: only specialists owning answered controls re-run")
    record_rules_execution("orchestrator", _ctx(state), plan)
    set_progress(state["assessment_id"], "specialists", agents=[t["agent_id"] for t in tasks])
    return {"plan": plan, "run_tasks": tasks}


def fan_out(state: AssessmentState) -> list[Send] | str:
    if not state["run_tasks"]:
        return "evidence_gap"
    keep = ("assessment_id", "version", "classification", "source_digest", "sources", "profile")
    return [Send("specialist", {**{k: state[k] for k in keep if k in state}, "task": t})
            for t in state["run_tasks"]]


def specialist(payload: dict[str, Any]) -> dict[str, Any]:
    task = payload["task"]
    with session_scope() as s:
        verified, retrieved = agents.specialist(s, _ctx(payload), get_policy_framework(), task,  # type: ignore[arg-type]
                                                payload["sources"], payload["profile"])
    return {"assessments": verified, "retrieved": {task["agent_id"]: retrieved}}


def _owners() -> dict[str, str]:
    return get_catalogue().control_owner()


def evidence_gap(state: AssessmentState) -> dict[str, Any]:
    set_progress(state["assessment_id"], "evidence_gap")
    fw = get_policy_framework()
    prelim = policy_engine.evaluate_all(fw, state.get("assessments", {}), _owners(), state["profile"],
                                        state.get("answers", []), [])
    max_q = agents.MAX_QUESTIONS if state.get("rounds", 0) < get_settings().max_clarification_rounds else 0
    out = agents.evidence_gap(_ctx(state), fw, prelim, state["sources"], set(state.get("asked_keys", [])), max_q)
    return {"contradictions": out["contradictions"], "questions": out["questions"] if max_q else [],
            "gap_notes": out["notes"]}


def run_policy_engine(state: AssessmentState) -> dict[str, Any]:
    findings = policy_engine.evaluate_all(get_policy_framework(), state.get("assessments", {}), _owners(),
                                          state["profile"], state.get("answers", []), state.get("contradictions", []))
    summary = {c: {"status": f["compliance_status"], "rule": f["rule_applied"]} for c, f in findings.items()}
    record_rules_execution("policy_engine", _ctx(state), summary)
    return {"findings": findings}


def risk_agent(state: AssessmentState) -> dict[str, Any]:
    set_progress(state["assessment_id"], "risk")
    return {"risk_proposal": agents.risk(_ctx(state), state["profile"], state["findings"])}


def run_risk_engine(state: AssessmentState) -> dict[str, Any]:
    fw = get_policy_framework()
    risk = risk_engine.compute(state["risk_proposal"], state["profile"], state["findings"])
    findings = dict(state["findings"])
    findings["AI-008"] = risk_engine.ai008_finding(fw.get("AI-008"), fw.policy_version, risk)
    record_rules_execution("risk_engine", _ctx(state), {"score": risk["score"], "level": risk["level"],
                                                        "escalations": [e["id"] for e in risk["escalations"]]})
    return {"risk": risk, "findings": findings, "completeness": policy_engine.completeness(findings)}


def report(state: AssessmentState) -> dict[str, Any]:
    set_progress(state["assessment_id"], "report")
    return {"report": agents.report(_ctx(state), state["profile"], state["findings"], state["risk"],
                                    set(get_policy_framework().codes))}


def persist(state: AssessmentState) -> dict[str, Any]:
    status = persist_version(state)
    return {"status": status, "trigger": "clarification"}


def owner_input(state: AssessmentState) -> dict[str, Any]:
    decision = interrupt({"stage": "owner_input", "assessment_id": state["assessment_id"]})
    return {"next": decision.get("action", "skip"), "trigger": decision.get("trigger", "clarification")}


def security_review(state: AssessmentState) -> dict[str, Any]:
    decision = interrupt({"stage": "security_review", "assessment_id": state["assessment_id"]})
    return {"next": decision.get("action", "complete"), "trigger": decision.get("trigger", "analyst_request")}


def governance_decision(state: AssessmentState) -> dict[str, Any]:
    decision = interrupt({"stage": "governance_decision", "assessment_id": state["assessment_id"]})
    return {"next": decision.get("action", "further_review"), "trigger": decision.get("trigger", "approver_request")}


def finalize(state: AssessmentState) -> dict[str, Any]:
    set_progress(state["assessment_id"], "closed", decision=state.get("next"))
    return {}


# --- routing -------------------------------------------------------------------------------
def after_persist(state: AssessmentState) -> str:
    return "owner_input" if state["status"] == "NEEDS_INFO" else "security_review"


def after_owner(state: AssessmentState) -> str:
    return "prepare" if state["next"] == "answered" else "security_review"


def after_security(state: AssessmentState) -> str:
    return {"complete": "governance_decision", "request_info": "owner_input", "rerun": "prepare"}[state["next"]]


def after_governance(state: AssessmentState) -> str:
    return {"request_info": "owner_input", "further_review": "security_review"}.get(state["next"], "finalize")


def build_graph():
    g = StateGraph(AssessmentState)
    for name, fn in (("prepare", prepare), ("understand", understand), ("orchestrate", orchestrate),
                     ("specialist", specialist), ("evidence_gap", evidence_gap), ("policy_engine", run_policy_engine),
                     ("risk_agent", risk_agent), ("risk_engine", run_risk_engine), ("report", report),
                     ("persist", persist), ("owner_input", owner_input), ("security_review", security_review),
                     ("governance_decision", governance_decision), ("finalize", finalize)):
        g.add_node(name, fn)
    g.add_edge(START, "prepare")
    g.add_edge("prepare", "understand")
    g.add_edge("understand", "orchestrate")
    g.add_conditional_edges("orchestrate", fan_out, ["specialist", "evidence_gap"])
    g.add_edge("specialist", "evidence_gap")
    g.add_edge("evidence_gap", "policy_engine")
    g.add_edge("policy_engine", "risk_agent")
    g.add_edge("risk_agent", "risk_engine")
    g.add_edge("risk_engine", "report")
    g.add_edge("report", "persist")
    g.add_conditional_edges("persist", after_persist, ["owner_input", "security_review"])
    g.add_conditional_edges("owner_input", after_owner, ["prepare", "security_review"])
    g.add_conditional_edges("security_review", after_security, ["governance_decision", "owner_input", "prepare"])
    g.add_conditional_edges("governance_decision", after_governance,
                            ["finalize", "owner_input", "security_review"])
    g.add_edge("finalize", END)
    return g


@lru_cache
def get_graph():
    return build_graph().compile(checkpointer=get_checkpointer())


def parse_dt(value: str | None) -> datetime:
    return datetime.fromisoformat(value) if value else utcnow()
