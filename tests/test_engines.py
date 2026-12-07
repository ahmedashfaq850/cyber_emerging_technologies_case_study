"""Unit tests of the deterministic core: these rules are what make the AI output
safe to rely on, so each rule is pinned by a test."""

from __future__ import annotations

from app.assessment import agents, policy_engine, risk_engine
from app.assessment.routing import plan_agents
from app.assessment.verifier import find_quote, verify_assessment
from app.shared.policy import get_policy_framework

FW = get_policy_framework()
SOURCES = {"field:description": "A human support agent will review the generated response before sending it.",
           "form:human_oversight": "Human oversight: Analysts approve every action."}


def _a(code: str, status: str, evidence: list[dict] | None = None) -> dict:
    return {"policy_code": code, "proposed_status": status, "rationale": "r", "evidence": evidence or [],
            "gaps": [], "citations": []}


def _ev(key: str | None, kind: str = "supporting", status: str = "verified") -> dict:
    return {"quote": "q", "source_ref": "field:description", "evidence_key": key, "kind": kind, "status": status}


# --- verifier --------------------------------------------------------------------------------
def test_fabricated_quote_is_rejected_and_real_quote_verified() -> None:
    raw = _a("AI-003", "COMPLIANT", [
        {"quote": "review the generated response before sending", "source_ref": "doc:9", "kind": "supporting"},
        {"quote": "All outputs are approved by two managers", "source_ref": "field:description",
         "kind": "supporting"}])
    raw["citations"] = ["AI-003@x#requirement", "made-up-chunk"]
    v = verify_assessment(raw, SOURCES, {"AI-003@x#requirement"})
    assert [e["status"] for e in v["evidence"]] == ["verified", "rejected"]
    assert v["evidence"][0]["source_ref"] == "field:description"  # wrong ref corrected
    assert v["citations"] == ["AI-003@x#requirement"] and v["rejected_citations"] == ["made-up-chunk"]


def test_short_quotes_never_verify() -> None:
    assert find_quote("review", SOURCES) is None
    assert find_quote("  A HUMAN support   agent will review  ", SOURCES) == "field:description"


# --- policy engine -----------------------------------------------------------------------------
def test_missing_information_is_unknown_never_compliant() -> None:
    f = policy_engine.evaluate_control(FW.get("AI-005"), "v", _a("AI-005", "COMPLIANT"), "security_agent", {}, [], [])
    assert f["compliance_status"] == "UNKNOWN" and f["rule_applied"].startswith("R-NOEV")
    assert set(f["gaps"]) == set(FW.get("AI-005").mandatory_keys)


def test_compliant_requires_every_mandatory_item() -> None:
    c = FW.get("AI-003")
    partial = policy_engine.evaluate_control(c, "v", _a("AI-003", "COMPLIANT", [_ev("review_workflow")]),
                                             "g", {}, [], [])
    assert partial["compliance_status"] == "PARTIALLY_COMPLIANT" and partial["gaps"] == ["override"]
    full = policy_engine.evaluate_control(
        c, "v", _a("AI-003", "COMPLIANT", [_ev(k) for k in c.mandatory_keys]), "g", {}, [], [])
    assert full["compliance_status"] == "COMPLIANT" and full["confidence"] == "High"


def test_agent_cannot_raise_but_can_lower_status() -> None:
    c = FW.get("AI-003")
    ev = [_ev(k) for k in c.mandatory_keys]
    lowered = policy_engine.evaluate_control(c, "v", _a("AI-003", "PARTIALLY_COMPLIANT", ev), "g", {}, [], [])
    assert lowered["compliance_status"] == "PARTIALLY_COMPLIANT"


def test_non_compliant_needs_verified_violation() -> None:
    c = FW.get("AI-003")
    unsupported = policy_engine.evaluate_control(c, "v", _a("AI-003", "NON_COMPLIANT"), "g", {}, [], [])
    assert unsupported["compliance_status"] == "UNKNOWN"
    rejected = policy_engine.evaluate_control(
        c, "v", _a("AI-003", "NON_COMPLIANT", [_ev(None, "violation", "rejected"), _ev("review_workflow")]),
        "g", {}, [], [])
    assert rejected["compliance_status"] == "PARTIALLY_COMPLIANT" and rejected["rule_applied"].startswith("R-UNSUP")
    real = policy_engine.evaluate_control(c, "v", _a("AI-003", "PARTIALLY_COMPLIANT", [_ev(None, "violation")]),
                                          "g", {}, [], [])
    assert real["compliance_status"] == "NON_COMPLIANT" and real["risk_severity"] == "high"


def test_contradiction_caps_at_partial() -> None:
    c = FW.get("AI-003")
    f = policy_engine.evaluate_control(c, "v", _a("AI-003", "COMPLIANT", [_ev(k) for k in c.mandatory_keys]), "g",
                                       {}, [], [{"policy_code": "AI-003", "quotes": [], "explanation": "x"}])
    assert f["compliance_status"] == "PARTIALLY_COMPLIANT" and "Contradiction" in f["finding_description"]


def test_not_applicable_only_by_rule() -> None:
    c = FW.get("AI-006")
    claimed = policy_engine.evaluate_control(c, "v", _a("AI-006", "NOT_APPLICABLE"), "vendor_agent",
                                             {"external_llm_provider": "unknown"}, [], [])
    assert claimed["compliance_status"] == "UNKNOWN"
    rule = policy_engine.evaluate_control(c, "v", None, "-", {"external_llm_provider": "no",
                                                              "external_integrations": []}, [], [])
    assert rule["compliance_status"] == "NOT_APPLICABLE"
    always = policy_engine.evaluate_control(FW.get("AI-002"), "v", None, "-", {"external_llm_provider": "no"}, [], [])
    assert always["compliance_status"] == "UNKNOWN"


def test_bank_answers_map_deterministically() -> None:
    c = FW.get("AI-003")
    item = c.evidence("override")
    by_effect = {o.effect: o.text for o in item.options}
    base = _a("AI-003", "COMPLIANT", [_ev("review_workflow")])

    def run(effect: str) -> dict:
        ans = [{"id": 1, "policy_codes": ["AI-003"], "evidence_key": "override", "response": by_effect[effect]}]
        return policy_engine.evaluate_control(c, "v", base, "g", {}, ans, [])

    assert run("supports")["compliance_status"] == "COMPLIANT"
    assert run("partial")["compliance_status"] == "PARTIALLY_COMPLIANT"
    assert run("violates")["compliance_status"] == "NON_COMPLIANT"
    assert run("unknown")["compliance_status"] == "PARTIALLY_COMPLIANT"


def test_completeness_ignores_not_applicable() -> None:
    f = {"a": {"compliance_status": "UNKNOWN"}, "b": {"compliance_status": "COMPLIANT"},
         "c": {"compliance_status": "NOT_APPLICABLE"}}
    assert policy_engine.completeness(f) == 0.5


# --- risk engine -----------------------------------------------------------------------------------
LOW = {k: {"level": 1, "reason": "x"} for k in ("data_sensitivity", "business_impact", "ai_autonomy", "exposure")}


def test_floors_override_optimistic_agent() -> None:
    profile = {"processes_pii": "yes", "external_llm_provider": "yes", "ai_autonomy": "drafts_human_acts"}
    r = risk_engine.compute(LOW, profile, {})
    assert (r["dimensions"]["D"]["level"], r["dimensions"]["E"]["level"], r["dimensions"]["A"]["level"]) == (3, 3, 2)
    assert r["dimensions"]["D"]["floor_reason"]
    assert r["score"] == round((3 + 1 + 2 + 3) / 16 * 100, 1)


def test_employment_decisions_escalate_to_high() -> None:
    profile = {"processes_employee_records": "yes", "decisions_about_individuals": "yes",
               "ai_autonomy": "primary_input"}
    r = risk_engine.compute(LOW, profile, {})
    assert r["dimensions"]["B"]["level"] == 4
    assert "ESC-001" in [e["id"] for e in r["escalations"]]
    assert r["level"] in ("High", "Critical")
    ai008 = risk_engine.ai008_finding(FW.get("AI-008"), "v", r)
    assert ai008["compliance_status"] == "UNKNOWN" and ai008["review_required"] is True


def test_escalations_for_external_provider_and_blocking_finding() -> None:
    profile = {"processes_pii": "yes", "external_llm_provider": "yes", "ai_autonomy": "autonomous"}
    findings = {"AI-002": {"compliance_status": "NON_COMPLIANT", "risk_severity": "critical"},
                "AI-006": {"compliance_status": "COMPLIANT", "risk_severity": "info"}}
    ids = [e["id"] for e in risk_engine.compute(LOW, profile, findings)["escalations"]]
    assert ids == ["ESC-002", "ESC-004", "ESC-005"]


def test_low_risk_internal_tool_needs_no_additional_review() -> None:
    profile = {"data_classification": "internal", "external_llm_provider": "no", "ai_autonomy": "informational",
               "exposure": "internal"}
    r = risk_engine.compute(LOW, profile, {})
    assert r["level"] == "Low" and not r["escalations"]
    assert risk_engine.ai008_finding(FW.get("AI-008"), "v", r)["compliance_status"] == "NOT_APPLICABLE"


# --- routing and questions ---------------------------------------------------------------------------
def test_routing_rules_are_explainable() -> None:
    plan = plan_agents({"external_llm_provider": "no", "external_integrations": [], "processes_pii": "yes"})
    assert "vendor_agent" in plan.skipped
    assert any(r.startswith("R-02") for r in plan.rules_fired) and any(r.startswith("R-04") for r in plan.rules_fired)
    plan = plan_agents({"external_llm_provider": "yes", "decisions_about_individuals": "yes"})
    assert "vendor_agent" in [t.agent_id for t in plan.tasks]
    owned = sorted(c for t in plan.tasks for c in t.controls)
    assert owned == sorted(set(FW.codes) - {"AI-008"})  # every control has exactly one owner


def test_questions_only_for_real_gaps_with_bank_options() -> None:
    prelim = {"AI-002": {"gaps": ["masking"]}, "AI-003": {"gaps": []}}
    raw = [{"policy_codes": ["AI-003"], "evidence_key": "override", "question": "x", "rationale": ""},  # not a gap
           {"policy_codes": ["AI-999"], "evidence_key": None, "question": "Unknown control question?"},
           {"policy_codes": ["AI-002"], "evidence_key": "masking", "question": "paraphrased", "rationale": "r"}]
    qs = agents.finalize_questions(raw, FW, prelim, set(), 6)
    assert [q["evidence_key"] for q in qs] == ["masking"]
    assert qs[0]["question"] == FW.get("AI-002").evidence("masking").question
    assert {o["effect"] for o in qs[0]["options"]} >= {"supports", "violates"}
    assert agents.finalize_questions(raw, FW, prelim, {"masking"}, 6) == []  # never asked twice


def test_form_declarations_override_extraction() -> None:
    p = agents.apply_form_facts({"processes_pii": "unknown", "external_llm_provider": "unknown"},
                                {"data_classification": "restricted"},
                                {"pii_usage": True, "external_processing": False, "autonomous_actions": True})
    assert (p["processes_pii"], p["external_llm_provider"], p["ai_autonomy"], p["data_classification"]) == \
        ("yes", "no", "autonomous", "restricted")
