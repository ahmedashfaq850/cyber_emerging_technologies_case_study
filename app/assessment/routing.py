"""Orchestrator: deterministic routing of specialist agents (no LLM).

Routing is a set of named rules over the extracted profile, so every decision
is explainable ("R-03 fired because an external LLM provider is used") and
unit-tested. The core governance controls are always assessed; rules add focus
areas or skip an agent only when the submission states it does not apply.
"""

from __future__ import annotations

from typing import Any

from app.assessment.schemas import AgentPlan, AgentTask
from app.shared.catalogue import get_catalogue

SPECIALISTS = ("privacy_agent", "security_agent", "governance_agent", "vendor_agent", "logging_agent",
               "model_governance_agent")


def plan_agents(profile: dict[str, Any]) -> AgentPlan:
    cat = get_catalogue().catalogue
    focus: dict[str, list[str]] = {a: [] for a in SPECIALISTS}
    rules: list[str] = ["R-01 core controls AI-001..AI-007 are always assessed"]
    skipped: dict[str, str] = {}

    pii = profile.get("processes_pii") in ("yes", "partial")
    employee = profile.get("processes_employee_records") in ("yes", "partial")
    financial = profile.get("processes_financial_data") in ("yes", "partial")
    external = profile.get("external_llm_provider")
    integrations = profile.get("external_integrations") or []
    autonomy = profile.get("ai_autonomy")
    about_people = profile.get("decisions_about_individuals") in ("yes", "partial")

    if pii or employee or financial or profile.get("data_classification") in ("confidential", "restricted"):
        rules.append("R-02 sensitive data processed -> privacy focus on masking, retention, external transfer")
        focus["privacy_agent"].append("Sensitive data is processed: check masking, encryption, retention and "
                                      "whether it is sent to an external provider.")
    if external == "yes":
        rules.append("R-03 external LLM provider -> vendor risk assessment of the provider")
        focus["vendor_agent"].append("A third-party hosted model is used: vendor assessment, DPA, training use.")
        focus["privacy_agent"].append("Data leaves Acme to an external LLM provider.")
    elif external == "no" and not integrations:
        rules.append("R-04 no third-party AI or integrations stated -> vendor agent skipped, AI-006/AI-015 N/A")
        skipped["vendor_agent"] = "Submission states no third-party AI service or external integration."
    else:
        rules.append("R-05 provider unknown -> vendor agent runs to surface the gap")
        focus["vendor_agent"].append("It is unclear whether a third-party model or service is used.")
    if integrations:
        rules.append("R-06 external integrations -> least-privilege integration review")
        focus["vendor_agent"].append("External integrations: " + ", ".join(map(str, integrations)))
        focus["security_agent"].append("Integrations with other systems: check authentication and least privilege.")
    if about_people or employee:
        rules.append("R-07 decisions about individuals -> governance focus on meaningful human oversight and bias")
        focus["governance_agent"].append("Outputs influence decisions about people (e.g. employment): AI must not "
                                         "be the primary basis; check bias testing and human accountability.")
        focus["model_governance_agent"].append("Decisions about people: bias and fairness evaluation is required.")
    if autonomy in ("autonomous", "primary_input"):
        rules.append("R-08 high autonomy -> security focus on action authorisation and tool restrictions")
        focus["security_agent"].append("The AI acts or decides with little human control: check authorisation.")
        focus["model_governance_agent"].append("High autonomy: check model access and tool restrictions.")

    tasks = []
    for agent_id in SPECIALISTS:
        if agent_id in skipped:
            continue
        entry = cat.get(agent_id)
        if entry is None or not entry.status.runnable:
            skipped[agent_id] = "Agent is not runnable in the catalogue."
            continue
        tasks.append(AgentTask(agent_id=agent_id, controls=list(entry.controls), focus=focus[agent_id]))
    return AgentPlan(tasks=tasks, rules_fired=rules, skipped=skipped)
