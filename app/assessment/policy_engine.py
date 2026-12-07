"""Policy evaluation engine - deterministic status rules (PRD step 8, design-lock 6).

Agents *propose* a status; this engine *decides* it from verified evidence only.
The agent's proposal can lower a status (agent doubt is respected) but can never
raise it above what verified evidence supports. Missing information is never
compliance.

Rules, in order:
  R-NA      NOT_APPLICABLE only when a deterministic applicability rule matches
  R-VIOL    a verified quote showing a breach            -> NON_COMPLIANT
  R-NOEV    no verified supporting evidence              -> UNKNOWN
  R-FULL    every mandatory evidence item covered, no partial answers, no contradiction
                                                         -> ceiling COMPLIANT
  R-PART    some evidence, gaps or contradictions       -> ceiling PARTIALLY_COMPLIANT
  R-UNSUP   agent claimed NON_COMPLIANT / NOT_APPLICABLE without verified support -> downgraded
"""

from __future__ import annotations

from typing import Any

from app.shared.policy import Control, PolicyFramework

_RANK = {"COMPLIANT": 3, "PARTIALLY_COMPLIANT": 2, "UNKNOWN": 1}
_SEV = ["info", "low", "medium", "high", "critical"]


def _lower(sev: str) -> str:
    return _SEV[max(1, _SEV.index(sev) - 1)]


def answer_evidence(control: Control, answers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Map question-bank answers to evidence deterministically via the option's declared effect."""
    out = []
    for a in answers:
        item = control.evidence(a.get("evidence_key") or "")
        if item is None or control.code not in a.get("policy_codes", []):
            continue
        effect = next((o.effect for o in item.options if o.text == a.get("response")), None)
        if effect in (None, "unknown"):
            continue
        out.append({"quote": f"Answer: {a['response']}", "source_ref": f"answer:{a['id']}", "evidence_key": item.key,
                    "kind": "violation" if effect == "violates" else "supporting", "status": "verified",
                    "partial": effect == "partial", "origin": "answer"})
    return out


def not_applicable(control: Control, profile: dict[str, Any]) -> bool:
    return (control.applicability == "external_ai" and profile.get("external_llm_provider") == "no"
            and not profile.get("external_integrations"))


def evaluate_control(control: Control, version: str, assessment: dict[str, Any] | None, agent_name: str,
                     profile: dict[str, Any], answers: list[dict[str, Any]],
                     contradictions: list[dict[str, Any]]) -> dict[str, Any]:
    base = {"policy_code": control.code, "policy_version": version, "category": control.category,
            "agent_name": agent_name, "review_required": False}
    if not_applicable(control, profile):
        return {**base, "proposed_status": (assessment or {}).get("proposed_status", "NOT_APPLICABLE"),
                "compliance_status": "NOT_APPLICABLE", "rule_applied": "R-NA no third-party AI or integrations",
                "finding_description": "The submission states no third-party AI service or external integration "
                                       "is used, so this control does not apply.",
                "gaps": [], "risk_severity": "info", "confidence": "High", "coverage": 1.0,
                "recommendation": None, "citations": (assessment or {}).get("citations", []), "evidence": []}

    a = assessment or {"proposed_status": "UNKNOWN", "rationale": "", "evidence": [], "gaps": [], "citations": []}
    evidence = [e for e in a.get("evidence", [])] + answer_evidence(control, answers)
    valid_keys = {e.key for e in control.required_evidence}
    verified = [e for e in evidence if e.get("status") == "verified"]
    support = [e for e in verified if e.get("kind") == "supporting"]
    violations = [e for e in verified if e.get("kind") == "violation"]
    covered = {e.get("evidence_key") for e in support if e.get("evidence_key") in valid_keys}
    partial_keys = {e["evidence_key"] for e in support if e.get("partial")}
    mandatory = set(control.mandatory_keys)
    missing = sorted(mandatory - covered)
    contra = [c for c in contradictions if c.get("policy_code") == control.code]
    coverage = round(len(mandatory & covered) / len(mandatory), 2) if mandatory else 1.0
    proposal = a.get("proposed_status", "UNKNOWN")

    if violations:
        status, rule = "NON_COMPLIANT", "R-VIOL verified evidence of a breach"
    elif not support:
        status, rule = "UNKNOWN", "R-NOEV no verified supporting evidence"
    elif not missing and not partial_keys and not contra:
        status, rule = "COMPLIANT", "R-FULL all mandatory evidence verified"
    else:
        status = "PARTIALLY_COMPLIANT"
        rule = "R-PART contradiction found" if contra else "R-PART mandatory evidence incomplete"

    if status != "NON_COMPLIANT":
        if proposal in ("NON_COMPLIANT", "NOT_APPLICABLE"):
            if status == "COMPLIANT":
                status = "PARTIALLY_COMPLIANT"
            rule = f"R-UNSUP agent proposed {proposal} without verified support; {rule}"
        elif _RANK.get(proposal, 1) < _RANK[status]:
            status, rule = proposal, f"{rule}; lowered to agent proposal"

    gaps = sorted(set(missing) | partial_keys | {g for g in a.get("gaps", []) if g in valid_keys})
    if status == "NON_COMPLIANT":
        severity, confidence = control.severity, "High"
    elif status in ("PARTIALLY_COMPLIANT", "UNKNOWN"):
        severity = _lower(control.severity)
        confidence = "High" if coverage >= 0.8 else "Medium" if coverage >= 0.4 else "Low"
    else:
        severity, confidence = "info", "High" if coverage >= 0.8 else "Medium"
    description = a.get("rationale") or ("No agent assessed this control." if assessment is None else "")
    if contra:
        description += " Contradiction: " + "; ".join(c.get("explanation", "") for c in contra)
    return {**base, "proposed_status": proposal, "compliance_status": status, "rule_applied": rule,
            "finding_description": description.strip(), "gaps": gaps, "risk_severity": severity,
            "confidence": confidence, "coverage": coverage, "recommendation": a.get("recommendation"),
            "citations": a.get("citations", []), "evidence": evidence}


def evaluate_all(framework: PolicyFramework, assessments: dict[str, dict[str, Any]], owners: dict[str, str],
                 profile: dict[str, Any], answers: list[dict[str, Any]],
                 contradictions: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Every control except AI-008 (set by the risk engine)."""
    return {c.code: evaluate_control(c, framework.policy_version, assessments.get(c.code), owners.get(c.code, "-"),
                                     profile, answers, contradictions)
            for c in framework.controls if c.code != "AI-008"}


def completeness(findings: dict[str, dict[str, Any]]) -> float:
    applicable = [f for f in findings.values() if f["compliance_status"] != "NOT_APPLICABLE"]
    if not applicable:
        return 1.0
    return round(sum(1 for f in applicable if f["compliance_status"] != "UNKNOWN") / len(applicable), 2)
