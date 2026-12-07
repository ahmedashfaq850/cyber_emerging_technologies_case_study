"""Deterministic risk engine (PRD section 11, design-lock 7).

The risk agent proposes D, B, A, E levels with reasons. This engine:
  1. clamps each to hard floors derived from profile facts (agents cannot
     under-rate risk), and records which floor applied;
  2. computes score = (D + B + A + E) / 16 x 100 and the band;
  3. applies escalation rules ESC-001..005 independently of the score;
  4. sets the AI-008 finding (high-risk review).
The score never replaces control-level statuses.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

import yaml

from app.shared.config import get_settings
from app.shared.policy import Control

_DIMS = (("D", "data_sensitivity"), ("B", "business_impact"), ("A", "ai_autonomy"), ("E", "exposure"))
_AUTONOMY = {"informational": 1, "drafts_human_acts": 2, "primary_input": 3, "autonomous": 4}
_EXPOSURE = {"internal": 1, "internal_integrations": 2, "third_party": 3, "customer_facing": 4}
_CLASS = {"public": 1, "internal": 2, "confidential": 3, "restricted": 4}
_ORDER = ["Low", "Medium", "High", "Critical"]


@lru_cache
def risk_config() -> dict[str, Any]:
    return yaml.safe_load(get_settings().risk_config_path.read_text(encoding="utf-8"))


def band(score: float) -> str:
    for b in risk_config()["bands"]:
        if score >= b["min"]:
            return str(b["level"])
    return "Low"


def floors(profile: dict[str, Any]) -> dict[str, tuple[int, str]]:
    yes = lambda k: profile.get(k) in ("yes", "partial")  # noqa: E731
    f: dict[str, tuple[int, str]] = {"D": (1, ""), "B": (1, ""), "A": (1, ""), "E": (1, "")}
    cls = _CLASS.get(profile.get("data_classification", ""), 0)
    if cls:
        f["D"] = (cls, f"declared classification {profile['data_classification']}")
    if (yes("processes_pii") or yes("processes_employee_records") or yes("processes_financial_data")) and f["D"][0] < 3:
        f["D"] = (3, "personal, employee or financial data is processed")
    if yes("decisions_about_individuals"):
        if yes("processes_employee_records") or yes("processes_financial_data"):
            f["B"] = (4, "employment or financial decisions about individuals")
        else:
            f["B"] = (3, "decisions about individuals")
    if profile.get("ai_autonomy") in _AUTONOMY:
        f["A"] = (_AUTONOMY[profile["ai_autonomy"]], f"autonomy stated as {profile['ai_autonomy']}")
    if profile.get("exposure") in _EXPOSURE:
        f["E"] = (_EXPOSURE[profile["exposure"]], f"exposure stated as {profile['exposure']}")
    if profile.get("external_llm_provider") == "yes" and f["E"][0] < 3:
        f["E"] = (3, "third-party hosted LLM")
    elif profile.get("external_integrations") and f["E"][0] < 2:
        f["E"] = (2, "integrations with other systems")
    return f


def compute(proposal: dict[str, Any] | None, profile: dict[str, Any],
            findings: dict[str, dict[str, Any]]) -> dict[str, Any]:
    fl = floors(profile)
    dims: dict[str, Any] = {}
    for short, name in _DIMS:
        prop = (proposal or {}).get(name) or {}
        proposed = int(prop.get("level") or 2)
        floor, why = fl[short]
        level = max(1, min(4, max(proposed, floor)))
        dims[short] = {"name": risk_config()["dimensions"][short]["name"], "level": level, "proposed": proposed,
                       "agent_reason": prop.get("reason", ""), "floor": floor,
                       "floor_reason": why if floor > proposed else ""}
    score = round(sum(d["level"] for d in dims.values()) / 16 * 100, 1)
    level = band(score)

    st = lambda code: findings.get(code, {}).get("compliance_status")  # noqa: E731
    esc: list[dict[str, str]] = []
    cfg = risk_config()["escalations"]
    if profile.get("decisions_about_individuals") in ("yes", "partial"):
        esc.append({"id": "ESC-001", "text": cfg["ESC-001"]})
    if dims["D"]["level"] >= 3 and profile.get("external_llm_provider") == "yes" and st("AI-002") != "COMPLIANT":
        esc.append({"id": "ESC-002", "text": cfg["ESC-002"]})
    if profile.get("external_llm_provider") == "yes" and st("AI-006") != "COMPLIANT":
        esc.append({"id": "ESC-003", "text": cfg["ESC-003"]})
    blocking = [c for c, f in findings.items()
                if f["compliance_status"] == "NON_COMPLIANT" and f["risk_severity"] == "critical"]
    if blocking:
        esc.append({"id": "ESC-004", "text": cfg["ESC-004"], "controls": ", ".join(sorted(blocking))})
    if dims["A"]["level"] == 4:
        esc.append({"id": "ESC-005", "text": cfg["ESC-005"]})
    tier = level
    if any(e["id"] in ("ESC-001", "ESC-005") for e in esc) and _ORDER.index(tier) < _ORDER.index("High"):
        tier = "High"
    return {"score": score, "band": level, "level": tier, "dimensions": dims, "escalations": esc,
            "method": risk_config()["version"]}


def ai008_finding(control: Control, version: str, risk: dict[str, Any]) -> dict[str, Any]:
    high = risk["level"] in ("High", "Critical") or bool(risk["escalations"])
    quote = (f"Risk engine: score {risk['score']} ({risk['level']}); escalations: "
             + (", ".join(e["id"] for e in risk["escalations"]) or "none"))
    evidence = [{"quote": quote, "source_ref": "engine:risk", "evidence_key": "risk_assessment",
                 "kind": "supporting", "status": "verified", "origin": "engine"}]
    common = {"policy_code": control.code, "policy_version": version, "category": control.category,
              "agent_name": "risk_engine", "proposed_status": "UNKNOWN", "citations": [], "evidence": evidence}
    if not high:
        return {**common, "compliance_status": "NOT_APPLICABLE", "rule_applied": "R-RISK not high risk",
                "finding_description": f"Risk is {risk['level']} ({risk['score']}) with no escalation, so additional "
                                       "high-risk review is not required.",
                "gaps": [], "risk_severity": "info", "confidence": "High", "coverage": 1.0,
                "recommendation": None, "review_required": False}
    return {**common, "compliance_status": "UNKNOWN", "rule_applied": "R-RISK review required",
            "finding_description": f"High-risk use case ({risk['level']}, score {risk['score']}"
                                   + (", " + ", ".join(e["id"] for e in risk["escalations"]) if risk["escalations"]
                                      else "") + "). Additional security and governance review must be completed "
                                   "and recorded before deployment; it is satisfied by the governance decision.",
            "gaps": ["additional_review"], "risk_severity": "high", "confidence": "High", "coverage": 0.5,
            "recommendation": "Complete the security review and record a governance decision with conditions.",
            "review_required": True}
