"""Deterministic stand-ins for the LLM agents (LLM_MODE=stub).

Used by the test-suite and for offline demos. They are intentionally simple
keyword/sentence matchers, but they return the same schemas as the real agents,
so the whole pipeline (verification, policy engine, risk engine, persistence,
human review) is exercised exactly as in live mode. They only quote real
sentences from the sources, so their evidence always verifies.
"""

from __future__ import annotations

import re
from typing import Any

from app.assessment.schemas import (
    ClarificationQuestion,
    ControlAssessment,
    DimensionProposal,
    EvidenceQuote,
    Fact,
    GapAnalysis,
    ProjectProfile,
    RemediationItem,
    ReportDraft,
    RiskProposal,
    SpecialistOutput,
)
from app.shared.policy import PolicyFramework

_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")
_STOP = frozenset({"and", "the", "for", "with", "from", "that", "this", "are", "before", "after", "of", "to", "in",
                   "on", "or", "by", "be", "is", "a", "an", "any", "its", "their", "defined", "documented",
                   "process", "period", "identified"})

# Phrases that show a control is breached (a quote containing one becomes a violation).
VIOLATIONS: dict[str, re.Pattern[str]] = {
    "AI-003": re.compile(r"primary input into .*decision|without (any )?human (review|oversight)|"
                         r"automatically (approve|reject|decide|send)|fully automat", re.I),
    "AI-002": re.compile(r"without (masking|redaction|anonymi[sz]ation)|unmasked|in plain ?text", re.I),
    "AI-006": re.compile(r"no vendor (security )?assessment|without a (dpa|data processing agreement)", re.I),
}


def sentences(sources: dict[str, str]) -> list[tuple[str, str]]:
    out = []
    for ref, text in sources.items():
        for s in _SPLIT.split(text):
            s = s.strip()
            if len(s) >= 12 and "quarantined by platform guardrail" not in s:
                out.append((ref, s))
    return out


def _find(sents: list[tuple[str, str]], pattern: str) -> tuple[str, str] | None:
    rx = re.compile(pattern, re.I)
    return next(((r, s) for r, s in sents if rx.search(s)), None)


def understanding(sources: dict[str, str], name: str) -> ProjectProfile:
    sents = sentences(sources)
    text = " ".join(sources.values()).lower()
    facts: list[Fact] = []

    def fact(topic: str, pattern: str) -> bool:
        hit = _find(sents, pattern)
        if hit:
            facts.append(Fact(topic=topic, statement=hit[1], quote=hit[1], source_ref=hit[0]))
        return hit is not None

    pii = fact("personal data", r"customer names?|personal data|\bpii\b|employee|candidate|account information")
    employee = fact("employee records", r"employee|performance record|\bhr information")
    financial = fact("financial data", r"financial|payment|credit card|salary|bank account")
    external = fact("llm provider", r"third[- ]party hosted|external (llm|ai|provider)|openai|anthropic|azure openai")
    internal_model = fact("hosting", r"self[- ]hosted|on[- ]prem|no external (provider|llm)")
    people = fact("decisions about people", r"promotion|hiring|recruit|candidate|credit decision|disciplin")
    fact("human review", r"review(s|ed)? .*before|human .*review")
    autonomy = "unknown"
    if re.search(r"primary input", text):
        autonomy = "primary_input"
    elif re.search(r"autonomous|without human", text):
        autonomy = "autonomous"
    elif re.search(r"review\w* .*before", text):
        autonomy = "drafts_human_acts"
    integrations = ["threat intelligence sources"] if "threat intelligence" in text else []
    ext = "yes" if external else "no" if internal_model else "unknown"
    exposure = "customer_facing" if re.search(r"public[- ]facing|customer[- ]facing|chatbot for customers", text) \
        else "third_party" if ext == "yes" else "internal_integrations" if integrations else "internal"
    cls = "confidential" if (pii or employee or financial or "security log" in text) else "internal"
    return ProjectProfile(
        application_name=name, purpose=sents[0][1] if sents else None,
        processes_pii="yes" if pii else "unknown", processes_employee_records="yes" if employee else "unknown",
        processes_financial_data="yes" if financial else "unknown", external_llm_provider=ext,
        external_integrations=integrations, ai_autonomy=autonomy,
        human_oversight="yes" if autonomy == "drafts_human_acts" else "unknown",
        decisions_about_individuals="yes" if people else "unknown", exposure=exposure,
        data_classification=cls, facts=facts)


def _keywords(label: str, key: str) -> list[str]:
    words = re.findall(r"[a-z]{4,}", f"{label} {key.replace('_', ' ')}".lower())
    return list(dict.fromkeys(w[:7] for w in words if w not in _STOP))  # crude stem


def specialist(controls: list[str], framework: PolicyFramework, sources: dict[str, str],
               chunk_ids: list[str]) -> SpecialistOutput:
    sents = sentences(sources)
    out = []
    for code in controls:
        c = framework.get(code)
        evidence: list[EvidenceQuote] = []
        for item in c.required_evidence:
            kws = _keywords(item.label, item.key)
            need = 2 if len(kws) >= 3 else 1
            for ref, s in sents:
                low = s.lower()
                if sum(1 for k in kws if k in low) >= need:
                    evidence.append(EvidenceQuote(quote=s, source_ref=ref, evidence_key=item.key, kind="supporting"))
                    break
        rx = VIOLATIONS.get(code)
        hit = next(((r, s) for r, s in sents if rx.search(s)), None) if rx else None
        if hit:
            evidence.append(EvidenceQuote(quote=hit[1], source_ref=hit[0], evidence_key=None, kind="violation"))
        covered = {e.evidence_key for e in evidence if e.kind == "supporting"}
        gaps = [k for k in c.mandatory_keys if k not in covered]
        status = "NON_COMPLIANT" if hit else "UNKNOWN" if not covered else \
            "PARTIALLY_COMPLIANT" if gaps else "COMPLIANT"
        out.append(ControlAssessment(
            policy_code=code, proposed_status=status, evidence=evidence, gaps=gaps,
            rationale=f"[stub] {len(covered)} of {len(c.required_evidence)} evidence items addressed"
                      + (f"; missing {', '.join(gaps)}." if gaps else "."),
            citations=[i for i in chunk_ids if i.startswith(code)][:2],
            recommendation=f"Provide evidence for: {', '.join(gaps)}." if gaps else None))
    return SpecialistOutput(assessments=out)


def evidence_gap(prelim: dict[str, dict[str, Any]], framework: PolicyFramework, max_q: int) -> GapAnalysis:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    qs = []
    for code, f in sorted(prelim.items(), key=lambda kv: order[framework.get(kv[0]).severity]):
        for key in f["gaps"]:
            item = framework.get(code).evidence(key)
            if item and item.question:
                qs.append(ClarificationQuestion(policy_codes=[code], evidence_key=key, question=item.question,
                                                rationale=f"Mandatory evidence '{item.label}' is missing."))
    return GapAnalysis(questions=qs[:max_q], notes="[stub] questions drawn from the question bank by severity.")


def risk(profile: dict[str, Any]) -> RiskProposal:
    d = DimensionProposal
    return RiskProposal(data_sensitivity=d(level=2, reason="[stub] baseline"),
                        business_impact=d(level=2, reason="[stub] baseline"),
                        ai_autonomy=d(level=2, reason="[stub] baseline"),
                        exposure=d(level=2, reason="[stub] baseline"),
                        risk_factors=[f for f in ("sensitive data" if profile.get("processes_pii") == "yes" else "",
                                                  "third-party LLM" if profile.get("external_llm_provider") == "yes"
                                                  else "") if f])


def report(profile: dict[str, Any], findings: dict[str, dict[str, Any]], risk_result: dict[str, Any]) -> ReportDraft:
    counts: dict[str, int] = {}
    for f in findings.values():
        counts[f["compliance_status"]] = counts.get(f["compliance_status"], 0) + 1
    bad = [f for f in findings.values() if f["compliance_status"] in ("NON_COMPLIANT", "PARTIALLY_COMPLIANT")]
    return ReportDraft(
        executive_summary=(f"{profile.get('application_name')} was assessed against {len(findings)} controls. "
                           f"Overall risk is {risk_result['level']} ({risk_result['score']}). Status counts: "
                           + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + "."),
        key_risks=[f"{f['policy_code']}: {f['compliance_status']}" for f in bad[:5]],
        remediation=[RemediationItem(policy_code=f["policy_code"], action=f["recommendation"] or "Provide evidence.",
                                     priority="P1" if f["compliance_status"] == "NON_COMPLIANT" else "P2")
                     for f in bad[:8]],
        deployment_prerequisites=["Resolve all non-compliant findings", "Record a governance decision"],
        assumptions=["[stub] Controls described in the submission were not tested."])
