"""End-to-end lifecycle through the API (agents in stub mode, graph inline):
submit -> analysis -> owner clarification -> new version -> security review ->
governance decision, for the brief's scenarios A, B and C."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.shared.db import get_engine
from app.shared.db.models import AgentExecution, AssessmentVersion
from tests.conftest import API, create_and_submit


def _finish_questions(client: TestClient, owner: dict, aid: int, *, answer_first: bool = True) -> dict:
    """Answer (first option) or skip every round until the assessment leaves NEEDS_INFO."""
    for _ in range(5):
        a = client.get(f"{API}/assessments/{aid}", headers=owner).json()
        if a["status"] != "NEEDS_INFO":
            return a
        open_q = [q for q in client.get(f"{API}/assessments/{aid}/clarifications", headers=owner).json()
                  if q["status"] == "pending"]
        answers = [{"id": q["id"], "response": q["options"][0]["text"] if q["options"] else "Other: documented"}
                   for q in open_q] if answer_first else []
        r = client.post(f"{API}/assessments/{aid}/clarifications/answers", headers=owner,
                        json={"answers": answers, "finish": True})
        assert r.status_code == 200, r.text
        answer_first = False  # answer the first round, skip later ones
    raise AssertionError("assessment stayed in NEEDS_INFO")


def test_scenario_a_full_lifecycle(client: TestClient, as_user) -> None:
    owner, analyst, approver = as_user("ahmed.owner"), as_user("sam.analyst"), as_user("mei.approver")
    out = create_and_submit(client, owner, "A")
    aid = out["assessment"]["id"]
    assert out["project"]["assignments"]["security_analyst"]["name"] == "Sam Patel"
    v1 = client.get(f"{API}/assessments/{aid}/versions/1", headers=owner).json()
    assert v1["risk_level"] in ("High", "Critical")
    assert {"ESC-002", "ESC-003"} <= {e["id"] for e in v1["escalations"]}
    statuses = {f["policy_code"]: f["status"] for f in v1["findings"]}
    assert len(statuses) == 20 and "COMPLIANT" not in statuses.values()  # thin brief: nothing fully evidenced
    assert statuses["AI-008"] == "UNKNOWN"

    qs = client.get(f"{API}/assessments/{aid}/clarifications", headers=owner).json()
    assert qs and all("effect" not in o for q in qs for o in q["options"])  # owner never sees the mapping
    assert all("effect" in o for q in client.get(f"{API}/assessments/{aid}/clarifications", headers=analyst).json()
               for o in q["options"])
    bad = client.post(f"{API}/assessments/{aid}/clarifications/answers", headers=owner,
                      json={"answers": [{"id": qs[0]["id"], "response": "We are fully compliant"}]})
    assert bad.status_code == 422

    a = _finish_questions(client, owner, aid)
    assert a["status"] == "SECURITY_REVIEW" and a["current_version"] >= 2
    v2 = client.get(f"{API}/assessments/{aid}/versions/2", headers=owner).json()
    assert v2["trigger"] == "clarification"
    answered = {q["evidence_key"] for q in qs}
    improved = [f for f in v2["findings"] if any(e["source"].startswith("answer:") for e in f["evidence"])]
    assert improved and {e["key"] for f in improved for e in f["evidence"]} & answered
    # Clarification pass re-ran only the specialists owning answered controls.
    with Session(get_engine()) as s:
        agents_v2 = {e.agent_name for e in s.exec(select(AgentExecution).where(
            AgentExecution.assessment_id == aid, AgentExecution.version == 2)).all()}
    assert "use_case_understanding" in agents_v2 and "report_agent" in agents_v2

    # Owner cannot review; analyst works the review.
    assert client.post(f"{API}/assessments/{aid}/security-review", headers=owner,
                       json={"action": "complete", "comments": "looks fine to me"}).status_code == 403
    caps = client.get(f"{API}/assessments/{aid}", headers=analyst).json()["capabilities"]
    assert caps["security_review"] and caps["propose_override"] and not caps["decide"]
    cur = client.get(f"{API}/assessments/{aid}/versions/{a['current_version']}", headers=analyst).json()
    target = next(f for f in cur["findings"] if f["policy_code"] == "AI-001")
    r = client.post(f"{API}/assessments/{aid}/overrides", headers=analyst, json={
        "finding_id": target["id"], "proposed_status": "COMPLIANT",
        "justification": "Owner confirmed by email: Ahmed Khan, Head of Support, is accountable."})
    assert r.status_code == 201, r.text
    override_id = r.json()["id"]
    assert client.post(f"{API}/assessments/{aid}/remediation", headers=analyst, json={
        "policy_code": "AI-002", "action": "Implement automated PII masking before the LLM call.",
        "priority": "P1"}).status_code == 201
    assert client.post(f"{API}/assessments/{aid}/security-review", headers=analyst, json={
        "action": "complete", "comments": "Reviewed evidence; masking and vendor DPA outstanding.",
        "recommendation": "approve_with_conditions"}).status_code == 200

    # Approver: pending override blocks approval, then decides it and approves with conditions.
    r = client.post(f"{API}/assessments/{aid}/decision", headers=approver, json={
        "decision": "approve_with_conditions", "comments": "Approved for pilot.", "conditions": ["Mask PII"]})
    assert r.status_code == 409 and "override" in r.json()["error"]["message"]
    assert client.post(f"{API}/assessments/{aid}/overrides/{override_id}/decision", headers=approver,
                       json={"decision": "accepted", "comment": "Agreed."}).status_code == 200
    detail = client.get(f"{API}/assessments/{aid}/versions/{a['current_version']}", headers=approver).json()
    ai001 = next(f for f in detail["findings"] if f["policy_code"] == "AI-001")
    assert ai001["effective_status"] == "COMPLIANT" and ai001["status"] != "COMPLIANT"  # AI row unchanged
    assert client.post(f"{API}/assessments/{aid}/decision", headers=approver, json={
        "decision": "approve_with_conditions", "comments": "Approved for a limited pilot.",
        "conditions": []}).status_code == 422
    r = client.post(f"{API}/assessments/{aid}/decision", headers=approver, json={
        "decision": "approve_with_conditions", "comments": "Approved for a limited pilot.",
        "conditions": ["Automated PII masking before go-live", "Signed DPA with the LLM provider"]})
    assert r.status_code == 200, r.text
    final = client.get(f"{API}/assessments/{aid}", headers=owner).json()
    assert final["status"] == "APPROVED_WITH_CONDITIONS" and final["final_decision"] == "APPROVED_WITH_CONDITIONS"

    md = client.get(f"{API}/assessments/{aid}/report?format=md", headers=owner)
    assert md.status_code == 200 and "Signed DPA" in md.text and "AI-001" in md.text
    pdf = client.get(f"{API}/assessments/{aid}/report?format=pdf", headers=approver)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    with Session(get_engine()) as s:
        assert len(s.exec(select(AssessmentVersion).where(AssessmentVersion.assessment_id == aid)).all()) >= 2


def test_scenario_c_primary_input_is_non_compliant_and_escalated(client: TestClient, as_user) -> None:
    owner = as_user("hana.owner")
    aid = create_and_submit(client, owner, "C")["assessment"]["id"]
    v = client.get(f"{API}/assessments/{aid}/versions/1", headers=owner).json()
    f = {x["policy_code"]: x for x in v["findings"]}
    assert f["AI-003"]["status"] == "NON_COMPLIANT"
    assert any(e["type"] == "violation" and "primary input" in e["quote"] for e in f["AI-003"]["evidence"])
    assert "ESC-001" in {e["id"] for e in v["escalations"]}
    assert v["risk_level"] in ("High", "Critical") and v["risk_dimensions"]["B"]["level"] == 4
    assert f["AI-008"]["review_required"] is True


def test_scenario_b_routes_to_lee_and_flags_unknown_provider(client: TestClient, as_user) -> None:
    owner = as_user("grace.owner")
    out = create_and_submit(client, owner, "B")
    assert out["project"]["assignments"]["security_analyst"]["name"] == "Lee Chen"
    aid = out["assessment"]["id"]
    v = client.get(f"{API}/assessments/{aid}/versions/1", headers=owner).json()
    assert any(r.startswith("R-05") for r in v["plan"]["rules_fired"])  # provider not stated -> vendor runs
    assert {x["policy_code"]: x["status"] for x in v["findings"]}["AI-006"] != "NOT_APPLICABLE"


def test_internal_only_system_gets_vendor_controls_not_applicable(client: TestClient, as_user) -> None:
    owner = as_user("ahmed.owner")
    aid = create_and_submit(client, owner, "A", project_name="Internal FAQ search", description=(
        "An internal FAQ search assistant for support agents using a self-hosted open model on Acme servers. "
        "No external provider is used and no customer data is processed."),
        llm_provider="Self-hosted", profile={"external_processing": False, "pii_usage": False,
                                             "external_integrations": []})["assessment"]["id"]
    v = client.get(f"{API}/assessments/{aid}/versions/1", headers=owner).json()
    f = {x["policy_code"]: x["status"] for x in v["findings"]}
    assert f["AI-006"] == "NOT_APPLICABLE" and f["AI-015"] == "NOT_APPLICABLE"
    assert "vendor_agent" in v["plan"]["skipped"]


def test_critical_violation_blocks_approval(client: TestClient, as_user) -> None:
    owner, analyst, approver = as_user("ahmed.owner"), as_user("sam.analyst"), as_user("mei.approver")
    aid = create_and_submit(client, owner, "A", project_name="Chat export", description=(
        "Support chats are exported to a third-party hosted LLM API without masking so the model can draft "
        "replies; an agent reviews each reply before it is sent to the customer."))["assessment"]["id"]
    a = _finish_questions(client, owner, aid, answer_first=False)
    detail = client.get(f"{API}/assessments/{aid}/versions/{a['current_version']}", headers=owner).json()
    assert "AI-002" in detail["blocking"]
    assert client.post(f"{API}/assessments/{aid}/security-review", headers=analyst, json={
        "action": "complete", "comments": "Unmasked personal data to a third party."}).status_code == 200
    r = client.post(f"{API}/assessments/{aid}/decision", headers=approver, json={
        "decision": "approve_with_conditions", "comments": "Try to approve.", "conditions": ["Mask"]})
    assert r.status_code == 409 and "ESC-004" in r.json()["error"]["message"]
    assert client.post(f"{API}/assessments/{aid}/decision", headers=approver, json={
        "decision": "reject", "comments": "Rejected until masking is in place."}).status_code == 200


def test_analyst_rerun_and_approver_further_review(client: TestClient, as_user) -> None:
    owner, analyst, approver = as_user("ahmed.owner"), as_user("sam.analyst"), as_user("mei.approver")
    aid = create_and_submit(client, owner, "A", project_name="Rerun case")["assessment"]["id"]
    a = _finish_questions(client, owner, aid, answer_first=False)
    n = a["current_version"]
    r = client.post(f"{API}/assessments/{aid}/security-review", headers=analyst,
                    json={"action": "rerun", "comments": "Re-run after policy clarification."})
    assert r.status_code == 200
    a = client.get(f"{API}/assessments/{aid}", headers=analyst).json()
    assert a["current_version"] == n + 1 and a["status"] in ("SECURITY_REVIEW", "NEEDS_INFO")
    a = _finish_questions(client, owner, aid, answer_first=False)
    client.post(f"{API}/assessments/{aid}/security-review", headers=analyst,
                json={"action": "complete", "comments": "Complete, see findings."})
    r = client.post(f"{API}/assessments/{aid}/decision", headers=approver,
                    json={"decision": "further_review", "comments": "Please check AI-005 evidence again."})
    assert r.status_code == 200
    assert client.get(f"{API}/assessments/{aid}", headers=analyst).json()["status"] == "SECURITY_REVIEW"
    r = client.post(f"{API}/assessments/{aid}/request-info", headers=analyst, json={
        "questions": [{"question": "Which SSO provider protects the assistant?", "policy_codes": ["AI-005"]}]})
    assert r.status_code == 200
    assert client.get(f"{API}/assessments/{aid}", headers=owner).json()["status"] == "NEEDS_INFO"
    q = next(q for q in client.get(f"{API}/assessments/{aid}/clarifications", headers=owner).json()
         if q["status"] == "pending")
    assert q["requested_by"] == "Sam Patel"
    client.post(f"{API}/assessments/{aid}/clarifications/answers", headers=owner, json={
        "answers": [{"id": q["id"], "response": "Users authenticate with Okta SSO and MFA before using the assistant."}]})
    a = client.get(f"{API}/assessments/{aid}", headers=owner).json()
    assert a["status"] in ("SECURITY_REVIEW", "NEEDS_INFO")
    latest = client.get(f"{API}/assessments/{aid}/versions/{a['current_version']}", headers=owner).json()
    ai005 = next(f for f in latest["findings"] if f["policy_code"] == "AI-005")
    assert any(e["source"].startswith("answer:") for e in ai005["evidence"])
