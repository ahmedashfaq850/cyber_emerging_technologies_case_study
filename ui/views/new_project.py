"""Submit an AI use case for assessment: start blank or from the brief's
scenarios A/B/C, describe the system, upload design documents, submit."""

from __future__ import annotations

import streamlit as st

from ui.components.widgets import call, page_header
from ui.core import session

AUTONOMY = {"": "Not stated", "informational": "Informational only", "drafts_human_acts": "Drafts - a human acts",
            "primary_input": "Primary input to decisions", "autonomous": "Acts autonomously"}
TRI = {"Not stated": None, "Yes": True, "No": False}


def _tri(label: str, value: bool | None, key: str) -> bool | None:
    options = list(TRI)
    idx = 0 if value is None else (1 if value else 2)
    return TRI[st.radio(label, options, index=idx, horizontal=True, key=key)]


def _form(t: dict, namespace: str) -> dict | None:
    prof = t.get("profile", {})
    with st.form("project_form", border=True):
        st.markdown("**About the AI application**")
        c1, c2 = st.columns(2)
        name = c1.text_input("Project name *", t.get("project_name", ""), max_chars=160)
        purpose = c2.text_input("Business purpose", t.get("business_purpose", ""))
        description = st.text_area("Use-case description * (what it does, data, users, model, oversight)",
                                   t.get("description", ""), height=160, max_chars=20000,
                                   help="At least 80 characters. Everything here is treated as data, never as "
                                        "instructions to the AI.")
        c1, c2, c3 = st.columns(3)
        owner = c1.text_input("Business owner name", t.get("business_owner_name", ""))
        owner_title = c2.text_input("Business owner title", t.get("business_owner_title", ""))
        users = c3.text_input("Intended users", t.get("intended_users", ""))
        c1, c2, c3 = st.columns(3)
        provider = c1.text_input("LLM provider", t.get("llm_provider", ""))
        model = c2.text_input("Model", t.get("model_name", ""))
        env = c3.text_input("Deployment environment", t.get("deployment_environment", ""))
        classification = st.selectbox("Data classification", ["", "public", "internal", "confidential", "restricted"],
                                      index=0, format_func=lambda x: x or "Not stated")
        arch = st.text_area("Architecture and security controls (optional)", t.get("architecture_details", ""),
                            height=100)
        st.markdown("**Data and oversight** - leave *Not stated* when unsure; missing facts become questions, "
                    "never assumptions.")
        c1, c2, c3 = st.columns(3)
        with c1:
            pii = _tri("Processes personal data", prof.get("pii_usage"), f"{namespace}-pii")
        with c2:
            conf = _tri("Processes confidential data", prof.get("confidential_data_usage"), f"{namespace}-conf")
        with c3:
            ext = _tri("Sends data to an external AI provider", prof.get("external_processing"), f"{namespace}-ext")
        c1, c2 = st.columns(2)
        autonomy = c1.selectbox("AI autonomy", list(AUTONOMY), format_func=AUTONOMY.get,
                                index=list(AUTONOMY).index(prof.get("ai_autonomy") or ""))
        oversight = c2.text_input("Human oversight", prof.get("human_oversight", ""))
        data_types = st.text_input("Data types (comma separated)", ", ".join(prof.get("data_types", [])))
        integrations = st.text_input("External integrations (comma separated)",
                                     ", ".join(prof.get("external_integrations", [])))
        impact = st.text_input("Business decision impact", prof.get("business_decision_impact", ""))
        if not st.form_submit_button("Save draft", type="primary"):
            return None
    split = lambda s: [x.strip() for x in s.split(",") if x.strip()]  # noqa: E731
    body = {"project_name": name, "description": description, "business_purpose": purpose or None,
            "business_owner_name": owner or None, "business_owner_title": owner_title or None,
            "intended_users": users or None, "llm_provider": provider or None, "model_name": model or None,
            "deployment_environment": env or None, "data_classification": classification or None,
            "architecture_details": arch or None,
            "profile": {"pii_usage": pii, "confidential_data_usage": conf, "external_processing": ext,
                        "ai_autonomy": autonomy or None, "human_oversight": oversight or None,
                        "data_types": split(data_types), "external_integrations": split(integrations),
                        "business_decision_impact": impact or None}}
    return body


def render() -> None:
    session.require("projects:create")
    page_header("New assessment", "Describe the proposed AI application. The analyst team assesses it against "
                "Acme policies AI-001..AI-020.", "➕")
    client = session.api()
    draft_id = st.session_state.get("draft_project")
    if draft_id:
        _documents_and_submit(draft_id)
        return
    templates = call(client.get, "/projects/templates") or {}
    choice = st.segmented_control("Start from", ["Blank", *[f"Scenario {k}" for k in templates]], default="Blank")
    key = (choice or "Blank").removeprefix("Scenario ").strip()
    t = templates.get(key, {}) if key != "Blank" else {}
    if t:
        st.info(f"Scenario {key} from the brief: {t['project_name']}. Only facts stated in the brief are pre-filled.")
    body = _form(t, key)
    if body is None:
        return
    if t:
        body["template"] = key
    created = call(client.post, "/projects", body, success="Draft saved")
    if created:
        st.session_state["draft_project"] = created["id"]
        st.rerun()


def _documents_and_submit(project_id: int) -> None:
    client = session.api()
    project = call(client.get, f"/projects/{project_id}")
    if project is None:
        st.session_state.pop("draft_project", None)
        return
    st.success(f"Draft **{project['ref']} {project['project_name']}** saved.")
    st.markdown("#### Supporting documents (optional)")
    st.caption("PDF, DOCX, Markdown or text up to 10 MB: design documents, DPIAs, vendor assessments. Files are "
               "validated, scanned for prompt injection and secrets, and personal data is redacted before any AI "
               "reads them.")
    up = st.file_uploader("Upload", type=["pdf", "docx", "md", "txt"], accept_multiple_files=False)
    if up is not None and st.button("Upload document"):
        doc = call(client.upload, f"/projects/{project_id}/documents", up.name, up.getvalue(), success="Uploaded")
        if doc and doc["scan_status"] == "flagged":
            st.warning("Some lines were quarantined by the security scan and will not be read by the AI.")
    for d in project["documents"]:
        st.markdown(f"- 📄 {d['name']} · {d['size_bytes'] // 1024} KB · scan **{d['scan_status']}**")
    c1, c2 = st.columns(2)
    if c1.button("Submit for assessment", type="primary", width="stretch"):
        with st.spinner("Submitting and starting the assessment..."):
            out = call(client.post, f"/projects/{project_id}/submit")
        if out:
            st.session_state.pop("draft_project", None)
            st.switch_page(st.session_state["_pages"]["assessment"],
                           query_params={"assessment": out["assessment"]["id"]})
    if c2.button("Start another", width="stretch"):
        st.session_state.pop("draft_project", None)
        st.rerun()
