"""The platform's own AI governance: this system is registered and linted
against the same policy it applies to others."""

from __future__ import annotations

import streamlit as st

from ui.components.widgets import call, page_header
from ui.core import session


def render() -> None:
    session.require("catalogue:read")
    page_header("AI Catalogue", "This analyst is itself an AI system: its owner, agents, models, vendors and "
                "oversight are registered in catalogue.yaml and validated at start-up.", "📚")
    client = session.api()
    cat = call(client.get, "/catalogue")
    if cat is None:
        return
    s = cat["system"]
    warnings = call(client.get, "/catalogue/compliance-warnings") or []
    c1, c2, c3 = st.columns(3)
    c1.markdown(f"**Owner (AI-001)**  \n{s['owner']['name']}  \n_{s['owner']['team']}_")
    c2.markdown(f"**Oversight (AI-003)**  \n{s['human_oversight']['mode'].replace('_', ' ')}  \n"
                f"{s['human_oversight']['description']}")
    c3.markdown(f"**Risk (AI-008)**  \n{s['risk']['tier']}: {s['risk']['rationale']}")
    if warnings:
        for w in warnings:
            st.warning(f"**{w['requirement']}** {w['agent_id']}: {w['message']}")
    else:
        st.success("No governance gaps found when linting the catalogue against the policy.")
    tabs = st.tabs(["Agents", "Vendors (AI-006)", "Model profiles", "Model card (AI-007)"])
    with tabs[0]:
        st.dataframe([{"Agent": a["name"], "id": a["id"], "Kind": a["kind"], "Status": a["status"],
                       "Version": a["version"], "Controls": ", ".join(a["controls"]), "Tools": ", ".join(a["tools"]),
                       "Prompt": a.get("prompt") or "", "Model profile": a.get("model_profile") or "",
                       "Purpose": a["purpose"]} for a in cat["agents"]], hide_index=True, width="stretch")
        st.caption("Agents are read-only: their tools are executed by code, they cannot write data, change "
                   "policies or approve. Statuses and risk scores are computed by deterministic engines.")
    with tabs[1]:
        for key, v in cat["vendors"].items():
            a = v["assessment"]
            with st.container(border=True):
                st.markdown(f"**{v['name']}** (`{key}`) · {v['hosting'].replace('_', ' ')}  \n"
                            f"`{a['reference']}` **{a['status'].replace('_', ' ')}** · assessed {a['assessed_on']} · "
                            f"next review {a['next_review']}")
                st.markdown("\n".join(f"- {c}" for c in a["conditions"]))
    with tabs[2]:
        st.dataframe([{"profile": k, **v} for k, v in cat["model_profiles"].items()], hide_index=True, width="stretch")
    with tabs[3]:
        card = call(client.get, "/catalogue/model-card")
        if card:
            st.markdown(card["markdown"])
