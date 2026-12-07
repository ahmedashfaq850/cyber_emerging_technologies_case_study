from __future__ import annotations

import streamlit as st

from ui.components.widgets import badge, call, page_header
from ui.core import session


def render() -> None:
    session.require("policies:read")
    page_header("Policies", "Acme AI governance framework: core controls AI-001..AI-008 from the brief and "
                "extensions AI-009..AI-020, with evaluation criteria and required evidence.", "📜")
    client = session.api()
    fw = call(client.get, "/policies")
    if fw is None:
        return
    st.caption(f"Policy version **{fw['policy_version']}** · effective {fw['effective_from']}")
    tab_controls, tab_search, tab_versions = st.tabs(["Controls", "Knowledge base search", "Versions"])
    with tab_controls:
        for cat, title in (("core", "Core requirements (brief)"), ("extension", "Extensions")):
            st.markdown(f"#### {title}")
            for c in [c for c in fw["controls"] if c["category"] == cat]:
                with st.expander(f"{c['code']} · {c['name']}"):
                    st.markdown(f"{badge(c['severity'])} applies: `{c['applicability']}`  \n**{c['requirement']}**")
                    st.write(c["description"])
                    st.markdown("**Evaluation criteria**\n" + "\n".join(f"- {x}" for x in c["evaluation_criteria"]))
                    st.dataframe([{"Key": e["key"], "Evidence": e["label"], "Mandatory": e["mandatory"],
                                   "Clarification question": e.get("question") or ""}
                                  for e in c["required_evidence"]], hide_index=True, width="stretch")
    with tab_search:
        st.caption("The same hybrid retrieval the specialist agents use: exact control lookup plus vector (sqlite-vec) "
                   "and keyword (FTS5) search over guidance, fused with reciprocal rank fusion.")
        q = st.text_input("Search", placeholder="e.g. masking personal data before an external LLM")
        controls = st.multiselect("Limit to controls", [c["code"] for c in fw["controls"]])
        if q.strip():
            hits = call(client.get, "/policies/search", q=q, controls=",".join(controls)) or []
            for h in hits:
                st.markdown(f"**{h['chunk_id']}** · {h['via']} · score {h['score']}  \n{h['text'][:600]}")
    with tab_versions:
        st.dataframe(call(client.get, "/policies/versions") or [], hide_index=True, width="stretch")
        if session.has("policies:manage") and st.button("Re-sync policies.yaml and knowledge base"):
            out = call(client.post, "/policies/sync", success="Synced")
            if out:
                st.json(out)
