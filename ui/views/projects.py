from __future__ import annotations

import streamlit as st

from ui.components.widgets import badge, call, page_header
from ui.core import session

STATUSES = ["", "DRAFT", "ANALYSING", "NEEDS_INFO", "SECURITY_REVIEW", "GOVERNANCE_REVIEW", "APPROVED",
            "APPROVED_WITH_CONDITIONS", "REJECTED", "FAILED"]


def render() -> None:
    page_header("Projects", "AI projects you are allowed to see (your department, your submissions, or your "
                "review scope).", "📁")
    c1, c2 = st.columns([2, 1])
    status = c1.selectbox("Status", STATUSES, format_func=lambda s: s.replace("_", " ").title() if s else "All")
    mine = c2.toggle("Only my submissions", value="project_owner" in session.me()["user"]["roles"])
    data = call(session.api().get, "/projects", status=status, mine=str(mine).lower())
    if data is None:
        return
    st.caption(f"{data['total']} project(s)")
    for p in data["items"]:
        with st.container(border=True):
            c1, c2, c3, c4 = st.columns([4, 2, 2, 1])
            c1.markdown(f"**{p['ref']}** {p['project_name']}  \n:gray[{p['department_code'].replace('_', ' ')}"
                        f"{' · mine' if p['is_mine'] else ''}]")
            c2.markdown(badge(p["status"]))
            risk = p.get("risk")
            c3.markdown(f"{badge(risk['level'])} {risk['score']}/100 · v{risk['version']}" if risk else ":gray[-]")
            if c4.button("Open", key=f"open_{p['id']}", width="stretch"):
                st.switch_page(st.session_state["_pages"]["assessment"], query_params={"project": p["id"]})
