from __future__ import annotations

import streamlit as st

from ui.components.widgets import page_header, show_api_error
from ui.core import session
from ui.core.api_client import ApiError


def render() -> None:
    session.require("audit:read")
    page_header("Audit Trail", "Append-only, hash-chained record of every security-relevant event (AI-004).", "🧾")
    client = session.api()

    left, right = st.columns([3, 1])
    with right:
        if session.has("audit:read_all") and st.button("Verify integrity", icon=":material/verified:", width="stretch"):
            try:
                result = client.get("/audit/verify")
                if result["valid"]:
                    st.success(f"Chain intact - {result['events_checked']} events verified.")
                else:
                    st.error(f"Chain broken at event #{result['first_broken_id']}.")
            except ApiError as exc:
                show_api_error(exc)

    with left:
        c1, c2, c3 = st.columns(3)
        action = c1.selectbox("Action", ["", "project.", "assessment.", "agent.", "clarification.", "review.",
                                         "governance.", "findings.", "guardrail.", "document.", "report.", "auth.",
                                         "authz.", "user.", "policy.", "system."],
                              format_func=lambda x: x or "All")
        outcome = c2.selectbox("Outcome", ["", "success", "denied", "failure", "blocked"],
                               format_func=lambda x: x or "All")
        actor = c3.text_input("Actor username", max_chars=64)

    page_size = 50
    page = st.number_input("Page", min_value=1, value=1, step=1)
    try:
        data = client.get("/audit/events", action=action, outcome=outcome, actor=actor.strip().lower(),
                          limit=page_size, offset=(page - 1) * page_size)
    except ApiError as exc:
        show_api_error(exc)
        return
    st.caption(f"{data['total']} matching events")
    st.dataframe(data["items"], hide_index=True, width="stretch",
                 column_order=["id", "occurred_at", "actor_username", "action", "outcome", "resource_type",
                               "resource_id", "department_code", "details", "request_id"])
    if not session.has("audit:read_all"):
        st.caption("You see events for the departments you review and your own actions.")
