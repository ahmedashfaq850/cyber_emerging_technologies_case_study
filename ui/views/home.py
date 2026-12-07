"""Role-aware dashboard: work queue first, then the metrics the caller may see."""

from __future__ import annotations

import streamlit as st

from ui.components.widgets import ROLE_LABELS, badge, call, kpi_row, label, page_header
from ui.core import session


def render() -> None:
    me = session.me()
    user = me["user"]
    roles = ", ".join(ROLE_LABELS.get(r, r) for r in user["roles"])
    page_header(f"Welcome, {user['full_name'].split()[0]}", f"{roles} · {me.get('department_name') or ''}", "🏠")
    summary = call(session.api().get, "/dashboard/summary")
    if summary is None:
        return

    st.markdown("#### Your work queue")
    queue = summary.get("work_queue", [])
    if not queue:
        st.caption("Nothing is waiting for you.")
    for item in queue:
        with st.container(border=True):
            c1, c2 = st.columns([4, 1])
            c1.markdown(f"**{item['ref']}** {item['name']}  \n{item['action']}")
            if c2.button("Open", key=f"q_{item['project_id']}_{item['action']}", width="stretch"):
                st.switch_page(st.session_state["_pages"]["assessment"], query_params={"project": item["project_id"]})

    by_status = summary["projects"]["by_status"]
    st.markdown("#### Projects you can see")
    kpi_row([("Total", summary["projects"]["total"], None),
             ("In analysis / waiting on owner", by_status.get("ANALYSING", 0) + by_status.get("NEEDS_INFO", 0), None),
             ("In review", by_status.get("SECURITY_REVIEW", 0) + by_status.get("GOVERNANCE_REVIEW", 0), None),
             ("Decided", sum(by_status.get(s, 0) for s in ("APPROVED", "APPROVED_WITH_CONDITIONS", "REJECTED")),
              None)])
    if "owner" in summary:
        kpi_row([("My projects", summary["owner"]["my_projects"], None),
                 ("Questions waiting for me", summary["owner"]["open_questions"], None),
                 ("Unread notifications", summary["unread_notifications"], None)])

    if summary.get("risk"):
        c1, c2 = st.columns(2)
        with c1.container(border=True):
            st.markdown("**Risk level of latest assessments**")
            levels = summary["risk"]["by_level"]
            st.markdown("  ".join(f"{badge(k)} {levels[k]}" for k in ("Critical", "High", "Medium", "Low")
                                  if k in levels) or "No assessments yet.")
        with c2.container(border=True):
            st.markdown("**Escalations raised**")
            esc = summary["risk"]["escalations"]
            st.markdown("  ".join(f"`{k}` {v}" for k, v in sorted(esc.items())) or "None.")
    if summary.get("controls"):
        st.markdown("#### Control compliance across your projects (latest versions)")
        statuses = ["COMPLIANT", "PARTIALLY_COMPLIANT", "NON_COMPLIANT", "UNKNOWN", "NOT_APPLICABLE"]
        rows = [{"Control": code, **{label(s): counts.get(s, 0) for s in statuses}}
                for code, counts in summary["controls"].items()]
        st.dataframe(rows, hide_index=True, width="stretch")

    if "platform" in summary:
        p = summary["platform"]
        st.markdown("#### Platform governance (last 24h)")
        execs = p["agent_executions_24h"]
        kpi_row([("Agents registered", p["agents_registered"], "catalogue.yaml"),
                 ("Agent runs", sum(execs.values()), ", ".join(f"{k}: {v}" for k, v in execs.items()) or None),
                 ("Failed agent runs", execs.get("failed", 0), None), ("Tokens", p["tokens_24h"], None)])
        kpi_row([("Guardrail blocks", p["guardrail_blocks_24h"], None),
                 ("Access denied", p["access_denied_24h"], None), ("Failed sign-ins", p["failed_logins_24h"], None),
                 ("Catalogue warnings", p["compliance_warnings"], "Platform linted against its own policy")])
    if "identity" in summary:
        i = summary["identity"]
        kpi_row([("Users", i["users_total"], None), ("Active", i["users_active"], None),
                 ("Locked", i["users_locked"], None)])

    notes = call(session.api().get, "/notifications") or []
    if notes:
        st.markdown("#### Notifications")
        for n in notes[:8]:
            c1, c2 = st.columns([6, 1])
            c1.markdown(("🔵 " if not n["read"] else "") + f"{n['message']}  \n:gray[{n['at'][:16].replace('T', ' ')}]")
            if not n["read"] and c2.button("Mark read", key=f"n_{n['id']}"):
                call(session.api().post, f"/notifications/{n['id']}/read")
                st.rerun()
