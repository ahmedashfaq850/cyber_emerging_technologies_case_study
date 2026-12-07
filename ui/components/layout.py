from __future__ import annotations

import streamlit as st

from ui.components.widgets import ROLE_LABELS
from ui.core import session

# Static CSS only - user-provided values are never rendered as raw HTML.
CSS = """
<style>
  .block-container { padding-top: 2rem; max-width: 1200px; }
</style>
"""


def apply_styles() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def sidebar_identity() -> None:
    user = session.me().get("user", {})
    with st.sidebar:
        dept = session.me().get("department_name") or user.get("department", "")
        st.markdown(f"**{user.get('full_name', '')}**  \n`{user.get('username', '')}` · {dept}")
        st.markdown(" ".join(f":blue-badge[{ROLE_LABELS.get(r, r)}]" for r in user.get("roles", [])))
        if user.get("scopes"):
            st.caption("Reviews: " + ", ".join(x.replace("_", " ") for x in user["scopes"]))
        if st.button("Sign out", icon=":material/logout:", width="stretch"):
            session.logout("You have been signed out.")
            st.rerun()
        st.caption("Acme AI Security & Compliance Analyst · v1.0.0")
