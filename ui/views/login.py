from __future__ import annotations

import streamlit as st

from ui.core import session
from ui.core.api_client import ApiError


def render() -> None:
    flash = session.pop_flash()
    _, center, _ = st.columns([1, 1.4, 1])
    with center:
        st.markdown("## 🛡️ AI Security & Compliance Analyst")
        st.caption("Acme Corporation · evidence-based assessment of proposed AI applications against AI-001..AI-020.")
        if flash:
            st.info(flash)
        with st.form("login", border=True):
            username = st.text_input("Username", autocomplete="username")
            password = st.text_input("Password", type="password", autocomplete="current-password")
            submitted = st.form_submit_button("Sign in", type="primary", width="stretch")
        if submitted:
            if not username or not password:
                st.warning("Enter your username and password.")
                return
            try:
                session.login(username, password)
            except ApiError as exc:
                if exc.code == "rate_limited":
                    st.error("Too many sign-in attempts. Wait a minute and try again.")
                elif exc.code == "account_locked":
                    st.error("This account is temporarily locked. Contact a platform administrator.")
                else:
                    st.error(exc.message)
                return
            st.rerun()
        st.caption("Access is role-based and every sign-in is recorded in the audit trail (AI-004, AI-005).")
