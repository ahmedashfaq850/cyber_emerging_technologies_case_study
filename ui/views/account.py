from __future__ import annotations

import streamlit as st

from ui.components.widgets import page_header, show_api_error
from ui.core import session
from ui.core.api_client import ApiError


def render() -> None:
    page_header("My Account", "Your identity, permissions and password.", "👤")
    me = session.me()
    user = me["user"]
    if user.get("must_change_password"):
        st.warning("You must change your temporary password before using the workspace.")

    c1, c2 = st.columns(2)
    with c1.container(border=True):
        st.markdown(f"**{user['full_name']}**  \n{user['email']}  \nDepartment: {user['department']}")
        st.markdown("**Permissions**  \n" + " ".join(f"`{p}`" for p in me["permissions"]))
    with c2.form("change_password", clear_on_submit=True, border=True):
        current = st.text_input("Current password", type="password")
        new = st.text_input("New password", type="password",
                            help="12+ chars with upper/lower case, a digit and a symbol.")
        confirm = st.text_input("Confirm new password", type="password")
        if st.form_submit_button("Change password", type="primary"):
            if new != confirm:
                st.error("New passwords do not match.")
            else:
                try:
                    session.api().post("/auth/change-password",
                                       {"current_password": current, "new_password": new})
                    st.success("Password changed. Other sessions were signed out.")
                    session.refresh_identity()
                except ApiError as exc:
                    show_api_error(exc)
