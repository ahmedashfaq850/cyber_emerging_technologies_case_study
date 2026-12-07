from __future__ import annotations

import streamlit as st

from ui.components.widgets import ROLE_LABELS, page_header, show_api_error
from ui.core import session
from ui.core.api_client import ApiError


def _create_user(client, roles: list[str], departments: list[str]) -> None:  # type: ignore[no-untyped-def]
    with st.form("create_user", clear_on_submit=True, border=True):
        c1, c2 = st.columns(2)
        username = c1.text_input("Username", help="lower-case, e.g. jane.doe")
        full_name = c2.text_input("Full name")
        email = c1.text_input("Email")
        department = c2.selectbox("Department", departments)
        new_roles = st.multiselect("Roles", roles, format_func=lambda r: ROLE_LABELS.get(r, r))
        password = st.text_input("Temporary password", type="password",
                                 help="12+ chars, upper/lower case, digit, symbol. User must change it at sign-in.")
        if st.form_submit_button("Create user", type="primary"):
            try:
                client.post("/users", {"username": username.strip().lower(), "full_name": full_name,
                                       "email": email, "department": department, "roles": new_roles,
                                       "password": password})
                st.success(f"User {username} created.")
            except ApiError as exc:
                show_api_error(exc)


def _manage_user(client, user: dict, roles: list[str], departments: list[str]) -> None:  # type: ignore[no-untyped-def]
    uid = user["id"]
    with st.form(f"roles_{uid}", border=False):
        chosen = st.multiselect("Roles", roles, default=user["roles"], format_func=lambda r: ROLE_LABELS.get(r, r))
        if st.form_submit_button("Save roles"):
            try:
                client.put(f"/users/{uid}/roles", {"roles": chosen})
                st.success("Roles updated.")
                st.rerun()
            except ApiError as exc:
                show_api_error(exc)
    if set(user["roles"]) & {"security_analyst", "governance_approver"}:
        with st.form(f"scopes_{uid}", border=False):
            scopes = st.multiselect("Review scope (departments)", departments, default=user.get("scopes", []),
                                    help="Data-level access: which departments' projects this reviewer sees.")
            if st.form_submit_button("Save scope"):
                try:
                    client.put(f"/users/{uid}/scopes", {"departments": scopes})
                    st.success("Scope updated.")
                    st.rerun()
                except ApiError as exc:
                    show_api_error(exc)
    c1, c2, c3 = st.columns(3)
    label = "Deactivate" if user["is_active"] else "Activate"
    if c1.button(label, key=f"active_{uid}", width="stretch"):
        try:
            client.patch(f"/users/{uid}", {"is_active": not user["is_active"]})
            st.rerun()
        except ApiError as exc:
            show_api_error(exc)
    if c2.button("Unlock", key=f"unlock_{uid}", disabled=not user["is_locked"], width="stretch"):
        try:
            client.post(f"/users/{uid}/unlock")
            st.rerun()
        except ApiError as exc:
            show_api_error(exc)
    with c3.popover("Reset password", width="stretch"):
        temp = st.text_input("Temporary password", type="password", key=f"pw_{uid}")
        if st.button("Set", key=f"setpw_{uid}"):
            try:
                client.post(f"/users/{uid}/reset-password", {"new_password": temp})
                st.success("Password reset; all sessions revoked.")
            except ApiError as exc:
                show_api_error(exc)


def render() -> None:
    session.require("users:read")
    page_header("User & Access Management", "Identities, roles and least-privilege access (AI-005).", "👥")
    client = session.api()
    try:
        users = client.get("/users")
        role_defs = client.get("/roles")
        departments = [d["code"] for d in client.get("/departments")]
    except ApiError as exc:
        show_api_error(exc)
        return
    roles = [r["name"] for r in role_defs]
    can_manage = session.has("users:manage")

    tab_users, tab_roles = st.tabs(["Users", "Roles & permissions"])
    with tab_users:
        st.dataframe(users, hide_index=True, width="stretch",
                     column_order=["username", "full_name", "department", "roles", "scopes", "is_active", "is_locked",
                                   "must_change_password", "last_login_at"])
        if can_manage:
            with st.expander("➕ Create user"):
                _create_user(client, roles, departments)
            st.markdown("#### Manage a user")
            selected = st.selectbox("User", users, format_func=lambda u: f"{u['username']} - {u['full_name']}")
            if selected:
                _manage_user(client, selected, roles, departments)
    with tab_roles:
        st.caption("Defined in config/rbac.yaml. The admin manages identities and assignments but cannot review "
                   "or approve, and reads findings only through audited break-glass (separation of duties).")
        st.dataframe(role_defs, hide_index=True, width="stretch")
