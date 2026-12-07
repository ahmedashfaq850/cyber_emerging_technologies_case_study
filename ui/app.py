"""Acme AI Security & Compliance Analyst - Streamlit entry point.

    uv run streamlit run ui/app.py

Navigation is built from the signed-in user's permissions: a page is only
registered if the user may see it. The API enforces the same rules again - the
UI is a convenience, never the security boundary.
"""

from __future__ import annotations

import functools
import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # allow `ui.` imports under streamlit

from ui.components.layout import apply_styles, sidebar_identity
from ui.core import session
from ui.core.api_client import ApiError
from ui.views import (
    account,
    admin_users,
    assessment,
    audit,
    catalogue,
    home,
    login,
    new_project,
    policies,
    projects,
)

st.set_page_config(page_title="Acme AI Security & Compliance Analyst", page_icon="🛡️", layout="wide")
apply_styles()

# (section, title, callable, icon, url, any-of permissions; empty = every signed-in user, hidden)
PAGES = [
    ("Workspace", "Dashboard", home.render, ":material/dashboard:", "dashboard", (), False),
    ("Workspace", "New assessment", new_project.render, ":material/add_circle:", "new", ("projects:create",), False),
    ("Workspace", "Projects", projects.render, ":material/folder_open:", "projects", ("projects:read",), False),
    ("Workspace", "Assessment", assessment.render, ":material/fact_check:", "assessment", ("projects:read",), True),
    ("Governance", "Policies", policies.render, ":material/policy:", "policies", ("policies:read",), False),
    ("Governance", "AI Catalogue", catalogue.render, ":material/inventory_2:", "catalogue", ("catalogue:read",),
     False),
    ("Governance", "Audit Trail", audit.render, ":material/receipt_long:", "audit", ("audit:read",), False),
    ("Administration", "Users & Access", admin_users.render, ":material/manage_accounts:", "users",
     ("users:read",), False),
    ("Account", "My Account", account.render, ":material/person:", "account", (), False),
]


def main() -> None:
    try:
        identity = session.refresh_identity()
    except ApiError as exc:
        st.error(f"The API is unavailable: {exc.message}")
        st.stop()

    if identity is None:
        # Every known URL renders the sign-in form, so a deep link lands back on its page after login.
        login_pages = [st.Page(functools.partial(login.render), title="Sign in", icon=":material/login:",
                               url_path=url, default=url == "dashboard") for *_, url, _p, _h in PAGES]
        st.navigation(login_pages, position="hidden").run()
        return

    if identity["user"].get("must_change_password"):
        sidebar_identity()
        st.navigation([st.Page(account.render, title="My Account", url_path="account")], position="hidden").run()
        return

    sections: dict[str, list[st.Page]] = {}
    registry: dict[str, st.Page] = {}
    for section, title, fn, icon, url, perms, hidden in PAGES:
        if perms and not session.has_any(*perms):
            continue
        page = st.Page(fn, title=title, icon=icon, url_path=url, default=url == "dashboard",
                       visibility="hidden" if hidden else "visible")
        registry[url] = page
        sections.setdefault(section, []).append(page)
    st.session_state["_pages"] = registry
    sidebar_identity()
    st.navigation(sections).run()


main()
