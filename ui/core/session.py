"""Authentication state for the Streamlit session.

The bearer token lives only in server-side ``st.session_state`` (never in the
URL or browser storage). Identity and permissions are re-fetched from the API on
every rerun, so revoked sessions, disabled users and role changes apply at once.
"""

from __future__ import annotations

import contextlib
from typing import Any

import streamlit as st

from ui.core.api_client import ApiClient, ApiError

_TOKEN = "auth_token"
_ME = "auth_me"
_FLASH = "auth_flash"


def api() -> ApiClient:
    return ApiClient(st.session_state.get(_TOKEN))


def login(username: str, password: str) -> None:
    data = ApiClient().post("/auth/login", {"username": username, "password": password})
    st.session_state[_TOKEN] = data["access_token"]
    st.session_state[_ME] = data["me"]


def logout(message: str | None = None) -> None:
    token = st.session_state.get(_TOKEN)
    if token:
        # An already expired/revoked token is fine - local sign-out still proceeds.
        with contextlib.suppress(ApiError):
            ApiClient(token).post("/auth/logout")
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    if message:
        st.session_state[_FLASH] = message


def refresh_identity() -> dict[str, Any] | None:
    """Return the current identity, or None (and clear state) if the session is gone."""
    if not st.session_state.get(_TOKEN):
        return None
    try:
        st.session_state[_ME] = api().get("/auth/me")
    except ApiError as exc:
        if exc.status == 401:
            logout("Your session has ended. Please sign in again.")
            return None
        raise
    return st.session_state[_ME]


def me() -> dict[str, Any]:
    return st.session_state.get(_ME) or {}


def permissions() -> set[str]:
    return set(me().get("permissions", []))


def has(permission: str) -> bool:
    return permission in permissions()


def has_any(*perms: str) -> bool:
    return bool(permissions() & set(perms))


def require(*perms: str) -> None:
    """Page-level guard (defence in depth - the API enforces the same rule)."""
    if not has_any(*perms):
        st.error("You do not have access to this page.")
        st.stop()


def pop_flash() -> str | None:
    return st.session_state.pop(_FLASH, None)
