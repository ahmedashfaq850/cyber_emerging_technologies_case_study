"""Reusable UI components. User- and model-provided text is always rendered as
markdown text or in data tables - never as raw HTML."""

from __future__ import annotations

from typing import Any

import streamlit as st

from ui.core.api_client import ApiError

ROLE_LABELS = {"admin": "Platform Admin", "project_owner": "Project Owner", "security_analyst": "Security Analyst",
               "governance_approver": "Governance Approver"}

COLORS = {
    # compliance
    "COMPLIANT": "green", "PARTIALLY_COMPLIANT": "orange", "NON_COMPLIANT": "red", "UNKNOWN": "gray",
    "NOT_APPLICABLE": "blue",
    # risk
    "Low": "green", "Medium": "orange", "High": "red", "Critical": "violet",
    # project / assessment status
    "DRAFT": "gray", "SUBMITTED": "blue", "ANALYSING": "blue", "NEEDS_INFO": "orange", "SECURITY_REVIEW": "violet",
    "GOVERNANCE_REVIEW": "violet", "APPROVED": "green", "APPROVED_WITH_CONDITIONS": "green", "REJECTED": "red",
    "FAILED": "red",
    # severity
    "critical": "violet", "high": "red", "medium": "orange", "low": "green", "info": "gray",
}
STATUS_LABELS = {"NEEDS_INFO": "Needs information", "SECURITY_REVIEW": "Security review",
                 "GOVERNANCE_REVIEW": "Governance review", "APPROVED_WITH_CONDITIONS": "Approved with conditions",
                 "PARTIALLY_COMPLIANT": "Partially compliant", "NON_COMPLIANT": "Non-compliant",
                 "NOT_APPLICABLE": "Not applicable"}


def label(value: str | None) -> str:
    if not value:
        return "-"
    return STATUS_LABELS.get(value, value.replace("_", " ").capitalize() if value.isupper() else value)


def badge(value: str | None, color: str | None = None) -> str:
    return f":{color or COLORS.get(value or '', 'gray')}-badge[{label(value)}]"


def page_header(title: str, subtitle: str, icon: str = "") -> None:
    st.markdown(f"## {icon} {title}".strip())
    st.caption(subtitle)


def show_api_error(exc: ApiError) -> None:
    ref = f" · ref `{exc.request_id}`" if exc.request_id else ""
    if exc.status == 403:
        st.warning(f"🔒 {exc.message}{ref}")
    elif exc.status == 409:
        st.warning(f"⛔ {exc.message}{ref}")
    elif exc.status == 422 and exc.details:
        st.error(f"{exc.message}{ref}")
        st.dataframe(exc.details, hide_index=True, width="stretch")
    else:
        st.error(f"{exc.message}{ref}")


def call(fn: Any, *args: Any, success: str | None = None, **kwargs: Any) -> Any:
    """Run an API call, show errors inline, return None on failure."""
    try:
        result = fn(*args, **kwargs)
    except ApiError as exc:
        show_api_error(exc)
        return None
    if success:
        st.toast(success, icon="✅")
    return result


def kpi_row(items: list[tuple[str, Any, str | None]]) -> None:
    cols = st.columns(len(items))
    for col, (name, value, help_text) in zip(cols, items, strict=True):
        col.metric(name, value, help=help_text, border=True)


def open_assessment(assessment_id: int | None, project_id: int | None = None) -> None:
    params = {"assessment": str(assessment_id)} if assessment_id else {"project": str(project_id)}
    st.switch_page(st.session_state["_pages"]["assessment"], query_params=params)
