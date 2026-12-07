"""Data-egress policy: may this project's data go to this model profile? (AI-002 / AI-006)

The project's declared classification is compared with the model profile's
ceiling. Data above the ceiling may leave Acme only when PII redaction ran on
every source the agent reads (it always does in the assessment pipeline, but
the rule is enforced here so a future code path cannot skip it).
"""

from __future__ import annotations

from app.shared.catalogue.schema import DataClassification, ModelProfile
from app.shared.errors import DataPolicyViolationError


def enforce_data_policy(classification: str | None, profile: ModelProfile, *, redaction_applied: bool) -> bool:
    """Return True when the egress needed redaction to be allowed; raise when it is not allowed."""
    try:
        level = DataClassification(classification or "internal")
    except ValueError:
        level = DataClassification.CONFIDENTIAL  # unknown -> treat as confidential
    if level.rank <= profile.max_data_classification.rank:
        return False
    if redaction_applied:
        return True
    raise DataPolicyViolationError(
        f"'{level}' data cannot be sent to model '{profile.model}' (limit "
        f"'{profile.max_data_classification}') without redaction.")
