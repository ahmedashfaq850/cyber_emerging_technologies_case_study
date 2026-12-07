"""Domain error hierarchy.

Services raise these; the API layer maps them to HTTP responses in one place
(app/api/errors.py). Messages are safe to show to end users - never put secrets,
stack traces or raw user input in them.
"""

from __future__ import annotations

from typing import Any


class AppError(Exception):
    status_code: int = 500
    code: str = "internal_error"
    message: str = "An unexpected error occurred."

    def __init__(self, message: str | None = None, *, details: dict[str, Any] | None = None) -> None:
        self.message = message or self.message
        self.details = details or {}
        super().__init__(self.message)


class AuthenticationError(AppError):
    status_code = 401
    code = "authentication_failed"
    message = "Invalid credentials or session."


class AccountLockedError(AppError):
    status_code = 423
    code = "account_locked"
    message = "Account is temporarily locked after repeated failed sign-ins."


class PermissionDeniedError(AppError):
    status_code = 403
    code = "permission_denied"
    message = "You do not have permission to perform this action."


class NotFoundError(AppError):
    status_code = 404
    code = "not_found"
    message = "Resource not found."


class ConflictError(AppError):
    status_code = 409
    code = "conflict"
    message = "The request conflicts with the current state."


class ValidationFailedError(AppError):
    status_code = 422
    code = "validation_failed"
    message = "The request is invalid."


class GuardrailBlockedError(AppError):
    status_code = 422
    code = "guardrail_blocked"
    message = "The request was blocked by a security guardrail."


class DataPolicyViolationError(AppError):
    status_code = 403
    code = "data_policy_violation"
    message = "The data classification of this request is not allowed for the selected model."


class AgentUnavailableError(AppError):
    status_code = 423
    code = "agent_unavailable"
    message = "This AI agent is not available (suspended or retired)."


class AgentNotImplementedError(AppError):
    status_code = 501
    code = "agent_not_implemented"
    message = "This AI agent is registered but not implemented yet."


class LLMNotConfiguredError(AppError):
    status_code = 503
    code = "llm_not_configured"
    message = "The LLM provider is not configured."


class ConfigurationError(AppError):
    status_code = 500
    code = "configuration_error"
    message = "Server configuration is invalid."
