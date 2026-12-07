"""LLM client factory - the only place the platform talks to a model provider.

Agents never build their own clients: they ask for a model *profile* from the
catalogue. This keeps provider, model, fallbacks, temperature and the
data-classification ceiling under central control (AI-002, AI-006).
"""

from __future__ import annotations

from functools import lru_cache

from langchain_core.language_models import BaseChatModel
from langchain_core.runnables import Runnable
from langchain_openai import ChatOpenAI

from app.shared.catalogue import get_catalogue
from app.shared.catalogue.schema import ModelProfile
from app.shared.config import get_settings
from app.shared.errors import ConfigurationError, LLMNotConfiguredError


def get_model_profile(name: str) -> ModelProfile:
    profile = get_catalogue().catalogue.model_profiles.get(name)
    if profile is None:
        raise ConfigurationError(f"Unknown model profile '{name}'.")
    return profile


def _build_chat_model(model: str, profile: ModelProfile, temperature: float | None) -> ChatOpenAI:
    s = get_settings()
    if not s.llm_configured:
        raise LLMNotConfiguredError("OPENROUTER_API_KEY is not set.")
    return ChatOpenAI(
        model=model,
        base_url=s.openrouter_base_url,
        api_key=s.openrouter_api_key,  # SecretStr - never logged
        temperature=profile.temperature if temperature is None else temperature,
        max_completion_tokens=profile.max_tokens,
        timeout=s.llm_timeout_seconds,
        max_retries=s.llm_max_retries,
        default_headers={"HTTP-Referer": s.openrouter_app_url, "X-Title": s.app_name},
    )


@lru_cache(maxsize=32)
def get_chat_model(profile_name: str = "default", *, temperature: float | None = None) -> BaseChatModel:
    """Primary model for the profile (no fallbacks) - use when you need
    ``.bind_tools`` / ``.with_structured_output`` on a single model."""
    profile = get_model_profile(profile_name)
    return _build_chat_model(profile.model, profile, temperature)


def get_llm(profile_name: str = "default", *, temperature: float | None = None) -> Runnable:
    """Primary model wrapped with the profile's fallback chain - use for plain calls."""
    profile = get_model_profile(profile_name)
    primary = get_chat_model(profile_name, temperature=temperature)
    if not profile.fallbacks:
        return primary
    fallbacks = [_build_chat_model(m, profile, temperature) for m in profile.fallbacks]
    return primary.with_fallbacks(fallbacks)
