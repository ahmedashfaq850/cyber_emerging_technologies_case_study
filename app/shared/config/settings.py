"""Typed, validated application settings.

All configuration comes from environment variables (or ``.env``). Settings are
validated once at start-up so a misconfigured deployment fails fast instead of
failing on the first request.
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
_INSECURE_JWT_DEFAULT = "change-me-to-a-long-random-string-at-least-32-chars"


class Environment(StrEnum):
    LOCAL = "local"
    TEST = "test"
    STAGING = "staging"
    PRODUCTION = "production"


class CheckpointerBackend(StrEnum):
    REDIS = "redis"
    SQLITE = "sqlite"
    MEMORY = "memory"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Application ---------------------------------------------------------
    app_name: str = "Acme AI Security & Compliance Analyst"
    app_version: str = "1.0.0"
    app_env: Environment = Environment.LOCAL
    log_level: str = "INFO"
    log_json: bool = False

    # --- API -------------------------------------------------------------------
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    api_prefix: str = "/api/v1"
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:8501"])
    max_request_bytes: int = 256 * 1024

    # --- Security --------------------------------------------------------------
    jwt_secret: SecretStr = SecretStr(_INSECURE_JWT_DEFAULT)
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "acme-trusted-ai"
    access_token_ttl_minutes: int = Field(default=30, ge=5, le=24 * 60)
    login_max_attempts: int = Field(default=5, ge=1)
    lockout_minutes: int = Field(default=15, ge=1)
    password_min_length: int = Field(default=12, ge=8)
    rate_limit_default: str = "120/minute"
    rate_limit_login: str = "10/minute"

    # --- Storage ---------------------------------------------------------------
    database_url: str = f"sqlite:///{PROJECT_ROOT / 'data' / 'acme.db'}"
    redis_url: str = "redis://localhost:6379/0"
    redis_enabled: bool = True
    checkpointer_backend: CheckpointerBackend = CheckpointerBackend.REDIS
    checkpoint_sqlite_path: Path = PROJECT_ROOT / "data" / "checkpoints.db"

    # --- Registry files --------------------------------------------------------
    catalogue_path: Path = PROJECT_ROOT / "catalogue.yaml"
    rbac_path: Path = PROJECT_ROOT / "config" / "rbac.yaml"
    policies_path: Path = PROJECT_ROOT / "config" / "policies.yaml"
    knowledge_dir: Path = PROJECT_ROOT / "config" / "knowledge"
    risk_config_path: Path = PROJECT_ROOT / "config" / "risk.yaml"
    upload_dir: Path = PROJECT_ROOT / "data" / "uploads"
    seed_users_path: Path = PROJECT_ROOT / "config" / "seed_users.yaml"

    # --- LLM (OpenRouter) ------------------------------------------------------
    openrouter_api_key: SecretStr | None = None
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_app_url: str = "https://acme.example/trusted-ai"
    llm_timeout_seconds: float = 60.0
    llm_max_retries: int = 2

    # --- Guardrails ------------------------------------------------------------
    guardrail_max_input_chars: int = 20_000
    guardrail_pii_redaction: bool = True
    guardrail_spacy_model: str = "en_core_web_lg"
    guardrail_ml_injection: bool = False
    guardrail_warmup: bool = False

    # --- Assessment engine -------------------------------------------------------
    llm_mode: str = Field(default="live", pattern="^(live|stub)$")  # stub = deterministic agents (tests, offline)
    embedding_backend: str = Field(default="fastembed", pattern="^(fastembed|hash)$")
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    max_upload_bytes: int = 10 * 1024 * 1024
    max_clarification_rounds: int = Field(default=2, ge=0, le=5)
    assessment_workers: int = Field(default=2, ge=1, le=8)
    assessment_sync: bool = False  # run the graph inline (tests); default is a background worker pool

    # --- Observability ---------------------------------------------------------
    phoenix_enabled: bool = True
    phoenix_collector_endpoint: str = "http://localhost:6006/v1/traces"
    phoenix_project_name: str = "acme-trusted-ai"

    # --- Seeding ---------------------------------------------------------------
    seed_demo_password: SecretStr | None = None

    @property
    def is_production(self) -> bool:
        return self.app_env in (Environment.STAGING, Environment.PRODUCTION)

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def llm_configured(self) -> bool:
        return bool(self.openrouter_api_key and self.openrouter_api_key.get_secret_value())

    @model_validator(mode="after")
    def _validate_security(self) -> Settings:
        secret = self.jwt_secret.get_secret_value()
        if self.is_production and (secret == _INSECURE_JWT_DEFAULT or len(secret) < 32):
            raise ValueError("JWT_SECRET must be set to a random value of 32+ characters outside local/test")
        if self.is_production and "*" in self.cors_origins:
            raise ValueError("Wildcard CORS origins are not allowed outside local/test")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
