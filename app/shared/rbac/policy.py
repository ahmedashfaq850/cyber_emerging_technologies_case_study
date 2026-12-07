"""RBAC policy model, loaded from config/rbac.yaml."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.shared.config import get_settings
from app.shared.errors import ConfigurationError


class RoleDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    description: str
    department: str
    privileged: bool = False
    permissions: list[str] = Field(min_length=1)


class RBACPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int
    permissions: dict[str, str]
    roles: dict[str, RoleDefinition]

    @model_validator(mode="after")
    def _permissions_exist(self) -> RBACPolicy:
        for role, definition in self.roles.items():
            unknown = set(definition.permissions) - set(self.permissions)
            if unknown:
                raise ValueError(f"role '{role}' references unknown permissions: {sorted(unknown)}")
        return self

    def permissions_for(self, roles: list[str]) -> set[str]:
        return {p for r in roles if r in self.roles for p in self.roles[r].permissions}


def load_rbac_policy(path: Path) -> RBACPolicy:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return RBACPolicy.model_validate(raw)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ConfigurationError(f"Invalid RBAC policy at {path}: {exc}") from exc


@lru_cache
def get_rbac_policy() -> RBACPolicy:
    return load_rbac_policy(get_settings().rbac_path)
