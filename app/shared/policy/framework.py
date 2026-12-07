"""Acme AI governance policy framework (config/policies.yaml), validated at start-up.

This is the authoritative definition of every control: requirement, evaluation
criteria, required evidence and the clarification question bank. It is synced
into ``governance_policies`` (versioned) and chunked into the knowledge base.
"""

from __future__ import annotations

import hashlib
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from app.shared.config import get_settings
from app.shared.errors import ConfigurationError

Effect = Literal["supports", "partial", "violates", "unknown"]
Severity = Literal["low", "medium", "high", "critical"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class QuestionOption(_Strict):
    text: str
    effect: Effect


class EvidenceItem(_Strict):
    key: str = Field(pattern=r"^[a-z][a-z0-9_]{1,48}$")
    label: str
    mandatory: bool
    question: str | None = None
    options: list[QuestionOption] = Field(default_factory=list)

    @model_validator(mode="after")
    def _question_has_options(self) -> EvidenceItem:
        if self.question and len(self.options) < 2:
            raise ValueError(f"evidence '{self.key}': a question needs at least two options")
        return self


class Control(_Strict):
    code: str = Field(pattern=r"^AI-\d{3}$")
    name: str
    category: Literal["core", "extension"]
    severity: Severity
    applicability: Literal["always", "external_ai"]
    requirement: str
    description: str
    evaluation_criteria: list[str] = Field(min_length=1)
    required_evidence: list[EvidenceItem] = Field(min_length=1)

    @property
    def mandatory_keys(self) -> list[str]:
        return [e.key for e in self.required_evidence if e.mandatory]

    def evidence(self, key: str) -> EvidenceItem | None:
        return next((e for e in self.required_evidence if e.key == key), None)


class PolicyFramework(_Strict):
    policy_version: str
    effective_from: date
    controls: list[Control]

    @model_validator(mode="after")
    def _unique(self) -> PolicyFramework:
        codes = [c.code for c in self.controls]
        if len(codes) != len(set(codes)):
            raise ValueError("duplicate control codes")
        core = {c.code for c in self.controls if c.category == "core"}
        expected = {f"AI-00{i}" for i in range(1, 9)}
        if core != expected:
            raise ValueError(f"core controls must be exactly AI-001..AI-008, got {sorted(core)}")
        return self

    def get(self, code: str) -> Control:
        for c in self.controls:
            if c.code == code:
                return c
        raise KeyError(code)

    @property
    def codes(self) -> list[str]:
        return [c.code for c in self.controls]


@lru_cache(maxsize=8)
def load_policy_framework(path: Path) -> tuple[PolicyFramework, str]:
    try:
        raw = path.read_bytes()
        return PolicyFramework.model_validate(yaml.safe_load(raw)), hashlib.sha256(raw).hexdigest()
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise ConfigurationError(f"Invalid policy framework at {path}: {exc}") from exc


def get_policy_framework() -> PolicyFramework:
    return load_policy_framework(get_settings().policies_path)[0]
