"""Guardrail contracts shared by every guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol


class Decision(StrEnum):
    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Stage(StrEnum):
    INPUT = "input"
    OUTPUT = "output"


@dataclass
class GuardResult:
    guard: str
    decision: Decision
    severity: Severity = Severity.INFO
    text: str | None = None  # replacement text when decision is REDACT
    findings: list[dict[str, Any]] = field(default_factory=list)
    message: str | None = None


class Guard(Protocol):
    name: str

    def check(self, text: str) -> GuardResult: ...
