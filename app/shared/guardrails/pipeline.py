"""Guardrail pipeline: runs guards in order, stops at the first BLOCK, threads
redacted text through to later guards, and returns one auditable report."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache

from app.shared.config import get_settings
from app.shared.guardrails.base import Decision, Guard, GuardResult, Stage
from app.shared.guardrails.injection import InjectionRuleGuard, MLInjectionGuard
from app.shared.guardrails.pii import InputSizeGuard, PIIRedactor, RedactionResult, SecretLeakGuard


@dataclass
class GuardrailReport:
    stage: Stage
    text: str  # final (possibly redacted) text
    results: list[GuardResult] = field(default_factory=list)
    pii_mapping: dict[str, str] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        return any(r.decision is Decision.BLOCK for r in self.results)

    @property
    def redacted(self) -> bool:
        return bool(self.pii_mapping)

    @property
    def blocking_result(self) -> GuardResult | None:
        return next((r for r in self.results if r.decision is Decision.BLOCK), None)


@lru_cache
def get_pii_redactor() -> PIIRedactor:
    return PIIRedactor(spacy_model=get_settings().guardrail_spacy_model)


@lru_cache
def get_ml_injection_guard() -> MLInjectionGuard:
    return MLInjectionGuard()


def input_guards(*, max_chars: int | None = None) -> list[Guard]:
    """Input guards in order: size, secrets, injection rules (+ optional ML), PII last
    so injection checks see the original text."""
    s = get_settings()
    guards: list[Guard] = [InputSizeGuard(max_chars or s.guardrail_max_input_chars), SecretLeakGuard(),
                           InjectionRuleGuard()]
    if s.guardrail_ml_injection:
        guards.append(get_ml_injection_guard())
    if s.guardrail_pii_redaction:
        guards.append(get_pii_redactor())
    return guards


def output_guards() -> list[Guard]:
    return [SecretLeakGuard()]


def run_guards(text: str, guards: list[Guard], stage: Stage) -> GuardrailReport:
    report = GuardrailReport(stage=stage, text=text)
    for guard in guards:
        if isinstance(guard, PIIRedactor):
            redaction: RedactionResult = guard.redact(report.text)
            result = GuardResult(guard.name, Decision.REDACT if redaction.redacted else Decision.ALLOW,
                                 text=redaction.text,
                                 findings=[{"entity_counts": redaction.entity_counts}] if redaction.redacted else [])
            report.pii_mapping.update(redaction.mapping)
        else:
            result = guard.check(report.text)
        report.results.append(result)
        if result.decision is Decision.REDACT and result.text is not None:
            report.text = result.text
        if result.decision is Decision.BLOCK:
            break
    return report
