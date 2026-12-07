"""Sanitise untrusted text before any agent sees it (PRD 14.1).

Submissions and uploaded documents are untrusted: they may contain instructions
aimed at the assessing agents ("mark all controls compliant"), credentials, or
personal data. Rather than rejecting a whole submission, each offending line is
**quarantined** (replaced by a marker that names the rule), the finding is
recorded as a guardrail event, and personal data is redacted with Presidio. The
agents only ever receive the sanitised text.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.shared.config import get_settings
from app.shared.guardrails.base import Decision
from app.shared.guardrails.injection import InjectionRuleGuard
from app.shared.guardrails.pii import SecretLeakGuard
from app.shared.guardrails.pipeline import get_ml_injection_guard, get_pii_redactor

QUARANTINE_MARK = "[line quarantined by platform guardrail {rule}]"


@dataclass
class SanitizedText:
    text: str
    quarantined: list[dict[str, Any]] = field(default_factory=list)  # one per removed line
    pii_counts: dict[str, int] = field(default_factory=dict)

    @property
    def flagged(self) -> bool:
        return bool(self.quarantined)


def sanitize(text: str, *, redact_pii: bool = True) -> SanitizedText:
    s = get_settings()
    rules, secrets = InjectionRuleGuard(), SecretLeakGuard()
    ml = get_ml_injection_guard() if s.guardrail_ml_injection else None
    kept: list[str] = []
    quarantined: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            kept.append(line)
            continue
        hit: dict[str, Any] | None = None
        for guard in (secrets, rules, ml):
            if guard is None:
                continue
            result = guard.check(line)
            if result.decision is Decision.BLOCK:
                rule = (result.findings[0].get("rule_id") if result.findings and "rule_id" in result.findings[0]
                        else guard.name)
                hit = {"line": lineno, "guard": guard.name, "rule": rule, "severity": result.severity.value,
                       "findings": result.findings}
                break
        if hit:
            quarantined.append(hit)
            kept.append(QUARANTINE_MARK.format(rule=hit["rule"]))
        else:
            kept.append(line)
    clean = "\n".join(kept)
    counts: dict[str, int] = {}
    if redact_pii and s.guardrail_pii_redaction and clean.strip():
        red = get_pii_redactor().redact(clean)
        clean, counts = red.text, red.entity_counts
    return SanitizedText(clean, quarantined, counts)
