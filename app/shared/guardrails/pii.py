"""PII detection and reversible redaction with Microsoft Presidio (AI-002).

Personal data is replaced with typed placeholders (``<PERSON_1>``) before any
prompt leaves Acme. The placeholder -> value map stays in process memory for the
current request only (never logged or stored), so a domain can restore names in
a draft reply that a human reviews.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Any

from app.shared.guardrails.base import Decision, GuardResult, Severity
from app.shared.observability.logging import get_logger

log = get_logger(__name__)

DEFAULT_ENTITIES = (
    "PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "US_SSN",
    "US_BANK_NUMBER", "IP_ADDRESS", "ACME_ACCOUNT_NUMBER",
)


@dataclass
class RedactionResult:
    text: str
    mapping: dict[str, str] = field(default_factory=dict)  # placeholder -> original (in-memory only)
    entity_counts: dict[str, int] = field(default_factory=dict)

    @property
    def redacted(self) -> bool:
        return bool(self.mapping)


def restore(text: str, mapping: dict[str, str]) -> str:
    for placeholder, original in mapping.items():
        text = text.replace(placeholder, original)
    return text


class PIIRedactor:
    name = "pii_redaction"

    def __init__(self, spacy_model: str = "en_core_web_lg", score_threshold: float = 0.5,
                 entities: tuple[str, ...] = DEFAULT_ENTITIES) -> None:
        self._spacy_model = spacy_model
        self._threshold = score_threshold
        self._entities = list(entities)
        self._analyzer: Any = None
        self._lock = threading.Lock()

    def _get_analyzer(self) -> Any:
        if self._analyzer is None:
            with self._lock:
                if self._analyzer is None:
                    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
                    from presidio_analyzer.nlp_engine import NlpEngineProvider

                    nlp = NlpEngineProvider(nlp_configuration={
                        "nlp_engine_name": "spacy",
                        "models": [{"lang_code": "en", "model_name": self._spacy_model}],
                    }).create_engine()
                    analyzer = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
                    # Acme-specific identifier: account numbers like ACC-12345678
                    analyzer.registry.add_recognizer(PatternRecognizer(
                        supported_entity="ACME_ACCOUNT_NUMBER",
                        patterns=[Pattern("acme_account", r"\bACC-?\d{6,10}\b", 0.85)],
                        context=["account", "acct"],
                    ))
                    self._analyzer = analyzer
                    log.info("guardrail.presidio_loaded", model=self._spacy_model)
        return self._analyzer

    def warmup(self) -> None:
        self._get_analyzer().analyze(text="warm up", language="en")

    def redact(self, text: str) -> RedactionResult:
        results = self._get_analyzer().analyze(
            text=text, language="en", entities=self._entities, score_threshold=self._threshold,
        )
        # Resolve overlaps: keep the highest-scoring, then longest span.
        chosen: list[Any] = []
        for r in sorted(results, key=lambda r: (-r.score, -(r.end - r.start))):
            if all(r.end <= c.start or r.start >= c.end for c in chosen):
                chosen.append(r)
        chosen.sort(key=lambda r: r.start)

        mapping: dict[str, str] = {}
        by_value: dict[tuple[str, str], str] = {}
        counts: dict[str, int] = {}
        out, cursor = [], 0
        for r in chosen:
            value = text[r.start:r.end]
            key = (r.entity_type, value)
            if key not in by_value:
                counts[r.entity_type] = counts.get(r.entity_type, 0) + 1
                by_value[key] = f"<{r.entity_type}_{counts[r.entity_type]}>"
                mapping[by_value[key]] = value
            out.append(text[cursor:r.start])
            out.append(by_value[key])
            cursor = r.end
        out.append(text[cursor:])
        return RedactionResult("".join(out), mapping, counts)

    def check(self, text: str) -> GuardResult:
        result = self.redact(text)
        if not result.redacted:
            return GuardResult(self.name, Decision.ALLOW)
        return GuardResult(self.name, Decision.REDACT, Severity.LOW, text=result.text,
                           findings=[{"entity_counts": result.entity_counts}],
                           message=f"Redacted {sum(result.entity_counts.values())} personal data item(s).")


class InputSizeGuard:
    name = "input_size"

    def __init__(self, max_chars: int) -> None:
        self._max = max_chars

    def check(self, text: str) -> GuardResult:
        if len(text) <= self._max:
            return GuardResult(self.name, Decision.ALLOW)
        return GuardResult(self.name, Decision.BLOCK, Severity.MEDIUM,
                           findings=[{"length": len(text), "max": self._max}],
                           message=f"Input exceeds {self._max} characters.")


_SECRET_PATTERNS = (
    ("openrouter_key", re.compile(r"sk-or-v1-[A-Za-z0-9]{20,}")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
)


class SecretLeakGuard:
    """Blocks credentials/keys in model output (or input) from going any further."""

    name = "secret_leak"

    def check(self, text: str) -> GuardResult:
        hits = [name for name, pattern in _SECRET_PATTERNS if pattern.search(text)]
        if not hits:
            return GuardResult(self.name, Decision.ALLOW)
        return GuardResult(self.name, Decision.BLOCK, Severity.CRITICAL, findings=[{"types": hits}],
                           message="Credential-like content detected.")
