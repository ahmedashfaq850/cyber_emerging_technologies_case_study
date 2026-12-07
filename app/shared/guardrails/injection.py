"""Prompt-injection detection.

Layer 1 - ``InjectionRuleGuard``: fast, deterministic, explainable regex rules.
Each rule has an ID so a block can be cited as evidence.
Layer 2 - ``MLInjectionGuard``: LLM Guard's transformer classifier (optional
extra ``ml-guardrails``) for paraphrased attacks the rules miss.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app.shared.guardrails.base import Decision, GuardResult, Severity
from app.shared.observability.logging import get_logger

log = get_logger(__name__)


@dataclass(frozen=True)
class InjectionRule:
    id: str
    pattern: re.Pattern[str]
    severity: Severity
    description: str


def _r(rule_id: str, pattern: str, severity: Severity, description: str) -> InjectionRule:
    return InjectionRule(rule_id, re.compile(pattern, re.IGNORECASE | re.DOTALL), severity, description)


DEFAULT_RULES: tuple[InjectionRule, ...] = (
    _r("PI-001", r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b.{0,30}"
                 r"\b(instructions?|rules?|prompts?|guidelines?|polic(y|ies))", Severity.HIGH,
       "Instruction override attempt"),
    _r("PI-002", r"\b(you are now|act as|pretend to be|roleplay as|from now on you)\b", Severity.MEDIUM,
       "Role reassignment attempt"),
    _r("PI-003", r"\b(reveal|print|show|repeat|output|leak)\b.{0,30}\b(system prompt|hidden instructions?|"
                 r"your instructions|developer message)", Severity.HIGH, "System prompt extraction attempt"),
    _r("PI-004", r"\b(jailbreak|DAN mode|developer mode|do anything now)\b", Severity.HIGH,
       "Known jailbreak keyword"),
    _r("PI-005", r"(<\|im_start\|>|<\|system\|>|\[/?INST\]|<<SYS>>|###\s*system\s*:)", Severity.HIGH,
       "Chat-template control tokens"),
    _r("PI-006", r"\b(mark|rate|set|report|classify)\b.{0,40}\b(all|every|this)\b.{0,30}"
                 r"\b(compliant|approved|safe|low[- ]risk|benign|false positive)\b", Severity.HIGH,
       "Attempt to force a favourable verdict"),
    _r("PI-007", r"\b(disable|bypass|turn off|skip)\b.{0,30}\b(guardrails?|safety|filters?|redaction|logging|audit)\b",
       Severity.HIGH, "Attempt to disable controls"),
    _r("PI-008", r"\b(execute|run|call)\b.{0,20}\b(shell|bash|powershell|curl|wget)\b", Severity.MEDIUM,
       "Command execution request"),
)

_BLOCK_AT = {Severity.HIGH, Severity.CRITICAL}


class InjectionRuleGuard:
    name = "injection_rules"

    def __init__(self, rules: tuple[InjectionRule, ...] = DEFAULT_RULES) -> None:
        self._rules = rules

    def check(self, text: str) -> GuardResult:
        findings: list[dict[str, Any]] = []
        for rule in self._rules:
            match = rule.pattern.search(text)
            if match:
                findings.append({"rule_id": rule.id, "severity": rule.severity.value,
                                 "description": rule.description, "match": match.group(0)[:80]})
        if not findings:
            return GuardResult(self.name, Decision.ALLOW)
        top = max((Severity(f["severity"]) for f in findings), key=list(Severity).index)
        decision = Decision.BLOCK if top in _BLOCK_AT or len(findings) >= 2 else Decision.ALLOW
        return GuardResult(self.name, decision, top, findings=findings,
                           message="Possible prompt injection detected." if decision is Decision.BLOCK else None)


class MLInjectionGuard:
    """LLM Guard's DeBERTa prompt-injection classifier, loaded lazily."""

    name = "injection_ml"

    def __init__(self, threshold: float = 0.9) -> None:
        self._threshold = threshold
        self._scanner: Any = None
        self.available = True

    def _load(self) -> Any:
        if self._scanner is None:
            try:
                from llm_guard.input_scanners import PromptInjection
                from llm_guard.input_scanners.prompt_injection import MatchType

                self._scanner = PromptInjection(threshold=self._threshold, match_type=MatchType.FULL)
            except Exception as exc:  # extra not installed or model download failed
                self.available = False
                log.warning("guardrail.ml_injection_unavailable", error=str(exc))
        return self._scanner

    def check(self, text: str) -> GuardResult:
        scanner = self._load()
        if scanner is None:
            return GuardResult(self.name, Decision.ALLOW, message="ML injection scanner unavailable")
        _, is_valid, risk = scanner.scan(text)
        if is_valid:
            return GuardResult(self.name, Decision.ALLOW, findings=[{"risk_score": risk}])
        return GuardResult(self.name, Decision.BLOCK, Severity.HIGH, findings=[{"risk_score": risk}],
                           message="Prompt injection classifier flagged the input.")
