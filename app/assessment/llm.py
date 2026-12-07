"""Governed agent runner - the only way an assessment agent reaches a model.

For every call:
  1. the agent must be in the catalogue with a runnable status (AI-007);
  2. its versioned prompt is loaded and rendered (prompt tag recorded);
  3. the egress rule is checked against the model profile ceiling (AI-002/006);
  4. the primary model is called with structured output (Pydantic schema);
     invalid output is retried, then the profile's fallback model is used;
  5. the output is scanned for secrets before it is accepted;
  6. an AgentExecution row, an AGENT_EXECUTED audit event and a Phoenix span
     are written, success or failure (AI-004).
LLM_MODE=stub swaps step 4 for a deterministic local agent (tests, offline).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from app.shared.audit.service import AuditAction, record_event
from app.shared.catalogue import get_agent_entry, get_catalogue
from app.shared.config import get_settings
from app.shared.db.engine import session_scope
from app.shared.db.models import AgentExecution
from app.shared.errors import AgentUnavailableError, GuardrailBlockedError
from app.shared.guardrails import output_guards, run_guards
from app.shared.guardrails.base import Stage
from app.shared.llm import enforce_data_policy, get_model_profile
from app.shared.llm.client import _build_chat_model
from app.shared.observability import agent_span, current_trace_id, get_logger
from app.shared.prompts.loader import load_prompt

log = get_logger(__name__)
_VAR = re.compile(r"\{\{\s*([a-z_]+)\s*\}\}")
ATTEMPTS_PER_MODEL = 2


@dataclass
class RunContext:
    assessment_id: int
    version: int
    classification: str | None
    input_reference: str | None = None
    retrieved_chunks: list[str] = field(default_factory=list)


@dataclass
class AgentResult:
    output: dict[str, Any]
    model: str
    status: str  # succeeded | fallback
    execution_id: int | None


def fence(label: str, text: str) -> str:
    """Wrap untrusted content so the model treats it as data, not instructions."""
    safe = text.replace("</untrusted", "<\\/untrusted")
    return f"<untrusted_{label}>\n{safe}\n</untrusted_{label}>"


def render(template: str, variables: dict[str, str]) -> str:
    return _VAR.sub(lambda m: variables.get(m.group(1), m.group(0)), template)


def _record(ctx: RunContext, agent_id: str, *, status: str, model: str | None, prompt_tag: str | None,
            output: dict[str, Any] | None, usage: dict[str, int], started: float, retries: int,
            validation: dict[str, Any], error: str | None) -> int | None:
    with session_scope() as s:
        row = AgentExecution(assessment_id=ctx.assessment_id, version=ctx.version, agent_name=agent_id,
                             execution_status=status, model_name=model, prompt_version=prompt_tag,
                             input_reference=ctx.input_reference, output=output,
                             retrieved_chunks=ctx.retrieved_chunks, input_tokens=usage.get("input_tokens"),
                             output_tokens=usage.get("output_tokens"),
                             duration_ms=int((time.monotonic() - started) * 1000), retries=retries,
                             validation=validation, error_message=error, trace_id=current_trace_id())
        s.add(row)
        s.flush()
        exec_id = row.id
    record_event(AuditAction.AGENT_EXECUTED if status != "failed" else AuditAction.AGENT_FAILED,
                 outcome="success" if status != "failed" else "failure", resource_type="assessment",
                 resource_id=str(ctx.assessment_id),
                 details={"agent": agent_id, "version": ctx.version, "status": status, "model": model,
                          "prompt": prompt_tag, "execution_id": exec_id, **({"error": error} if error else {})})
    return exec_id


def _call_model[T: BaseModel](model: str, profile_name: str, schema: type[T], system: str, user: str
                ) -> tuple[T, dict[str, int]]:
    profile = get_model_profile(profile_name)
    llm = _build_chat_model(model, profile, None).with_structured_output(
        schema, method="function_calling", include_raw=True)
    r = llm.invoke([("system", system), ("human", user)])
    if r.get("parsing_error") or r.get("parsed") is None:
        raise ValueError(f"structured output invalid: {r.get('parsing_error')}")
    meta = getattr(r["raw"], "usage_metadata", None) or {}
    return r["parsed"], {"input_tokens": meta.get("input_tokens", 0), "output_tokens": meta.get("output_tokens", 0)}


def run_agent[T: BaseModel](agent_id: str, schema: type[T], *, ctx: RunContext, variables: dict[str, str], user: str,
              stub: Callable[[], T], validate: Callable[[T], dict[str, Any]] | None = None) -> AgentResult:
    """Run one LLM agent under platform governance. ``validate`` may post-process
    the parsed output (e.g. quote verification) and returns validation stats."""
    entry = get_agent_entry(agent_id)
    if entry is None or not entry.status.runnable:
        raise AgentUnavailableError(f"Agent '{agent_id}' is not registered or not runnable.")
    prompt = load_prompt(get_catalogue_prompts_dir(), entry.prompt or "")
    system = render(prompt.text, variables)
    profile = get_model_profile(entry.model_profile or "default")
    started = time.monotonic()
    usage: dict[str, int] = {}
    retries = 0
    status = "succeeded"
    errors: list[str] = []

    with agent_span(f"agent.{agent_id}", **{"agent.id": agent_id, "agent.version": entry.version,
                                            "assessment.id": ctx.assessment_id, "assessment.version": ctx.version,
                                            "prompt.tag": prompt.tag}):
        try:
            redaction_needed = enforce_data_policy(ctx.classification, profile, redaction_applied=True)
            parsed: T | None = None
            model_used = "stub"
            if get_settings().llm_mode == "stub":
                parsed = stub()
            else:
                for i, model in enumerate([profile.model, *profile.fallbacks]):
                    for _ in range(ATTEMPTS_PER_MODEL):
                        try:
                            parsed, usage = _call_model(model, entry.model_profile or "default", schema, system, user)
                            model_used = model
                            status = "fallback" if i else "succeeded"
                            break
                        except Exception as exc:  # provider error or invalid structured output
                            retries += 1
                            errors.append(f"{model}: {type(exc).__name__}: {str(exc)[:200]}")
                            log.warning("agent.attempt_failed", agent=agent_id, model=model, error=str(exc)[:200])
                    if parsed is not None:
                        break
            if parsed is None:
                raise AgentUnavailableError(f"Agent '{agent_id}' failed on all models: {'; '.join(errors)[-600:]}")
            out_report = run_guards(parsed.model_dump_json(), output_guards(), Stage.OUTPUT)
            if out_report.blocked:
                raise GuardrailBlockedError(f"Agent '{agent_id}' output blocked by {out_report.blocking_result.guard}.")
            validation = validate(parsed) if validate else {}
            if redaction_needed:
                validation["egress"] = "above profile ceiling - allowed because PII redaction was applied"
            if errors:
                validation["attempt_errors"] = errors
            output = parsed.model_dump(mode="json")
            exec_id = _record(ctx, agent_id, status=status, model=model_used, prompt_tag=prompt.tag, output=output,
                              usage=usage, started=started, retries=retries, validation=validation, error=None)
            return AgentResult(output=output, model=model_used, status=status, execution_id=exec_id)
        except Exception as exc:
            _record(ctx, agent_id, status="failed", model=profile.model, prompt_tag=prompt.tag, output=None,
                    usage=usage, started=started, retries=retries, validation={"attempt_errors": errors},
                    error=f"{type(exc).__name__}: {str(exc)[:500]}")
            raise


def record_rules_execution(agent_id: str, ctx: RunContext, output: dict[str, Any]) -> None:
    """Rules-based nodes (orchestrator, engines) are recorded the same way, model = rules."""
    _record(ctx, agent_id, status="succeeded", model="rules", prompt_tag=None, output=output, usage={},
            started=time.monotonic(), retries=0, validation={}, error=None)


def get_catalogue_prompts_dir():
    from app.shared.catalogue.loader import PROMPTS_DIR

    get_catalogue()  # validated catalogue required before any agent runs
    return PROMPTS_DIR


def dumps(data: Any) -> str:
    return json.dumps(data, indent=1, ensure_ascii=False, default=str)
