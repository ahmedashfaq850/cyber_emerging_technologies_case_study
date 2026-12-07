"""OpenTelemetry tracing exported to Arize Phoenix.

* LangChain / LangGraph calls (LLM, tools, graph nodes) are auto-instrumented by
  OpenInference, so every agent step appears in Phoenix with inputs, outputs,
  token counts and latency.
* The orchestrator adds a parent span per agent run (see ``agent_span``) carrying
  agent id, run id and user, so traces link back to agent_runs and the audit log.
* If Phoenix is down the app keeps working; tracing is reported as degraded.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import httpx
from opentelemetry import trace

from app.shared.config import Settings
from app.shared.observability.logging import get_logger

log = get_logger(__name__)
_TRACER_NAME = "acme.trusted_ai"


@dataclass
class TracingState:
    enabled: bool = False
    reachable: bool = False
    endpoint: str | None = None


_state = TracingState()


def _phoenix_reachable(endpoint: str) -> bool:
    base = endpoint.split("/v1/")[0]
    try:
        return httpx.get(base, timeout=1.5).status_code < 500
    except httpx.HTTPError:
        return False


def setup_tracing(settings: Settings) -> TracingState:
    if _state.enabled or not settings.phoenix_enabled:
        return _state
    _state.endpoint = settings.phoenix_collector_endpoint
    _state.reachable = _phoenix_reachable(settings.phoenix_collector_endpoint)
    if not _state.reachable:
        log.warning("phoenix.unreachable", endpoint=_state.endpoint,
                    hint="start it with `make phoenix`; tracing disabled for this process")
        return _state
    from openinference.instrumentation.langchain import LangChainInstrumentor
    from phoenix.otel import register

    provider = register(
        project_name=settings.phoenix_project_name,
        endpoint=settings.phoenix_collector_endpoint,
        batch=True,
        set_global_tracer_provider=True,
        verbose=False,
    )
    LangChainInstrumentor().instrument(tracer_provider=provider)
    _state.enabled = True
    log.info("phoenix.tracing_enabled", endpoint=_state.endpoint, project=settings.phoenix_project_name)
    return _state


def tracing_state() -> TracingState:
    return _state


def get_tracer() -> trace.Tracer:
    return trace.get_tracer(_TRACER_NAME)


@contextmanager
def agent_span(name: str, **attributes: Any) -> Iterator[trace.Span]:
    """Parent span for one agent run. Yields the span so callers can add attributes."""
    with get_tracer().start_as_current_span(name) as span:
        span.set_attribute("openinference.span.kind", "AGENT")
        for key, value in attributes.items():
            if value is not None:
                span.set_attribute(key, value)
        yield span


def current_trace_id() -> str | None:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None
