from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.api.schemas import HealthComponent, ReadinessOut
from app.shared.cache import get_cache
from app.shared.catalogue import get_catalogue
from app.shared.config import get_settings
from app.shared.db import get_engine
from app.shared.observability import tracing_state

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("/live", summary="Liveness probe")
def live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready", response_model=ReadinessOut, summary="Readiness probe with dependency status")
def ready() -> JSONResponse:
    s = get_settings()
    components: dict[str, HealthComponent] = {}
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        components["database"] = HealthComponent(status="ok")
    except Exception:
        components["database"] = HealthComponent(status="down")

    components["redis"] = (HealthComponent(status="ok") if get_cache().ping()
                           else HealthComponent(status="disabled" if not s.redis_enabled else "degraded",
                                                detail="cache, rate limits and checkpoints use local fallbacks"))
    try:
        loaded = get_catalogue()
        components["catalogue"] = HealthComponent(status="ok", detail=f"{len(loaded.catalogue.agents)} agents")
    except Exception:
        components["catalogue"] = HealthComponent(status="down")

    components["llm"] = (HealthComponent(status="ok", detail="OpenRouter key configured") if s.llm_configured
                         else HealthComponent(status="degraded", detail="OPENROUTER_API_KEY not set"))
    t = tracing_state()
    components["tracing"] = (HealthComponent(status="disabled") if not s.phoenix_enabled
                             else HealthComponent(status="ok" if t.enabled else "degraded", detail=t.endpoint))

    critical_down = any(components[c].status == "down" for c in ("database", "catalogue"))
    overall = "down" if critical_down else (
        "degraded" if any(c.status == "degraded" for c in components.values()) else "ok")
    body = ReadinessOut(status=overall, components=components)
    return JSONResponse(body.model_dump(), status_code=503 if critical_down else 200)
