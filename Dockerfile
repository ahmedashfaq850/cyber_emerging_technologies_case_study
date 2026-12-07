# syntax=docker/dockerfile:1.7
# One image, two roles (api / ui) selected by the compose command.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv
WORKDIR /app

# Dependencies first for layer caching (spaCy model is a pinned project dependency).
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project

COPY app ./app
COPY ui ./ui
COPY config ./config
COPY scripts ./scripts
COPY catalogue.yaml alembic.ini ./
COPY .streamlit ./.streamlit

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 acme && mkdir -p /app/data && chown -R acme:acme /app/data
USER acme
ENV PATH="/app/.venv/bin:$PATH"

EXPOSE 8000 8501
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
