.DEFAULT_GOAL := help
.PHONY: help install db-upgrade db-revision seed setup api ui phoenix redis test lint format typecheck check docker-up docker-down clean

help: ## Show available commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install: ## Install all dependencies (incl. ML guardrails and dev tools)
	uv sync --all-extras

db-upgrade: ## Apply database migrations
	uv run alembic upgrade head

db-revision: ## Create a migration: make db-revision m="message"
	uv run alembic revision --autogenerate -m "$(m)"

seed: ## Sync RBAC, departments, policies and knowledge base; create demo users
	uv run python -m scripts.seed

setup: install db-upgrade seed ## One-shot local setup

api: ## Run the FastAPI backend (http://127.0.0.1:8000/docs)
	uv run uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir app

ui: ## Run the Streamlit UI (http://127.0.0.1:8501)
	uv run streamlit run ui/app.py

phoenix: ## Run Arize Phoenix tracing UI (http://127.0.0.1:6006) in an isolated env
	PHOENIX_WORKING_DIR=./data/phoenix uvx --python 3.12 --from arize-phoenix phoenix serve

redis: ## Run Redis 8 locally (Homebrew)
	redis-server --port 6379

test: ## Run the test suite
	uv run pytest

lint: ## Lint
	uv run ruff check app ui scripts tests

format: ## Format code
	uv run ruff format app ui scripts tests && uv run ruff check --fix app ui scripts tests

typecheck: ## Static type check
	uv run mypy app

check: lint test ## Lint + tests (CI gate)

docker-up: ## Run the full stack with Docker Compose
	docker compose up --build

docker-down: ## Stop the Docker stack
	docker compose down

clean: ## Remove caches (keeps the database)
	rm -rf .pytest_cache .ruff_cache .mypy_cache htmlcov .coverage
