"""Test fixtures. The environment is configured *before* the app is imported so
the cached settings point at an isolated temporary database and no external
service is needed: agents run in deterministic stub mode (LLM_MODE=stub), the
knowledge base uses the hash embedder, and the graph runs inline."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="acme-test-"))
TEST_PASSWORD = "Test-Passw0rd!xyz"
os.environ.update({
    "APP_ENV": "test",
    "DATABASE_URL": f"sqlite:///{_TMP / 'test.db'}",
    "CHECKPOINT_SQLITE_PATH": str(_TMP / "checkpoints.db"),
    "UPLOAD_DIR": str(_TMP / "uploads"),
    "REDIS_ENABLED": "false",
    "CHECKPOINTER_BACKEND": "memory",
    "PHOENIX_ENABLED": "false",
    "OPENROUTER_API_KEY": "",
    "LLM_MODE": "stub",
    "EMBEDDING_BACKEND": "hash",
    "ASSESSMENT_SYNC": "true",
    "JWT_SECRET": "test-secret-key-that-is-long-enough-123456",
    "RATE_LIMIT_LOGIN": "1000/minute",
    "RATE_LIMIT_DEFAULT": "10000/minute",
    "LOG_LEVEL": "WARNING",
    "SEED_DEMO_PASSWORD": TEST_PASSWORD,
})

import pytest  # noqa: E402
import yaml  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlmodel import Session, SQLModel, select  # noqa: E402

import app.shared.db.models  # noqa: E402,F401
from app.shared.auth.passwords import hash_password  # noqa: E402
from app.shared.bootstrap import sync_all  # noqa: E402
from app.shared.catalogue import get_catalogue  # noqa: E402
from app.shared.config import get_settings  # noqa: E402
from app.shared.db import get_engine  # noqa: E402
from app.shared.db.models import Role, User, UserRole, UserScope  # noqa: E402
from app.shared.db.triggers import install_db_protections  # noqa: E402
from app.shared.rbac import get_rbac_policy  # noqa: E402

API = "/api/v1"


@pytest.fixture(scope="session", autouse=True)
def database() -> Iterator[None]:
    engine = get_engine()
    SQLModel.metadata.create_all(engine)
    with engine.begin() as conn:
        install_db_protections(conn)
    settings = get_settings()
    with Session(engine) as session:
        sync_all(session, settings, get_rbac_policy(), get_catalogue())
        roles = {r.name: r for r in session.exec(select(Role)).all()}
        spec = yaml.safe_load(settings.seed_users_path.read_text())
        hashed = hash_password(TEST_PASSWORD)
        for item in spec["users"]:
            user = User(username=item["username"], email=item["email"], full_name=item["full_name"],
                        department=item["department"], hashed_password=hashed)
            session.add(user)
            session.flush()
            for r in item["roles"]:
                session.add(UserRole(user_id=user.id, role_id=roles[r].id))  # type: ignore[arg-type]
            for d in item.get("scopes", []):
                session.add(UserScope(user_id=user.id, department_code=d))  # type: ignore[arg-type]
        session.commit()
    yield


@pytest.fixture(scope="session")
def client(database: None) -> Iterator[TestClient]:
    from app.main import app

    with TestClient(app) as c:
        yield c


_tokens: dict[str, dict[str, str]] = {}


def login(client: TestClient, username: str, password: str = TEST_PASSWORD) -> dict[str, str]:
    response = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture
def as_user(client: TestClient) -> Callable[[str], dict[str, str]]:
    def _get(username: str) -> dict[str, str]:
        if username not in _tokens:
            _tokens[username] = login(client, username)
        return _tokens[username]

    return _get


def create_and_submit(client: TestClient, headers: dict[str, str], template: str, **extra: object) -> dict:
    r = client.post(f"{API}/projects", json={"template": template, **extra}, headers=headers)
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    r = client.post(f"{API}/projects/{pid}/submit", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()
