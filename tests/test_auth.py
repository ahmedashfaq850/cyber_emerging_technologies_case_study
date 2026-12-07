from __future__ import annotations

from fastapi.testclient import TestClient
from sqlmodel import Session

from app.shared.db import get_engine
from app.shared.db.models import User
from tests.conftest import API, TEST_PASSWORD, login


def test_login_returns_token_and_identity(client: TestClient) -> None:
    r = client.post(f"{API}/auth/login", json={"username": "sam.analyst", "password": TEST_PASSWORD})
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer"
    assert body["me"]["user"]["username"] == "sam.analyst"
    assert "hashed_password" not in body["me"]["user"]
    assert body["me"]["user"]["scopes"] == ["customer_support", "finance", "human_resources"]
    assert "review:security_complete" in body["me"]["permissions"]
    assert "governance:decide" not in body["me"]["permissions"]


def test_wrong_password_gives_generic_error(client: TestClient) -> None:
    for username in ("ahmed.owner", "no.such.user"):
        r = client.post(f"{API}/auth/login", json={"username": username, "password": "wrong"})
        assert r.status_code == 401
        assert r.json()["error"]["message"] == "Invalid username or password."  # no user enumeration


def test_account_locks_after_repeated_failures(client: TestClient) -> None:
    for _ in range(5):
        client.post(f"{API}/auth/login", json={"username": "grace.owner", "password": "wrong"})
    r = client.post(f"{API}/auth/login", json={"username": "grace.owner", "password": TEST_PASSWORD})
    assert r.status_code == 423
    # Admin unlocks the account
    admin = login(client, "admin")
    users = client.get(f"{API}/users", headers=admin).json()
    grace = next(u for u in users if u["username"] == "grace.owner")
    assert grace["is_locked"] is True
    assert client.post(f"{API}/users/{grace['id']}/unlock", headers=admin).status_code == 200
    login(client, "grace.owner")


def test_missing_or_forged_token_rejected(client: TestClient) -> None:
    assert client.get(f"{API}/auth/me").status_code == 401
    assert client.get(f"{API}/auth/me", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401


def test_logout_revokes_token(client: TestClient) -> None:
    headers = login(client, "lee.analyst")
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 200
    assert client.post(f"{API}/auth/logout", headers=headers).status_code == 204
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 401


def test_deactivated_user_loses_access_immediately(client: TestClient) -> None:
    admin = login(client, "admin")
    created = client.post(f"{API}/users", headers=admin, json={
        "username": "temp.user", "email": "temp.user@acme.example", "full_name": "Temp User",
        "department": "finance", "password": "Strong-Passw0rd!", "roles": ["project_owner"],
    })
    assert created.status_code == 201, created.text
    user_headers = login(client, "temp.user", "Strong-Passw0rd!")
    assert client.patch(f"{API}/users/{created.json()['id']}", headers=admin,
                        json={"is_active": False}).status_code == 200
    assert client.get(f"{API}/auth/me", headers=user_headers).status_code == 401


def test_weak_password_rejected(client: TestClient) -> None:
    admin = login(client, "admin")
    r = client.post(f"{API}/users", headers=admin, json={
        "username": "weak.user", "email": "weak@acme.example", "full_name": "Weak User",
        "department": "finance", "password": "password", "roles": ["project_owner"],
    })
    assert r.status_code == 422


def test_passwords_are_hashed_with_argon2() -> None:
    with Session(get_engine()) as session:
        user = session.get(User, 1)
        assert user is not None and user.hashed_password.startswith("$argon2id$")


def test_unknown_department_rejected(client: TestClient) -> None:
    admin = login(client, "admin")
    r = client.post(f"{API}/users", headers=admin, json={
        "username": "nodept.user", "email": "nodept@acme.example", "full_name": "No Dept",
        "department": "marketing", "password": "Strong-Passw0rd!", "roles": ["project_owner"],
    })
    assert r.status_code == 422
