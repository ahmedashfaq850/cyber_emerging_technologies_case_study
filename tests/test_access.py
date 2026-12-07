"""Authorization: role permissions, data scope (IDOR -> 404), separation of duties,
admin break-glass, scoped audit trail."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.conftest import API, create_and_submit


@pytest.fixture(scope="module")
def case_a(client: TestClient) -> dict:
    from tests.conftest import login

    owner = login(client, "ahmed.owner")
    return create_and_submit(client, owner, "A", project_name="Access test project")


ROLE_MATRIX = [  # (user, method, path, expected) - permission checks before any data access
    ("ahmed.owner", "get", "/users", 403),
    ("ahmed.owner", "get", "/audit/events", 403),
    ("ahmed.owner", "get", "/catalogue", 403),
    ("sam.analyst", "post", "/projects", 403),
    ("sam.analyst", "get", "/audit/verify", 403),
    ("mei.approver", "post", "/policies/sync", 403),
    ("admin", "get", "/audit/verify", 200),
    ("admin", "get", "/catalogue/compliance-warnings", 200),
    ("hana.owner", "get", "/policies", 200),
]


@pytest.mark.parametrize(("user", "method", "path", "expected"), ROLE_MATRIX)
def test_role_permissions(client: TestClient, as_user, user: str, method: str, path: str, expected: int) -> None:
    body = {"project_name": "x"} if method == "post" else None
    r = getattr(client, method)(f"{API}{path}", headers=as_user(user), **({"json": body} if body else {}))
    assert r.status_code == expected, r.text


def test_out_of_scope_project_is_404_not_403(client: TestClient, as_user, case_a: dict) -> None:
    pid, aid = case_a["project"]["id"], case_a["assessment"]["id"]
    for user in ("grace.owner", "lee.analyst", "hana.owner"):
        assert client.get(f"{API}/projects/{pid}", headers=as_user(user)).status_code == 404
        assert client.get(f"{API}/assessments/{aid}", headers=as_user(user)).status_code == 404
        assert client.get(f"{API}/assessments/{aid}/report", headers=as_user(user)).status_code in (403, 404)
    assert client.get(f"{API}/projects/99999", headers=as_user("admin")).status_code == 404


def test_listing_is_scoped(client: TestClient, as_user, case_a: dict) -> None:
    ids = lambda u: {p["id"] for p in client.get(f"{API}/projects", headers=as_user(u)).json()["items"]}  # noqa: E731
    pid = case_a["project"]["id"]
    assert pid in ids("ahmed.owner") and pid in ids("sam.analyst") and pid in ids("mei.approver")
    assert pid not in ids("lee.analyst") and pid not in ids("grace.owner")
    assert pid in ids("admin")


def test_drafts_are_private_to_owner(client: TestClient, as_user) -> None:
    r = client.post(f"{API}/projects", headers=as_user("ahmed.owner"), json={"project_name": "Private draft",
                                                                             "description": "draft"})
    pid = r.json()["id"]
    assert client.get(f"{API}/projects/{pid}", headers=as_user("sam.analyst")).status_code == 404


def test_owner_cannot_submit_for_another_department(client: TestClient, as_user) -> None:
    r = client.post(f"{API}/projects", headers=as_user("ahmed.owner"),
                    json={"project_name": "HR thing", "department_code": "human_resources"})
    assert r.status_code == 422


def test_admin_sees_metadata_but_findings_need_break_glass(client: TestClient, as_user, case_a: dict) -> None:
    admin, aid, pid = as_user("admin"), case_a["assessment"]["id"], case_a["project"]["id"]
    project = client.get(f"{API}/projects/{pid}", headers=admin).json()
    assert "description" not in project  # metadata only
    assert client.get(f"{API}/assessments/{aid}/versions/1", headers=admin).status_code == 403
    assert client.post(f"{API}/assessments/{aid}/break-glass", headers=admin,
                       json={"reason": "short"}).status_code == 422
    r = client.post(f"{API}/assessments/{aid}/break-glass", headers=admin,
                    json={"reason": "Incident INC-2041: investigating a suspected data leak report."})
    assert r.status_code == 200 and r.json()["findings"]
    events = client.get(f"{API}/audit/events?action=findings.break_glass", headers=admin).json()["items"]
    assert events and events[0]["details"]["reason"].startswith("Incident INC-2041")
    assert client.post(f"{API}/assessments/{aid}/break-glass", headers=as_user("sam.analyst"),
                       json={"reason": "I would like to look at it please."}).status_code == 403


def test_separation_of_duties(client: TestClient, as_user, case_a: dict) -> None:
    pid = case_a["project"]["id"]
    admin = as_user("admin")
    users = {u["username"]: u["id"] for u in client.get(f"{API}/users", headers=admin).json()}
    r = client.put(f"{API}/projects/{pid}/assignments", headers=admin,
                   json={"role": "governance_approver", "user_id": users["sam.analyst"]})
    assert r.status_code == 422  # sam does not hold the approver role
    r = client.put(f"{API}/projects/{pid}/assignments", headers=admin,
                   json={"role": "security_analyst", "user_id": users["ahmed.owner"]})
    assert r.status_code == 409  # submitter can never review
    aid = case_a["assessment"]["id"]
    caps = client.get(f"{API}/assessments/{aid}", headers=as_user("mei.approver")).json()["capabilities"]
    assert not caps["security_review"] and not caps["propose_override"]


def test_unassigned_in_scope_reviewer_cannot_act(client: TestClient, as_user, case_a: dict) -> None:
    aid = case_a["assessment"]["id"]
    r = client.post(f"{API}/assessments/{aid}/security-review", headers=as_user("lee.analyst"),
                    json={"action": "complete", "comments": "not my project at all"})
    assert r.status_code == 404  # lee is not in scope for customer_support


def test_audit_trail_scoped_and_chain_valid(client: TestClient, as_user, case_a: dict) -> None:
    lee = client.get(f"{API}/audit/events?limit=500", headers=as_user("lee.analyst")).json()["items"]
    assert all(e["department_code"] in (None, "security_operations") for e in lee)
    assert not any(e["resource_id"] == case_a["assessment"]["ref"] for e in lee)
    assert client.get(f"{API}/audit/verify", headers=as_user("admin")).json()["valid"] is True


def test_reviewer_scopes_managed_by_admin(client: TestClient, as_user) -> None:
    admin = as_user("admin")
    users = {u["username"]: u for u in client.get(f"{API}/users", headers=admin).json()}
    lee = users["lee.analyst"]
    r = client.put(f"{API}/users/{lee['id']}/scopes", headers=admin, json={"departments": ["marketing"]})
    assert r.status_code == 422
    r = client.put(f"{API}/users/{lee['id']}/scopes", headers=admin,
                   json={"departments": ["security_operations", "finance"]})
    assert r.status_code == 200 and r.json()["scopes"] == ["finance", "security_operations"]
    client.put(f"{API}/users/{lee['id']}/scopes", headers=admin, json={"departments": ["security_operations"]})


def test_client_cannot_set_status_fields(client: TestClient, as_user) -> None:
    r = client.post(f"{API}/projects", headers=as_user("ahmed.owner"),
                    json={"project_name": "Sneaky", "project_status": "APPROVED"})
    assert r.status_code == 422
