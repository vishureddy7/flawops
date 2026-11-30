import pytest
from fastapi.testclient import TestClient

from lab.main import app

client = TestClient(app)


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


@pytest.mark.parametrize("token,name", [("alice-demo", "Alice"), ("bob-demo", "Bob")])
def test_identity(token, name):
    response = client.get("/me", headers=auth(token))
    assert response.status_code == 200
    assert response.json()["name"] == name


@pytest.mark.parametrize("token,project_id", [("alice-demo", 101), ("bob-demo", 201)])
def test_list_is_tenant_scoped(token, project_id):
    response = client.get("/projects", headers=auth(token))
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == [project_id]


@pytest.mark.parametrize("token,project_id", [("alice-demo", 101), ("bob-demo", 201)])
def test_own_project(token, project_id):
    response = client.get(f"/projects/{project_id}", headers=auth(token))
    assert response.status_code == 200
    assert response.json()["id"] == project_id


@pytest.mark.parametrize("token,project_id", [("alice-demo", 201), ("bob-demo", 101)])
def test_cross_tenant_project(token, project_id):
    response = client.get(f"/projects/{project_id}", headers=auth(token))
    missing = client.get("/projects/999", headers=auth(token))
    assert response.status_code == missing.status_code == 404
    assert response.json() == missing.json() == {"detail": "Project not found"}


@pytest.mark.parametrize("path", ["/me", "/projects", "/projects/101"])
@pytest.mark.parametrize("headers", [{}, auth("invalid-demo")])
def test_requires_identity(path, headers):
    response = client.get(path, headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
