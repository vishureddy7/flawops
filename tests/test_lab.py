import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from lab.db import get_engine, get_session
from lab.models import ProjectRow
from lab.seed import seed
from fastapi.testclient import TestClient

from lab.main import app

client = TestClient(app)


@pytest.fixture(scope="module", autouse=True)
def database():
    postgres = os.getenv("SENTINEL_TEST_POSTGRES") == "1"
    if postgres:
        engine = get_engine()  # Only read pre-seeded local PostgreSQL fixtures.
    else:
        engine = create_engine("sqlite://", poolclass=StaticPool,
                               connect_args={"check_same_thread": False})

        @event.listens_for(engine, "connect")
        def foreign_keys(connection, record):
            connection.execute("PRAGMA foreign_keys=ON")

        cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic-lab.ini"))
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")
        with Session(engine) as session:
            seed(session)

    def override():
        with Session(engine) as session:
            yield session

    app.dependency_overrides[get_session] = override
    try:
        yield engine
    finally:
        app.dependency_overrides.pop(get_session, None)
        engine.dispose()


def test_schema(database):
    assert {"tenants", "users", "projects", "alembic_version"} <= set(inspect(database).get_table_names())


def test_seeded_projects(database):
    with Session(database) as session:
        rows = session.scalars(select(ProjectRow).order_by(ProjectRow.id)).all()
        assert [(r.id, r.tenant_id) for r in rows] == [(101, "company-a"), (201, "company-b")]


def test_invalid_project_id():
    assert client.get("/projects/not-an-integer", headers=auth("alice-demo")).status_code == 422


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
