import os
import secrets
from datetime import datetime, timedelta, timezone
import jwt
from lab.auth import signing_key, ISSUER, AUDIENCE
from lab.models import UserRow
from lab.seed import configured_passwords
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
            seed(session, PASSWORDS)

    def override():
        with Session(engine) as session:
            yield session

    app.dependency_overrides[get_session] = override
    if not postgres:
        monkey = pytest.MonkeyPatch()
        monkey.setenv("LAB_JWT_SECRET", secrets.token_hex(32))
    else:
        monkey = pytest.MonkeyPatch()
    try:
        yield engine
    finally:
        app.dependency_overrides.pop(get_session, None)
        monkey.undo()
        engine.dispose()


def test_schema(database):
    assert {"tenants", "users", "projects", "alembic_version"} <= set(inspect(database).get_table_names())


def test_seeded_projects(database):
    with Session(database) as session:
        rows = session.scalars(select(ProjectRow).order_by(ProjectRow.id)).all()
        assert [(r.id, r.tenant_id) for r in rows] == [(101, "company-a"), (201, "company-b")]


def test_invalid_project_id():
    assert client.get("/projects/not-an-integer", headers=auth("alice")).status_code == 422


PASSWORDS = (configured_passwords() if os.getenv('SENTINEL_TEST_POSTGRES') == '1'
             else {name: secrets.token_urlsafe(24) for name in ('alice', 'bob', 'charlie')})


@pytest.fixture(scope='module', autouse=True)
def tokens(database):
    for username, password in PASSWORDS.items():
        result = client.post('/auth/login', json={'username': username, 'password': password})
        assert result.status_code == 200
        TOKENS[username] = result.json()['access_token']
    yield
    TOKENS.clear()


TOKENS = {}


def auth(token):
    return {"Authorization": f"Bearer {TOKENS.get(token, token)}"}


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


@pytest.mark.parametrize("token,name", [("alice", "Alice"), ("bob", "Bob")])
def test_identity(token, name):
    response = client.get("/me", headers=auth(token))
    assert response.status_code == 200
    assert response.json()["name"] == name


@pytest.mark.parametrize("token,project_id", [("alice", 101), ("bob", 201)])
def test_list_is_tenant_scoped(token, project_id):
    response = client.get("/projects", headers=auth(token))
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == [project_id]


@pytest.mark.parametrize("token,project_id", [("alice", 101), ("bob", 201)])
def test_own_project(token, project_id):
    response = client.get(f"/projects/{project_id}", headers=auth(token))
    assert response.status_code == 200
    assert response.json()["id"] == project_id


@pytest.mark.parametrize("token,project_id", [("alice", 201), ("bob", 101)])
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


def test_password_hashes(database):
    with Session(database) as session:
        for row in session.scalars(select(UserRow)):
            assert row.password_hash.startswith('$argon2id$')
            assert row.password_hash != PASSWORDS[row.username]


@pytest.mark.parametrize('username', ['alice', 'unknown-user'])
def test_invalid_login(username):
    response = client.post('/auth/login', json={'username': username, 'password': 'wrong-password'})
    assert response.status_code == 401
    assert response.json() == {'detail': 'Invalid credentials'}


def test_login_response():
    response = client.post('/auth/login', json={'username': 'alice', 'password': PASSWORDS['alice']})
    assert response.status_code == 200
    assert response.headers['cache-control'] == 'no-store'
    assert response.json()['expires_in'] == 900
    assert response.json()['token_type'] == 'bearer'


def test_password_not_echoed():
    secret = 'x' * 300
    response = client.post('/auth/login', json={'username': 'alice', 'password': secret})
    assert response.status_code == 422
    assert secret not in response.text


@pytest.mark.parametrize('username,names', [('alice', {'Alice', 'Charlie'}), ('bob', {'Bob'})])
def test_admin_tenant_scope(username, names):
    response = client.get('/admin/users', headers=auth(username))
    assert response.status_code == 200
    assert {item['name'] for item in response.json()} == names
    assert all(set(item) == {'name','tenant_id','username','role'} for item in response.json())


def test_employee_denied():
    assert client.get('/admin/users', headers=auth('charlie')).status_code == 403
    assert client.get('/projects/101', headers=auth('charlie')).status_code == 200
    assert client.get('/projects/201', headers=auth('charlie')).status_code == 404


def test_admin_requires_auth():
    assert client.get('/admin/users').status_code == 401


@pytest.mark.parametrize('kind', ['expired','wrong-key','wrong-audience','wrong-issuer','missing-exp','unsigned','bad-subject','unknown-user'])
def test_reject_invalid_jwt(kind):
    now = datetime.now(timezone.utc)
    payload = {'sub':'1','iss':ISSUER,'aud':AUDIENCE,'iat':now,'exp':now+timedelta(minutes=5)}
    key = signing_key()
    algorithm = 'HS256'
    if kind == 'expired':
        payload.update(iat=now-timedelta(minutes=5), exp=now-timedelta(seconds=1))
    elif kind == 'wrong-key':
        key = secrets.token_bytes(32)
    elif kind == 'wrong-audience':
        payload['aud'] = 'other-app'
    elif kind == 'wrong-issuer':
        payload['iss'] = 'other-issuer'
    elif kind == 'missing-exp':
        del payload['exp']
    elif kind == 'unsigned':
        key, algorithm = '', 'none'
    elif kind == 'bad-subject':
        payload['sub'] = '9999999999999999999'
    else:
        payload['sub'] = '9999'
    token = jwt.encode(payload, key, algorithm=algorithm)
    assert client.get('/me', headers=auth(token)).status_code == 401


def test_old_demo_tokens_rejected():
    assert client.get('/me', headers=auth('alice-demo')).status_code == 401


def test_token_role_claim_does_not_grant_admin():
    now = datetime.now(timezone.utc)
    payload = {'sub':'3','iss':ISSUER,'aud':AUDIENCE,'iat':now,'exp':now+timedelta(minutes=5), 'role':'admin'}
    token = jwt.encode(payload, signing_key(), algorithm='HS256')
    assert client.get('/admin/users', headers=auth(token)).status_code == 403


def test_upgrade_existing_user(tmp_path):
    from sqlalchemy import text
    engine = create_engine(f'sqlite:///{tmp_path / "migration.db"}')
    cfg = Config(str(Path(__file__).resolve().parents[1] / 'alembic-lab.ini'))
    with engine.begin() as conn:
        cfg.attributes['connection'] = conn
        command.upgrade(cfg, '0001')
        conn.execute(text("INSERT INTO tenants (id,name) VALUES ('old','Old')"))
        conn.execute(text("INSERT INTO users (id,name,tenant_id) VALUES (99,'Existing','old')"))
        command.upgrade(cfg, 'head')
        row = conn.execute(text('SELECT username,password_hash,role FROM users WHERE id=99')).one()
        assert tuple(row) == (None, None, 'employee')
    engine.dispose()


def test_configuration_is_idempotent(tmp_path):
    from lab.configure_auth import configure
    from dotenv import dotenv_values
    path = tmp_path / '.env'
    path.write_text('LAB_DB_PASSWORD=synthetic-test-value\n')
    configure(path)
    original = path.read_text()
    configure(path)
    assert path.read_text() == original
    values = dotenv_values(path)
    assert values['LAB_DB_PASSWORD'] == 'synthetic-test-value'
    assert len(bytes.fromhex(values['LAB_JWT_SECRET'])) == 32
    assert path.stat().st_mode & 0o777 == 0o600
