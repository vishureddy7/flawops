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
    assert {"tenants", "users", "projects", "documents", "alembic_version"} <= set(inspect(database).get_table_names())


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
            if row.username in PASSWORDS:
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
    assert names <= {item['name'] for item in response.json()}
    assert all(item['tenant_id'] == {'alice':'company-a','bob':'company-b'}[username]
               for item in response.json())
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


@pytest.fixture
def writable(database):
    """Rollback all project changes, including API commits, after each test."""
    previous = app.dependency_overrides[get_session]
    with database.connect() as conn:
        transaction = conn.begin()
        if conn.dialect.name == 'sqlite':
            # sqlite3 legacy mode does not issue BEGIN before a SAVEPOINT.
            conn.exec_driver_sql('BEGIN')

        def override():
            with Session(conn, join_transaction_mode='create_savepoint') as session:
                yield session

        app.dependency_overrides[get_session] = override
        try:
            yield client
        finally:
            app.dependency_overrides[get_session] = previous
            transaction.rollback()


def test_project_crud(writable):
    response = writable.post('/projects', headers=auth('alice'), json={'name': 'Demo project'})
    assert response.status_code == 201
    project = response.json()
    assert project['tenant_id'] == 'company-a'
    assert project['id'] not in (101, 201)
    path = f"/projects/{project['id']}"
    assert writable.get(path, headers=auth('charlie')).json() == project
    assert writable.get(path, headers=auth('bob')).status_code == 404
    response = writable.patch(path, headers=auth('alice'), json={'name': 'Renamed'})
    assert response.status_code == 200
    assert writable.get(path, headers=auth('alice')).json()['name'] == 'Renamed'
    response = writable.delete(path, headers=auth('alice'))
    assert response.status_code == 204 and not response.content
    assert writable.get(path, headers=auth('alice')).status_code == 404


@pytest.mark.parametrize('method,path,body', [
    ('POST','/projects',{'name':'New'}), ('PATCH','/projects/101',{'name':'Changed'}),
    ('DELETE','/projects/101',None),
])
def test_employee_cannot_write(writable, method, path, body):
    assert writable.request(method,path,headers=auth('charlie'),json=body).status_code == 403
    assert writable.get('/projects/101',headers=auth('alice')).json()['name'] == 'Website Redesign'
    assert len(writable.get('/projects',headers=auth('alice')).json()) == 1


@pytest.mark.parametrize('method,path,body', [
    ('POST','/projects',{'name':'New'}), ('PATCH','/projects/101',{'name':'Changed'}),
    ('DELETE','/projects/101',None),
])
def test_anonymous_cannot_write(writable, method, path, body):
    assert writable.request(method,path,json=body).status_code == 401


@pytest.mark.parametrize('method,body', [('PATCH',{'name':'Changed'}),('DELETE',None)])
@pytest.mark.parametrize('actor,owner,project_id', [('alice','bob',201),('bob','alice',101)])
def test_cross_tenant_write_denied(writable, method, body, actor, owner, project_id):
    path = f'/projects/{project_id}'
    original = writable.get(path,headers=auth(owner)).json()
    response = writable.request(method,path,headers=auth(actor),json=body)
    assert response.status_code == 404
    assert response.json() == writable.request(method,'/projects/999',headers=auth(actor),json=body).json()
    assert writable.get(path,headers=auth(owner)).json() == original


@pytest.mark.parametrize('method,path', [('POST','/projects'),('PATCH','/projects/101')])
@pytest.mark.parametrize('extra', [{'tenant_id':'company-b'}, {'id':201}, {'role':'admin'}])
def test_mass_assignment_rejected(writable, method, path, extra):
    assert writable.request(method,path,headers=auth('alice'),json={'name':'Changed',**extra}).status_code == 422
    assert writable.get('/projects/101',headers=auth('alice')).json()['name'] == 'Website Redesign'
    assert len(writable.get('/projects',headers=auth('alice')).json()) == 1


@pytest.mark.parametrize('name', ['', '   ', 'x'*101, None])
def test_invalid_project_name(writable, name):
    assert writable.post('/projects',headers=auth('alice'),json={'name':name}).status_code == 422


def test_bob_can_create_in_own_tenant(writable):
    result = writable.post('/projects',headers=auth('bob'),json={'name':'  Bob project  '})
    assert result.status_code == 201
    assert result.json()['name'] == 'Bob project'
    assert result.json()['tenant_id'] == 'company-b'


def test_project_id_out_of_range(writable):
    assert writable.delete('/projects/2147483648',headers=auth('alice')).status_code == 422


def test_write_tests_leave_fixtures_intact(database):
    with Session(database) as session:
        rows = session.scalars(select(ProjectRow).order_by(ProjectRow.id)).all()
        assert [(r.id,r.name,r.tenant_id) for r in rows] == [
            (101,'Website Redesign','company-a'),(201,'Customer Portal','company-b')]


DOC = {'title': 'Internal notes', 'content': 'Synthetic confidential content'}


def create_doc(client, project=101, actor='alice'):
    response = client.post(f'/projects/{project}/documents', headers=auth(actor), json=DOC)
    assert response.status_code == 201, response.text
    return response.json()


def test_document_crud(writable):
    doc = create_doc(writable)
    base = '/projects/101/documents'
    path = f"{base}/{doc['id']}"
    assert set(doc) == {'id', 'project_id', 'title', 'content'}
    assert doc['project_id'] == 101
    assert writable.get(path, headers=auth('charlie')).json() == doc
    listing = writable.get(base, headers=auth('charlie')).json()
    assert {'id': doc['id'], 'project_id': 101, 'title': DOC['title']} in listing
    assert all('content' not in item for item in listing)
    new = {'title': 'Edited', 'content': 'Updated content'}
    response = writable.patch(path, headers=auth('alice'), json=new)
    assert response.status_code == 200
    assert writable.get(path, headers=auth('alice')).json() == {**doc, **new}
    assert writable.delete(path, headers=auth('alice')).status_code == 204
    assert writable.get(path, headers=auth('alice')).status_code == 404


@pytest.mark.parametrize('method', ['GET', 'PATCH', 'DELETE'])
@pytest.mark.parametrize('actor,owner,project,other', [('bob','alice',101,201), ('alice','bob',201,101)])
def test_document_cross_tenant_and_parent(writable, method, actor, owner, project, other):
    doc = create_doc(writable, project, owner)
    path = f"/projects/{project}/documents/{doc['id']}"
    body = DOC if method == 'PATCH' else None
    for candidate in [path, f"/projects/{other}/documents/{doc['id']}"]:
        response = writable.request(method, candidate, headers=auth(actor), json=body)
        assert response.status_code == 404
        assert response.json() == {'detail': 'Document not found'}
    assert writable.get(path, headers=auth(owner)).json() == doc


@pytest.mark.parametrize('method', ['GET', 'PATCH', 'DELETE'])
def test_document_wrong_same_tenant_parent(writable, method):
    doc = create_doc(writable)
    project = writable.post('/projects', headers=auth('alice'), json={'name':'Other project'})
    assert project.status_code == 201
    path = f"/projects/{project.json()['id']}/documents/{doc['id']}"
    assert writable.request(method, path, headers=auth('alice'), json=DOC if method == 'PATCH' else None).status_code == 404
    assert writable.get(f"/projects/101/documents/{doc['id']}", headers=auth('alice')).json() == doc


@pytest.mark.parametrize('method', ['POST','PATCH','DELETE'])
def test_document_employee_cannot_write(writable, method):
    doc = create_doc(writable)
    path = '/projects/101/documents'
    if method != 'POST':
        path += f"/{doc['id']}"
    assert writable.request(method, path, headers=auth('charlie'), json=DOC if method != 'DELETE' else None).status_code == 403
    assert writable.get(f"/projects/101/documents/{doc['id']}", headers=auth('alice')).json() == doc


@pytest.mark.parametrize('method,detail', [('GET',False),('POST',False),('GET',True),('PATCH',True),('DELETE',True)])
def test_document_requires_auth(writable, method, detail):
    path = '/projects/101/documents' + ('/1' if detail else '')
    assert writable.request(method, path, json=DOC if method in ('POST','PATCH') else None).status_code == 401


@pytest.mark.parametrize('method', ['GET','POST'])
def test_document_parent_cross_tenant(writable, method):
    response = writable.request(method, '/projects/201/documents', headers=auth('alice'), json=DOC if method == 'POST' else None)
    assert response.status_code == 404
    assert response.json() == {'detail':'Project not found'}


@pytest.mark.parametrize('extra', [{'project_id':201}, {'tenant_id':'company-b'}, {'id':99}])
@pytest.mark.parametrize('method', ['POST','PATCH'])
def test_document_mass_assignment(writable, extra, method):
    doc = create_doc(writable)
    path = '/projects/101/documents' + (f"/{doc['id']}" if method == 'PATCH' else '')
    assert writable.request(method, path, headers=auth('alice'), json={**DOC, **extra}).status_code == 422
    assert writable.get(f"/projects/101/documents/{doc['id']}", headers=auth('alice')).json() == doc


@pytest.mark.parametrize('body', [{'title':' ', 'content':'ok'}, {'title':'x'*151,'content':'ok'}, {'title':'ok','content':''}, {'title':'ok','content':'x'*10001}, {'title':'ok','content':'a\x00b'}, {'title':'ok','content':'a\nb'}])
def test_document_validation(writable, body):
    expected = 201 if body['content'] == 'a\nb' else 422
    assert writable.post('/projects/101/documents', headers=auth('alice'), json=body).status_code == expected


def test_document_parent_cascade(writable):
    from lab.models import DocumentRow
    project = writable.post('/projects', headers=auth('alice'), json={'name':'Disposable'}).json()
    doc = create_doc(writable, project['id'])
    assert writable.delete(f"/projects/{project['id']}", headers=auth('alice')).status_code == 204
    # Verify actual database deletion, not just a hidden orphan.
    with next_session() as session:
        assert session.get(DocumentRow, doc['id']) is None


def next_session():
    from contextlib import contextmanager
    return contextmanager(app.dependency_overrides[get_session])()


NEW_ACCOUNT = {'username': 'delta_test', 'name': 'Delta', 'password': 'Synthetic-password-12345'}


def test_employee_creation_and_login(writable):
    response = writable.post('/admin/users', headers=auth('alice'), json=NEW_ACCOUNT)
    assert response.status_code == 201, response.text
    expected = {'name': 'Delta', 'username': 'delta_test', 'tenant_id': 'company-a', 'role': 'employee'}
    assert response.json() == expected
    login = writable.post('/auth/login', json={k: NEW_ACCOUNT[k] for k in ('username', 'password')})
    assert login.status_code == 200
    headers = auth(login.json()['access_token'])
    assert writable.get('/me', headers=headers).json() == expected
    assert writable.get('/admin/users', headers=headers).status_code == 403
    assert writable.get('/projects/101', headers=headers).status_code == 200
    assert writable.get('/projects/201', headers=headers).status_code == 404
    assert expected in writable.get('/admin/users', headers=auth('alice')).json()
    assert expected not in writable.get('/admin/users', headers=auth('bob')).json()
    with next_session() as session:
        row = session.scalar(select(UserRow).where(UserRow.username == 'delta_test'))
        assert row.password_hash.startswith('$argon2id$')
        assert row.password_hash != NEW_ACCOUNT['password']


def test_role_changes_apply_to_existing_token(writable):
    path = '/admin/users/charlie/role'
    assert writable.patch(path, headers=auth('alice'), json={'role': 'admin'}).status_code == 200
    assert writable.get('/admin/users', headers=auth('charlie')).status_code == 200
    assert writable.patch(path, headers=auth('alice'), json={'role': 'employee'}).status_code == 200
    assert writable.get('/admin/users', headers=auth('charlie')).status_code == 403
    assert writable.patch('/admin/users/alice/role', headers=auth('charlie'), json={'role':'employee'}).status_code == 403


@pytest.mark.parametrize('actor,target', [('alice','bob'), ('bob','alice'), ('bob','charlie'), ('alice','unknown_user')])
def test_cross_tenant_user_role_denied(writable, actor, target):
    response = writable.patch(f'/admin/users/{target}/role', headers=auth(actor), json={'role':'employee'})
    assert response.status_code == 404
    assert response.json() == {'detail':'User not found'}
    assert writable.get('/admin/users', headers=auth('alice')).status_code == 200
    assert writable.get('/admin/users', headers=auth('bob')).status_code == 200


@pytest.mark.parametrize('actor', ['alice', 'bob'])
def test_admin_cannot_demote_self(writable, actor):
    assert writable.patch(f'/admin/users/{actor}/role', headers=auth(actor), json={'role':'employee'}).status_code == 403
    assert writable.get('/admin/users', headers=auth(actor)).status_code == 200


@pytest.mark.parametrize('method,path,body', [('POST','/admin/users',NEW_ACCOUNT), ('PATCH','/admin/users/alice/role',{'role':'employee'})])
@pytest.mark.parametrize('actor,expected', [('charlie',403), (None,401)])
def test_user_management_requires_admin(writable, method, path, body, actor, expected):
    assert writable.request(method,path,headers=auth(actor) if actor else {},json=body).status_code == expected


@pytest.mark.parametrize('extra', [{'role':'admin'}, {'tenant_id':'company-b'}, {'id':1}, {'password_hash':'fake'}])
def test_user_create_mass_assignment(writable, extra):
    assert writable.post('/admin/users', headers=auth('alice'), json={**NEW_ACCOUNT, **extra}).status_code == 422


@pytest.mark.parametrize('body', [{'role':'superadmin'}, {'role':'admin','tenant_id':'company-b'}, {'role':'admin','password_hash':'fake'}])
def test_role_change_validation(writable, body):
    assert writable.patch('/admin/users/charlie/role', headers=auth('alice'), json=body).status_code == 422
    assert writable.get('/admin/users', headers=auth('charlie')).status_code == 403


@pytest.mark.parametrize('extra', [{'username':'UPPER'}, {'username':'ab'}, {'password':'short'}, {'name':'  '}, {'name':'a\x00b'}])
def test_invalid_new_account(writable, extra):
    response = writable.post('/admin/users', headers=auth('alice'), json={**NEW_ACCOUNT, **extra})
    assert response.status_code == 422
    assert NEW_ACCOUNT['password'] not in response.text


@pytest.mark.parametrize('username', ['alice', 'bob'])
def test_duplicate_username(writable, username):
    response = writable.post('/admin/users', headers=auth('alice'), json={**NEW_ACCOUNT,'username':username})
    assert response.status_code == 409
    assert response.json() == {'detail':'Username unavailable'}
    assert writable.get('/admin/users', headers=auth('alice')).status_code == 200


def test_user_fixtures_unchanged(database):
    with Session(database) as session:
        rows = session.scalars(select(UserRow).where(UserRow.id.in_([1,2,3])).order_by(UserRow.id)).all()
        assert [(row.username,row.role) for row in rows] == [('alice','admin'),('bob','admin'),('charlie','employee')]
        assert session.scalar(select(UserRow).where(UserRow.username == 'delta_test')) is None


def test_stale_admin_role_rechecked(writable):
    from fastapi import HTTPException
    from lab.main import User, lock_user_administration
    assert writable.patch('/admin/users/charlie/role', headers=auth('alice'), json={'role':'admin'}).status_code == 200
    stale = User.model_validate(writable.get('/me', headers=auth('charlie')).json())
    assert stale.role == 'admin'
    assert writable.patch('/admin/users/charlie/role', headers=auth('alice'), json={'role':'employee'}).status_code == 200
    with next_session() as session:
        with pytest.raises(HTTPException) as exc:
            lock_user_administration(stale, session)
        assert exc.value.status_code == 403
