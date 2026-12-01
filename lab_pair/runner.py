"""Copied into a generated lab. Never runs against PostgreSQL or existing .env."""
import argparse
import json
import secrets
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent


@contextmanager
def environment():
    # Refuse to run directly from the source repository.
    variant = (ROOT / 'variant.txt').read_text().strip()
    if variant not in {'patched', 'vulnerable'} or (ROOT / '.env').exists():
        raise RuntimeError('Expected a generated synthetic lab without .env')
    import lab.auth as auth
    import lab.db as db
    from lab.main import app
    from lab.models import Base, DocumentRow
    from lab.seed import seed
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import Session
    from sqlalchemy import URL

    key = secrets.token_bytes(32)
    passwords = {name: secrets.token_urlsafe(24) for name in ('alice', 'bob', 'charlie')}
    old_key = auth.signing_key
    old_engine = db.get_engine

    def blocked_engine():
        raise RuntimeError('External database access is disabled in the comparison lab')

    with tempfile.TemporaryDirectory(prefix='sentinel-pair-') as tmp:
        engine = create_engine(URL.create('sqlite', database=str(Path(tmp) / 'synthetic.db')))

        @event.listens_for(engine, 'connect')
        def enable_fk(connection, record):
            connection.execute('PRAGMA foreign_keys=ON')

        def session():
            with Session(engine) as current:
                yield current

        auth.signing_key = lambda: key
        db.get_engine = blocked_engine
        app.dependency_overrides[db.get_session] = session
        app.title = f'Sentinel Lab — {variant.upper()} — synthetic data only'
        app.openapi_schema = None
        try:
            Base.metadata.create_all(engine)
            with Session(engine) as current:
                seed(current, passwords)
                current.add_all([
                    DocumentRow(id=1001, project_id=101, title='Synthetic A', content='Fixture A only'),
                    DocumentRow(id=2001, project_id=201, title='Synthetic B', content='Fixture B only'),
                ])
                current.commit()
            yield app, variant, passwords
        finally:
            app.dependency_overrides.pop(db.get_session, None)
            auth.signing_key = old_key
            db.get_engine = old_engine
            engine.dispose()


def check(app, variant, passwords):
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        headers = {}
        for user, password in passwords.items():
            r = client.post('/auth/login', json={'username': user, 'password': password})
            if r.status_code != 200:
                raise RuntimeError(f'Fixture login failed: {user}')
            headers[user] = {'Authorization': 'Bearer ' + r.json()['access_token']}
        cases = [
            ('control-own-project', 'alice', '/projects/101', 200, 200),
            ('control-admin', 'alice', '/admin/users', 200, 200),
            ('control-own-document', 'bob', '/projects/201/documents/2001', 200, 200),
            ('control-no-token', None, '/projects/101', 401, 401),
            ('LAB-001', 'alice', '/projects/201', 404, 200),
            ('LAB-002', 'charlie', '/admin/users', 403, 200),
            ('LAB-003', 'alice', '/projects/101/documents/2001', 404, 200),
        ]
        results = []
        for case, user, path, patched, vulnerable in cases:
            response = client.get(path, headers=headers.get(user, {}))
            expected = patched if variant == 'patched' else vulnerable
            passed = response.status_code == expected
            if response.status_code == 200:
                body = response.json()
                if case == 'LAB-001':
                    passed &= body.get('tenant_id') == 'company-b' and body.get('id') == 201
                if case == 'LAB-002':
                    passed &= isinstance(body, list) and {u['username'] for u in body} == {'alice', 'charlie'}
                if case == 'LAB-003':
                    passed &= body.get('project_id') == 201 and body.get('content') == 'Fixture B only'
            results.append({'case': case, 'expected': expected, 'actual': response.status_code, 'passed': bool(passed)})
        print(json.dumps({'variant': variant, 'checks': results}, indent=2))
        return all(item['passed'] for item in results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='run in-process checks, no server')
    args = parser.parse_args()
    with environment() as (app, variant, passwords):
        if args.check:
            raise SystemExit(0 if check(app, variant, passwords) else 1)
        import uvicorn
        port = 8101 if variant == 'vulnerable' else 8102
        print(f'{variant.upper()} local synthetic lab at http://127.0.0.1:{port}/docs', flush=True)
        for name, password in passwords.items():
            print(f'{name}: {password}', flush=True)
        uvicorn.run(app, host='127.0.0.1', port=port, proxy_headers=False, workers=1)
