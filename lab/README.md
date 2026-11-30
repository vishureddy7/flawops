# Sentinel Lab — local training only

Phase 2.2 uses PostgreSQL 17, SQLAlchemy 2 and Alembic. Keep the API and database bound to loopback only. Demo tokens are public synthetic fixtures, not real authentication. Never add real information.

From repository root with the virtual environment active:

1. `python -m pip install -r lab/requirements.txt`
2. Generate a local password in `.env` (if it exists, preserve it and add LAB_DB_PASSWORD manually if missing). `.env` must be ignored by Git.
3. `docker compose -f compose.lab.yaml up -d --wait`
4. `python -m alembic -c alembic-lab.ini upgrade head`
5. `python -m lab.seed`
6. `python -m pytest -q` (isolated SQLite schema and API tests)
7. `SENTINEL_TEST_POSTGRES=1 python -m pytest -q tests/test_lab.py` (read-only verification of the pre-seeded PostgreSQL lab)
8. `python -m uvicorn lab.main:app --host 127.0.0.1 --port 8000`

`/health` is a liveness check only. The existing demo API paths and tokens are unchanged. `docker compose -f compose.lab.yaml down` stops and removes containers but retains the named volume. Do not add `-v` unless intentionally deleting the lab database. Changing the .env password does not rotate an already initialized database password.

The local database owner is used for migrations and runtime in this teaching step. Separate least-privilege runtime and migration roles are future hardening work. PostgreSQL row-level security is not yet implemented. SQLAlchemy queries scope projects by tenant and use bound parameters. Package versions and container tags remain provisional until CI locking.
