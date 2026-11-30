# Sentinel Lab — Phase 2.3

Local training only. Do not expose externally or use real personal data.

From repository root, with the Phase 2.2 database and virtual environment:

```bash
python -m pip install -r lab/requirements.txt
python -m lab.configure_auth
docker compose -f compose.lab.yaml up -d --wait
python -m alembic -c alembic-lab.ini upgrade head
python -m lab.seed
python -m pytest -q
SENTINEL_TEST_POSTGRES=1 python -m pytest -q tests/test_lab.py
python -m uvicorn lab.main:app --host 127.0.0.1 --port 8000
```

Swagger UI: http://127.0.0.1:8000/docs. POST /auth/login accepts JSON username and password; copy the access_token into Authorize (without the Bearer prefix). Passwords are generated and stored in the local ignored `.env` file. Do not paste secrets or JWTs into screenshots, logs or chat. Alice and Bob are administrators of separate tenants; Charlie is an employee of Alice's tenant. GET /admin/users lists only the administrator's tenant. Old demo tokens no longer work.

The migration adds username, password_hash and role fields; existing users remain unable to log in until configured. Seeding restores the three synthetic identities and their roles; reruns preserve password hashes when the configured password is unchanged. Do not use the seed script on a real database.

Tests default to isolated SQLite, including upgrade from the previous schema. The opt-in PostgreSQL suite reads the seeded local database; migration and config tests use temporary files. JWTs expire after 15 minutes; role and tenant are loaded from the DB on each request. JWT signing uses a dedicated random 256-bit HMAC key. Passwords use Argon2id; login errors do not distinguish missing users and wrong passwords. No refresh tokens, MFA, rate limiting, revocation list, TLS or production identity provider yet. The local lab is not production authentication. The dependency versions are ranges, not lockfiles.
