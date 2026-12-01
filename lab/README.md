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

## Phase 2.4.1 — Project CRUD

Apply migration `0003` before starting the API. It adds a PostgreSQL identity
sequence to the existing project primary key and preserves existing rows. New
PostgreSQL project IDs start above the existing maximum and the reserved demo
range. SQLite uses its existing integer primary key behavior.

Administrators can create, rename and delete projects within their own tenant.
Employees can read their own tenant's projects but cannot modify them. Project
write bodies accept only `name` (1–100 characters after trimming whitespace).
Ownership is assigned server-side; the update/delete predicates include both
project ID and authenticated tenant ID. Foreign or missing projects return 404.

Use only synthetic projects for manual writes. Create a new project, note its
returned ID, rename it, test denied access from the other accounts, then delete
that same newly created project. Do not alter seed projects 101 or 201.

Run `python -m pytest -q` and `SENTINEL_TEST_POSTGRES=1 python -m pytest -q tests/test_lab.py`
against a migrated, seeded local lab. Write tests use outer transactions and
savepoints; row changes roll back after each test. PostgreSQL sequence increments
are not rolled back, so gaps in generated IDs are normal. Do not run these tests
against a production database or while other clients are modifying fixtures.

Limitations: no document management, project-level membership, audit logging,
rate limiting or production hardening yet. The API remains localhost-only.

## Phase 2.4.2 — Text document management

Apply migration `0004` with `python -m alembic -c alembic-lab.ini upgrade head`.
No dependency changes or reseeding required. Each document has a generated ID,
project foreign key, title and plain-text content. Tenant ownership is derived
from the parent project, not stored redundantly or accepted from the client.
The existing project DELETE now cascades to its documents (permanent deletion).
Never delete the seeded projects. Only use disposable synthetic records.

- GET/POST `/projects/{project_id}/documents`: list metadata / create document.
- GET/PATCH/DELETE `/projects/{project_id}/documents/{document_id}`: read/edit/delete.
- Members read their tenant's documents; administrators write in their own tenant.
- Wrong project or tenant: 404; employee writes: 403; anonymous: 401.
- POST and PATCH require both `title` (1–150 trimmed characters) and `content`
  (1–10,000 characters); reject NUL characters and extra fields. PATCH replaces
  both editable fields, not a partial field merge. Lists omit document content.
- Example body: `{"title":"Security notes","content":"Synthetic training data"}`.

Run `python -m pytest -q` and `SENTINEL_TEST_POSTGRES=1 python -m pytest -q tests/test_lab.py`.
The tests create disposable documents and roll back data changes. PostgreSQL
identity sequence gaps remain normal. SQLite suite verified; PostgreSQL DDL
compiled offline but live integration requires local verification.

Plain text only: no binary uploads, path handling, document rendering, project
membership, pagination, audit logging or production rate/body-size limits yet.
Treat content as untrusted text in future UI code, never raw HTML. No new secrets.

## Phase 2.4.3 — User and role administration

Apply migration `0005` before running the API; this adds a PostgreSQL identity
sequence to the users primary key, preserving existing IDs. No new dependencies,
secrets or reseeding required. Do not reseed merely to apply the migration:
seeding deliberately restores synthetic account roles and passwords.

- `POST /admin/users`: create an employee using `username`, `name`, `password`.
  The server assigns tenant, ID and employee role. Usernames are globally unique
  and lower-case ASCII (3–64 chars, starts with a letter; digits and underscores
  allowed); password length 16–256. Duplicate usernames return generic 409.
- `PATCH /admin/users/{username}/role`: body `{"role":"admin"}` or
  `{"role":"employee"}`. Administrators can change roles of other authenticated
  accounts in their tenant, never their own. Missing/foreign accounts return 404.
  The caller is checked again after acquiring a tenant row lock; on PostgreSQL
  READ COMMITTED, role changes via this API are serialized per tenant. Other
  requests already in flight may still complete under the previous role.
- No account deletion, invitations, password resets, role audit trail or rate
  limiting. Creation reveals global username availability to administrators.
  Passwords are synthetic and local only; never commit them. Usernames immutable.
- Manual test: promote Charlie as Alice, verify Charlie's existing token now
  accesses GET /admin/users, then demote Charlie and verify 403. Restore Charlie
  to employee before tests. Avoid creating permanent accounts in the seeded
  test environment; the automated creation test rolls back automatically.

Run the full SQLite suite and the PostgreSQL test_lab.py suite as before. The
SQLite tests do not establish concurrent PostgreSQL locking correctness; the
migration was compiled offline and the PostgreSQL suite requires local testing.
