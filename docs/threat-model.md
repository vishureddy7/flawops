# Sentinel Lab — STRIDE threat model

Status: initial design review; not a security certification. Baseline: commit `97beff8` as reported by the developer; review performed against the cumulative Phase 1–2.5.2 source bundles, not a live checkout. Revisit after architecture, authentication, deployment or permissions change.

## 1. Scope, assets and assumptions

In scope: FastAPI lab, JWT authentication, tenant-scoped project/document/user APIs, PostgreSQL 17, local configuration and seed process, generated comparison labs and static benchmark corpus. Future scanners, AI, CI/CD and dashboard are out of scope for this version and require their own threat model before release.

Protected assets: password hashes and synthetic seed passwords; JWT signing key and issued tokens; database password; user identity/role/tenant records; project and document data; availability; security test integrity; source and fixture labels.

Actors: unauthenticated caller; employee; organization administrator; administrator in a different tenant; local developer; malicious or compromised local process. There is no platform-wide administrator in this implementation. All same-tenant members may read all their tenant's projects and documents by design; per-project membership is not implemented. Only synthetic data is permitted. Host/OS compromise is outside the protection guarantees of this lab.

## 2. Data flow diagram (current system)

```mermaid
flowchart TB
    U[Local browser / Burp / test client]
    subgraph HOST[Local development host]
        A[FastAPI API :8000]
        S[(Local .env secrets)]
        D[Developer / migration and seed scripts]
        subgraph DBBOUNDARY[Docker database boundary]
            P[(PostgreSQL :5432)]
        end
        subgraph V[Disposable vulnerable process :8101]
            VA[Generated vulnerable API]
            VS[(Temporary SQLite)]
            VA <--> VS
        end
        subgraph F[Disposable patched process :8102]
            FA[Generated patched API]
            FS[(Temporary SQLite)]
            FA <--> FS
        end
        B[Static benchmark files and manifest]
    end
    U <-->|F1 HTTP JSON and bearer token| A
    S -->|F2 DB password and signing key| A
    A <-->|F3 SQL via localhost :55432| P
    D -->|F4 configuration| S
    D -->|F5 migrations and synthetic seed| P
    U <-->|F6 localhost HTTP| VA
    U <-->|F7 localhost HTTP| FA
    D -->|F8 fixture validation and generation| B
```

The comparison lab subgraphs represent separate processes and data, NOT hardened security sandboxes. Both use temporary SQLite and independent in-memory keys. No comparison-lab connection to the PostgreSQL database is intended. The API trust boundary also includes authorization between tenant A and B, despite their sharing the same service and database.

| Boundary | Rule |
|---|---|
| TB1 Client → API (F1, F6, F7) | Treat all input and bearer tokens as untrusted. HTTP is allowed only for local synthetic testing. |
| TB2 Tenant and role boundary (within API and F3) | Server determines identity, tenant and permissions; query must enforce resource ownership. |
| TB3 API → database (F3, F5) | Database credentials and SQL parameters must be protected; database constraints enforce relationships. |
| TB4 Host secrets/developer → API (F2, F4) | Restrict local files and avoid exposing secrets in logs, commits or reports. |
| TB5 Generated labs vs baseline and host (F6, F7) | Separate data/keys; loopback only; no real credentials. Hardened execution isolation still pending. |
| TB6 Repository → benchmark/CI (F8) | Treat fixture labels and source revisions as integrity-sensitive. Future CI must distinguish intentional fixtures from deployable code. |

## 3. Risk method

STRIDE categories: spoofing (authenticity), tampering (integrity), repudiation (accountability), information disclosure (confidentiality), denial of service (availability), elevation of privilege (authorization).

Priority is qualitative, based on impact and plausibility in an enterprise deployment, not a CVSS score or measured exploitability. High = major access/secret/integrity/availability risk requiring attention before production-like use; Medium = meaningful risk with narrower scope or prerequisites. Status: `control tested` = corresponding regression tests exist and baseline suite passed per developer; `partial` = control exists but residual risk or verification gap remains; `open` = missing or not verified. No risk is accepted for production by this document. Owner for all items initially: project maintainer.

## 4. Threat register

| ID | STRIDE / boundary | Scenario | Priority | Existing control and evidence | Status / next action |
|---|---|---|---|---|---|
| TM-01 | S / TB1 | Invalid, expired or modified JWT impersonates a user | High | `lab/auth.py:token_user_id`; explicit HS256, required claims, issuer/audience; `test_reject_invalid_jwt` | control tested; add boundary cases as needed |
| TM-02 | S / TB1 | Repeated password guesses or stolen credentials | High | Argon2id, dummy hash for unknown user, generic 401; `test_invalid_login`, `test_password_hashes` | partial; add rate limits, monitoring and production MFA design |
| TM-03 | I,S / TB4 | Local signing key or seed password disclosed | High | `lab/configure_auth.py:configure`, `.gitignore`, random key, 0600 file; `test_configuration_is_idempotent` | partial; verify local permissions, scan history before publishing, rotate exposed credentials; seed passwords remain in local .env |
| TM-04 | I,E / TB2 | Cross-tenant project read | High | `lab/main.py:get_project`, tenant predicate; `test_cross_tenant_project`; LAB-001 intentional comparison weakness | control tested in baseline; record paired manual evidence |
| TM-05 | T,E / TB2 | Cross-tenant project update or deletion | High | Tenant-scoped update/delete statements; `test_cross_tenant_write_denied` | control tested; verify state remains unchanged in manual retest |
| TM-06 | I,E / TB2 | Document ID substituted under a different parent or tenant | High | `document_scope`, `owned_project`; `test_document_cross_tenant_and_parent`, `test_document_wrong_same_tenant_parent`; LAB-003 | control tested; record paired manual evidence |
| TM-07 | E / TB2 | Employee invokes administrator functionality | High | `require_admin`; `test_employee_denied`, `test_employee_cannot_write`; LAB-002 intentional comparison weakness | control tested; record paired manual evidence |
| TM-08 | T,E / TB2 | Request attempts to set tenant, role or resource ID | High | Pydantic extra=forbid and server-assigned fields; `test_mass_assignment_rejected`, `test_user_create_mass_assignment`, `test_document_mass_assignment` | control tested; review future write models |
| TM-09 | E,T / TB2 | Demoted administrator retains access or concurrent demotions remove all admins | High | DB role lookup each request; tenant-row lock and caller recheck for user administration; `test_role_changes_apply_to_existing_token`, `test_stale_admin_role_rechecked` | partial; real concurrent PostgreSQL transactions not verified; other writes can still race with a role change |
| TM-10 | R / TB1,TB2 | Administrator denies performing a role change or deletion | Medium | No dedicated durable actor/action audit trail; generic application logs not sufficient | open; implement protected audit events and test accountability |
| TM-11 | D / TB1,TB3 | Password hashing, oversized requests or unbounded list endpoints exhaust resources | High | Some field length limits; no global request budget, login throttle or list pagination | open; add request limits, throttling and pagination; verify bounded local tests |
| TM-12 | T,I / TB3 | Untrusted input changes SQL semantics or excessive DB rights amplify compromise | High | SQLAlchemy bound values in reviewed routes; DB owner credentials currently used | partial; review all raw SQL paths, separate migration and runtime DB roles; BENCH-001 is static only |
| TM-13 | I,S / TB1 | Bearer token intercepted or reused before expiry | High | 900-second expiry, no-store login response; localhost binding | partial; production TLS, revocation strategy and safe client storage not implemented |
| TM-14 | I,D / TB5 | Vulnerable process accesses host resources or becomes externally reachable | High | Loopback runner, independent keys/temp DB, blocked external engine; `lab_pair/runner.py:environment` | partial; use disposable VM or restricted container before adding active scanner workflows; no public exposure |
| TM-15 | T / TB6 | Fixture labels or source changes invalidate benchmark | Medium | `benchmark/validate.py`, manifest digests, `tests/test_benchmark.py` | partial; hashes detect inconsistency, not malicious relabeling; add reviewed revisions and held-out cases |
| TM-16 | I / TB1,TB2 | Account existence leaked via duplicate username response | Medium | Generic login failure; globally unique usernames and 409 creation response still expose availability to tenant admins | open; document design trade-off or use tenant-scoped identity |
| TM-17 | I / TB1 | Sensitive fields returned in API or errors | High | Separate User response model, sanitized validation/DB errors; `test_password_not_echoed` and login/user tests | partial; audit logs and new response schemas, avoid sharing raw tokens |
| TM-18 | T,D / TB3 | Project deletion unintentionally removes all associated documents | Medium | Explicit foreign-key cascade; `test_document_parent_cascade`; admin-only delete | partial; consider confirmation, audit and recovery policy |

## 5. Verification and next-phase handoff

1. Run `python -m benchmark.validate` and `python -m pytest -q` in the existing venv; record actual output. These check integrity and existing regressions, not all threats.
2. Verify generated labs via `python artifacts/paired/patched/run.py --check` and `python artifacts/paired/vulnerable/run.py --check` (if missing, build using `python -m lab_pair.build` first). Use only the provided runner on loopback with synthetic data. The build refuses existing output directories; use a new `--output` if rebuilding.
3. Phase 3 manual assessment: record LAB-001, LAB-002 and LAB-003 separately with role, request route, actual status, minimal redacted response evidence and patched retest. Include a legitimate-access control for each. Distinguish intentionally seeded cases from independent findings.
4. Prioritize unresolved threats TM-02, TM-09, TM-10, TM-11, TM-12, TM-13 and TM-14 before any production-like release. No load testing or external targets required for this phase.
5. Do not count static BENCH-001–006 as runtime findings; their labels describe narrow intended weaknesses, not verified scanner detections. Record scanner performance only after scanners run.

## 6. References

- OWASP Threat Modeling Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html
- Microsoft Secure by Design: https://www.microsoft.com/en-us/securityengineering/sdl/practices/secure-by-design
- Local source: `lab/main.py`, `lab/auth.py`, `lab/db.py`, `lab/models.py`, `lab/configure_auth.py`, `compose.lab.yaml`, `lab_pair/`, `benchmark/`, `tests/test_lab.py`, `tests/test_benchmark.py` and `docs/scope.md`.
