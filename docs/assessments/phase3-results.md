# FlawOps Lab — Phase 3 assessment record

Scope: synthetic localhost lab ports 8101 (vulnerable) and 8102 (patched).
Source: project operator's reported manual HTTP status codes; tool, timestamp, raw response bodies and positive controls not supplied. These are seeded weaknesses, not independent discoveries.

| Case | Identity and GET route | Vulnerable observed | Patched observed | Classification |
|---|---|---:|---:|---|
| LAB-001 | Alice `/projects/201` | 200 | 404 | CWE-639 / OWASP API1:2023 |
| LAB-002 | Charlie `/admin/users` | 200 | 403 | CWE-862 / OWASP API5:2023 |
| LAB-003 | Alice `/projects/101/documents/2001` | 200 | 404 | CWE-639 / OWASP API1:2023 |

## White-box review (generator source)

- LAB-001: `lab_pair/build.py` removes the tenant predicate from the project retrieval query. The patched baseline retains the project ID and authenticated tenant predicates. Potential impact: cross-tenant read of project metadata; no write access claimed.
- LAB-002: the vulnerable generator changes the `list_users` dependency from `Admin` to ordinary `current_user`. The baseline requires the administrator role. Potential impact: employee access to a restricted user directory, not administrator write access.
- LAB-003: the generator removes `document_scope(project_id, user)` from document lookup. The baseline checks both the parent project and its tenant. Potential impact: reading confidential cross-tenant document content.

## Retest and scoring

The six reported statuses match the expected comparison. Full manual evidence is incomplete. Record minimal sanitized response excerpts, legitimate-access controls and the revision before claiming a complete VAPT assessment. Run both generated applications with `--check` for automated body assertions on the seeded cases. These do not replace manual evidence. CVSS scoring remains pending; no CVSS vector or score is invented. No scanner detection or accuracy is claimed in this assessment.
