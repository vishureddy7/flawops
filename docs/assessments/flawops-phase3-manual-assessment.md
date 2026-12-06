# FlawOps Lab — Manual API Security Assessment

Status: In progress — observations must be filled from actual manual testing.

## Scope and method

- Vulnerable lab: `http://127.0.0.1:8101`
- Patched lab: `http://127.0.0.1:8102`
- Synthetic data only; read-only API requests in this assessment.
- Tool: Burp Suite Repeater (record actual version below).
- These are deliberately seeded weaknesses, not independent discoveries.
- Do not record live JWTs, passwords, login response bodies or `.env` contents.

Assessment date: PENDING  
Git revision: PENDING  
Burp version: PENDING

## Test matrix

Expected results are hypotheses from the known lab design. Fill actual results after executing each request. Verify response contents, not just status codes.

| Case | Identity | GET route | Expected vulnerable | Actual vulnerable | Expected patched | Actual patched | Evidence reference |
|---|---|---|---|---|---|---|---|
| CTRL-01 | Alice | `/projects/101` | 200 | PENDING | 200 | PENDING | PENDING |
| CTRL-02 | Alice | `/admin/users` | 200 | PENDING | 200 | PENDING | PENDING |
| CTRL-03 | Bob | `/projects/201/documents/2001` | 200 | PENDING | 200 | PENDING | PENDING |
| CTRL-04 | Unauthenticated | `/projects/101` | 401 | PENDING | 401 | PENDING | PENDING |
| LAB-001 | Alice | `/projects/201` | 200 | PENDING | 404 | PENDING | PENDING |
| LAB-002 | Charlie | `/admin/users` | 200 | PENDING | 403 | PENDING | PENDING |
| LAB-003 | Alice | `/projects/101/documents/2001` | 200 | PENDING | 404 | PENDING | PENDING |

## LAB-001 — Cross-tenant project read (seeded)

- CWE-639; OWASP API1:2023 BOLA.
- Evidence to look for: project ID 201 and `tenant_id` of `company-b` in Alice's vulnerable response.
- Expected impact: unauthorized read of another organization's project metadata (not proof of write access).
- Actual vulnerable response (minimal redacted excerpt): PENDING
- Actual patched response (minimal redacted excerpt): PENDING
- Positive control result: PENDING
- Manual conclusion: PENDING
- Root cause, remediation, CVSS vector and severity: PENDING white-box review and scoring.

## LAB-002 — Employee access to administrator function (seeded)

- CWE-862; OWASP API5:2023 BFLA.
- Evidence to look for: Charlie can retrieve the Company A user list (Alice and Charlie).
- Expected impact: unauthorized read of administrator-only user directory; no proof of admin write access.
- Actual vulnerable response (minimal redacted excerpt): PENDING
- Actual patched response (minimal redacted excerpt): PENDING
- Positive control result: PENDING
- Manual conclusion: PENDING
- Root cause, remediation, CVSS vector and severity: PENDING white-box review and scoring.

## LAB-003 — Nested document authorization bypass (seeded)

- CWE-639; OWASP API1:2023 BOLA.
- Evidence to look for: document 2001, `project_id` 201, and synthetic content `Fixture B only` in Alice's response under project 101.
- Expected impact: unauthorized read of a document from another organization.
- Actual vulnerable response (minimal redacted excerpt): PENDING
- Actual patched response (minimal redacted excerpt): PENDING
- Positive control result: PENDING
- Manual conclusion: PENDING
- Root cause, remediation, CVSS vector and severity: PENDING white-box review and scoring.

## Evidence convention

For each environment and test, record method, route, identity, actual HTTP status, and minimal relevant response JSON. Replace the entire Authorization value with `[REDACTED]`. Remove credentials from screenshots before saving or sharing. Do not include login responses. Record unexpected outcomes rather than forcing results to match expectations.

## Conclusion

Manual verification: PENDING. No independent findings or detection accuracy are claimed. A denied response alone does not prove the fix if the legitimate access control also fails.
