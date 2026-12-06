# Batch 5 — Engine persistence and cloud security

## Local PostgreSQL migration

Stop the dashboard and all scan/triage processes first. From the repository root:

```sh
python -m flawops.postgres configure
docker compose --env-file .env.engine -f compose.engine.yaml up -d --wait
python -m flawops.postgres migrate
export FLAWOPS_ENGINE_BACKEND=postgres
python -m flawops.engine report
FLAWOPS_TEST_ENGINE_POSTGRES=1 python -m pytest -q tests/test_batch5.py
```

The separate engine PostgreSQL 17 service binds to `127.0.0.1:55433`. The lab database on 55432 is unchanged. The engine password is generated once, stored in `.env.engine` (mode 0600, ignored by Git). This is a local owner account, not production least-privilege provisioning. Stop all writers during the migration. The migration reads SQLite in a read-only transaction, validates database integrity and foreign keys, copies runs, findings, observations, lifecycle events and CVSS assessments atomically, checks actual copied rows, and advances event/assessment identity sequences. It refuses to merge a different populated database. Repeating the migration before any new writes is safe. The original SQLite file is retained as a rollback snapshot; no deletion or automatic dual-write. Keep the original private. After PostgreSQL receives new scans, reverting to SQLite will not include those new observations.

Set `export FLAWOPS_ENGINE_BACKEND=postgres` in every new terminal used for engine, dashboard, Docker scanners and cloud scanners. The default remains SQLite for backward compatibility and CI. `--db PATH` explicitly selects SQLite even when the environment variable is set. The dashboard reads PostgreSQL with a repeatable-read, read-only transaction and exposes no mutations. If a connection fails, it does not silently fall back to SQLite.

The opt-in live database test creates and drops only a uniquely named temporary schema. Do not expose either database publicly. The migration schema is version 1; future incompatible changes should use migrations rather than changing CREATE TABLE IF NOT EXISTS.

## Checkov static cloud assessment

```sh
python -m flawops.cloud_scans prepare
python -m flawops.cloud_scans scan --variant vulnerable
python -m flawops.cloud_scans scan --variant patched
```

Uses a fixed published Checkov image (3.2.175); intentionally pinned for reproducibility rather than claimed latest. The scanner has no network, Docker socket, cloud credentials or access to the repository itself; it receives only a disposable read-only `.tf` snapshot. No AWS account, Terraform install or deployment is required. Checkov's offline mode omits some metadata including severity; these findings are UNKNOWN, not LOW. The patched fixture fixes selected controls but is not assumed free of all findings. The image pull and live Checkov scan need verification on Kali. See `cloud/README.md`. The scanner records failure if the report is malformed, coverage is empty or the exit code disagrees with results.

## CodeQL

The dedicated public-repository GitHub Actions workflow uses pinned CodeQL actions, Python no-build extraction, maintained source paths and a downloadable SARIF artifact. The intentional vulnerable benchmark and paired lab generator are excluded. CodeQL is free for eligible public repositories on GitHub; private use has license requirements. No CodeQL scan has been executed yet. After publishing, enable code scanning if needed, run the workflow and download its SARIF artifact. Import using the exact Git revision from the workflow:

```sh
python -m flawops.engine import codeql /path/to/python.sarif --asset maintained-code --revision COMMIT_SHA
```

The adapter preserves imported status because ingestion alone is not proof of verified coverage. CodeQL workflow execution and report compatibility remain pending. The existing Semgrep CI gate is unchanged; the CodeQL workflow is a separate security check, not a deployment gate by itself.

## Observed Batch 4 scanner evidence (reported by operator)

- Trivy image: completed, 241 scanner-reported findings, 6.433 seconds. No claim that all findings were validated.
- ZAP patched variant: completed, 5 URLs, 56 passed passive check categories, 6 warning categories, 22.309 seconds. Warnings include missing CSP, anti-clickjacking and content-type headers, external script inclusion and missing SRI on Swagger UI, and informational modern-web-app detection. Root URL returned 404 during spidering, limiting coverage. No authenticated or active DAST claim.

References: Checkov CLI command reference https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html ; GitHub CodeQL https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual/database-create ; CodeQL action https://github.com/github/codeql-action .
