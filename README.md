# FlawOps — Application Security & DevSecOps Platform

Local-first security engineering project with a multi-tenant enterprise training API, threat model, paired vulnerable/patched environments, scanner orchestration and vulnerability management. Development in progress; not a production security platform.

## Quick start (Python 3.12+, Docker)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]' -r lab/requirements.txt
python -m pytest -q
docker pull semgrep/semgrep:1.163.0
python -m benchmark.evaluate --docker --require-perfect
python -m flawops.engine scan --scope lab --docker --gate
python -m flawops.engine report
```

See [lab setup](lab/README.md), [paired environments](lab_pair/README.md), [threat model](docs/threat-model.md), [engine](docs/engine-mvp.md), [benchmark](benchmark/README.md) and [Batch 3](docs/batch3.md).

## Boundaries

Only synthetic/owned local training targets. Never expose deliberately vulnerable examples publicly. No arbitrary URLs or scanner commands. Keep `.env`, generated artifacts and private evidence out of version control. See [scope](docs/scope.md). Scanner alerts are not automatically confirmed vulnerabilities. Clean selected scans do not establish overall security. Report only observed test and benchmark results.

## Local dashboard and expanded scanners

Run `python -m flawops.dashboard` and open http://127.0.0.1:8200/ to view actual stored findings, CVSS assessments and scan history. See [Batch 4](docs/batch4.md) for containerized Gitleaks, Trivy, isolated ZAP passive scanning, image scanning and CodeQL/Checkov report imports. See [observed development benchmark](docs/benchmark-development-results.md) for measured fixture results and their limitations.

## PostgreSQL engine and cloud security

See [Batch 5](docs/batch5.md) for the non-destructive engine database migration, static Terraform assessment with Checkov, and the public-repository CodeQL workflow. No cloud deployment is required. Engine backend selection is explicit; SQLite remains available for CI and local rollback.

## Hosted AI-assisted triage (optional)

Batch 6 adds opt-in Groq-based advisory vulnerability analysis, structured output validation, curated code review, separate local assessment storage, a read-only dashboard view and a synthetic AI evaluation suite. No API key is required for the scanner engine or CI. See [AI setup and trust boundaries](docs/batch6.md).

## Challenge benchmark and response hardening

Run `python -m benchmark.challenge_eval --docker` to evaluate the unchanged rules on a separate 20-fixture synthetic challenge corpus. See [Batch 7](docs/batch7.md) for security header changes, residual risks and release verification requirements. Challenge results are distinct from the authored development benchmark and are not an independent blind holdout.
