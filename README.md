# FlawOps

**Application Security & DevSecOps platform** | Local-first security engineering reference implementation

FlawOps connects static analysis, dependency and container assessment, secret detection, passive web scanning, infrastructure-as-code assessment, finding lifecycle management and optional AI-assisted triage. A synthetic multi-tenant FastAPI lab provides repeatable authorization and remediation tests. This is a portfolio/research implementation, not a production-ready or independently audited security product.

## Architecture

```mermaid
flowchart LR
  A[Owned lab / static fixtures] --> B[Isolated scanner runners]
  B --> C[Normalization and fingerprinting]
  D[Imported CodeQL SARIF and scanner reports] --> C
  C --> E[(PostgreSQL or SQLite)]
  E --> F[Read-only dashboard]
  E --> G[Human-reviewed lifecycle and CVSS]
  C --> H[Fail-closed severity gate]
  G --> I[Approved metadata only]
  I --> J[Optional Groq LLM]
  J --> K[(Separate advisory assessment store)]
  K --> F
  L[GitHub Actions] --> B
  L --> H
```

The lab database is separate from the findings database. AI cannot change lifecycle states, CVSS scores or security gate decisions. Exact scanner-local fingerprints deduplicate repeated observations; cross-scanner equivalence is not inferred automatically.

## Capabilities and verification

| Area | Implementation / evidence |
|---|---|
| AppSec lab | JWT, Argon2id, tenant-scoped CRUD, roles, PostgreSQL, paired authorization cases |
| SAST | Semgrep: 16 custom rules, locally executed; CodeQL: SARIF adapter and GitHub workflow, live workflow pending |
| DAST | ZAP: locally executed unauthenticated passive baseline; no comprehensive active DAST claim |
| Supply chain | Trivy source and image runners, Gitleaks source runner; Trivy image scan executed; source-run results not supplied |
| Cloud | Offline Checkov runner and paired Terraform fixtures; live results not supplied |
| Engine | Normalization, exact deduplication, lifecycle, CVSS v3.1, scan history, severity policy, PostgreSQL migration |
| DevSecOps | GitHub Actions workflows; local security gate verified; hosted execution and required-check enforcement pending |
| AI | Groq GPT-OSS 120B structured advisory triage executed; labelled evaluation results pending |
| UI | Local read-only findings and AI dashboards observed running |

## Measured results

| Evaluation | Precision | Recall | F1 | TP / FP / TN / FN |
|---|---:|---:|---:|---|
| Authored development fixtures (32) | 100% | 100% | 100% | 16 / 0 / 16 / 0 |
| Separate challenge fixtures (20) | 100% | 40% | 57.14% | 4 / 0 / 10 / 6 |

Both datasets are authored synthetic examples, not independent blind evaluations. The challenge corpus exposes six missed detections; no real-world accuracy claim is made. ZAP reported six alert categories before response hardening and four after. See [observed results](docs/release-evidence.md) and [assessment record](docs/assessments/phase3-results.md).

## Quick start (Linux, Python 3.12+, Docker)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]' -r lab/requirements.txt
python -m pytest -q
python -m lab_pair.verify
docker pull semgrep/semgrep:1.163.0
python -m benchmark.evaluate --docker --require-perfect
python -m benchmark.challenge_eval --docker
python -m flawops.engine scan --scope benchmark --docker
python -m flawops.engine scan --scope lab --docker --gate
python -m flawops.dashboard
```

Dashboard: http://127.0.0.1:8200/ . SQLite is the default for quick start. PostgreSQL is optional; see [migration](docs/batch5.md). The benchmark scope contains intentionally insecure code and is expected to block under the high-severity policy. A clean scan covers only its configured rules and scope.

## Documentation

- [Lab setup](lab/README.md), [paired environments](lab_pair/README.md), [threat model](docs/threat-model.md), [scope](docs/scope.md)
- [Engine](docs/engine-mvp.md), [benchmarks and CVSS](docs/batch3.md), [scanner runners](docs/batch4.md)
- [PostgreSQL and cloud scanning](docs/batch5.md), [AI setup and boundaries](docs/batch6.md), [challenge corpus and remediation](docs/batch7.md)
- [Release evidence and limitations](docs/release-evidence.md), [release checklist and demo](docs/release-guide.md), [security policy](SECURITY.md)

## Safety

Use only owned, synthetic or explicitly authorized targets. The vulnerable lab and unauthenticated dashboard must remain local. Do not deploy the vulnerable lab or Terraform fixtures to real infrastructure. Never publish environment files, credentials, JWTs, raw scanner reports or private assessment data. AI advice requires human verification. See [security policy](SECURITY.md).
