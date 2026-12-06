# FlawOps

Application Security and DevSecOps platform built with Python, FastAPI, PostgreSQL and Docker.

## About the project

FlawOps brings security testing, vulnerability management and CI/CD security checks into one application. Instead of reviewing separate reports from different scanners, security teams can view findings in one place, track their status, assess severity and verify fixes before releasing code.

The project also includes a multi-tenant web application with users, roles, projects and documents. It provides a controlled environment for testing access control vulnerabilities and comparing vulnerable code with patched code.

I wanted to understand the entire application security process, from finding a vulnerability and reviewing its source code to fixing it, retesting it and preventing it from reaching a release.

## What FlawOps does

- Runs security scans and converts different scanner reports into a common finding format.
- Removes duplicate findings from repeated scans and maintains scan history.
- Tracks vulnerability status, remediation and reviewer-assigned CVSS v3.1 scores.
- Blocks the local security gate when high severity findings are present or a required scan fails.
- Tests authorization across different users, roles and organizations.
- Displays findings, severity distribution, remediation status and AI assessments in a web dashboard.
- Uses Groq's GPT-OSS 120B model to explain findings, suggest fixes and assist with vulnerability triage. AI recommendations require human review and cannot change finding status or security gate decisions.

## Security tools

| Tool | Purpose | Verification |
| --- | --- | --- |
| Semgrep | Static source code analysis with 16 custom rules | Executed locally |
| OWASP ZAP | Passive web security testing | Executed locally |
| Trivy | Dependency and container security | Container scan verified; dependency runner fix pending live retest |
| Gitleaks | Secret detection | Git history scan passed; source runner fix pending live retest |
| Checkov | Terraform and cloud configuration security | Executed locally on both Terraform variants |
| CodeQL | Static analysis and SARIF import | Hosted workflow and SARIF import verified |

Burp Suite and Swagger UI can also be used for manual API testing against the local lab.

## How it works

```mermaid
flowchart LR
    A[Lab and code fixtures] --> B[Security scanners]
    B --> C[FlawOps engine]
    I[Imported scanner reports] --> C
    C --> D[(Findings database)]
    C --> E[Security gate]
    D --> F[Security dashboard]
    D --> G[Human review and CVSS]
    G --> H[Optional AI triage]
    H --> J[(Advisory assessments)]
    J --> F
    K[GitHub Actions] --> B
    K --> E
```

The engine uses stable fingerprints to identify repeated findings from the same scanner. Findings from different scanners are not automatically merged. The lab database is separate from the findings database, and AI receives only approved metadata or curated synthetic examples.

## Testing and results

The custom Semgrep rules were tested against 52 labelled code samples. The second dataset uses different coding patterns to check whether the rules work beyond their original examples.

| Metric | Development dataset | Challenge dataset |
| --- | ---: | ---: |
| Code samples | 32 | 20 |
| True positives | 16 | 4 |
| True negatives | 16 | 10 |
| False positives | 0 | 0 |
| False negatives | 0 | 6 |
| Precision | 100% | 100% |
| Recall | 100% | 40% |
| F1 score | 100% | 57.14% |
| Scan time | 4.483 s | 3.024 s |

The challenge results show that some rules miss alternative implementations of SQL injection, XSS and other weaknesses. Both datasets contain authored synthetic examples, so these numbers should not be interpreted as real-world scanner accuracy.

Other results recorded during development:

- 265 automated tests passed on Kali, with one opt-in PostgreSQL test skipped. The separate live engine PostgreSQL suite passed all 11 tests. The latest scanner-fix suite passed 277 tests locally, pending Kali and CI verification.
- 18 threat scenarios documented using STRIDE.
- Three deliberately introduced authorization weaknesses reproduced through HTTP status comparisons and retested against the patched lab.
- OWASP ZAP reported six alert categories before response header hardening and four afterward.
- The local security gate blocked the vulnerable benchmark and passed the patched lab scan.
- Three live AI assessments returned structured recommendations, averaging about 1.26 seconds per request. The AI classified all 12 synthetic evaluation cases correctly, including two adversarial cases. This does not measure the accuracy of all remediation advice or establish general prompt-injection resistance.

- Checkov reported 13 findings on vulnerable Terraform fixtures and 5 on patched fixtures. No cloud infrastructure was deployed.
- Both GitHub Actions workflows passed, and a CodeQL SARIF report was successfully imported with zero reported findings.
- All 14 automated authorization comparison checks passed, including legitimate-access controls.

See the [release evidence](docs/release-evidence.md) and [manual assessment](docs/assessments/phase3-results.md) for details and limitations.

## Tech stack

| Area | Technologies |
| --- | --- |
| Backend | Python, FastAPI, Pydantic |
| Database | PostgreSQL, SQLite, SQLAlchemy, Alembic |
| Frontend | Server-rendered HTML and CSS |
| Infrastructure | Docker, Docker Compose, Terraform fixtures |
| Testing and automation | Pytest, GitHub Actions |
| AI | Groq API, GPT-OSS 120B |

## Getting started

Requirements: Python 3.12 or later, Git, Docker and Docker Compose. Run the following commands from the repository root on Linux.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]' -r lab/requirements.txt
python -m pytest -q
python -m lab_pair.verify
```

Run the static analysis benchmark and scan the lab:

```bash
docker pull semgrep/semgrep:1.163.0
python -m benchmark.evaluate --docker --require-perfect
python -m benchmark.challenge_eval --docker
python -m flawops.engine scan --scope benchmark --docker
python -m flawops.engine scan --scope lab --docker --gate
```

The benchmark contains intentionally vulnerable code, so a blocked security gate for that scope is expected. The lab scan only checks the configured rules and is not proof that the application is vulnerability-free.

Start the dashboard:

```bash
python -m flawops.dashboard
```

Open http://127.0.0.1:8200/ in your browser. SQLite is the default for a quick setup. See the [PostgreSQL setup](docs/batch5.md) to use the separate findings database. AI is optional and can be configured using the [AI setup guide](docs/batch6.md). No local model download is required.

## Project documentation

| Document | Contents |
| --- | --- |
| [Lab setup](lab/README.md) and [paired environments](lab_pair/README.md) | Application setup and authorization testing |
| [Threat model](docs/threat-model.md) and [scope](docs/scope.md) | STRIDE analysis and testing boundaries |
| [Security engine](docs/engine-mvp.md) | Finding normalization, storage and lifecycle |
| [Benchmarks and CVSS](docs/batch3.md) | Rule evaluation and severity scoring |
| [Scanner integration](docs/batch4.md) | Dashboard and Docker scanner runners |
| [PostgreSQL and cloud scanning](docs/batch5.md) | Database migration and Terraform checks |
| [AI integration](docs/batch6.md) | Model configuration, input filtering and evaluation |
| [Challenge benchmark and remediation](docs/batch7.md) | Detection limits and security improvements |
| [Release guide](docs/release-guide.md) | Verification, publication and demo instructions |

## Current limitations

FlawOps is a portfolio and research project, not a production security product. The dashboard is currently read-only and intended for local use. ZAP scanning is unauthenticated and passive. Advanced cross-scanner correlation, independent blind benchmark testing and production deployment enforcement remain future work. Branch protection has been created; enforcement still needs verification. The patched lab retains ZAP and Checkov findings, and the Gitleaks and Trivy source runners require a live retest.

Only test applications and infrastructure that you own or are authorized to assess. The vulnerable lab and Terraform fixtures are for training and must not be deployed to real infrastructure. Keep API keys, credentials and private scan reports out of Git. See [SECURITY.md](SECURITY.md) for the security policy.

## License

[MIT](LICENSE)
