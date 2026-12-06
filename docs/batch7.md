# Batch 7 — Challenge evaluation and response hardening

## Reproduce the additional benchmark

Run from the repository root with the existing virtual environment active:

```sh
python -m pytest -q
python -m benchmark.challenge_eval --docker
python -m benchmark.evaluate --docker --require-perfect
python -m lab_pair.verify
python -m flawops.engine scan --scope lab --docker --gate
python -m flawops.docker_scans zap --variant patched
```

`benchmark/challenge` contains 10 new pairs (20 static samples), including alternative expressions, APIs and data-flow shapes. Existing rules are deliberately unchanged. The evaluator checks source hashes, syntax, complete coverage, matching rule and line anchors. It records the rule and manifest hashes, scanner version, timings, precision, recall, F1, false-positive rate and unexpected alerts. It reports misses rather than treating them as errors. Do not tune the rule pack against these samples and then describe the result as independent test accuracy. This is a separately authored synthetic challenge corpus, not an independently sourced or blind holdout. The original 32 development fixtures and 20 challenge fixtures have separate manifests and scores. Do not execute fixture code or deploy it.

## Observed baseline and remediation plan

The developer reported ZAP's passive scan of the patched lab on 2026-12-06: five URLs, 56 PASS categories and six WARN categories; 22.309 seconds. This was unauthenticated, limited coverage. The root path returned 404. The warning categories were external JavaScript inclusion, anti-clickjacking header missing, X-Content-Type-Options missing, CSP missing, modern web application (informational classification), and missing subresource integrity. These are scanner observations, not six confirmed vulnerabilities.

This batch adds X-Frame-Options: DENY, X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer and Cache-Control: no-store to normal lab responses, including handled API errors and the interactive docs. A default-deny CSP is set on non-HTML responses. The FastAPI Swagger UI HTML is intentionally exempt from that CSP because it currently uses inline initialization and external assets. The docs remain localhost-only; SRI, self-hosted pinned documentation assets, a restrictive docs CSP, broader authenticated DAST coverage, TLS, audit logging, and login rate limiting remain open. No claim of complete ZAP remediation is made. The paired lab generator retains the three intentional authorization weaknesses in the vulnerable variant. Automated header assertions are not equivalent to live browser or DAST retesting.

References: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html ; https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html

## Evidence checklist before release

- [ ] All Python tests and both PostgreSQL integration suites pass on the developer machine.
- [ ] Record development and challenge benchmark JSON separately; no invented metrics.
- [ ] Record ZAP retest observations and residual risks, including docs CSP and external assets.
- [ ] Record live Gitleaks, Trivy filesystem, Checkov vulnerable/patched scans, and engine migration verification.
- [ ] Record the actual AI evaluation (12 cases, including two adversarial examples); review advice for correctness separately. In the reported YAML example, the model incorrectly included `yaml.safe_load` among unsafe loaders. Do not describe schema compliance as factual accuracy.
- [ ] Check CodeQL and the security workflow on GitHub, configure required checks, and document what is actually enforced.
- [ ] Inspect Git history and working tree for credentials and private evidence before publishing. Never commit API keys or database credentials.

This update is intentionally limited to challenge evaluation and response-header hardening. It adds no new external dependencies, requires no database migration, and preserves the existing scanners, rule pack, AI engine and persistence layers.
