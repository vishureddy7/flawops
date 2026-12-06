# Release evidence — 6 December 2026

This record distinguishes observed operator results from implementation and pending verification. The results are not an independent audit.

## Static analysis

Semgrep 1.163.0; same rule SHA-256 for both runs: `a646e83938207785dca94e3110e045b25590f662b341b0cc41dd31f91e253884`.

| Dataset | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Development (32) | 16 | 0 | 16 | 0 | 1 | 1 | 1 | 0 | 4.483 |
| Challenge (20) | 4 | 0 | 10 | 6 | 1 | 0.4 | 0.571429 | 0 | 3.024 |

Development manifest: `c80db61d2812e784758bbc2de5d999f0bdbb02a404df988d0852e2b7ccb53982`. Challenge manifest: `6421d85842db2cfba5a4945d964d30f55d4b4678faf14af039c99ca690101bff`.

Missed challenge patterns: SQL concatenation, HTML concatenation, alternative YAML loader, TLS POST call, variable JWT options and alternative random token API. Preserve these baseline outcomes; future improvements should use fresh unseen cases to measure generalization. Zero observed false positives does not imply zero population false-positive rate. Timings are individual runs, not statistical estimates.

## Runtime and policy evidence

- Three deliberately seeded authorization weaknesses: operator reported vulnerable/patched HTTP statuses 200/404, 200/403 and 200/404; see assessment record. Full sanitized manual response evidence and positive controls remain outstanding; automated checks are distinct from manual evidence.
- Trivy lab image: 241 scanner findings, 6.433 seconds, not individually confirmed.
- ZAP: six alert categories (22.309 seconds) before response hardening; four (19.265 seconds) after. Aggregate comparison only; exact post-hardening alert identities need report review. Initial spider coverage was five URLs and root returned 404. Unauthenticated passive scanning only.
- Semgrep hardened lab scan completed with zero findings and gate pass, 2.924 seconds, run `6f58a61c8b6b4856ac67676dafafd0db`.
- ZAP post-hardening run `40e04ce5d7284ca2b416e43654d44414`.
- AI: three metadata-only assessments returned valid structured JSON and needs_review; elapsed times 1.288, 1.229 and 1.257 seconds (mean 1.258). At least one YAML recommendation was inconsistent: safe_load is already a safe loader. Human verification is required. No model accuracy or prompt-injection success percentage is claimed without evaluation output.
- Operator dashboard displayed 281 findings, 65 high/critical, 16 scan runs, 7 failed scans at the time of the screenshot. These are historical inventory counts, including intentionally vulnerable fixtures, not independently validated vulnerabilities or current security posture.

## Test evidence and outstanding checks

The cumulative Batch 7 source reconstructed from delivered bundles ran 265 passing tests and one opt-in live PostgreSQL test skipped in the development verification environment. Operator previously verified 183 tests and 124 lab PostgreSQL tests; current full local suite and live engine PostgreSQL test still need release verification. Run the commands in the release guide.

Pending: Gitleaks and Trivy source run status, Checkov paired run results, live PostgreSQL engine test and migration confirmation, AI evaluation output, GitHub Actions/CodeQL run and required-check enforcement, secret-history audit and demo recording. Open design gaps include cross-scanner correlation, login rate limits/audit trail, production-grade least privilege, authenticated/active DAST, deployment integration, fully pinned dependencies, CSP/SRI and independent blind benchmarking. No cloud deployment or production readiness is claimed. The repository is a release candidate until verification is complete.
