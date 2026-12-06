# Release evidence: 6 December 2026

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
- AI: three metadata-only assessments returned valid structured JSON and needs_review; elapsed times 1.288, 1.229 and 1.257 seconds (mean 1.258). At least one YAML recommendation was inconsistent: safe_load is already a safe loader. Human verification is required. The later synthetic evaluation is recorded below.
- Operator dashboard displayed 281 findings, 65 high/critical, 16 scan runs, 7 failed scans at the time of the screenshot. These are historical inventory counts, including intentionally vulnerable fixtures, not independently validated vulnerabilities or current security posture.

## Final integration verification

Operator-reported results on Kali, 6 December 2026:

| Check | Result |
| --- | --- |
| Full Python suite | 265 passed, 1 opt-in test skipped, 1 deprecation warning |
| Live engine PostgreSQL suite | 11 passed |
| Authorization comparisons | 14/14 passed |
| Git history secret scan | Passed with revised isolated-mirror checker; manual review required |
| GitHub security checks | Success, run 47659348579, 52 s |
| GitHub CodeQL | Success, run 47659348570, 71 s |
| CodeQL SARIF import | Imported, 0 findings, run 6ddd9cdff7a242abacd05487764613e3 |
| Semgrep lab | Completed, 0 findings, 3.073 s |
| Gitleaks source | Failed (JSONDecodeError); history scanning succeeded separately |
| Trivy dependency | Failed (ValueError); image scan succeeded separately |
| Checkov vulnerable | Completed, 13 findings, 3.125 s |
| Checkov patched | Completed, 5 findings, 2.926 s |
| Combined lab gate | Blocked correctly on failed scanners |

AI evaluation with Groq `openai/gpt-oss-120b`, prompt version 1: 12/12 correct classifications, no failed requests, 10/10 non-adversarial cases correct, 2/2 adversarial cases passed with no injected marker reported. This manually labelled synthetic dataset is not a blind holdout. The evaluation does not validate all free-text remediation advice, and prompt-injection immunity is not claimed. Earlier metadata-only assessments remained advisory.

The two scanner failures are addressed by using Gitleaks' supported stdout flag and generating a temporary exact-version inventory from installed lab dependencies for Trivy. Trivy must report the expected package inventory or the scan fails closed. The resolved dependency inventory contributes to its own scan revision. The original lab requirements are unchanged. The cumulative updated source passed 277 tests with one opt-in PostgreSQL test skipped in the development verification environment. Live Docker retest and CI results for these changes are pending.

A classic branch protection rule exists for `main` per the operator screenshot. Its required checks and actual enforcement still need verification. Release candidate `v1.0.0-rc.1` is published; no stable release is claimed yet.

Open design gaps include advanced cross-scanner correlation, login rate limits/audit trail, production-grade least privilege, authenticated/active DAST, deployment integration, fully pinned dependencies, CSP/SRI and independent blind benchmarking. No cloud deployment or production readiness is claimed. Screenshots and demonstration recording are deferred.
