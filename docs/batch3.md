# Batch 3 — Rule engineering, verification and CI

Run from the repository root in the existing virtual environment:

```sh
python -m pytest -q
python -m benchmark.evaluate --docker --require-perfect
python -m flawops.engine scan --scope lab --docker --gate
python -m flawops.engine report
```

The pytest suite includes fresh, disposable paired-app verification (14 behavior checks, including legitimate access and authentication controls); use `python -m lab_pair.verify` for a standalone sanitized result. Existing PostgreSQL tests are unaffected.

The 16 authored rules have 16 vulnerable and 16 patched development fixtures (14 unique CWE identifiers). Static fixtures are never executed. Rules are intentionally narrow framework/pattern checks, not general-purpose vulnerability discovery. The corpus is not independent holdout data. The evaluation counts each intended rule/location pair once. Wrong-rule/location results are separate unexpected alerts; missing coverage or scanner errors invalidate the measurement. Results show elapsed wall-clock time, version and hashes of the rules/manifest. `--require-perfect` is a regression expectation on development fixtures, not an accuracy claim about real software. Store actual measurements after running the tool; do not claim success on the basis of unit tests. Benchmark evaluation does not persist raw reports or alter existing scan history. To record benchmark findings as well, run `python -m flawops.engine scan --scope benchmark --docker` separately.

CVSS: base scoring follows FIRST CVSS v3.1 (https://www.first.org/cvss/v3.1/specification-document). Only explicitly supplied complete base vectors are accepted. No automatic inference; no CVSS v4, temporal or environmental scoring. To calculate and attach a reviewed vector to a known finding, use:

```sh
python -m flawops.engine score FINDING_ID --vector 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' --reason 'Illustrative vector; replace with reviewed impact evidence'
```

The example is not a score for a real finding. The vector, score and rationale are append-only in the local SQLite store; do not include credentials or private evidence in reasons. The security gate still uses the scanner's reported severity and fails on failed/unknown/high/critical results, independent of reviewer scoring. No score is auto-assigned to findings.

GitHub Actions runs on pushes to main and pull requests with read-only token permissions and pinned action commits. It uses the existing Docker runner and local rule pack, fails on test or benchmark regression, and applies the lab's severity gate. It does not deploy anything. Required checks must be configured in GitHub branch protection/rulesets after publishing; future deployment jobs must depend on successful security checks. Dependencies and scanner image tag are not immutable locks yet. Hosted execution has not been verified in the authoring environment. Additional scanners, CVSS v4, PostgreSQL engine persistence, authorization matrix expansion, independent benchmark and AI/dashboard remain pending.
