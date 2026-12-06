# Authored development benchmark — observed result

User-reported local run, 6 December 2026, Semgrep 1.163.0 via `python -m benchmark.evaluate --docker --require-perfect`.

| Metric | Observed |
|---|---:|
| True positives | 16 |
| True negatives | 16 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 1.0 |
| Recall | 1.0 |
| F1 | 1.0 |
| False-positive rate | 0.0 |
| Unexpected alerts | 0 |
| Duration (seconds) | 4.483 |

Manifest SHA-256: `c80db61d2812e784758bbc2de5d999f0bdbb02a404df988d0852e2b7ccb53982`

Rules SHA-256: `a646e83938207785dca94e3110e045b25590f662b341b0cc41dd31f91e253884`

Subsequent engine scans, user-reported:

| Asset | Status | Findings | Time (s) | High-severity gate | Run ID |
|---|---|---:|---:|---|---|
| benchmark | completed | 16 | 4.433 | block | `5c73e05b083c4fc8bbfc4397a2ae26a1` |
| lab | completed | 0 | 4.28 | pass | `915a2d463e6e4b759025c290e4725059` |

All 32 test cases are authored development fixtures; this is not independent holdout evaluation or evidence of real-world detection accuracy. The lab result is limited to the selected rule pack and scan scope; it does not establish absence of vulnerabilities. The reported timings are single observed runs, not a statistical performance benchmark.
