# Sentinel comparison lab — Phase 2.5.1

Run from the repository root in the existing virtual environment:

```sh
python -m lab_pair.build
python artifacts/paired/patched/run.py --check
python artifacts/paired/vulnerable/run.py --check
```

Run either generated `run.py` without `--check` to start a local server. Vulnerable: port 8101. Patched: port 8102. Each run generates fresh synthetic passwords, JWT signing keys, and a temporary SQLite database, removed on normal shutdown. Do not use real data, forward these ports, run the generated API through another launcher, or expose to a network. The runner is not a hardened sandbox; use a disposable VM for stronger isolation. Do not commit generated artifacts. Existing PostgreSQL is not used. For each additional build choose a fresh output path (e.g. `--output artifacts/paired-v2`).

| Fixture | Weakness | CWE | Patched / vulnerable status |
|---|---|---|---|
| LAB-001 | Project object authorization | CWE-639 | 404 / 200 |
| LAB-002 | Employee can list organization users | CWE-862 | 403 / 200 |
| LAB-003 | Document read ignores parent scope | CWE-639 | 404 / 200 |

These are intentionally seeded fixtures, not newly discovered vulnerabilities or scanner accuracy results. The check mode verifies four positive/negative controls and three labelled cases per variant; it also checks the returned data for the vulnerable cases. No network requests are made by check mode. The source trees differ only in three targeted source changes. A manifest records source SHA-256 hashes. The generated patched tree is the tested baseline for these cases, not a production-security certification. SQLite is used for this initial comparison; PostgreSQL and Docker-based scanner isolation will be introduced separately.
