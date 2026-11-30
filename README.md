# Sentinel — Phase 1 foundation

Local-first application security engineering project. This starter implements a
canonical observation model and versioned scanner-local finding fingerprint.
It does not scan, confirm vulnerabilities, persist findings or enforce policy yet.

## Run

Requires Python 3.12+ and a virtual environment.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q
python -m sentinel
```

The demo uses synthetic metadata only. No credentials, real findings, external
network requests or attack traffic are involved. Dependency ranges are provisional;
lock versions on the intended development/CI runtime before reproducible builds.

## Boundaries

Active tests will be limited to a separate, locally isolated owned fixture app.
The platform will not accept arbitrary URLs or execute arbitrary scanner commands.
See [ADR 0001](docs/adr-0001.md) for identity design and [scope](docs/scope.md).
