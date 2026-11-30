"""A small deterministic smoke test; no scanning or network access."""

from dataclasses import replace
import json

from sentinel.models import Finding, Severity


def main() -> None:
    sample = Finding(
        asset_id="synthetic-lab",
        scanner="manual",
        rule_id="example-check",
        locator="src/example.py::example",
        revision="demo-revision-1",
        severity=Severity.UNKNOWN,
    )
    next_revision = replace(sample, revision="demo-revision-2")
    print(json.dumps({
        "mode": "synthetic-smoke-test",
        "fingerprint": sample.fingerprint,
        "stable_across_revisions": sample.fingerprint == next_revision.fingerprint,
        "severity": sample.severity.value,
    }, indent=2))


if __name__ == "__main__":
    main()
