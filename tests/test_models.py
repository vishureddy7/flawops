from dataclasses import FrozenInstanceError, replace

import pytest

from sentinel.models import Finding, Severity


@pytest.fixture
def finding():
    return Finding("lab", "semgrep", "sentinel.example", "src/a.py::example", "rev-1")


def test_fingerprint_is_deterministic(finding):
    assert finding.fingerprint == replace(finding).fingerprint
    assert len(finding.fingerprint) == 64


@pytest.mark.parametrize("field,value", [
    ("revision", "rev-2"), ("severity", Severity.HIGH), ("cwe", "CWE-79"),
])
def test_metadata_does_not_change_identity(finding, field, value):
    assert finding.fingerprint == replace(finding, **{field: value}).fingerprint


@pytest.mark.parametrize("field,value", [
    ("asset_id", "other-lab"), ("scanner", "codeql"),
    ("rule_id", "other-rule"), ("locator", "src/b.py::example"),
])
def test_identity_components_change_fingerprint(finding, field, value):
    assert finding.fingerprint != replace(finding, **{field: value}).fingerprint


@pytest.mark.parametrize("field,value", [
    ("asset_id", ""), ("scanner", " semgrep"), ("rule_id", "a\nb"),
    ("locator", "x" * 1025), ("revision", None), ("severity", "high"),
    ("cwe", "79"), ("cwe", "CWE-0"),
])
def test_rejects_invalid_metadata(finding, field, value):
    with pytest.raises(ValueError):
        replace(finding, **{field: value})


def test_no_delimiter_collision(finding):
    first = replace(finding, asset_id="a:b", scanner="c")
    second = replace(finding, asset_id="a", scanner="b:c")
    assert first.fingerprint != second.fingerprint


def test_finding_is_immutable(finding):
    with pytest.raises(FrozenInstanceError):
        finding.revision = "rev-2"


def test_unknown_severity_is_not_low(finding):
    assert finding.severity is Severity.UNKNOWN
    assert finding.severity is not Severity.LOW
