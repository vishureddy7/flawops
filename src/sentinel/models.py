"""Canonical finding identity. Only sanitized metadata belongs in this model."""

from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256
import json
import re


class Severity(StrEnum):
    UNKNOWN = "unknown"
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Finding:
    """A scanner observation, not automatically a confirmed vulnerability.

    locator is an adapter-defined stable, sanitized asset-relative identifier.
    revision is an immutable revision identifier in real scanner adapters.
    Never include secrets, source snippets, request bodies or credentials here.
    """

    asset_id: str
    scanner: str
    rule_id: str
    locator: str
    revision: str
    severity: Severity = Severity.UNKNOWN
    cwe: str | None = None

    def __post_init__(self) -> None:
        for field in ("asset_id", "scanner", "rule_id", "locator", "revision"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip() or len(value) > 1024:
                raise ValueError(f"Invalid {field}")
            if value != value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
                raise ValueError(f"Invalid {field}")
        if not isinstance(self.severity, Severity):
            raise ValueError("severity must be a Severity")
        if self.cwe is not None and (
            not isinstance(self.cwe, str) or not re.fullmatch(r"CWE-[1-9][0-9]*", self.cwe)
        ):
            raise ValueError("Invalid CWE identifier")

    @property
    def fingerprint(self) -> str:
        """Versioned, exact, scanner-local identity; not a cross-tool match."""
        identity = ["v1", self.asset_id, self.scanner, self.rule_id, self.locator]
        encoded = json.dumps(identity, ensure_ascii=False, separators=(",", ":"))
        return sha256(encoded.encode("utf-8")).hexdigest()
