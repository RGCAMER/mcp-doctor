"""Data structures shared by the checks and the reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SEVERITY_RANK = {"error": 3, "warning": 2, "info": 1}

SECRET_KEYS = (
    "env",
    "environment",
)


def mask(value: str) -> str:
    """Return a value that is safe to paste into a terminal or a ticket."""
    if value is None:
        return ""
    text = str(value)
    if len(text) <= 8:
        return "*" * len(text)
    return f"{text[:4]}...{text[-4:]}"


@dataclass
class Server:
    """One MCP server entry, as declared in one config file."""

    name: str
    path: str
    definition: Dict[str, Any]
    scope: str = ""

    @property
    def command(self) -> Optional[str]:
        value = self.definition.get("command")
        return value if isinstance(value, str) else None

    @property
    def args(self) -> List[str]:
        value = self.definition.get("args")
        if isinstance(value, list):
            return [str(item) for item in value]
        if isinstance(value, str):
            return [value]
        return []

    @property
    def env(self) -> Dict[str, str]:
        for key in SECRET_KEYS:
            value = self.definition.get(key)
            if isinstance(value, dict):
                return {str(k): "" if v is None else str(v) for k, v in value.items()}
        return {}

    @property
    def url(self) -> Optional[str]:
        value = self.definition.get("url")
        return value if isinstance(value, str) else None

    @property
    def transport(self) -> Optional[str]:
        for key in ("type", "transport"):
            value = self.definition.get(key)
            if isinstance(value, str):
                return value
        return None

    def label(self) -> str:
        if self.scope:
            return f"{self.name} ({self.scope})"
        return self.name


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    path: str
    server: str = ""
    evidence: str = ""
    hint: str = ""

    def sort_key(self):
        return (-SEVERITY_RANK.get(self.severity, 0), self.path, self.rule, self.server)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "server": self.server,
            "evidence": self.evidence,
            "hint": self.hint,
        }


@dataclass
class ScanResult:
    configs: List[str] = field(default_factory=list)
    servers: List[Server] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    def counts(self) -> Dict[str, int]:
        out = {"error": 0, "warning": 0, "info": 0}
        for finding in self.findings:
            out[finding.severity] = out.get(finding.severity, 0) + 1
        return out

    def max_severity(self) -> Optional[str]:
        best = None
        for finding in self.findings:
            if best is None or SEVERITY_RANK[finding.severity] > SEVERITY_RANK[best]:
                best = finding.severity
        return best
