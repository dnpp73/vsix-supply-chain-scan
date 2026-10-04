# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Findings, severities, verdicts, and the per-extension result type."""

from __future__ import annotations

from dataclasses import dataclass, field

# finding severities
CRITICAL = "critical"
WARN = "warn"
INFO = "info"
_RANK = {INFO: 0, WARN: 1, CRITICAL: 2}

# extension verdicts (a triage priority, not a judgement of safety)
V_CRITICAL = "CRITICAL"
V_FLAGGED = "FLAGGED"
V_CLEAR = "CLEAR"


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str = ""
    path: str | None = None
    source: str | None = None

    def to_dict(self) -> dict:
        return {k: v for k, v in vars(self).items() if v not in (None, "")}


def verdict(findings: list[Finding]) -> str:
    worst = max((_RANK[f.severity] for f in findings), default=-1)
    if worst == _RANK[CRITICAL]:
        return V_CRITICAL
    if worst == _RANK[WARN]:
        return V_FLAGGED
    return V_CLEAR


def by_severity(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: -_RANK[f.severity])


@dataclass
class Result:
    id: str
    installed: str | None
    channel: str
    latest: str | None
    update: bool | None  # None: the Marketplace lookup failed, so update status is unknown
    audited: bool
    verdict: str
    marketplace: dict
    openvsx: dict
    findings: list[Finding] = field(default_factory=list)
    artifacts: dict = field(default_factory=dict)
    hints: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "installed": self.installed,
            "channel": self.channel,
            "latest": self.latest,
            "update": self.update,
            "audited": self.audited,
            "verdict": self.verdict,
            "marketplace": self.marketplace,
            "openvsx": self.openvsx,
            "findings": [f.to_dict() for f in self.findings],
            "artifacts": self.artifacts,
            "hints": self.hints,
        }
