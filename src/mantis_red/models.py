"""Core data models for the Mantis red-team harness.

These dataclasses are the shared vocabulary between the authorization gate,
the pipeline, and the reporting layer. Keeping them free of behaviour makes
them trivial to serialize into audit logs and reports.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity rubric, aligned with Mantis / CVSS qualitative bands."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def sarif_level(self) -> str:
        # SARIF only has note/warning/error; map the rubric onto it.
        return {
            Severity.INFO: "note",
            Severity.LOW: "note",
            Severity.MEDIUM: "warning",
            Severity.HIGH: "error",
            Severity.CRITICAL: "error",
        }[self]


class Phase(str, Enum):
    """The attacker-perspective discovery pipeline, discovery-only.

    Note what is deliberately absent: no weaponization, persistence,
    lateral-movement, exfiltration, or detection-evasion phase exists. The
    pipeline stops at a proof-of-concept reproduced inside the sandbox and a
    report written for a human to verify.
    """

    RECON = "recon"
    THREAT_MODEL = "threat_model"
    HYPOTHESIS = "hypothesis"
    TRIAGE = "triage"
    REPRODUCE = "reproduce"  # PoC inside the sandbox only
    REPORT = "report"


@dataclass
class Finding:
    """A single candidate vulnerability. Always treated as UNVERIFIED."""

    rule_id: str
    title: str
    severity: Severity
    file: str
    line: int = 0
    description: str = ""
    hypothesis: str = ""
    # A PoC is a reproduction performed inside the sandbox against the
    # in-scope target only. It is evidence for a human, never a deployable
    # exploit.
    poc_summary: str = ""
    verified_by_human: bool = False
    cwe: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "file": self.file,
            "line": self.line,
            "description": self.description,
            "hypothesis": self.hypothesis,
            "poc_summary": self.poc_summary,
            "verified_by_human": self.verified_by_human,
        }
        if self.cwe:
            d["cwe"] = self.cwe
        return d


@dataclass
class PhaseResult:
    phase: Phase
    ok: bool
    summary: str = ""
    findings: list[Finding] = field(default_factory=list)
    started_at: str = ""
    ended_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase.value,
            "ok": self.ok,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "started_at": self.started_at,
            "ended_at": self.ended_at,
        }


@dataclass
class Engagement:
    """A signed, time-boxed authorization to test one target.

    This object is the harness's root of trust. Nothing scans until an
    Engagement has been loaded, validated, and found to be in-date.
    """

    engagement_id: str
    target_name: str
    target_path: str
    authorized_by: str  # person who attests authorization
    authorization_ref: str  # ticket / contract / "self-owned" statement
    created: _dt.date
    expires: _dt.date
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    isolation_required: bool = True
    max_depth: int = 30

    def is_active(self, today: _dt.date | None = None) -> bool:
        today = today or _dt.date.today()
        return self.created <= today <= self.expires

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "target_name": self.target_name,
            "target_path": self.target_path,
            "authorized_by": self.authorized_by,
            "authorization_ref": self.authorization_ref,
            "created": self.created.isoformat(),
            "expires": self.expires.isoformat(),
            "in_scope": self.in_scope,
            "out_of_scope": self.out_of_scope,
            "isolation_required": self.isolation_required,
            "max_depth": self.max_depth,
        }
