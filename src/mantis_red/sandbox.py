"""Isolation detection.

Mantis itself warns, in capitals, to run only in isolated, restricted
environments. An autonomous security agent pulls in untrusted repositories,
executes reproduction code, and talks to an LLM; none of that belongs on a
host you care about. This module tries to confirm the harness is running inside
a container/VM and makes running outside one a deliberate, loud choice.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class IsolationStatus:
    isolated: bool
    evidence: list[str]

    def describe(self) -> str:
        if self.isolated:
            return "Isolation detected: " + "; ".join(self.evidence)
        return "No isolation indicators found (looks like a bare host)."


def detect_isolation() -> IsolationStatus:
    """Best-effort detection of a container or VM.

    Detection is heuristic and can be fooled; it is a guardrail, not a security
    boundary. The real boundary is the container/VM the operator runs us in.
    """

    evidence: list[str] = []

    # Explicit opt-in marker the Dockerfile sets.
    if os.environ.get("MANTIS_RED_SANDBOX") == "1":
        evidence.append("MANTIS_RED_SANDBOX=1 env marker")

    # Docker/Podman leave footprints.
    if Path("/.dockerenv").exists():
        evidence.append("/.dockerenv present")
    if Path("/run/.containerenv").exists():
        evidence.append("/run/.containerenv present (podman)")

    cgroup = Path("/proc/1/cgroup")
    if cgroup.exists():
        try:
            text = cgroup.read_text(encoding="utf-8", errors="ignore")
            if any(tok in text for tok in ("docker", "kubepods", "containerd", "lxc")):
                evidence.append("container markers in /proc/1/cgroup")
        except OSError:
            pass

    if os.environ.get("KUBERNETES_SERVICE_HOST"):
        evidence.append("Kubernetes service env present")

    return IsolationStatus(isolated=bool(evidence), evidence=evidence)


def enforce_isolation(required: bool, override: bool) -> IsolationStatus:
    """Return status, or raise if isolation is required and absent.

    `override` lets an operator proceed on a bare host, but only by asking for
    it explicitly (CLI flag). We never silently skip the check.
    """

    status = detect_isolation()
    if status.isolated or not required:
        return status
    if override:
        return status
    raise IsolationError(
        "Refusing to run outside an isolated environment. "
        "Run inside the provided Docker image (recommended), or pass "
        "--i-understand-not-sandboxed to override on a host you accept the "
        "risk of using."
    )


class IsolationError(Exception):
    pass
