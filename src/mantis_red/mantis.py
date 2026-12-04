"""Adapter that drives the upstream Mantis reference harness.

The design choice here is deliberate: this harness does NOT reimplement
vulnerability discovery, exploitation, or patching. It delegates to Mantis's
own `reference/run.sh` pipeline and its published skills, and confines itself
to the parts a thin red-team wrapper should own: authorization, isolation,
scope enforcement, auditing, and report normalization.

If no Mantis checkout is configured, the adapter degrades to a plan-only mode
that prints exactly what it *would* run, so the harness is still useful for
dry-runs and for reviewing the engagement before any model or code executes.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .config import HarnessConfig
from .models import Engagement, Finding, Severity


class MantisAdapter:
    def __init__(self, config: HarnessConfig) -> None:
        self.config = config

    def planned_command(self, eng: Engagement, target: Path) -> list[str]:
        """The exact command the adapter would invoke against Mantis."""

        depth = min(eng.max_depth, self.config.depth)
        return [
            "./run.sh",
            str(target),
            "--depth",
            str(depth),
            "--model",
            self.config.model,
        ]

    def run(self, eng: Engagement, target: Path) -> tuple[str, list[Finding]]:
        """Run the Mantis pipeline and parse its findings.

        Returns (raw_output, findings). In dry-run or when Mantis is not
        configured, returns a plan description and no findings.
        """

        cmd = self.planned_command(eng, target)

        if self.config.dry_run or not self.config.mantis_available():
            reason = (
                "dry-run requested"
                if self.config.dry_run
                else "no MANTIS_REPO configured"
            )
            ref_display = (
                str(self.config.mantis_repo / "reference")
                if self.config.mantis_repo is not None
                else "<set MANTIS_REPO>/reference"
            )
            plan = (
                f"[plan-only: {reason}]\n"
                f"would cd {ref_display} and run: {' '.join(cmd)}\n"
                f"target: {target}\n"
                f"engagement: {eng.engagement_id} ({eng.target_name})\n"
            )
            return plan, []

        ref = self._reference_dir()
        proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
            cmd,
            cwd=str(ref),
            capture_output=True,
            text=True,
            check=False,
        )
        raw = proc.stdout + ("\n[stderr]\n" + proc.stderr if proc.stderr else "")
        findings = self._parse_findings(ref)
        return raw, findings

    def _reference_dir(self) -> Path:
        assert self.config.mantis_repo is not None
        return self.config.mantis_repo / "reference"

    def _parse_findings(self, reference_dir: Path) -> list[Finding]:
        """Read Mantis's SARIF/JSON output if present.

        Mantis can export SARIF 2.1.0; we read it when available and map it
        onto our Finding model. Anything we cannot parse is left for the human
        reviewer rather than guessed at.
        """

        findings: list[Finding] = []
        sarif = reference_dir / "out" / "findings.sarif"
        if not sarif.is_file():
            return findings
        try:
            data = json.loads(sarif.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return findings

        for run in data.get("runs", []):
            for res in run.get("results", []):
                loc = (res.get("locations") or [{}])[0]
                phys = loc.get("physicalLocation", {})
                art = phys.get("artifactLocation", {})
                region = phys.get("region", {})
                findings.append(
                    Finding(
                        rule_id=str(res.get("ruleId", "mantis.unknown")),
                        title=_message(res),
                        severity=_sev_from_sarif(res.get("level", "warning")),
                        file=str(art.get("uri", "")),
                        line=int(region.get("startLine", 0) or 0),
                        description=_message(res),
                    )
                )
        return findings


def _message(result: dict) -> str:
    return str(result.get("message", {}).get("text", "")).strip() or "(no message)"


def _sev_from_sarif(level: str) -> Severity:
    return {
        "note": Severity.LOW,
        "warning": Severity.MEDIUM,
        "error": Severity.HIGH,
    }.get(str(level), Severity.MEDIUM)
