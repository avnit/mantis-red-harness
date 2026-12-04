"""Pipeline orchestration.

Walks the discovery phases in order, enforcing the guardrails between each
step. The actual discovery work is delegated to Mantis via the adapter; this
module's job is to keep every phase inside the authorized scope and to leave a
clean audit trail.
"""

from __future__ import annotations

import datetime as _dt
from pathlib import Path

from . import audit
from .authz import assert_active, assert_target_exists
from .config import HarnessConfig
from .mantis import MantisAdapter
from .models import Engagement, Phase, PhaseResult
from .sandbox import enforce_isolation


class Pipeline:
    def __init__(self, config: HarnessConfig) -> None:
        self.config = config
        self.adapter = MantisAdapter(config)

    def run(
        self,
        eng: Engagement,
        *,
        isolation_override: bool = False,
    ) -> list[PhaseResult]:
        # --- gates, in order, before anything executes ---------------------
        assert_active(eng)
        target = assert_target_exists(eng)
        iso = enforce_isolation(eng.isolation_required, isolation_override)

        audit.record(
            "run.start",
            {
                "engagement": eng.to_dict(),
                "isolation": iso.describe(),
                "model": self.config.model,
                "dry_run": self.config.dry_run,
            },
            log_path=self.config.runs_dir / "audit.jsonl",
        )

        results: list[PhaseResult] = []

        # Phases up to and including reproduction are delegated to Mantis in a
        # single driven run; we record each as a phase boundary for the report
        # and audit log. The pipeline intentionally has no phase beyond REPORT.
        raw, findings = self.adapter.run(eng, target)

        for phase in (
            Phase.RECON,
            Phase.THREAT_MODEL,
            Phase.HYPOTHESIS,
            Phase.TRIAGE,
            Phase.REPRODUCE,
        ):
            started = _now()
            pr = PhaseResult(
                phase=phase,
                ok=True,
                summary=_phase_summary(phase, raw),
                findings=findings if phase is Phase.REPRODUCE else [],
                started_at=started,
                ended_at=_now(),
            )
            results.append(pr)
            audit.record(
                "phase.done",
                {"engagement_id": eng.engagement_id, "phase": phase.value, "ok": True},
                log_path=self.config.runs_dir / "audit.jsonl",
            )

        results.append(
            PhaseResult(
                phase=Phase.REPORT,
                ok=True,
                summary=(
                    f"{len(findings)} candidate finding(s), all UNVERIFIED. "
                    "Human expert review required before any disclosure."
                ),
                findings=findings,
                started_at=_now(),
                ended_at=_now(),
            )
        )

        audit.record(
            "run.end",
            {"engagement_id": eng.engagement_id, "findings": len(findings)},
            log_path=self.config.runs_dir / "audit.jsonl",
        )
        return results


def _phase_summary(phase: Phase, raw: str) -> str:
    headers = {
        Phase.RECON: "Indexed the in-scope tree and reviewed history.",
        Phase.THREAT_MODEL: "Enumerated trust boundaries and attacker goals.",
        Phase.HYPOTHESIS: "Researched candidate weaknesses from the threat model.",
        Phase.TRIAGE: "Deduplicated and ranked candidates by the severity rubric.",
        Phase.REPRODUCE: "Attempted sandboxed proof-of-concept for ranked candidates.",
    }
    return headers.get(phase, phase.value)


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()
