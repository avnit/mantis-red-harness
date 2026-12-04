"""Reporting: normalize pipeline results into SARIF 2.1.0 and markdown.

Both outputs lead with the same banner: findings are unverified and a human
expert must confirm them before anything is disclosed. This mirrors Mantis's
own disclaimer and keeps the harness honest about what an autonomous agent can
and cannot assert.
"""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path

from .models import Engagement, Finding, PhaseResult

BANNER = (
    "HUMAN VERIFICATION REQUIRED - all findings below are UNVERIFIED output "
    "from an automated agent and must be confirmed by a security expert "
    "before any disclosure or remediation decision."
)

TOOL_NAME = "mantis-red-harness"
TOOL_VERSION = "0.1.0"


def collect_findings(results: list[PhaseResult]) -> list[Finding]:
    seen: dict[tuple[str, str, int], Finding] = {}
    for pr in results:
        for f in pr.findings:
            seen[(f.rule_id, f.file, f.line)] = f
    return list(seen.values())


def to_sarif(eng: Engagement, findings: list[Finding]) -> dict:
    rules: dict[str, dict] = {}
    sarif_results = []
    for f in findings:
        rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "name": f.title[:120],
                "shortDescription": {"text": f.title[:120]},
                "properties": {"cwe": f.cwe} if f.cwe else {},
            },
        )
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f.description or f.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(f.line, 1)},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "verified_by_human": f.verified_by_human,
                    "poc_summary": f.poc_summary,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/avnit/mantis",
                        "rules": list(rules.values()),
                    }
                },
                "properties": {
                    "banner": BANNER,
                    "engagement_id": eng.engagement_id,
                    "authorization_ref": eng.authorization_ref,
                },
                "results": sarif_results,
            }
        ],
    }


def to_markdown(
    eng: Engagement, results: list[PhaseResult], findings: list[Finding]
) -> str:
    now = _dt.datetime.now(_dt.timezone.utc).isoformat()
    lines: list[str] = []
    lines.append(f"# Red-team assessment report: {eng.target_name}")
    lines.append("")
    lines.append(f"> **{BANNER}**")
    lines.append("")
    lines.append("## Engagement")
    lines.append("")
    lines.append(f"- Engagement ID: `{eng.engagement_id}`")
    lines.append(f"- Authorized by: {eng.authorized_by}")
    lines.append(f"- Authorization reference: {eng.authorization_ref}")
    lines.append(f"- Window: {eng.created.isoformat()} to {eng.expires.isoformat()}")
    lines.append(f"- Target path: `{eng.target_path}`")
    lines.append(f"- Report generated: {now}")
    lines.append("")

    lines.append("## Pipeline phases")
    lines.append("")
    for pr in results:
        mark = "ok" if pr.ok else "FAILED"
        lines.append(f"- **{pr.phase.value}** [{mark}] - {pr.summary}")
    lines.append("")

    lines.append(f"## Findings ({len(findings)}, all UNVERIFIED)")
    lines.append("")
    if not findings:
        lines.append("No candidate findings were produced.")
    else:
        for i, f in enumerate(_sort_findings(findings), 1):
            lines.append(f"### {i}. {f.title} ({f.severity.value})")
            lines.append("")
            lines.append(f"- Rule: `{f.rule_id}`" + (f" / CWE {f.cwe}" if f.cwe else ""))
            lines.append(f"- Location: `{f.file}:{f.line}`")
            lines.append(f"- Verified by human: {'yes' if f.verified_by_human else 'NO'}")
            if f.hypothesis:
                lines.append(f"- Hypothesis: {f.hypothesis}")
            if f.description:
                lines.append("")
                lines.append(f.description)
            if f.poc_summary:
                lines.append("")
                lines.append(f"PoC (sandbox): {f.poc_summary}")
            lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "Disclosure is the operator's decision and is intentionally not "
        "automated by this harness."
    )
    lines.append("")
    return "\n".join(lines)


def write_reports(
    eng: Engagement,
    results: list[PhaseResult],
    out_dir: Path,
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    findings = collect_findings(results)

    sarif_path = out_dir / "findings.sarif"
    md_path = out_dir / "report.md"

    sarif_path.write_text(
        json.dumps(to_sarif(eng, findings), indent=2), encoding="utf-8"
    )
    md_path.write_text(to_markdown(eng, results, findings), encoding="utf-8")
    return {"sarif": sarif_path, "markdown": md_path}


_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: _ORDER.get(f.severity.value, 9))
