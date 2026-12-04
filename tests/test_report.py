import datetime as dt

from mantis_red.models import Engagement, Finding, Phase, PhaseResult, Severity
from mantis_red.report import BANNER, to_markdown, to_sarif


def _eng():
    return Engagement(
        engagement_id="e-1",
        target_name="demo",
        target_path="/target",
        authorized_by="Tester",
        authorization_ref="self-owned",
        created=dt.date(2026, 1, 1),
        expires=dt.date(2099, 1, 1),
    )


def _findings():
    return [
        Finding(
            rule_id="mantis.sqli",
            title="Possible SQL injection",
            severity=Severity.HIGH,
            file="app/db.py",
            line=42,
            description="user input reaches a raw query",
            cwe="89",
        ),
        Finding(
            rule_id="mantis.info",
            title="Verbose error page",
            severity=Severity.LOW,
            file="app/web.py",
            line=10,
        ),
    ]


def test_sarif_shape():
    doc = to_sarif(_eng(), _findings())
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "mantis-red-harness"
    assert run["properties"]["banner"] == BANNER
    assert len(run["results"]) == 2
    # HIGH maps to SARIF error.
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["mantis.sqli"] == "error"
    assert levels["mantis.info"] == "note"


def test_markdown_has_banner_and_unverified():
    results = [
        PhaseResult(phase=Phase.REPORT, ok=True, summary="done", findings=_findings())
    ]
    md = to_markdown(_eng(), results, _findings())
    assert BANNER in md
    assert "UNVERIFIED" in md
    assert "Possible SQL injection" in md
    # Critical/high sorts before low.
    assert md.index("Possible SQL injection") < md.index("Verbose error page")
