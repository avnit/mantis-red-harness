"""Command-line interface.

Subcommands:
  check   Validate an engagement file and report isolation status. Runs nothing.
  run     Execute the discovery pipeline against the engagement's target.
  report  Re-render reports from a previous run's results.

Every path refuses to proceed without a valid, in-date engagement.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .authz import AuthorizationError, ScopeError, assert_active, load_engagement
from .config import HarnessConfig
from .mantis import MantisAdapter
from .pipeline import Pipeline
from .report import write_reports
from .sandbox import IsolationError, detect_isolation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mantis-red",
        description=(
            "Authorized-testing harness around the Mantis security-review "
            "toolkit. Use only against targets you own or are permitted to "
            "test, inside an isolated environment."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="validate engagement + isolation; run nothing")
    p_check.add_argument("engagement", help="path to engagement.yaml")

    p_run = sub.add_parser("run", help="run the discovery pipeline")
    p_run.add_argument("engagement", help="path to engagement.yaml")
    p_run.add_argument(
        "--i-understand-not-sandboxed",
        action="store_true",
        dest="override",
        help="proceed even if no isolation is detected (accepts the risk)",
    )
    p_run.add_argument("--dry-run", action="store_true", help="plan only; execute nothing")

    args = parser.parse_args(argv)

    if args.command == "check":
        return _cmd_check(args.engagement)
    if args.command == "run":
        return _cmd_run(args.engagement, args.override, args.dry_run)
    parser.print_help()
    return 2


def _cmd_check(engagement_path: str) -> int:
    try:
        eng = load_engagement(engagement_path)
        assert_active(eng)
    except AuthorizationError as exc:
        print(f"[authz] {exc}", file=sys.stderr)
        return 1

    iso = detect_isolation()
    print(f"Engagement OK: {eng.engagement_id} -> {eng.target_name}")
    print(f"  authorized by : {eng.authorized_by}")
    print(f"  authorization : {eng.authorization_ref}")
    print(f"  window        : {eng.created} .. {eng.expires}")
    print(f"  target        : {eng.target_path}")
    print(f"  isolation     : {iso.describe()}")
    if eng.isolation_required and not iso.isolated:
        print("  NOTE: isolation is required by this engagement but not detected.")
        print("        `run` will refuse unless --i-understand-not-sandboxed is given.")
    return 0


def _cmd_run(engagement_path: str, override: bool, dry_run: bool) -> int:
    try:
        eng = load_engagement(engagement_path)
    except AuthorizationError as exc:
        print(f"[authz] {exc}", file=sys.stderr)
        return 1

    config = HarnessConfig.from_env()
    if dry_run:
        config.dry_run = True

    if not config.mantis_available() and not config.dry_run:
        print(
            "[config] MANTIS_REPO is not set to a Mantis checkout; running in "
            "plan-only mode. Set MANTIS_REPO to drive the real pipeline.",
            file=sys.stderr,
        )

    pipeline = Pipeline(config)
    try:
        results = pipeline.run(eng, isolation_override=override)
    except (AuthorizationError, ScopeError) as exc:
        print(f"[authz] {exc}", file=sys.stderr)
        return 1
    except IsolationError as exc:
        print(f"[sandbox] {exc}", file=sys.stderr)
        return 1

    out_dir = config.runs_dir / eng.engagement_id
    paths = write_reports(eng, results, out_dir)
    print(f"Run complete for {eng.engagement_id}.")
    print(f"  markdown : {paths['markdown']}")
    print(f"  sarif    : {paths['sarif']}")
    print(f"  audit    : {config.runs_dir / 'audit.jsonl'}")
    print("All findings are UNVERIFIED pending human review.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
