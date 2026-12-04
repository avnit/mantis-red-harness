"""Append-only audit log.

Every run records who authorized it, what was targeted, and what happened.
The log is append-only JSON Lines and the harness has no command to erase it;
keeping an honest record is part of acting within an authorized engagement.
"""

from __future__ import annotations

import datetime as _dt
import getpass
import json
import os
import socket
from pathlib import Path
from typing import Any

DEFAULT_LOG = Path(
    os.environ.get("MANTIS_RED_AUDIT_LOG", "runs/audit.jsonl")
)


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def record(event: str, payload: dict[str, Any], log_path: Path | None = None) -> None:
    """Append one structured event to the audit log."""

    path = log_path or DEFAULT_LOG
    path.parent.mkdir(parents=True, exist_ok=True)

    entry = {
        "ts": _now(),
        "event": event,
        "actor": _safe(getpass.getuser),
        "host": _safe(socket.gethostname),
        "pid": os.getpid(),
        **payload,
    }
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")


def _safe(fn) -> str:
    try:
        return str(fn())
    except Exception:
        return "unknown"
