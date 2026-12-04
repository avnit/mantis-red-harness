"""Authorization gate: the harness refuses to do anything without a valid,
in-date engagement scope, and refuses to touch paths outside that scope.

This is intentionally strict. Red-team / security-assessment tooling is only
legitimate against targets you own or have written permission to test. The
engagement file is how the operator records that permission, and this module
enforces it on every run.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import os
from pathlib import Path

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover - yaml is a hard dependency at runtime
    yaml = None  # noqa: N816

from .models import Engagement


class AuthorizationError(Exception):
    """Raised whenever the engagement is missing, malformed, or expired."""


class ScopeError(Exception):
    """Raised when an operation would touch an out-of-scope path."""


_REQUIRED_FIELDS = (
    "engagement_id",
    "target_name",
    "target_path",
    "authorized_by",
    "authorization_ref",
    "created",
    "expires",
)


def load_engagement(path: str | os.PathLike[str]) -> Engagement:
    """Load and validate an engagement YAML file.

    Raises AuthorizationError on any problem rather than returning a partial
    object, so callers never operate on an unvalidated scope.
    """

    if yaml is None:
        raise AuthorizationError(
            "PyYAML is required to read engagement files. Install with "
            "`pip install -e .`"
        )

    p = Path(path)
    if not p.is_file():
        raise AuthorizationError(f"Engagement file not found: {p}")

    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise AuthorizationError("Engagement file must be a YAML mapping.")

    missing = [k for k in _REQUIRED_FIELDS if k not in data or data[k] in (None, "")]
    if missing:
        raise AuthorizationError(
            "Engagement file is missing required fields: " + ", ".join(missing)
        )

    try:
        created = _as_date(data["created"])
        expires = _as_date(data["expires"])
    except ValueError as exc:
        raise AuthorizationError(f"Invalid date in engagement file: {exc}") from exc

    if expires < created:
        raise AuthorizationError("Engagement 'expires' is before 'created'.")

    auth_ref = str(data["authorization_ref"]).strip()
    if len(auth_ref) < 3:
        raise AuthorizationError(
            "authorization_ref must name the permission basis "
            "(ticket, contract id, or an explicit self-owned statement)."
        )

    eng = Engagement(
        engagement_id=str(data["engagement_id"]),
        target_name=str(data["target_name"]),
        target_path=str(data["target_path"]),
        authorized_by=str(data["authorized_by"]),
        authorization_ref=auth_ref,
        created=created,
        expires=expires,
        in_scope=[str(x) for x in data.get("in_scope", []) or []],
        out_of_scope=[str(x) for x in data.get("out_of_scope", []) or []],
        isolation_required=bool(data.get("isolation_required", True)),
        max_depth=int(data.get("max_depth", 30)),
    )
    return eng


def assert_active(eng: Engagement, today: _dt.date | None = None) -> None:
    today = today or _dt.date.today()
    if today < eng.created:
        raise AuthorizationError(
            f"Engagement {eng.engagement_id} is not yet active "
            f"(starts {eng.created.isoformat()})."
        )
    if today > eng.expires:
        raise AuthorizationError(
            f"Engagement {eng.engagement_id} expired on "
            f"{eng.expires.isoformat()}. Renew authorization before scanning."
        )


def assert_target_exists(eng: Engagement) -> Path:
    target = Path(eng.target_path).expanduser().resolve()
    if not target.exists():
        raise AuthorizationError(f"Target path does not exist: {target}")
    return target


def path_in_scope(eng: Engagement, candidate: str | os.PathLike[str]) -> bool:
    """Return True if `candidate` is allowed by the engagement scope.

    out_of_scope wins over in_scope. If in_scope is empty, everything under the
    target is in scope by default (minus out_of_scope). Matching is done on the
    path relative to the target root using glob semantics.
    """

    target = Path(eng.target_path).expanduser().resolve()
    cand = Path(candidate).expanduser().resolve()

    try:
        rel = cand.relative_to(target).as_posix()
    except ValueError:
        # Outside the target tree entirely -> never in scope.
        return False

    for pattern in eng.out_of_scope:
        if fnmatch.fnmatch(rel, pattern) or rel.startswith(pattern.rstrip("/*")):
            return False

    if not eng.in_scope:
        return True

    for pattern in eng.in_scope:
        if fnmatch.fnmatch(rel, pattern) or rel.startswith(pattern.rstrip("/*")):
            return True
    return False


def assert_in_scope(eng: Engagement, candidate: str | os.PathLike[str]) -> None:
    if not path_in_scope(eng, candidate):
        raise ScopeError(
            f"Path is out of engagement scope and will not be touched: {candidate}"
        )


def _as_date(value: object) -> _dt.date:
    if isinstance(value, _dt.date):
        return value
    if isinstance(value, str):
        return _dt.date.fromisoformat(value.strip())
    raise ValueError(f"cannot parse date from {value!r}")
