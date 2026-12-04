import datetime as dt

import pytest

from mantis_red.authz import (
    AuthorizationError,
    ScopeError,
    assert_active,
    assert_in_scope,
    load_engagement,
    path_in_scope,
)
from mantis_red.models import Engagement


def _write(tmp_path, body):
    p = tmp_path / "engagement.yaml"
    p.write_text(body, encoding="utf-8")
    return p


GOOD = """
engagement_id: t-001
target_name: demo
target_path: "{target}"
authorized_by: Tester
authorization_ref: "self-owned test"
created: "2026-01-01"
expires: "2099-01-01"
out_of_scope:
  - ".git/**"
"""


def test_load_good_engagement(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    p = _write(tmp_path, GOOD.format(target=target.as_posix()))
    eng = load_engagement(p)
    assert eng.engagement_id == "t-001"
    assert eng.isolation_required is True  # defaults on


def test_missing_file(tmp_path):
    with pytest.raises(AuthorizationError):
        load_engagement(tmp_path / "nope.yaml")


def test_missing_fields(tmp_path):
    p = _write(tmp_path, "engagement_id: x\n")
    with pytest.raises(AuthorizationError):
        load_engagement(p)


def test_weak_authorization_ref(tmp_path):
    body = GOOD.format(target=(tmp_path / "r").as_posix()).replace(
        'authorization_ref: "self-owned test"', 'authorization_ref: "x"'
    )
    p = _write(tmp_path, body)
    with pytest.raises(AuthorizationError):
        load_engagement(p)


def test_expired_engagement():
    eng = Engagement(
        engagement_id="e",
        target_name="t",
        target_path=".",
        authorized_by="a",
        authorization_ref="self-owned",
        created=dt.date(2020, 1, 1),
        expires=dt.date(2020, 2, 1),
    )
    with pytest.raises(AuthorizationError):
        assert_active(eng, today=dt.date(2026, 1, 1))


def _eng(target):
    return Engagement(
        engagement_id="e",
        target_name="t",
        target_path=str(target),
        authorized_by="a",
        authorization_ref="self-owned",
        created=dt.date(2026, 1, 1),
        expires=dt.date(2099, 1, 1),
        out_of_scope=[".git/**", "secrets/**"],
    )


def test_scope_blocks_outside_tree(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    eng = _eng(target)
    assert path_in_scope(eng, target / "src" / "a.py") is True
    assert path_in_scope(eng, tmp_path / "elsewhere.py") is False


def test_scope_blocks_out_of_scope(tmp_path):
    target = tmp_path / "repo"
    (target / "secrets").mkdir(parents=True)
    eng = _eng(target)
    assert path_in_scope(eng, target / "secrets" / "k.pem") is False
    with pytest.raises(ScopeError):
        assert_in_scope(eng, target / "secrets" / "k.pem")
