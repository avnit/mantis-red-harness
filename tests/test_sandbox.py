import pytest

from mantis_red.sandbox import IsolationError, detect_isolation, enforce_isolation


def test_marker_detected(monkeypatch):
    monkeypatch.setenv("MANTIS_RED_SANDBOX", "1")
    status = detect_isolation()
    assert status.isolated is True
    assert any("MANTIS_RED_SANDBOX" in e for e in status.evidence)


def test_enforce_raises_without_isolation(monkeypatch):
    monkeypatch.delenv("MANTIS_RED_SANDBOX", raising=False)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    # On a bare host with isolation required and no override -> refuse.
    status = detect_isolation()
    if status.isolated:
        pytest.skip("test host already looks isolated")
    with pytest.raises(IsolationError):
        enforce_isolation(required=True, override=False)


def test_enforce_allows_with_override(monkeypatch):
    monkeypatch.delenv("MANTIS_RED_SANDBOX", raising=False)
    # Override is a deliberate, explicit choice.
    status = enforce_isolation(required=True, override=True)
    assert status is not None


def test_not_required_passes(monkeypatch):
    monkeypatch.delenv("MANTIS_RED_SANDBOX", raising=False)
    status = enforce_isolation(required=False, override=False)
    assert status is not None
