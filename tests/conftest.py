import pytest

from blackbox import db, lookup


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Keep tests away from real scan data and from the live lookup services."""
    monkeypatch.setattr(db, "DATA_DIR", tmp_path / "data")

    def offline(*args, **kwargs):
        raise lookup.requests.ConnectionError("offline in tests")
    monkeypatch.setattr(lookup.requests, "get", offline)
    monkeypatch.setattr(lookup, "SPACING", 0)
