import pytest


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Every test gets its own state and home directory, and no network judge."""
    monkeypatch.setenv("ADSS_HOME", str(tmp_path / "adss"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("ADSS_LLM_BACKEND", "disabled-in-tests")
    (tmp_path / "home").mkdir()
