import pytest

from netforge.model import inventory, seed


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("NETFORGE_DB", str(tmp_path / "test.db"))


@pytest.fixture
def clean():
    return seed(inventory()[0])
