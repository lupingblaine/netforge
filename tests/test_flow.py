from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from netforge.cli import main
from netforge.report import summary
from netforge.store import approve, database, history, load, run, save


def test_idempotent(clean):
    with database() as db:
        save(db, clean, "1")
        save(db, clean, "1")
        assert history(db, clean.device.hostname) == [("1", clean)]


@pytest.fixture
def fleet():
    assert main(["seed"]) == main(["collect"]) == 0
    return load()


def test_demo(fleet, capsys):
    d = summary(fleet)
    assert (len(d["results"]), len(d["failed"]), d["score"]) == (147, 7, 92.91)
    assert sum(bool(x["diff"]) for x in d["changes"]) == 5
    assert main(["check"]) == 1
    assert main(["check", "--site", "Remote Branch"]) == 0
    assert main(["drift", "--role", "firewall"]) == 0
    assert main(["remediate", "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert "Temporary WAN" in output and "clear ip bgp" in output
    with pytest.raises(SystemExit):
        main(["remediate"])


@pytest.mark.parametrize("fmt", ["html", "md"])
def test_report(fleet, tmp_path, monkeypatch, fmt):
    monkeypatch.chdir(tmp_path)
    main(["report", "--format", fmt])
    text = Path("reports/fleet." + fmt).read_text()
    assert all(
        key in text
        for key in ["92.91", "sv-firewall", "rb-firewall", "transport input ssh"]
    )


def test_stale(fleet):
    run("tick")
    with pytest.raises(ValueError):
        approve([h[0][1] for h in fleet.values()], True)


def test_app(fleet):
    app = AppTest.from_file(
        str(Path(__file__).resolve().parents[1] / "dashboard.py"), default_timeout=20
    ).run()
    assert not app.exception
    assert app.button[0].disabled
    app.checkbox[0].check().run()
    assert not app.button[0].disabled
    app.button[0].click().run()
    assert not app.exception and not summary(load())["failed"]
    assert main(["check"]) == 0
    assert len(load()["sv-access"]) == 2
    assert [d["host"] for d in summary(load())["changes"] if d["diff"]] == [
        "rb-firewall"
    ]
