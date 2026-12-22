import argparse
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .report import render, summary
from .store import load, run


def main(argv=None):
    parser = argparse.ArgumentParser(prog="netforge")
    subs = parser.add_subparsers(dest="action", required=True)
    for name in ("seed", "collect", "tick", "check", "drift", "report", "remediate"):
        p = subs.add_parser(name)
        p.add_argument("--site")
        p.add_argument("--role")
        if name == "tick":
            p.add_argument("--inject", action="store_true")
        if name == "remediate":
            p.add_argument("--dry-run", action="store_true", required=True)
        if name == "report":
            p.add_argument("--format", choices=["html", "md"], default="html")
    a = parser.parse_args(argv)
    out = Console(markup=False, highlight=False)

    def table(columns, rows):
        t = Table(*columns, title="NetForge · Simulation")
        for row in rows:
            t.add_row(*map(str, row))
        out.print(t)

    if a.action in ("seed", "collect", "tick"):
        states = run(a.action, a.site, a.role, getattr(a, "inject", False))
        if not states:
            parser.error("No matching devices. Check filters or run seed.")
        table(
            ["Device", "Site", "Role", a.action],
            [(s.device.hostname, s.device.site, s.device.role, "OK") for s in states],
        )
        return 0
    histories = load(a.site, a.role)
    if not histories:
        parser.error("No snapshots. Check filters or run seed and collect.")
    d = summary(histories)
    out.print(
        f"{len(histories)} devices · {d['score']}% weighted · {len(d['failed'])} failures / {len(d['results'])} checks"
    )
    if a.action == "drift":
        table(
            ["Device", "First seen", "Golden", "Previous"],
            [
                (x["host"], x["first"] or "-", x["summary"], x["change"])
                for x in d["changes"]
            ],
        )
        for x in d["changes"]:
            for diff in (x["diff"], x["previous"]):
                if diff:
                    out.print(x["host"], diff, sep="\n")
        return 0
    table(
        ["Device", "Role", "Site", "Firmware", "Score", "Status"],
        [row.values() for row in d["rows"]],
    )
    if a.action == "check":
        table(
            ["Device", "Rule", "Severity", "Evidence"],
            [
                (x.host, x.rule.id + " " + x.rule.check, x.rule.severity, x.evidence)
                for x in d["failed"]
            ],
        )
        for site, value in d["sites"].items():
            out.print(site, f"{value}%")
        return int(any(x.rule.severity == "critical" for x in d["failed"]))
    if a.action == "report":
        file = Path("reports") / ("fleet." + a.format)
        file.parent.mkdir(exist_ok=True)
        file.write_text(render(d, a.format), encoding="utf8")
        out.print(str(file))
    else:
        out.print(d["plan"] or "No changes", soft_wrap=True)
    return 0
