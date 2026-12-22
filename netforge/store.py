import os
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime

from .collectors import SimulatedCollector, capture
from .model import Snapshot, inventory, seed, tick
from .policy import repair


@contextmanager
def database():
    with closing(sqlite3.connect(os.getenv("NETFORGE_DB", "netforge.db"))) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS fleet(host TEXT PRIMARY KEY, data TEXT);
        CREATE TABLE IF NOT EXISTS snapshots(host TEXT,stamp TEXT,data TEXT,PRIMARY KEY(host,stamp));
        """)
        with db:
            yield db


def now():
    return datetime.now(UTC).isoformat()


def save(db, s, stamp):
    db.execute(
        "INSERT OR IGNORE INTO snapshots VALUES(?,?,?)",
        (s.device.hostname, stamp, s.model_dump_json()),
    )


def history(db, host):
    return [
        (t, Snapshot.model_validate_json(data))
        for t, data in db.execute(
            "SELECT stamp,data FROM snapshots WHERE host=? ORDER BY stamp DESC", (host,)
        )
    ]


def select(db, site=None, role=None):
    states = [
        Snapshot.model_validate_json(row[0])
        for row in db.execute("SELECT data FROM fleet ORDER BY host")
    ]
    return [
        s
        for s in states
        if (not site or s.device.site == site) and (not role or s.device.role == role)
    ]


def update(db, s):
    db.execute(
        "INSERT OR REPLACE INTO fleet VALUES(?,?)",
        (s.device.hostname, s.model_dump_json()),
    )


def run(action, site=None, role=None, inject=False):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        stamp = now()
        if action == "seed":
            for d in inventory():
                if (not site or d.site == site) and (not role or d.role == role):
                    db.execute(
                        "INSERT OR IGNORE INTO fleet VALUES(?,?)",
                        (d.hostname, seed(d).model_dump_json()),
                    )
        states = select(db, site, role)
        for s in states:
            if action == "tick":
                update(db, tick(s, inject))
            if action == "collect":
                save(db, capture(s.device, SimulatedCollector(s)), stamp)
        return select(db, site, role)


def load(site=None, role=None):
    with database() as db:
        return {
            s.device.hostname: h
            for s in select(db, site, role)
            if (h := history(db, s.device.hostname))
        }


def approve(reviewed, approved=False):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        current = {s.device.hostname: s for s in select(db)}
        stamp = now()
        for s in reviewed:
            if current.get(s.device.hostname) != s:
                raise ValueError("State changed. Collect again and review.")
            fixed = repair(s, approved)
            if fixed != s:
                update(db, fixed)
                save(db, fixed, stamp)
