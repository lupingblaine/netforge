import pytest

from netforge.drift import compare, drift
from netforge.model import inventory, seed, tick
from netforge.policy import RULES, Config, Rule, evaluate, plan, repair, score


def test_parser(clean):
    c = Config(clean.config)
    assert c.interfaces["GigabitEthernet0/1"] == ["shutdown"]
    assert c.sections["router bgp 65001"] == ["neighbor 10.20.1.2 remote-as 64500"]


def test_edges():
    assert Config("").sections == {}
    assert Config(
        "! test\r\ninterface A\n\tdescription a\n\n exit\n!\ninterface B\n shutdown"
    ).interfaces == {"A": ["description a"], "B": ["shutdown"]}


def test_scope(clean):
    r = Rule(**{**RULES[0].model_dump(), "scope": {"site": "Irvine"}})
    assert not evaluate(clean, [r])
    assert len(evaluate(seed(inventory()[6]), [r])) == 1


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.check)
def test_rule(clean, rule):
    assert evaluate(clean, [rule])[0].passed
    k = rule.check
    changes = {
        "ntp": "ntp server",
        "ssh": "transport input ssh",
        "aaa": "aaa new-model",
        "banner": "banner motd",
        "logging": "logging host",
        "acl": "ip access-list",
        "encryption": "service password-encryption",
    }
    if k in changes:
        clean.config = clean.config.replace(changes[k], "removed")
    elif k == "timeout":
        clean.config = clean.config.replace("exec-timeout 5", "exec-timeout 0")
    elif k == "snmp":
        clean.config += "snmp-server community public RO\n"
    elif k == "unused":
        clean.config = clean.config.replace("\n shutdown", "\n no shutdown")
    elif k == "firmware":
        clean.system.firmware = "16.1"
    elif k == "bgp":
        clean.neighbors[0].state = "Active"
    elif k == "uplink":
        clean.interfaces[0].status = "down"
    result = evaluate(clean, [rule])[0]
    assert not result.passed and result.evidence and result.commands
    assert evaluate(repair(clean, True), [rule])[0].passed


@pytest.mark.parametrize(
    "index,cmd",
    [
        (1, "ntp server 192.0.2.10"),
        (2, "transport input ssh"),
        (3, "no snmp-server community public"),
    ],
)
def test_plan(index, cmd):
    s = seed(inventory()[index])
    assert cmd in plan(evaluate(s))
    with pytest.raises(PermissionError):
        repair(s)
    s.source = "ssh"
    with pytest.raises(PermissionError):
        repair(s, True)


def test_tick(clean):
    after = tick(clean, True)
    assert after.system.sysUpTime == clean.system.sysUpTime + 6000
    assert after.interfaces[0].in_octets > clean.interfaces[0].in_octets
    assert score(evaluate(after)) < 100


def test_identical(clean):
    assert compare(clean.config, clean.config) == ("", "Clean")


@pytest.mark.parametrize(
    "line,area", [("Site uplink", "interfaces"), ("remote-as", "routing")]
)
def test_modified(clean, line, area):
    diff, summary = compare(clean.config, clean.config.replace(line, "edited"))
    assert "1 modified" in summary and area in summary and "+ " in diff


def test_first_seen(clean):
    changed = tick(clean, True)
    d = drift([("4", changed), ("3", changed), ("2", clean), ("1", changed)])
    assert d["first"] == "3" and d["change"] == "Clean" and "1 removed" in d["summary"]


def test_ios_version(clean):
    clean.system.firmware = "15.4(1)T"
    assert not next(x for x in evaluate(clean) if x.rule.check == "firmware").passed


def test_similar_community_preserved(clean):
    clean.config += (
        "snmp-server community public RO\nsnmp-server community publicity RO\n"
    )
    assert "community publicity RO" in repair(clean, True).config
