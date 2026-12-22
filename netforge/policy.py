import re
from typing import Literal

import yaml
from packaging.version import Version
from pydantic import BaseModel, ConfigDict

from .model import ROOT

WEIGHTS = {"low": 1, "medium": 2, "high": 4, "critical": 8}


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str | None = None
    site: str | None = None


class Rule(BaseModel):
    id: str
    description: str
    severity: Literal["low", "medium", "high", "critical"]
    scope: Literal["all"] | Scope
    check: str
    minimum: str = "17.9.4"

    def applies(self, d):
        return self.scope == "all" or all(
            getattr(d, k) == v
            for k, v in self.scope.model_dump(exclude_none=True).items()
        )


RULES = [Rule(**r) for r in yaml.safe_load((ROOT / "policies.yaml").read_text())]


class Result(BaseModel):
    host: str
    rule: Rule
    passed: bool
    evidence: str
    commands: list[str]


class Config:
    def __init__(self, text):
        self.sections = {}
        current = None
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("!") or line in ("exit", "end"):
                current = None
            elif raw[0].isspace() and current:
                self.sections[current].append(line)
            else:
                current = line
                self.sections.setdefault(line, [])
        self.interfaces = {
            k.split(" ", 1)[1]: v
            for k, v in self.sections.items()
            if k.startswith("interface ")
        }


REQUIRED = {
    "aaa": "aaa new-model",
    "encryption": "service password-encryption",
    "ntp": "ntp server 192.0.2.10",
    "logging": "logging host 192.0.2.20",
    "banner": "banner motd #Authorized access only#",
    "acl": "ip access-list standard MGMT",
}
PATTERNS = {
    "ntp": r"ntp server \S+.*",
    "logging": r"logging host \S+.*",
    "banner": r"banner (motd|login) .+",
}


def firmware_version(raw):
    # Normalize IOS train notation such as 15.4(1)T.
    match = re.match(r"(\d+(?:\.\d+)*)(?:\((\d+)\))?", raw)
    if not match:
        raise ValueError(f"Unsupported firmware release: {raw}")
    release, build = match.groups()
    return Version(release + ("." + build if build else ""))


def inspect_rule(s, c, r):
    """Return evidence and a nonempty plan only for failures."""
    k = r.check
    evidence = []
    commands = []
    if k in REQUIRED:
        line = REQUIRED[k]
        evidence = [
            h for h in c.sections if re.fullmatch(PATTERNS.get(k, re.escape(line)), h)
        ]
        if not evidence:
            evidence = ["Missing: " + line]
            commands = [line]
            if k == "acl":
                commands += ["permit 192.0.2.0 0.0.0.255", "exit"]
    elif k in ("ssh", "timeout"):
        prefix, fix = (
            ("transport input", "transport input ssh")
            if k == "ssh"
            else ("exec-timeout", "exec-timeout 5 0")
        )
        vtys = {h: b for h, b in c.sections.items() if h.startswith("line vty ")}
        for h, b in (vtys or {"line vty 0 4": []}).items():
            lines = [line for line in b if line.startswith(prefix + " ")]
            evidence.append(h + " / " + (", ".join(lines) or "missing " + prefix))
            valid = (
                lines == [fix]
                if k == "ssh"
                else len(lines) == 1
                and re.fullmatch(r"exec-timeout \d+( \d+)?", lines[0])
                and any(map(int, lines[0].split()[1:]))
            )
            if not valid:
                commands.extend([h, fix, "exit"])
    elif k == "snmp":
        evidence = [
            h
            for h in c.sections
            if re.match(
                r"snmp-server community (public|private)( |$)", h, re.IGNORECASE
            )
        ]
        commands = ["no " + " ".join(h.split()[:3]) for h in evidence]
    elif k == "unused":
        used = {p.name for p in s.interfaces if p.ip or p.expected_up}
        for name, b in c.interfaces.items():
            if (
                name not in used
                and "shutdown" not in b
                and not any(x.startswith(("description ", "ip address ")) for x in b)
            ):
                evidence.append(name + " enabled without description")
                commands.extend(["interface " + name, "shutdown", "exit"])
    elif k == "firmware":
        evidence = [f"{s.system.firmware} (minimum {r.minimum})"]
        if firmware_version(s.system.firmware) < Version(r.minimum):
            commands = [
                "install add file flash:ios-" + r.minimum + ".bin activate commit"
            ]
    elif k == "bgp":
        for p in s.neighbors:
            if p.protocol == "BGP":
                evidence.append(p.peer + " " + p.state)
                if p.state != "Established":
                    commands.append("clear ip bgp " + p.peer)
    elif k == "uplink":
        for p in s.interfaces:
            if p.expected_up:
                evidence.append(p.name + " " + p.status)
                if p.status != "up":
                    commands.extend(["interface " + p.name, "no shutdown", "exit"])
    else:
        raise ValueError(k)
    return Result(
        host=s.device.hostname,
        rule=r,
        passed=not commands,
        evidence=" | ".join(evidence) or "No matching violations",
        commands=commands,
    )


def evaluate(s, rules=RULES):
    if s.config is None or s.neighbors is None or s.system.firmware is None:
        raise ValueError("Full snapshot required")
    c = Config(s.config)
    return [inspect_rule(s, c, r) for r in rules if r.applies(s.device)]


def score(results):
    total = sum(WEIGHTS[x.rule.severity] for x in results)
    return (
        round(
            100 * sum(WEIGHTS[x.rule.severity] for x in results if x.passed) / total, 2
        )
        if total
        else None
    )


def plan(results):
    lines = []
    for x in results:
        if x.passed:
            continue
        lines.append(f"! {x.host} / {x.rule.id} / {x.rule.description}")
        if x.rule.check in ("bgp", "firmware"):
            lines.extend(x.commands)
        else:
            lines.extend(["configure terminal", *x.commands, "end"])
    return "\n".join(lines)


def repair(snapshot, approved=False):
    if not approved or snapshot.source != "sim":
        raise PermissionError("Requires approved simulation")
    s = snapshot.model_copy(deep=True)
    for x in evaluate(s):
        if x.passed:
            continue
        k = x.rule.check
        if k == "firmware":
            s.system.sysDescr = s.system.sysDescr.replace(
                s.system.firmware, x.rule.minimum
            )
            s.system.firmware = x.rule.minimum
        elif k == "bgp":
            for peer in s.neighbors:
                if peer.protocol == "BGP":
                    peer.state = "Established"
        elif k == "snmp":
            for cmd in x.commands:
                s.config = "".join(
                    l
                    for l in s.config.splitlines(True)
                    if l.split()[:3] != cmd.split()[1:]
                )
        elif k in ("ssh", "timeout", "unused", "uplink"):
            for i in range(0, len(x.commands), 3):
                header, cmd, _ = x.commands[i : i + 3]
                lines = s.config.splitlines()
                if header not in lines:
                    lines.extend([header, "!"])
                start = lines.index(header) + 1
                end = start
                while end < len(lines) and lines[end].startswith(" "):
                    end += 1
                prefix = {"ssh": "transport input", "timeout": "exec-timeout"}.get(k)
                block = [
                    l
                    for l in lines[start:end]
                    if not (
                        l.strip().startswith(prefix)
                        if prefix
                        else l.strip() in ("shutdown", "no shutdown")
                    )
                ]
                if k == "ssh":
                    block.insert(0, " " + cmd)
                else:
                    block.append(" " + cmd)
                lines[start:end] = block
                s.config = "\n".join(lines) + "\n"
                for p in s.interfaces:
                    if header == "interface " + p.name:
                        p.status = "up" if k == "uplink" else "down"
        else:
            # IOS displays global directives in canonical order.
            lines = s.config.splitlines()
            golden = s.device.golden.splitlines()
            following = golden[golden.index(x.commands[0]) + 1 :]
            pos = next(
                (
                    lines.index(line)
                    for line in following
                    if line in lines and not line.startswith((" ", "!"))
                ),
                len(lines),
            )
            lines[pos:pos] = [x.commands[0]] + [
                " " + cmd for cmd in x.commands[1:] if cmd != "exit"
            ]
            s.config = "\n".join(lines) + "\n"
    return s
