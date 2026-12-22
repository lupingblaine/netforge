from pathlib import Path
from typing import Literal

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from pydantic import BaseModel

ROOT = Path(__file__).parent
templates = Environment(
    loader=FileSystemLoader(ROOT / "templates"),
    undefined=StrictUndefined,
    autoescape=select_autoescape(["html"]),
)


class Device(BaseModel):
    hostname: str
    site: str
    role: Literal["core", "distribution", "access", "firewall"]
    index: int
    dialect: Literal["ios-like"] = "ios-like"

    @property
    def golden(self):
        return (
            templates.get_template(self.role + ".j2")
            .render(
                **self.model_dump(),
                ip=f"10.20.{self.index}.1",
                peer=f"10.20.{self.index}.2",
                asn=65000 + self.index,
            )
            .strip()
            + "\n"
        )


class Interface(BaseModel):
    name: str
    ip: str | None
    status: str
    speed_mbps: float | None
    expected_up: bool = False
    in_octets: int = 0
    out_octets: int = 0


class Neighbor(BaseModel):
    protocol: str
    peer: str
    state: str


class System(BaseModel):
    sysDescr: str
    sysUpTime: int  # hundredths of a second
    firmware: str | None


class Snapshot(BaseModel):
    device: Device
    config: str | None
    interfaces: list[Interface]
    neighbors: list[Neighbor] | None
    system: System
    source: Literal["sim", "ssh", "snmp"]


def inventory():
    return [
        Device(**row) for row in yaml.safe_load((ROOT / "inventory.yaml").read_text())
    ]


def seed(d):
    n = d.index
    config = d.golden
    if n in (2, 7):
        config = config.replace("ntp server 192.0.2.10\n", "")
    if n == 3:
        config = config.replace("input ssh", "input ssh telnet")
    if n == 4:
        config += "snmp-server community public RO\n"
    if n == 12:
        config = config.replace("Site uplink", "Temporary WAN")
    version = "16.9.1" if n == 11 else "17.9.4"
    neighbors = []
    if d.role in ("core", "distribution"):
        bgp = d.role == "core"
        neighbors.append(
            Neighbor(
                protocol="BGP" if bgp else "OSPF",
                peer=f"10.20.{n}.2",
                state="Active" if n == 5 else ("Established" if bgp else "FULL"),
            )
        )
    return Snapshot(
        device=d,
        source="sim",
        config=config,
        neighbors=neighbors,
        interfaces=[
            Interface(
                name="GigabitEthernet0/0",
                ip=f"10.20.{n}.1",
                status="down" if n == 6 else "up",
                expected_up=True,
                speed_mbps=1000,
                in_octets=34000 * n,
                out_octets=16000 * n,
            ),
            Interface(
                name="GigabitEthernet0/1", ip=None, status="down", speed_mbps=1000
            ),
        ],
        system=System(
            sysDescr=f"NetForge {d.role} Version {version}",
            sysUpTime=8640000 * n,
            firmware=version,
        ),
    )


def tick(snapshot, inject=False):
    s = snapshot.model_copy(deep=True)
    s.system.sysUpTime += 6000
    for port in s.interfaces:
        if port.status == "up":
            port.in_octets += 4096
            port.out_octets += 2048
    if inject:
        s.config = s.config.replace("aaa new-model\n", "")
    return s
