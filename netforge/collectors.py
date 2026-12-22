"""Read-only adapters. None denotes unavailable data."""

import asyncio
import os
from functools import cached_property
from typing import Protocol

from netmiko import ConnectHandler, NetmikoTimeoutException
from pysnmp.hlapi.v3arch import asyncio as snmp
from scrapli.cli_parse import textfsm_get_template, textfsm_parse

from .model import Interface, Neighbor, Snapshot, System


class Collector(Protocol):
    source: str

    def get_config(self) -> str | None: ...
    def get_interfaces(self) -> list[Interface]: ...
    def get_routing_neighbors(self) -> list[Neighbor] | None: ...
    def get_system_info(self) -> System: ...


def capture(device, c: Collector):
    return Snapshot(
        device=device,
        source=c.source,
        config=c.get_config(),
        interfaces=c.get_interfaces(),
        neighbors=c.get_routing_neighbors(),
        system=c.get_system_info(),
    )


class SimulatedCollector:
    source = "sim"

    def __init__(self, state):
        self.state = state

    def get_config(self):
        return self.state.config

    def get_interfaces(self):
        return self.state.interfaces

    def get_routing_neighbors(self):
        return self.state.neighbors

    def get_system_info(self):
        return self.state.system


class SSHCollector:
    source = "ssh"

    def __init__(self, host, timeout=10, retries=1):
        self.host, self.timeout, self.retries = host, timeout, retries

    def _read(self, cmd):
        from netmiko.exceptions import ReadTimeout

        for attempt in range(self.retries + 1):
            try:
                with ConnectHandler(
                    host=self.host,
                    device_type="cisco_ios",
                    username=os.environ["NETFORGE_USER"],
                    password=os.environ["NETFORGE_PASSWORD"],
                    ssh_strict=True,
                    system_host_keys=True,
                    conn_timeout=self.timeout,
                    auth_timeout=self.timeout,
                    banner_timeout=self.timeout,
                ) as session:
                    return session.send_command(cmd, read_timeout=self.timeout)
            except (NetmikoTimeoutException, ReadTimeout, TimeoutError):
                if attempt == self.retries:
                    raise

    def _rows(self, cmd):
        output = self._read(cmd)
        template = textfsm_get_template("cisco_ios", cmd)
        if not template:
            raise ValueError(cmd)
        with template:
            rows = textfsm_parse(template, output)
        if not rows and output.strip():
            raise ValueError(f"Unparsed output for {cmd}")
        return rows

    def get_config(self):
        return self._read("show running-config")

    def get_interfaces(self):
        return [
            Interface(
                name=r["interface"],
                ip=r["ip_address"] or None,
                status=r["link_status"],
                speed_mbps=int(r["bandwidth"].split()[0]) / 1000
                if r["bandwidth"].endswith("Kbit")
                else None,
            )
            for r in self._rows("show interfaces")
        ]

    def get_routing_neighbors(self):
        result = []
        for r in self._rows("show ip bgp summary"):
            state = r["state_or_prefixes_received"]
            result.append(
                Neighbor(
                    protocol="BGP",
                    peer=r["bgp_neighbor"],
                    state="Established" if state.isdigit() else state,
                )
            )
        for r in self._rows("show ip ospf neighbor"):
            result.append(
                Neighbor(protocol="OSPF", peer=r["ip_address"], state=r["state"])
            )
        return result

    def get_system_info(self):
        row = self._rows("show version")[0]
        minutes = sum(
            int(row["uptime_" + k] or 0) * v
            for k, v in {
                "years": 525600,
                "weeks": 10080,
                "days": 1440,
                "hours": 60,
                "minutes": 1,
            }.items()
        )
        return System(
            sysDescr=row["software_image"],
            sysUpTime=minutes * 6000,
            firmware=row["version"],
        )


DESCR = "1.3.6.1.2.1.1.1.0"
UPTIME = "1.3.6.1.2.1.1.3.0"
TABLE = "1.3.6.1.2.1.2.2.1"


def bindings(response):
    error, status, _index, values = response
    if error or status:
        raise RuntimeError(str(error or status))
    return values


class SNMPCollector:
    source = "snmp"

    def __init__(self, host, timeout=3, retries=1):
        self.host, self.timeout, self.retries = host, timeout, retries

    def get_config(self):
        return None

    def get_routing_neighbors(self):
        return None

    def get_system_info(self):
        return self.data[0]

    def get_interfaces(self):
        return self.data[1]

    @cached_property
    def data(self):
        return asyncio.run(self._poll())

    async def _poll(self):
        engine = snmp.SnmpEngine()
        try:
            target = await snmp.UdpTransportTarget.create(
                (self.host, 161), timeout=self.timeout, retries=self.retries
            )
            args = (
                engine,
                snmp.CommunityData(os.environ["NETFORGE_COMMUNITY"]),
                target,
                snmp.ContextData(),
            )

            def oid(name):
                return snmp.ObjectType(snmp.ObjectIdentity(name))

            desc, uptime = bindings(
                await snmp.get_cmd(*args, oid(DESCR), oid(UPTIME), lookupMib=False)
            )
            system = System(
                sysDescr=desc[1].prettyPrint(), sysUpTime=int(uptime[1]), firmware=None
            )
            rows = {}
            async for response in snmp.walk_cmd(
                *args, oid(TABLE), lexicographicMode=False, lookupMib=False
            ):
                for key, value in bindings(response):
                    col, idx = map(int, key[-2:])
                    rows.setdefault(idx, {})[col] = value
            return system, [
                Interface(
                    name=r[2].prettyPrint(),
                    ip=None,
                    status={1: "up", 2: "down"}.get(int(r[8]), "other"),
                    speed_mbps=int(r[5]) / 1e6,
                    in_octets=int(r[10]),
                    out_octets=int(r[16]),
                )
                for r in rows.values()
            ]
        finally:
            engine.close_dispatcher()
