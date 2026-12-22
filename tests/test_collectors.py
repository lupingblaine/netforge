from unittest.mock import AsyncMock, MagicMock, call, patch

import pytest

from netforge.collectors import SNMPCollector, SSHCollector, snmp


@pytest.fixture
def ssh(monkeypatch):
    monkeypatch.setenv("NETFORGE_USER", "fixture")
    monkeypatch.setenv("NETFORGE_PASSWORD", "fixture")
    with patch("netforge.collectors.ConnectHandler") as connect:
        yield (
            SSHCollector("router"),
            connect,
            connect.return_value.__enter__.return_value.send_command,
        )


def test_ssh(ssh):
    c, connect, send = ssh
    send.side_effect = [
        "hostname lab",
        "GigabitEthernet0/0 is up, line protocol is up\n  Internet address is 10.0.0.1/24\n",
        "BGP router identifier 10.0.0.1, local AS number 65000\n10.0.0.2 4 64500 45 40 1 0 0 01:00:00 12\n",
        "10.0.0.3 1 FULL/DR 00:00:33 10.0.0.3 Gi0/1\n",
        "Cisco IOS Software, Linux Software (I86BI_LINUX-ADVENTERPRISEK9-M), Version 15.4(1)T, RELEASE SOFTWARE (fc1)\nlab uptime is 1 day, 5 minutes\n",
    ]
    assert c.get_config() == "hostname lab"
    assert c.get_interfaces()[0].ip == "10.0.0.1"
    assert [p.state for p in c.get_routing_neighbors()] == ["Established", "FULL/DR"]
    info = c.get_system_info()
    assert info.firmware == "15.4(1)T" and info.sysUpTime == 1445 * 6000
    assert send.call_args_list == [
        call(cmd, read_timeout=10)
        for cmd in [
            "show running-config",
            "show interfaces",
            "show ip bgp summary",
            "show ip ospf neighbor",
            "show version",
        ]
    ]
    assert connect.call_args.kwargs["ssh_strict"]


def test_ssh_retry(ssh):
    c, connect, _send = ssh
    connect.side_effect = TimeoutError()
    with pytest.raises(TimeoutError):
        c.get_config()
    assert connect.call_count == 2


def test_unparsed(ssh):
    c, _, send = ssh
    send.return_value = "unexpected response"
    with pytest.raises(ValueError):
        c.get_interfaces()


@pytest.fixture
def agent(monkeypatch):
    monkeypatch.setenv("NETFORGE_COMMUNITY", "fixture")
    monkeypatch.setattr(snmp.UdpTransportTarget, "create", AsyncMock())
    get = AsyncMock(
        return_value=(
            None,
            0,
            0,
            [(None, MagicMock(prettyPrint=lambda: "Lab")), (None, 1200)],
        )
    )

    async def walk(*args, **kwargs):
        for col, val in [
            (2, MagicMock(prettyPrint=lambda: "Gi0")),
            (5, 1000000000),
            (8, 1),
            (10, 42),
            (16, 53),
        ]:
            yield None, 0, 0, [((col, 1), val)]

    walker = MagicMock(side_effect=walk)
    monkeypatch.setattr(snmp, "get_cmd", get)
    monkeypatch.setattr(snmp, "walk_cmd", walker)
    monkeypatch.setattr(snmp, "ObjectIdentity", lambda x: x)
    monkeypatch.setattr(snmp, "ObjectType", lambda x: x)
    return SNMPCollector("router"), get, walker


def test_snmp(agent):
    c, get, walk = agent
    assert c.get_system_info().sysUpTime == 1200
    p = c.get_interfaces()[0]
    assert (p.name, p.speed_mbps, p.in_octets, p.out_octets) == ("Gi0", 1000, 42, 53)
    assert get.call_args.args[-2:] == ("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0")
    assert walk.call_args.args[-1] == "1.3.6.1.2.1.2.2.1"
    assert (
        get.await_count == 1
        and c.get_config() is None
        and c.get_routing_neighbors() is None
    )


@pytest.mark.parametrize("error,status", [("timeout", 0), (None, 2)])
def test_snmp_error(agent, error, status):
    c, get, _ = agent
    get.return_value = (error, status, 0, [])
    with pytest.raises(RuntimeError):
        c.get_system_info()
