# NetForge · Simulated fleet

Latest snapshot 2026-12-22T19:30:37.607732+00:00 · 12 devices · 92.91% weighted compliance · 7 failures across 147 checks

## Sites

- Irvine — 91.49%

- Remote Branch — 97.87%

- Sunnyvale HQ — 89.36%

## Critical findings

- **ir-core** · BGP peers established · `10.20.5.2 Active`

- **sv-access** · VTY permits SSH only · `line vty 0 4 / transport input ssh telnet`

- **sv-firewall** · Default SNMP communities absent · `snmp-server community public RO`

## Golden drift

- ir-access · first seen 2026-12-22T19:30:37.607732+00:00 · 1 removed / global

- rb-firewall · first seen 2026-12-22T19:30:37.607732+00:00 · 1 modified / interfaces

- sv-access · first seen 2026-12-22T19:30:37.607732+00:00 · 1 modified / global

- sv-distribution · first seen 2026-12-22T19:30:37.607732+00:00 · 1 removed / global

- sv-firewall · first seen 2026-12-22T19:30:37.607732+00:00 · 1 added / global

## Proposed changes

Simulation only. Validate image availability, maintenance window and connectivity before considering operational commands.

```
! ir-access / NF01 / NTP server configured
configure terminal
ntp server 192.0.2.10
end
! ir-core / NF09 / BGP peers established
clear ip bgp 10.20.5.2
! ir-distribution / NF13 / Required ports operational
configure terminal
interface GigabitEthernet0/0
no shutdown
exit
end
! rb-access / NF08 / Minimum firmware installed
install add file flash:ios-17.9.4.bin activate commit
! sv-access / NF02 / VTY permits SSH only
configure terminal
line vty 0 4
transport input ssh
exit
end
! sv-distribution / NF01 / NTP server configured
configure terminal
ntp server 192.0.2.10
end
! sv-firewall / NF03 / Default SNMP communities absent
configure terminal
no snmp-server community public
end
```