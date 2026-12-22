# NetForge

NetForge collects configuration and operational snapshots, checks YAML policies and explains configuration drift across a **local simulated fleet**. No production network was touched. The read-only SSH and SNMP adapters are implemented and mock-tested. Live-device validation is out of scope.

[Demo report](examples/fleet.md) · [HTML export](examples/fleet.html) · [Proposed commands](examples/plan.txt) · [Policies](netforge/policies.yaml)

## Quickstart

Use Python 3.11+ from the repository root. The demo needs no device credentials.

```bash
git clone https://github.com/lupingblaine/netforge.git
cd netforge
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
netforge seed
netforge collect
netforge check  # expected exit 1 for seeded critical findings
netforge drift --site 'Remote Branch' --role firewall
netforge remediate --dry-run
netforge report --format html
pytest -q
streamlit run dashboard.py --server.address 127.0.0.1
```

Open **Remediation**, download the plan and inspect its commands. Check the approval box and click **Apply to simulator**. The dashboard records changed snapshots and rechecks compliance. Run `netforge check` again in the same environment. In **Device**, select `sv-access` and switch snapshots to inspect the VTY change.

The working directory holds `netforge.db`. Seed only adds missing hosts. For a fresh replay set `export NETFORGE_DB=another-demo.db` before seeding, collecting and launching Streamlit. Use the same path for CLI and dashboard.

## Verified demo · December 22, 2026

Python 3.14.5, fresh virtual environment, 12 simulated devices at three sites. Each site has a core router, distribution switch, access switch and firewall.

| Measure | Seeded | After simulator approval via Streamlit AppTest |
|---|---:|---:|
| Weighted compliance | 92.91% | 100% |
| Failed checks | 7 / 147 | 0 / 147 |
| Critical failures | 3 | 0 |
| Devices differing from golden | 5 | 1 |
| CLI check exit | 1 | 0 |

Initial site scores were Sunnyvale HQ 89.36%, Irvine 91.49% and Remote Branch 97.87%.

| Device | Evidence | Severity |
|---|---|---|
| ir-access, sv-distribution | Missing NTP server | High |
| sv-access | VTY accepts SSH and Telnet | Critical |
| sv-firewall | SNMP community `public` | Critical |
| ir-distribution | GigabitEthernet0/0 down, expected up | High |
| ir-core | BGP peer 10.20.5.2 Active | Critical |
| rb-access | Firmware 16.9.1 below 17.9.4 | High |

Four configuration faults also differ from golden. A fifth device, `rb-firewall`, passes policy while retaining this separate interface change. The approval flow preserves it for review.

```diff
 interface GigabitEthernet0/0
- description Site uplink
+ description Temporary WAN
```

Test run in the fresh environment with mocked hardware transports and a temporary database per test

```text
......................................                                   [100%]
38 passed in 1.29s
```

## CLI reference

Every command accepts exact `--site` and `--role` filters, individually or together. See [inventory](netforge/inventory.yaml) for values. Analysis uses the latest collected snapshot for each matching device.

| Command | Effect |
|---|---|
| `netforge seed` | Initialize missing simulator state from inventory, role templates and fault fixtures |
| `netforge tick [--inject]` | Advance uptime by one minute and increment active counters. Inject removes AAA on matching devices. Collect afterward |
| `netforge collect` | Save snapshots under a shared UTC timestamp |
| `netforge check` | Display device, site and fleet scores with failed evidence. Exit 1 for critical findings, 0 otherwise, 2 for invalid arguments or empty selection |
| `netforge drift` | Show first observation in the current drift episode, change counts and unified diffs against golden and previous |
| `netforge report --format html` | Write reports/fleet.html. Use `--format md` for reports/fleet.md |
| `netforge remediate --dry-run` | Print commands grouped by device. The CLI has no apply option |

## Architecture

```mermaid
flowchart LR
    I[Inventory + Jinja2 role templates] --> S[In-process simulator]
    S --> C[SimulatedCollector]
    C --> M[Pydantic snapshot]
    H[SSHCollector or SNMPCollector] -. Python API .-> M
    M --> DB[(SQLite snapshots)]
    DB --> P[YAML checks + evidence]
    DB --> D[Golden and previous diffs]
    I --> D
    P --> V[Rich CLI / Streamlit / Jinja2 reports]
    D --> V
    P --> R[Dry-run commands]
    R --> G{UI approval}
    G -->|Simulator only| S
```

- **Collectors** implement the same four read methods for config, interfaces, neighbors and system information. The CLI and UI select the simulator. For integration, `netforge.collectors.capture(device, collector)` returns a snapshot. `netforge.store.save(db, snapshot, stamp)` uses a unique hostname and timestamp pair, keeping the first write. Use separate databases for hardware experiments.
- **SSH** uses Netmiko for IOS show commands, strict known-host checking and bounded timeout retries. Credentials come from `NETFORGE_USER` and `NETFORGE_PASSWORD`. Scrapli provides TextFSM parsing with NTC templates so Netmiko can remain the only SSH transport.
- **SNMP** uses pysnmp v2c with `NETFORGE_COMMUNITY`. Each collector instance caches one GET for sysDescr/sysUpTime and one ifTable walk for status, speed and octet counters. Create a new instance per poll. Standard ifTable lacks IP addresses, running config, routing peers and firmware. Missing fields remain unavailable. Full compliance requires a complete snapshot.
- **Deterministic checks** parse global lines and indented sections. Each applicable check contributes its severity weight to the denominator and earns that weight on pass. Weights are critical 8, high 4, medium 2 and low 1. Site and fleet scores pool checks across devices. The BGP rule applies only to core routers.
- **Drift** uses difflib with line-based comparison. Paired replacement lines count as modifications and excess lines as additions or removals. Interface and routing context comes from section headers. First seen means the earliest consecutive divergent snapshot against the current golden template.
- **Approval** is tied to the reviewed plan and snapshot timestamps. The simulator transaction rejects stale state and non-simulator sources. Only failed checks produce proposed commands. There is no hardware write adapter.

## Authoring a policy

Add a unique entry to [policies.yaml](netforge/policies.yaml) and restart the dashboard. This example adds a stricter firmware threshold for Irvine access switches.

```yaml
- id: IR01
  description: Irvine access firmware minimum
  severity: high
  scope: {site: Irvine, role: access}
  check: firmware
  minimum: "17.12.1"
```

Use `scope: all` or a mapping with role, site or both. Reuse a check name from the shipped YAML. For new logic extend `inspect_rule`, its simulator repair and the pass/fail tests. YAML contains data only.

## Scope & limitations

This is a simulated lab project for local use. The parser covers a generic IOS-like subset with single-level indentation and single-line banners. Firmware comparisons use numeric release components. Golden comparison is sensitive to ordering. Operational state changes alone do not change config diffs.

The SSH and SNMP paths have only been tested with mocks. Output formats, routing protocol availability, MIB support and device-specific syntax require validation. The SNMP adapter is synchronous at its public boundary and uses community-based v2c. SQLite and exports hold plain text. Keep real credentials and sensitive configs out of this demo.

The simulator models successful link recovery, BGP reconnection and a staged firmware image. A real link failure or Active peer needs diagnosis. Image names and install syntax are platform-specific. Never run the generated plan on production gear.

## Screenshots

Reserved for the fleet overview, device history, drift comparison and simulator approval screen.
