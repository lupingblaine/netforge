# NetForge · Simulated fleet

Latest snapshot {{ stamp }} · {{ rows|length }} devices · {{ score }}% weighted compliance · {{ failed|length }} failures across {{ results|length }} checks

## Sites
{% for name,value in sites.items() %}
- {{ name }} — {{ value }}%
{% endfor %}
## Critical findings
{% for x in failed if x.rule.severity=='critical' %}
- **{{ x.host }}** · {{ x.rule.description }} · `{{ x.evidence }}`
{% else %}None
{% endfor %}
## Golden drift
{% for d in changes if d.diff %}
- {{ d.host }} · first seen {{ d.first }} · {{ d.summary }}
{% else %}None
{% endfor %}
## Proposed changes

Simulation only. Validate image availability, maintenance window and connectivity before considering operational commands.

```
{{ plan or 'No changes' }}
```
