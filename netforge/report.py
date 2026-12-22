from .drift import drift
from .model import templates
from .policy import evaluate, plan, score


def summary(histories):
    states = [h[0][1] for h in histories.values()]
    rows = []
    sites = {}
    results = []
    for s in states:
        checks = evaluate(s)
        sites.setdefault(s.device.site, []).extend(checks)
        results.extend(checks)
        rows.append(
            {
                "host": s.device.hostname,
                "role": s.device.role,
                "site": s.device.site,
                "firmware": s.system.firmware,
                "score": score(checks),
                "status": "Review" if any(not x.passed for x in checks) else "Pass",
            }
        )
    failed = [x for x in results if not x.passed]
    return {
        "rows": rows,
        "sites": {k: score(v) for k, v in sites.items()},
        "results": results,
        "failed": failed,
        "score": score(results),
        "changes": [drift(h) for h in histories.values()],
        "plan": plan(failed),
        "stamp": max(h[0][0] for h in histories.values()),
    }


def render(data, fmt):
    return templates.get_template("report." + fmt).render(**data)
